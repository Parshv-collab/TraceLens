"""Regression tests for Freebuff audit findings D-01 through D-12."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

from tracelens.contracts import (
    CorrelatedFinding,
    CorrelatedReport,
    DomainAssumption,
    EvidenceKind,
    ExecutionRecord,
    ProvenanceManifest,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.impact.propagation import propagate_behavioural_impact
from tracelens.investigate import run_investigation
from tracelens.investigation.reproducer import _build_repro_script
from tracelens.reporting.sarif import render_sarif
from tracelens.runtime.history import save_run
from tracelens.runtime.tracer import run_traced
from tracelens.security import ExecutionPolicy, RedactionPolicy, ResourceLimits
from tracelens.semantic.cfg_compare import compare_functions_cfg
from tracelens.semantic.function_lift import compare_functions
from tracelens.source.discovery import discover_project
from tracelens.source.graph import build_project_graph
from tracelens.source.graph_extensions import build_extended_graph_intel


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


def _init_git(repo: Path, files: dict[str, str]) -> None:
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@tracelens.dev")
    _git(repo, "config", "user.name", "TraceLens Test")
    for rel, txt in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")


def test_d01_potentially_raising_expressions_never_dropped() -> None:
    dom = DomainAssumption(var_types={"x": "int", "s": "str"}, allow_str_container=True)
    for body in ("y = x < s\n    return 0\n", "y = -s\n    return 0\n", "y = x + s\n    return 0\n", "y = 1 in x\n    return 0\n"):
        old_s = f"def f(x, s):\n    {body}"
        new_s = "def f(x, s):\n    return 0\n"
        assert compare_functions(old_s, new_s, dom).status != VerdictStatus.EQUIVALENT
        assert compare_functions_cfg(old_s, new_s, dom).status != VerdictStatus.EQUIVALENT
    # Positive control: declared int arithmetic remains equivalent
    assert compare_functions("def g(x: int):\n    y = x + 1\n    return 0\n", "def g(x: int):\n    return 0\n", DomainAssumption(var_types={"x": "int"})).status == VerdictStatus.EQUIVALENT


def test_d02_annotations_and_untyped_params_never_default_to_int(tmp_path: Path) -> None:
    old_s, new_s = "def f(s: str):\n    return s * 0\n", "def f(s: str):\n    return 0\n"
    assert compare_functions(old_s, new_s).status == VerdictStatus.DIFFERENT
    assert compare_functions_cfg(old_s, new_s).status == VerdictStatus.DIFFERENT
    assert compare_functions("def u(x):\n    return x * 0\n", "def u(x):\n    return 0\n").status != VerdictStatus.EQUIVALENT

    _init_git(tmp_path, {"pkg/m.py": old_s})
    (tmp_path / "pkg/m.py").write_text(new_s, encoding="utf-8")
    res = run_investigation(str(tmp_path), read_only=True)
    assert all(v.status == VerdictStatus.DIFFERENT for v in res.semantic_verdicts)


def test_d03_read_only_never_executes_target_module(tmp_path: Path) -> None:
    _init_git(tmp_path, {"pkg/m.py": "def f(xs):\n    return sum(xs)\n"})
    (tmp_path / "pkg/m.py").write_text("import time\ntime.sleep(1.5)\ndef f(xs):\n    return [x + 1 for x in xs]\n", encoding="utf-8")
    t0 = time.monotonic()
    res = run_investigation(str(tmp_path), read_only=True)
    assert (time.monotonic() - t0) < 1.0
    assert all(v.solver_backend != "sandbox-diff" for v in res.semantic_verdicts)
    from tracelens.reporting.html_report import render_html_report
    from tracelens.reporting.pdf_report import render_pdf_report

    assert any("AST-only/read-only" in lim for lim in res.limitations)
    html_txt = render_html_report(res.correlated_report, investigation=res)
    pdf_out = tmp_path / "rep.pdf"
    render_pdf_report(res.correlated_report, pdf_out, investigation=res)
    sarif_obj = render_sarif(res.correlated_report, investigation=res)
    assert "Tier-2 sandbox differential fallback skipped" in html_txt
    assert pdf_out.read_bytes().startswith(b"%PDF-")
    assert any("Tier-2 sandbox differential fallback skipped" in x for x in sarif_obj["runs"][0]["invocations"][0]["properties"]["limitations"])


def test_d04_stale_stored_runtime_run_excluded(tmp_path: Path) -> None:
    _init_git(tmp_path, {"pkg/calc.py": "def ratio(x: int) -> float:\n    return 10 / x\n"})
    sc = discover_project(str(tmp_path))
    rec = ExecutionRecord(
        run_id="run-0001", timestamp_utc="2026-01-01T00:00:00Z", entry="pkg/calc.py", mode="script",
        fingerprint=sc.fingerprint, exit_status=1, complete=True, truncated=False, timed_out=False, interrupted=False,
        stdout_sha256=None, stderr_sha256=None, inputs={},
        exceptions=({"file": "pkg/calc.py", "func": "ratio", "type": "ZeroDivisionError", "message": "div0", "uncaught": True},),
    )
    save_run(str(tmp_path), sc, rec)
    (tmp_path / "pkg/calc.py").write_text("def ratio(x: int) -> float:\n    if x == 0:\n        return 0\n    return 10 / x\n", encoding="utf-8")
    _git(tmp_path, "add", "pkg/calc.py")
    _git(tmp_path, "commit", "-m", "fix")
    res = run_investigation(str(tmp_path), base_rev="HEAD~1", head_rev="HEAD", read_only=False)
    counts = (res.to_dict().get("classification_summary") or {}).get("counts") or {}
    assert counts.get("confirmed_regression", 0) == 0
    assert any("stale runtime record" in lim for lim in res.limitations)


def test_d05_tracer_timeout_kills_process_tree(tmp_path: Path) -> None:
    (tmp_path / "entry.py").write_text("import subprocess, time\nsubprocess.Popen(['sleep', '3'])\ntime.sleep(3)\n", encoding="utf-8")
    t0 = time.monotonic()
    rec = run_traced(str(tmp_path), entry="entry.py", limits=ResourceLimits(timeout_s=0.4))
    assert (time.monotonic() - t0) < 2.0
    assert rec.timed_out is True


def test_d06_huge_and_zero_step_ranges_never_crash() -> None:
    s_new = "def f(x):\n    return x\n"
    v_huge = compare_functions_cfg("def f(x):\n    for i in range(1000000000000):\n        pass\n    return x\n", s_new)
    v_zero = compare_functions_cfg("def f(x):\n    for i in range(0, 5, 0):\n        pass\n    return x\n", s_new)
    assert v_huge.status in (VerdictStatus.UNKNOWN, VerdictStatus.UNSUPPORTED)
    assert v_zero.status == VerdictStatus.UNSUPPORTED


def test_d07_exception_reproducer_valid_and_witness_complete() -> None:
    script = _build_repro_script("pkg/m.py", "div", {"x": 0}, {"old_exception": "ZeroDivisionError: 'bad'", "new_value_repr": "0"})
    compile(script, "<repro>", "exec")
    assert "assert type(exc).__name__" in script

    v = compare_functions("def total(price, qty):\n    return 10 if qty > 0 else 0\n", "def total(price, qty):\n    return 10 if qty >= 0 else 0\n")
    assert v.status == VerdictStatus.DIFFERENT and v.verified_witness is not None
    assert {"price", "qty"} <= set(v.verified_witness.keys())


def test_d08_posonly_and_class_header_changes_never_silently_dropped(tmp_path: Path) -> None:
    assert compare_functions("def f(x, /):\n    return x\n", "def f(x):\n    return x\n").status == VerdictStatus.UNSUPPORTED
    _init_git(tmp_path, {"pkg/w.py": "class BaseA:\n    def rate(self): return 1\nclass BaseB:\n    def rate(self): return 2\nclass Widget(BaseA):\n    def total(self, x): return x * super().rate()\n"})
    (tmp_path / "pkg/w.py").write_text("class BaseA:\n    def rate(self): return 1\nclass BaseB:\n    def rate(self): return 2\nclass Widget(BaseB):\n    def total(self, x): return x * super().rate()\n", encoding="utf-8")
    _git(tmp_path, "add", "pkg/w.py")
    _git(tmp_path, "commit", "-m", "swap base")
    res = run_investigation(str(tmp_path), base_rev="HEAD~1", head_rev="HEAD", read_only=True)
    assert any(v.status == VerdictStatus.UNKNOWN for v in res.semantic_verdicts)


def test_d09_exception_messages_and_args_compared() -> None:
    assert compare_functions("def f():\n    raise ValueError('old')\n", "def f():\n    raise ValueError('new')\n").status == VerdictStatus.DIFFERENT
    assert compare_functions("def f(x):\n    raise ValueError(x)\n", "def f(x):\n    raise ValueError(x + 1)\n").status == VerdictStatus.DIFFERENT
    assert compare_functions("def f():\n    return 1 // 0\n", "def f():\n    return 2 // 0\n").status == VerdictStatus.EQUIVALENT


def test_d10_propagation_discloses_truncation_caps(tmp_path: Path) -> None:
    lines = ["from core import callee\n"] + [f"def c{i}(x: int) -> int:\n    return callee(x)\n" for i in range(20)]
    files = {"core.py": "def callee(x: int) -> int:\n    return x + 1\n", "callers.py": "".join(lines)}
    new_files = {**files, "core.py": "def callee(x: int) -> int:\n    return x + 2\n"}
    g = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), g, files=new_files)
    sv = SemanticVerdict(expr_old="x + 1", expr_new="x + 2", status=VerdictStatus.DIFFERENT, reason="w", verified_witness={"x": 1})
    reps = propagate_behavioural_impact(
        str(tmp_path), graph=g, ext_intel=ext, semantic_verdicts=[sv],
        semantic_metadata=[{"file": "core.py", "symbol": "callee", "lineno": 1}],
        old_files=files, new_files=new_files,
        policy=ExecutionPolicy(allow_execution=False, allow_sandboxed_propagation=False),
    )
    assert len(reps[0].caller_impacts) == 16
    assert any("truncated at 16 of 20" in lim for lim in reps[0].limitations)


def test_d11_d12_token_redaction_and_sarif_uri_encoding(tmp_path: Path) -> None:
    pol = RedactionPolicy()
    assert pol.is_sensitive_name("author") is False
    assert pol.is_sensitive_name("author_name") is False
    assert pol.is_sensitive_name("auth_token") is True
    assert pol.is_sensitive_name("oauth_secret") is True

    prov = ProvenanceManifest("1.0.0", "0.1.0", "2026-01-01T00:00:00Z", "3.14", "linux", str(tmp_path), "HEAD", "0" * 64, "0" * 64)
    cf = CorrelatedFinding("F-1", EvidenceKind.VERIFIED_OBSERVATION, "t", "s", file="pkg/a <img src=x>#.py", lineno=1)
    sarif = render_sarif(CorrelatedReport("0" * 64, prov, findings=(cf,)))
    uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "pkg/a%20%3Cimg%20src%3Dx%3E%23.py"
