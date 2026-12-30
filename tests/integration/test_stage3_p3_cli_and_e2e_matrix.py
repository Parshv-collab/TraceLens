"""Phase 5 production E2E & CLI matrix covering every P3 construct through run_investigation and CLI."""

from __future__ import annotations

import json
import pathlib
import subprocess

import pytest

from tracelens.cli import main as cli_main
from tracelens.contracts import CallerRelationshipKind, PropagationEpistemic
from tracelens.investigate import run_investigation
from tracelens.sandbox import OsSandbox


def _git(repo: pathlib.Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True).stdout.strip()


def _init_git(rp: pathlib.Path) -> None:
    _git(rp, "init")
    _git(rp, "config", "user.email", "t@t.local")
    _git(rp, "config", "user.name", "T")


def test_run_investigation_e2e_helpers_depth_caps_and_old_reexport_sinks(tmp_path: pathlib.Path) -> None:
    """Real run_investigation resolves dotted/keyword/default helpers, caps depth-3 safely, and catches old re-export sinks."""
    if not OsSandbox().is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    rp = tmp_path / "helpers_repo"
    rp.mkdir()
    _init_git(rp)

    (rp / "core.py").write_text("def callee(p: int) -> int:\n    return p // 5 if p >= 100 else 0\n")
    (rp / "writer.py").write_text("from pathlib import Path\ndef write_log():\n    Path('/tmp/p3_e2e_sinks.log').write_text('x')\n")
    (rp / "sink_old.py").write_text("from core import callee\nfrom writer import write_log\ndef old_reexp(x: int) -> int:\n    write_log()\n    return callee(x)\n")
    (rp / "sink_new.py").write_text("from core import callee\ndef old_reexp(x: int) -> int:\n    return callee(x)\n")
    (rp / "dispatch.py").write_text("from sink_old import old_reexp\n")
    (rp / "h3.py").write_text("from core import callee\ndef f3(v: int) -> int:\n    return callee(v)\n")
    (rp / "h2.py").write_text("from h3 import f3\ndef f2(v: int) -> int:\n    return f3(v)\n")
    (rp / "h1.py").write_text("from h2 import f2\ndef f1(v: int) -> int:\n    return f2(v)\n")
    (rp / "helpers.py").write_text(
        "from core import callee\n"
        "def dot_fwd(v: int) -> int:\n    return callee(v)\n"
        "def kw_fwd(v: int, scale: int = 2) -> int:\n    return callee(v * scale)\n"
    )
    (rp / "callers.py").write_text(
        "import helpers\n"
        "from helpers import kw_fwd\n"
        "from h1 import f1\n"
        "from dispatch import old_reexp\n"
        "def via_dotted(v: int) -> int:\n    return helpers.dot_fwd(v)\n"
        "def via_kw(v: int) -> int:\n    return kw_fwd(v=v)\n"
        "def via_def(v: int) -> int:\n    return kw_fwd(v)\n"
        "def via_depth_cap(v: int) -> int:\n    return f1(v)\n"
        "def via_old_sink(x: int) -> int:\n    return old_reexp(x)\n"
    )
    _git(rp, "add", ".")
    _git(rp, "commit", "-m", "v1")
    (rp / "core.py").write_text("def callee(p: int) -> int:\n    return p // 5 if p > 100 else 0\n")
    (rp / "dispatch.py").write_text("from sink_new import old_reexp\n")
    _git(rp, "add", ".")
    _git(rp, "commit", "-m", "v2")

    res = run_investigation(str(rp), base_rev="HEAD~1", head_rev="HEAD", src=".", tests_dir="tests", allow_sandboxed_propagation=True)
    by_sym = {c["caller_symbol"]: c for g in res.root_cause_groups for c in g["affected_callers"]}
    assert by_sym["callers:via_dotted"]["relationship"] == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE.value
    assert by_sym["callers:via_dotted"]["tested_caller_input"] == {"v": 100}
    assert by_sym["callers:via_kw"]["tested_caller_input"] == {"v": 50}
    assert by_sym["callers:via_def"]["tested_caller_input"] == {"v": 50}
    assert by_sym["callers:via_depth_cap"]["inversion_status"] != "cfg_unsat_unreachable"
    assert by_sym["callers:via_old_sink"]["propagation_status"] == PropagationEpistemic.UNSUPPORTED.value


def test_run_investigation_e2e_exprs_methods_try_and_top_self(tmp_path: pathlib.Path) -> None:
    """Real run_investigation covers IfExp, BoolOp, Lambda, comprehensions, try/except, top-level self, and methods."""
    if not OsSandbox().is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    rp = tmp_path / "exprs_repo"
    rp.mkdir()
    _init_git(rp)

    (rp / "core.py").write_text("def callee(p: int) -> int:\n    return p // 5 if p >= 100 else 0\n")
    (rp / "callers.py").write_text(
        "from core import callee\n"
        "def via_ifexp(x: int) -> int:\n    return callee(x) if x > 0 else 0\n"
        "def via_boolop(flag: bool, x: int) -> int:\n    return flag and callee(x)\n"
        "def via_lambda(x: int) -> int:\n    fn = lambda: callee(x)\n    return 0\n"
        "def via_empty_comp(x: int) -> int:\n    return len([callee(x) for _ in []])\n"
        "def via_unbounded_comp(x: int, vals) -> int:\n    return len([callee(x) for _ in vals])\n"
        "def via_try(flag: bool, x: int) -> int:\n    y = x\n    try:\n        if flag:\n            raise ValueError('bad')\n    except ValueError:\n        y = x * 2\n    return callee(y)\n"
        "def top_with_self(self: int, price: int) -> int:\n    return callee(self + price)\n"
        "class Svc:\n"
        "    def inst_call(self, x: int) -> int:\n        return callee(x)\n"
        "    @classmethod\n"
        "    def cls_call(cls, x: int) -> int:\n        return callee(x)\n"
        "    @staticmethod\n"
        "    def stat_call(x: int) -> int:\n        return callee(x)\n"
    )
    _git(rp, "add", ".")
    _git(rp, "commit", "-m", "v1")
    (rp / "core.py").write_text("def callee(p: int) -> int:\n    return p // 5 if p > 100 else 0\n")
    _git(rp, "add", ".")
    _git(rp, "commit", "-m", "v2")

    res = run_investigation(str(rp), base_rev="HEAD~1", head_rev="HEAD", src=".", tests_dir="tests", allow_sandboxed_propagation=True)
    by_sym = {c["caller_symbol"]: c for g in res.root_cause_groups for c in g["affected_callers"]}
    assert by_sym["callers:via_ifexp"]["tested_caller_input"] == {"x": 100}
    assert by_sym["callers:via_boolop"]["relationship"] == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE.value
    assert by_sym["callers:via_lambda"]["inversion_status"] == "deferred_not_executed"
    assert by_sym["callers:via_empty_comp"]["tested_caller_input"] is None
    assert by_sym["callers:via_unbounded_comp"]["inversion_status"] != "direct"
    assert by_sym["callers:via_try"]["relationship"] == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE.value
    assert by_sym["callers:top_with_self"]["tested_caller_input"] is None and by_sym["callers:top_with_self"]["inversion_status"] == "ambiguous_not_inverted"
    assert by_sym["callers:Svc.inst_call"]["propagation_status"] == PropagationEpistemic.UNSUPPORTED.value
    assert by_sym["callers:Svc.cls_call"]["relationship"] == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE.value
    assert by_sym["callers:Svc.stat_call"]["relationship"] == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE.value


def test_cli_investigate_sandboxed_propagation_exports_complete_p3_evidence(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI `tracelens investigate --sandboxed-propagation --json` persists provenance and reports."""
    if not OsSandbox().is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    rp = tmp_path / "cli_repo"
    rp.mkdir()
    _init_git(rp)
    (rp / "pricing.py").write_text("def discount(p: int) -> int:\n    return p // 5 if p >= 100 else 0\n")
    (rp / "api.py").write_text("from pricing import discount\ndef quote(tier: int, p: int) -> int:\n    if tier >= 2:\n        return p - discount(p)\n    return p\n")
    _git(rp, "add", ".")
    _git(rp, "commit", "-m", "v1")
    (rp / "pricing.py").write_text("def discount(p: int) -> int:\n    return p // 5 if p > 100 else 0\n")
    _git(rp, "add", ".")
    _git(rp, "commit", "-m", "v2")

    out_dir = tmp_path / "exports"
    out_dir.mkdir()
    html_p, pdf_p, sarif_p = out_dir / "out.html", out_dir / "out.pdf", out_dir / "out.sarif"
    rc = cli_main([
        "investigate", str(rp), "--base", "HEAD~1", "--head", "HEAD",
        "--sandboxed-propagation", "--html", str(html_p), "--pdf", str(pdf_p), "--sarif", str(sarif_p), "--json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    callers = {c["caller_symbol"]: c for g in payload["root_cause_groups"] for c in g["affected_callers"]}
    q = callers["api:quote"]
    assert q["inversion_status"] == "cfg_z3_non_unique_guard"
    assert any(p["source"] == "guard_constrained" and p["is_unique"] is False for p in q["param_provenance"])
    assert "guard_constrained" in html_p.read_text(encoding="utf-8")
    assert pdf_p.exists() and pdf_p.stat().st_size > 1000
    sarif_obj = json.loads(sarif_p.read_text(encoding="utf-8"))
    prop_res = [r for r in sarif_obj["runs"][0]["results"] if r["properties"]["findingId"].startswith("PROP-")]
    assert prop_res and prop_res[0]["properties"]["inversionStatus"] == "cfg_z3_non_unique_guard"
