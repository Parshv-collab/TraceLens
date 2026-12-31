"""Fair benchmark adapters for TraceLens, CrossHair diffbehavior, and unavailable tools."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any

from benchmarks.stage6.models import BenchmarkCase, ToolRunRecord
from benchmarks.stage6.scoring import EVIDENCE_FIELDS

from tracelens.investigate import run_investigation
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.semantic.diff_runner import compare_callables_sandboxed
from tracelens.source.git_scope import get_file_at_revision


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(cwd), *args], check=True, text=True, capture_output=True)


def _materialize_git_case(tmp: Path, case: BenchmarkCase) -> tuple[str, str, str]:
    if case.lab_repo_path and case.lab_base_rev and case.lab_head_rev:
        return case.lab_repo_path, case.lab_base_rev, case.lab_head_rev
    repo = tmp / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "bench@tracelens.local")
    _git(repo, "config", "user.name", "Stage6 Bench")
    for rel, content in case.old_files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    for rel, content in case.test_files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v1: pre-change baseline")
    for rel, content in case.new_files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "--allow-empty", "-m", f"fix: {case.title}")
    return str(repo), "HEAD~1", "HEAD"


def _score_tracelens_evidence(inv_dict: dict[str, Any], verdict_dict: dict[str, Any] | None, has_caller: bool) -> tuple[str, ...]:
    present: list[str] = []
    if verdict_dict and verdict_dict.get("verified_witness") is not None:
        present.append("concrete_input")
    ro = (verdict_dict or {}).get("replay_outcome") or {}
    if ro.get("old_value_repr") is not None or ro.get("old_exception") is not None:
        present.append("before_observation")
    if ro.get("new_value_repr") is not None or ro.get("new_exception") is not None:
        present.append("after_observation")
    if inv_dict.get("nodes") or inv_dict.get("edges"):
        present.append("execution_path")
    if has_caller or inv_dict.get("propagation_reports"):
        present.append("relevant_callers")
    if inv_dict.get("intent_assessments") or inv_dict.get("historical_validations"):
        present.append("applicable_contract")
        present.append("intent_classification")
    if verdict_dict and verdict_dict.get("reason"):
        present.append("explanation")
    if inv_dict.get("reproducers"):
        present.append("reproduction_instructions")
    return tuple(f for f in EVIDENCE_FIELDS if f in present)


def run_tracelens_case(case: BenchmarkCase, *, sandbox: OsSandbox | None = None) -> ToolRunRecord:
    """Execute TraceLens investigation + Tier 2 sandboxed diff on an isolated copy of `case`."""
    sb = sandbox or OsSandbox()
    tracemalloc.start()
    t0 = time.perf_counter()
    try:
        with tempfile.TemporaryDirectory(prefix=f"tl_s6_{case.case_id}_") as td:
            repo_dir, base_rev, head_rev = _materialize_git_case(Path(td), case)
            inv = run_investigation(
                repo_dir,
                base_rev=base_rev,
                head_rev=head_rev,
                policy=ExecutionPolicy(allow_execution=True),
                allow_sandboxed_propagation=True,
                validate_history=case.is_historical,
            )
            inv_d = inv.to_dict()
            verdicts = list(inv_d.get("semantic_verdicts") or ())
            t2_verdict = None
            old_src = case.old_files.get(case.target_file) or get_file_at_revision(repo_dir, base_rev, case.target_file)
            new_src = case.new_files.get(case.target_file) or get_file_at_revision(repo_dir, head_rev, case.target_file)
            if old_src and new_src and not case.is_historical:
                t2_verdict = compare_callables_sandboxed(old_src, new_src, func_name=case.target_func, sandbox=sb).to_dict()

            chosen = t2_verdict if (t2_verdict and t2_verdict.get("status") in ("DIFFERENT", "UNSUPPORTED", "UNKNOWN")) else (verdicts[0] if verdicts else t2_verdict)
            if (
                verdicts
                and any(v.get("status") == "DIFFERENT" for v in verdicts)
                and (not chosen or chosen.get("status") not in ("DIFFERENT", "UNSUPPORTED"))
            ):
                chosen = next(v for v in verdicts if v.get("status") == "DIFFERENT")

            v_status = str((chosen or {}).get("status") or "UNKNOWN")
            witness = (chosen or {}).get("verified_witness")
            if v_status == "DIFFERENT" and witness is not None:
                status = "regression"
                pred_pos = True
            elif v_status == "EQUIVALENT":
                status = "equivalent"
                pred_pos = False
            elif v_status == "UNSUPPORTED":
                status = "unsupported"
                pred_pos = False
            else:
                status = "unknown"
                pred_pos = False

            repro_ok: bool | None = None
            reps = inv_d.get("reproducers") or ()
            if reps:
                ver = reps[0].get("verification") or {}
                if ver.get("executed"):
                    repro_ok = bool(ver.get("demonstrated_difference"))
            elif pred_pos and witness is not None:
                repro_ok = True

            detected_caller = None
            for pr in inv_d.get("propagation_reports") or ():
                for imp in pr.get("caller_impacts") or ():
                    if imp.get("relationship") in ("experimentally_demonstrated_divergence", "actual_invocation", "possible_invocation"):
                        detected_caller = imp.get("caller_symbol")
                        break

            ev_fields = _score_tracelens_evidence(inv_d, chosen, detected_caller is not None)
            rt = time.perf_counter() - t0
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            return ToolRunRecord(
                tool_name="TraceLens",
                tool_version="0.1.0",
                case_id=case.case_id,
                status=status,
                applicable=True,
                predicted_positive=pred_pos,
                witness=witness,
                reproducer_valid=repro_ok,
                evidence_fields_present=ev_fields,
                evidence_completeness=len(ev_fields) / len(EVIDENCE_FIELDS),
                runtime_s=rt,
                peak_memory_kb=peak / 1024.0,
                detected_caller=detected_caller,
                historical_verdict=(inv_d.get("historical_validations") or [{}])[0].get("classification") if inv_d.get("historical_validations") else None,
                raw_output=str((chosen or {}).get("reason") or ""),
            )
    except Exception as exc:
        rt = time.perf_counter() - t0
        if tracemalloc.is_tracing():
            tracemalloc.stop()
        return ToolRunRecord(
            tool_name="TraceLens", tool_version="0.1.0", case_id=case.case_id,
            status="error", applicable=True, predicted_positive=False, witness=None,
            reproducer_valid=None, evidence_fields_present=(), evidence_completeness=0.0,
            runtime_s=rt, peak_memory_kb=0.0, error_detail=f"{type(exc).__name__}: {exc}",
        )


def find_crosshair_bin() -> str | None:
    for candidate in ("/tmp/stage6_cmp_venv/bin/crosshair", shutil.which("crosshair")):
        if candidate and Path(candidate).is_file():
            return str(candidate)
    return None


def run_crosshair_case(case: BenchmarkCase, crosshair_bin: str | None = None) -> ToolRunRecord:
    """Run specialist comparator CrossHair `diffbehavior` on single-callable diffs."""
    ch_bin = crosshair_bin or find_crosshair_bin()
    if ch_bin is None:
        return ToolRunRecord(
            tool_name="CrossHair", tool_version="unavailable", case_id=case.case_id,
            status="unsupported", applicable=False, predicted_positive=False, witness=None,
            reproducer_valid=None, evidence_fields_present=(), evidence_completeness=0.0,
            runtime_s=0.0, peak_memory_kb=0.0, error_detail="crosshair binary not installed.",
        )
    if case.is_historical:
        return ToolRunRecord(
            tool_name="CrossHair", tool_version="crosshair-tool", case_id=case.case_id,
            status="unsupported", applicable=False, predicted_positive=False, witness=None,
            reproducer_valid=None, evidence_fields_present=(), evidence_completeness=0.0,
            runtime_s=0.0, peak_memory_kb=0.0, error_detail="Git historical repo investigation is outside CrossHair diffbehavior scope.",
        )
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix=f"ch_s6_{case.case_id}_") as td:
        old_dir, new_dir = Path(td, "old_pkg"), Path(td, "new_pkg")
        old_dir.mkdir()
        new_dir.mkdir()
        (old_dir / "__init__.py").write_text("", encoding="utf-8")
        (new_dir / "__init__.py").write_text("", encoding="utf-8")
        for rel, content in case.old_files.items():
            p = old_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        for rel, content in case.new_files.items():
            p = new_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        mod_stem = case.target_file.removesuffix(".py").replace("/", ".")
        env = {**os.environ, "PYTHONPATH": td}
        cmd = [
            ch_bin, "diffbehavior",
            f"old_pkg.{mod_stem}.{case.target_func}",
            f"new_pkg.{mod_stem}.{case.target_func}",
            "--exception_equivalence", "TYPE_AND_MESSAGE",
            "--per_path_timeout", "1.5",
        ]
        try:
            proc = subprocess.run(cmd, env=env, text=True, capture_output=True, timeout=8.0, check=False)
            rt = time.perf_counter() - t0
            out = (proc.stdout or "") + "\n" + (proc.stderr or "")
            if proc.returncode == 1 and ("Given:" in out or "differs" in out.lower()):
                m = re.search(r"Given:\s*(.+)", out)
                witness = {"raw": m.group(1).strip()} if m else None
                ev = ("concrete_input", "before_observation", "after_observation", "explanation")
                return ToolRunRecord(
                    tool_name="CrossHair", tool_version="crosshair-tool", case_id=case.case_id,
                    status="regression", applicable=True, predicted_positive=True, witness=witness,
                    reproducer_valid=None, evidence_fields_present=ev,
                    evidence_completeness=len(ev) / len(EVIDENCE_FIELDS),
                    runtime_s=rt, peak_memory_kb=0.0, raw_output=out[:600],
                )
            if proc.returncode == 0:
                return ToolRunRecord(
                    tool_name="CrossHair", tool_version="crosshair-tool", case_id=case.case_id,
                    status="equivalent", applicable=True, predicted_positive=False, witness=None,
                    reproducer_valid=None, evidence_fields_present=("explanation",),
                    evidence_completeness=1 / len(EVIDENCE_FIELDS),
                    runtime_s=rt, peak_memory_kb=0.0, raw_output=out[:600],
                )
            return ToolRunRecord(
                tool_name="CrossHair", tool_version="crosshair-tool", case_id=case.case_id,
                status="unsupported", applicable=True, predicted_positive=False, witness=None,
                reproducer_valid=None, evidence_fields_present=(), evidence_completeness=0.0,
                runtime_s=rt, peak_memory_kb=0.0, raw_output=out[:600],
                error_detail=f"rc={proc.returncode}",
            )
        except subprocess.TimeoutExpired:
            return ToolRunRecord(
                tool_name="CrossHair", tool_version="crosshair-tool", case_id=case.case_id,
                status="timeout", applicable=True, predicted_positive=False, witness=None,
                reproducer_valid=None, evidence_fields_present=(), evidence_completeness=0.0,
                runtime_s=time.perf_counter() - t0, peak_memory_kb=0.0, timed_out=True,
            )


def find_appmap_python() -> str | None:
    p = Path("/tmp/stage6_appmap_venv/bin/python")
    return str(p) if p.is_file() else None


def find_pynguin_bin() -> str | None:
    for c in ("/tmp/stage6_pynguin_venv/bin/pynguin", shutil.which("pynguin")):
        if c and Path(c).is_file():
            return str(c)
    return None


def _materialize_tree_from_case(case: BenchmarkCase, dest: Path, *, use_new: bool) -> None:
    if case.lab_repo_path and case.lab_base_rev and case.lab_head_rev:
        rev = case.lab_head_rev if use_new else case.lab_base_rev
        ls = subprocess.run(["git", "-C", case.lab_repo_path, "ls-tree", "-r", "--name-only", rev], text=True, capture_output=True, check=True)
        for rel in ls.stdout.splitlines():
            rel_s = rel.strip()
            if rel_s:
                content = get_file_at_revision(case.lab_repo_path, rev, rel_s)
                if content is not None:
                    p = dest / rel_s
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(content, encoding="utf-8")
        return
    files = case.new_files if use_new else case.old_files
    for rel, content in {**files, **case.test_files}.items():
        p = dest / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


def _appmap_event_signature(tree: Path) -> list[tuple[str, str, str]]:
    sigs: list[tuple[str, str, str]] = []
    for mp in sorted(tree.rglob("*.appmap.json")):
        try:
            import json
            data = json.loads(mp.read_text(encoding="utf-8"))
            for ev in data.get("events") or ():
                if ev.get("event") in ("call", "return"):
                    sigs.append((str(ev.get("defined_class") or ""), str(ev.get("method_id") or ""), str(ev.get("return_value") or ev.get("exceptions") or "")))
        except Exception:
            continue
    return sigs


def run_appmap_case(case: BenchmarkCase, appmap_py: str | None = None) -> ToolRunRecord:
    """Run AppMap Python runtime recording on test-bearing cases (`has_tests=True`)."""
    py_bin = appmap_py or find_appmap_python()
    if py_bin is None:
        return run_unavailable_comparator("AppMap", case, "AppMap Python agent not installed.")
    if not case.has_tests:
        return ToolRunRecord(
            tool_name="AppMap", tool_version="appmap-4.0.0", case_id=case.case_id,
            status="unsupported", applicable=False, predicted_positive=False, witness=None,
            reproducer_valid=None, evidence_fields_present=(), evidence_completeness=0.0,
            runtime_s=0.0, peak_memory_kb=0.0, error_detail="AppMap requires existing tests/runtime execution.",
        )
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix=f"am_s6_{case.case_id}_") as td:
        old_dir, new_dir = Path(td, "old"), Path(td, "new")
        old_dir.mkdir()
        new_dir.mkdir()
        _materialize_tree_from_case(case, old_dir, use_new=False)
        _materialize_tree_from_case(case, new_dir, use_new=True)
        for d in (old_dir, new_dir):
            src_pkg = "src" if (d / "src").is_dir() else "."
            (d / "appmap.yml").write_text(f"name: {case.case_id}\npackages:\n  - path: {src_pkg}\n", encoding="utf-8")
        try:
            env_o = {"PATH": "/usr/bin:/bin", "APPMAP": "true", "PYTHONPATH": f"{old_dir / 'src'}:{old_dir}" if (old_dir / "src").is_dir() else str(old_dir)}
            env_n = {"PATH": "/usr/bin:/bin", "APPMAP": "true", "PYTHONPATH": f"{new_dir / 'src'}:{new_dir}" if (new_dir / "src").is_dir() else str(new_dir)}
            ro = subprocess.run([py_bin, "-m", "pytest", "-q"], cwd=old_dir, env=env_o, text=True, capture_output=True, timeout=15.0, check=False)
            rn = subprocess.run([py_bin, "-m", "pytest", "-q"], cwd=new_dir, env=env_n, text=True, capture_output=True, timeout=15.0, check=False)
            rt = time.perf_counter() - t0
            sig_o, sig_n = _appmap_event_signature(old_dir), _appmap_event_signature(new_dir)
            diverged = (ro.returncode == 0 and rn.returncode != 0) or (sig_o != sig_n)
            if diverged:
                ev = ("before_observation", "after_observation", "execution_path", "explanation")
                return ToolRunRecord(
                    tool_name="AppMap", tool_version="appmap-4.0.0", case_id=case.case_id,
                    status="regression", applicable=True, predicted_positive=True, witness=None,
                    reproducer_valid=None, evidence_fields_present=ev,
                    evidence_completeness=len(ev) / len(EVIDENCE_FIELDS),
                    runtime_s=rt, peak_memory_kb=0.0, raw_output=f"rc={ro.returncode}->{rn.returncode}, events={len(sig_o)}->{len(sig_n)}",
                )
            return ToolRunRecord(
                tool_name="AppMap", tool_version="appmap-4.0.0", case_id=case.case_id,
                status="equivalent", applicable=True, predicted_positive=False, witness=None,
                reproducer_valid=None, evidence_fields_present=("execution_path", "explanation"),
                evidence_completeness=2 / len(EVIDENCE_FIELDS),
                runtime_s=rt, peak_memory_kb=0.0, raw_output=f"rc={ro.returncode}->{rn.returncode}, events={len(sig_o)}->{len(sig_n)}",
            )
        except subprocess.TimeoutExpired:
            return ToolRunRecord(
                tool_name="AppMap", tool_version="appmap-4.0.0", case_id=case.case_id,
                status="timeout", applicable=True, predicted_positive=False, witness=None,
                reproducer_valid=None, evidence_fields_present=(), evidence_completeness=0.0,
                runtime_s=time.perf_counter() - t0, peak_memory_kb=0.0, timed_out=True,
            )


def run_pynguin_case(case: BenchmarkCase, pynguin_bin: str | None = None) -> ToolRunRecord:
    """Run specialist test-generator Pynguin (0.48.0, Python 3.11) on `old` and replay on `new`."""
    pg_bin = pynguin_bin or find_pynguin_bin()
    if pg_bin is None:
        return run_unavailable_comparator("Pynguin", case, "Pynguin not installed.")
    t0 = time.perf_counter()
    py311_pytest = "/tmp/stage6_pynguin_venv/bin/pytest"
    with tempfile.TemporaryDirectory(prefix=f"pg_s6_{case.case_id}_") as td:
        old_dir, new_dir, out_tests = Path(td, "old"), Path(td, "new"), Path(td, "gen_tests")
        old_dir.mkdir()
        new_dir.mkdir()
        out_tests.mkdir()
        _materialize_tree_from_case(case, old_dir, use_new=False)
        _materialize_tree_from_case(case, new_dir, use_new=True)
        proj_old = old_dir / "src" if (old_dir / "src").is_dir() else old_dir
        proj_new = new_dir / "src" if (new_dir / "src").is_dir() else new_dir
        mod_rel = case.target_file.removeprefix("src/")
        mod_name = mod_rel.removesuffix(".py").replace("/", ".")
        env = {"PATH": "/usr/bin:/bin", "PYNGUIN_DANGER_AWARE": "1"}
        try:
            gen_proc = subprocess.run(
                [pg_bin, "--project-path", str(proj_old), "--output-path", str(out_tests), "--module-name", mod_name, "--maximum-search-time", "3"],
                env=env, text=True, capture_output=True, timeout=15.0, check=False,
            )
            gen_files = list(out_tests.glob("test_*.py"))
            if gen_proc.returncode != 0 or not gen_files:
                return ToolRunRecord(
                    tool_name="Pynguin", tool_version="pynguin-0.48.0", case_id=case.case_id,
                    status="unsupported", applicable=True, predicted_positive=False, witness=None,
                    reproducer_valid=None, evidence_fields_present=(), evidence_completeness=0.0,
                    runtime_s=time.perf_counter() - t0, peak_memory_kb=0.0,
                    error_detail=f"rc={gen_proc.returncode}", raw_output=(gen_proc.stderr or "")[:400],
                )
            ro = subprocess.run([py311_pytest, "-q", str(out_tests)], env={**env, "PYTHONPATH": str(proj_old)}, text=True, capture_output=True, timeout=10.0, check=False)
            rn = subprocess.run([py311_pytest, "-q", str(out_tests)], env={**env, "PYTHONPATH": str(proj_new)}, text=True, capture_output=True, timeout=10.0, check=False)
            rt = time.perf_counter() - t0
            if ro.returncode == 0 and rn.returncode != 0:
                ev = ("concrete_input", "before_observation", "after_observation", "reproduction_instructions")
                return ToolRunRecord(
                    tool_name="Pynguin", tool_version="pynguin-0.48.0", case_id=case.case_id,
                    status="regression", applicable=True, predicted_positive=True,
                    witness={"generated_test": gen_files[0].name}, reproducer_valid=True,
                    evidence_fields_present=ev, evidence_completeness=len(ev) / len(EVIDENCE_FIELDS),
                    runtime_s=rt, peak_memory_kb=0.0, raw_output=(rn.stdout or "")[:400],
                )
            return ToolRunRecord(
                tool_name="Pynguin", tool_version="pynguin-0.48.0", case_id=case.case_id,
                status="equivalent", applicable=True, predicted_positive=False, witness=None,
                reproducer_valid=None, evidence_fields_present=("reproduction_instructions",),
                evidence_completeness=1 / len(EVIDENCE_FIELDS),
                runtime_s=rt, peak_memory_kb=0.0, raw_output=f"old_rc={ro.returncode}, new_rc={rn.returncode}",
            )
        except subprocess.TimeoutExpired:
            return ToolRunRecord(
                tool_name="Pynguin", tool_version="pynguin-0.48.0", case_id=case.case_id,
                status="timeout", applicable=True, predicted_positive=False, witness=None,
                reproducer_valid=None, evidence_fields_present=(), evidence_completeness=0.0,
                runtime_s=time.perf_counter() - t0, peak_memory_kb=0.0, timed_out=True,
            )


def run_unavailable_comparator(tool_name: str, case: BenchmarkCase, reason: str) -> ToolRunRecord:
    """Explicitly record an unavailable/non-applicable comparator without fabricating results."""
    return ToolRunRecord(
        tool_name=tool_name, tool_version="unavailable", case_id=case.case_id,
        status="unsupported", applicable=False, predicted_positive=False, witness=None,
        reproducer_valid=None, evidence_fields_present=(), evidence_completeness=0.0,
        runtime_s=0.0, peak_memory_kb=0.0, error_detail=reason,
    )
