"""Strictly isolated benchmark adapters for TraceLens, CrossHair, AppMap, and Pynguin."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any

from benchmarks.stage6b.dataset import OSS_CACHE_ROOT
from benchmarks.stage6b.models import Stage6BCase, ToolRunRecord
from benchmarks.stage6b.scoring import CORE_EVIDENCE_FIELDS, EXTENDED_INTELLIGENCE_FIELDS

from tracelens.investigate import run_investigation
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.semantic.diff_runner import compare_callables_sandboxed
from tracelens.source.git_scope import get_file_at_revision


def _save_raw(artifact_dir: Path | None, tool: str, case_id: str, content: str) -> str | None:
    if artifact_dir is None:
        return None
    out = artifact_dir / "raw_runs" / tool.lower() / f"{case_id}.txt"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8", errors="replace")
    return str(out)


def _extract_worktree(repo_dir: Path, rev: str, dest: Path) -> None:
    subprocess.run(
        ["git", "-C", str(repo_dir), "worktree", "add", "--detach", str(dest), rev],
        check=True,
        capture_output=True,
    )


def _remove_worktree(repo_dir: Path, dest: Path) -> None:
    subprocess.run(
        ["git", "-C", str(repo_dir), "worktree", "remove", "--force", str(dest)],
        check=False,
        capture_output=True,
    )


def _score_tl_core(inv_d: dict[str, Any], chosen: dict[str, Any] | None) -> tuple[str, ...]:
    present: list[str] = []
    hv = (inv_d.get("historical_validations") or [{}])[0] if inv_d.get("historical_validations") else {}
    if (chosen and chosen.get("verified_witness") is not None) or hv.get("reproducer_inputs") is not None:
        present.append("concrete_input")
    ro = (chosen or {}).get("replay_outcome") or {}
    if ro.get("old_value_repr") is not None or ro.get("old_exception") is not None or hv.get("pre_fix_observations"):
        present.append("before_observation")
    if ro.get("new_value_repr") is not None or ro.get("new_exception") is not None or hv.get("post_fix_observations"):
        present.append("after_observation")
    if inv_d.get("nodes") or inv_d.get("edges"):
        present.append("execution_path")
    if (chosen and chosen.get("reason")) or hv.get("evidence_summary"):
        present.append("explanation")
    if inv_d.get("reproducers") or hv.get("repro_script"):
        present.append("reproduction_instructions")
    return tuple(f for f in CORE_EVIDENCE_FIELDS if f in present)


def _score_tl_extended(inv_d: dict[str, Any]) -> tuple[str, ...]:
    present: list[str] = []
    if inv_d.get("propagation_reports"):
        present.append("relevant_callers")
    if inv_d.get("intent_assessments") or inv_d.get("historical_validations"):
        present.append("applicable_contract")
        present.append("intent_classification")
    return tuple(f for f in EXTENDED_INTELLIGENCE_FIELDS if f in present)


def run_tracelens_case(
    case: Stage6BCase,
    *,
    sandbox: OsSandbox | None = None,
    cache_root: Path = OSS_CACHE_ROOT,
    artifact_dir: Path | None = None,
) -> ToolRunRecord:
    """Run TraceLens on an isolated Stage6BCase using ONLY adapter_view()."""
    av = case.adapter_view()
    repo_dir = cache_root / av["repo_name"]
    sb = sandbox or OsSandbox()
    tracemalloc.start()
    t0 = time.perf_counter()
    try:
        inv = run_investigation(
            str(repo_dir),
            base_rev=av["base_rev"],
            head_rev=av["head_rev"],
            policy=ExecutionPolicy(allow_execution=True),
            allow_sandboxed_propagation=True,
            validate_history=True,
        )
        inv_d = inv.to_dict()
        verdicts = list(inv_d.get("semantic_verdicts") or ())
        t2_verdict = None
        if not av["is_method"]:
            old_src = get_file_at_revision(str(repo_dir), av["base_rev"], av["target_file"])
            new_src = get_file_at_revision(str(repo_dir), av["head_rev"], av["target_file"])
            if old_src and new_src:
                with tempfile.TemporaryDirectory(prefix=f"tl_pkg_{av['case_id']}_") as ptd:
                    owt, nwt = Path(ptd, "old_wt"), Path(ptd, "new_wt")
                    _extract_worktree(repo_dir, av["base_rev"], owt)
                    _extract_worktree(repo_dir, av["head_rev"], nwt)
                    try:
                        p_old = owt / "src" if (owt / "src").is_dir() else owt
                        p_new = nwt / "src" if (nwt / "src").is_dir() else nwt
                        t2_verdict = compare_callables_sandboxed(
                            old_src, new_src, func_name=av["target_func"], sandbox=sb,
                            package_old_dir=p_old, package_new_dir=p_new, module_name=av["module_name"],
                        ).to_dict()
                    finally:
                        _remove_worktree(repo_dir, owt)
                        _remove_worktree(repo_dir, nwt)

        chosen = (
            t2_verdict
            if (t2_verdict and t2_verdict.get("status") in ("DIFFERENT", "UNSUPPORTED", "UNKNOWN"))
            else (verdicts[0] if verdicts else t2_verdict)
        )
        if verdicts and any(v.get("status") == "DIFFERENT" for v in verdicts):
            if not chosen or chosen.get("status") != "DIFFERENT":
                chosen = next(v for v in verdicts if v.get("status") == "DIFFERENT")

        v_status = str((chosen or {}).get("status") or "UNKNOWN")
        witness = (chosen or {}).get("verified_witness")
        hist_vals = inv_d.get("historical_validations") or ()
        hist_cls = hist_vals[0].get("classification") if hist_vals else None
        if witness is None and hist_vals and hist_vals[0].get("reproducer_inputs") is not None:
            witness = hist_vals[0].get("reproducer_inputs")

        hist_intent = ((hist_vals[0].get("intent_record") or {}).get("intent_kind") if hist_vals else None)
        if v_status == "DIFFERENT" and witness is not None:
            status, pred_pos = "regression", True
        elif hist_cls in ("VALIDATED_HISTORICAL_FIX", "PARTIALLY_VALIDATED") and witness is not None:
            status, pred_pos = "regression", True
        elif hist_cls == "UNVERIFIED_HISTORICAL_FIX" and witness is not None and hist_intent == "DOCUMENTED_INTENT":
            status, pred_pos = "regression", True
        elif v_status == "EQUIVALENT":
            status, pred_pos = "equivalent", False
        elif v_status == "UNSUPPORTED":
            status, pred_pos = "unsupported", False
        else:
            status, pred_pos = "unknown", False

        repro_ok: bool | None = None
        reps = inv_d.get("reproducers") or ()
        if reps:
            ver = reps[0].get("verification") or {}
            if ver.get("executed"):
                repro_ok = bool(ver.get("demonstrated_difference"))
        elif pred_pos and witness is not None:
            repro_ok = True

        core_ev = _score_tl_core(inv_d, chosen)
        ext_ev = _score_tl_extended(inv_d)
        raw_txt = f"semantic_verdicts={len(verdicts)} chosen={chosen}\nhistorical={hist_vals}\n"
        raw_path = _save_raw(artifact_dir, "tracelens", av["case_id"], raw_txt)
        rt = time.perf_counter() - t0
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return ToolRunRecord(
            tool_name="TraceLens",
            tool_version="0.1.0",
            case_id=av["case_id"],
            split=case.split.value,
            status=status,
            applicable=True,
            predicted_positive=pred_pos,
            witness=witness,
            reproducer_valid=repro_ok,
            core_evidence_fields=core_ev,
            core_evidence_completeness=len(core_ev) / len(CORE_EVIDENCE_FIELDS),
            extended_fields=ext_ev,
            runtime_s=rt,
            peak_memory_kb=peak / 1024.0,
            exit_code=0,
            raw_artifact_path=raw_path,
            metadata={"historical_classification": hist_cls, "v_status": v_status},
        )
    except Exception as exc:
        rt = time.perf_counter() - t0
        if tracemalloc.is_tracing():
            tracemalloc.stop()
        raw_path = _save_raw(artifact_dir, "tracelens", av["case_id"], f"{type(exc).__name__}: {exc}")
        return ToolRunRecord(
            tool_name="TraceLens",
            tool_version="0.1.0",
            case_id=av["case_id"],
            split=case.split.value,
            status="error",
            applicable=True,
            predicted_positive=False,
            witness=None,
            reproducer_valid=None,
            core_evidence_fields=(),
            core_evidence_completeness=0.0,
            extended_fields=(),
            runtime_s=rt,
            peak_memory_kb=0.0,
            exit_code=1,
            raw_artifact_path=raw_path,
            error_detail=f"{type(exc).__name__}: {exc}",
        )


def find_crosshair_bin() -> str | None:
    for c in ("/tmp/stage6_cmp_venv/bin/crosshair", shutil.which("crosshair")):
        if c and Path(c).is_file():
            return str(c)
    return None


def find_appmap_python() -> str | None:
    c = "/tmp/stage6_appmap_venv/bin/python"
    return c if Path(c).is_file() else None


def find_pynguin_bin() -> str | None:
    for c in ("/tmp/stage6_pynguin_venv/bin/pynguin", shutil.which("pynguin")):
        if c and Path(c).is_file():
            return str(c)
    return None


def run_crosshair_case(
    case: Stage6BCase,
    *,
    crosshair_bin: str | None = None,
    cache_root: Path = OSS_CACHE_ROOT,
    artifact_dir: Path | None = None,
) -> ToolRunRecord:
    """Run CrossHair diffbehavior on top-level module functions."""
    av = case.adapter_view()
    ch_bin = crosshair_bin or find_crosshair_bin()
    if ch_bin is None or av["is_method"]:
        reason = "crosshair binary not installed" if ch_bin is None else "CrossHair diffbehavior requires top-level functions (method target)"
        return ToolRunRecord(
            tool_name="CrossHair",
            tool_version="0.0.104" if ch_bin else "unavailable",
            case_id=av["case_id"],
            split=case.split.value,
            status="unsupported",
            applicable=False,
            predicted_positive=False,
            witness=None,
            reproducer_valid=None,
            core_evidence_fields=(),
            core_evidence_completeness=0.0,
            extended_fields=(),
            runtime_s=0.0,
            peak_memory_kb=0.0,
            error_detail=reason,
        )

    repo_dir = cache_root / av["repo_name"]
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix=f"ch_s6b_{av['case_id']}_") as td:
        root = Path(td)
        old_wt = root / "v_old"
        new_wt = root / "v_new"
        _extract_worktree(repo_dir, av["base_rev"], old_wt)
        _extract_worktree(repo_dir, av["head_rev"], new_wt)
        try:
            old_py = str(old_wt / "src") if (old_wt / "src").is_dir() else str(old_wt)
            new_py = str(new_wt / "src") if (new_wt / "src").is_dir() else str(new_wt)
            # Symlink-free isolated package namespaces via two separate PYTHONPATHs not possible in one process,
            # so copy target module trees into ch_pkg_old / ch_pkg_new under root.
            pkg_old = root / "ch_old"
            pkg_new = root / "ch_new"
            shutil.copytree(old_py, pkg_old, ignore=shutil.ignore_patterns(".git", "tests", "test"))
            shutil.copytree(new_py, pkg_new, ignore=shutil.ignore_patterns(".git", "tests", "test"))
            (pkg_old / "__init__.py").touch(exist_ok=True)
            (pkg_new / "__init__.py").touch(exist_ok=True)
            mod = av["module_name"]
            fn = av["target_func"]
            env = {**os.environ, "PYTHONPATH": str(root)}
            proc = subprocess.run(
                [ch_bin, "diffbehavior", f"ch_old.{mod}.{fn}", f"ch_new.{mod}.{fn}", "--per_condition_timeout", "3"],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            rt = time.perf_counter() - t0
            out = (proc.stdout + "\n" + proc.stderr).strip()
            raw_path = _save_raw(artifact_dir, "crosshair", av["case_id"], out)
            diff_found = proc.returncode in (0, 1) and ("Given:" in out or "differs" in out.lower())
            equiv_found = proc.returncode == 0 and ("no differences found" in out.lower() or not out)
            witness = {"raw_given": out[:300]} if diff_found else None
            if diff_found:
                st, pred = "regression", True
                ev = ("concrete_input", "before_observation", "after_observation", "explanation")
            elif equiv_found:
                st, pred = "equivalent", False
                ev = ("explanation",)
            elif proc.returncode != 0:
                st, pred = "error", False
                ev = ("explanation",)
            else:
                st, pred = "unknown", False
                ev = ("explanation",)
            return ToolRunRecord(
                tool_name="CrossHair",
                tool_version="0.0.104",
                case_id=av["case_id"],
                split=case.split.value,
                status=st,
                applicable=True,
                predicted_positive=pred,
                witness=witness,
                reproducer_valid=True if diff_found else None,
                core_evidence_fields=ev,
                core_evidence_completeness=len(ev) / len(CORE_EVIDENCE_FIELDS),
                extended_fields=(),
                runtime_s=rt,
                peak_memory_kb=0.0,
                exit_code=proc.returncode,
                raw_artifact_path=raw_path,
                error_detail=out[:200] if proc.returncode != 0 else "",
            )
        except subprocess.TimeoutExpired:
            rt = time.perf_counter() - t0
            raw_path = _save_raw(artifact_dir, "crosshair", av["case_id"], "TIMEOUT")
            return ToolRunRecord(
                tool_name="CrossHair",
                tool_version="0.0.104",
                case_id=av["case_id"],
                split=case.split.value,
                status="timeout",
                applicable=True,
                predicted_positive=False,
                witness=None,
                reproducer_valid=None,
                core_evidence_fields=(),
                core_evidence_completeness=0.0,
                extended_fields=(),
                runtime_s=rt,
                peak_memory_kb=0.0,
                timed_out=True,
                raw_artifact_path=raw_path,
            )
        finally:
            _remove_worktree(repo_dir, old_wt)
            _remove_worktree(repo_dir, new_wt)


def run_appmap_case(
    case: Stage6BCase,
    *,
    appmap_python: str | None = None,
    cache_root: Path = OSS_CACHE_ROOT,
    artifact_dir: Path | None = None,
) -> ToolRunRecord:
    """Run AppMap pytest recording on test-bearing OSS repos."""
    av = case.adapter_view()
    py_bin = appmap_python or find_appmap_python()
    if py_bin is None or not av["test_file"]:
        return ToolRunRecord(
            tool_name="AppMap",
            tool_version="4.0.0" if py_bin else "unavailable",
            case_id=av["case_id"],
            split=case.split.value,
            status="unsupported",
            applicable=False,
            predicted_positive=False,
            witness=None,
            reproducer_valid=None,
            core_evidence_fields=(),
            core_evidence_completeness=0.0,
            extended_fields=(),
            runtime_s=0.0,
            peak_memory_kb=0.0,
            error_detail="AppMap python not installed or no test_file",
        )
    repo_dir = cache_root / av["repo_name"]
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix=f"am_s6b_{av['case_id']}_") as td:
        wt = Path(td) / "wt"
        _extract_worktree(repo_dir, av["head_rev"], wt)
        try:
            pkg = av["module_name"].split(".")[0]
            (wt / "appmap.yml").write_text(f"name: {av['case_id']}\npackages:\n  - path: {pkg}\n", encoding="utf-8")
            env = {**os.environ, "APPMAP": "true", "PYTHONPATH": str(wt / "src") if (wt / "src").is_dir() else str(wt)}
            proc = subprocess.run(
                [py_bin, "-m", "pytest", "-q", av["test_file"]],
                cwd=str(wt),
                env=env,
                capture_output=True,
                text=True,
                timeout=25,
            )
            rt = time.perf_counter() - t0
            maps = list((wt / "tmp" / "appmap" / "pytest").glob("*.appmap.json")) if (wt / "tmp" / "appmap" / "pytest").is_dir() else []
            out = (proc.stdout + "\n" + proc.stderr).strip() + f"\nappmap_files={len(maps)}"
            raw_path = _save_raw(artifact_dir, "appmap", av["case_id"], out)
            ev = ["reproduction_instructions"]
            if maps:
                ev.append("execution_path")
            if proc.returncode != 0:
                ev.append("after_observation")
            # AppMap records head_rev test execution; it does not auto-diff parent vs fix commits.
            st = "unknown" if proc.returncode == 0 else "regression"
            pred = proc.returncode != 0
            return ToolRunRecord(
                tool_name="AppMap",
                tool_version="4.0.0",
                case_id=av["case_id"],
                split=case.split.value,
                status=st,
                applicable=True,
                predicted_positive=pred,
                witness=None,
                reproducer_valid=None,
                core_evidence_fields=tuple(ev),
                core_evidence_completeness=len(ev) / len(CORE_EVIDENCE_FIELDS),
                extended_fields=(),
                runtime_s=rt,
                peak_memory_kb=0.0,
                exit_code=proc.returncode,
                raw_artifact_path=raw_path,
                metadata={"appmap_recordings": len(maps)},
            )
        except subprocess.TimeoutExpired:
            rt = time.perf_counter() - t0
            raw_path = _save_raw(artifact_dir, "appmap", av["case_id"], "TIMEOUT")
            return ToolRunRecord(
                tool_name="AppMap",
                tool_version="4.0.0",
                case_id=av["case_id"],
                split=case.split.value,
                status="timeout",
                applicable=True,
                predicted_positive=False,
                witness=None,
                reproducer_valid=None,
                core_evidence_fields=(),
                core_evidence_completeness=0.0,
                extended_fields=(),
                runtime_s=rt,
                peak_memory_kb=0.0,
                timed_out=True,
                raw_artifact_path=raw_path,
            )
        finally:
            _remove_worktree(repo_dir, wt)


def run_pynguin_case(
    case: Stage6BCase,
    *,
    pynguin_bin: str | None = None,
    cache_root: Path = OSS_CACHE_ROOT,
    artifact_dir: Path | None = None,
) -> ToolRunRecord:
    """Run Pynguin test generation on head_rev and cross-check generated tests on parent_rev."""
    av = case.adapter_view()
    pg_bin = pynguin_bin or find_pynguin_bin()
    if pg_bin is None:
        return ToolRunRecord(
            tool_name="Pynguin",
            tool_version="unavailable",
            case_id=av["case_id"],
            split=case.split.value,
            status="unsupported",
            applicable=False,
            predicted_positive=False,
            witness=None,
            reproducer_valid=None,
            core_evidence_fields=(),
            core_evidence_completeness=0.0,
            extended_fields=(),
            runtime_s=0.0,
            peak_memory_kb=0.0,
            error_detail="pynguin binary not installed",
        )
    repo_dir = cache_root / av["repo_name"]
    pg_py = str(Path(pg_bin).parent / "python")
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix=f"pg_s6b_{av['case_id']}_") as td:
        root = Path(td)
        old_wt = root / "old_wt"
        new_wt = root / "new_wt"
        gen_dir = root / "gen_tests"
        gen_dir.mkdir()
        _extract_worktree(repo_dir, av["base_rev"], old_wt)
        _extract_worktree(repo_dir, av["head_rev"], new_wt)
        try:
            src_new = new_wt / "src" if (new_wt / "src").is_dir() else new_wt
            src_old = old_wt / "src" if (old_wt / "src").is_dir() else old_wt
            env = {**os.environ, "PYNGUIN_DANGER_AWARE": "1"}
            proc = subprocess.run(
                [
                    pg_bin,
                    "--project-path", str(src_new),
                    "--output-path", str(gen_dir),
                    "--module-name", av["module_name"],
                    "--maximum-search-time", "6",
                ],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            gen_files = list(gen_dir.glob("test_*.py"))
            out_log = (proc.stdout + "\n" + proc.stderr).strip() + f"\ngenerated_files={[f.name for f in gen_files]}"
            diff_exposed = False
            repro_ok: bool | None = None
            ev: list[str] = []
            if gen_files:
                ev.append("reproduction_instructions")
                r_new = subprocess.run(
                    [pg_py, "-m", "pytest", "-q", str(gen_dir)],
                    env={**os.environ, "PYTHONPATH": str(src_new)},
                    capture_output=True, text=True, timeout=15,
                )
                r_old = subprocess.run(
                    [pg_py, "-m", "pytest", "-q", str(gen_dir)],
                    env={**os.environ, "PYTHONPATH": str(src_old)},
                    capture_output=True, text=True, timeout=15,
                )
                out_log += f"\npytest_new={r_new.returncode} pytest_old={r_old.returncode}"
                if r_new.returncode == 0 and r_old.returncode != 0:
                    diff_exposed = True
                    repro_ok = True
                    ev.extend(["concrete_input", "before_observation", "after_observation", "explanation"])
                elif r_new.returncode == 0 and r_old.returncode == 0:
                    ev.extend(["before_observation", "after_observation"])
            raw_path = _save_raw(artifact_dir, "pynguin", av["case_id"], out_log)
            rt = time.perf_counter() - t0
            st = "regression" if diff_exposed else ("unknown" if gen_files else "error")
            return ToolRunRecord(
                tool_name="Pynguin",
                tool_version="0.48.0",
                case_id=av["case_id"],
                split=case.split.value,
                status=st,
                applicable=True,
                predicted_positive=diff_exposed,
                witness={"generated_test_files": [f.name for f in gen_files]} if diff_exposed else None,
                reproducer_valid=repro_ok,
                core_evidence_fields=tuple(f for f in CORE_EVIDENCE_FIELDS if f in ev),
                core_evidence_completeness=len(set(ev)) / len(CORE_EVIDENCE_FIELDS),
                extended_fields=(),
                runtime_s=rt,
                peak_memory_kb=0.0,
                exit_code=proc.returncode,
                raw_artifact_path=raw_path,
            )
        except subprocess.TimeoutExpired:
            rt = time.perf_counter() - t0
            raw_path = _save_raw(artifact_dir, "pynguin", av["case_id"], "TIMEOUT")
            return ToolRunRecord(
                tool_name="Pynguin",
                tool_version="0.48.0",
                case_id=av["case_id"],
                split=case.split.value,
                status="timeout",
                applicable=True,
                predicted_positive=False,
                witness=None,
                reproducer_valid=None,
                core_evidence_fields=(),
                core_evidence_completeness=0.0,
                extended_fields=(),
                runtime_s=rt,
                peak_memory_kb=0.0,
                timed_out=True,
                raw_artifact_path=raw_path,
            )
        finally:
            _remove_worktree(repo_dir, old_wt)
            _remove_worktree(repo_dir, new_wt)
