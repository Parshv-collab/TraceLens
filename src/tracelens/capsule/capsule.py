"""Portable, integrity-verified Investigation Capsules."""

from __future__ import annotations

import ast
import json
import os
import pathlib
import subprocess
import sys
import tempfile
from typing import Any

from tracelens.contracts import (
    CAPSULE_SCHEMA_VERSION,
    InvestigationResult,
    ReplayOutcome,
    VerdictStatus,
    _serialize_value,
)
from tracelens.correlation.graph import redact_preserving_schema
from tracelens.path_guards import validate_no_control_chars as _validate_no_control_chars
from tracelens.path_guards import validate_no_escaping_symlinks
from tracelens.security import RedactionPolicy, ResourceLimits, make_posix_rlimit_preexec, sha256_json
from tracelens.semantic.diff_runner import compare_callables_sandboxed, infer_primary_callable_name
from tracelens.semantic.replay import replay_function_in_subprocess, replay_in_subprocess


def _validate_output_path(path: str, *, create_parents: bool = False) -> pathlib.Path:
    """Validate path against NUL/control bytes and escaping symlinks."""
    validate_no_escaping_symlinks(path, label="Output path")
    out_p = pathlib.Path(os.path.abspath(path))
    if create_parents:
        out_p.parent.mkdir(parents=True, exist_ok=True)
    return out_p


def _inspect_callable_source(src: str) -> tuple[str, str | None, bool]:
    """Classify source snippet as ('async_unsupported'|'function'|'expr', func_name, is_method)."""
    try:
        mod = ast.parse(src)
    except SyntaxError:
        return ("expr", None, False)

    for node in mod.body:
        if isinstance(node, ast.AsyncFunctionDef):
            return ("async_unsupported", node.name, False)
        if isinstance(node, ast.ClassDef):
            for sub in node.body:
                if isinstance(sub, ast.AsyncFunctionDef):
                    return ("async_unsupported", f"{node.name}.{sub.name}", True)
            for sub in node.body:
                if isinstance(sub, ast.FunctionDef):
                    return ("function", sub.name, True)
        if isinstance(node, ast.FunctionDef):
            return ("function", node.name, False)
    return ("expr", None, False)


def _tool_versions() -> dict[str, str]:
    versions: dict[str, str] = {"python": sys.version.split()[0]}
    for pkg in ("pytest", "z3", "fpdf", "hypothesis"):
        try:
            m = __import__(pkg)
            versions[pkg] = str(
                getattr(
                    m,
                    "__version__",
                    getattr(m, "get_version_string", lambda: "installed")() if pkg == "z3" else "installed",
                )
            )
        except ImportError:
            versions[pkg] = "unavailable"
    return versions


def export_capsule(
    investigation: InvestigationResult,
    output_path: str,
    base_rev: str | None = None,
    head_rev: str | None = None,
    source_diffs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Serialize an InvestigationResult into a tamper-evident portable capsule."""
    out_p = _validate_output_path(output_path, create_parents=True)
    body: dict[str, Any] = {
        "capsule_schema_version": CAPSULE_SCHEMA_VERSION,
        "investigation_id": investigation.investigation_id,
        "repo_identity": {
            "repo_root": investigation.provenance.repo_root,
            "git_revision": investigation.provenance.git_revision,
            "base_rev": base_rev,
            "head_rev": head_rev,
        },
        "tool_versions": _tool_versions(),
        "provenance": investigation.provenance.to_dict(),
        "source_diffs": source_diffs or {},
        "semantic_verdicts": [v.to_dict() for v in investigation.semantic_verdicts],
        "runtime_records": [r.to_dict() for r in investigation.runtime_records],
        "mutation_results": [m.to_dict() for m in investigation.mutation_results],
        "synthesized_tests": list(investigation.synthesized_tests),
        "history_summary": investigation.history_summary,
        "intent_assessments": list(investigation.intent_assessments),
        "propagation_reports": list(getattr(investigation, "propagation_reports", ())),
        "root_cause_groups": list(getattr(investigation, "root_cause_groups", ())),
        "evidence_graph": {
            "nodes": [n.to_dict() for n in investigation.nodes],
            "edges": [e.to_dict() for e in investigation.edges],
            "contradictions": [c.to_dict() for c in investigation.contradictions],
            "timeline": [t.to_dict() for t in investigation.timeline],
        },
        "limitations": list(investigation.limitations),
    }
    serialized_body = _serialize_value(body)
    redacted_body = redact_preserving_schema(serialized_body)
    capsule_sha = sha256_json(redacted_body)
    capsule = {
        "capsule_id": f"CAP-{capsule_sha[:12]}",
        "capsule_sha256": capsule_sha,
        **redacted_body,
    }
    out_p.write_text(json.dumps(capsule, indent=2), encoding="utf-8")
    return capsule


def verify_capsule(capsule_path: str) -> dict[str, Any]:
    """Load and verify a capsule's SHA-256 integrity, schema version, and local dependencies."""
    in_p = _validate_output_path(capsule_path, create_parents=False)
    raw = json.loads(in_p.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Capsule must be a JSON object.")
    recorded_sha = raw.get("capsule_sha256", "")
    body = {k: v for k, v in raw.items() if k not in ("capsule_id", "capsule_sha256")}
    computed_sha = sha256_json(body)
    expected_id = f"CAP-{computed_sha[:12]}"
    integrity_ok = bool(recorded_sha) and recorded_sha == computed_sha and raw.get("capsule_id") == expected_id
    schema_ok = raw.get("capsule_schema_version") == CAPSULE_SCHEMA_VERSION

    local_tools = _tool_versions()
    missing_deps = [
        k for k, v in raw.get("tool_versions", {}).items()
        if v != "unavailable" and local_tools.get(k) == "unavailable"
    ]
    return {
        "capsule_id": raw.get("capsule_id"),
        "integrity_ok": integrity_ok,
        "schema_ok": schema_ok,
        "recorded_sha256": recorded_sha,
        "computed_sha256": computed_sha,
        "missing_dependencies": missing_deps,
        "local_tools": local_tools,
        "capsule": raw,
    }


def _tier2_capsule_replay(v: dict[str, Any], expr_old: str, expr_new: str, witness: dict[str, Any]) -> tuple[bool, ReplayOutcome]:
    cands: list[str] = []
    try:
        mod = ast.parse(expr_new)
        wkeys = set(witness.keys())
        for n in mod.body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                params = {a.arg for a in (*n.args.posonlyargs, *n.args.args, *n.args.kwonlyargs)}
                if wkeys.issubset(params):
                    cands.append(n.name)
    except SyntaxError:
        pass
    if not cands and (pri := infer_primary_callable_name(expr_new)):
        cands = [pri]
    ro_old = v.get("replay_outcome") or {}
    expected_old, expected_new = ro_old.get("old_value_repr"), ro_old.get("new_value_repr")
    last_out = ReplayOutcome(inputs=dict(witness), diverged=False, error="Tier 2 callable could not be replayed.")
    for fname in reversed(cands):
        tv = compare_callables_sandboxed(expr_old, expr_new, func_name=fname, contract_inputs=[witness])
        if tv.status == VerdictStatus.DIFFERENT and tv.replay_outcome is not None:
            ro = tv.replay_outcome
            if (expected_old is None or ro.old_value_repr == expected_old) and (expected_new is None or ro.new_value_repr == expected_new):
                return True, ro
            last_out = ro
    return bool(last_out.diverged and last_out.error is None), last_out


def replay_capsule(
    capsule_path: str,
    authorize_exec: bool = False,
    repo_root: str | None = None,
) -> dict[str, Any]:
    """Independently replay a capsule's semantic witnesses (and tests if authorized)."""
    if repo_root is not None:
        _validate_no_control_chars(repo_root, "repo_root")

    ver = verify_capsule(capsule_path)
    if not ver["integrity_ok"]:
        raise ValueError("Capsule SHA-256 integrity verification failed (tampered or corrupt).")
    if not ver["schema_ok"]:
        raise ValueError(f"Unsupported capsule schema version: {ver['capsule'].get('capsule_schema_version')}")

    cap = ver["capsule"]
    effective_repo_root = repo_root if repo_root is not None else (cap.get("repo_identity", {}).get("repo_root") or "")
    if effective_repo_root:
        _validate_no_control_chars(effective_repo_root, "repo_root")

    witness_checks: list[dict[str, Any]] = []
    all_witnesses_confirmed = True

    for v in cap.get("semantic_verdicts", []):
        witness = v.get("verified_witness")
        if v.get("status") == "DIFFERENT" and isinstance(witness, dict):
            expr_old = v["expr_old"]
            expr_new = v["expr_new"]
            if v.get("analysis_tier") == "tier2_sandboxed_diff":
                confirmed, outcome = _tier2_capsule_replay(v, expr_old, expr_new, witness)
                if not confirmed:
                    all_witnesses_confirmed = False
                witness_checks.append(
                    {
                        "expr_old": expr_old,
                        "expr_new": expr_new,
                        "witness": witness,
                        "confirmed_divergent": confirmed,
                        "replay_outcome": outcome.to_dict(),
                    }
                )
                continue
            kind_old, name_old, is_meth_old = _inspect_callable_source(expr_old)
            kind_new, name_new, is_meth_new = _inspect_callable_source(expr_new)

            if kind_old == "async_unsupported" or kind_new == "async_unsupported":
                all_witnesses_confirmed = False
                async_outcome = ReplayOutcome(
                    inputs=dict(witness),
                    diverged=False,
                    error="AsyncFunctionDef replay is unsupported.",
                )
                witness_checks.append(
                    {
                        "expr_old": expr_old,
                        "expr_new": expr_new,
                        "witness": witness,
                        "confirmed_divergent": False,
                        "reason": "AsyncFunctionDef replay is unsupported.",
                        "replay_outcome": async_outcome.to_dict(),
                    }
                )
                continue

            allow_safe = bool((v.get("assumptions") or {}).get("allow_str_container"))

            def _dispatch_replay(allow_builtins: bool) -> ReplayOutcome:
                if kind_old == "function" and kind_new == "function":
                    return replay_function_in_subprocess(
                        expr_old,
                        expr_new,
                        name_old or "",
                        witness,
                        allow_safe_builtins=allow_builtins,
                        func_name_new=name_new,
                        is_method=bool(is_meth_old or is_meth_new),
                    )
                return replay_in_subprocess(
                    expr_old,
                    expr_new,
                    witness,
                    allow_safe_builtins=allow_builtins,
                )

            try:
                outcome = _dispatch_replay(allow_safe)
                if not allow_safe and any(
                    "NameError" in (msg or "")
                    for msg in (outcome.old_exception, outcome.new_exception, outcome.error)
                ):
                    outcome = _dispatch_replay(True)
            except (TypeError, ValueError, subprocess.TimeoutExpired) as exc:
                outcome = ReplayOutcome(inputs=dict(witness), diverged=False, error=str(exc))

            confirmed = bool(outcome.diverged and outcome.error is None)
            if not confirmed:
                all_witnesses_confirmed = False
            witness_checks.append(
                {
                    "expr_old": expr_old,
                    "expr_new": expr_new,
                    "witness": witness,
                    "confirmed_divergent": confirmed,
                    "replay_outcome": outcome.to_dict(),
                }
            )

    synth_results: list[dict[str, Any]] = []
    for st in cap.get("synthesized_tests", []):
        if not authorize_exec:
            synth_results.append({"name": st.get("name"), "status": "skipped_authorization_required"})
            continue
        code = st.get("code", "")
        if not code or not effective_repo_root or not pathlib.Path(effective_repo_root).is_dir():
            synth_results.append({"name": st.get("name"), "status": "unavailable_repo"})
            continue
        with tempfile.TemporaryDirectory(prefix="tl_cap_test_") as tmp:
            tf = pathlib.Path(tmp) / "test_cap_synth.py"
            tf.write_text(code, encoding="utf-8")
            lim = ResourceLimits(timeout_s=10.0, max_memory_mb=512)
            env = RedactionPolicy().sanitize_env(
                overrides={"PYTHONPATH": f"{effective_repo_root}:{effective_repo_root}/src"}
            )
            from tracelens._frozen import python_module_cmd
            try:
                proc = subprocess.run(
                    python_module_cmd("pytest", "-q", "--no-header", str(tf)),
                    cwd=effective_repo_root,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=lim.timeout_s,
                    stdin=subprocess.DEVNULL,
                    preexec_fn=make_posix_rlimit_preexec(lim),
                    check=False,
                )
                synth_results.append(
                    {
                        "name": st.get("name"),
                        "status": "passed" if proc.returncode == 0 else "failed",
                        "returncode": proc.returncode,
                    }
                )
            except subprocess.TimeoutExpired:
                synth_results.append(
                    {
                        "name": st.get("name"),
                        "status": "timeout",
                        "returncode": None,
                    }
                )

    return {
        "capsule_id": cap.get("capsule_id"),
        "integrity_ok": ver["integrity_ok"],
        "missing_dependencies": ver["missing_dependencies"],
        "witnesses_replayed": len(witness_checks),
        "all_witnesses_confirmed": all_witnesses_confirmed,
        "witness_checks": witness_checks,
        "synthesized_test_replays": synth_results,
        "root_cause_groups_count": len(cap.get("root_cause_groups") or ()),
        "authorization_granted": authorize_exec,
    }
