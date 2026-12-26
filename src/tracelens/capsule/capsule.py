"""Portable, integrity-verified Investigation Capsules."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
from typing import Any

from tracelens.contracts import CAPSULE_SCHEMA_VERSION, InvestigationResult
from tracelens.correlation.graph import redact_preserving_schema
from tracelens.security import RedactionPolicy, ResourceLimits, make_posix_rlimit_preexec, sha256_json
from tracelens.semantic.replay import replay_in_subprocess


def _tool_versions() -> dict[str, str]:
    versions: dict[str, str] = {"python": sys.version.split()[0]}
    for pkg in ("pytest", "z3", "fpdf", "hypothesis"):
        try:
            m = __import__(pkg)
            versions[pkg] = str(getattr(m, "__version__", getattr(m, "get_version_string", lambda: "installed")() if pkg == "z3" else "installed"))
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
        "evidence_graph": {
            "nodes": [n.to_dict() for n in investigation.nodes],
            "edges": [e.to_dict() for e in investigation.edges],
            "contradictions": [c.to_dict() for c in investigation.contradictions],
            "timeline": [t.to_dict() for t in investigation.timeline],
        },
        "limitations": list(investigation.limitations),
    }
    redacted_body = redact_preserving_schema(body)
    capsule_sha = sha256_json(redacted_body)
    capsule = {
        "capsule_id": f"CAP-{capsule_sha[:12]}",
        "capsule_sha256": capsule_sha,
        **redacted_body,
    }
    pathlib.Path(output_path).write_text(json.dumps(capsule, indent=2), encoding="utf-8")
    return capsule


def verify_capsule(capsule_path: str) -> dict[str, Any]:
    """Load and verify a capsule's SHA-256 integrity, schema version, and local dependencies."""
    raw = json.loads(pathlib.Path(capsule_path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Capsule must be a JSON object.")
    recorded_sha = raw.get("capsule_sha256", "")
    body = {k: v for k, v in raw.items() if k not in ("capsule_id", "capsule_sha256")}
    computed_sha = sha256_json(body)
    integrity_ok = bool(recorded_sha) and recorded_sha == computed_sha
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


def replay_capsule(
    capsule_path: str,
    authorize_exec: bool = False,
) -> dict[str, Any]:
    """Independently replay a capsule's semantic witnesses (and tests if authorized)."""
    ver = verify_capsule(capsule_path)
    if not ver["integrity_ok"]:
        raise ValueError("Capsule SHA-256 integrity verification failed (tampered or corrupt).")
    if not ver["schema_ok"]:
        raise ValueError(f"Unsupported capsule schema version: {ver['capsule'].get('capsule_schema_version')}")

    cap = ver["capsule"]
    witness_checks: list[dict[str, Any]] = []
    all_witnesses_confirmed = True

    for v in cap.get("semantic_verdicts", []):
        witness = v.get("verified_witness")
        if v.get("status") == "DIFFERENT" and isinstance(witness, dict):
            outcome = replay_in_subprocess(v["expr_old"], v["expr_new"], witness)
            confirmed = bool(outcome.diverged and outcome.error is None)
            if not confirmed:
                all_witnesses_confirmed = False
            witness_checks.append(
                {
                    "expr_old": v["expr_old"],
                    "expr_new": v["expr_new"],
                    "witness": witness,
                    "confirmed_divergent": confirmed,
                    "replay_outcome": outcome.to_dict(),
                }
            )

    synth_results: list[dict[str, Any]] = []
    repo_root = cap.get("repo_identity", {}).get("repo_root", "")
    for st in cap.get("synthesized_tests", []):
        if not authorize_exec:
            synth_results.append({"name": st.get("name"), "status": "skipped_authorization_required"})
            continue
        code = st.get("code", "")
        if not code or not repo_root or not pathlib.Path(repo_root).is_dir():
            synth_results.append({"name": st.get("name"), "status": "unavailable_repo"})
            continue
        with tempfile.TemporaryDirectory(prefix="tl_cap_test_") as tmp:
            tf = pathlib.Path(tmp) / "test_cap_synth.py"
            tf.write_text(code, encoding="utf-8")
            lim = ResourceLimits(timeout_s=10.0, max_memory_mb=512)
            env = RedactionPolicy().sanitize_env(overrides={"PYTHONPATH": f"{repo_root}:{repo_root}/src"})
            proc = subprocess.run(
                [sys.executable, "-B", "-m", "pytest", "-q", "--no-header", str(tf)],
                cwd=repo_root,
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

    return {
        "capsule_id": cap.get("capsule_id"),
        "integrity_ok": ver["integrity_ok"],
        "missing_dependencies": ver["missing_dependencies"],
        "witnesses_replayed": len(witness_checks),
        "all_witnesses_confirmed": all_witnesses_confirmed,
        "witness_checks": witness_checks,
        "synthesized_test_replays": synth_results,
        "authorization_granted": authorize_exec,
    }
