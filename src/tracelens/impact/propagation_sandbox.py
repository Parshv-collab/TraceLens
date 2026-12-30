"""Fail-closed OsSandbox caller execution helper for causal propagation (Stage 3.1)."""

from __future__ import annotations

import json
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tracelens.impact.propagation_worker import build_batch_coordinator_script
from tracelens.sandbox import OsSandbox, SandboxUnavailableError
from tracelens.security import ResourceLimits


@dataclass(frozen=True)
class CallerBatchJob:
    """Single caller invocation request queued for batched OsSandbox execution."""

    job_id: str
    caller_file: str
    caller_short: str
    trace_targets: tuple[str, ...]
    inputs: dict[str, Any]
    old_caller_file: str | None = None
    old_caller_short: str | None = None
    owner_class: str = ""
    old_owner_class: str = ""
    method_kind: str = ""
    old_method_kind: str = ""


@dataclass(frozen=True)
class BatchExecutionSummary:
    """Observed outputs plus telemetry from a batched wave run."""

    results: dict[str, dict[str, Any]]
    container_launches: int = 0
    container_recycles: int = 0


def mod_name_from_file(rel_path: str) -> str:
    """Convert a repository-relative Python path to a module import name."""
    norm = rel_path.replace("\\", "/").lstrip("./")
    if norm.startswith("src/"):
        norm = norm[4:]
    if norm.endswith("/__init__.py"):
        return norm[: -len("/__init__.py")].replace("/", ".")
    return norm[:-3].replace("/", ".") if norm.endswith(".py") else norm.replace("/", ".")


def write_snapshot_tree(snap_root: str | Path, old_tree: dict[str, str], new_tree: dict[str, str]) -> Path:
    """Write immutable `(old, new)` Python snapshot directories once under `snap_root`."""
    snap_p = Path(snap_root)
    for side, tree in (("old", old_tree), ("new", new_tree)):
        base = snap_p / side
        for rel, txt in tree.items():
            p = base / (rel[4:] if rel.startswith("src/") else rel)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(txt, encoding="utf-8")
    return snap_p


def _parse_batch_stdout(raw_stdout: str) -> tuple[dict[str, dict[str, Any]], bool]:
    parsed: dict[str, dict[str, Any]] = {}
    tainted = False
    for line in raw_stdout.splitlines():
        txt = line.strip()
        if not txt:
            continue
        try:
            obj = json.loads(txt)
        except json.JSONDecodeError:
            tainted = True
            continue
        if isinstance(obj, dict) and obj.get("job_id"):
            jid = str(obj["job_id"])
            if jid != "__init__":
                parsed[jid] = obj
            if obj.get("tainted"):
                tainted = True
    return parsed, tainted


def _run_batch_chunk(
    sb: OsSandbox, snap_dir: Path, chunk: list[CallerBatchJob], *,
    per_side_timeout_s: float, max_memory_mb: int | None, max_output_bytes: int,
) -> tuple[dict[str, dict[str, Any]], bool]:
    payload = json.dumps({
        "per_side_timeout_s": per_side_timeout_s,
        "max_memory_mb": max_memory_mb,
        "max_output_bytes": max_output_bytes,
        "jobs": [
            {
                "job_id": j.job_id,
                "mod_name": mod_name_from_file(j.caller_file),
                "old_mod_name": mod_name_from_file(j.old_caller_file or j.caller_file),
                "caller_short": j.caller_short,
                "old_caller_short": j.old_caller_short or j.caller_short,
                "owner_class": j.owner_class,
                "old_owner_class": j.old_owner_class or j.owner_class,
                "method_kind": j.method_kind,
                "old_method_kind": j.old_method_kind or j.method_kind,
                "trace_targets": list(j.trace_targets),
                "inputs": j.inputs,
            }
            for j in chunk
        ],
    })
    outer_timeout = max(8.0, min(60.0, len(chunk) * (per_side_timeout_s * 2.0 + 1.0) + 6.0))
    try:
        res = sb.run_python_script(
            build_batch_coordinator_script(), script_args=(payload,), snapshot_dir=str(snap_dir), timeout_s=outer_timeout,
        )
    except (SandboxUnavailableError, OSError, subprocess.TimeoutExpired):
        return {}, True
    parsed, tainted = _parse_batch_stdout(res.stdout)
    return parsed, tainted or (res.returncode != 0)


def execute_caller_batch_in_sandbox(
    sb: OsSandbox,
    snap_dir: str | Path,
    jobs: list[CallerBatchJob],
    *,
    limits: ResourceLimits | None = None,
    per_side_timeout_s: float = 3.0,
) -> BatchExecutionSummary:
    """Execute caller jobs inside fail-closed OsSandbox, recycling containers on any taint/crash."""
    if not jobs or not sb.is_available():
        return BatchExecutionSummary(results={})
    eff_lim = limits or sb.limits
    eff_side_to = min(float(per_side_timeout_s), float(eff_lim.timeout_s) if eff_lim.timeout_s > 0 else 3.0)
    results: dict[str, dict[str, Any]] = {}
    launches, recycles, cursor = 0, 0, 0
    snap_path = Path(snap_dir)
    while cursor < len(jobs):
        remaining = jobs[cursor:]
        launches += 1
        parsed, tainted = _run_batch_chunk(
            sb, snap_path, remaining, per_side_timeout_s=eff_side_to,
            max_memory_mb=eff_lim.max_memory_mb, max_output_bytes=eff_lim.max_output_bytes,
        )
        results.update(parsed)
        first_unseen = cursor
        while first_unseen < len(jobs) and jobs[first_unseen].job_id in parsed:
            first_unseen += 1
        if first_unseen >= len(jobs):
            break
        if first_unseen == cursor:
            bad = jobs[cursor]
            results[bad.job_id] = {"job_id": bad.job_id, "worker_error": "Batched sandbox worker terminated before job output.", "tainted": True}
            cursor += 1
        else:
            cursor = first_unseen
        if tainted and cursor < len(jobs):
            recycles += 1
    return BatchExecutionSummary(results=results, container_launches=launches, container_recycles=recycles)


def execute_caller_in_sandbox(
    sb: OsSandbox,
    old_tree: dict[str, str],
    new_tree: dict[str, str],
    caller_file: str,
    caller_short: str,
    trace_targets: list[str],
    caller_input: dict[str, Any],
) -> dict[str, Any] | None:
    """Backward-compatible single-caller wrapper delegating to isolated batch execution."""
    if not sb.is_available():
        return None
    with tempfile.TemporaryDirectory(prefix="tracelens_prop_") as snap:
        snap_p = write_snapshot_tree(snap, old_tree, new_tree)
        job = CallerBatchJob("single", caller_file, caller_short, tuple(trace_targets), caller_input)
        summary = execute_caller_batch_in_sandbox(sb, snap_p, [job])
    out = summary.results.get("single")
    if not out or out.get("worker_error"):
        return None
    return out
