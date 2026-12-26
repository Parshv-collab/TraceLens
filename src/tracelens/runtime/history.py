"""Append-only execution history persistence under <project>/.tracelens/runs."""

from __future__ import annotations

import dataclasses
import json
import os
import pathlib
from typing import Any

from tracelens.contracts import (
    SCHEMA_VERSION,
    ExecutionRecord,
    ProvenanceManifest,
    SourceChangeSet,
)
from tracelens.security import safe_resolve_under, sha256_json


def _provenance_from_dict(raw: Any) -> ProvenanceManifest | None:
    if not isinstance(raw, dict):
        return None
    required = (
        "schema_version",
        "platform_version",
        "timestamp_utc",
        "python_version",
        "platform",
        "repo_root",
        "git_revision",
        "config_sha256",
        "input_sha256",
    )
    if not all(k in raw for k in required):
        return None
    return ProvenanceManifest(
        schema_version=str(raw["schema_version"]),
        platform_version=str(raw["platform_version"]),
        timestamp_utc=str(raw["timestamp_utc"]),
        python_version=str(raw["python_version"]),
        platform=str(raw["platform"]),
        repo_root=str(raw["repo_root"]),
        git_revision=raw.get("git_revision"),
        config_sha256=str(raw["config_sha256"]),
        input_sha256=str(raw["input_sha256"]),
    )


def execution_record_from_dict(rt: dict[str, Any]) -> ExecutionRecord:
    """Reconstruct an ExecutionRecord cleanly from either v1 or v2 JSON runtime dicts."""
    if not isinstance(rt, dict):
        raise ValueError("Runtime payload must be a dict")

    funcs_raw = rt.get("functions_executed") or []
    functions_executed = tuple(
        (str(item[0]), str(item[1]))
        for item in funcs_raw
        if isinstance(item, (list, tuple)) and len(item) == 2
    )
    edges_raw = rt.get("call_edges") or []
    call_edges = tuple(
        ((str(e[0][0]), str(e[0][1])), (str(e[1][0]), str(e[1][1])))
        for e in edges_raw
        if isinstance(e, (list, tuple))
        and len(e) == 2
        and isinstance(e[0], (list, tuple))
        and isinstance(e[1], (list, tuple))
        and len(e[0]) == 2
        and len(e[1]) == 2
    )
    var_snapshots = tuple(
        item for item in (rt.get("var_snapshots") or ()) if isinstance(item, dict)
    )
    exceptions = tuple(
        item for item in (rt.get("exceptions") or ()) if isinstance(item, dict)
    )
    missing_reasons = tuple(
        str(r) for r in (rt.get("missing_event_reasons") or ())
    )
    state_transitions = tuple(
        item for item in (rt.get("state_transitions") or ()) if isinstance(item, dict)
    )
    raw_types = rt.get("type_observations")
    type_observations: dict[str, list[str]] = {}
    if isinstance(raw_types, dict):
        for k, v in raw_types.items():
            if isinstance(v, (list, tuple)):
                type_observations[str(k)] = [str(x) for x in v]

    dur_raw = rt.get("duration_ms")
    duration_ms = float(dur_raw) if isinstance(dur_raw, (int, float)) else None
    mem_raw = rt.get("peak_memory_kb")
    peak_memory_kb = int(mem_raw) if isinstance(mem_raw, (int, float)) else None
    threads_raw = rt.get("threads_observed", 1)
    threads_observed = int(threads_raw) if isinstance(threads_raw, (int, float)) else 1

    return ExecutionRecord(
        run_id=str(rt.get("run_id", "pending")),
        timestamp_utc=str(rt.get("timestamp_utc", "")),
        entry=str(rt.get("entry", "")),
        mode=str(rt.get("mode", "non_interactive")),
        fingerprint=str(rt.get("fingerprint", "")),
        exit_status=int(rt.get("exit_status", -1)),
        complete=bool(rt.get("complete", False)),
        truncated=bool(rt.get("truncated", False)),
        timed_out=bool(rt.get("timed_out", False)),
        interrupted=bool(rt.get("interrupted", False)),
        stdout_sha256=rt.get("stdout_sha256"),
        stderr_sha256=rt.get("stderr_sha256"),
        inputs=dict(rt.get("inputs") or {}),
        functions_executed=functions_executed,
        call_edges=call_edges,
        var_snapshots=var_snapshots,
        exceptions=exceptions,
        provenance=_provenance_from_dict(rt.get("provenance")),
        corrupt=bool(rt.get("corrupt", False)),
        schema_version=str(rt.get("schema_version", SCHEMA_VERSION)),
        duration_ms=duration_ms,
        peak_memory_kb=peak_memory_kb,
        threads_observed=threads_observed,
        missing_event_reasons=missing_reasons,
        state_transitions=state_transitions,
        type_observations=type_observations,
    )


def _normalize_runtime_dict(rt: dict[str, Any]) -> dict[str, Any]:
    """Ensure v1 runtime dicts expose safe defaults for additive v2 fields in-memory."""
    out = dict(rt)
    out.setdefault("duration_ms", None)
    out.setdefault("peak_memory_kb", None)
    out.setdefault("threads_observed", 1)
    out.setdefault("missing_event_reasons", [])
    out.setdefault("state_transitions", [])
    out.setdefault("type_observations", {})
    out.setdefault("schema_version", SCHEMA_VERSION)
    return out


def _load_one(run_path: pathlib.Path) -> dict[str, Any]:
    try:
        data = json.loads(run_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("runtime"), dict):
            normalized = dict(data)
            normalized["runtime"] = _normalize_runtime_dict(data["runtime"])
            normalized.setdefault("id", run_path.stem)
            normalized.setdefault("timestamp", normalized["runtime"].get("timestamp_utc", ""))
            return normalized
    except (ValueError, OSError):
        pass
    return {"id": run_path.stem, "timestamp": "", "corrupt": True, "runtime": {"complete": False}}


def save_run(
    project_dir: str,
    structure: SourceChangeSet,
    record: ExecutionRecord,
) -> dict[str, Any]:
    """Persist an immutable execution record without overwriting prior runs."""
    if "\x00" in project_dir:
        raise ValueError("Path contains NUL byte")
    root = os.path.realpath(project_dir)
    run_dir = pathlib.Path(safe_resolve_under(root, ".tracelens/runs"))
    run_dir.mkdir(parents=True, exist_ok=True)
    existing = [int(p.stem[4:]) for p in run_dir.glob("run-*.json") if p.stem[4:].isdigit()]
    run_id = f"run-{max(existing or [0]) + 1:04d}"

    updated_record = dataclasses.replace(record, run_id=run_id)
    payload: dict[str, Any] = {
        "id": run_id,
        "timestamp": updated_record.timestamp_utc,
        "fingerprint": structure.fingerprint,
        "structure": structure.to_dict(),
        "runtime": updated_record.to_dict(),
    }
    payload["record_sha256"] = sha256_json(payload)

    target_file = safe_resolve_under(str(run_dir), f"{run_id}.json")
    with open(target_file, "x", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    return payload


def load_runs(project_dir: str) -> list[dict[str, Any]]:
    """Load all recorded runs in chronological order."""
    if "\x00" in project_dir:
        raise ValueError("Path contains NUL byte")
    root = os.path.realpath(project_dir)
    runs_path = pathlib.Path(safe_resolve_under(root, ".tracelens/runs"))
    if not runs_path.is_dir():
        return []

    def _sort_key(p: pathlib.Path) -> tuple[int, str]:
        stem = p.stem
        if stem.startswith("run-") and stem[4:].isdigit():
            return (int(stem[4:]), p.name)
        return (0, p.name)

    return [_load_one(p) for p in sorted(runs_path.glob("run-*.json"), key=_sort_key)]
