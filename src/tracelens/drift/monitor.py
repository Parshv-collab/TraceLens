"""Behavioural Drift Monitoring (C2) — baseline capture, integrity verification, and drift detection."""

from __future__ import annotations

import datetime
import hmac
import json
import os
import pathlib
import re
import statistics
import tempfile
from typing import Any, Sequence

from tracelens.contracts import (
    SCHEMA_VERSION,
    DriftAlert,
    DriftReport,
    ExecutionRecord,
    _serialize_value,
)
from tracelens.correlation.graph import redact_preserving_schema
from tracelens.runtime.domain_miner import mine_domain_assumptions
from tracelens.runtime.history import load_runs
from tracelens.security import RedactionPolicy, safe_resolve_under, sha256_json

_LABEL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _validate_project_dir(project_dir: str) -> str:
    if not isinstance(project_dir, str) or not project_dir.strip():
        raise ValueError("Invalid project_dir: must be a non-empty string.")
    if "\x00" in project_dir or any(ord(ch) < 32 or ord(ch) == 127 for ch in project_dir):
        raise ValueError("Invalid project_dir: contains NUL or control characters.")
    return os.path.realpath(project_dir)


def _validate_label(label: str) -> str:
    if not isinstance(label, str) or not label:
        raise ValueError(f"Invalid baseline label: {label!r}")
    if "\x00" in label or any(ord(ch) < 32 or ord(ch) == 127 for ch in label):
        raise ValueError(f"Invalid baseline label: {label!r}")
    if not _LABEL_RE.fullmatch(label):
        raise ValueError(
            f"Invalid baseline label {label!r}: only alphanumeric characters, '_', and '-' are allowed."
        )
    return label


def _resolve_baseline_path(project_dir: str, label: str) -> pathlib.Path:
    root = _validate_project_dir(project_dir)
    clean_label = _validate_label(label)
    resolved = safe_resolve_under(root, f".tracelens/baselines/{clean_label}.json")
    return pathlib.Path(resolved)


def _normalize_run_entry(item: dict[str, Any] | ExecutionRecord) -> dict[str, Any]:
    if isinstance(item, ExecutionRecord):
        rt = item.to_dict()
        return {
            "id": item.run_id,
            "corrupt": bool(item.corrupt),
            "runtime": rt,
        }
    if isinstance(item, dict):
        if isinstance(item.get("runtime"), dict):
            rt = dict(item["runtime"])
            corrupt = bool(item.get("corrupt") or rt.get("corrupt"))
            return {
                "id": str(item.get("id") or rt.get("run_id") or "unknown"),
                "corrupt": corrupt,
                "runtime": rt,
            }
        # Support flat ExecutionRecord.to_dict()-shaped dicts passed directly in tests/callers.
        looks_like_runtime = any(
            k in item
            for k in (
                "complete",
                "run_id",
                "functions_executed",
                "duration_ms",
                "peak_memory_kb",
                "exceptions",
                "type_observations",
                "state_transitions",
            )
        )
        if looks_like_runtime:
            return {
                "id": str(item.get("run_id") or item.get("id") or "unknown"),
                "corrupt": bool(item.get("corrupt", False)),
                "runtime": dict(item),
            }
        return {
            "id": str(item.get("id", "unknown")),
            "corrupt": True,
            "runtime": {"complete": False, "corrupt": True},
        }
    return {
        "id": "invalid",
        "corrupt": True,
        "runtime": {"complete": False, "corrupt": True},
    }


def _is_complete_run(entry: dict[str, Any]) -> bool:
    if entry.get("corrupt"):
        return False
    rt = entry.get("runtime")
    if not isinstance(rt, dict):
        return False
    if rt.get("corrupt") or rt.get("timed_out") or rt.get("interrupted"):
        return False
    return bool(rt.get("complete"))


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _compute_numeric_stats(values: list[float]) -> dict[str, Any]:
    if not values:
        return {
            "count": 0,
            "median": None,
            "mean": None,
            "stddev": None,
            "min": None,
            "max": None,
        }
    med = float(statistics.median(values))
    mean = float(statistics.mean(values))
    sd = float(statistics.stdev(values)) if len(values) >= 2 else 0.0
    return {
        "count": len(values),
        "median": round(med, 6),
        "mean": round(mean, 6),
        "stddev": round(sd, 6),
        "min": round(float(min(values)), 6),
        "max": round(float(max(values)), 6),
    }


def _extract_functions(rt: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for item in rt.get("functions_executed") or ():
        if isinstance(item, (list, tuple)) and len(item) == 2:
            out.add(f"{item[0]}:{item[1]}")
    return out


def _extract_exceptions(rt: dict[str, Any]) -> tuple[set[tuple[str, str, str]], set[tuple[str, str, str, bool]]]:
    uncaught: set[tuple[str, str, str]] = set()
    all_excs: set[tuple[str, str, str, bool]] = set()
    for exc in rt.get("exceptions") or ():
        if not isinstance(exc, dict):
            continue
        f = str(exc.get("file", "?"))
        fn = str(exc.get("func", "?"))
        tp = str(exc.get("type", "Exception"))
        is_uncaught = bool(exc.get("uncaught", True))
        all_excs.add((f, fn, tp, is_uncaught))
        if is_uncaught:
            uncaught.add((f, fn, tp))
    return uncaught, all_excs


def _extract_type_observations(rt: dict[str, Any]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    raw = rt.get("type_observations")
    if not isinstance(raw, dict):
        return out
    for k, vals in raw.items():
        if isinstance(vals, (list, tuple, set)):
            out.setdefault(str(k), set()).update(str(v) for v in vals)
    return out


def _has_line_tracing(rt: dict[str, Any]) -> bool:
    reasons = set(str(r) for r in (rt.get("missing_event_reasons") or ()))
    if "line_tracing_disabled" not in reasons:
        return True
    return bool(rt.get("state_transitions"))


def _group_state_transitions(
    rt: dict[str, Any],
    policy: RedactionPolicy | None = None,
) -> dict[str, list[Any]]:
    grouped: dict[str, list[Any]] = {}
    for tr in rt.get("state_transitions") or ():
        if not isinstance(tr, dict):
            continue
        key = f"{tr.get('file', '?')}:{tr.get('func', '?')}.{tr.get('var', '?')}"
        val = _serialize_value(tr.get("new"))
        if policy is not None:
            key = policy.redact_text(key)
            val = redact_preserving_schema(val, policy)
        grouped.setdefault(key, []).append(val)
    return grouped


def _scrub_symbol_map(mapping: dict[str, Any], policy: RedactionPolicy) -> dict[str, Any]:
    """Scrub values in a symbol/file-keyed map with redact_preserving_schema without dropping keys like 'auth.py:...'."""
    return {
        policy.redact_text(str(k)): redact_preserving_schema(v, policy)
        for k, v in mapping.items()
    }


def _scrub_baseline_body(body: dict[str, Any], policy: RedactionPolicy) -> dict[str, Any]:
    """Apply redact_preserving_schema across the baseline while preserving symbol-keyed maps."""
    symbol_map_fields = {"state_transitions", "domain_assumptions"}
    core = {k: v for k, v in body.items() if k not in symbol_map_fields}
    redacted = redact_preserving_schema(core, policy)
    for field in symbol_map_fields:
        if field in body and isinstance(body[field], dict):
            redacted[field] = _scrub_symbol_map(body[field], policy)
    return redacted


def _scrub_domain_diffs(domain_diffs: dict[str, Any], policy: RedactionPolicy) -> dict[str, Any]:
    """Scrub domain_diffs using redact_preserving_schema while preserving symbol/file keys."""
    symbol_diff_fields = {
        "type_observation_diffs",
        "domain_assumption_diffs",
        "state_transition_diffs",
    }
    core = {k: v for k, v in domain_diffs.items() if k not in symbol_diff_fields}
    redacted = redact_preserving_schema(core, policy)
    for field in symbol_diff_fields:
        if field in domain_diffs and isinstance(domain_diffs[field], dict):
            redacted[field] = _scrub_symbol_map(domain_diffs[field], policy)
    return redacted


def _atomic_write_json(target_path: pathlib.Path, payload: dict[str, Any]) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(target_path.parent),
            prefix=f".{target_path.stem}_",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            json.dump(payload, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, str(target_path))
        tmp_path = None
    finally:
        if tmp_path is not None and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def capture_drift_baseline(
    project_dir: str,
    label: str = "default",
    runs: Sequence[dict[str, Any] | ExecutionRecord] | None = None,
) -> dict[str, Any]:
    """Aggregate complete non-corrupt runs into a tamper-evident drift baseline."""
    baseline_path = _resolve_baseline_path(project_dir, label)
    clean_label = _validate_label(label)
    root = _validate_project_dir(project_dir)

    raw_runs = load_runs(root) if runs is None else list(runs)
    normalized = [_normalize_run_entry(r) for r in raw_runs]
    complete_runs = [r for r in normalized if _is_complete_run(r)]
    skipped_count = len(normalized) - len(complete_runs)

    durations: list[float] = []
    memories: list[float] = []
    functions_set: set[str] = set()
    uncaught_excs: set[tuple[str, str, str]] = set()
    all_excs: set[tuple[str, str, str, bool]] = set()
    type_obs: dict[str, set[str]] = {}
    state_sequences: dict[str, list[list[Any]]] = {}
    line_tracing_enabled = False

    for entry in complete_runs:
        rt = entry["runtime"]
        dur = rt.get("duration_ms")
        if _is_number(dur):
            durations.append(float(dur))
        mem = rt.get("peak_memory_kb")
        if _is_number(mem):
            memories.append(float(mem))

        functions_set.update(_extract_functions(rt))
        u_excs, a_excs = _extract_exceptions(rt)
        uncaught_excs.update(u_excs)
        all_excs.update(a_excs)

        for k, labels in _extract_type_observations(rt).items():
            type_obs.setdefault(k, set()).update(labels)

        if _has_line_tracing(rt):
            line_tracing_enabled = True
            grouped = _group_state_transitions(rt)
            for k, seq in grouped.items():
                existing_seqs = state_sequences.setdefault(k, [])
                if seq not in existing_seqs:
                    existing_seqs.append(seq)

    mined_assumptions = mine_domain_assumptions(complete_runs, margin=2, include_bounds=True)
    assumptions_dict = {
        fn_key: assumption.to_dict() for fn_key, assumption in sorted(mined_assumptions.items())
    }

    dur_stats = _compute_numeric_stats(durations)
    mem_stats = _compute_numeric_stats(memories)

    body: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "label": clean_label,
        "project_dir": root,
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "run_count": len(complete_runs),
        "skipped_incomplete_runs": skipped_count,
        "run_ids": [str(r.get("id", "")) for r in complete_runs],
        "duration_ms": {
            **dur_stats,
            "threshold_2x_median": (
                round(2.0 * dur_stats["median"], 6) if dur_stats["median"] is not None else None
            ),
            "threshold_3sigma": (
                round(dur_stats["mean"] + 3.0 * dur_stats["stddev"], 6)
                if len(durations) >= 3 and dur_stats["mean"] is not None and dur_stats["stddev"] is not None
                else None
            ),
        },
        "peak_memory_kb": {
            **mem_stats,
            "threshold_1_5x_median": (
                round(1.5 * mem_stats["median"], 6) if mem_stats["median"] is not None else None
            ),
        },
        "functions_executed": sorted(functions_set),
        "exceptions": {
            "uncaught_signatures": [
                {"file": f, "func": fn, "type": tp}
                for f, fn, tp in sorted(uncaught_excs)
            ],
            "all_signatures": [
                {"file": f, "func": fn, "type": tp, "uncaught": unc}
                for f, fn, tp, unc in sorted(all_excs)
            ],
        },
        "type_observations": {k: sorted(v) for k, v in sorted(type_obs.items())},
        "line_tracing_enabled": line_tracing_enabled,
        "state_transitions": {
            k: seqs for k, seqs in sorted(state_sequences.items())
        },
        "domain_assumptions": assumptions_dict,
    }

    policy = RedactionPolicy()
    serialized_body = _serialize_value(body)
    redacted_body = _scrub_baseline_body(serialized_body, policy)
    digest = sha256_json(redacted_body)
    baseline = {
        "sha256": digest,
        **redacted_body,
    }

    _atomic_write_json(baseline_path, baseline)
    return baseline


def load_drift_baseline(project_dir: str, label: str = "default") -> dict[str, Any] | None:
    """Load and SHA-256-verify a saved drift baseline, or return None if missing."""
    baseline_path = _resolve_baseline_path(project_dir, label)
    if not baseline_path.exists():
        return None
    if not baseline_path.is_file():
        raise ValueError(f"Drift baseline path is not a regular file: {baseline_path}")

    try:
        raw = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to read drift baseline {label!r}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError(f"Drift baseline {label!r} must be a JSON object.")

    recorded_sha = raw.get("sha256")
    if not isinstance(recorded_sha, str) or not recorded_sha:
        raise ValueError(f"Drift baseline {label!r} is missing required sha256 digest.")

    body = {k: v for k, v in raw.items() if k != "sha256"}
    computed_sha = sha256_json(body)
    if not hmac.compare_digest(recorded_sha, computed_sha):
        raise ValueError(
            f"Drift baseline {label!r} failed SHA-256 integrity verification (tampered or corrupt)."
        )
    return raw


def _alert_id(metric: str, baseline_label: str, current_value: Any) -> str:
    return f"DRIFT-{sha256_json({'m': metric, 'l': baseline_label, 'c': current_value})[:12]}"


def detect_behavioural_drift(
    project_dir: str,
    baseline_label: str = "default",
    window: int = 5,
    runs: Sequence[dict[str, Any] | ExecutionRecord] | None = None,
) -> DriftReport:
    """Compare recent complete runs against a verified drift baseline."""
    root = _validate_project_dir(project_dir)
    clean_label = _validate_label(baseline_label)
    if not isinstance(window, int) or isinstance(window, bool) or window < 1:
        raise ValueError("window must be a positive integer.")

    policy = RedactionPolicy()
    baseline = load_drift_baseline(root, label=clean_label)
    if baseline is None:
        return DriftReport(
            project_dir=root,
            baseline_label=clean_label,
            runs_compared=0,
            regression_probability=0.0,
            alerts=(),
            domain_diffs={},
            caveats=(
                f"missing_baseline: No drift baseline found for label {clean_label!r}.",
            ),
        )

    baseline_n = int(baseline.get("run_count", 0) or 0)
    raw_runs = load_runs(root) if runs is None else list(runs)
    window_slice = raw_runs[-window:]
    normalized = [_normalize_run_entry(r) for r in window_slice]
    complete_runs = [r for r in normalized if _is_complete_run(r)]
    skipped_window = len(normalized) - len(complete_runs)

    caveats: list[str] = []
    if skipped_window > 0:
        caveats.append(
            f"Excluded {skipped_window} incomplete or corrupt run(s) from the current window."
        )
    if any(bool(r["runtime"].get("truncated")) for r in complete_runs):
        caveats.append(
            "One or more runs in the current window were truncated at the event cap."
        )

    window_n = len(complete_runs)
    if baseline_n < 1 or window_n < 1:
        caveats.append(
            f"insufficient_complete_runs: Need at least 1 complete run in both baseline (n={baseline_n}) and current window (n={window_n})."
        )
        return DriftReport(
            project_dir=root,
            baseline_label=clean_label,
            runs_compared=window_n,
            regression_probability=0.0,
            alerts=(),
            domain_diffs={},
            caveats=tuple(caveats),
        )

    if baseline_n < 3 or window_n < 3:
        caveats.append(
            f"small_sample_size: Sample size below n=3 (baseline_n={baseline_n}, window_n={window_n}); "
            "statistical significance cannot be claimed."
        )

    alerts: list[DriftAlert] = []
    prob_score = 0.0
    domain_diffs: dict[str, Any] = {}

    # (a) New uncaught exceptions
    base_uncaught: set[tuple[str, str, str]] = {
        (str(e.get("file", "?")), str(e.get("func", "?")), str(e.get("type", "Exception")))
        for e in ((baseline.get("exceptions") or {}).get("uncaught_signatures") or ())
        if isinstance(e, dict)
    }
    curr_uncaught: set[tuple[str, str, str]] = set()
    for entry in complete_runs:
        u_excs, _ = _extract_exceptions(entry["runtime"])
        curr_uncaught.update(u_excs)

    new_uncaught = sorted(curr_uncaught - base_uncaught)
    if new_uncaught:
        new_strs = [f"{f}:{fn}:{tp}" for f, fn, tp in new_uncaught]
        base_strs = [f"{f}:{fn}:{tp}" for f, fn, tp in sorted(base_uncaught)]
        alerts.append(
            DriftAlert(
                alert_id=_alert_id("uncaught_exceptions", clean_label, new_strs),
                metric="uncaught_exceptions",
                severity="critical",
                baseline_value=base_strs,
                current_value=new_strs,
                delta=len(new_strs),
                summary=(
                    f"Detected {len(new_strs)} new uncaught exception(s): "
                    + ", ".join(new_strs[:5])
                ),
            )
        )
        prob_score += min(0.65, 0.50 + 0.15 * max(0, len(new_strs) - 1))

    # (b) duration_ms >= 2.0x baseline median (or +3 stddev when n >= 3)
    base_dur = baseline.get("duration_ms") or {}
    base_dur_median = base_dur.get("median")
    base_dur_mean = base_dur.get("mean")
    base_dur_stddev = base_dur.get("stddev")
    curr_durations = [
        float(r["runtime"]["duration_ms"])
        for r in complete_runs
        if _is_number(r["runtime"].get("duration_ms"))
    ]
    if _is_number(base_dur_median) and curr_durations:
        base_med_f = float(base_dur_median)
        curr_med_f = float(statistics.median(curr_durations))
        ratio_hit = base_med_f > 0.0 and curr_med_f >= 2.0 * base_med_f
        sigma_threshold: float | None = None
        sigma_hit = False
        if (
            baseline_n >= 3
            and _is_number(base_dur_stddev)
            and float(base_dur_stddev) > 0.0
        ):
            center = float(base_dur_mean) if _is_number(base_dur_mean) else base_med_f
            sigma_threshold = center + 3.0 * float(base_dur_stddev)
            sigma_hit = curr_med_f >= sigma_threshold

        if ratio_hit or sigma_hit:
            ratio_val = round(curr_med_f / base_med_f, 3) if base_med_f > 0.0 else None
            severity = "high" if (ratio_val is not None and ratio_val >= 3.0) or (ratio_hit and sigma_hit) else "medium"
            reasons: list[str] = []
            if ratio_hit:
                reasons.append(f">= 2.0x baseline median ({ratio_val}x)")
            if sigma_hit and sigma_threshold is not None:
                reasons.append(f">= +3 stddev ({round(sigma_threshold, 3)} ms)")
            delta_ms = round(curr_med_f - base_med_f, 3)
            alerts.append(
                DriftAlert(
                    alert_id=_alert_id("duration_ms", clean_label, round(curr_med_f, 3)),
                    metric="duration_ms",
                    severity=severity,
                    baseline_value=round(base_med_f, 3),
                    current_value=round(curr_med_f, 3),
                    delta=delta_ms,
                    summary=(
                        f"Median duration_ms drifted from {round(base_med_f, 3)} ms to "
                        f"{round(curr_med_f, 3)} ms ({'; '.join(reasons)})."
                    ),
                )
            )
            prob_score += 0.30 if severity == "high" else 0.25

    # (c) peak_memory_kb >= 1.5x baseline median
    base_mem = baseline.get("peak_memory_kb") or {}
    base_mem_median = base_mem.get("median")
    curr_mems = [
        float(r["runtime"]["peak_memory_kb"])
        for r in complete_runs
        if _is_number(r["runtime"].get("peak_memory_kb"))
    ]
    if _is_number(base_mem_median) and float(base_mem_median) > 0.0 and curr_mems:
        base_mem_f = float(base_mem_median)
        curr_mem_f = float(statistics.median(curr_mems))
        if curr_mem_f >= 1.5 * base_mem_f:
            mem_ratio = round(curr_mem_f / base_mem_f, 3)
            severity = "high" if mem_ratio >= 2.5 else "medium"
            alerts.append(
                DriftAlert(
                    alert_id=_alert_id("peak_memory_kb", clean_label, round(curr_mem_f, 3)),
                    metric="peak_memory_kb",
                    severity=severity,
                    baseline_value=round(base_mem_f, 3),
                    current_value=round(curr_mem_f, 3),
                    delta=round(curr_mem_f - base_mem_f, 3),
                    summary=(
                        f"Median peak_memory_kb increased from {round(base_mem_f, 3)} KB to "
                        f"{round(curr_mem_f, 3)} KB ({mem_ratio}x baseline)."
                    ),
                )
            )
            prob_score += 0.25 if severity == "high" else 0.20

    # (d) new/missing type_observations (domain drift)
    base_type_obs: dict[str, set[str]] = {
        str(k): set(str(x) for x in v)
        for k, v in (baseline.get("type_observations") or {}).items()
        if isinstance(v, list)
    }
    curr_type_obs: dict[str, set[str]] = {}
    for entry in complete_runs:
        for k, labels in _extract_type_observations(entry["runtime"]).items():
            clean_k = policy.redact_text(k)
            curr_type_obs.setdefault(clean_k, set()).update(
                policy.redact_text(lbl) for lbl in labels
            )

    type_diffs: dict[str, dict[str, list[str]]] = {}
    for k in sorted(set(base_type_obs) | set(curr_type_obs)):
        b_set = base_type_obs.get(k, set())
        c_set = curr_type_obs.get(k, set())
        added = sorted(c_set - b_set)
        missing = sorted(b_set - c_set)
        if added or missing:
            type_diffs[k] = {
                "added": added,
                "missing": missing,
                "baseline": sorted(b_set),
                "current": sorted(c_set),
            }

    base_assumptions = baseline.get("domain_assumptions") or {}
    curr_assumptions = _scrub_symbol_map(
        {
            fn_key: _serialize_value(a.to_dict())
            for fn_key, a in sorted(mine_domain_assumptions(complete_runs, margin=2, include_bounds=True).items())
        },
        policy,
    )
    assumption_diffs: dict[str, dict[str, Any]] = {}
    for fn_key in sorted(set(base_assumptions) | set(curr_assumptions)):
        b_a = base_assumptions.get(fn_key)
        c_a = curr_assumptions.get(fn_key)
        if b_a != c_a:
            assumption_diffs[fn_key] = {"baseline": b_a, "current": c_a}

    if type_diffs:
        domain_diffs["type_observation_diffs"] = type_diffs
        changed_vars = sorted(type_diffs.keys())
        alerts.append(
            DriftAlert(
                alert_id=_alert_id("type_observations", clean_label, type_diffs),
                metric="type_observations",
                severity="medium",
                baseline_value={k: sorted(base_type_obs.get(k, set())) for k in changed_vars},
                current_value={k: sorted(curr_type_obs.get(k, set())) for k in changed_vars},
                delta=len(type_diffs),
                summary=(
                    f"Domain type observations drifted across {len(type_diffs)} variable(s): "
                    + ", ".join(changed_vars[:5])
                ),
            )
        )
        prob_score += 0.20

    if assumption_diffs:
        domain_diffs["domain_assumption_diffs"] = assumption_diffs

    # (e) state_transitions divergence
    base_line_traced = bool(baseline.get("line_tracing_enabled", False))
    curr_line_traced = any(_has_line_tracing(r["runtime"]) for r in complete_runs)
    base_transitions: dict[str, list[list[Any]]] = {
        str(k): list(v)
        for k, v in (baseline.get("state_transitions") or {}).items()
        if isinstance(v, list)
    }

    if base_line_traced != curr_line_traced and (base_transitions or any(r["runtime"].get("state_transitions") for r in complete_runs)):
        caveats.append(
            "Line tracing was enabled asymmetrically between baseline and current window; state transition comparison skipped."
        )
    elif base_line_traced and curr_line_traced:
        curr_transitions: dict[str, list[list[Any]]] = {}
        for entry in complete_runs:
            for k, seq in _group_state_transitions(entry["runtime"], policy).items():
                existing = curr_transitions.setdefault(k, [])
                if seq not in existing:
                    existing.append(seq)

        trans_diffs: dict[str, dict[str, Any]] = {}
        for k in sorted(set(base_transitions) | set(curr_transitions)):
            b_seqs = base_transitions.get(k, [])
            c_seqs = curr_transitions.get(k, [])
            if not b_seqs and c_seqs:
                trans_diffs[k] = {"kind": "newly_observed", "baseline": [], "current": c_seqs}
            elif b_seqs and not c_seqs:
                trans_diffs[k] = {"kind": "missing", "baseline": b_seqs, "current": []}
            elif any(seq not in b_seqs for seq in c_seqs):
                trans_diffs[k] = {"kind": "diverged", "baseline": b_seqs, "current": c_seqs}

        if trans_diffs:
            domain_diffs["state_transition_diffs"] = trans_diffs
            changed_keys = sorted(trans_diffs.keys())
            alerts.append(
                DriftAlert(
                    alert_id=_alert_id("state_transitions", clean_label, changed_keys),
                    metric="state_transitions",
                    severity="medium",
                    baseline_value={k: base_transitions.get(k, []) for k in changed_keys},
                    current_value={k: curr_transitions.get(k, []) for k in changed_keys},
                    delta=len(trans_diffs),
                    summary=(
                        f"State transitions diverged for {len(trans_diffs)} variable(s): "
                        + ", ".join(changed_keys[:5])
                    ),
                )
            )
            prob_score += 0.20

    # (f) previously executed functions skipped
    base_funcs = {str(fn) for fn in (baseline.get("functions_executed") or ())}
    curr_funcs: set[str] = set()
    for entry in complete_runs:
        curr_funcs.update(_extract_functions(entry["runtime"]))

    skipped_funcs = sorted(base_funcs - curr_funcs)
    if skipped_funcs:
        domain_diffs["skipped_functions"] = skipped_funcs
        alerts.append(
            DriftAlert(
                alert_id=_alert_id("functions_skipped", clean_label, skipped_funcs),
                metric="functions_skipped",
                severity="medium",
                baseline_value=sorted(base_funcs),
                current_value=sorted(curr_funcs),
                delta=skipped_funcs,
                summary=(
                    f"{len(skipped_funcs)} previously executed function(s) skipped: "
                    + ", ".join(skipped_funcs[:5])
                ),
            )
        )
        prob_score += 0.20

    def _scrub_alert_val(metric: str, val: Any) -> Any:
        ser = _serialize_value(val)
        if metric in ("type_observations", "state_transitions") and isinstance(ser, dict):
            return _scrub_symbol_map(ser, policy)
        return redact_preserving_schema(ser, policy)

    clean_alerts = tuple(
        DriftAlert(
            alert_id=a.alert_id,
            metric=a.metric,
            severity=a.severity,
            baseline_value=_scrub_alert_val(a.metric, a.baseline_value),
            current_value=_scrub_alert_val(a.metric, a.current_value),
            delta=redact_preserving_schema(_serialize_value(a.delta), policy),
            summary=policy.redact_text(a.summary),
        )
        for a in alerts
    )
    clean_domain_diffs = _scrub_domain_diffs(_serialize_value(domain_diffs), policy)

    regression_prob = round(min(1.0, max(0.0, prob_score)), 4) if clean_alerts else 0.0

    return DriftReport(
        project_dir=root,
        baseline_label=clean_label,
        runs_compared=window_n,
        regression_probability=regression_prob,
        alerts=clean_alerts,
        domain_diffs=clean_domain_diffs,
        caveats=tuple(caveats),
    )
