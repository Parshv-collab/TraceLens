"""Structural and behavioural comparison of two TraceLens execution records.

Note: Runtime trace comparison reflects observed executions and inputs only;
it cannot prove general program equivalence, and subprocess execution is
process isolation only (``isolation_only_not_security_sandbox``).
"""

from __future__ import annotations

import collections
from typing import Any


def _diff_structure_file(path: str, old_file: dict[str, Any], new_file: dict[str, Any]) -> list[str]:
    if old_file.get("syntax_error") or new_file.get("syntax_error"):
        return [f"{path}: syntax error ({old_file.get('syntax_error') or new_file.get('syntax_error')})"]

    changes: list[str] = []
    old_spans = old_file.get("spans", [])
    new_spans = new_file.get("spans", [])
    grouped: dict[str, tuple[list[dict[str, Any]], list[dict[str, Any]]]] = {}
    for side, spans in ((0, old_spans), (1, new_spans)):
        for sp in spans:
            key = f"{sp.get('kind')}:{sp.get('name') or ''}"
            grouped.setdefault(key, ([], []))[side].append(sp)

    for key, (old_list, new_list) in sorted(grouped.items()):
        old_c = collections.Counter(i["signature"] for i in old_list)
        new_c = collections.Counter(i["signature"] for i in new_list)
        old_only = [i for i in old_list if old_c[i["signature"]] > new_c[i["signature"]]]
        new_only = [i for i in new_list if new_c[i["signature"]] > old_c[i["signature"]]]
        for o, n in zip(old_only, new_only):
            changes.append(
                f"{path}:{n['lineno']}: {key} modified: {o.get('source_snippet', '')} -> {n.get('source_snippet', '')}"
            )
        for item in old_only[len(new_only) :]:
            changes.append(f"{path}:{item['lineno']}: {key} removed: {item.get('source_snippet', '')}")
        for item in new_only[len(old_only) :]:
            changes.append(f"{path}:{item['lineno']}: {key} added: {item.get('source_snippet', '')}")
    return changes


def _format_external_structural_diff(structural_diff: dict[str, Any]) -> list[str]:
    """Format an optional caller-supplied structural diff dict without importing source/ast_diff."""
    msgs: list[str] = []
    for edit in structural_diff.get("edits", ()):
        if isinstance(edit, dict):
            f_path = edit.get("file_new") or edit.get("file_old") or "<unknown>"
            lineno = edit.get("lineno_new") or edit.get("lineno_old") or 0
            sym = edit.get("symbol_new") or edit.get("symbol_old") or "<symbol>"
            kind = edit.get("edit_kind", "modified")
            detail = edit.get("detail", "")
            msgs.append(f"{f_path}:{lineno}: {sym} {kind}" + (f": {detail}" if detail else ""))
        elif isinstance(edit, str):
            msgs.append(edit)
    if not msgs:
        for fdiff in structural_diff.get("file_diffs", ()):
            if isinstance(fdiff, dict):
                rpath = fdiff.get("rel_path", "<unknown>")
                for edit in fdiff.get("edits", ()):
                    if isinstance(edit, dict):
                        lineno = edit.get("lineno_new") or edit.get("lineno_old") or 0
                        sym = edit.get("symbol_new") or edit.get("symbol_old") or "<symbol>"
                        kind = edit.get("edit_kind", "modified")
                        detail = edit.get("detail", "")
                        msgs.append(f"{rpath}:{lineno}: {sym} {kind}" + (f": {detail}" if detail else ""))
    for mv in structural_diff.get("cross_file_moves", ()):
        if isinstance(mv, dict):
            msgs.append(
                f"moved {mv.get('symbol_old', '?')} ({mv.get('file_old', '?')}) -> "
                f"{mv.get('symbol_new', '?')} ({mv.get('file_new', '?')})"
            )
    return msgs


def _group_state_transitions(rt: dict[str, Any]) -> dict[str, list[Any]]:
    grouped: dict[str, list[Any]] = {}
    for tr in rt.get("state_transitions", ()) or ():
        if not isinstance(tr, dict):
            continue
        key = f"{tr.get('file', '?')}:{tr.get('func', '?')}.{tr.get('var', '?')}"
        grouped.setdefault(key, []).append(tr.get("new"))
    return grouped


def _build_completeness_caveats(
    prev_rt: dict[str, Any],
    curr_rt: dict[str, Any],
    unavailable: list[str],
    prev_missing: list[str],
    curr_missing: list[str],
    prev_threads: int,
    curr_threads: int,
) -> list[str]:
    caveats: list[str] = [
        "Observed execution comparison covers only the executed inputs and code paths; it cannot guarantee general program equivalence.",
        "Subprocess execution with ResourceLimits provides process isolation only (isolation_only_not_security_sandbox), not an OS security sandbox.",
    ]
    if unavailable:
        caveats.append(f"Incomplete observation signals: {', '.join(unavailable)}.")
    all_reasons = sorted(set(prev_missing) | set(curr_missing))
    if all_reasons:
        caveats.append(f"Tracer missing-event reasons: {', '.join(all_reasons)}.")
    if prev_threads > 1 or curr_threads > 1:
        caveats.append(
            "Multi-threaded execution observed; thread scheduling and interleaving may differ across runs."
        )
    if ("line_tracing_disabled" in prev_missing) != ("line_tracing_disabled" in curr_missing):
        caveats.append(
            "Line tracing was enabled in only one of the two runs; state transition comparison is asymmetric."
        )
    return caveats


def compare_runs(
    previous_run: dict[str, Any],
    current_run: dict[str, Any],
    structural_diff: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare two execution records and return structured sections, labels, and caveats."""
    prev_rt = previous_run.get("runtime", {})
    curr_rt = current_run.get("runtime", {})
    prev_hash = previous_run.get("fingerprint", "")
    curr_hash = current_run.get("fingerprint", "")
    same_source = bool(prev_hash) and prev_hash == curr_hash

    prev_threads = int(prev_rt.get("threads_observed", 1) or 1)
    curr_threads = int(curr_rt.get("threads_observed", 1) or 1)
    prev_missing = list(prev_rt.get("missing_event_reasons", ()) or ())
    curr_missing = list(curr_rt.get("missing_event_reasons", ()) or ())

    prev_dur = prev_rt.get("duration_ms")
    curr_dur = curr_rt.get("duration_ms")
    prev_mem = prev_rt.get("peak_memory_kb")
    curr_mem = curr_rt.get("peak_memory_kb")
    performance_delta = {
        "prev_duration_ms": prev_dur,
        "curr_duration_ms": curr_dur,
        "duration_delta_ms": (
            round(float(curr_dur) - float(prev_dur), 3)
            if isinstance(prev_dur, (int, float)) and isinstance(curr_dur, (int, float))
            else None
        ),
        "prev_peak_memory_kb": prev_mem,
        "curr_peak_memory_kb": curr_mem,
        "peak_memory_delta_kb": (
            int(curr_mem) - int(prev_mem)
            if isinstance(prev_mem, (int, float)) and isinstance(curr_mem, (int, float))
            else None
        ),
    }

    if any(r.get("corrupt") or not r.get("runtime", {}).get("complete") for r in (previous_run, current_run)):
        why = (
            "timed out"
            if prev_rt.get("timed_out") or curr_rt.get("timed_out")
            else "interrupted"
            if prev_rt.get("interrupted") or curr_rt.get("interrupted")
            else "incomplete"
        )
        caveats = _build_completeness_caveats(
            prev_rt, curr_rt, [f"complete record ({why})"], prev_missing, curr_missing, prev_threads, curr_threads
        )
        return {
            "labels": ["Insufficient evidence"],
            "same_source": same_source,
            "same_output": None,
            "performance_delta": performance_delta,
            "threads_observed": {"previous": prev_threads, "current": curr_threads},
            "state_transition_diffs": [],
            "missing_event_reasons": {"previous": prev_missing, "current": curr_missing},
            "observed_vs_guaranteed": {
                "claim_scope": "observed_executions_only",
                "guarantees_program_equivalence": False,
                "isolation_claim": "isolation_only_not_security_sandbox",
                "caveats": caveats,
            },
            "sections": {
                "change": [f"Record {why}."],
                "input": [],
                "evidence": [f"Execution record {why}."],
                "consequence": [],
                "confidence": ["Low: incomplete trace."],
            },
        }

    has_tty = any(rt.get("mode") == "interactive_tty" for rt in (prev_rt, curr_rt))
    stdout_available = not has_tty and all(rt.get("stdout_sha256") for rt in (prev_rt, curr_rt))
    truncated = bool(prev_rt.get("truncated") or curr_rt.get("truncated"))
    output_truncated = (
        "output_cap_reached_truncated" in prev_missing
        or "output_cap_reached_truncated" in curr_missing
    )
    unavailable = (
        ([] if stdout_available else [f"stdout ({'interactive TTY' if has_tty else 'missing digest'})"])
        + (["complete trace (event buffer cap reached)"] if truncated else [])
        + (["complete stdout/stderr (output byte cap reached)"] if output_truncated else [])
    )
    stdout_chg = stdout_available and any(
        prev_rt.get(k) != curr_rt.get(k) for k in ("stdout_sha256", "stderr_sha256")
    )
    exit_chg = prev_rt.get("exit_status") != curr_rt.get("exit_status")
    same_output = (not stdout_chg and not exit_chg) if stdout_available else None

    if structural_diff is not None and not same_source:
        structural = _format_external_structural_diff(structural_diff)
    else:
        old_files = {f["rel_path"]: f for f in previous_run.get("structure", {}).get("files", [])}
        new_files = {f["rel_path"]: f for f in current_run.get("structure", {}).get("files", [])}
        structural = [
            msg
            for path in ([] if same_source else sorted(set(old_files) | set(new_files)))
            if old_files.get(path, {}).get("sha256") != new_files.get(path, {}).get("sha256")
            for msg in _diff_structure_file(path, old_files.get(path, {}), new_files.get(path, {}))
        ]

    prev_inputs = prev_rt.get("inputs", {})
    curr_inputs = curr_rt.get("inputs", {})
    prev_env = prev_inputs.get("env_hashes", {})
    curr_env = curr_inputs.get("env_hashes", {})
    input_diffs = [
        f"{k}: {prev_inputs.get(k)} -> {curr_inputs.get(k)}"
        for k in ("args", "python")
        if prev_inputs.get(k) != curr_inputs.get(k)
    ] + [
        f"env var '{k}' {'added' if k not in prev_env else 'removed' if k not in curr_env else 'changed'}"
        for k in sorted(prev_env.keys() | curr_env.keys())
        if prev_env.get(k) != curr_env.get(k)
    ]

    prev_fns = {tuple(x) for x in prev_rt.get("functions_executed", [])}
    curr_fns = {tuple(x) for x in curr_rt.get("functions_executed", [])}
    missing = sorted(f"{fp}:{fn}" for fp, fn in prev_fns - curr_fns)
    new_fn = sorted(f"{fp}:{fn}" for fp, fn in curr_fns - prev_fns)

    def ident(e):
        return (*(e.get(k) for k in ("file", "func", "type", "message")), e.get("uncaught", True))
    prev_excs = {ident(e) for e in prev_rt.get("exceptions", [])}
    new_excs = [e for e in curr_rt.get("exceptions", []) if ident(e) not in prev_excs]
    fatal = [e for e in new_excs if e.get("uncaught", True)]

    prev_map = {
        f"{e['file']}:{e['func']}.{k}": v
        for e in prev_rt.get("var_snapshots", [])
        for k, v in e.get("vars", {}).items()
    }
    curr_map = {
        f"{e['file']}:{e['func']}.{k}": v
        for e in curr_rt.get("var_snapshots", [])
        for k, v in e.get("vars", {}).items()
    }
    var_msgs = [
        f"var '{k}' "
        + (
            f"changed ({prev_map[k]} -> {curr_map[k]})"
            if k in prev_map and k in curr_map
            else f"observed ({curr_map[k]})"
            if k in curr_map
            else "no longer observed"
        )
        for k in sorted(set(prev_map) | set(curr_map))
        if prev_map.get(k) != curr_map.get(k)
    ][:5]

    both_line_traced = (
        "line_tracing_disabled" not in prev_missing
        and "line_tracing_disabled" not in curr_missing
    )
    state_transition_diffs: list[str] = []
    if both_line_traced:
        prev_trans = _group_state_transitions(prev_rt)
        curr_trans = _group_state_transitions(curr_rt)
        for k in sorted(set(prev_trans) | set(curr_trans)):
            if prev_trans.get(k) != curr_trans.get(k):
                if k in prev_trans and k in curr_trans:
                    state_transition_diffs.append(
                        f"state transitions '{k}' changed ({prev_trans[k]!r} -> {curr_trans[k]!r})"
                    )
                elif k in curr_trans:
                    state_transition_diffs.append(
                        f"state transitions '{k}' newly recorded ({curr_trans[k]!r})"
                    )
                else:
                    state_transition_diffs.append(
                        f"state transitions '{k}' no longer recorded"
                    )
        state_transition_diffs = state_transition_diffs[:10]

    prev_edges = {tuple(map(tuple, e)) for e in prev_rt.get("call_edges", [])}
    curr_edges = {tuple(map(tuple, e)) for e in curr_rt.get("call_edges", [])}
    consequence = [
        msg
        for cond, msg in (
            (missing, f"Previously executed functions now skipped: {', '.join(missing)}"),
            (new_fn, f"Newly executed functions: {', '.join(new_fn)}"),
            (prev_edges != curr_edges, "Call relationships changed between executions."),
            (prev_threads != curr_threads, f"Observed thread count changed ({prev_threads} -> {curr_threads})."),
            (stdout_chg, "Stdout or stderr output differed between executions."),
            (input_diffs and (stdout_chg or exit_chg), "Inputs differed; output changes may be input-driven."),
            (exit_chg, f"Exit status changed ({prev_rt.get('exit_status')} -> {curr_rt.get('exit_status')})."),
            (structural and same_output is True, "Same terminal output produced despite semantic source changes."),
        )
        if cond
    ] + var_msgs + state_transition_diffs

    evidence = (
        [f"Source fingerprint changed ({prev_hash[:8]} -> {curr_hash[:8]})."]
        if not same_source
        else (
            ["Identical source fingerprint; difference is not from a source-code modification."]
            if (consequence or new_excs)
            else []
        )
    ) + [
        f"New exception {exc['type']}: {exc['message']} at {exc['file']}:{exc['line']} in {exc['func']}"
        + (f" (propagated via {', '.join(exc['frames'])})" if exc.get("frames") else "")
        + (" (handled by the target)" if exc.get("uncaught") is False else "")
        for exc in new_excs
    ]

    trace_chg = bool(
        missing
        or new_fn
        or prev_edges != curr_edges
        or prev_threads != curr_threads
        or var_msgs
        or state_transition_diffs
        or len(fatal) < len(new_excs)
    )
    labels = [
        name
        for cond, name in (
            (structural, "Semantic change"),
            (trace_chg, "Execution trace difference"),
            (stdout_chg or exit_chg or fatal, "Behavioural difference"),
            (fatal or (exit_chg and prev_rt.get("exit_status") == 0), "Potential regression"),
        )
        if cond
    ]
    shown = evidence or (
        [f"No runtime differences observed; unavailable -> {', '.join(unavailable)}."]
        if unavailable
        else ["Source fingerprint and observed runtime behaviour are identical."]
    )
    no_ast = "No source changes." if same_source else "Source fingerprint changed, but no AST difference was detected."
    caveats = _build_completeness_caveats(
        prev_rt, curr_rt, unavailable, prev_missing, curr_missing, prev_threads, curr_threads
    )
    return {
        "labels": labels or (["Insufficient evidence"] if unavailable else ["Unchanged"]),
        "same_source": same_source,
        "same_output": same_output,
        "performance_delta": performance_delta,
        "threads_observed": {"previous": prev_threads, "current": curr_threads},
        "state_transition_diffs": state_transition_diffs,
        "missing_event_reasons": {"previous": prev_missing, "current": curr_missing},
        "observed_vs_guaranteed": {
            "claim_scope": "observed_executions_only",
            "guarantees_program_equivalence": False,
            "isolation_claim": "isolation_only_not_security_sandbox",
            "caveats": caveats,
        },
        "sections": {
            "change": structural or [no_ast],
            "input": input_diffs or ["No recorded input differences."],
            "evidence": shown,
            "consequence": consequence or ["No execution-path or output differences."],
            "confidence": ["High: AST, SHA-256, sys.settrace, stdout/stderr/exit all observed."]
            if not unavailable
            else [
                f"{'Low' if truncated else 'Medium'}: partial evidence, unavailable -> {', '.join(unavailable)}."
            ],
        },
    }
