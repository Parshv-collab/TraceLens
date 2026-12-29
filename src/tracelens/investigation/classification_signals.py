"""Runtime and coverage signal extraction helpers for behavioural classification."""

from __future__ import annotations

from typing import Any

from tracelens.contracts import ExecutionRecord
from tracelens.correlation.graph import (
    _norm_file,
    _parse_runtime_comparison_refs,
    _symbols_match,
)


def _parse_rt_direct_refs(runtime_comparison: dict[str, Any] | None) -> list[Any]:
    if not runtime_comparison:
        return []
    rt_sections = runtime_comparison.get("sections") or {}
    conseq = [
        *(
            msg for msg in (rt_sections.get("consequence") or ())
            if " changed (" in str(msg) or "Previously executed functions now skipped:" in str(msg)
        ),
        *(
            msg for msg in (runtime_comparison.get("state_transition_diffs") or ())
            if " changed (" in str(msg)
        ),
    ]
    return _parse_runtime_comparison_refs({"sections": {"evidence": rt_sections.get("evidence") or (), "consequence": conseq}})


def extract_runtime_signals(
    runtime_comparison: dict[str, Any] | None,
    runtime_records: list[ExecutionRecord],
) -> dict[str, Any]:
    """Extract runtime regression references, uncaught exceptions, and failing runs."""
    rt_labels = set((runtime_comparison or {}).get("labels") or ())
    rt_exception_fns: set[tuple[str, str]] = set()
    rt_failing_records: list[ExecutionRecord] = []
    rt_nonzero_exit = False
    for rec in runtime_records:
        if rec.exit_status != 0 or any(exc.get("uncaught", True) for exc in rec.exceptions):
            rt_failing_records.append(rec)
        if rec.exit_status != 0:
            rt_nonzero_exit = True
        for exc in rec.exceptions:
            if exc.get("uncaught", True) and exc.get("func"):
                ef = _norm_file(exc.get("file"))
                if ef:
                    rt_exception_fns.add((ef, str(exc.get("func"))))
    return {
        "has_potential_reg": "Potential regression" in rt_labels,
        "direct_refs": _parse_rt_direct_refs(runtime_comparison),
        "exception_fns": rt_exception_fns,
        "failing_records": rt_failing_records,
        "nonzero_exit": rt_nonzero_exit,
    }


def has_direct_runtime_signal(
    rt_sig: dict[str, Any],
    rel_file: str,
    sym: str | None,
    ln: int | None,
    end_ln: int | None,
) -> bool:
    """Return True if runtime signals directly implicate the given symbol/span."""
    nf = _norm_file(rel_file) or rel_file
    if sym and any(
        ef == nf and _symbols_match(sym, efn, allow_method_co_name=True)
        for ef, efn in rt_sig["exception_fns"]
    ):
        return True
    if rt_sig["has_potential_reg"]:
        for rf, rs, rln, _ in rt_sig["direct_refs"]:
            if rf == nf and (
                (sym and rs and _symbols_match(sym, rs, allow_method_co_name=True))
                or (rln is not None and ln is not None and ln <= rln <= (end_ln or ln))
            ):
                return True
    return False


def witness_reproduced_in_failing_run(
    failing_records: list[ExecutionRecord],
    rel_file: str,
    sym: str | None,
    witness: dict[str, Any] | None,
) -> bool:
    """Return True if a semantic witness matches variable snapshots in a failing run."""
    if not witness or not failing_records:
        return False
    nf = _norm_file(rel_file) or rel_file
    for rec in failing_records:
        for snap in rec.var_snapshots:
            if not isinstance(snap, dict):
                continue
            sf = _norm_file(snap.get("file"))
            sfn = snap.get("func")
            svars = snap.get("vars")
            if sf != nf or not isinstance(svars, dict):
                continue
            if sym is not None and not (sfn and _symbols_match(sym, str(sfn), allow_method_co_name=True)):
                continue
            if all(wk in svars and (svars[wk] == wv or svars[wk] == repr(wv)) for wk, wv in witness.items()):
                return True
    return False


def covering_tests_for_span(
    line_map: dict[tuple[str, int], list[str]],
    imp_lines: set[tuple[str, int]],
    rel_file: str,
    start_ln: int | None,
    end_ln: int | None,
) -> list[str]:
    """Return sorted test nodeids covering lines in [start_ln, end_ln] of rel_file."""
    if not line_map and not imp_lines:
        return []
    nf = _norm_file(rel_file) or rel_file
    lo = start_ln or 1
    hi = end_ln or lo
    covered: set[str] = set()
    for (cf, cln), tlist in line_map.items():
        if _norm_file(cf) == nf and lo <= cln <= hi:
            covered.update(tlist)
    return sorted(covered)
