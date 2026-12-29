"""Non-conflation behavioural classification summary for investigation findings."""

from __future__ import annotations

from typing import Any

from tracelens.contracts import (
    ExecutionRecord,
    MutantStatus,
    MutationResult,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.correlation.graph import _norm_file, _symbols_match
from tracelens.investigation.classification_signals import (
    covering_tests_for_span,
    extract_runtime_signals,
    has_direct_runtime_signal,
    witness_reproduced_in_failing_run,
)
from tracelens.source.graph import ChangeImpact, ProjectGraph


def _classify_equivalent_entry(
    base_entry: dict[str, Any],
    verdict: SemanticVerdict,
    rt_sig: dict[str, Any],
    vf: str,
    sym: str | None,
    ln: int | None,
    end_ln: int | None,
) -> tuple[str, dict[str, Any]]:
    rt_contradicts = has_direct_runtime_signal(rt_sig, vf, sym, ln, end_ln) and (
        rt_sig["has_potential_reg"]
        or (
            sym is not None
            and any(
                ef == vf and _symbols_match(sym, efn, allow_method_co_name=True)
                for ef, efn in rt_sig["exception_fns"]
            )
        )
    )
    if rt_contradicts:
        base_entry["classification_reason"] = "Semantic EQUIVALENT contradicted by runtime regression observation."
        return "unknown_unsupported", base_entry
    base_entry["classification_reason"] = f"Proven equivalent ({verdict.solver_backend})."
    return "equivalent_refactor", base_entry


def _collect_different_signals(
    verdict: SemanticVerdict,
    vf: str,
    sym: str | None,
    ln: int | None,
    end_ln: int | None,
    rt_sig: dict[str, Any],
    mutation_results: list[MutationResult],
    line_map: dict[tuple[str, int], list[str]],
    imp_lines: set[tuple[str, int]],
) -> dict[str, Any]:
    fn_muts = [
        mr for mr in mutation_results
        if _norm_file(mr.site.file) == vf and (ln is None or (ln <= mr.site.lineno <= (end_ln or ln)))
    ]
    survived_diff = [
        mr for mr in fn_muts
        if mr.status == MutantStatus.SURVIVED
        and mr.semantic_verdict is not None
        and mr.semantic_verdict.status == VerdictStatus.DIFFERENT
    ]
    cov_tests = covering_tests_for_span(line_map, imp_lines, vf, ln, end_ln)
    rt_reg_hit = has_direct_runtime_signal(rt_sig, vf, sym, ln, end_ln) or (
        (rt_sig["has_potential_reg"] or rt_sig["nonzero_exit"])
        and witness_reproduced_in_failing_run(rt_sig["failing_records"], vf, sym, verdict.verified_witness)
    )
    return {
        "fn_muts": fn_muts,
        "killed_muts": [mr for mr in fn_muts if mr.status == MutantStatus.KILLED],
        "survived_diff": survived_diff,
        "coverage_ran": bool(line_map or imp_lines),
        "cov_tests": cov_tests,
        "rt_reg_hit": rt_reg_hit,
    }


def _classify_different_entry(
    base_entry: dict[str, Any], verdict: SemanticVerdict, *, vf: str, sym: str | None,
    ln: int | None, end_ln: int | None, rt_sig: dict[str, Any], mutation_results: list[MutationResult],
    line_map: dict[tuple[str, int], list[str]], imp_lines: set[tuple[str, int]], baseline_tests_failed: bool,
) -> tuple[str, dict[str, Any]]:
    sig = _collect_different_signals(verdict, vf, sym, ln, end_ln, rt_sig, mutation_results, line_map, imp_lines)
    corroborations = [
        msg for cond, msg in (
            (sig["rt_reg_hit"], "runtime regression / exception observed on altered symbol"),
            (sig["survived_diff"], "surviving semantic-diverging mutant on altered guard/boundary"),
            (baseline_tests_failed and (sig["cov_tests"] or not sig["coverage_ran"]), "baseline test suite failed"),
        ) if cond
    ]
    if corroborations:
        base_entry["corroboration"] = corroborations
        base_entry["classification_reason"] = "; ".join(corroborations)
        return "confirmed_regression", base_entry
    has_passing_cov = sig["coverage_ran"] and not baseline_tests_failed and bool(sig["cov_tests"])
    no_rt_fail = not sig["rt_reg_hit"] and not (rt_sig["nonzero_exit"] and has_direct_runtime_signal(rt_sig, vf, sym, ln, end_ln))
    if has_passing_cov and (sig["killed_muts"] or not sig["fn_muts"]) and not sig["survived_diff"] and no_rt_fail:
        base_entry["corroboration"] = [
            f"covered by {len(sig['cov_tests'])} passing test(s)",
            *(["boundary mutant(s) killed by tests"] if sig["killed_muts"] else []),
        ]
        base_entry["classification_reason"] = "Behavioural change covered by passing tests without runtime regression or surviving boundary mutant."
        return "intentional_change", base_entry
    base_entry["classification_reason"] = "Verified behavioural difference lacks corroboration (no failing test, runtime regression, or covering test suite confirming intentionality)."
    return "unresolved_behavioural_difference", base_entry


def _append_mutation_gaps(categories: dict[str, list[dict[str, Any]]], mutation_results: list[MutationResult]) -> None:
    for mr in mutation_results:
        mf = _norm_file(mr.site.file) or mr.site.file
        if mr.status == MutantStatus.SURVIVED:
            witness = (
                mr.semantic_verdict.verified_witness
                if mr.semantic_verdict and mr.semantic_verdict.status == VerdictStatus.DIFFERENT
                else None
            )
            categories["test_gap"].append(
                {
                    "file": mf, "lineno": mr.site.lineno, "orig_src": mr.site.orig_src,
                    "mut_src_segment": mr.mut_src_segment, "evidence_id": mr.evidence_id,
                    "verified_witness": witness,
                    "classification_reason": mr.explanation or "Mutant survived covering tests without EQUIVALENT proof.",
                }
            )
        elif mr.status in (MutantStatus.CRASHED, MutantStatus.TIMEOUT, MutantStatus.UNCOVERED, MutantStatus.UNSUPPORTED):
            categories["unknown_unsupported"].append(
                {
                    "file": mf, "lineno": mr.site.lineno, "status": mr.status.value,
                    "evidence_id": mr.evidence_id, "classification_reason": mr.detail or f"Mutant status {mr.status.value}.",
                }
            )


def _append_trace_gaps(categories: dict[str, list[dict[str, Any]]], runtime_records: list[ExecutionRecord]) -> None:
    for rec in runtime_records:
        if rec.corrupt or rec.truncated or rec.timed_out or rec.interrupted or not rec.complete:
            categories["unknown_unsupported"].append(
                {
                    "file": _norm_file(rec.entry), "run_id": rec.run_id, "status": "incomplete_runtime_trace",
                    "classification_reason": f"Missing-event reasons: {', '.join(rec.missing_event_reasons) or 'incomplete'}",
                }
            )


def _resolve_span_and_entry(
    verdict: SemanticVerdict,
    meta: dict[str, Any],
    project_graph: ProjectGraph | None,
) -> tuple[str, str | None, int | None, int | None, dict[str, Any]]:
    vf = _norm_file(meta.get("file")) or "<unknown>"
    sym, ln, end_ln = meta.get("symbol"), meta.get("lineno"), meta.get("end_lineno")
    if end_ln is None and project_graph is not None and sym:
        for qn, sinfo in project_graph.symbols.items():
            if _norm_file(sinfo.file) == vf and _symbols_match(qn, sym):
                ln, end_ln = ln or sinfo.lineno, sinfo.end_lineno
                break
    entry: dict[str, Any] = {
        "file": vf, "symbol": sym, "lineno": ln, "evidence_id": verdict.evidence_id,
        "status": verdict.status.value, "reason": verdict.reason,
    }
    if verdict.verified_witness is not None:
        entry["verified_witness"] = verdict.verified_witness
    return vf, sym, ln, end_ln or ln, entry


def compute_classification_summary(
    *,
    semantic_verdicts: list[SemanticVerdict],
    semantic_metadata: list[dict[str, Any]],
    mutation_results: list[MutationResult],
    runtime_records: list[ExecutionRecord],
    runtime_comparison: dict[str, Any] | None,
    line_map: dict[tuple[str, int], list[str]],
    imp_lines: set[tuple[str, int]],
    baseline_tests_failed: bool,
    changed_tests_files: list[str],
    impact: ChangeImpact | None,
    project_graph: ProjectGraph | None,
) -> dict[str, Any]:
    """Classify behavioural findings strictly without conflating difference with bug."""
    del changed_tests_files, impact
    categories: dict[str, list[dict[str, Any]]] = {
        "equivalent_refactor": [], "confirmed_regression": [], "intentional_change": [],
        "unresolved_behavioural_difference": [], "test_gap": [], "unknown_unsupported": [],
    }
    rt_sig = extract_runtime_signals(runtime_comparison, runtime_records)
    for idx, verdict in enumerate(semantic_verdicts):
        meta = semantic_metadata[idx] if idx < len(semantic_metadata) else {}
        vf, sym, ln, end_ln, base_entry = _resolve_span_and_entry(verdict, meta, project_graph)
        if verdict.status == VerdictStatus.EQUIVALENT:
            bucket, entry = _classify_equivalent_entry(base_entry, verdict, rt_sig, vf, sym, ln, end_ln)
        elif verdict.status != VerdictStatus.DIFFERENT or verdict.verified_witness is None:
            base_entry["classification_reason"] = f"Semantic verdict is {verdict.status.value}."
            bucket, entry = "unknown_unsupported", base_entry
        else:
            bucket, entry = _classify_different_entry(
                base_entry, verdict, vf=vf, sym=sym, ln=ln, end_ln=end_ln, rt_sig=rt_sig,
                mutation_results=mutation_results, line_map=line_map, imp_lines=imp_lines,
                baseline_tests_failed=baseline_tests_failed,
            )
        categories[bucket].append(entry)
    _append_mutation_gaps(categories, mutation_results)
    _append_trace_gaps(categories, runtime_records)
    return {"counts": {k: len(v) for k, v in categories.items()}, "categories": categories}
