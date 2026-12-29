"""Registered cross-system contradiction detection rules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

from tracelens.contracts import (
    Contradiction,
    EpistemicStatus,
    EvidenceEdge,
    EvidenceNode,
    MutantStatus,
    MutationResult,
    VerdictStatus,
)
from tracelens.correlation.graph_utils import (
    _BASELINE_INFO_REASONS,
    _as_dict,
    _contra_id,
    _ev_id,
    _is_incomplete_runtime,
    _norm_file,
    _norm_symbol,
    _parse_runtime_comparison_refs,
    _symbols_match,
)
from tracelens.correlation.registry import register_contradiction_rule, run_contradiction_rules
from tracelens.security import RedactionPolicy


@dataclass
class _ContradictionContext:
    policy: RedactionPolicy
    node_list: list[EvidenceNode]
    runtime_comparison: dict[str, Any] | None
    runtime_records: Sequence[Any] | None
    equiv_nodes: list[EvidenceNode] = field(default_factory=list)
    diff_verified_nodes: list[EvidenceNode] = field(default_factory=list)
    mut_survived_nodes: list[EvidenceNode] = field(default_factory=list)
    mut_killed_nodes: list[EvidenceNode] = field(default_factory=list)
    runtime_div_nodes: list[EvidenceNode] = field(default_factory=list)
    incomplete_runtime_nodes: list[EvidenceNode] = field(default_factory=list)
    unchanged_runtime_nodes: list[EvidenceNode] = field(default_factory=list)
    refactor_nodes: list[EvidenceNode] = field(default_factory=list)
    history_nodes: list[EvidenceNode] = field(default_factory=list)
    contradictions: list[Contradiction] = field(default_factory=list)
    seen_keys: set[tuple[str, tuple[str, ...]]] = field(default_factory=set)

    def add(self, category: str, ev_ids: Sequence[str], summary: str, severity: str = "warning") -> None:
        ordered = tuple(dict.fromkeys(str(e) for e in ev_ids if e))
        key = (category, tuple(sorted(ordered)))
        if key in self.seen_keys:
            return
        self.seen_keys.add(key)
        clean_sum = self.policy.redact_text(summary)
        self.contradictions.append(Contradiction(_contra_id(category, ordered, clean_sum), ordered, category, clean_sum, severity))


def _index_single_node(ctx: _ContradictionContext, n: EvidenceNode) -> None:
    p = n.payload or {}
    st, cls = str(p.get("verdict_status") or p.get("status") or ""), str(p.get("classification") or "")
    if n.kind in ("semantic_verdict", "history_diff", "evolution_step", "refactor_item"):
        if st == VerdictStatus.EQUIVALENT.value or cls in ("equivalent_refactor", "EQUIVALENT_REFACTOR"):
            ctx.equiv_nodes.append(n)
        elif st == VerdictStatus.DIFFERENT.value and (p.get("verified_witness") is not None or n.epistemic_status == EpistemicStatus.INDEPENDENTLY_VERIFIED):
            ctx.diff_verified_nodes.append(n)
    if n.kind == "mutation_result":
        if str(p.get("mutant_status") or "") == MutantStatus.SURVIVED.value:
            ctx.mut_survived_nodes.append(n)
        elif str(p.get("mutant_status") or "") == MutantStatus.KILLED.value:
            ctx.mut_killed_nodes.append(n)
    if n.kind == "runtime_comparison":
        labels = [str(lb) for lb in (p.get("labels") or ())]
        if any(lb in ("Behavioural difference", "Potential regression") for lb in labels):
            ctx.runtime_div_nodes.append(n)
        if any("unchanged" in lb.lower() for lb in labels):
            ctx.unchanged_runtime_nodes.append(n)
        mer = p.get("missing_event_reasons") or {}
        if isinstance(mer, dict) and any(str(r) not in _BASELINE_INFO_REASONS for r in [*(mer.get("previous") or ()), *(mer.get("current") or ())]):
            ctx.incomplete_runtime_nodes.append(n)
    if n.kind == "runtime_record":
        if p.get("incomplete"):
            ctx.incomplete_runtime_nodes.append(n)
        if p.get("exceptions"):
            ctx.runtime_div_nodes.append(n)
    if n.kind == "refactor_item":
        ctx.refactor_nodes.append(n)
    if n.kind in ("history_diff", "evolution_step"):
        ctx.history_nodes.append(n)


def _index_contradiction_nodes(ctx: _ContradictionContext) -> None:
    for n in ctx.node_list:
        _index_single_node(ctx, n)
    if ctx.runtime_comparison and not any(n.kind == "runtime_comparison" for n in ctx.node_list):
        rc_id = _ev_id("C", {"kind": "runtime_comparison", "labels": ctx.runtime_comparison.get("labels", [])})
        labels = [str(lb) for lb in (ctx.runtime_comparison.get("labels") or ())]
        if any(lb in ("Behavioural difference", "Potential regression") for lb in labels):
            refs = [{"file": f, "symbol": s, "lineno": ln, "text": txt} for f, s, ln, txt in _parse_runtime_comparison_refs(ctx.runtime_comparison)]
            ctx.runtime_div_nodes.append(EvidenceNode(rc_id, "C", EpistemicStatus.CORRELATED, "runtime_comparison", "Runtime comparison", ", ".join(labels), payload={"labels": labels, "refs": refs, "missing_event_reasons": ctx.runtime_comparison.get("missing_event_reasons", {})}))
        if any("unchanged" in lb.lower() for lb in labels):
            ctx.unchanged_runtime_nodes.append(EvidenceNode(rc_id, "C", EpistemicStatus.CORRELATED, "runtime_comparison", "Runtime comparison", ", ".join(labels), payload={"labels": labels, "missing_event_reasons": ctx.runtime_comparison.get("missing_event_reasons", {})}))


@register_contradiction_rule("semantic_vs_runtime_divergence", order=10)
def _rule_semantic_vs_runtime(ctx: _ContradictionContext) -> None:
    for eq_n in ctx.equiv_nodes:
        eq_file, eq_sym = _norm_file(eq_n.file), eq_n.symbol
        if not eq_file or not eq_sym:
            continue
        for rt_n in ctx.runtime_div_nodes:
            matched = (
                any(_norm_file(r.get("file")) == eq_file and _symbols_match(eq_sym, r.get("symbol"), allow_method_co_name=True) for r in ((rt_n.payload or {}).get("refs") or ()))
                if rt_n.kind == "runtime_comparison"
                else any(_norm_file(e.get("file")) == eq_file and _symbols_match(eq_sym, e.get("func"), allow_method_co_name=True) for e in ((rt_n.payload or {}).get("exceptions") or ()))
            )
            if matched:
                ctx.add("semantic_vs_runtime_divergence", (eq_n.evidence_id, rt_n.evidence_id), f"Semantic equivalence claimed for {eq_file}:{_norm_symbol(eq_sym)}, but runtime observed behavioural difference / regression ({rt_n.summary}).", severity="error")


@register_contradiction_rule("semantic_vs_mutation_mismatch", order=20)
def _rule_semantic_vs_mutation(ctx: _ContradictionContext) -> None:
    for dn in ctx.diff_verified_nodes:
        if not (d_file := _norm_file(dn.file)):
            continue
        for mn in ctx.mut_survived_nodes:
            if mn.evidence_id != dn.evidence_id and _norm_file(mn.file) == d_file and ((dn.lineno is not None and mn.lineno is not None and dn.lineno == mn.lineno) or (dn.symbol and mn.symbol and _symbols_match(dn.symbol, mn.symbol, allow_method_co_name=True))):
                ctx.add("semantic_vs_mutation_mismatch", (dn.evidence_id, mn.evidence_id), f"Verified semantic divergence at {d_file}:{dn.lineno or mn.lineno or '?'} ({_norm_symbol(dn.symbol or mn.symbol) or 'guard'}) coincides with SURVIVED mutant '{(mn.payload or {}).get('mut_src_segment', '')}'; covering tests failed to detect divergence.", severity="warning")
    for mn in ctx.mut_killed_nodes:
        mp, m_file = mn.payload or {}, _norm_file(mn.file)
        if str(mp.get("semantic_status", "")) == VerdictStatus.EQUIVALENT.value:
            ctx.add("semantic_vs_mutation_mismatch", (mn.evidence_id,), f"Mutant at {m_file}:{mn.lineno} was KILLED by tests despite semantic verdict EQUIVALENT (possible side-effect, exception, or out-of-domain dependency).", severity="error")
            continue
        for eq_n in ctx.equiv_nodes:
            if _norm_file(eq_n.file) == m_file and ((eq_n.lineno is not None and mn.lineno is not None and eq_n.lineno == mn.lineno) or (eq_n.symbol and mn.symbol and _symbols_match(eq_n.symbol, mn.symbol, allow_method_co_name=True))):
                ctx.add("semantic_vs_mutation_mismatch", (eq_n.evidence_id, mn.evidence_id), f"Semantic EQUIVALENT claim at {m_file}:{mn.lineno or eq_n.lineno} contradicts KILLED mutant ({mp.get('orig_src', '')} -> {mp.get('mut_src_segment', '')}).", severity="error")


@register_contradiction_rule("refactor_vs_history_mismatch", order=30)
def _rule_refactor_vs_history(ctx: _ContradictionContext) -> None:
    def _bucket(c: str) -> str:
        c = c.strip()
        return "equivalent" if c in ("EQUIVALENT_REFACTOR", "equivalent_refactor") else ("different" if c in ("SILENT_BUG_DETECTED", "INTENTIONAL_CHANGE", "behavioural_change_verified") else "unresolved")

    for rn in ctx.refactor_nodes:
        r_file, r_sym, r_cls = _norm_file(rn.file), rn.symbol, str((rn.payload or {}).get("classification", ""))
        if not r_file or not r_sym:
            continue
        r_b = _bucket(r_cls)
        for hn in ctx.history_nodes:
            if _norm_file(hn.file) == r_file and _symbols_match(r_sym, hn.symbol):
                h_cls = str((hn.payload or {}).get("classification", ""))
                h_b = _bucket(h_cls)
                if r_b != h_b:
                    sev = "error" if ("equivalent" in (r_b, h_b) and "different" in (r_b, h_b)) else "warning"
                    ctx.add("refactor_vs_history_mismatch", (rn.evidence_id, hn.evidence_id), f"Refactor verifier classified {r_file}:{_norm_symbol(r_sym)} as '{r_cls}', contradicting historical analysis classification '{h_cls}'.", severity=sev)


@register_contradiction_rule("incomplete_trace_unchanged_claim", order=40)
def _rule_incomplete_trace(ctx: _ContradictionContext) -> None:
    for inc_n in ctx.incomplete_runtime_nodes:
        sig = [str(r) for r in ((inc_n.payload or {}).get("missing_event_reasons") or ()) if str(r) not in _BASELINE_INFO_REASONS]
        reason_desc = ", ".join(sig) if sig else "incomplete/truncated trace"
        for un_n in ctx.unchanged_runtime_nodes:
            ctx.add("incomplete_trace_unchanged_claim", (inc_n.evidence_id, un_n.evidence_id), f"Runtime comparison claimed 'Unchanged' despite incomplete/truncated trace ({reason_desc}).", severity="error")
        if inc_n.kind == "runtime_comparison" and any("unchanged" in str(lb).lower() for lb in ((inc_n.payload or {}).get("labels") or ())):
            ctx.add("incomplete_trace_unchanged_claim", (inc_n.evidence_id,), f"Runtime comparison claimed 'Unchanged' with missing_event_reasons ({reason_desc}).", severity="error")
        traced_files = {_norm_file(f) for f in (inc_n.payload or {}).get("traced_files", ()) if f} | ({_norm_file(inc_n.file)} if inc_n.file else set())
        for eq_n in ctx.equiv_nodes:
            if (ef := _norm_file(eq_n.file)) and ef in traced_files:
                ctx.add("incomplete_trace_unchanged_claim", (inc_n.evidence_id, eq_n.evidence_id), f"Equivalence/unchanged claim on {ef}:{_norm_symbol(eq_n.symbol) or '?'} overlaps incomplete runtime trace ({reason_desc}).", severity="warning")
    for idx, rec in enumerate(ctx.runtime_records or ()):
        rt = _as_dict(rec)
        rt = rt["runtime"] if "runtime" in rt and isinstance(rt["runtime"], dict) else rt
        inc, reasons = _is_incomplete_runtime(rt)
        if inc and ctx.runtime_comparison and any("unchanged" in str(lb).lower() for lb in ctx.runtime_comparison.get("labels", ())):
            rec_id = _ev_id("C", {"kind": "runtime_record", "run_id": rt.get("run_id", idx), "ts": rt.get("timestamp_utc", "")})
            rc_id = _ev_id("C", {"kind": "runtime_comparison", "labels": ctx.runtime_comparison.get("labels", [])})
            sig = [r for r in reasons if r not in _BASELINE_INFO_REASONS]
            ctx.add("incomplete_trace_unchanged_claim", (rec_id, rc_id), f"Runtime comparison claimed 'Unchanged' despite incomplete trace ({', '.join(sig) if sig else 'incomplete/truncated trace'}).", severity="error")


def detect_contradictions(
    nodes: Sequence[EvidenceNode] = (), edges: Sequence[EvidenceEdge] = (), *,
    runtime_comparison: dict[str, Any] | None = None, runtime_records: Sequence[Any] | None = None,
    semantic_verdicts: Sequence[Any] | None = None, mutation_results: Sequence[MutationResult] | None = None,
    historical_analysis: dict[str, Any] | None = None, evolution_timelines: Sequence[Any] | None = None,
    refactor_items: Sequence[Any] | None = None,
) -> tuple[Contradiction, ...]:
    """Detect concrete cross-system contradictions backed by shared provenance."""
    del edges, semantic_verdicts, mutation_results, historical_analysis, evolution_timelines, refactor_items
    ctx = _ContradictionContext(RedactionPolicy(), list(nodes), runtime_comparison, runtime_records)
    _index_contradiction_nodes(ctx)
    run_contradiction_rules(ctx)
    return tuple(ctx.contradictions)
