"""Registered cross-department provenance edge-linking pass."""

from __future__ import annotations

from tracelens.contracts import EvidenceNode
from tracelens.correlation.graph_models import GraphBuildContext
from tracelens.correlation.graph_utils import _norm_file, _norm_symbol, _symbols_match
from tracelens.correlation.registry import register_correlation_pass


def _matches_source_to_node(src_n: EvidenceNode, tgt_n: EvidenceNode) -> str | None:
    sf, tf = _norm_file(src_n.file), _norm_file(tgt_n.file)
    if not sf or not tf or sf != tf:
        return None
    if tgt_n.symbol and src_n.symbol and _symbols_match(src_n.symbol, tgt_n.symbol):
        return f"exact file+symbol match ({sf}:{_norm_symbol(tgt_n.symbol)})"
    if tgt_n.lineno is not None and src_n.lineno is not None:
        end_ln = (src_n.payload or {}).get("end_lineno")
        if isinstance(end_ln, int) and src_n.lineno <= tgt_n.lineno <= end_ln:
            return f"exact file+span containment ({sf}:{tgt_n.lineno} in {src_n.lineno}..{end_ln})"
        if src_n.lineno == tgt_n.lineno:
            return f"exact file+lineno match ({sf}:{tgt_n.lineno})"
    return None


def _link_runtime_edges(ctx: GraphBuildContext, anchors: list[EvidenceNode]) -> None:
    for rt_n in ctx.runtime_record_nodes:
        funcs, excs = (rt_n.payload or {}).get("functions_executed") or (), (rt_n.payload or {}).get("exceptions") or ()
        for sem_n in ctx.semantic_nodes:
            sf = _norm_file(sem_n.file)
            if not sf or not sem_n.symbol:
                continue
            if m_fn := next((fn for fp, fn in funcs if _norm_file(fp) == sf and _symbols_match(sem_n.symbol, fn, allow_method_co_name=True)), None):
                ctx.add_edge(sem_n.evidence_id, rt_n.evidence_id, "reproduces", f"Semantic -> Runtime: exact file+symbol ({sf}:{m_fn})", (sf, m_fn))
            elif m_exc := next((e for e in excs if _norm_file(e.get("file")) == sf and _symbols_match(sem_n.symbol, e.get("func"), allow_method_co_name=True)), None):
                ctx.add_edge(sem_n.evidence_id, rt_n.evidence_id, "reproduces", f"Semantic -> Runtime exception: exact file+symbol ({sf}:{m_exc.get('func')})", (sf, str(m_exc.get("func"))))
        for src_n in anchors:
            sf = _norm_file(src_n.file)
            if sf and src_n.symbol and any(_norm_file(fp) == sf and _symbols_match(src_n.symbol, fn, allow_method_co_name=True) for fp, fn in funcs):
                ctx.add_edge(src_n.evidence_id, rt_n.evidence_id, "observed_in", f"Source -> Runtime: exact file+symbol ({sf}:{_norm_symbol(src_n.symbol)})", (sf, _norm_symbol(src_n.symbol) or ""))
    if ctx.runtime_cmp_node is not None:
        for ref in (ctx.runtime_cmp_node.payload or {}).get("refs") or ():
            rf, rs, rln = _norm_file(ref.get("file")), ref.get("symbol"), ref.get("lineno")
            if not rf:
                continue
            for sem_n in ctx.semantic_nodes:
                if _norm_file(sem_n.file) == rf and ((rs and sem_n.symbol and _symbols_match(sem_n.symbol, rs, allow_method_co_name=True)) or (rln is not None and sem_n.lineno == rln)):
                    ctx.add_edge(sem_n.evidence_id, ctx.runtime_cmp_node.evidence_id, "reproduces", f"Semantic -> RuntimeComparison: exact file+symbol/line ({rf}:{rs or rln})", (rf, str(rs or rln)))


def _link_mutation_edges(ctx: GraphBuildContext, anchors: list[EvidenceNode]) -> None:
    for mn in ctx.mutation_nodes:
        mf, sv_eid = _norm_file(mn.file), (mn.payload or {}).get("semantic_evidence_id")
        for src_n in anchors:
            if just := _matches_source_to_node(src_n, mn):
                ctx.add_edge(src_n.evidence_id, mn.evidence_id, "tests", f"Source -> Mutation: {just}", (mf or "", str(mn.lineno or "")))
        for sem_n in ctx.semantic_nodes:
            if sv_eid and sem_n.evidence_id == sv_eid:
                ctx.add_edge(sem_n.evidence_id, mn.evidence_id, "tests", f"Semantic -> Mutation: shared evidence_id {sv_eid}", (sv_eid,))
            elif mf and _norm_file(sem_n.file) == mf and ((sem_n.lineno is not None and mn.lineno is not None and sem_n.lineno == mn.lineno) or (sem_n.symbol and mn.symbol and _symbols_match(sem_n.symbol, mn.symbol))):
                ctx.add_edge(sem_n.evidence_id, mn.evidence_id, "tests", f"Semantic -> Mutation: exact file+symbol/line ({mf}:{mn.lineno or sem_n.symbol})", (mf, str(mn.lineno or sem_n.symbol)))


def _link_history_edges(ctx: GraphBuildContext, anchors: list[EvidenceNode]) -> None:
    for hn in ctx.history_nodes:
        hf = _norm_file(hn.file)
        for src_n in anchors:
            if hn.commit and src_n.commit and hn.commit == src_n.commit and hf and _norm_file(src_n.file) == hf:
                ctx.add_edge(hn.evidence_id, src_n.evidence_id, "introduces", f"History -> Source: commit {hn.commit[:8]} on {hf}", (hn.commit, hf))
            elif hf and _norm_file(src_n.file) == hf and hn.symbol and src_n.symbol and _symbols_match(hn.symbol, src_n.symbol):
                ctx.add_edge(hn.evidence_id, src_n.evidence_id, "introduces", f"History -> Source: exact file+symbol ({hf}:{_norm_symbol(hn.symbol)})", (hf, _norm_symbol(hn.symbol) or ""))
        for sem_n in ctx.semantic_nodes:
            if hn.commit and sem_n.commit and hn.commit == sem_n.commit and (not hf or _norm_file(sem_n.file) == hf):
                ctx.add_edge(hn.evidence_id, sem_n.evidence_id, "verifies", f"History -> Semantic: shared commit {hn.commit[:8]}", (hn.commit,))
            elif hf and _norm_file(sem_n.file) == hf and ((hn.symbol and sem_n.symbol and _symbols_match(hn.symbol, sem_n.symbol)) or (hn.lineno is not None and sem_n.lineno is not None and hn.lineno == sem_n.lineno)):
                ctx.add_edge(hn.evidence_id, sem_n.evidence_id, "verifies", f"History -> Semantic: exact file+symbol/line ({hf}:{_norm_symbol(hn.symbol) or hn.lineno})", (hf, str(_norm_symbol(hn.symbol) or hn.lineno)))
        for rt_n in ctx.runtime_record_nodes:
            if hf and hn.symbol and any(_norm_file(fp) == hf and _symbols_match(hn.symbol, fn, allow_method_co_name=True) for fp, fn in ((rt_n.payload or {}).get("functions_executed") or ())):
                ctx.add_edge(hn.evidence_id, rt_n.evidence_id, "reproduces", f"History -> Runtime: exact file+symbol ({hf}:{_norm_symbol(hn.symbol)})", (hf, _norm_symbol(hn.symbol) or ""))
        for mn in ctx.mutation_nodes:
            if hf and _norm_file(mn.file) == hf and ((hn.symbol and mn.symbol and _symbols_match(hn.symbol, mn.symbol)) or (hn.lineno is not None and mn.lineno is not None and hn.lineno == mn.lineno)):
                ctx.add_edge(hn.evidence_id, mn.evidence_id, "tests", f"History -> Mutation: exact file+symbol/line ({hf}:{_norm_symbol(hn.symbol) or mn.lineno})", (hf, str(_norm_symbol(hn.symbol) or mn.lineno)))


@register_correlation_pass("provenance_edges", order=70)
def run_provenance_edges_pass(ctx: GraphBuildContext) -> None:
    """Link Source, Semantic, Runtime, Mutation, History, and Refactor nodes with strict provenance."""
    anchors = [*ctx.source_span_nodes, *ctx.source_symbol_nodes.values()]
    for sem_n in ctx.semantic_nodes:
        for src_n in anchors:
            if just := _matches_source_to_node(src_n, sem_n):
                ctx.add_edge(src_n.evidence_id, sem_n.evidence_id, "models", f"Source -> Semantic: {just}", (sem_n.file or "", sem_n.symbol or str(sem_n.lineno or "")))
    _link_runtime_edges(ctx, anchors)
    _link_mutation_edges(ctx, anchors)
    _link_history_edges(ctx, anchors)
    for rn in ctx.refactor_nodes:
        rf = _norm_file(rn.file)
        for src_n in anchors:
            if just := _matches_source_to_node(src_n, rn):
                ctx.add_edge(src_n.evidence_id, rn.evidence_id, "verifies", f"Source -> Refactor: {just}", (rf or "", rn.symbol or ""))
        for hn in ctx.history_nodes:
            if rf and _norm_file(hn.file) == rf and rn.symbol and hn.symbol and _symbols_match(rn.symbol, hn.symbol):
                ctx.add_edge(hn.evidence_id, rn.evidence_id, "verifies", f"History -> Refactor: exact file+symbol ({rf}:{_norm_symbol(rn.symbol)})", (rf, _norm_symbol(rn.symbol) or ""))
