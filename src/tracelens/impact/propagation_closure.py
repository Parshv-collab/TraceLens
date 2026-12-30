"""Dual-snapshot (old/new) closure resolution and shared-inversion gate for Stage 3.1 P3."""

from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass, field, replace
from typing import Any

from tracelens.contracts import DomainAssumption
from tracelens.impact.propagation_ast import CallSiteAnalysis, analyze_call_site
from tracelens.impact.propagation_binding import (
    CalleeSignature,
    extract_callee_signature,
    validate_caller_accepts_candidate,
)
from tracelens.impact.propagation_cfg import ForwardingHelper
from tracelens.semantic.effect_bindings import ModuleBindings, dotted_name
from tracelens.semantic.effect_scope import RepoEffectIndex, analyze_repo_symbol_effects
from tracelens.semantic.function_lift import UnsupportedFunctionError, lift_function


@dataclass(frozen=True)
class InversionTargetSpec:
    """Explicit witness, sort, constraint, and outcome target being inverted."""

    witness: dict[str, Any] = field(default_factory=dict)
    param_sorts: dict[str, str] = field(default_factory=dict)
    constraints: tuple[str, ...] = ()
    outcome_kind: str = "divergence"

    def digest(self) -> tuple[Any, ...]:
        w_items = tuple((k, type(v).__qualname__, repr(v)) for k, v in sorted(self.witness.items()))
        s_items = tuple(sorted(self.param_sorts.items()))
        return (w_items, s_items, tuple(self.constraints), self.outcome_kind)


@dataclass(frozen=True)
class DualCallSiteAnalysis:
    """Independent `(old, new)` call-site inversions plus shared-gate diagnostic."""

    old_analysis: CallSiteAnalysis
    new_analysis: CallSiteAnalysis
    candidates: tuple[tuple[str, dict[str, Any], CallSiteAnalysis], ...]
    shared_reused: bool
    shared_diagnostic: str
    combined: CallSiteAnalysis


def _fn_src_slice(src: str, short_name: str) -> str:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return ""
    lines = src.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == short_name:
            end = getattr(node, "end_lineno", node.lineno) or node.lineno
            return "\n".join(lines[node.lineno - 1 : end])
    return ""


def _resolve_import_target_in_snapshot(mb: ModuleBindings, name: str, idx: RepoEffectIndex, max_hops: int = 3) -> str:
    cur_mb, cur_name = mb, name
    for _ in range(max_hops):
        if cur_name in cur_mb.local_fns:
            return f"{cur_mb.mod_name}:{cur_name}"
        aliased = cur_mb.aliases.get(cur_name)
        if not aliased:
            return f"{cur_mb.mod_name}:{cur_name}"
        if "." not in aliased:
            return aliased
        tgt_mod, _, tgt_mem = aliased.rpartition(".")
        rel = idx.mod_to_file.get(tgt_mod, "")
        nxt_mb = idx.bindings_for_file(rel) if rel else None
        if nxt_mb is None:
            return aliased
        cur_mb, cur_name = nxt_mb, tgt_mem
    return f"{cur_mb.mod_name}:{cur_name}"


def _make_forwarding_helper(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, fn_src: str, call_name: str) -> ForwardingHelper:
    ret_expr = None
    if fn_src:
        try:
            ret_expr = ast.parse(lift_function(fn_src).expression_src, mode="eval").body
        except (UnsupportedFunctionError, SyntaxError):
            ret_expr = None
    params = tuple(a.arg for a in (*fn_node.args.posonlyargs, *fn_node.args.args) if a.arg not in ("self", "cls"))
    return ForwardingHelper(name=call_name, params=params, fn_node=fn_node, return_expr=ret_expr)


def _snapshot_closure_info(
    caller_sym: str, caller_file: str, callee_sym: str, idx: RepoEffectIndex, sources: dict[str, str],
    *, max_depth: int = 2,
) -> tuple[dict[str, ForwardingHelper], tuple[Any, ...], str]:
    """Resolve reachable local/imported helpers, ASTs, target bindings, and P2 effects within one snapshot."""
    fwd: dict[str, ForwardingHelper] = {}
    closure_sig: list[tuple[Any, ...]] = []
    q: deque[tuple[str, str, int, str]] = deque([(caller_sym, caller_file, 0, "")])
    seen: set[str] = set()
    while q:
        sym, rel_f, depth, call_name = q.popleft()
        if sym in seen or (mb := idx.bindings_for_file(rel_f)) is None:
            continue
        seen.add(sym)
        cshort = sym.split(":", 1)[1].rsplit(".", 1)[-1] if ":" in sym else sym
        fn_src = _fn_src_slice(sources.get(rel_f, ""), cshort)
        eff_prof = analyze_repo_symbol_effects(sym, sources, index=idx)
        eff_dig = tuple((f.kind.value, f.label, f.call_chain) for f in eff_prof.findings)
        is_pure = not eff_prof.has_blocking_sinks and not eff_prof.has_state_mutation and not eff_prof.has_unresolved_dynamic
        res_map: list[tuple[str, str]] = []
        if fn_node := mb.local_fns.get(cshort):
            for cname in sorted({cn for n in ast.walk(fn_node) if isinstance(n, ast.Call) and (cn := dotted_name(n.func))}):
                root_call = cname.split(".", 1)[0]
                tgt = _resolve_import_target_in_snapshot(mb, root_call, idx)
                if "." in cname and ":" not in tgt and tgt in idx.mod_to_file:
                    tgt = f"{tgt}:{cname.split('.', 1)[1]}"
                res_map.append((cname, tgt))
                if depth < max_depth and ":" in tgt and tgt != callee_sym and (tf := idx.mod_to_file.get(tgt.partition(":")[0], "")) and tgt not in seen:
                    q.append((tgt, tf, depth + 1, root_call))
            if depth > 0 and is_pure and call_name and not fn_node.args.kwonlyargs and not fn_node.args.vararg and not fn_node.args.kwarg:
                fwd[call_name] = _make_forwarding_helper(fn_node, fn_src, call_name)
        closure_sig.append((sym, rel_f, fn_src, tuple(res_map), eff_dig))
    return fwd, tuple(closure_sig), "|".join(str(x) for x in closure_sig)


def _compare_snapshot_closures(
    old_fn_src: str, new_fn_src: str, old_csig: CalleeSignature | None, new_csig: CalleeSignature | None,
    old_t: InversionTargetSpec, new_t: InversionTargetSpec, old_cl: tuple[Any, ...], new_cl: tuple[Any, ...],
) -> list[str]:
    reasons: list[str] = []
    if old_fn_src != new_fn_src:
        reasons.append("caller_source_changed")
    if (old_csig.digest() if old_csig else None) != (new_csig.digest() if new_csig else None):
        reasons.append("callee_signature_changed")
    if old_t.digest() != new_t.digest():
        reasons.append("inversion_target_changed")
    old_by_sym, new_by_sym = {x[0]: x for x in old_cl}, {x[0]: x for x in new_cl}
    if old_by_sym != new_by_sym:
        _diff_closure_entries(old_by_sym, new_by_sym, reasons)
    return reasons or ["helper_closure_changed"] if (old_cl != new_cl and not reasons) else reasons


def _target_domain(dom: DomainAssumption | None, target: InversionTargetSpec) -> DomainAssumption:
    base = dom or DomainAssumption()
    if not target.param_sorts:
        return base
    return replace(base, var_types={**base.var_types, **target.param_sorts})


def _diff_closure_entries(old_by: dict[str, tuple[Any, ...]], new_by: dict[str, tuple[Any, ...]], reasons: list[str]) -> None:
    if len(old_by) > 1 or len(new_by) > 1:
        for sym in sorted(set(old_by) | set(new_by)):
            eo, en = old_by.get(sym), new_by.get(sym)
            if eo is None or en is None or eo[1] != en[1] or eo[3] != en[3]:
                reasons.append(f"helper_target_resolution_changed:{sym}")
            elif eo[2] != en[2]:
                reasons.append(f"helper_implementation_changed:{sym}")
            if eo and en and eo[4] != en[4]:
                reasons.append(f"helper_effect_profile_changed:{sym}")
    if not reasons and old_by != new_by:
        reasons.append("helper_effect_profile_changed:caller")


def _tier_a_is_purely_local(cs: CallSiteAnalysis) -> bool:
    return cs.has_call_site and cs.inversion_status in ("direct", "linear_invertible", "constant_match", "constant_mismatch")


def _filter_compatible(
    pairs: list[tuple[str, dict[str, Any] | None, CallSiteAnalysis]],
    old_sig: CalleeSignature | None, new_sig: CalleeSignature | None,
) -> tuple[tuple[str, dict[str, Any], CallSiteAnalysis], ...]:
    seen_cands: list[tuple[str, dict[str, Any], CallSiteAnalysis]] = []
    seen_keys: set[str] = set()
    for tag, cand, cs in pairs:
        if cand is None:
            continue
        ok_o, _ = validate_caller_accepts_candidate(old_sig, cand)
        ok_n, _ = validate_caller_accepts_candidate(new_sig, cand)
        if not (ok_o and ok_n):
            continue
        key = repr(sorted((k, type(v).__name__, v) for k, v in cand.items()))
        if key not in seen_keys:
            seen_keys.add(key)
            seen_cands.append((tag, cand, cs))
    return tuple(seen_cands)


def _merge_independent_dual(
    cs_old: CallSiteAnalysis, cs_new: CallSiteAnalysis,
    old_caller_sig: CalleeSignature | None, new_caller_sig: CalleeSignature | None, diff_reasons: list[str],
) -> DualCallSiteAnalysis:
    cands = _filter_compatible([("new", cs_new.caller_input, cs_new), ("old", cs_old.caller_input, cs_old)], old_caller_sig, new_caller_sig)
    diag = "; ".join(dict.fromkeys(diff_reasons))
    primary = cands[0][2] if cands else cs_new
    exh_unsat = cs_old.exhaustive_unreachable and cs_new.exhaustive_unreachable
    const_miss = cs_old.constant_mismatch and cs_new.constant_mismatch
    inv_st = "cfg_unsat_unreachable" if exh_unsat else (primary.inversion_status if (cands or primary.inversion_status != "cfg_unsat_unreachable") else "cfg_partial_unsat")
    comb = CallSiteAnalysis(cs_old.has_call_site or cs_new.has_call_site, cs_old.return_used or cs_new.return_used, cs_old.caught_in_try or cs_new.caught_in_try, const_miss, inv_st, cands[0][1] if cands else None, f"{primary.arg_mapping_summary} [shared_rejected:{diag}]", exh_unsat, primary.param_provenance, diag)
    return DualCallSiteAnalysis(cs_old, cs_new, cands, False, diag, comb)


def analyze_caller_pair(
    *, caller_sym: str, caller_file: str, callee_sym: str, callee_file: str,
    old_tree: dict[str, str], new_tree: dict[str, str],
    old_eff: RepoEffectIndex, new_eff: RepoEffectIndex,
    old_target: InversionTargetSpec, new_target: InversionTargetSpec,
    old_callee_file: str | None = None, dom: DomainAssumption | None = None,
    runtime_seeds: dict[str, Any] | None = None,
) -> DualCallSiteAnalysis:
    """Independently analyse `(old, new)` caller snapshots with strict Tier A/B shared-inversion gating."""
    cshort = caller_sym.split(":", 1)[1].rsplit(".", 1)[-1] if ":" in caller_sym else caller_sym
    ee_short = callee_sym.split(":", 1)[1].rsplit(".", 1)[-1] if ":" in callee_sym else callee_sym
    old_src, new_src = old_tree.get(caller_file, ""), new_tree.get(caller_file, "")
    old_fn, new_fn = _fn_src_slice(old_src, cshort), _fn_src_slice(new_src, cshort)
    old_csig, new_csig = extract_callee_signature(old_tree.get(old_callee_file or callee_file, ""), ee_short), extract_callee_signature(new_tree.get(callee_file, ""), ee_short)
    old_caller_sig, new_caller_sig = extract_callee_signature(old_src, cshort), extract_callee_signature(new_src, cshort)
    if old_fn == new_fn and (old_csig.digest() if old_csig else None) == (new_csig.digest() if new_csig else None) and old_target.digest() == new_target.digest():
        tier_a = analyze_call_site(new_src, cshort, ee_short, new_csig or (), new_target.witness, allow_tier_b=False, dom=_target_domain(dom, new_target), runtime_seeds=runtime_seeds)
        if _tier_a_is_purely_local(tier_a):
            cands = _filter_compatible([("shared", tier_a.caller_input, tier_a)], old_caller_sig, new_caller_sig)
            comb = CallSiteAnalysis(tier_a.has_call_site, tier_a.return_used, tier_a.caught_in_try, tier_a.constant_mismatch, tier_a.inversion_status, cands[0][1] if cands else None, f"{tier_a.arg_mapping_summary} [shared_tier_a_identical]", tier_a.exhaustive_unreachable, tier_a.param_provenance, "shared_tier_a_identical")
            return DualCallSiteAnalysis(tier_a, tier_a, cands, True, "shared_tier_a_identical", comb)
    old_fwd, old_cl, _ = _snapshot_closure_info(caller_sym, caller_file, callee_sym, old_eff, old_tree)
    new_fwd, new_cl, _ = _snapshot_closure_info(caller_sym, caller_file, callee_sym, new_eff, new_tree)
    diff_reasons = _compare_snapshot_closures(old_fn, new_fn, old_csig, new_csig, old_target, new_target, old_cl, new_cl)
    if not diff_reasons:
        shared = analyze_call_site(new_src, cshort, ee_short, new_csig or (), new_target.witness, forwarding_helpers=new_fwd, dom=_target_domain(dom, new_target), runtime_seeds=runtime_seeds)
        cands = _filter_compatible([("shared", shared.caller_input, shared)], old_caller_sig, new_caller_sig)
        comb = CallSiteAnalysis(shared.has_call_site, shared.return_used, shared.caught_in_try, shared.constant_mismatch, shared.inversion_status, cands[0][1] if cands else None, f"{shared.arg_mapping_summary} [shared_tier_b_closure_identical]", shared.exhaustive_unreachable, shared.param_provenance, "shared_tier_b_closure_identical")
        return DualCallSiteAnalysis(shared, shared, cands, True, "shared_tier_b_closure_identical", comb)
    cs_new = analyze_call_site(new_src, cshort, ee_short, new_csig or (), new_target.witness, forwarding_helpers=new_fwd, dom=_target_domain(dom, new_target), runtime_seeds=runtime_seeds)
    cs_old = analyze_call_site(old_src, cshort, ee_short, old_csig or (), old_target.witness, forwarding_helpers=old_fwd, dom=_target_domain(dom, old_target), runtime_seeds=runtime_seeds)
    return _merge_independent_dual(cs_old, cs_new, old_caller_sig, new_caller_sig, diff_reasons)
