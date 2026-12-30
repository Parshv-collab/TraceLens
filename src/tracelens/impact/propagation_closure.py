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
    find_fn_node,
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


@dataclass(frozen=True)
class _SnapshotClosure:
    fwd: dict[str, ForwardingHelper]
    sig_tuple: tuple[Any, ...]
    root_aliases: dict[str, str]
    truncated_helpers: frozenset[str]


def _fn_src_slice(src: str, qual_name: str) -> str:
    fn, _ = find_fn_node(src, qual_name)
    if fn is None:
        return ""
    lines = src.splitlines()
    end = getattr(fn, "end_lineno", fn.lineno) or fn.lineno
    return "\n".join(lines[fn.lineno - 1 : end])


def _resolve_symbol_in_snapshot(mb: ModuleBindings, cname: str, idx: RepoEffectIndex, max_hops: int = 4) -> str:
    cur_mb, cur_name = mb, cname
    for _ in range(max_hops):
        head, dot, tail = cur_name.partition(".")
        if not dot and head in cur_mb.local_fns:
            return f"{cur_mb.mod_name}:{head}"
        aliased = cur_mb.aliases.get(head)
        if not aliased:
            if not dot:
                return f"{cur_mb.mod_name}:{head}"
            return f"{head}:{tail}" if head in idx.mod_to_file else cname
        target = f"{aliased}.{tail}" if dot else aliased
        if "." not in target:
            return target
        tgt_mod, _, tgt_mem = target.rpartition(".")
        rel = idx.mod_to_file.get(tgt_mod, "")
        nxt_mb = idx.bindings_for_file(rel) if rel else None
        if nxt_mb is None:
            return f"{tgt_mod}:{tgt_mem}" if tgt_mod in idx.mod_to_file else target
        cur_mb, cur_name = nxt_mb, tgt_mem
    return f"{cur_mb.mod_name}:{cur_name}"


def _make_forwarding_helper(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef, fn_src: str, sym: str, call_name: str,
    src_full: str, qual_name: str, aliases: dict[str, str], is_pure: bool,
) -> ForwardingHelper:
    ret_expr = None
    if fn_src and is_pure:
        try:
            ret_expr = ast.parse(lift_function(fn_src).expression_src, mode="eval").body
        except (UnsupportedFunctionError, SyntaxError):
            ret_expr = None
    sig = extract_callee_signature(src_full, qual_name)
    params = sig.all_named_params if sig is not None else tuple(a.arg for a in (*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs))
    return ForwardingHelper(name=call_name, params=params, fn_node=fn_node, return_expr=ret_expr, sig=sig, sym=sym, aliases=aliases, is_pure=is_pure)


def _visit_closure_node(
    sym: str, rel_f: str, depth: int, call_name: str, callee_sym: str,
    idx: RepoEffectIndex, sources: dict[str, str], max_depth: int, seen: set[str],
    q: deque[tuple[str, str, int, str]], fwd: dict[str, ForwardingHelper],
    root_aliases: dict[str, str], truncated: set[str],
) -> tuple[Any, ...] | None:
    if sym in seen or (mb := idx.bindings_for_file(rel_f)) is None:
        return None
    seen.add(sym)
    qual = sym.split(":", 1)[1] if ":" in sym else sym
    src_full = sources.get(rel_f, "")
    fn_src = _fn_src_slice(src_full, qual)
    eff_prof = analyze_repo_symbol_effects(sym, sources, index=idx)
    eff_dig = tuple((f.kind.value, f.label, f.call_chain) for f in eff_prof.findings)
    is_pure = not eff_prof.has_blocking_sinks and not eff_prof.has_state_mutation and not eff_prof.has_unresolved_dynamic
    res_map, local_aliases = [], {}
    if fn_node := find_fn_node(src_full, qual)[0]:
        for cname in sorted({cn for n in ast.walk(fn_node) if isinstance(n, ast.Call) and (cn := dotted_name(n.func))}):
            tgt = _resolve_symbol_in_snapshot(mb, cname, idx)
            res_map.append((cname, tgt))
            local_aliases[cname] = tgt
            tmod = tgt.partition(":")[0] if ":" in tgt else ""
            if ":" in tgt and tgt != callee_sym and (tf := idx.mod_to_file.get(tmod, "")):
                if depth < max_depth and tgt not in seen:
                    q.append((tgt, tf, depth + 1, cname.rsplit(".", 1)[-1]))
                elif depth >= max_depth and tgt not in seen:
                    truncated.add(tgt)
        if depth == 0:
            root_aliases.update(local_aliases)
        if depth > 0 and sym != callee_sym:
            fwd[sym] = _make_forwarding_helper(fn_node, fn_src, sym, call_name or qual, src_full, qual, local_aliases, is_pure)
    return (sym, rel_f, fn_src, tuple(res_map), eff_dig)


def _snapshot_closure_info(
    caller_sym: str, caller_file: str, callee_sym: str, idx: RepoEffectIndex, sources: dict[str, str], *, max_depth: int = 2,
) -> _SnapshotClosure:
    """Resolve reachable local/imported helpers, ASTs, dotted targets, and P2 effects within one snapshot."""
    fwd: dict[str, ForwardingHelper] = {}
    closure_sig: list[tuple[Any, ...]] = []
    root_aliases: dict[str, str] = {}
    truncated: set[str] = set()
    q: deque[tuple[str, str, int, str]] = deque([(caller_sym, caller_file, 0, "")])
    seen: set[str] = set()
    while q:
        sym, rel_f, depth, call_name = q.popleft()
        entry = _visit_closure_node(sym, rel_f, depth, call_name, callee_sym, idx, sources, max_depth, seen, q, fwd, root_aliases, truncated)
        if entry is not None:
            closure_sig.append(entry)
    return _SnapshotClosure(fwd, tuple(closure_sig), root_aliases, frozenset(truncated))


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
    return replace(base, var_types={**base.var_types, **target.param_sorts}) if target.param_sorts else base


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
    reasons = list(diff_reasons)
    if old_caller_sig is None and new_caller_sig is not None:
        reasons.append("caller_missing_in_old")
    elif new_caller_sig is None and old_caller_sig is not None:
        reasons.append("caller_missing_in_new")
    diag = "; ".join(dict.fromkeys(reasons))
    primary = cands[0][2] if cands else cs_new
    exh_unsat = cs_old.exhaustive_unreachable and cs_new.exhaustive_unreachable
    const_miss = cs_old.constant_mismatch and cs_new.constant_mismatch
    inv_st = "cfg_unsat_unreachable" if exh_unsat else (primary.inversion_status if (cands or primary.inversion_status != "cfg_unsat_unreachable") else "cfg_partial_unsat")
    if old_caller_sig is None and new_caller_sig is not None:
        inv_st = "caller_only_in_new"
    elif new_caller_sig is None and old_caller_sig is not None:
        inv_st = "caller_only_in_old"
    elif not cands and primary.caller_input is not None:
        ok_o, r_o = validate_caller_accepts_candidate(old_caller_sig, primary.caller_input)
        ok_n, r_n = validate_caller_accepts_candidate(new_caller_sig, primary.caller_input)
        if not (ok_o and ok_n):
            inv_st = "unsupported_construct" if ("Unsupported" in r_o or "Unsupported" in r_n) else "snapshot_incompatible_caller"
    comb_diag = {**primary.diagnostics, "shared_diagnostic": diag, "shared_reused": False, "old_inversion_status": cs_old.inversion_status, "new_inversion_status": cs_new.inversion_status, "old_candidate": cs_old.caller_input, "new_candidate": cs_new.caller_input}
    comb = CallSiteAnalysis(cs_old.has_call_site or cs_new.has_call_site, cs_old.return_used or cs_new.return_used, cs_old.caught_in_try or cs_new.caught_in_try, const_miss, inv_st, cands[0][1] if cands else None, primary.arg_mapping_summary, exh_unsat, primary.param_provenance, diag, diagnostics=comb_diag)
    return DualCallSiteAnalysis(cs_old, cs_new, cands, False, diag, comb)


def _build_shared_dual(
    cs: CallSiteAnalysis, old_sig: CalleeSignature | None, new_sig: CalleeSignature | None, tag: str,
) -> DualCallSiteAnalysis:
    cands = _filter_compatible([("shared", cs.caller_input, cs)], old_sig, new_sig)
    comb = CallSiteAnalysis(cs.has_call_site, cs.return_used, cs.caught_in_try, cs.constant_mismatch, cs.inversion_status, cands[0][1] if cands else None, cs.arg_mapping_summary, cs.exhaustive_unreachable, cs.param_provenance, tag, diagnostics={**cs.diagnostics, "shared_diagnostic": tag, "shared_reused": True})
    return DualCallSiteAnalysis(cs, cs, cands, True, tag, comb)


def analyze_caller_pair(
    *, caller_sym: str, caller_file: str, callee_sym: str, callee_file: str,
    old_tree: dict[str, str], new_tree: dict[str, str], old_eff: RepoEffectIndex, new_eff: RepoEffectIndex,
    old_target: InversionTargetSpec, new_target: InversionTargetSpec,
    old_callee_file: str | None = None, old_caller_file: str | None = None,
    old_caller_sym: str | None = None, old_callee_sym: str | None = None,
    dom: DomainAssumption | None = None, runtime_seeds: dict[str, Any] | None = None, old_runtime_seeds: dict[str, Any] | None = None,
) -> DualCallSiteAnalysis:
    """Independently analyse `(old, new)` caller snapshots with strict Tier A/B shared-inversion gating."""
    o_csym, o_cfile = old_caller_sym or caller_sym, old_caller_file or caller_file
    o_eesym, o_eefile = old_callee_sym or callee_sym, old_callee_file or callee_file
    cqual_new, cqual_old = (caller_sym.split(":", 1)[1] if ":" in caller_sym else caller_sym), (o_csym.split(":", 1)[1] if ":" in o_csym else o_csym)
    ee_short_new = (callee_sym.split(":", 1)[1] if ":" in callee_sym else callee_sym).rsplit(".", 1)[-1]
    ee_short_old = (o_eesym.split(":", 1)[1] if ":" in o_eesym else o_eesym).rsplit(".", 1)[-1]
    old_src, new_src = old_tree.get(o_cfile, ""), new_tree.get(caller_file, "")
    old_fn, new_fn = _fn_src_slice(old_src, cqual_old), _fn_src_slice(new_src, cqual_new)
    old_csig = extract_callee_signature(old_tree.get(o_eefile, ""), o_eesym.split(":", 1)[1] if ":" in o_eesym else o_eesym)
    new_csig = extract_callee_signature(new_tree.get(callee_file, ""), callee_sym.split(":", 1)[1] if ":" in callee_sym else callee_sym)
    old_caller_sig, new_caller_sig = extract_callee_signature(old_src, cqual_old), extract_callee_signature(new_src, cqual_new)
    o_seeds = old_runtime_seeds if old_runtime_seeds is not None else runtime_seeds
    if old_fn == new_fn and old_src == new_src and (old_csig.digest() if old_csig else None) == (new_csig.digest() if new_csig else None) and old_target.digest() == new_target.digest() and o_seeds == runtime_seeds:
        tier_a = analyze_call_site(new_src, cqual_new, ee_short_new, new_csig or (), new_target.witness, allow_tier_b=False, dom=_target_domain(dom, new_target), runtime_seeds=runtime_seeds)
        if _tier_a_is_purely_local(tier_a):
            return _build_shared_dual(tier_a, old_caller_sig, new_caller_sig, "shared_tier_a_identical")
    old_cl = _snapshot_closure_info(o_csym, o_cfile, o_eesym, old_eff, old_tree)
    new_cl = _snapshot_closure_info(caller_sym, caller_file, callee_sym, new_eff, new_tree)
    diff_reasons = _compare_snapshot_closures(old_fn, new_fn, old_csig, new_csig, old_target, new_target, old_cl.sig_tuple, new_cl.sig_tuple)
    if o_seeds != runtime_seeds:
        diff_reasons.append("snapshot_runtime_seeds_differ")
    if not diff_reasons:
        shared = analyze_call_site(new_src, cqual_new, ee_short_new, new_csig or (), new_target.witness, forwarding_helpers=new_cl.fwd, dom=_target_domain(dom, new_target), runtime_seeds=runtime_seeds, caller_aliases=new_cl.root_aliases, callee_sym=callee_sym, truncated_helpers=new_cl.truncated_helpers)
        return _build_shared_dual(shared, old_caller_sig, new_caller_sig, "shared_tier_b_closure_identical")
    cs_new = analyze_call_site(new_src, cqual_new, ee_short_new, new_csig or (), new_target.witness, forwarding_helpers=new_cl.fwd, dom=_target_domain(dom, new_target), runtime_seeds=runtime_seeds, caller_aliases=new_cl.root_aliases, callee_sym=callee_sym, truncated_helpers=new_cl.truncated_helpers)
    cs_old = analyze_call_site(old_src, cqual_old, ee_short_old, old_csig or (), old_target.witness, forwarding_helpers=old_cl.fwd, dom=_target_domain(dom, old_target), runtime_seeds=o_seeds, caller_aliases=old_cl.root_aliases, callee_sym=o_eesym, truncated_helpers=old_cl.truncated_helpers)
    return _merge_independent_dual(cs_old, cs_new, old_caller_sig, new_caller_sig, diff_reasons)
