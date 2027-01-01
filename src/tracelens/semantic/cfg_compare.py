"""CFG function comparison orchestrator with replay verification."""

from __future__ import annotations

import ast
import itertools
import random
from dataclasses import dataclass, replace
from typing import Any

from tracelens.contracts import DomainAssumption, ReplayOutcome, SemanticVerdict, VerdictStatus
from tracelens.semantic.cfg_eval import eval_func_ast_with_provenance
from tracelens.semantic.cfg_lifter import lift_function_cfg_detailed
from tracelens.semantic.cfg_models import LiftedCfgDetails
from tracelens.semantic.cfg_z3 import try_z3_cfg_solve
from tracelens.semantic.engine import format_domain_summary, infer_witness_origin, make_semantic_evidence_id
from tracelens.semantic.grammar import (
    ExpressionSyntaxError,
    UnsupportedConstructError,
    is_str_container_enabled,
)
from tracelens.semantic.replay import replay_function_in_subprocess
from tracelens.semantic.solver import candidate_values_for_var, outcomes_diverge


@dataclass(frozen=True)
class _CfgCmpMeta:
    old_src: str
    new_src: str
    dom: DomainAssumption
    dom_summary: str
    path_count: int
    exc_modelled: bool
    bounded_cap: bool
    loop_proven: bool
    name_old: str
    name_new: str
    is_method: bool
    allow_safe_builtins: bool
    params: tuple[str, ...] = ()
    defaults: tuple[str | None, ...] = ()
    compare_exc_msg: bool = False


def _outcomes_diverge(
    o1: tuple[bool, Any], o1_explicit: bool, o2: tuple[bool, Any], o2_explicit: bool,
) -> bool:
    """Compare outcomes, using message equality only for explicitly raised exceptions."""
    if o1[0] != o2[0]:
        return True
    if not o1[0] and (o1_explicit or o2_explicit) and "LoopCapExceeded" not in (str(o1[1]), str(o2[1])):
        return outcomes_diverge(o1, o2, compare_exc_message=True)
    return outcomes_diverge(o1, o2, compare_exc_message=False)


def _mk_verdict(
    meta: _CfgCmpMeta, status: VerdictStatus, reason: str, *, backend: str = "none",
    cand: dict[str, Any] | None = None, witness: dict[str, Any] | None = None, replay: ReplayOutcome | None = None,
) -> SemanticVerdict:
    return SemanticVerdict(
        expr_old=meta.old_src, expr_new=meta.new_src, status=status, reason=reason,
        assumptions=meta.dom, solver_backend=backend, solver_candidate=cand,
        verified_witness=witness, replay_outcome=replay, domain_summary=meta.dom_summary,
        path_count=meta.path_count, exceptions_modelled=meta.exc_modelled,
        evidence_id=make_semantic_evidence_id(meta.old_src, meta.new_src, status),
        input_origin=infer_witness_origin(meta.dom, witness) if status == VerdictStatus.DIFFERENT else None,
    )


def _verify_candidate(meta: _CfgCmpMeta, cand: dict[str, Any], backend: str) -> SemanticVerdict:
    req_defs = {"int": 0, "bool": False, "str": "", "float": 0.0, "none": None}
    full_cand = dict(cand)
    for p, df in zip(meta.params, meta.defaults):
        if df is None and p not in full_cand:
            full_cand[p] = req_defs.get(meta.dom.var_types.get(p, "int"), 0)
    replay = replay_function_in_subprocess(
        meta.old_src, meta.new_src, meta.name_old, full_cand,
        allow_safe_builtins=meta.allow_safe_builtins, func_name_new=meta.name_new, is_method=meta.is_method,
    )
    if replay.error is not None:
        return _mk_verdict(meta, VerdictStatus.UNKNOWN, f"Candidate input failed subprocess replay: {replay.error}", backend=backend, cand=full_cand, replay=replay)
    if replay.diverged:
        return _mk_verdict(meta, VerdictStatus.DIFFERENT, "CFG distinguishing input verified by isolated Python function replay.", backend=backend, cand=full_cand, witness=full_cand, replay=replay)
    return _mk_verdict(meta, VerdictStatus.UNKNOWN, "Candidate input did not diverge under isolated Python function replay.", backend=backend, cand=full_cand, replay=replay)


def _deterministic_random_probes(per_var: list[list[Any]], all_vars: tuple[str, ...], max_samples: int = 128) -> list[dict[str, Any]]:
    if not per_var or any(not vals for vals in per_var):
        return []
    rng = random.Random(20261225)
    return [{v: rng.choice(vals) for v, vals in zip(all_vars, per_var)} for _ in range(max_samples)]


def _check_static_and_defaults(d_old: LiftedCfgDetails, d_new: LiftedCfgDetails, meta: _CfgCmpMeta) -> SemanticVerdict | None:
    if len(d_old.extracted.fn_node.args.posonlyargs) != len(d_new.extracted.fn_node.args.posonlyargs):
        return _mk_verdict(meta, VerdictStatus.UNSUPPORTED, "Positional-only parameter boundary (/) differs between old and new signatures.")
    if d_old.extracted.dec_names != d_new.extracted.dec_names:
        return _mk_verdict(meta, VerdictStatus.UNSUPPORTED, f"Function decorators differ: {d_old.extracted.dec_names} vs {d_new.extracted.dec_names}")
    if d_old.extracted.defaults != d_new.extracted.defaults:
        req_params = [p for p, d1, d2 in zip(d_old.extracted.params, d_old.extracted.defaults, d_new.extracted.defaults) if d1 is None or d2 is None]
        for probe_val in (0, 1, -1, 2, None):
            v = _verify_candidate(meta, {p: probe_val for p in req_params}, "cfg-default-replay")
            if v.status == VerdictStatus.DIFFERENT:
                return v
            if not req_params:
                break
        return _mk_verdict(meta, VerdictStatus.UNSUPPORTED, f"Default parameter values differ: {d_old.extracted.defaults} vs {d_new.extracted.defaults}")
    if not meta.bounded_cap and not d_old.has_implicit_try_catch and not d_new.has_implicit_try_catch:
        if d_old.plan.paths == d_new.plan.paths and len(d_old.plan.paths) > 0:
            return _mk_verdict(meta, VerdictStatus.EQUIVALENT, "Lifted CFG path guards and outcomes are structurally identical.", backend="cfg-normalized")
    return None


def _check_zero_params_and_z3(
    d_old: LiftedCfgDetails, d_new: LiftedCfgDetails, all_vars: tuple[str, ...], meta: _CfgCmpMeta,
) -> SemanticVerdict | None:
    if not all_vars:
        o1_ok, o1_val, cap1, ex1 = eval_func_ast_with_provenance(d_old.extracted.fn_node, {}, meta.dom.max_loop_iterations)
        o2_ok, o2_val, cap2, ex2 = eval_func_ast_with_provenance(d_new.extracted.fn_node, {}, meta.dom.max_loop_iterations)
        if not (cap1 or cap2) and _outcomes_diverge((o1_ok, o1_val), ex1, (o2_ok, o2_val), ex2):
            return _verify_candidate(meta, {}, "cfg-const")
        if not meta.bounded_cap and not (cap1 or cap2):
            return _mk_verdict(meta, VerdictStatus.EQUIVALENT, "Zero-parameter functions evaluate identically across proven CFG.", backend="cfg-const")
    z3_kind, z3_reason, z3_cand, z3_unbounded = try_z3_cfg_solve(d_old, d_new, all_vars, meta.dom)
    if z3_kind == "EQUIVALENT" and z3_unbounded and not meta.bounded_cap:
        return _mk_verdict(meta, VerdictStatus.EQUIVALENT, z3_reason, backend="z3-cfg")
    if z3_kind == "CANDIDATE" and z3_cand is not None:
        v = _verify_candidate(meta, z3_cand, "z3-cfg")
        if v.status == VerdictStatus.DIFFERENT:
            return v
    return None


def _probe_combos(
    d_old: LiftedCfgDetails, d_new: LiftedCfgDetails, all_vars: tuple[str, ...],
    per_var: list[list[Any]], meta: _CfgCmpMeta,
) -> tuple[SemanticVerdict | None, int, bool, bool, bool]:
    checked, any_runtime_cap, all_exhaustive, any_truncated = 0, False, True, False
    for combo in itertools.product(*per_var):
        if checked >= 4096:
            all_exhaustive, any_truncated = False, True
            break
        env = dict(zip(all_vars, combo))
        o1_ok, o1_val, cap1, ex1 = eval_func_ast_with_provenance(d_old.extracted.fn_node, env, meta.dom.max_loop_iterations)
        o2_ok, o2_val, cap2, ex2 = eval_func_ast_with_provenance(d_new.extracted.fn_node, env, meta.dom.max_loop_iterations)
        checked += 1
        if cap1 or cap2:
            any_runtime_cap = True
        elif _outcomes_diverge((o1_ok, o1_val), ex1, (o2_ok, o2_val), ex2):
            if (v := _verify_candidate(meta, env, "cfg-boundary")).status == VerdictStatus.DIFFERENT:
                return v, checked, any_runtime_cap, all_exhaustive, any_truncated
    return None, checked, any_runtime_cap, all_exhaustive, any_truncated


def _run_bounded_probes(
    d_old: LiftedCfgDetails, d_new: LiftedCfgDetails, all_vars: tuple[str, ...], meta: _CfgCmpMeta,
) -> SemanticVerdict:
    constants = tuple(sorted(set(d_old.int_constants) | set(d_new.int_constants)))
    str_constants = tuple(sorted(set(d_old.str_constants) | set(d_new.str_constants)))
    has_none = any(isinstance(n, ast.Constant) and n.value is None for n in itertools.chain(ast.walk(d_old.extracted.fn_node), ast.walk(d_new.extracted.fn_node)))
    per_var, all_ex, any_trunc, total_space = [], True, False, 1
    for var in all_vars:
        vals, ex, trunc = candidate_values_for_var(var, meta.dom, constants, has_none=has_none, str_constants=str_constants)
        per_var.append(vals)
        all_ex, any_trunc, total_space = all_ex and ex, any_trunc or trunc, total_space * len(vals)
    checked, any_cap = 0, False
    if all_vars:
        hit, checked, any_cap, ex2, tr2 = _probe_combos(d_old, d_new, all_vars, per_var, meta)
        all_ex, any_trunc = all_ex and ex2, any_trunc or tr2
        if hit is not None:
            return hit
        if not all_ex:
            for env in _deterministic_random_probes(per_var, all_vars):
                o1_ok, o1_val, cap1, ex1 = eval_func_ast_with_provenance(d_old.extracted.fn_node, env, meta.dom.max_loop_iterations)
                o2_ok, o2_val, cap2, ex2 = eval_func_ast_with_provenance(d_new.extracted.fn_node, env, meta.dom.max_loop_iterations)
                checked += 1
                if cap1 or cap2:
                    any_cap = True
                elif _outcomes_diverge((o1_ok, o1_val), ex1, (o2_ok, o2_val), ex2) and (v := _verify_candidate(meta, env, "cfg-probe")).status == VerdictStatus.DIFFERENT:
                    return v
    if all_ex and checked == total_space and not any_cap and not meta.bounded_cap and not any_trunc:
        suffix = " (bounded_exhaustive=True)." if meta.dom.bounded_exhaustive else "."
        return _mk_verdict(meta, VerdictStatus.EQUIVALENT, f"Exhaustively verified across all {checked} combinations in declared finite domain{suffix}", backend="cfg-exhaustive")
    reasons = [f"Checked {checked} CFG probes without confirmed divergence"]
    if meta.bounded_cap and not meta.loop_proven:
        reasons.append(f"loop bound unproven (capped at max_loop_iterations={meta.dom.max_loop_iterations})")
    if any_trunc and not meta.dom.bounded_exhaustive:
        reasons.append("input domain truncated without unbounded Z3 proof or bounded_exhaustive=True")
    if any_cap:
        reasons.append("runtime loop cap hit on probe inputs")
    return _mk_verdict(meta, VerdictStatus.UNKNOWN, "; ".join(reasons) + ".", backend="cfg-boundary")


def compare_functions_cfg(
    func_old_src: str, func_new_src: str, assumptions: DomainAssumption | None = None,
) -> SemanticVerdict:
    """Compare two Python functions/methods via exception-aware CFG lifting, Z3, and replay."""
    dom = assumptions or DomainAssumption()
    dom_base = format_domain_summary(dom)
    try:
        d_old, d_new = lift_function_cfg_detailed(func_old_src, dom), lift_function_cfg_detailed(func_new_src, dom)
    except (ExpressionSyntaxError, UnsupportedConstructError, RecursionError, ValueError, MemoryError) as exc:
        st = VerdictStatus.ERROR if isinstance(exc, ExpressionSyntaxError) else (VerdictStatus.UNKNOWN if isinstance(exc, MemoryError) else VerdictStatus.UNSUPPORTED)
        reason = "Function AST exceeds recursion limit." if isinstance(exc, RecursionError) else ("Analyzer memory limit exceeded." if isinstance(exc, MemoryError) else str(exc))
        return SemanticVerdict(expr_old=func_old_src.strip(), expr_new=func_new_src.strip(), status=st, reason=reason, assumptions=dom, domain_summary=dom_base, exceptions_modelled=dom.allow_exceptions, evidence_id=make_semantic_evidence_id(func_old_src, func_new_src, st))
    p_old, p_new = d_old.plan, d_new.plan
    bounded_cap = p_old.bounded_by_loop_cap or p_new.bounded_by_loop_cap
    loop_proven = (p_old.loop_bound_proven or p_new.loop_bound_proven) and not bounded_cap
    exc_mod = p_old.exceptions_modelled or p_new.exceptions_modelled or dom.allow_exceptions
    ann_types: dict[str, str] = {}
    for fn_n in (d_old.extracted.fn_node, d_new.extracted.fn_node):
        for a in fn_n.args.posonlyargs + fn_n.args.args:
            if a.annotation is not None:
                ann_s = ast.unparse(a.annotation).strip()
                if ann_s in ("int", "bool", "str", "float", "None"):
                    ann_types[a.arg] = "none" if ann_s == "None" else ann_s
    merged_types = {**ann_types, **dom.var_types}
    has_untyped = any(p not in merged_types for p in p_old.params)
    eff_dom = (
        replace(dom, var_types=merged_types, allow_str_container=dom.allow_str_container or ("str" in merged_types.values()) or has_untyped)
        if (merged_types != dom.var_types or (has_untyped and not dom.allow_str_container))
        else dom
    )
    meta = _CfgCmpMeta(
        old_src=func_old_src.strip(), new_src=func_new_src.strip(), dom=eff_dom,
        dom_summary=format_domain_summary(dom, extra=f"bounded_by_loop_cap={bounded_cap}; loop_bound_proven={loop_proven}"),
        path_count=max(len(p_old.paths), len(p_new.paths)), exc_modelled=exc_mod, bounded_cap=bounded_cap, loop_proven=loop_proven,
        name_old=p_old.name, name_new=p_new.name, is_method=p_old.is_method or p_new.is_method,
        allow_safe_builtins=p_old.uses_str_or_container or p_new.uses_str_or_container or is_str_container_enabled(dom) or exc_mod,
        params=d_old.extracted.params, defaults=d_old.extracted.defaults,
    )
    if p_old.params != p_new.params:
        return _mk_verdict(meta, VerdictStatus.UNSUPPORTED, f"Parameter signatures differ: {p_old.params} vs {p_new.params}")
    all_vars = tuple(dict.fromkeys([*p_old.params, *p_old.self_attrs, *p_new.self_attrs]))
    return _check_static_and_defaults(d_old, d_new, meta) or _check_zero_params_and_z3(d_old, d_new, all_vars, meta) or _run_bounded_probes(d_old, d_new, all_vars, meta)
