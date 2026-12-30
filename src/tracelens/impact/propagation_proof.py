"""Auditable formal proof-gate evaluator for P4 PropagationEpistemic.PROVEN."""

from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import dataclass
from typing import Any

from tracelens.contracts import DomainAssumption, PropagationEpistemic, SemanticVerdict
from tracelens.impact.propagation_binding import CalleeSignature, extract_callee_signature, find_fn_node
from tracelens.impact.propagation_cfg import extract_caller_call_paths
from tracelens.impact.propagation_cfg_models import ExtractedCallerCfg
from tracelens.impact.propagation_closure import DualCallSiteAnalysis, _snapshot_closure_info
from tracelens.impact.propagation_proof_z3 import (
    build_proof_certificate,
    check_cfg_divergence_obligations,
    parse_semantic_expressions,
    serialize_proof_sites,
)
from tracelens.semantic.effect_rules import BLOCKING_EFFECT_KINDS, FunctionEffectProfile
from tracelens.semantic.effect_scope import RepoEffectIndex

_Z3_SCALAR_TYPES = frozenset({"bool", "int", "str"})


@dataclass(frozen=True)
class ProofEvaluationResult:
    """Outcome of formal P4 proof-gate evaluation."""

    epistemic: PropagationEpistemic
    unaffected_scope: str | None
    uncertainty: str
    proof_certificate: dict[str, Any]
    alternative_candidate: dict[str, Any] | None = None


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _check_cfg_completeness(
    side: str, cfg: ExtractedCallerCfg, truncated_helpers: frozenset[str], max_queries: int,
) -> dict[str, Any]:
    reasons: list[str] = []
    if not cfg.all_syntactic_calls_accounted:
        reasons.append("syntactic_calls_unaccounted")
    if not cfg.call_sites and cfg.dead_bypassed_calls <= 0:
        reasons.append("no_modeled_call_sites_or_dead_branches")
    for flag, label in (
        (cfg.has_opaque_paths, "opaque_paths"),
        (cfg.has_opaque_exception_paths, "opaque_exception_paths"),
        (cfg.has_opaque_finally, "opaque_finally"),
        (cfg.bounded_by_loop_cap, "bounded_by_loop_cap"),
        (cfg.has_unbounded_loop, "unbounded_loop"),
        (cfg.budget_exhausted, "cfg_budget_exhausted"),
        (cfg.has_deferred_calls, "deferred_calls"),
        (cfg.incomplete_helper_expansion, "incomplete_helper_expansion"),
        (bool(truncated_helpers), "truncated_helpers"),
        (len(cfg.call_sites) > max_queries, "z3_query_budget_exceeded"),
        (any(s.path_opaque for s in cfg.call_sites), "opaque_call_site"),
        (any(s.in_try_block for s in cfg.call_sites), "caught_in_try_block"),
    ):
        if flag:
            reasons.append(label)
    return {
        "obligation_id": f"{side}_cfg_completeness",
        "side": side,
        "kind": "cfg_completeness",
        "discharged": not reasons,
        "z3_status": "n/a",
        "detail": "complete" if not reasons else ", ".join(reasons),
    }


def _check_effect_purity(eff_prof: FunctionEffectProfile) -> dict[str, Any]:
    reasons: list[str] = []
    if eff_prof.has_blocking_sinks:
        reasons.append(f"blocking_sinks:{eff_prof.format_chains(set(BLOCKING_EFFECT_KINDS))}")
    if eff_prof.has_state_mutation:
        reasons.append("global_or_nonlocal_state_mutation")
    if eff_prof.has_unresolved_dynamic:
        reasons.append("unresolved_dynamic_dispatch")
    return {
        "obligation_id": "effect_purity",
        "side": "both",
        "kind": "effect_purity",
        "discharged": not reasons,
        "z3_status": "n/a",
        "detail": "pure_for_modeled_scope" if not reasons else "; ".join(reasons),
    }


def _referenced_params(cfg: ExtractedCallerCfg | None, csig: CalleeSignature | None) -> set[str]:
    if cfg is None or csig is None:
        return set()
    named = set(csig.all_named_params)
    refs: set[str] = set()
    for s in cfg.call_sites:
        for node in [s.guard, *s.bound_exprs.values()]:
            if node is None:
                continue
            for sub in ast.walk(node):
                if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load) and sub.id in named:
                    refs.add(sub.id)
    return refs


def _collect_param_annotations(
    old_fn: ast.FunctionDef | ast.AsyncFunctionDef | None,
    new_fn: ast.FunctionDef | ast.AsyncFunctionDef | None,
) -> dict[str, str]:
    ann_map: dict[str, str] = {}
    for fn in (old_fn, new_fn):
        if fn is None:
            continue
        for arg in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs):
            if arg.annotation is not None:
                ann = ast.unparse(arg.annotation).strip()
                if ann in _Z3_SCALAR_TYPES:
                    ann_map[arg.arg] = ann
    return ann_map


def _check_domain_obligation(
    dom: DomainAssumption,
    old_fn: ast.FunctionDef | ast.AsyncFunctionDef | None,
    new_fn: ast.FunctionDef | ast.AsyncFunctionDef | None,
    old_cfg: ExtractedCallerCfg | None, new_cfg: ExtractedCallerCfg | None,
    old_sig: CalleeSignature | None, new_sig: CalleeSignature | None,
) -> tuple[dict[str, Any], dict[str, str], list[str]]:
    param_sources, issues, extra_exclusions = {}, [], []
    for p, vt in sorted(dom.var_types.items()):
        if vt not in _Z3_SCALAR_TYPES:
            issues.append(f"domain_type_outside_z3_subset:{p}:{vt}")
        else:
            param_sources[p] = f"declared_domain:{vt}"
    ann_map = _collect_param_annotations(old_fn, new_fn)
    for p in sorted(_referenced_params(old_cfg, old_sig) | _referenced_params(new_cfg, new_sig)):
        if p in dom.var_types:
            continue
        if p in ann_map:
            param_sources[p] = f"python_annotation_unenforced:{ann_map[p]}"
            extra_exclusions.append("caller_parameter_types_from_annotations_not_enforced_at_runtime")
            issues.append(f"annotation_only_domain_not_enforced:{p}:{ann_map[p]}")
        else:
            issues.append(f"unconstrained_domain_for_param:{p}")
    ob = {"obligation_id": "domain_assumption_explicit", "side": "both", "kind": "domain_explicitness", "discharged": not issues, "z3_status": "n/a", "detail": "explicit_domain" if not issues else "; ".join(issues)}
    return ob, param_sources, list(dict.fromkeys(extra_exclusions))


def _is_supported_sig(sig: CalleeSignature | None) -> bool:
    if sig is None:
        return False
    return not (sig.posonly_params or sig.has_vararg or sig.has_kwarg or (sig.is_method and sig.method_kind == "instance"))


def _extract_dual_proof_inputs(
    old_src: str, new_src: str, old_caller_sym: str, new_caller_sym: str,
    old_caller_file: str, new_caller_file: str, old_callee_sym: str, new_callee_sym: str,
    old_callee_src: str, new_callee_src: str, old_tree: dict[str, str], new_tree: dict[str, str],
    old_eff: RepoEffectIndex, new_eff: RepoEffectIndex, dom: DomainAssumption,
) -> dict[str, Any]:
    cqual_old = old_caller_sym.split(":", 1)[1] if ":" in old_caller_sym else old_caller_sym
    cqual_new = new_caller_sym.split(":", 1)[1] if ":" in new_caller_sym else new_caller_sym
    ee_qual_old = old_callee_sym.split(":", 1)[1] if ":" in old_callee_sym else old_callee_sym
    ee_qual_new = new_callee_sym.split(":", 1)[1] if ":" in new_callee_sym else new_callee_sym
    old_fn, _ = find_fn_node(old_src, cqual_old)
    new_fn, _ = find_fn_node(new_src, cqual_new)
    old_sig, new_sig = extract_callee_signature(old_src, cqual_old), extract_callee_signature(new_src, cqual_new)
    old_csig, new_csig = extract_callee_signature(old_callee_src, ee_qual_old), extract_callee_signature(new_callee_src, ee_qual_new)
    dual_ok = old_fn is not None and new_fn is not None and _is_supported_sig(old_sig) and _is_supported_sig(new_sig)
    old_cl = _snapshot_closure_info(old_caller_sym, old_caller_file, old_callee_sym, old_eff, old_tree) if dual_ok else None
    new_cl = _snapshot_closure_info(new_caller_sym, new_caller_file, new_callee_sym, new_eff, new_tree) if dual_ok else None
    old_wkeys = set(old_csig.all_named_params) if old_csig else set()
    new_wkeys = set(new_csig.all_named_params) if new_csig else set()
    old_cfg = extract_caller_call_paths(old_src, cqual_old, ee_qual_old.rsplit(".", 1)[-1], old_csig, old_wkeys, forwarding_helpers=old_cl.fwd, dom=dom, caller_aliases=old_cl.root_aliases, callee_sym=old_callee_sym, truncated_helpers=old_cl.truncated_helpers) if (dual_ok and old_cl and old_csig) else None
    new_cfg = extract_caller_call_paths(new_src, cqual_new, ee_qual_new.rsplit(".", 1)[-1], new_csig, new_wkeys, forwarding_helpers=new_cl.fwd, dom=dom, caller_aliases=new_cl.root_aliases, callee_sym=new_callee_sym, truncated_helpers=new_cl.truncated_helpers) if (dual_ok and new_cl and new_csig) else None
    return {
        "dual_ok": dual_ok, "old_fn": old_fn, "new_fn": new_fn, "old_sig": old_sig, "new_sig": new_sig,
        "old_csig": old_csig, "new_csig": new_csig, "old_cl": old_cl, "new_cl": new_cl,
        "old_cfg": old_cfg, "new_cfg": new_cfg,
    }


def _finalize_proof_result(
    proven: bool, alt_cand: dict[str, Any] | None, active_witness: dict[str, Any] | None,
    dom: DomainAssumption, obligations: list[dict[str, Any]], cert: dict[str, Any],
    *, constant_mismatch: bool = False,
) -> ProofEvaluationResult:
    if proven:
        scope = f"callee_divergence_unreachable_within_modeled_domain (domain={dom.modelled_domain}, var_types={dict(dom.var_types)}; does not claim complete caller equivalence outside modeled callee sites)"
        return ProofEvaluationResult(PropagationEpistemic.PROVEN, scope, "", cert, None)
    prefix = "constant_call_args_unreachable_for_witness" if constant_mismatch else "witness_unreachable_only"
    if alt_cand is not None:
        scope = f"{prefix}:{json.dumps(active_witness)} (full divergence predicate SAT for {json.dumps(alt_cand)})"
        unc = f"Witness {json.dumps(active_witness)} unreachable, but full divergence predicate SAT for caller input {json.dumps(alt_cand)}; proof refused."
        return ProofEvaluationResult(PropagationEpistemic.INFERRED, scope, unc, cert, alt_cand)
    failed_txt = "; ".join(f"{o['obligation_id']}({o['detail']})" for o in obligations if not o["discharged"])[:240]
    scope = f"{prefix}:{json.dumps(active_witness)} (universal equivalence unverified: {failed_txt})"
    return ProofEvaluationResult(PropagationEpistemic.INFERRED, scope, f"Formal proof refused ({failed_txt}).", cert, None)


def _assemble_proof_cert(
    *, base_rev: str | None, head_rev: str | None, old_caller_file: str, new_caller_file: str,
    old_caller_sym: str, new_caller_sym: str, old_src: str, new_src: str,
    old_callee_file: str, new_callee_file: str, old_callee_sym: str, new_callee_sym: str,
    old_callee_src: str, new_callee_src: str, ctx: dict[str, Any], dom: DomainAssumption,
    param_sources: dict[str, str], sv: SemanticVerdict, obligations: list[dict[str, Any]],
    exclusions: list[str], proven: bool, max_queries: int, alt_cand: dict[str, Any] | None,
    site_sorts: dict[str, dict[str, str]],
) -> dict[str, Any]:
    identities = {
        "old_caller_file": old_caller_file, "old_caller_sym": old_caller_sym, "old_caller_sha256": _sha256_text(old_src),
        "new_caller_file": new_caller_file, "new_caller_sym": new_caller_sym, "new_caller_sha256": _sha256_text(new_src),
        "old_callee_file": old_callee_file or old_callee_sym.split(":", 1)[0], "old_callee_sym": old_callee_sym, "old_callee_sha256": _sha256_text(old_callee_src),
        "new_callee_file": new_callee_file or new_callee_sym.split(":", 1)[0], "new_callee_sym": new_callee_sym, "new_callee_sha256": _sha256_text(new_callee_src),
    }
    return build_proof_certificate(
        revisions={"base_rev": base_rev, "head_rev": head_rev}, identities=identities,
        call_sites=[*serialize_proof_sites("old", ctx["old_cfg"]), *serialize_proof_sites("new", ctx["new_cfg"])],
        assumptions={"modelled_domain": dom.modelled_domain, "var_types": dict(dom.var_types), "int_bounds": dom.int_bounds, "allow_str_container": dom.allow_str_container, "parameter_sources": param_sources},
        semantic_exprs={"expr_old": sv.expr_old, "expr_new": sv.expr_new, "normalized_old": sv.normalized_old, "normalized_new": sv.normalized_new},
        obligations=obligations, exclusions=exclusions, proven=proven, max_queries=max_queries, alt_cand=alt_cand,
        site_sorts=site_sorts, max_loop_iters=4, max_paths=16,
    )


def evaluate_unreachability_proof(
    *, sv: SemanticVerdict, dual: DualCallSiteAnalysis, eff_prof: FunctionEffectProfile,
    active_witness: dict[str, Any] | None, dom: DomainAssumption,
    old_src: str, new_src: str, old_caller_sym: str, new_caller_sym: str,
    old_caller_file: str, new_caller_file: str, old_callee_sym: str, new_callee_sym: str,
    old_callee_src: str, new_callee_src: str, old_tree: dict[str, str], new_tree: dict[str, str],
    old_eff: RepoEffectIndex, new_eff: RepoEffectIndex,
    old_callee_file: str = "", new_callee_file: str = "",
    base_rev: str | None = None, head_rev: str | None = None, max_queries: int = 8,
) -> ProofEvaluationResult:
    """Evaluate formal P4 proof obligations before emitting PropagationEpistemic.PROVEN."""
    ctx = _extract_dual_proof_inputs(old_src, new_src, old_caller_sym, new_caller_sym, old_caller_file, new_caller_file, old_callee_sym, new_callee_sym, old_callee_src, new_callee_src, old_tree, new_tree, old_eff, new_eff, dom)
    obligations: list[dict[str, Any]] = [{"obligation_id": "dual_snapshot_presence", "side": "both", "kind": "snapshot_parity", "discharged": ctx["dual_ok"], "z3_status": "n/a", "detail": "both_snapshots_present" if ctx["dual_ok"] else "missing_or_unsupported_caller_snapshot"}]
    if ctx["old_cfg"] is not None and ctx["old_cl"] is not None:
        obligations.append(_check_cfg_completeness("old", ctx["old_cfg"], ctx["old_cl"].truncated_helpers, max_queries))
    if ctx["new_cfg"] is not None and ctx["new_cl"] is not None:
        obligations.append(_check_cfg_completeness("new", ctx["new_cfg"], ctx["new_cl"].truncated_helpers, max_queries))
    obligations.append(_check_effect_purity(eff_prof))
    dom_ob, param_sources, dom_exclusions = _check_domain_obligation(dom, ctx["old_fn"], ctx["new_fn"], ctx["old_cfg"], ctx["new_cfg"], ctx["old_sig"], ctx["new_sig"])
    obligations.append(dom_ob)
    eo_ast, en_ast, expr_err = parse_semantic_expressions((sv.normalized_old or sv.expr_old or "").strip(), (sv.normalized_new or sv.expr_new or "").strip())
    obligations.append({"obligation_id": "callee_semantic_expressions", "side": "both", "kind": "callee_z3_model", "discharged": not expr_err, "z3_status": "n/a", "detail": "valid_z3_expressions" if not expr_err else expr_err})
    alt_cand, site_sorts = None, {}
    if ctx["dual_ok"] and ctx["old_cfg"] and ctx["new_cfg"] and eo_ast is not None and en_ast is not None:
        o_obs, o_alt, o_sorts = check_cfg_divergence_obligations(side="old", cfg=ctx["old_cfg"], fn=ctx["old_fn"], caller_sig=ctx["old_sig"], old_expr=eo_ast, new_expr=en_ast, old_callee_sig=ctx["old_csig"], new_callee_sig=ctx["new_csig"], dom=dom)
        n_obs, n_alt, n_sorts = check_cfg_divergence_obligations(side="new", cfg=ctx["new_cfg"], fn=ctx["new_fn"], caller_sig=ctx["new_sig"], old_expr=eo_ast, new_expr=en_ast, old_callee_sig=ctx["old_csig"], new_callee_sig=ctx["new_csig"], dom=dom)
        obligations.extend([*o_obs, *n_obs])
        site_sorts, alt_cand = {"old": o_sorts, "new": n_sorts}, (n_alt or o_alt)
    proven = ctx["dual_ok"] and any(o["kind"] in ("site_divergence_unsat", "dead_branch_unreachable") for o in obligations) and all(o["discharged"] for o in obligations)
    exclusions = ["complete_caller_equivalence_not_claimed", "modeled_domain_assumptions_only", *dom_exclusions] + ([f"failed:{o['obligation_id']}:{o['detail']}" for o in obligations if not o["discharged"]] if not proven else [])
    cert = _assemble_proof_cert(base_rev=base_rev, head_rev=head_rev, old_caller_file=old_caller_file, new_caller_file=new_caller_file, old_caller_sym=old_caller_sym, new_caller_sym=new_caller_sym, old_src=old_src, new_src=new_src, old_callee_file=old_callee_file, new_callee_file=new_callee_file, old_callee_sym=old_callee_sym, new_callee_sym=new_callee_sym, old_callee_src=old_callee_src, new_callee_src=new_callee_src, ctx=ctx, dom=dom, param_sources=param_sources, sv=sv, obligations=obligations, exclusions=exclusions, proven=proven, max_queries=max_queries, alt_cand=alt_cand, site_sorts=site_sorts)
    return _finalize_proof_result(proven, alt_cand, active_witness, dom, obligations, cert, constant_mismatch=dual.combined.constant_mismatch)


def make_proof_ctx(
    slot_ctx: dict[str, Any], dom: DomainAssumption, old_tree: dict[str, str], new_tree: dict[str, str],
    old_cfile: str, new_cfile: str, old_efile: str, new_efile: str,
    old_csym: str, new_csym: str, old_eesym: str, new_eesym: str,
) -> dict[str, Any]:
    """Build keyword context for `evaluate_unreachability_proof`."""
    return {
        "sv": slot_ctx["sv"], "dom": dom, "old_src": old_tree.get(old_cfile, ""), "new_src": new_tree.get(new_cfile, ""),
        "old_caller_sym": old_csym, "new_caller_sym": new_csym, "old_caller_file": old_cfile, "new_caller_file": new_cfile,
        "old_callee_sym": old_eesym, "new_callee_sym": new_eesym, "old_callee_file": old_efile, "new_callee_file": new_efile, "old_callee_src": old_tree.get(old_efile, ""), "new_callee_src": new_tree.get(new_efile, ""),
        "old_tree": old_tree, "new_tree": new_tree, "old_eff": slot_ctx["old_eff"], "new_eff": slot_ctx["new_eff"],
        "base_rev": slot_ctx.get("base_rev"), "head_rev": slot_ctx.get("head_rev"),
    }


def evaluate_p4_blocked_gate(
    dual: DualCallSiteAnalysis, eff_prof: FunctionEffectProfile,
    active_witness: dict[str, Any] | None, extra_diag: dict[str, Any] | None, proof_ctx: dict[str, Any] | None,
) -> tuple[PropagationEpistemic, str | None, str, dict[str, Any]]:
    """Run P4 formal proof gate for blocked/unreachable call sites or return safe INFERRED fallback."""
    if proof_ctx is None:
        return PropagationEpistemic.INFERRED, f"witness_unreachable_only:{json.dumps(active_witness)} (proof_context_unavailable; universal equivalence unverified)", "", dict(extra_diag or {})
    res = evaluate_unreachability_proof(dual=dual, eff_prof=eff_prof, active_witness=active_witness, **proof_ctx)
    diag = {**(extra_diag or {}), "proof_certificate": res.proof_certificate}
    if res.alternative_candidate is not None:
        diag["alternative_divergence_candidate"] = res.alternative_candidate
    return res.epistemic, res.unaffected_scope, res.uncertainty, diag
