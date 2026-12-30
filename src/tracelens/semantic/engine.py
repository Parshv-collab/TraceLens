"""Top-level Precision Semantic Engine orchestrator (Area B)."""

from __future__ import annotations

import ast

from tracelens.contracts import DomainAssumption, InputOrigin, SemanticVerdict, VerdictStatus
from tracelens.security import sha256_text
from tracelens.semantic.grammar import (
    ExpressionSyntaxError,
    UnsupportedConstructError,
    is_str_container_enabled,
    validate_expression,
)
from tracelens.semantic.normalize import normalize_expression
from tracelens.semantic.replay import replay_in_subprocess
from tracelens.semantic.solver import solve_equivalence


def format_domain_summary(dom: DomainAssumption, extra: str = "") -> str:
    """Return an explicit, deterministic summary of the modelled semantic domain."""
    vt = ", ".join(f"{k}:{v}" for k, v in sorted(dom.var_types.items()))
    parts = [
        f"modelled_domain={dom.modelled_domain}",
        f"var_types={{{vt}}}",
        f"int_bounds={dom.int_bounds}",
        f"str_max_len={dom.str_max_len}",
        f"container_max_len={dom.container_max_len}",
        f"max_loop_iterations={dom.max_loop_iterations}",
        f"allow_str_container={dom.allow_str_container}",
        f"allow_exceptions={dom.allow_exceptions}",
        f"bounded_exhaustive={dom.bounded_exhaustive}",
    ]
    if extra:
        parts.append(extra)
    return "; ".join(parts)


def make_semantic_evidence_id(expr_old: str, expr_new: str, status: VerdictStatus) -> str:
    """Generate a deterministic evidence ID for a semantic verdict."""
    return f"EV-B-{sha256_text(f'{expr_old}|{expr_new}|{status.value}')[:12]}"


def infer_witness_origin(dom: DomainAssumption, witness: dict[str, object] | None) -> InputOrigin:
    """Classify witness input provenance from declared DomainAssumption."""
    if not witness:
        return InputOrigin.STATISTICALLY_INFERRED
    if dom.var_types and all(k in dom.var_types for k in witness):
        return InputOrigin.TYPE_ANNOTATION
    return InputOrigin.STATISTICALLY_INFERRED


def compare_expressions(
    expr_old: str,
    expr_new: str,
    assumptions: DomainAssumption | None = None,
) -> SemanticVerdict:
    """Compare two Python expressions and return an honest SemanticVerdict.

    Guarantees:
        - ``DIFFERENT`` is returned ONLY when an independent subprocess Python
          replay confirms divergence on the candidate input.
        - Unsupported AST constructs always yield ``UNSUPPORTED``.
        - Unbounded or truncated domains without an unbounded proof (or
          explicit ``bounded_exhaustive=True``) yield ``UNKNOWN``.
    """
    dom = assumptions or DomainAssumption()
    dom_summary = format_domain_summary(dom)
    try:
        val_old = validate_expression(expr_old, assumptions=dom)
        val_new = validate_expression(expr_new, assumptions=dom)
    except ExpressionSyntaxError as exc:
        st = VerdictStatus.ERROR
        return SemanticVerdict(
            expr_old=expr_old,
            expr_new=expr_new,
            status=st,
            reason=str(exc),
            assumptions=dom,
            domain_summary=dom_summary,
            exceptions_modelled=dom.allow_exceptions,
            evidence_id=make_semantic_evidence_id(expr_old, expr_new, st),
        )
    except UnsupportedConstructError as exc:
        st = VerdictStatus.UNSUPPORTED
        return SemanticVerdict(
            expr_old=expr_old,
            expr_new=expr_new,
            status=st,
            reason=str(exc),
            assumptions=dom,
            domain_summary=dom_summary,
            exceptions_modelled=dom.allow_exceptions,
            evidence_id=make_semantic_evidence_id(expr_old, expr_new, st),
        )

    norm_old = normalize_expression(val_old.tree)
    norm_new = normalize_expression(val_new.tree)
    norm_old_src = ast.unparse(norm_old)
    norm_new_src = ast.unparse(norm_new)

    if ast.dump(norm_old) == ast.dump(norm_new):
        st = VerdictStatus.EQUIVALENT
        return SemanticVerdict(
            expr_old=val_old.source,
            expr_new=val_new.source,
            status=st,
            reason="Normalized pure expressions have identical ASTs.",
            assumptions=dom,
            solver_backend="normalized-ast",
            normalized_old=norm_old_src,
            normalized_new=norm_new_src,
            domain_summary=dom_summary,
            path_count=1,
            exceptions_modelled=dom.allow_exceptions,
            evidence_id=make_semantic_evidence_id(val_old.source, val_new.source, st),
        )

    free_vars = tuple(sorted(set(val_old.free_vars) | set(val_new.free_vars)))
    constants = tuple(sorted(set(val_old.int_constants) | set(val_new.int_constants)))
    str_constants = tuple(sorted(set(val_old.str_constants) | set(val_new.str_constants)))
    allow_safe_builtins = (
        val_old.uses_str_or_container
        or val_new.uses_str_or_container
        or is_str_container_enabled(dom)
    )

    solve_res = solve_equivalence(
        norm_old,
        norm_new,
        free_vars,
        constants,
        dom,
        str_constants=str_constants,
    )

    if solve_res.kind == "EQUIVALENT":
        if solve_res.domain_truncated and not solve_res.z3_unbounded_proof and not dom.bounded_exhaustive:
            st = VerdictStatus.UNKNOWN
            return SemanticVerdict(
                expr_old=val_old.source,
                expr_new=val_new.source,
                status=st,
                reason=(
                    "Bounded domain truncated unbounded inputs without an unbounded proof "
                    "and bounded_exhaustive=False."
                ),
                assumptions=dom,
                solver_backend=solve_res.backend,
                normalized_old=norm_old_src,
                normalized_new=norm_new_src,
                domain_summary=dom_summary,
                path_count=1,
                exceptions_modelled=dom.allow_exceptions,
                evidence_id=make_semantic_evidence_id(val_old.source, val_new.source, st),
            )
        st = VerdictStatus.EQUIVALENT
        return SemanticVerdict(
            expr_old=val_old.source,
            expr_new=val_new.source,
            status=st,
            reason=solve_res.reason,
            assumptions=dom,
            solver_backend=solve_res.backend,
            normalized_old=norm_old_src,
            normalized_new=norm_new_src,
            domain_summary=dom_summary,
            path_count=1,
            exceptions_modelled=dom.allow_exceptions,
            evidence_id=make_semantic_evidence_id(val_old.source, val_new.source, st),
        )

    if solve_res.kind == "CANDIDATE" and solve_res.candidate is not None:
        replay = replay_in_subprocess(
            val_old.source,
            val_new.source,
            solve_res.candidate,
            allow_safe_builtins=allow_safe_builtins,
        )
        if replay.error is not None:
            st = VerdictStatus.UNKNOWN
            return SemanticVerdict(
                expr_old=val_old.source,
                expr_new=val_new.source,
                status=st,
                reason=f"Solver candidate failed replay: {replay.error}",
                assumptions=dom,
                solver_backend=solve_res.backend,
                solver_candidate=solve_res.candidate,
                replay_outcome=replay,
                normalized_old=norm_old_src,
                normalized_new=norm_new_src,
                domain_summary=dom_summary,
                path_count=1,
                exceptions_modelled=dom.allow_exceptions,
                evidence_id=make_semantic_evidence_id(val_old.source, val_new.source, st),
            )
        if replay.diverged:
            st = VerdictStatus.DIFFERENT
            return SemanticVerdict(
                expr_old=val_old.source,
                expr_new=val_new.source,
                status=st,
                reason="Distinguishing input verified by isolated Python replay.",
                assumptions=dom,
                solver_backend=solve_res.backend,
                solver_candidate=solve_res.candidate,
                verified_witness=solve_res.candidate,
                replay_outcome=replay,
                normalized_old=norm_old_src,
                normalized_new=norm_new_src,
                domain_summary=dom_summary,
                path_count=1,
                exceptions_modelled=dom.allow_exceptions,
                evidence_id=make_semantic_evidence_id(val_old.source, val_new.source, st),
                input_origin=infer_witness_origin(dom, solve_res.candidate),
            )
        st = VerdictStatus.UNKNOWN
        return SemanticVerdict(
            expr_old=val_old.source,
            expr_new=val_new.source,
            status=st,
            reason="Solver candidate did not diverge under real Python replay.",
            assumptions=dom,
            solver_backend=solve_res.backend,
            solver_candidate=solve_res.candidate,
            replay_outcome=replay,
            normalized_old=norm_old_src,
            normalized_new=norm_new_src,
            domain_summary=dom_summary,
            path_count=1,
            exceptions_modelled=dom.allow_exceptions,
            evidence_id=make_semantic_evidence_id(val_old.source, val_new.source, st),
        )

    st = VerdictStatus.UNKNOWN
    return SemanticVerdict(
        expr_old=val_old.source,
        expr_new=val_new.source,
        status=st,
        reason=solve_res.reason,
        assumptions=dom,
        solver_backend=solve_res.backend,
        normalized_old=norm_old_src,
        normalized_new=norm_new_src,
        domain_summary=dom_summary,
        path_count=1,
        exceptions_modelled=dom.allow_exceptions,
        evidence_id=make_semantic_evidence_id(val_old.source, val_new.source, st),
    )
