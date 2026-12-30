"""Unit and adversarial regression tests for Stage 3.1 P4 formal proof gates."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from tracelens.contracts import (
    CallerRelationshipKind,
    DomainAssumption,
    InputOrigin,
    PropagationEpistemic,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.impact.propagation import propagate_behavioural_impact
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.source.graph import build_project_graph
from tracelens.source.graph_extensions import build_extended_graph_intel


def _run_prop(
    tmp_path: Path, old_files: dict[str, str], new_files: dict[str, str],
    verdict: SemanticVerdict, *, sb: OsSandbox | None = None, allow_exec: bool = False,
):
    graph = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_files)
    reports = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext,
        semantic_verdicts=[verdict],
        semantic_metadata=[{"file": "core.py", "symbol": "callee", "lineno": 1}],
        old_files=old_files, new_files=new_files, sandbox=sb,
        base_rev="rev_old_1", head_rev="rev_new_2",
        policy=ExecutionPolicy(allow_execution=allow_exec, allow_sandboxed_propagation=allow_exec),
    )
    return {c.caller_symbol: c for c in reports[0].caller_impacts}


def test_p4_proven_when_full_divergence_predicate_unsat_and_auditable_cert(tmp_path: Path) -> None:
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1 if x >= 10 else x\n",
        "wrap.py": "from core import callee\ndef guard_only(a: int) -> int:\n    if a < 10:\n        return callee(a)\n    return 0\n",
    }
    new_files = {
        **old_files,
        "core.py": "def callee(x: int) -> int:\n    return x + 2 if x >= 10 else x\n",
    }
    verdict = SemanticVerdict(
        expr_old="x + 1 if x >= 10 else x",
        expr_new="x + 2 if x >= 10 else x",
        status=VerdictStatus.DIFFERENT,
        reason="Diverges for x >= 10",
        assumptions=DomainAssumption(var_types={"a": "int", "x": "int"}),
        verified_witness={"x": 10},
        input_origin=InputOrigin.TYPE_ANNOTATION,
    )
    by_sym = _run_prop(tmp_path, old_files, new_files, verdict)
    rec = by_sym["wrap:guard_only"]
    assert rec.propagation_status == PropagationEpistemic.PROVEN
    assert rec.relationship == CallerRelationshipKind.POSSIBLE_INVOCATION
    assert rec.unaffected_scope and "callee_divergence_unreachable_within_modeled_domain" in rec.unaffected_scope
    assert "does not claim complete caller equivalence" in rec.unaffected_scope

    cert = rec.inversion_diagnostics["proof_certificate"]
    assert cert["proven"] is True
    assert cert["proposition"] == "callee_divergence_unreachable_within_modeled_domain"
    assert cert["revisions"] == {"base_rev": "rev_old_1", "head_rev": "rev_new_2"}
    assert cert["source_identities"]["old_caller_sym"] == "wrap:guard_only"
    assert cert["source_identities"]["new_caller_sym"] == "wrap:guard_only"
    assert len(cert["call_sites"]) == 2
    assert len(cert["source_identities"]["old_caller_sha256"]) == 64
    assert len(cert["source_identities"]["new_caller_sha256"]) == 64
    assert len(cert["source_identities"]["old_callee_sha256"]) == 64
    assert len(cert["source_identities"]["new_callee_sha256"]) == 64
    assert cert["source_identities"]["old_callee_file"] == "core.py"
    assert cert["source_identities"]["new_callee_file"] == "core.py"
    assert cert["assumptions"]["var_types"] == {"a": "int", "x": "int"}
    assert cert["semantic_expressions"]["expr_old"] == "x + 1 if x >= 10 else x"
    sc = cert["solver_config"]
    assert sc["engine"] == "z3" and sc["fresh_context"] is True
    assert sc["max_loop_iters"] == 4 and sc["max_paths"] == 16
    assert sc["site_sorts"]["old"]["a"] == "int" and sc["site_sorts"]["new"]["a"] == "int"
    assert "complete_caller_equivalence_not_claimed" in cert["exclusions"]
    assert all(o["discharged"] for o in cert["obligations"])


def test_p4_refuses_proven_when_witness_unsat_but_alternative_divergence_exists(tmp_path: Path) -> None:
    """Single witness x=10 is UNSAT in guard (a >= 20), but full predicate discovers a >= 20 diverges!"""
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1 if x >= 10 else 0\n",
        "wrap.py": "from core import callee\ndef high_only(a: int) -> int:\n    if a >= 20:\n        return callee(a)\n    return 0\n",
    }
    new_files = {
        **old_files,
        "core.py": "def callee(x: int) -> int:\n    return x + 2 if x >= 10 else 0\n",
    }
    verdict = SemanticVerdict(
        expr_old="x + 1 if x >= 10 else 0",
        expr_new="x + 2 if x >= 10 else 0",
        status=VerdictStatus.DIFFERENT,
        reason="Witness x=10",
        assumptions=DomainAssumption(var_types={"a": "int", "x": "int"}),
        verified_witness={"x": 10},
    )
    by_sym = _run_prop(tmp_path, old_files, new_files, verdict)
    rec = by_sym["wrap:high_only"]
    assert rec.propagation_status == PropagationEpistemic.INFERRED
    cert = rec.inversion_diagnostics["proof_certificate"]
    assert cert["proven"] is False
    alt = rec.inversion_diagnostics.get("alternative_divergence_candidate")
    assert isinstance(alt, dict) and alt["a"] >= 20


def test_p4_models_old_and_new_caller_independently_with_matching_signature(tmp_path: Path) -> None:
    """Matching signature across revisions must NOT reuse new-side UNSAT when old-side is SAT."""
    from tracelens.impact.propagation_closure import InversionTargetSpec, analyze_caller_pair
    from tracelens.impact.propagation_proof import evaluate_unreachability_proof
    from tracelens.semantic.effect_scope import RepoEffectIndex, analyze_caller_effects_pair

    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1 if x >= 10 else x\n",
        "wrap.py": "from core import callee\ndef wrap(a: int) -> int:\n    if a >= 10:\n        return callee(a)\n    return 0\n",
    }
    new_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 2 if x >= 10 else x\n",
        "wrap.py": "from core import callee\ndef wrap(a: int) -> int:\n    if a < 5:\n        return callee(a)\n    return 0\n",
    }
    dom = DomainAssumption(var_types={"a": "int", "x": "int"})
    verdict = SemanticVerdict(
        expr_old="x + 1 if x >= 10 else x",
        expr_new="x + 2 if x >= 10 else x",
        status=VerdictStatus.DIFFERENT,
        reason="Witness x=10",
        assumptions=dom,
        verified_witness={"x": 10},
    )
    by_sym = _run_prop(tmp_path, old_files, new_files, verdict)
    assert by_sym["wrap:wrap"].propagation_status != PropagationEpistemic.PROVEN

    # Also verify directly at the P4 proof gate that matching signature does not skip old-side SAT
    old_eff, new_eff = RepoEffectIndex(old_files), RepoEffectIndex(new_files)
    g_new = build_project_graph(str(tmp_path), files=new_files)
    g_old = build_project_graph(str(tmp_path), files=old_files)
    ext_new = build_extended_graph_intel(str(tmp_path), g_new, files=new_files)
    ext_old = build_extended_graph_intel(str(tmp_path), g_old, files=old_files)
    eff_prof = analyze_caller_effects_pair("wrap:wrap", old_files, new_files, g_new, ext_new, old_eff, new_eff, old_graph=g_old, old_ext_intel=ext_old)
    tgt = InversionTargetSpec(witness={"x": 10})
    dual = analyze_caller_pair(caller_sym="wrap:wrap", caller_file="wrap.py", callee_sym="core:callee", callee_file="core.py", old_tree=old_files, new_tree=new_files, old_eff=old_eff, new_eff=new_eff, old_target=tgt, new_target=tgt, dom=dom)
    proof = evaluate_unreachability_proof(
        sv=verdict, dual=dual, eff_prof=eff_prof, active_witness={"x": 10}, dom=dom,
        old_src=old_files["wrap.py"], new_src=new_files["wrap.py"],
        old_caller_sym="wrap:wrap", new_caller_sym="wrap:wrap",
        old_caller_file="wrap.py", new_caller_file="wrap.py",
        old_callee_sym="core:callee", new_callee_sym="core:callee",
        old_callee_src=old_files["core.py"], new_callee_src=new_files["core.py"],
        old_tree=old_files, new_tree=new_files, old_eff=old_eff, new_eff=new_eff,
    )
    assert proof.epistemic == PropagationEpistemic.INFERRED
    assert proof.proof_certificate["proven"] is False
    assert proof.alternative_candidate is not None and proof.alternative_candidate["a"] >= 10


def test_p4_refuses_silent_domain_narrowing_on_untyped_caller(tmp_path: Path) -> None:
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1 if x >= 10 else x\n",
        "wrap.py": "from core import callee\ndef untyped_guard(a):\n    if a < 10:\n        return callee(a)\n    return 0\n",
    }
    new_files = {**old_files, "core.py": "def callee(x: int) -> int:\n    return x + 2 if x >= 10 else x\n"}
    verdict = SemanticVerdict(
        expr_old="x + 1 if x >= 10 else x", expr_new="x + 2 if x >= 10 else x",
        status=VerdictStatus.DIFFERENT, reason="Witness x=10", verified_witness={"x": 10},
    )
    by_sym = _run_prop(tmp_path, old_files, new_files, verdict)
    rec = by_sym["wrap:untyped_guard"]
    assert rec.propagation_status == PropagationEpistemic.INFERRED
    cert = rec.inversion_diagnostics["proof_certificate"]
    assert cert["proven"] is False
    assert any("unconstrained_domain_for_param:a" in ex for ex in cert["exclusions"])


@pytest.mark.parametrize(
    "case_name,caller_body,old_expr,new_expr",
    [
        (
            "loop_cap",
            "def f(a: int) -> int:\n    for i in range(6):\n        if a < 10:\n            return callee(a)\n    return 0\n",
            "x + 1 if x >= 10 else x", "x + 2 if x >= 10 else x",
        ),
        (
            "global_mutation",
            "G = 0\ndef f(a: int) -> int:\n    global G\n    G += 1\n    if a < 10:\n        return callee(a)\n    return 0\n",
            "x + 1 if x >= 10 else x", "x + 2 if x >= 10 else x",
        ),
        (
            "caught_in_try",
            "def f(a: int) -> int:\n    try:\n        if a < 10:\n            return callee(a)\n    except Exception:\n        return -1\n    return 0\n",
            "x + 1 if x >= 10 else x", "x + 2 if x >= 10 else x",
        ),
        (
            "callee_outside_z3",
            "def f(a: int) -> int:\n    if a < 10:\n        return callee(a)\n    return 0\n",
            "x // 2 if x >= 10 else x", "x // 3 if x >= 10 else x",
        ),
    ],
)
def test_p4_disqualifiers_block_proven(
    tmp_path: Path, case_name: str, caller_body: str, old_expr: str, new_expr: str,
) -> None:
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return 0\n",
        "wrap.py": f"from core import callee\n{caller_body}",
    }
    new_files = {**old_files, "core.py": "def callee(x: int) -> int:\n    return 1\n"}
    verdict = SemanticVerdict(
        expr_old=old_expr, expr_new=new_expr, status=VerdictStatus.DIFFERENT,
        reason=case_name, assumptions=DomainAssumption(var_types={"a": "int", "x": "int"}),
        verified_witness={"x": 10},
    )
    by_sym = _run_prop(tmp_path, old_files, new_files, verdict)
    assert by_sym["wrap:f"].propagation_status != PropagationEpistemic.PROVEN


def test_p4_solver_unknown_never_treated_as_unsat(tmp_path: Path) -> None:
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1 if x >= 10 else x\n",
        "wrap.py": "from core import callee\ndef f(a: int) -> int:\n    if a < 10:\n        return callee(a)\n    return 0\n",
    }
    new_files = {**old_files, "core.py": "def callee(x: int) -> int:\n    return x + 2 if x >= 10 else x\n"}
    verdict = SemanticVerdict(
        expr_old="x + 1 if x >= 10 else x", expr_new="x + 2 if x >= 10 else x",
        status=VerdictStatus.DIFFERENT, reason="timeout test",
        assumptions=DomainAssumption(var_types={"a": "int", "x": "int"}),
        verified_witness={"x": 10},
    )
    with patch("z3.Solver.check", lambda self: __import__("z3").unknown):
        by_sym = _run_prop(tmp_path, old_files, new_files, verdict)
    rec = by_sym["wrap:f"]
    assert rec.propagation_status != PropagationEpistemic.PROVEN


def test_p4_sandbox_multi_probe_remains_experimentally_observed(tmp_path: Path) -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1 if x >= 10 else x\n",
        "wrap.py": "from core import callee\ndef f(a: int) -> int:\n    return callee(a)\n",
    }
    new_files = {**old_files, "core.py": "def callee(x: int) -> int:\n    return x + 2 if x >= 10 else x\n"}
    verdict = SemanticVerdict(
        expr_old="x + 1 if x >= 10 else x", expr_new="x + 2 if x >= 10 else x",
        status=VerdictStatus.DIFFERENT, reason="Witness x=10",
        assumptions=DomainAssumption(var_types={"a": "int", "x": "int"}),
        verified_witness={"x": 10},
    )
    by_sym = _run_prop(tmp_path, old_files, new_files, verdict, sb=sb, allow_exec=True)
    rec = by_sym["wrap:f"]
    assert rec.relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    assert rec.propagation_status == PropagationEpistemic.EXPERIMENTALLY_OBSERVED


@pytest.mark.parametrize(
    "op_label,expr_old,expr_new,witness",
    [
        ("div", "(x + 1) / 2", "(x + 1) * 2", {"x": 1}),
        ("pow", "1 + (x ** 2)", "1 + (x * 2)", {"x": -1}),
        ("bitand", "(x & 1) + 0", "(x * 1) + 0", {"x": 2}),
        ("bitor", "x | 1", "x * 1", {"x": 2}),
        ("bitxor", "x ^ 2", "x * 2", {"x": 1}),
        ("lshift", "x << 1", "x * 1", {"x": 2}),
        ("rshift", "x >> 1", "x * 1", {"x": 2}),
        ("matmul", "x @ 2", "x * 2", {"x": 2}),
        ("invert", "~x", "-x", {"x": 0}),
    ],
)
def test_p4_rejects_all_unsupported_z3_operators_and_ast_to_z3_direct(
    tmp_path: Path, op_label: str, expr_old: str, expr_new: str, witness: dict[str, int],
) -> None:
    """Unsupported operators must never fall through to * or - in ast_to_z3 or P4."""
    import ast

    from tracelens.semantic.solver import ast_to_z3

    z3 = pytest.importorskip("z3")
    with pytest.raises(ValueError, match="Unsupported"):
        ast_to_z3(ast.parse(expr_old, mode="eval").body, {"x": z3.Int("x")}, z3)

    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return 0\n",
        "wrap.py": "from core import callee\ndef f(a: int) -> int:\n    return callee(5)\n",
    }
    new_files = {**old_files, "core.py": "def callee(x: int) -> int:\n    return 1\n"}
    verdict = SemanticVerdict(
        expr_old=expr_old, expr_new=expr_new, status=VerdictStatus.DIFFERENT,
        reason=op_label, assumptions=DomainAssumption(var_types={"a": "int", "x": "int"}),
        verified_witness=witness,
    )
    rec = _run_prop(tmp_path, old_files, new_files, verdict)["wrap:f"]
    assert rec.propagation_status != PropagationEpistemic.PROVEN


def test_p4_rejects_unsupported_operator_only_on_one_side_or_nested(tmp_path: Path) -> None:
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1\n",
        "wrap.py": "from core import callee\ndef f(a: int) -> int:\n    return callee(5)\n",
    }
    new_files = {**old_files, "core.py": "def callee(x: int) -> int:\n    return (x + 1) ** 2\n"}
    verdict = SemanticVerdict(
        expr_old="x + 1", expr_new="(x + 1) ** 2", status=VerdictStatus.DIFFERENT,
        reason="nested pow in new", assumptions=DomainAssumption(var_types={"a": "int", "x": "int"}),
        verified_witness={"x": 2},
    )
    rec = _run_prop(tmp_path, old_files, new_files, verdict)["wrap:f"]
    assert rec.propagation_status != PropagationEpistemic.PROVEN


@pytest.mark.parametrize(
    "caller_def",
    [
        "def f(a: int, dv: int = callee(10)) -> int:\n    if a < 10:\n        return callee(a)\n    return dv\n",
        "def f(a: int, *, dv: int = callee(10)) -> int:\n    if a < 10:\n        return callee(a)\n    return dv\n",
        "def dec(x):\n    return lambda fn: fn\n@dec(callee(10))\ndef f(a: int) -> int:\n    if a < 10:\n        return callee(a)\n    return 0\n",
    ],
)
def test_p4_refuses_proven_on_default_arg_and_decorator_calls(tmp_path: Path, caller_def: str) -> None:
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1 if x >= 10 else x\n",
        "wrap.py": f"from core import callee\n{caller_def}",
    }
    new_files = {**old_files, "core.py": "def callee(x: int) -> int:\n    return x + 2 if x >= 10 else x\n"}
    verdict = SemanticVerdict(
        expr_old="x + 1 if x >= 10 else x", expr_new="x + 2 if x >= 10 else x",
        status=VerdictStatus.DIFFERENT, reason="def/dec",
        assumptions=DomainAssumption(var_types={"a": "int", "x": "int"}),
        verified_witness={"x": 10},
    )
    rec = _run_prop(tmp_path, old_files, new_files, verdict)["wrap:f"]
    assert rec.propagation_status != PropagationEpistemic.PROVEN


def test_p4_refuses_proven_on_annotation_only_caller_parameter(tmp_path: Path) -> None:
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1 if x >= 10 else x\n",
        "wrap.py": "from core import callee\ndef f(a: int) -> int:\n    if a < 10:\n        return callee(a)\n    return 0\n",
    }
    new_files = {**old_files, "core.py": "def callee(x: int) -> int:\n    return x + 2 if x >= 10 else x\n"}
    # Deliberately omit `a` from DomainAssumption.var_types
    verdict = SemanticVerdict(
        expr_old="x + 1 if x >= 10 else x", expr_new="x + 2 if x >= 10 else x",
        status=VerdictStatus.DIFFERENT, reason="annotation only",
        assumptions=DomainAssumption(var_types={"x": "int"}),
        verified_witness={"x": 10},
    )
    rec = _run_prop(tmp_path, old_files, new_files, verdict)["wrap:f"]
    assert rec.propagation_status == PropagationEpistemic.INFERRED
    cert = rec.inversion_diagnostics["proof_certificate"]
    assert cert["proven"] is False
    assert any("annotation_only_domain_not_enforced:a:int" in ex for ex in cert["exclusions"])


def test_p4_refuses_proven_when_one_of_multiple_call_sites_is_reachable(tmp_path: Path) -> None:
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1 if x >= 10 else x\n",
        "wrap.py": (
            "from core import callee\n"
            "def f(a: int) -> int:\n"
            "    if a < 10:\n        return callee(a)\n"
            "    if a >= 20:\n        return callee(a)\n"
            "    return 0\n"
        ),
    }
    new_files = {**old_files, "core.py": "def callee(x: int) -> int:\n    return x + 2 if x >= 10 else x\n"}
    verdict = SemanticVerdict(
        expr_old="x + 1 if x >= 10 else x", expr_new="x + 2 if x >= 10 else x",
        status=VerdictStatus.DIFFERENT, reason="multi site",
        assumptions=DomainAssumption(var_types={"a": "int", "x": "int"}),
        verified_witness={"x": 10},
    )
    rec = _run_prop(tmp_path, old_files, new_files, verdict)["wrap:f"]
    assert rec.propagation_status != PropagationEpistemic.PROVEN
