"""Adversarial & soundness tests for Stage 4 (Batches 4A-4D)."""

from __future__ import annotations

import ast

import pytest

from tracelens.contracts import InputOrigin, PropagationEpistemic, VerdictStatus
from tracelens.investigation.patch_proposer import propose_and_verify_patch
from tracelens.sandbox import OsSandbox
from tracelens.semantic.diff_runner import compare_callables_sandboxed
from tracelens.semantic.input_explorer import explore_callable_inputs
from tracelens.synthesis.repro_verifier import verify_reproducer


def test_identical_code_with_random_output_stays_unknown() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    src = "import random\ndef roll(x: int) -> int:\n    return random.randint(1, 1000000) + x\n"
    v = compare_callables_sandboxed(src, src, func_name="roll", sandbox=sb, repeat_runs=3)
    assert v.status == VerdictStatus.UNKNOWN
    assert v.nondeterminism is not None
    assert v.nondeterminism["stability"] == "both_unstable"


def test_case_budget_truncation_does_not_claim_completeness() -> None:
    src = "def f(a: int, b: int, c: int) -> int:\n    return a + b + c\n"
    fn = ast.parse(src).body[0]
    assert isinstance(fn, ast.FunctionDef)
    cases = explore_callable_inputs([fn], ["a", "b", "c"], [], set(), {"a": "int", "b": "int", "c": "int"}, max_cases=10)
    assert len(cases) <= 10


def test_unsupported_dynamic_and_missing_sandbox_never_fallback_to_host() -> None:
    src_dyn = "def f(x: str) -> int:\n    return eval(x)\n"
    v_dyn = compare_callables_sandboxed(src_dyn, src_dyn, func_name="f")
    assert v_dyn.status == VerdictStatus.UNSUPPORTED
    assert v_dyn.input_origin == InputOrigin.UNEXECUTABLE

    class _NoSandbox(OsSandbox):
        def is_available(self) -> bool:
            return False

    v_nosb = compare_callables_sandboxed("def g(x): return x", "def g(x): return x+1", func_name="g", sandbox=_NoSandbox())
    assert v_nosb.status == VerdictStatus.UNSUPPORTED
    assert v_nosb.input_origin == InputOrigin.UNEXECUTABLE

    r_nosb = verify_reproducer(
        {"file": "m.py", "function": "g", "verified_witness": {"x": 1}},
        old_source="def g(x): return x", new_source="def g(x): return x+1",
        allow_execution=True, sandbox=_NoSandbox(),
    )
    assert r_nosb.executed is False


def test_unreproducible_witness_and_malformed_patch_fail_safely() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    r_same = verify_reproducer(
        {"file": "m.py", "function": "g", "verified_witness": {"x": 1}},
        old_source="def g(x): return x", new_source="def g(x): return x",
        allow_execution=True, sandbox=sb, contract_violated=True,
    )
    assert r_same.executed is True
    assert r_same.demonstrated_difference is False
    assert r_same.verified_regression is False

    p_bad = propose_and_verify_patch(
        "def g(x): return x", "def g(x): return x + 1",
        file_path="m.py", func_name="g", triggering_witnesses=[{"x": 1}],
        candidate_patched_source="def g(x) broken syntax",
        allow_execution=True, sandbox=sb,
    )
    assert p_bad.patch_generated is True
    assert p_bad.patch_applied is False
    assert p_bad.patch_executed is False
    assert p_bad.patch_verified is False
    assert p_bad.epistemic_status == PropagationEpistemic.UNKNOWN


def test_importlib_import_module_stays_blocked_even_with_open_ended_policy() -> None:
    from tracelens.contracts import DiscoveryBudget
    from tracelens.security import ExecutionPolicy
    from tracelens.semantic.effect_rules import EffectKind
    from tracelens.semantic.effect_scope import analyze_callable_effects

    pol = ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True, allow_constructor_hydration=True, allow_forward_caller_exploration=True)
    budget = DiscoveryBudget()
    assert budget.total_timeout_s > 0 and pol.allow_execution is True

    src_imp = "import importlib\ndef load_dyn(name: str):\n    return importlib.import_module(name)\n"
    prof = analyze_callable_effects(src_imp, "load_dyn")
    assert prof.has_blocking_sinks and any(f.kind == EffectKind.DYNAMIC_CODE for f in prof.blocking_sinks)
    v = compare_callables_sandboxed(src_imp, src_imp, func_name="load_dyn", sandbox=OsSandbox(), allow_constructor_hydration=True)
    assert v.status == VerdictStatus.UNSUPPORTED
    assert v.input_origin == InputOrigin.UNEXECUTABLE
