"""Stage 2 adversarial semantic correctness & sandboxed Tier 2 differential tests."""

from __future__ import annotations

import pathlib

import pytest

from tracelens.contracts import (
    ChangeIntentContract,
    InputOrigin,
    IntentClassification,
    IntentRequirement,
    ReplayOutcome,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.intent.evaluator import evaluate_intent
from tracelens.sandbox import OsSandbox
from tracelens.semantic.cfg import compare_functions_cfg
from tracelens.semantic.diff_runner import compare_callables_sandboxed
from tracelens.semantic.function_lift import UnsupportedFunctionError, compare_functions, lift_function


def test_both_branch_overwrite_of_raising_expr_does_not_drop_exception() -> None:
    """If both if/else branches overwrite `y = 1 // x`, function_lift must not drop ZeroDivisionError."""
    old_src = (
        "def f(x):\n"
        "    y = 1 // x\n"
        "    if x > 0:\n"
        "        y = 0\n"
        "    else:\n"
        "        y = 1\n"
        "    return y\n"
    )
    new_src = "def f(x):\n    return 0 if x > 0 else 1\n"

    with pytest.raises(UnsupportedFunctionError):
        lift_function(old_src)

    v = compare_functions(old_src, new_src)
    assert v.status == VerdictStatus.DIFFERENT
    assert v.verified_witness == {"x": 0}


def test_default_parameter_change_with_required_arg_finds_divergence() -> None:
    """Changed default param with required arg causing ZeroDivision on 0 must still probe non-zero."""
    old_src = "def f(a, x=1):\n    return x // a\n"
    new_src = "def f(a, x=2):\n    return x // a\n"

    v = compare_functions_cfg(old_src, new_src)
    assert v.status == VerdictStatus.DIFFERENT
    assert v.verified_witness == {"a": 1}


def test_tier2_sandboxed_diff_supports_decorators_kwonly_generators_async_closures() -> None:
    """Verify Tier 2 sandboxed diff catches divergence across complex Python constructs safely."""
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host; fail-closed tested separately")

    # 1. Decorators preserved (not stripped!)
    dec_old = (
        "def double_out(fn):\n"
        "    return lambda x: fn(x) * 2\n"
        "@double_out\n"
        "def calc(x):\n"
        "    return x + 1\n"
    )
    dec_new = (
        "def triple_out(fn):\n"
        "    return lambda x: fn(x) * 3\n"
        "@triple_out\n"
        "def calc(x):\n"
        "    return x + 1\n"
    )
    v_dec = compare_callables_sandboxed(dec_old, dec_new, func_name="calc", sandbox=sb)
    assert v_dec.status == VerdictStatus.DIFFERENT
    assert v_dec.analysis_tier == "tier2_sandboxed_diff"
    assert v_dec.input_origin == InputOrigin.STATISTICALLY_INFERRED

    # 2. Keyword-only params
    kw_old = "def scale(x, *, factor=2):\n    return x * factor\n"
    kw_new = "def scale(x, *, factor=3):\n    return x * factor\n"
    v_kw = compare_callables_sandboxed(kw_old, kw_new, func_name="scale", sandbox=sb)
    assert v_kw.status == VerdictStatus.DIFFERENT

    # 3. Generators (yield)
    gen_old = "def gen(n):\n    for i in range(n):\n        yield i\n"
    gen_new = "def gen(n):\n    for i in range(n):\n        yield i + 1\n"
    v_gen = compare_callables_sandboxed(gen_old, gen_new, func_name="gen", sandbox=sb)
    assert v_gen.status == VerdictStatus.DIFFERENT

    # 4. Async/await
    async_old = "async def helper(x):\n    return x + 1\nasync def run(x):\n    return await helper(x)\n"
    async_new = "async def helper(x):\n    return x + 2\nasync def run(x):\n    return await helper(x)\n"
    v_async = compare_callables_sandboxed(async_old, async_new, func_name="run", sandbox=sb)
    assert v_async.status == VerdictStatus.DIFFERENT

    # 5. Closures
    cl_old = "def outer(x):\n    def inner(y):\n        return y + 1\n    return inner(x)\n"
    cl_new = "def outer(x):\n    def inner(y):\n        return y + 2\n    return inner(x)\n"
    v_cl = compare_callables_sandboxed(cl_old, cl_new, func_name="outer", sandbox=sb)
    assert v_cl.status == VerdictStatus.DIFFERENT


def test_tier2_sampling_never_claims_equivalent_and_blocks_side_effects_and_no_sandbox(tmp_path: pathlib.Path) -> None:
    """Sampling equal outputs yields UNKNOWN (never EQUIVALENT); missing sandbox/sinks stay UNSUPPORTED."""
    sb = OsSandbox()
    if sb.is_available():
        eq_a = "async def f(x):\n    return x + 1\n"
        eq_b = "async def f(x):\n    return 1 + x\n"
        v_eq = compare_callables_sandboxed(eq_a, eq_b, func_name="f", sandbox=sb)
        assert v_eq.status == VerdictStatus.UNKNOWN

        sink_a = "import socket\ndef ping(x):\n    return socket.socket()\n"
        sink_b = "def ping(x):\n    return None\n"
        v_sink = compare_callables_sandboxed(sink_a, sink_b, func_name="ping", sandbox=sb)
        assert v_sink.status == VerdictStatus.UNSUPPORTED
        assert v_sink.input_origin == InputOrigin.UNEXECUTABLE

    # Fail closed when sandbox unavailable: never executes host marker file
    marker = tmp_path / "must_not_run.txt"
    broken_sb = OsSandbox(bwrap_path="/nonexistent/bwrap_missing")
    s_a = f"import pathlib\ndef f(x):\n    pathlib.Path({str(marker)!r}).write_text('pwn')\n    return x\n"
    s_b = "def f(x):\n    return x + 1\n"
    v_fail = compare_callables_sandboxed(s_a, s_b, func_name="f", sandbox=broken_sb)
    assert v_fail.status == VerdictStatus.UNSUPPORTED
    assert v_fail.input_origin == InputOrigin.UNEXECUTABLE
    assert not marker.exists()


def test_explicit_contract_requires_verified_violation_not_mere_difference() -> None:
    """Old != New satisfying explicit postcondition must be INTENDED_CHANGE; broken postcondition -> regression."""
    verdict = SemanticVerdict(
        expr_old="old",
        expr_new="new",
        status=VerdictStatus.DIFFERENT,
        reason="Diverged",
        verified_witness={"price": 100},
        replay_outcome=ReplayOutcome(inputs={"price": 100}, old_value_repr="20", new_value_repr="10", diverged=True),
        input_origin=InputOrigin.EXPLICIT_CONTRACT,
    )

    # 1. Satisfied postcondition with expected_change=True -> INTENDED_CHANGE (not violation even though old != new)
    c_ok = ChangeIntentContract(
        contract_id="C1",
        title="Discount cap",
        requirements=(
            IntentRequirement(
                req_id="R1",
                description="Discount must stay non-negative",
                target_file="pricing.py",
                target_symbol="calc",
                expected_change=True,
                postcondition_expr="result >= 0",
            ),
        ),
    )
    a_ok = evaluate_intent(c_ok, [("pricing.py", "calc", verdict)])[0]
    assert a_ok.classification == IntentClassification.INTENDED_CHANGE
    assert a_ok.violated_checks == ()

    # 2. Invalid/uncheckable postcondition expression must NOT produce false contract violation
    c_err = ChangeIntentContract(
        contract_id="C2",
        title="Bad expr",
        requirements=(
            IntentRequirement(
                req_id="R2",
                description="References missing var",
                target_file="pricing.py",
                target_symbol="calc",
                postcondition_expr="missing_var > 0",
            ),
        ),
    )
    a_err = evaluate_intent(c_err, [("pricing.py", "calc", verdict)])[0]
    assert a_err.classification == IntentClassification.DIFFERENT_INTENT_UNKNOWN
    assert a_err.violated_checks == ()

    # 3. Actually verified postcondition failure -> POTENTIAL_UNINTENDED_REGRESSION
    c_bad = ChangeIntentContract(
        contract_id="C3",
        title="Minimum discount",
        requirements=(
            IntentRequirement(
                req_id="R3",
                description="Discount must be >= 15 for price >= 100",
                target_file="pricing.py",
                target_symbol="calc",
                postcondition_expr="result >= 15",
            ),
        ),
    )
    a_bad = evaluate_intent(c_bad, [("pricing.py", "calc", verdict)])[0]
    assert a_bad.classification == IntentClassification.POTENTIAL_UNINTENDED_REGRESSION
    assert len(a_bad.violated_checks) == 1


def test_compare_functions_tier2_fallback_gating() -> None:
    """compare_functions keeps Tier 1 UNSUPPORTED by default and uses OsSandbox only when enabled."""
    async_a = "async def compute(x: int):\n    return x + 1\n"
    async_b = "async def compute(x: int):\n    return x + 2\n"

    t1 = compare_functions(async_a, async_b)
    assert t1.status == VerdictStatus.UNSUPPORTED

    sb = OsSandbox()
    if sb.is_available():
        t2 = compare_functions(async_a, async_b, allow_sandbox_fallback=True, sandbox=sb)
        assert t2.status == VerdictStatus.DIFFERENT
        assert t2.analysis_tier == "tier2_sandboxed_diff"
        assert t2.input_origin == InputOrigin.TYPE_ANNOTATION

    broken_sb = OsSandbox(bwrap_path="/nonexistent/bwrap_missing")
    t2_broken = compare_functions(async_a, async_b, allow_sandbox_fallback=True, sandbox=broken_sb)
    assert t2_broken.status == VerdictStatus.UNSUPPORTED
    assert t2_broken.input_origin == InputOrigin.UNEXECUTABLE
