"""Tests for Area B: Precision Semantic Engine."""

from tracelens.contracts import DomainAssumption, VerdictStatus
from tracelens.semantic.engine import compare_expressions


def test_supported_equivalent_finite_bool_and_constants():
    v1 = compare_expressions("1 + 2 * 3", "7")
    assert v1.status == VerdictStatus.EQUIVALENT

    dom = DomainAssumption(var_types={"a": "bool", "b": "bool"})
    v2 = compare_expressions("not (a and b)", "(not a) or (not b)", assumptions=dom)
    assert v2.status == VerdictStatus.EQUIVALENT


def test_bounded_int_equivalence():
    dom = DomainAssumption(var_types={"x": "int"}, int_bounds=(-10, 10))
    v = compare_expressions("x + 0", "x", assumptions=dom)
    assert v.status == VerdictStatus.EQUIVALENT


def test_unbounded_int_equivalence_is_honest_unknown_without_z3():
    v = compare_expressions("x + 1", "1 + x")
    # Either EQUIVALENT (if z3 is installed) or UNKNOWN (if builtin solver cannot prove unbounded int).
    assert v.status in (VerdictStatus.EQUIVALENT, VerdictStatus.UNKNOWN)


def test_different_boundary_verified_by_replay():
    v = compare_expressions("x >= 10", "x > 10")
    assert v.status == VerdictStatus.DIFFERENT
    assert v.verified_witness == {"x": 10}
    assert v.replay_outcome is not None
    assert v.replay_outcome.diverged is True
    assert v.replay_outcome.old_value_repr == "True"
    assert v.replay_outcome.new_value_repr == "False"


def test_python_operand_returning_and_or():
    # `a and b` returns `a` (e.g. 0) or `b` (e.g. 5), whereas `bool(a) and bool(b)` does not.
    v = compare_expressions("a and b", "True if (a and b) else False")
    assert v.status == VerdictStatus.DIFFERENT
    assert v.verified_witness is not None


def test_short_circuit_exception_masking():
    v = compare_expressions("x != 0 and 10 // x > 1", "10 // x > 1 and x != 0")
    assert v.status == VerdictStatus.DIFFERENT
    assert v.verified_witness == {"x": 0}
    assert v.replay_outcome is not None
    assert v.replay_outcome.old_value_repr == "False"
    assert "ZeroDivisionError" in (v.replay_outcome.new_exception or "")


def test_double_negation_not_eliminated_on_int():
    # `not (not x)` is bool, NOT `x`, for x = 5.
    v = compare_expressions("not (not x)", "x")
    assert v.status == VerdictStatus.DIFFERENT
    assert v.verified_witness is not None


def test_chained_comparison_equivalence_on_bounded_int():
    dom = DomainAssumption(var_types={"x": "int"}, int_bounds=(-5, 15))
    v = compare_expressions("0 < x < 10", "x > 0 and x < 10", assumptions=dom)
    assert v.status == VerdictStatus.EQUIVALENT


def test_none_and_is_semantics():
    dom = DomainAssumption(var_types={"x": "int_or_none"}, int_bounds=(-2, 2))
    v_eq = compare_expressions("x is None", "not (x is not None)", assumptions=dom)
    assert v_eq.status == VerdictStatus.EQUIVALENT

    v_diff = compare_expressions("x is None", "x == 0", assumptions=dom)
    assert v_diff.status == VerdictStatus.DIFFERENT


def test_unsupported_constructs_and_syntax_errors():
    for expr in ("len(x)", "x.foo", "1.5 + x", "[i for i in x]", "__import__('os')", "x ** 2"):
        v = compare_expressions(expr, "x")
        assert v.status == VerdictStatus.UNSUPPORTED

    v_err = compare_expressions("x +", "x")
    assert v_err.status == VerdictStatus.ERROR


def test_same_exception_type_different_message_not_divergent():
    """Same exception type with different message text must not be reported as DIFFERENT."""
    from tracelens.semantic.replay import replay_in_subprocess
    from tracelens.semantic.solver import outcomes_diverge

    assert outcomes_diverge((False, "TypeError: a"), (False, "TypeError: b")) is False
    assert outcomes_diverge((False, "TypeError: a"), (False, "ZeroDivisionError: b")) is True

    rep_same = replay_in_subprocess("x + None", "None + x", {"x": 1})
    assert rep_same.diverged is False
    assert rep_same.old_exception is not None and rep_same.old_exception.startswith("TypeError:")
    assert rep_same.new_exception is not None and rep_same.new_exception.startswith("TypeError:")

    verdict = compare_expressions(
        "(x + None)",
        "(None + x)",
        assumptions=DomainAssumption(var_types={"x": "int"}),
    )
    assert verdict.status != VerdictStatus.DIFFERENT
