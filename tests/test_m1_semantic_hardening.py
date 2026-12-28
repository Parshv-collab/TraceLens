"""M1 regression and property-based tests for A01-A07 and B01 semantic/proof soundness."""

from hypothesis import given, settings
import hypothesis.strategies as st

from tracelens.contracts import DomainAssumption, VerdictStatus
from tracelens.mutation.operators import filter_equivalent_mutants, find_sites
from tracelens.semantic.engine import compare_expressions
from tracelens.semantic.function_lift import compare_functions


def test_a01_default_parameter_changes_not_equivalent():
    f1 = "def calc(x, fee=1):\n    return x + fee\n"
    f2 = "def calc(x, fee=50):\n    return x + fee\n"
    v = compare_functions(f1, f2)
    assert v.status == VerdictStatus.DIFFERENT
    assert v.verified_witness == {"x": 0}
    assert v.replay_outcome is not None and v.replay_outcome.diverged


def test_a02_removed_potentially_raising_statement_detected():
    f1 = "def calc(x):\n    y = 1 // x\n    return x\n"
    f2 = "def calc(x):\n    return x\n"
    v = compare_functions(f1, f2)
    assert v.status == VerdictStatus.DIFFERENT
    assert v.verified_witness == {"x": 0}
    assert v.replay_outcome is not None
    assert "ZeroDivisionError" in (v.replay_outcome.old_exception or "")


def test_a03_nested_conditional_fallthrough_detected():
    f1 = "def calc(a, b):\n    if a:\n        if b:\n            return 1\n    return 2\n"
    f2 = "def calc(a, b):\n    if a:\n        if b:\n            return 1\n        return None\n    return 2\n"
    v = compare_functions(f1, f2)
    assert v.status == VerdictStatus.DIFFERENT
    assert v.replay_outcome is not None and v.replay_outcome.diverged


def test_a04_generator_conversion_rejected_as_unsupported():
    f1 = "def calc(x):\n    return x\n"
    f2 = "def calc(x):\n    return x\n    yield x\n"
    v = compare_functions(f1, f2)
    assert v.status == VerdictStatus.UNSUPPORTED


def test_a05_custom_decorator_rejected_as_unsupported():
    f1 = "def calc(x):\n    return x\n"
    f2 = "@double\ndef calc(x):\n    return x\n"
    v = compare_functions(f1, f2)
    assert v.status == VerdictStatus.UNSUPPORTED


def test_a07_mutation_filter_never_drops_divergent_or_decorated_mutants():
    src = (
        "@double\n"
        "def calc(x):\n"
        "    if x >= 10:\n"
        "        return 1\n"
        "    return 0\n"
    )
    sites = find_sites(src, None, "mod.py")
    remaining, eq = filter_equivalent_mutants(src, sites, semantic_check=True)
    # No mutant in @double decorated function should be marked EQUIVALENT.
    assert eq == []
    assert len(remaining) == len(sites)


def test_b01_bounded_exhaustive_does_not_claim_exhaustive_on_string_samples():
    dom = DomainAssumption(
        var_types={"s": "str"},
        allow_str_container=True,
        str_max_len=32,
        bounded_exhaustive=True,
    )
    v = compare_expressions("s.strip() == 'abc'", "s.strip() == 'abc' and len(s) <= 32", assumptions=dom)
    assert v.status == VerdictStatus.UNKNOWN
    assert v.status != VerdictStatus.EQUIVALENT


def test_b01_bounded_exhaustive_does_not_claim_exhaustive_on_list_samples():
    dom = DomainAssumption(
        var_types={"xs": "list_int"},
        allow_str_container=True,
        container_max_len=16,
        bounded_exhaustive=True,
    )
    v = compare_expressions("len(xs) >= 0", "len(xs) <= 100", assumptions=dom)
    # Not proven across all lists up to len 16 by 10 sample lists -> must NOT be EQUIVALENT.
    assert v.status == VerdictStatus.UNKNOWN


@given(d1=st.integers(min_value=-20, max_value=20), d2=st.integers(min_value=-20, max_value=20))
@settings(max_examples=10)
def test_a01_property_differing_defaults_never_equivalent(d1, d2):
    f1 = f"def f(x, k={d1}):\n    return x + k\n"
    f2 = f"def f(x, k={d2}):\n    return x + k\n"
    v = compare_functions(f1, f2)
    if d1 == d2:
        assert v.status == VerdictStatus.EQUIVALENT
    else:
        assert v.status == VerdictStatus.DIFFERENT
