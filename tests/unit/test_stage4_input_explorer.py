"""Behavioural tests for Stage 4 Batch 4A guided input & boundary exploration."""

from __future__ import annotations

import ast

import pytest

from tracelens.contracts import InputOrigin, VerdictStatus
from tracelens.sandbox import OsSandbox
from tracelens.semantic.diff_runner import compare_callables_sandboxed
from tracelens.semantic.input_explorer import explore_callable_inputs


def test_boundary_exploration_finds_comparison_boundary_past_unrelated_constants() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    old_src = (
        "def score(x: int) -> int:\n"
        "    table = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]\n"
        "    if x == 100:\n        return sum(i for i in table)\n"
        "    return 0\n"
    )
    new_src = (
        "def score(x: int) -> int:\n"
        "    table = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]\n"
        "    if x == 101:\n        return sum(i for i in table)\n"
        "    return 0\n"
    )
    verdict = compare_callables_sandboxed(old_src, new_src, func_name="score", sandbox=sb)
    assert verdict.status == VerdictStatus.DIFFERENT
    assert verdict.verified_witness in ({"x": 100}, {"x": 101})
    assert "ast_boundary" in verdict.reason or "cfg_guard_z3" in verdict.reason


def test_annotations_guide_without_enforcing_runtime_types_cross_type_none_found() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    old_src = "def handle(x: int) -> int:\n    return 99 if x is None else len([x])\n"
    new_src = "def handle(x: int) -> int:\n    return 0 if x is None else len([x])\n"
    verdict = compare_callables_sandboxed(old_src, new_src, func_name="handle", sandbox=sb)
    assert verdict.status == VerdictStatus.DIFFERENT
    assert verdict.verified_witness == {"x": None}
    assert verdict.input_origin == InputOrigin.STATISTICALLY_INFERRED
    assert "cross_type_probe:None" in verdict.reason


def test_container_and_float_guided_inputs_find_tier2_divergences() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    v_list = compare_callables_sandboxed(
        "def f(items: list[int]) -> int:\n    return sum(i for i in items) if items else -1\n",
        "def f(items: list[int]) -> int:\n    return sum(i for i in items)\n",
        func_name="f", sandbox=sb,
    )
    assert v_list.status == VerdictStatus.DIFFERENT
    assert v_list.verified_witness == {"items": []}
    assert v_list.input_origin == InputOrigin.TYPE_ANNOTATION

    v_float = compare_callables_sandboxed(
        "def g(rate: float) -> float:\n    return rate * 2.0 if rate > 1.0 else 0.0\n",
        "def g(rate: float) -> float:\n    return rate * 3.0 if rate > 1.0 else 0.0\n",
        func_name="g", sandbox=sb,
    )
    assert v_float.status == VerdictStatus.DIFFERENT
    assert v_float.input_origin == InputOrigin.TYPE_ANNOTATION


def test_z3_guard_guided_inputs_reach_compound_branch_and_preserve_origin_priority() -> None:
    src = "def gate(a: int, b: int) -> int:\n    if a > 40 and b < -10:\n        return 1\n    return 0\n"
    fn = ast.parse(src).body[0]
    assert isinstance(fn, ast.FunctionDef)
    generated = explore_callable_inputs(
        [fn], ["a", "b"], [], set(), {"a": "int", "b": "int"},
        contract_inputs=[{"a": 1, "b": 1}],
        observed_inputs=[{"a": 2, "b": 2}],
    )
    assert generated[0].origin == InputOrigin.EXPLICIT_CONTRACT
    assert generated[0].selection_reason == "explicit_contract"
    assert generated[1].origin == InputOrigin.RUNTIME_OBSERVED
    assert generated[1].selection_reason == "runtime_observed"
    z3_hits = [g for g in generated if g.selection_reason.startswith("cfg_guard_z3:") and g.inputs["a"] > 40 and g.inputs["b"] < -10]
    assert z3_hits
    assert z3_hits[0].origin == InputOrigin.STATISTICALLY_INFERRED

    sb = OsSandbox()
    if sb.is_available():
        v = compare_callables_sandboxed(
            src,
            "def gate(a: int, b: int) -> int:\n    if a > 40 and b < -10:\n        return 2\n    return 0\n",
            func_name="gate", sandbox=sb,
        )
        assert v.status == VerdictStatus.DIFFERENT
        assert v.verified_witness is not None
        assert v.verified_witness["a"] > 40 and v.verified_witness["b"] < -10
        assert v.analysis_tier == "tier2_sandboxed_diff"


def test_dict_and_optional_annotations_and_combo_provenance_preserved() -> None:
    src = "def summarize(cfg: dict[str, int], limit: int | None = None) -> int:\n    return len(cfg) + (limit or 0)\n"
    fn = ast.parse(src).body[0]
    assert isinstance(fn, ast.FunctionDef)
    generated = explore_callable_inputs([fn], ["cfg", "limit"], [], {"limit"}, {"cfg": "dict[str, int]", "limit": "int | None"})
    dict_cases = [g for g in generated if isinstance(g.inputs.get("cfg"), dict)]
    assert dict_cases
    assert any(g.inputs.get("limit") is None for g in generated)
    combos = [g for g in generated if g.selection_reason.startswith(("required_params_combo[", "cartesian_guided_probe["))]
    assert combos
    assert all("cfg:" in g.selection_reason for g in combos)


def test_non_diverging_tier2_retains_executed_provenance_summary() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    src = "def identity(x: int, y: int = 1) -> int:\n    return x + y\n"
    verdict = compare_callables_sandboxed(
        src, src, func_name="identity", sandbox=sb,
        contract_inputs=[{"x": 5, "y": 1}],
        observed_inputs=[{"x": 9, "y": 2}],
    )
    assert verdict.status == VerdictStatus.UNKNOWN
    assert "explicit_contract" in verdict.reason
    assert "runtime_observed" in verdict.reason
    assert "type_annotation" in verdict.reason
    assert "statistically_inferred" in verdict.reason
    assert "executed sandboxed inputs" in verdict.reason
    assert "bounded sampling cannot prove equivalence" in verdict.reason
