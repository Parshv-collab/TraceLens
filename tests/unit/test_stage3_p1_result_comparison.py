"""Stage 3.1 P1 unit tests for lossless typed result and exception outcome comparison."""

from __future__ import annotations

import pathlib

import pytest

from tracelens.contracts import (
    CallerRelationshipKind,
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


def _run_case(
    tmp_path: pathlib.Path,
    old_callers: str,
    new_callers: str,
    caller_names: list[str],
) -> dict[str, tuple[CallerRelationshipKind, PropagationEpistemic, str | None, str | None, str]]:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    old_files = {
        "pricing.py": "def fn(x):\n    return 1 if x == 0 else 2\n",
        "callers.py": f"from pricing import fn\n{old_callers}\n",
    }
    new_files = {
        "pricing.py": "def fn(x):\n    return 9 if x == 0 else 2\n",
        "callers.py": f"from pricing import fn\n{new_callers}\n",
    }
    graph = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_files)
    sv = SemanticVerdict(
        expr_old=old_files["pricing.py"], expr_new=new_files["pricing.py"],
        status=VerdictStatus.DIFFERENT, reason="witness", verified_witness={"x": 0},
        input_origin=InputOrigin.STATISTICALLY_INFERRED,
    )
    reps = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext, semantic_verdicts=[sv],
        semantic_metadata=[{"file": "pricing.py", "symbol": "fn", "lineno": 1}],
        old_files=old_files, new_files=new_files, sandbox=sb,
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True),
    )
    by_sym = {c.caller_symbol: c for c in reps[0].caller_impacts}
    return {
        nm: (
            by_sym[f"callers:{nm}"].relationship,
            by_sym[f"callers:{nm}"].propagation_status,
            by_sym[f"callers:{nm}"].expected_outcome,
            by_sym[f"callers:{nm}"].observed_outcome,
            by_sym[f"callers:{nm}"].uncertainty,
        )
        for nm in caller_names
    }


def test_typed_primitives_collections_nan_and_neg_zero(tmp_path: pathlib.Path) -> None:
    """Verify bool vs int (nested), tuple vs list, nested dicts/sets, NaN, and -0.0 vs +0.0."""
    old_c = "\n".join([
        "def bool_vs_int(x): fn(x); return True",
        "def nested_bool_vs_int(x): fn(x); return {'k': [True], 's': {True}}",
        "def tuple_vs_list(x): fn(x); return (1, 2)",
        "def nested_order_insensitive(x): fn(x); return {'a': (1, {2, 3}), 'b': [True, 2]}",
        "def nan_vs_nan(x): fn(x); return float('nan')",
        "def nan_vs_zero(x): fn(x); return float('nan')",
        "def neg_zero_vs_pos(x): fn(x); return -0.0",
    ])
    new_c = "\n".join([
        "def bool_vs_int(x): fn(x); return 1",
        "def nested_bool_vs_int(x): fn(x); return {'k': [1], 's': {1}}",
        "def tuple_vs_list(x): fn(x); return [1, 2]",
        "def nested_order_insensitive(x): fn(x); return {'b': [True, 2], 'a': (1, {3, 2})}",
        "def nan_vs_nan(x): fn(x); return float('nan')",
        "def nan_vs_zero(x): fn(x); return 0.0",
        "def neg_zero_vs_pos(x): fn(x); return 0.0",
    ])
    res = _run_case(
        tmp_path, old_c, new_c,
        ["bool_vs_int", "nested_bool_vs_int", "tuple_vs_list", "nested_order_insensitive", "nan_vs_nan", "nan_vs_zero", "neg_zero_vs_pos"],
    )
    assert res["bool_vs_int"][:2] == (CallerRelationshipKind.DEMONSTRATED_DIVERGENCE, PropagationEpistemic.EXPERIMENTALLY_OBSERVED)
    assert res["nested_bool_vs_int"][:2] == (CallerRelationshipKind.DEMONSTRATED_DIVERGENCE, PropagationEpistemic.EXPERIMENTALLY_OBSERVED)
    assert res["tuple_vs_list"][:2] == (CallerRelationshipKind.DEMONSTRATED_DIVERGENCE, PropagationEpistemic.EXPERIMENTALLY_OBSERVED)
    assert res["nested_order_insensitive"][:2] == (CallerRelationshipKind.ACTUAL_INVOCATION, PropagationEpistemic.EXPERIMENTALLY_OBSERVED)
    assert res["nan_vs_nan"][:2] == (CallerRelationshipKind.ACTUAL_INVOCATION, PropagationEpistemic.EXPERIMENTALLY_OBSERVED)
    assert res["nan_vs_zero"][:2] == (CallerRelationshipKind.DEMONSTRATED_DIVERGENCE, PropagationEpistemic.EXPERIMENTALLY_OBSERVED)
    assert res["neg_zero_vs_pos"][:2] == (CallerRelationshipKind.DEMONSTRATED_DIVERGENCE, PropagationEpistemic.EXPERIMENTALLY_OBSERVED)
    assert res["neg_zero_vs_pos"][2] == "-0.0" and res["neg_zero_vs_pos"][3] == "0.0"


def test_exception_args_and_custom_objects_never_rely_on_unsafe_repr(tmp_path: pathlib.Path) -> None:
    """Differing exception messages diverge; custom objects & non-serialisable exc args return UNKNOWN without calling repr."""
    box_def = (
        "class Box:\n"
        "    def __init__(self, v): self.v = v\n"
        "    def __repr__(self): raise RuntimeError('CUSTOM_REPR_MUST_NOT_RUN')\n"
        "class CodeErr(Exception):\n"
        "    def __init__(self, code): self.code = code\n"
    )
    old_c = box_def + "\n".join([
        "def exc_msg_diff(x): fn(x); raise ValueError('old reason')",
        "def exc_msg_same(x): fn(x); raise ValueError('identical reason')",
        "def exc_custom_attr(x): fn(x); raise CodeErr(400)",
        "def exc_unserialisable_arg(x): fn(x); raise ValueError(Box(1))",
        "def custom_ret(x): fn(x); return Box(1)",
        "def nested_custom_ret(x): fn(x); return [1, Box(1)]",
        "def cyclic_ret(x): fn(x); a = []; a.append(a); return a",
        "def custom_vs_int(x): fn(x); return Box(1)",
    ])
    new_c = box_def + "\n".join([
        "def exc_msg_diff(x): fn(x); raise ValueError('new reason')",
        "def exc_msg_same(x): fn(x); raise ValueError('identical reason')",
        "def exc_custom_attr(x): fn(x); raise CodeErr(500)",
        "def exc_unserialisable_arg(x): fn(x); raise ValueError(Box(2))",
        "def custom_ret(x): fn(x); return Box(2)",
        "def nested_custom_ret(x): fn(x); return [1, Box(1)]",
        "def cyclic_ret(x): fn(x); a = []; a.append(a); return a",
        "def custom_vs_int(x): fn(x); return 1",
    ])
    res = _run_case(
        tmp_path, old_c, new_c,
        ["exc_msg_diff", "exc_msg_same", "exc_custom_attr", "exc_unserialisable_arg", "custom_ret", "nested_custom_ret", "cyclic_ret", "custom_vs_int"],
    )
    assert res["exc_msg_diff"][:2] == (CallerRelationshipKind.DEMONSTRATED_DIVERGENCE, PropagationEpistemic.EXPERIMENTALLY_OBSERVED)
    assert res["exc_msg_same"][:2] == (CallerRelationshipKind.ACTUAL_INVOCATION, PropagationEpistemic.EXPERIMENTALLY_OBSERVED)
    assert res["exc_custom_attr"][:2] == (CallerRelationshipKind.DEMONSTRATED_DIVERGENCE, PropagationEpistemic.EXPERIMENTALLY_OBSERVED)
    for unk_case in ("exc_unserialisable_arg", "custom_ret", "nested_custom_ret", "cyclic_ret", "custom_vs_int"):
        rel, epi, exp_o, obs_o, unc = res[unk_case]
        assert epi == PropagationEpistemic.UNKNOWN, f"{unk_case} must be UNKNOWN, got {epi}"
        assert rel == CallerRelationshipKind.ACTUAL_INVOCATION
        assert "CUSTOM_REPR_MUST_NOT_RUN" not in str(exp_o) + str(obs_o) + unc
