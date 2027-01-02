"""Phase D2 tests: stateful differential oracle, arg/self/global mutations, warnings, cycles, and call sequences."""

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
from tracelens.semantic.diff_runner import compare_callables_sandboxed
from tracelens.source.graph import build_project_graph
from tracelens.source.graph_extensions import build_extended_graph_intel
from tracelens.synthesis.repro_verifier import verify_reproducer


def test_d2_in_place_arg_mutation_self_state_and_warnings_detected() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    old_mut = "def normalize_items(items: list) -> None:\n    items.sort()\n"
    new_mut = "def normalize_items(items: list) -> None:\n    sorted(items)\n"
    v_mut = compare_callables_sandboxed(old_mut, new_mut, func_name="normalize_items", sandbox=sb)
    assert v_mut.status == VerdictStatus.DIFFERENT
    assert v_mut.replay_outcome is not None
    assert "mutated_args" in (v_mut.replay_outcome.old_value_repr or "")

    old_self = (
        "class Counter:\n"
        "    def __init__(self):\n        self.total = 0\n"
        "    def bump(self, n: int) -> None:\n        self.total += n\n"
    )
    new_self = (
        "class Counter:\n"
        "    def __init__(self):\n        self.total = 0\n"
        "    def bump(self, n: int) -> None:\n        self.total = n\n"
    )
    v_self = compare_callables_sandboxed(old_self, new_self, func_name="Counter.bump", sandbox=sb)
    assert v_self.status == VerdictStatus.DIFFERENT
    assert v_self.replay_outcome is not None
    assert "self_state" in (v_self.replay_outcome.old_value_repr or "") or "self_state" in (v_self.replay_outcome.new_value_repr or "")

    old_warn = "import warnings\ndef calc(x: int) -> int:\n    return x + 1\n"
    new_warn = "import warnings\ndef calc(x: int) -> int:\n    warnings.warn('deprecated', DeprecationWarning)\n    return x + 1\n"
    v_warn = compare_callables_sandboxed(old_warn, new_warn, func_name="calc", sandbox=sb)
    assert v_warn.status == VerdictStatus.DIFFERENT
    assert "warnings(" in (v_warn.replay_outcome.new_value_repr or "")


def test_d2_two_step_call_sequence_order_sensitivity_and_repro() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    old_seq = (
        "class Accum:\n"
        "    def __init__(self):\n        self.items = []\n"
        "    def push(self, x: int) -> int:\n"
        "        self.items.append(x)\n"
        "        return sum(self.items)\n"
    )
    new_seq = (
        "class Accum:\n"
        "    def __init__(self):\n        self.items = []\n"
        "    def push(self, x: int) -> int:\n"
        "        if x != 0:\n            self.items.append(x)\n"
        "        if len(self.items) >= 2:\n            return 999\n"
        "        return sum(self.items)\n"
    )
    v_seq = compare_callables_sandboxed(old_seq, new_seq, func_name="Accum.push", sandbox=sb)
    assert v_seq.status == VerdictStatus.DIFFERENT
    assert v_seq.verified_witness is not None

    ver = verify_reproducer(
        {"file": "acc.py", "function": "Accum.push", "verified_witness": v_seq.verified_witness},
        old_source=old_seq, new_source=new_seq, allow_execution=True, sandbox=sb, contract_violated=False,
    )
    assert ver.executed is True
    assert ver.demonstrated_difference is True


def test_d2_custom_unserialisable_and_cyclic_never_claimed_equivalent() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    src_custom = (
        "class Opaque:\n"
        "    def __repr__(self): raise RuntimeError('NO_REPR')\n"
        "def make(x: int):\n"
        "    a = []; a.append(a)\n"
        "    return Opaque() if x >= 0 else a\n"
    )
    v = compare_callables_sandboxed(src_custom, src_custom, func_name="make", sandbox=sb)
    assert v.status == VerdictStatus.UNKNOWN
    assert "unserialisable" in v.reason.lower() or "cyclic" in v.reason.lower() or "incomplete" in v.reason.lower()


def test_d2_propagation_detects_caller_arg_mutation_divergence(tmp_path: pathlib.Path) -> None:
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    old_files = {
        "core.py": "def step(x: int) -> int:\n    return x\n",
        "caller_mod.py": "from core import step\ndef process_buf(x: int, buf: list) -> None:\n    v = step(x)\n    buf.append(v)\n    return None\n",
    }
    new_files = {
        "core.py": "def step(x: int) -> int:\n    return x + 10\n",
        "caller_mod.py": old_files["caller_mod.py"],
    }
    graph = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_files)
    sv = SemanticVerdict(
        expr_old=old_files["core.py"], expr_new=new_files["core.py"],
        status=VerdictStatus.DIFFERENT, reason="w", verified_witness={"x": 1},
        input_origin=InputOrigin.STATISTICALLY_INFERRED,
    )
    reps = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext, semantic_verdicts=[sv],
        semantic_metadata=[{"file": "core.py", "symbol": "step", "lineno": 1}],
        old_files=old_files, new_files=new_files, sandbox=sb,
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True),
        runtime_seeds={"caller_mod:process_buf": {"x": 1, "buf": [9]}},
    )
    c0 = reps[0].caller_impacts[0]
    assert c0.relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    assert c0.propagation_status == PropagationEpistemic.EXPERIMENTALLY_OBSERVED


def test_d2_float_nan_proxy_divergence_and_repro_verification() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    old_f = "import math\ndef parse_num(val: float) -> bool:\n    return not math.isnan(val)\n"
    new_f = "def parse_num(val: float) -> bool:\n    return isinstance(val, (int, float))\n"
    v = compare_callables_sandboxed(old_f, new_f, func_name="parse_num", sandbox=sb)
    assert v.status == VerdictStatus.DIFFERENT
    assert v.verified_witness is not None
    assert v.verified_witness.get("val", {}).get("__tracelens_proxy__") == "float_nan"
    rr = verify_reproducer(
        {"file": "num.py", "function": "parse_num", "verified_witness": v.verified_witness},
        old_source=old_f, new_source=new_f, allow_execution=True, sandbox=sb,
    )
    assert rr.executed is True
    assert rr.demonstrated_difference is True
