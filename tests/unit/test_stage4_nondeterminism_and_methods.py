"""Acceptance tests for Stage 4 Batch 4B: nondeterminism, exception messages, methods, multi-witness."""

from __future__ import annotations

import pytest

from tracelens.contracts import InputOrigin, VerdictStatus
from tracelens.sandbox import OsSandbox, SandboxResult, SandboxUnavailableError
from tracelens.semantic.diff_runner import compare_callables_sandboxed
from tracelens.semantic.nondeterminism import StabilityClassification, classify_repeated_runs


def test_classify_repeated_runs_distinguishes_all_five_stability_states() -> None:
    eq = classify_repeated_runs([{"ok": True, "val": 1}] * 3, [{"ok": True, "val": 1}] * 3)
    assert eq.stability == StabilityClassification.STABLE_EQUAL
    assert not eq.diverged_between_versions

    diff = classify_repeated_runs([{"ok": True, "val": 1}] * 3, [{"ok": True, "val": 2}] * 3)
    assert diff.stability == StabilityClassification.STABLE_DIFFERENT
    assert diff.diverged_between_versions

    uo = classify_repeated_runs([{"ok": True, "val": 1}, {"ok": True, "val": 2}, {"ok": True, "val": 1}], [{"ok": True, "val": 1}] * 3)
    assert uo.stability == StabilityClassification.UNSTABLE_OLD
    assert not uo.diverged_between_versions

    un = classify_repeated_runs([{"ok": True, "val": 1}] * 3, [{"ok": True, "val": 1}, {"ok": True, "val": 3}, {"ok": True, "val": 1}])
    assert un.stability == StabilityClassification.UNSTABLE_NEW
    assert not un.diverged_between_versions

    bu = classify_repeated_runs([{"ok": True, "val": 1}, {"ok": True, "val": 2}], [{"ok": True, "val": 3}, {"ok": True, "val": 4}])
    assert bu.stability == StabilityClassification.BOTH_UNSTABLE
    assert not bu.diverged_between_versions


def test_deterministic_equal_and_different_functions() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    eq_v = compare_callables_sandboxed("def f(x: int) -> int:\n    return x + 2\n", "def f(x: int) -> int:\n    return (x + 1) + 1\n", func_name="f", sandbox=sb)
    assert eq_v.status == VerdictStatus.UNKNOWN
    assert eq_v.nondeterminism is not None
    assert eq_v.nondeterminism["stability"] == StabilityClassification.STABLE_EQUAL.value
    assert "cannot prove equivalence or determinism" in eq_v.reason

    diff_v = compare_callables_sandboxed("def f(x: int) -> int:\n    return x * 2\n", "def f(x: int) -> int:\n    return x * 3\n", func_name="f", sandbox=sb)
    assert diff_v.status == VerdictStatus.DIFFERENT
    assert diff_v.nondeterminism is not None
    assert diff_v.nondeterminism["stability"] == StabilityClassification.STABLE_DIFFERENT.value


def test_random_and_time_dependent_behaviour_stays_unknown() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    old_src = "def pick(x: int) -> float:\n    return 0.5\n"
    new_rand = "import random\ndef pick(x: int) -> float:\n    return random.random()\n"
    v_rand = compare_callables_sandboxed(old_src, new_rand, func_name="pick", sandbox=sb, repeat_runs=3)
    assert v_rand.status == VerdictStatus.UNKNOWN
    assert v_rand.nondeterminism is not None
    assert v_rand.nondeterminism["stability"] == StabilityClassification.UNSTABLE_NEW.value

    old_time = "import time\ndef stamp(x: int) -> int:\n    return time.monotonic_ns() + x\n"
    new_time = "import time\ndef stamp(x: int) -> int:\n    return time.monotonic_ns() + x + 1\n"
    v_time = compare_callables_sandboxed(old_time, new_time, func_name="stamp", sandbox=sb, repeat_runs=3)
    assert v_time.status == VerdictStatus.UNKNOWN
    assert v_time.nondeterminism is not None
    assert v_time.nondeterminism["stability"] in (StabilityClassification.BOTH_UNSTABLE.value, StabilityClassification.UNSTABLE_OLD.value, StabilityClassification.UNSTABLE_NEW.value)


def test_exception_type_and_exception_message_only_differences() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    v_type = compare_callables_sandboxed(
        "def parse(x: int) -> int:\n    raise ValueError('bad')\n",
        "def parse(x: int) -> int:\n    raise TypeError('bad')\n",
        func_name="parse", sandbox=sb,
    )
    assert v_type.status == VerdictStatus.DIFFERENT

    v_msg = compare_callables_sandboxed(
        "def parse(x: int) -> int:\n    raise ValueError('invalid input alpha')\n",
        "def parse(x: int) -> int:\n    raise ValueError('invalid input beta')\n",
        func_name="parse", sandbox=sb,
    )
    assert v_msg.status == VerdictStatus.DIFFERENT
    assert v_msg.replay_outcome is not None
    assert v_msg.replay_outcome.old_exception == "ValueError: invalid input alpha"
    assert v_msg.replay_outcome.new_exception == "ValueError: invalid input beta"


def test_staticmethod_classmethod_and_unsupported_instance_methods() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    old_cls = (
        "class Calc:\n"
        "    scale = 2\n"
        "    @staticmethod\n"
        "    def add(a: int, b: int) -> int:\n"
        "        return a + b\n"
        "    @classmethod\n"
        "    def scaled(cls, x: int) -> int:\n"
        "        return x * cls.scale\n"
    )
    new_cls = (
        "class Calc:\n"
        "    scale = 3\n"
        "    @staticmethod\n"
        "    def add(a: int, b: int) -> int:\n"
        "        return a - b\n"
        "    @classmethod\n"
        "    def scaled(cls, x: int) -> int:\n"
        "        return x * cls.scale\n"
    )
    v_static = compare_callables_sandboxed(old_cls, new_cls, func_name="Calc.add", sandbox=sb)
    assert v_static.status == VerdictStatus.DIFFERENT

    v_class = compare_callables_sandboxed(old_cls, new_cls, func_name="Calc.scaled", sandbox=sb)
    assert v_class.status == VerdictStatus.DIFFERENT
    assert v_class.verified_witness is not None and v_class.verified_witness["x"] != 0

    req_init = "class Service:\n    def __init__(self, db_url: str) -> None:\n        self.db_url = db_url\n    def run(self, x: int) -> int:\n        return x\n"
    v_unsup = compare_callables_sandboxed(req_init, req_init, func_name="Service.run", sandbox=sb)
    assert v_unsup.status == VerdictStatus.UNSUPPORTED
    assert v_unsup.input_origin == InputOrigin.UNEXECUTABLE
    assert "requires constructor arguments" in v_unsup.reason


def test_multiple_distinct_divergence_witnesses_collected() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    old_src = "def f(x: int) -> int:\n    if x < 0:\n        return -1\n    return x\n"
    new_src = "def f(x: int) -> int:\n    if x < 0:\n        raise ValueError('neg')\n    return x + 1\n"
    v = compare_callables_sandboxed(old_src, new_src, func_name="f", sandbox=sb, max_witnesses=4)
    assert v.status == VerdictStatus.DIFFERENT
    assert len(v.additional_witnesses) >= 1


def test_sandbox_timeout_and_failure_fail_closed() -> None:
    class _TimeoutSandbox(OsSandbox):
        def is_available(self) -> bool:
            return True

        def run_python_script(self, *args, **kwargs) -> SandboxResult:
            return SandboxResult(returncode=124, stdout="", stderr="timed out")

    class _BlockedSandbox(OsSandbox):
        def is_available(self) -> bool:
            return True

        def run_python_script(self, *args, **kwargs) -> SandboxResult:
            raise SandboxUnavailableError("bwrap denied")

    src = "def f(x: int) -> int:\n    return x\n"
    v_to = compare_callables_sandboxed(src, src, func_name="f", sandbox=_TimeoutSandbox())
    assert v_to.status == VerdictStatus.UNSUPPORTED
    assert v_to.input_origin == InputOrigin.UNEXECUTABLE

    v_blk = compare_callables_sandboxed(src, src, func_name="f", sandbox=_BlockedSandbox())
    assert v_blk.status == VerdictStatus.UNSUPPORTED
    assert v_blk.input_origin == InputOrigin.UNEXECUTABLE
