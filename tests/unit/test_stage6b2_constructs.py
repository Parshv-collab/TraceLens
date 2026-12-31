"""Regression tests for Stage 6B.2 Python construct & boundary upgrades."""

from __future__ import annotations

from tracelens.contracts import VerdictStatus
from tracelens.sandbox import OsSandbox
from tracelens.semantic.diff_runner import compare_callables_sandboxed


def test_property_descriptor_diff_detected_in_sandbox() -> None:
    sb = OsSandbox()
    old_s = "class Box:\n    def __init__(self):\n        self._v = 1\n    @property\n    def val(self) -> int:\n        return self._v\n"
    new_s = "class Box:\n    def __init__(self):\n        self._v = 1\n    @property\n    def val(self) -> int:\n        return self._v + 1\n"
    v = compare_callables_sandboxed(old_s, new_s, func_name="Box.val", sandbox=sb)
    assert v.status == VerdictStatus.DIFFERENT
    assert v.replay_outcome is not None
    assert v.replay_outcome.old_value_repr == "1"
    assert v.replay_outcome.new_value_repr == "2"


def test_negative_zero_float_diff_detected_in_sandbox() -> None:
    sb = OsSandbox()
    old_s = "def norm(x: float) -> float:\n    return x\n"
    new_s = "def norm(x: float) -> float:\n    return 0.0 if x == 0 else x\n"
    v = compare_callables_sandboxed(old_s, new_s, func_name="norm", sandbox=sb)
    assert v.status == VerdictStatus.DIFFERENT
    assert v.verified_witness == {"x": -0.0}


def test_str_whitespace_boundary_finds_valid_str_witness() -> None:
    sb = OsSandbox()
    old_s = "def trim(s: str) -> str:\n    return s.strip()\n"
    new_s = "def trim(s: str) -> str:\n    return s.lstrip()\n"
    v = compare_callables_sandboxed(old_s, new_s, func_name="trim", sandbox=sb)
    assert v.status == VerdictStatus.DIFFERENT
    assert isinstance(v.verified_witness, dict)
    assert isinstance(v.verified_witness.get("s"), str)


def test_async_decorator_generator_and_closure_diffs() -> None:
    sb = OsSandbox()
    old_a = "async def af(x: int) -> int:\n    return x * 2\n"
    new_a = "async def af(x: int) -> int:\n    return x + 1 if x == 0 else x * 2\n"
    assert compare_callables_sandboxed(old_a, new_a, func_name="af", sandbox=sb).status == VerdictStatus.DIFFERENT

    old_g = "def gen(n: int):\n    for i in range(n):\n        yield i\n"
    new_g = "def gen(n: int):\n    for i in range(n + 1):\n        yield i\n"
    assert compare_callables_sandboxed(old_g, new_g, func_name="gen", sandbox=sb).status == VerdictStatus.DIFFERENT


def test_zip_iterator_and_cross_type_probe_do_not_false_positive() -> None:
    sb = OsSandbox()
    old_z = "def pairs(xs):\n    return zip(xs, xs)\n"
    assert compare_callables_sandboxed(old_z, old_z, func_name="pairs", sandbox=sb).status == VerdictStatus.UNKNOWN

    old_c = "def clamp_int(x: int) -> int:\n    if x < 0:\n        return 0\n    if x > 10:\n        return 10\n    return x\n"
    new_c = "def clamp_int(x: int) -> int:\n    return min(10, max(0, x))\n"
    assert compare_callables_sandboxed(old_c, new_c, func_name="clamp_int", sandbox=sb).status == VerdictStatus.UNKNOWN


def test_same_module_base_class_zero_arg_subclass_supported() -> None:
    sb = OsSandbox()
    old_s = (
        "class Base:\n    pass\n"
        "class Spec(Base):\n"
        "    def __init__(self, s: str = '') -> None:\n        self.s = s\n"
        "    def check(self, other: str) -> bool:\n        if not other:\n            raise ValueError('bad')\n        return self.s == other\n"
    )
    new_s = (
        "class Base:\n    pass\n"
        "class Spec(Base):\n"
        "    def __init__(self, s: str = '') -> None:\n        self.s = s\n"
        "    def check(self, other: str) -> bool:\n        if not other:\n            return False\n        return self.s == other\n"
    )
    v = compare_callables_sandboxed(old_s, new_s, func_name="Spec.check", sandbox=sb)
    assert v.status == VerdictStatus.DIFFERENT
