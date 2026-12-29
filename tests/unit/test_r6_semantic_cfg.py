"""Characterization tests for Milestone R6: Semantic CFG (`tracelens.semantic.cfg`)."""

from __future__ import annotations

import ast

import pytest

from tracelens.contracts import DomainAssumption, VerdictStatus
from tracelens.semantic.cfg import (
    CfgComparisonPlan,
    CfgPathOutcome,
    _eval_func_ast,
    compare_functions_cfg,
    lift_function_cfg,
)
from tracelens.semantic.grammar import ExpressionSyntaxError, UnsupportedConstructError


def test_lift_function_cfg_branches_loops_try_and_methods() -> None:
    src = """
def compute(n: int) -> int:
    \"\"\"Docstring ignored.\"\"\"
    pass
    total: int = 0
    a, b = (1, 2)
    total += a + b
    for i in range(3):
        if i == 1:
            continue
        total += i
    try:
        if n < 0:
            raise ValueError("neg")
    except ValueError:
        return -1
    else:
        total += 1
    finally:
        total += 0
    return total
"""
    plan = lift_function_cfg(src, DomainAssumption(allow_str_container=True))
    assert isinstance(plan, CfgComparisonPlan)
    assert plan.name == "compute"
    assert plan.params == ("n",)
    assert plan.exceptions_modelled is True
    assert plan.bounded_by_loop_cap is False
    assert any(p.outcome_kind == "return" for p in plan.paths)
    assert all(isinstance(p, CfgPathOutcome) for p in plan.paths)


def test_lift_function_cfg_class_method_and_while_loop() -> None:
    method_src = """
class Box:
    def scale(self, x):
        k = 0
        while k < 2:
            k += 1
        return self.factor * x + k
"""
    plan = lift_function_cfg(method_src)
    assert plan.is_method is True
    assert plan.params == ("x",)
    assert plan.self_attrs == ("self__factor",)
    assert plan.bounded_by_loop_cap is False

    # Unproven symbolic while loop hits max_loop_iterations cap
    unproven_src = """
def spin(n):
    i = 0
    while i < n:
        i += 1
    return i
"""
    unproven_plan = lift_function_cfg(unproven_src, DomainAssumption(max_loop_iterations=2))
    assert unproven_plan.bounded_by_loop_cap is True


def test_lift_function_cfg_error_and_unsupported_constructs() -> None:
    with pytest.raises(ExpressionSyntaxError):
        lift_function_cfg("def broken(:")

    with pytest.raises(UnsupportedConstructError):
        lift_function_cfg("def gen(x):\n    yield x\n")

    with pytest.raises(UnsupportedConstructError):
        lift_function_cfg("def kw(*, x=1):\n    return x\n")

    with pytest.raises(UnsupportedConstructError):
        lift_function_cfg("class C:\n    def m(self, x):\n        self.x = x\n        return x\n")

    with pytest.raises(UnsupportedConstructError):
        lift_function_cfg("@my_custom_dec\ndef f(x):\n    return x\n")


def test_compare_functions_cfg_verdict_modes() -> None:
    # 1. Identical normalized CFG
    f1 = "def f(x):\n    if x > 0:\n        return 1\n    return 0\n"
    f2 = "def f(x):\n    if x > 0:\n        return 1\n    else:\n        return 0\n"
    v_eq = compare_functions_cfg(f1, f2)
    assert v_eq.status == VerdictStatus.EQUIVALENT
    assert v_eq.solver_backend == "cfg-normalized"

    # 2. Zero-parameter functions
    z1 = "def z():\n    return 2 + 3\n"
    z2 = "def z():\n    return 5\n"
    v_zero = compare_functions_cfg(z1, z2)
    assert v_zero.status == VerdictStatus.EQUIVALENT

    z3 = "def z():\n    return 6\n"
    v_zero_diff = compare_functions_cfg(z1, z3)
    assert v_zero_diff.status == VerdictStatus.DIFFERENT

    # 3. Default parameter change caught by cfg-default-replay
    d1 = "def g(x, fee=1):\n    return x + fee\n"
    d2 = "def g(x, fee=50):\n    return x + fee\n"
    v_def = compare_functions_cfg(d1, d2)
    assert v_def.status == VerdictStatus.DIFFERENT

    # 4. Syntax error and mismatched params
    assert compare_functions_cfg("def a(:", "def a():\n    return 1\n").status == VerdictStatus.ERROR
    assert compare_functions_cfg("def a(x):\n    return x\n", "def a(x, y):\n    return x\n").status == VerdictStatus.UNSUPPORTED

    # 5. Finite domain exhaustive equivalence
    dom_bool = DomainAssumption(var_types={"b": "bool"}, bounded_exhaustive=True)
    b1 = "def flip(b):\n    if b:\n        return 0\n    return 1\n"
    b2 = "def flip(b):\n    return 0 if b else 1\n"
    v_fin = compare_functions_cfg(b1, b2, assumptions=dom_bool)
    assert v_fin.status == VerdictStatus.EQUIVALENT


def test_eval_func_ast_loops_and_exceptions() -> None:
    src = """
def run(n):
    acc = 0
    for i in range(n):
        if i == 2:
            continue
        if i == 4:
            break
        acc += i
    try:
        if n < 0:
            raise ValueError("bad")
    except ValueError:
        return -1
    finally:
        acc += 0
    return acc
"""
    fn = ast.parse(src).body[0]
    assert isinstance(fn, ast.FunctionDef)
    assert _eval_func_ast(fn, {"n": 5}, 10) == (True, 0 + 1 + 3, False)
    assert _eval_func_ast(fn, {"n": -1}, 10) == (True, -1, False)

    spin_fn = ast.parse("def spin(n):\n    acc = 0\n    for i in range(n):\n        acc += i\n    return acc\n").body[0]
    assert isinstance(spin_fn, ast.FunctionDef)
    ok, val, cap = _eval_func_ast(spin_fn, {"n": 200}, 5)
    assert ok is False and cap is True and val == "LoopCapExceeded"
