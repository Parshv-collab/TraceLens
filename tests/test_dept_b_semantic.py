"""Tests for Milestone M2B: Department B — Precision Semantic Intelligence."""

from __future__ import annotations

import ast
import re

from hypothesis import given, settings, strategies as st
import pytest

from tracelens.contracts import DomainAssumption, VerdictStatus
from tracelens.semantic.cfg import (
    CfgComparisonPlan,
    CfgPathOutcome,
    compare_functions_cfg,
    lift_function_cfg,
)
from tracelens.semantic.engine import compare_expressions
from tracelens.semantic.function_lift import compare_functions
from tracelens.semantic.replay import (
    SAFE_REPLAY_BUILTINS,
    replay_function_in_subprocess,
    replay_in_subprocess,
)
from tracelens.semantic.solver import eval_python_ast


def test_str_container_gated_on_domain_assumption():
    # Baseline invariant: len(x) is UNSUPPORTED without explicit DomainAssumption opt-in.
    assert compare_expressions("len(x)", "x").status == VerdictStatus.UNSUPPORTED
    assert compare_expressions("'abc'", "'abc'").status == VerdictStatus.UNSUPPORTED
    assert compare_expressions("[1, 2]", "[1, 2]").status == VerdictStatus.UNSUPPORTED
    assert compare_expressions("s.startswith('a')", "True").status == VerdictStatus.UNSUPPORTED
    assert compare_expressions("x in [1, 2]", "True").status == VerdictStatus.UNSUPPORTED

    # Opt-in via var_types
    dom_str = DomainAssumption(var_types={"s": "str"})
    v_str = compare_expressions("len(s + 'a')", "len(s) + 1", assumptions=dom_str)
    assert v_str.status == VerdictStatus.EQUIVALENT
    assert v_str.solver_backend == "z3"

    # Opt-in via modelled_domain
    dom_md = DomainAssumption(modelled_domain="str_container", var_types={"s": "str"})
    assert compare_expressions("len(s)", "len(s)", assumptions=dom_md).status == VerdictStatus.EQUIVALENT


def test_safe_replay_builtins_and_isolation():
    forbidden = {"__import__", "open", "eval", "exec", "getattr", "compile", "__build_class__"}
    assert forbidden.isdisjoint(SAFE_REPLAY_BUILTINS.keys())
    for required in ("len", "str", "int", "bool", "list", "tuple", "dict", "set", "ValueError", "ZeroDivisionError"):
        assert required in SAFE_REPLAY_BUILTINS

    # Default replay_in_subprocess has empty __builtins__
    r_default = replay_in_subprocess("len(s)", "1", {"s": "hi"})
    assert r_default.old_exception is not None
    assert "NameError" in r_default.old_exception

    # allow_safe_builtins=True permits len(), still blocks __import__ and open()
    r_safe = replay_in_subprocess("len(s)", "1", {"s": "hi"}, allow_safe_builtins=True)
    assert r_safe.diverged is True
    assert r_safe.old_value_repr == "2"

    r_blocked = replay_in_subprocess("__import__('os')", "1", {}, allow_safe_builtins=True)
    assert r_blocked.old_exception is not None
    assert "NameError" in r_blocked.old_exception

    r_open = replay_in_subprocess("open('/etc/passwd')", "1", {}, allow_safe_builtins=True)
    assert r_open.old_exception is not None
    assert "NameError" in r_open.old_exception


def test_string_semantics_z3_and_replay_counterexamples():
    dom = DomainAssumption(var_types={"s": "str"}, allow_str_container=True)

    # Z3 proves s.startswith("pre") == (s[:3] == "pre") over all unbounded strings
    v_prefix = compare_expressions("s.startswith('pre')", "s[:3] == 'pre'", assumptions=dom)
    assert v_prefix.status == VerdictStatus.EQUIVALENT
    assert v_prefix.solver_backend == "z3"

    # Z3 proves containment identity
    v_in = compare_expressions("'ab' in (s + 'ab')", "True", assumptions=dom)
    assert v_in.status == VerdictStatus.EQUIVALENT
    assert v_in.solver_backend == "z3"

    # Counterexamples verified via Python replay
    v_strip = compare_expressions("s.strip() == 'ok'", "s == 'ok'", assumptions=dom)
    assert v_strip.status == VerdictStatus.DIFFERENT
    assert v_strip.replay_outcome is not None and v_strip.replay_outcome.diverged

    v_case = compare_expressions("s.lower() == 'abc'", "s == 'abc'", assumptions=dom)
    assert v_case.status == VerdictStatus.DIFFERENT

    v_ends = compare_expressions("s.endswith('xy')", "s.startswith('xy')", assumptions=dom)
    assert v_ends.status == VerdictStatus.DIFFERENT

    # Bounded-domain honesty: unprovable str methods without bounded_exhaustive=True -> UNKNOWN, NOT EQUIVALENT
    v_unk = compare_expressions("s.strip().upper()", "s.upper().strip()", assumptions=dom)
    assert v_unk.status == VerdictStatus.UNKNOWN

    # Even with bounded_exhaustive=True, sampling strings up to str_max_len=32 is NOT exhaustive -> UNKNOWN
    dom_ex = DomainAssumption(var_types={"s": "str"}, allow_str_container=True, str_max_len=32, bounded_exhaustive=True)
    v_ex = compare_expressions("s.strip().upper()", "s.upper().strip()", assumptions=dom_ex)
    assert v_ex.status == VerdictStatus.UNKNOWN
    assert "bounded_exhaustive=True" in v_ex.domain_summary

    # When str_max_len=0, the entire domain is {""}, which is genuinely exhaustively verified -> EQUIVALENT
    dom_empty = DomainAssumption(var_types={"s": "str"}, allow_str_container=True, str_max_len=0)
    v_empty = compare_expressions("s.strip().upper()", "s.upper().strip()", assumptions=dom_empty)
    assert v_empty.status == VerdictStatus.EQUIVALENT


def test_container_semantics_and_typed_replay():
    dom_dict = DomainAssumption(var_types={"d": "dict_str_int"}, allow_str_container=True)
    v_diff = compare_expressions("d.get('k', 0)", "d.get('k', 1)", assumptions=dom_dict)
    assert v_diff.status == VerdictStatus.DIFFERENT
    assert v_diff.verified_witness is not None
    assert v_diff.replay_outcome is not None and v_diff.replay_outcome.diverged

    # Truncated dict domain without bounded_exhaustive -> UNKNOWN (not EQUIVALENT)
    v_eq_unk = compare_expressions(
        "d.get('k', 0)",
        "d['k'] if 'k' in d else 0",
        assumptions=dom_dict,
    )
    assert v_eq_unk.status == VerdictStatus.UNKNOWN

    # List subscripting / IndexError divergence
    dom_list = DomainAssumption(var_types={"xs": "list_int"}, allow_str_container=True)
    v_idx = compare_expressions("len(xs) > 0", "xs[0] >= 0", assumptions=dom_list)
    assert v_idx.status == VerdictStatus.DIFFERENT
    assert v_idx.replay_outcome is not None
    assert v_idx.replay_outcome.old_value_repr == "False"
    assert "IndexError" in (v_idx.replay_outcome.new_exception or "")

    # Tuple and set inputs survive JSON transport into replay_in_subprocess with exact Python types
    r_tup = replay_in_subprocess("x[0] + len(x)", "len(x)", {"x": (10, 20)}, allow_safe_builtins=True)
    assert r_tup.diverged is True
    assert r_tup.old_value_repr == "12"

    r_set = replay_in_subprocess("1 in s", "2 in s", {"s": {1, 3}}, allow_safe_builtins=True)
    assert r_set.diverged is True
    assert r_set.old_value_repr == "True"
    assert r_set.new_value_repr == "False"


def test_short_circuit_and_left_to_right_order_in_functions():
    f_safe = (
        "def head_is_a(s):\n"
        "    if s != '' and s[0] == 'a':\n"
        "        return True\n"
        "    return False\n"
    )
    f_unsafe = (
        "def head_is_a(s):\n"
        "    if s[0] == 'a' and s != '':\n"
        "        return True\n"
        "    return False\n"
    )
    dom = DomainAssumption(var_types={"s": "str"}, allow_str_container=True)
    v = compare_functions(f_safe, f_unsafe, assumptions=dom)
    assert v.status == VerdictStatus.DIFFERENT
    assert v.verified_witness == {"s": ""}
    assert v.replay_outcome is not None
    assert v.replay_outcome.old_value_repr == "False"
    assert "IndexError" in (v.replay_outcome.new_exception or "")

    # Left-to-right exception order: KeyError vs ZeroDivisionError
    f_lr_1 = "def combine(d, x):\n    return d['a'] + (1 // x)\n"
    f_lr_2 = "def combine(d, x):\n    return (1 // x) + d['a']\n"
    dom_lr = DomainAssumption(var_types={"d": "dict_str_int", "x": "int"}, allow_str_container=True)
    v_lr = compare_functions(f_lr_1, f_lr_2, assumptions=dom_lr)
    assert v_lr.status == VerdictStatus.DIFFERENT
    assert v_lr.replay_outcome is not None
    assert "KeyError" in (v_lr.replay_outcome.old_exception or "")
    assert "ZeroDivisionError" in (v_lr.replay_outcome.new_exception or "")


def test_cfg_raise_and_try_except_equivalence_and_divergence():
    f_try = (
        "def parse_pos(x):\n"
        "    try:\n"
        "        if x < 0:\n"
        "            raise ValueError('neg')\n"
        "        return x + 1\n"
        "    except ValueError:\n"
        "        return 0\n"
    )
    f_if = (
        "def parse_pos(x):\n"
        "    if x < 0:\n"
        "        return 0\n"
        "    return x + 1\n"
    )
    plan = lift_function_cfg(f_try)
    assert isinstance(plan, CfgComparisonPlan)
    assert plan.exceptions_modelled is True
    assert len(plan.paths) == 2
    assert all(isinstance(p, CfgPathOutcome) for p in plan.paths)

    dom = DomainAssumption(var_types={"x": "int"})
    v_eq = compare_functions(f_try, f_if, assumptions=dom)
    assert v_eq.status == VerdictStatus.EQUIVALENT
    assert v_eq.exceptions_modelled is True
    assert v_eq.path_count == 2
    assert v_eq.evidence_id is not None

    # Exception type mismatch must be DIFFERENT and replay-verified
    f_val_err = (
        "def check(x):\n"
        "    if x < 0:\n"
        "        raise ValueError('bad')\n"
        "    return x\n"
    )
    f_type_err = (
        "def check(x):\n"
        "    if x < 0:\n"
        "        raise TypeError('bad')\n"
        "    return x\n"
    )
    v_exc_diff = compare_functions_cfg(f_val_err, f_type_err, assumptions=dom)
    assert v_exc_diff.status == VerdictStatus.DIFFERENT
    assert v_exc_diff.replay_outcome is not None
    assert "ValueError" in (v_exc_diff.replay_outcome.old_exception or "")
    assert "TypeError" in (v_exc_diff.replay_outcome.new_exception or "")

    # Implicit runtime exception caught by try/except
    f_div_try = (
        "def safe_div(x):\n"
        "    try:\n"
        "        return 10 // x\n"
        "    except ZeroDivisionError:\n"
        "        return -1\n"
    )
    f_div_guard = (
        "def safe_div(x):\n"
        "    if x == 0:\n"
        "        return -1\n"
        "    return 10 // x\n"
    )
    dom_bnd = DomainAssumption(var_types={"x": "int"}, int_bounds=(-3, 3))
    assert compare_functions(f_div_try, f_div_guard, assumptions=dom_bnd).status == VerdictStatus.EQUIVALENT


def test_bounded_loops_proven_vs_capped_soundness():
    # Proven constant loop bound: N = 4 <= max_loop_iterations(8)
    f_loop_const = (
        "def sum4():\n"
        "    total = 0\n"
        "    for i in range(4):\n"
        "        total += i\n"
        "    return total\n"
    )
    f_direct = "def sum4():\n    return 6\n"
    plan_const = lift_function_cfg(f_loop_const)
    assert plan_const.loop_bound_proven is True
    assert plan_const.bounded_by_loop_cap is False
    assert compare_functions(f_loop_const, f_direct).status == VerdictStatus.EQUIVALENT

    # Unproven symbolic loop bound: MUST NOT claim EQUIVALENT (must be UNKNOWN!)
    f_sym_a = (
        "def sum_n(n):\n"
        "    total = 0\n"
        "    for i in range(n):\n"
        "        total += i\n"
        "    return total\n"
    )
    f_sym_b = (
        "def sum_n(n):\n"
        "    total = 0\n"
        "    i = 0\n"
        "    while i < n:\n"
        "        total += i\n"
        "        i += 1\n"
        "    return total\n"
    )
    plan_sym = lift_function_cfg(f_sym_a)
    assert plan_sym.bounded_by_loop_cap is True
    assert plan_sym.loop_bound_proven is False

    v_capped = compare_functions(f_sym_a, f_sym_b, assumptions=DomainAssumption(var_types={"n": "int"}))
    assert v_capped.status == VerdictStatus.UNKNOWN
    assert "loop" in v_capped.reason.lower()

    # Proven via int_bounds + max_loop_iterations
    dom_proven = DomainAssumption(var_types={"n": "int"}, int_bounds=(0, 4), max_loop_iterations=6)
    v_proven = compare_functions(f_sym_a, f_sym_b, assumptions=dom_proven)
    assert v_proven.status == VerdictStatus.EQUIVALENT

    # Unproven loop bound WITH actual divergence still finds DIFFERENT via replay!
    f_sym_bug = (
        "def sum_n(n):\n"
        "    total = 0\n"
        "    for i in range(n):\n"
        "        total += i * 2\n"
        "    return total\n"
    )
    v_loop_diff = compare_functions(f_sym_a, f_sym_bug, assumptions=DomainAssumption(var_types={"n": "int"}))
    assert v_loop_diff.status == VerdictStatus.DIFFERENT
    assert v_loop_diff.replay_outcome is not None and v_loop_diff.replay_outcome.diverged


def test_class_methods_and_replay_function_in_subprocess():
    m_old = (
        "class Pricing:\n"
        "    def discount(self, amount, vip):\n"
        "        if vip:\n"
        "            return amount - 10\n"
        "        return amount\n"
    )
    m_new = (
        "class Pricing:\n"
        "    def discount(self, amount, vip):\n"
        "        if vip:\n"
        "            return amount - 10\n"
        "        if amount >= 100:\n"
        "            return amount - 5\n"
        "        return amount\n"
    )
    dom = DomainAssumption(var_types={"amount": "int", "vip": "bool"}, int_bounds=(90, 110))
    v = compare_functions(m_old, m_new, assumptions=dom)
    assert v.status == VerdictStatus.DIFFERENT
    assert v.verified_witness == {"amount": 100, "vip": False}

    # Method reading self.rate
    m_attr_1 = "def calc(self, x):\n    return x * self.rate\n"
    m_attr_2 = "def calc(self, x):\n    return x * self.rate + 1\n"
    v_attr = compare_functions(m_attr_1, m_attr_2, assumptions=DomainAssumption(var_types={"x": "int", "self__rate": "int"}))
    assert v_attr.status == VerdictStatus.DIFFERENT

    # Direct replay_function_in_subprocess test
    ro = replay_function_in_subprocess(
        "def f(s):\n    return s.strip()\n",
        "def f(s):\n    return s\n",
        "f",
        {"s": " hi "},
        allow_safe_builtins=True,
    )
    assert ro.diverged is True
    assert ro.old_value_repr == "'hi'"
    assert ro.new_value_repr == "' hi '"


# --- Differential & Hypothesis Property Tests ---

_SAFE_INT = st.integers(min_value=-20, max_value=20)
_SAFE_STR = st.text(alphabet="abcABC01 ", min_size=0, max_size=6)


@given(x=_SAFE_INT, y=_SAFE_INT, s=_SAFE_STR)
@settings(max_examples=40)
def test_differential_eval_matches_real_python(x: int, y: int, s: str):
    exprs = [
        "x + y * 2",
        "x // y if y != 0 else -1",
        "(x % y) if y != 0 else 0",
        "s.strip().lower()",
        "s.startswith('a') and len(s) > 1",
        "s[1:4] + 'z'",
        "len(s) if x > 0 else -x",
        "not (not x)",
        "0 < x < 10",
    ]
    env = {"x": x, "y": y, "s": s}
    for expr in exprs:
        tree = ast.parse(expr, mode="eval")
        ok_ast, val_ast = eval_python_ast(tree, env)
        try:
            real_val = eval(expr, {"__builtins__": SAFE_REPLAY_BUILTINS}, dict(env))
            ok_real, val_real = True, real_val
        except BaseException as exc:
            ok_real, val_real = False, f"{type(exc).__name__}: {exc}"
        assert ok_ast == ok_real
        if ok_ast:
            assert val_ast == val_real
            assert type(val_ast) is type(val_real)
        else:
            assert val_ast.split(":")[0] == val_real.split(":")[0]


@given(c1=st.integers(min_value=-5, max_value=5), c2=st.integers(min_value=-5, max_value=5))
@settings(max_examples=20)
def test_property_verdict_soundness_different_requires_replay(c1: int, c2: int):
    f1 = f"def f(x):\n    if x >= {c1}:\n        return x + 1\n    return 0\n"
    f2 = f"def f(x):\n    if x > {c2}:\n        return x + 1\n    return 0\n"
    v = compare_functions(f1, f2, assumptions=DomainAssumption(var_types={"x": "int"}))
    if v.status == VerdictStatus.DIFFERENT:
        assert v.verified_witness is not None
        assert v.replay_outcome is not None
        assert v.replay_outcome.diverged is True
        assert v.evidence_id is not None and v.evidence_id.startswith("EV-B-")


def test_break_continue_and_try_finally_semantics():
    f_bc_1 = (
        "def find_even_sum(limit):\n"
        "    total = 0\n"
        "    for i in range(6):\n"
        "        if i == limit:\n"
        "            break\n"
        "        if i % 2 != 0:\n"
        "            continue\n"
        "        total += i\n"
        "    return total\n"
    )
    f_bc_2 = (
        "def find_even_sum(limit):\n"
        "    total = 0\n"
        "    for i in range(6):\n"
        "        if i == limit:\n"
        "            break\n"
        "        if i % 2 == 0:\n"
        "            total += i\n"
        "    return total\n"
    )
    dom = DomainAssumption(var_types={"limit": "int"}, int_bounds=(0, 6))
    assert compare_functions(f_bc_1, f_bc_2, assumptions=dom).status == VerdictStatus.EQUIVALENT

    # try / except / else / finally vs unguarded
    f_try_else_1 = (
        "def fn(x):\n"
        "    res = 0\n"
        "    try:\n"
        "        if x < 0:\n"
        "            raise ValueError('neg')\n"
        "    except ValueError:\n"
        "        res = -10\n"
        "    else:\n"
        "        res = x + 1\n"
        "    finally:\n"
        "        res += 1\n"
        "    return res\n"
    )
    f_try_else_2 = (
        "def fn(x):\n"
        "    if x < 0:\n"
        "        return -9\n"
        "    return x + 2\n"
    )
    assert compare_functions(f_try_else_1, f_try_else_2, assumptions=DomainAssumption(var_types={"x": "int"})).status == VerdictStatus.EQUIVALENT


def test_concurrent_z3_solves_thread_safe():
    from concurrent.futures import ThreadPoolExecutor

    dom_int = DomainAssumption(var_types={"x": "int"})
    dom_str = DomainAssumption(var_types={"s": "str"}, allow_str_container=True)

    def _job(idx: int):
        if idx % 2 == 0:
            return compare_expressions("x + x", "2 * x", assumptions=dom_int).status
        return compare_expressions("len(s + 'ab')", "len(s) + 2", assumptions=dom_str).status

    with ThreadPoolExecutor(max_workers=8) as pool:
        statuses = list(pool.map(_job, range(40)))
    assert all(st == VerdictStatus.EQUIVALENT for st in statuses)
