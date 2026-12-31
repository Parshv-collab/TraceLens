"""Symbolic and concrete Python-semantics solver for validated expressions."""

from __future__ import annotations

import ast
import itertools
from dataclasses import dataclass
from typing import Any

from tracelens.contracts import DomainAssumption
from tracelens.semantic.grammar import SUPPORTED_STR_CONTAINER_METHODS, is_str_container_enabled

_MAX_REPEAT_LEN = 100_000


@dataclass(frozen=True)
class SolveResult:
    """Internal solver output before independent Python replay."""

    kind: str  # "CANDIDATE" | "EQUIVALENT" | "UNKNOWN"
    backend: str
    reason: str
    candidate: dict[str, Any] | None = None
    domain_truncated: bool = False
    z3_unbounded_proof: bool = False


def eval_python_ast(node: ast.AST, env: dict[str, Any]) -> tuple[bool, Any]:
    """Evaluate validated AST with exact Python semantics; returns (ok, val_or_exc_str)."""
    try:
        return True, _eval(node, env)
    except BaseException as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _eval(node: ast.AST, env: dict[str, Any]) -> Any:
    if isinstance(node, ast.Expression):
        return _eval(node.body, env)
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return env[node.id]
    if isinstance(node, ast.List):
        return [_eval(elt, env) for elt in node.elts]
    if isinstance(node, ast.Tuple):
        return tuple(_eval(elt, env) for elt in node.elts)
    if isinstance(node, ast.Set):
        return {_eval(elt, env) for elt in node.elts}
    if isinstance(node, ast.Dict):
        out: dict[Any, Any] = {}
        for k_node, v_node in zip(node.keys, node.values):
            if k_node is None:
                raise ValueError("Dict unpacking is not supported")
            k_val = _eval(k_node, env)
            v_val = _eval(v_node, env)
            out[k_val] = v_val
        return out
    if isinstance(node, ast.Subscript):
        val = _eval(node.value, env)
        if isinstance(node.slice, ast.Slice):
            lo = _eval(node.slice.lower, env) if node.slice.lower is not None else None
            hi = _eval(node.slice.upper, env) if node.slice.upper is not None else None
            st = _eval(node.slice.step, env) if node.slice.step is not None else None
            return val[slice(lo, hi, st)]
        idx = _eval(node.slice, env)
        return val[idx]
    if isinstance(node, ast.Call):
        if node.keywords or any(isinstance(a, ast.Starred) for a in node.args):
            raise ValueError("Keyword or starred arguments are not supported")
        if isinstance(node.func, ast.Name) and node.func.id == "len" and len(node.args) == 1:
            return len(_eval(node.args[0], env))
        if isinstance(node.func, ast.Attribute):
            method = node.func.attr
            if method not in SUPPORTED_STR_CONTAINER_METHODS:
                raise ValueError(f"Unsupported method: {method}")
            recv = _eval(node.func.value, env)
            args = [_eval(a, env) for a in node.args]
            if method == "startswith":
                if not isinstance(recv, str):
                    raise AttributeError(f"'{type(recv).__name__}' object has no attribute 'startswith'")
                return recv.startswith(*args)
            if method == "endswith":
                if not isinstance(recv, str):
                    raise AttributeError(f"'{type(recv).__name__}' object has no attribute 'endswith'")
                return recv.endswith(*args)
            if method == "strip":
                if not isinstance(recv, str):
                    raise AttributeError(f"'{type(recv).__name__}' object has no attribute 'strip'")
                return recv.strip(*args)
            if method == "lower":
                if not isinstance(recv, str):
                    raise AttributeError(f"'{type(recv).__name__}' object has no attribute 'lower'")
                return recv.lower()
            if method == "upper":
                if not isinstance(recv, str):
                    raise AttributeError(f"'{type(recv).__name__}' object has no attribute 'upper'")
                return recv.upper()
            if method == "get":
                if not isinstance(recv, dict):
                    raise AttributeError(f"'{type(recv).__name__}' object has no attribute 'get'")
                return recv.get(*args)
        raise ValueError("Unsupported call")
    if isinstance(node, ast.UnaryOp):
        v = _eval(node.operand, env)
        if isinstance(node.op, ast.Not):
            return not v
        if isinstance(node.op, ast.UAdd):
            return +v
        if isinstance(node.op, ast.USub):
            return -v
    if isinstance(node, ast.BinOp):
        lhs = _eval(node.left, env)
        r = _eval(node.right, env)
        if isinstance(node.op, ast.Add):
            return lhs + r
        if isinstance(node.op, ast.Sub):
            return lhs - r
        if isinstance(node.op, ast.Mult):
            if isinstance(lhs, (str, list, tuple)) and isinstance(r, int) and r > 0:
                if len(lhs) * r > _MAX_REPEAT_LEN:
                    raise MemoryError("Sequence repetition exceeds solver bound")
            elif isinstance(r, (str, list, tuple)) and isinstance(lhs, int) and lhs > 0:
                if len(r) * lhs > _MAX_REPEAT_LEN:
                    raise MemoryError("Sequence repetition exceeds solver bound")
            return lhs * r
        if isinstance(node.op, ast.FloorDiv):
            return lhs // r
        if isinstance(node.op, ast.Mod):
            return lhs % r
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            val: Any = True
            for item in node.values:
                val = _eval(item, env)
                if not val:
                    return val
            return val
        if isinstance(node.op, ast.Or):
            val = False
            for item in node.values:
                val = _eval(item, env)
                if val:
                    return val
            return val
    if isinstance(node, ast.IfExp):
        return _eval(node.body, env) if _eval(node.test, env) else _eval(node.orelse, env)
    if isinstance(node, ast.Compare):
        left = _eval(node.left, env)
        for op, comp_node in zip(node.ops, node.comparators):
            right = _eval(comp_node, env)
            if isinstance(op, ast.Lt):
                ok = left < right
            elif isinstance(op, ast.LtE):
                ok = left <= right
            elif isinstance(op, ast.Gt):
                ok = left > right
            elif isinstance(op, ast.GtE):
                ok = left >= right
            elif isinstance(op, ast.Eq):
                ok = left == right
            elif isinstance(op, ast.NotEq):
                ok = left != right
            elif isinstance(op, ast.Is):
                ok = left is right
            elif isinstance(op, ast.IsNot):
                ok = left is not right
            elif isinstance(op, ast.In):
                ok = left in right
            elif isinstance(op, ast.NotIn):
                ok = left not in right
            else:
                raise ValueError(f"Unsupported op: {type(op).__name__}")
            if not ok:
                return False
            left = right
        return True
    raise ValueError(f"Unsupported node: {type(node).__name__}")


def outcomes_diverge(o1: tuple[bool, Any], o2: tuple[bool, Any], *, compare_exc_message: bool = False) -> bool:
    if o1[0] != o2[0]:
        return True
    if not o1[0]:
        if compare_exc_message:
            return str(o1[1]) != str(o2[1])
        return str(o1[1]).split(":", 1)[0] != str(o2[1]).split(":", 1)[0]
    return (o1[1] != o2[1]) or (type(o1[1]) is not type(o2[1]))


def _dedup_preserve(items: list[Any]) -> list[Any]:
    out: list[Any] = []
    seen: list[tuple[type, Any]] = []
    for item in items:
        key = (type(item), item)
        if key not in seen:
            seen.append(key)
            out.append(item)
    return out


def candidate_values_for_var(
    var_name: str,
    assumptions: DomainAssumption,
    constants: tuple[int, ...],
    has_none: bool = False,
    str_constants: tuple[str, ...] = (),
) -> tuple[list[Any], bool, bool]:
    """Return (candidate_values, is_exhaustive_for_domain, domain_truncated)."""
    vtype = assumptions.var_types.get(var_name)
    if vtype == "bool":
        return [False, True], True, False
    if vtype == "none":
        return [None], True, False
    if vtype == "int_or_none":
        if assumptions.int_bounds is not None:
            lo, hi = assumptions.int_bounds
            if hi - lo <= 200:
                return [None, *range(lo, hi + 1)], True, False
        vals = sorted({-2, -1, 0, 1, 2, 10, -10, *{c + d for c in constants for d in (-1, 0, 1)}})
        return [None, *vals], False, True
    if vtype == "str":
        max_len = max(0, assumptions.str_max_len)
        base_strs = ["", " ", "  ", "a", "A", "ab", "abc", " a ", " a", "a ", "0", "1", "foo", "bar"]
        for c in str_constants:
            base_strs.extend([c, c.lower(), c.upper(), c.strip(), f" {c} ", f"{c}_x", f"x_{c}"])
            if c:
                base_strs.extend([c[:-1], c[1:]])
            if len(c) * 2 <= max_len:
                base_strs.append(c + c)
        filtered = _dedup_preserve([s for s in base_strs if len(s) <= max_len])
        if not filtered:
            filtered = [""]
        # Sample tables are NEVER exhaustive for str_max_len >= 1.
        is_ex = max_len == 0
        return filtered, is_ex, not is_ex
    if vtype in ("list_int", "list"):
        max_c = max(0, assumptions.container_max_len)
        extra = [[c] for c in constants if abs(c) <= 1000]
        raw_lists = [[], [0], [1], [-1], [2], [0, 1], [1, 0], [1, 2], [1, 2, 3], [0, 0], *extra]
        filtered_lists = _dedup_preserve([lst for lst in raw_lists if len(lst) <= max_c]) or [[]]
        is_ex = max_c == 0
        return filtered_lists, is_ex, not is_ex
    if vtype in ("tuple_int", "tuple"):
        max_c = max(0, assumptions.container_max_len)
        extra_t = [(c,) for c in constants if abs(c) <= 1000]
        raw_tuples = [(), (0,), (1,), (-1,), (2,), (0, 1), (1, 0), (1, 2), (1, 2, 3), (0, 0), *extra_t]
        filtered_tuples = _dedup_preserve([t for t in raw_tuples if len(t) <= max_c]) or [()]
        is_ex = max_c == 0
        return filtered_tuples, is_ex, not is_ex
    if vtype in ("dict_str_int", "dict"):
        max_c = max(0, assumptions.container_max_len)
        max_s = max(0, assumptions.str_max_len)
        raw_dicts: list[dict[str, int]] = [{}, {"a": 0}, {"a": 1}, {"a": -1}, {"b": 1}, {"a": 1, "b": 2}, {"": 0}]
        for s in str_constants:
            if len(s) <= max_s:
                raw_dicts.append({s: 0})
                raw_dicts.append({s: 1})
        filtered_dicts = _dedup_preserve([d for d in raw_dicts if len(d) <= max_c]) or [{}]
        is_ex = max_c == 0
        return filtered_dicts, is_ex, not is_ex
    if vtype in ("set_int", "set"):
        max_c = max(0, assumptions.container_max_len)
        extra_s = [{c} for c in constants if abs(c) <= 1000]
        raw_sets = [set(), {0}, {1}, {-1}, {0, 1}, {1, 2}, {1, 2, 3}, *extra_s]
        filtered_sets = _dedup_preserve([s for s in raw_sets if len(s) <= max_c]) or [set()]
        is_ex = max_c == 0
        return filtered_sets, is_ex, not is_ex

    if vtype is None and is_str_container_enabled(assumptions):
        # Untyped variable in str/container mode: probe ints, bools, strs, and containers
        max_s = max(0, assumptions.str_max_len)
        max_c = max(0, assumptions.container_max_len)
        int_vals = sorted({-1, 0, 1, 2, *{c + d for c in constants for d in (-1, 0, 1)}})
        str_vals = [s for s in ["", "a", "ab", " a ", *str_constants] if len(s) <= max_s]
        list_vals = [lst for lst in [[], [0], [1, 2]] if len(lst) <= max_c]
        dict_vals = [d for d in [{}, {"a": 1}] if len(d) <= max_c]
        combined = _dedup_preserve([*int_vals, *str_vals, *list_vals, *dict_vals, False, True])
        if has_none:
            combined = [None, *combined]
        return combined, False, True

    # Default: int (include None if None appears in either expression and var_type wasn't pinned).
    if assumptions.int_bounds is not None:
        lo, hi = assumptions.int_bounds
        if hi - lo <= 200:
            base = list(range(lo, hi + 1))
            return ([None, *base], True, False) if (vtype is None and has_none) else (base, True, False)
    vals = sorted({-2, -1, 0, 1, 2, 10, -10, 100, -100, *{c + d for c in constants for d in (-1, 0, 1)}})
    return ([None, *vals], False, True) if (vtype is None and has_none) else (vals, False, True)


Z3_SUPPORTED_BINOPS = (ast.Add, ast.Sub, ast.Mult)
Z3_SUPPORTED_UNARYOPS = (ast.Not, ast.UAdd, ast.USub)


def ast_to_z3(
    node: ast.AST,
    z3_vars: dict[str, Any],
    z3_mod: Any,
    ctx: Any = None,
) -> Any:
    """Translate a pure, exception-free AST expression to a Z3 expression; raises ValueError if unsupported."""
    z3 = z3_mod
    if isinstance(node, ast.Expression):
        return ast_to_z3(node.body, z3_vars, z3, ctx=ctx)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            return z3.BoolVal(node.value, ctx=ctx)
        if isinstance(node.value, int):
            return z3.IntVal(node.value, ctx=ctx)
        if isinstance(node.value, str):
            return z3.StringVal(node.value, ctx=ctx)
        raise ValueError("Unsupported constant for Z3")
    if isinstance(node, ast.Name):
        if node.id not in z3_vars:
            raise ValueError(f"Unknown Z3 var {node.id}")
        return z3_vars[node.id]
    if isinstance(node, ast.UnaryOp):
        if not isinstance(node.op, Z3_SUPPORTED_UNARYOPS):
            raise ValueError(f"Unsupported unary operator for Z3: {type(node.op).__name__}")
        inner = ast_to_z3(node.operand, z3_vars, z3, ctx=ctx)
        if isinstance(node.op, ast.Not):
            if z3.is_bool(inner):
                return z3.Not(inner)
            if z3.is_string(inner):
                return inner == z3.StringVal("", ctx=ctx)
            return inner == 0
        if z3.is_string(inner):
            raise ValueError("Unary +/- on str")
        i_int = z3.If(inner, 1, 0) if z3.is_bool(inner) else inner
        if isinstance(node.op, ast.UAdd):
            return i_int
        return -i_int
    if isinstance(node, ast.BinOp):
        lhs, r = ast_to_z3(node.left, z3_vars, z3, ctx=ctx), ast_to_z3(node.right, z3_vars, z3, ctx=ctx)
        if isinstance(node.op, ast.Add) and z3.is_string(lhs) and z3.is_string(r):
            return z3.Concat(lhs, r)
        if isinstance(node.op, ast.Mult):
            if z3.is_string(lhs) and isinstance(node.right, ast.Constant) and type(node.right.value) is int:
                k = node.right.value
                if k <= 0:
                    return z3.StringVal("", ctx=ctx)
                if k <= 16:
                    res = lhs
                    for _ in range(k - 1):
                        res = z3.Concat(res, lhs)
                    return res
                raise ValueError("String mult bound too large for Z3")
            if z3.is_string(r) and isinstance(node.left, ast.Constant) and type(node.left.value) is int:
                k = node.left.value
                if k <= 0:
                    return z3.StringVal("", ctx=ctx)
                if k <= 16:
                    res = r
                    for _ in range(k - 1):
                        res = z3.Concat(res, r)
                    return res
                raise ValueError("String mult bound too large for Z3")
        if z3.is_string(lhs) or z3.is_string(r):
            raise ValueError("Mixed or unsupported str BinOp for Z3")
        if not isinstance(node.op, Z3_SUPPORTED_BINOPS):
            raise ValueError(f"Unsupported binary operator for Z3: {type(node.op).__name__}")
        li = z3.If(lhs, 1, 0) if z3.is_bool(lhs) else lhs
        ri = z3.If(r, 1, 0) if z3.is_bool(r) else r
        if isinstance(node.op, ast.Add):
            return li + ri
        if isinstance(node.op, ast.Sub):
            return li - ri
        return li * ri
    if isinstance(node, ast.Subscript):
        if not isinstance(node.slice, ast.Slice):
            # Single-index subscript can raise IndexError; defer from Z3 unless guarded.
            raise ValueError("Unguarded index subscript deferred from Z3")
        recv = ast_to_z3(node.value, z3_vars, z3, ctx=ctx)
        if not z3.is_string(recv):
            raise ValueError("Non-str slice deferred from Z3")
        if node.slice.step is not None:
            if not (isinstance(node.slice.step, ast.Constant) and node.slice.step.value == 1):
                raise ValueError("Non-unit slice step deferred from Z3")
        lo_val = 0
        if node.slice.lower is not None:
            if not (isinstance(node.slice.lower, ast.Constant) and type(node.slice.lower.value) is int and node.slice.lower.value >= 0):
                raise ValueError("Dynamic/negative slice lower deferred from Z3")
            lo_val = node.slice.lower.value
        if node.slice.upper is None:
            return z3.SubString(recv, lo_val, z3.Length(recv))
        if not (isinstance(node.slice.upper, ast.Constant) and type(node.slice.upper.value) is int and node.slice.upper.value >= 0):
            raise ValueError("Dynamic/negative slice upper deferred from Z3")
        hi_val = node.slice.upper.value
        if hi_val <= lo_val:
            return z3.StringVal("", ctx=ctx)
        return z3.SubString(recv, lo_val, hi_val - lo_val)
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id == "len" and len(node.args) == 1:
            arg = ast_to_z3(node.args[0], z3_vars, z3, ctx=ctx)
            if z3.is_string(arg):
                return z3.Length(arg)
            raise ValueError("len() on non-str deferred from Z3")
        if isinstance(node.func, ast.Attribute) and not node.keywords:
            recv = ast_to_z3(node.func.value, z3_vars, z3, ctx=ctx)
            if z3.is_string(recv) and len(node.args) == 1:
                arg = ast_to_z3(node.args[0], z3_vars, z3, ctx=ctx)
                if not z3.is_string(arg):
                    raise ValueError("Non-str prefix/suffix")
                if node.func.attr == "startswith":
                    return z3.PrefixOf(arg, recv)
                if node.func.attr == "endswith":
                    return z3.SuffixOf(arg, recv)
        raise ValueError("Call deferred from Z3")
    if isinstance(node, ast.BoolOp):
        # Model boolean-valued BoolOp only when all operands are bool; otherwise bail out to builtin.
        subs = [ast_to_z3(x, z3_vars, z3, ctx=ctx) for x in node.values]
        if not all(z3.is_bool(s) for s in subs):
            raise ValueError("Non-bool BoolOp")
        return z3.And(*subs) if isinstance(node.op, ast.And) else z3.Or(*subs)
    if isinstance(node, ast.IfExp):
        cond = ast_to_z3(node.test, z3_vars, z3, ctx=ctx)
        if z3.is_bool(cond):
            cbool = cond
        elif z3.is_string(cond):
            cbool = cond != z3.StringVal("", ctx=ctx)
        else:
            cbool = cond != 0
        b, o = ast_to_z3(node.body, z3_vars, z3, ctx=ctx), ast_to_z3(node.orelse, z3_vars, z3, ctx=ctx)
        if z3.is_string(b) or z3.is_string(o):
            if z3.is_string(b) and z3.is_string(o):
                return z3.If(cbool, b, o)
            raise ValueError("Mixed str/non-str IfExp")
        if z3.is_bool(b) != z3.is_bool(o):
            raise ValueError("Mixed bool/int IfExp deferred from Z3")
        return z3.If(cbool, b, o)
    if isinstance(node, ast.Compare):
        if len(node.ops) != 1:
            raise ValueError("Chained Compare must be normalized before Z3")
        lhs = ast_to_z3(node.left, z3_vars, z3, ctx=ctx)
        r = ast_to_z3(node.comparators[0], z3_vars, z3, ctx=ctx)
        op = node.ops[0]
        if isinstance(op, (ast.In, ast.NotIn)):
            if z3.is_string(lhs) and z3.is_string(r):
                c = z3.Contains(r, lhs)
                return c if isinstance(op, ast.In) else z3.Not(c)
            raise ValueError("Non-str In/NotIn deferred from Z3")
        if isinstance(op, (ast.Is, ast.IsNot)):
            if z3.is_string(lhs) or z3.is_string(r):
                raise ValueError("Non-singleton 'is' identity deferred from Z3")
            if z3.is_bool(lhs) and z3.is_bool(r):
                return (lhs == r) if isinstance(op, ast.Is) else (lhs != r)
            if z3.is_bool(lhs) != z3.is_bool(r):
                return z3.BoolVal(isinstance(op, ast.IsNot), ctx=ctx)
            raise ValueError("Non-singleton 'is' identity deferred from Z3")
        if z3.is_string(lhs) or z3.is_string(r):
            if z3.is_string(lhs) and z3.is_string(r):
                if isinstance(op, ast.Eq):
                    return lhs == r
                if isinstance(op, ast.NotEq):
                    return lhs != r
                raise ValueError("String ordering deferred from Z3")
            if isinstance(op, ast.Eq):
                return z3.BoolVal(False, ctx=ctx)
            if isinstance(op, ast.NotEq):
                return z3.BoolVal(True, ctx=ctx)
            raise ValueError("Mixed str ordering raises TypeError")
        li = z3.If(lhs, 1, 0) if z3.is_bool(lhs) else lhs
        ri = z3.If(r, 1, 0) if z3.is_bool(r) else r
        if isinstance(op, ast.Lt):
            return li < ri
        if isinstance(op, ast.LtE):
            return li <= ri
        if isinstance(op, ast.Gt):
            return li > ri
        if isinstance(op, ast.GtE):
            return li >= ri
        if isinstance(op, ast.Eq):
            return li == ri
        if isinstance(op, ast.NotEq):
            return li != ri
        raise ValueError(f"Unsupported compare operator for Z3: {type(op).__name__}")
    raise ValueError("Unsupported for Z3")


def build_z3_vars(
    free_vars: tuple[str, ...],
    assumptions: DomainAssumption,
    z3_mod: Any,
    solver: Any,
    ctx: Any = None,
) -> dict[str, Any] | None:
    """Create Z3 variables and domain constraints; returns None if any var type is unsupported."""
    z3_vars: dict[str, Any] = {}
    sc_mode = is_str_container_enabled(assumptions)
    for v in free_vars:
        vt = assumptions.var_types.get(v)
        if vt is None:
            if sc_mode:
                return None
            vt = "int"
        if vt == "bool":
            z3_vars[v] = z3_mod.Bool(v, ctx=ctx)
        elif vt == "str":
            z3_vars[v] = z3_mod.String(v, ctx=ctx)
        elif vt == "int":
            zv = z3_mod.Int(v, ctx=ctx)
            z3_vars[v] = zv
            if assumptions.int_bounds is not None:
                lo, hi = assumptions.int_bounds
                solver.add(zv >= lo, zv <= hi)
        else:
            return None
    return z3_vars


def _try_z3_solve(
    tree_old: ast.Expression,
    tree_new: ast.Expression,
    free_vars: tuple[str, ...],
    assumptions: DomainAssumption,
) -> SolveResult | None:
    """Use z3-solver if installed for pure int/bool/str expressions without div-by-zero ambiguity."""
    try:
        import z3
    except ImportError:
        return None

    # Only use Z3 directly when all variables are declared pure int, bool, or str (no None/containers)
    # and no FloorDiv/Mod (where Z3 Euclidean vs Python floor semantics can differ for negatives).
    for node in itertools.chain(ast.walk(tree_old), ast.walk(tree_new)):
        if isinstance(node, (ast.FloorDiv, ast.Mod)):
            return None
        if isinstance(node, ast.Constant) and node.value is None:
            return None

    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 3000)
    z3_vars = build_z3_vars(free_vars, assumptions, z3, solver, ctx=ctx)
    if z3_vars is None:
        return None

    try:
        z_old = ast_to_z3(tree_old, z3_vars, z3, ctx=ctx)
        z_new = ast_to_z3(tree_new, z3_vars, z3, ctx=ctx)
        if z3.is_bool(z_old) != z3.is_bool(z_new) or z3.is_string(z_old) != z3.is_string(z_new):
            return None
        solver.add(z_old != z_new)
        res = solver.check()
        if res == z3.unsat:
            return SolveResult(
                kind="EQUIVALENT",
                backend="z3",
                reason="Z3 proved unsatisfiability of (old != new) under declared types/bounds.",
                z3_unbounded_proof=True,
            )
        if res == z3.sat:
            model = solver.model()
            cand: dict[str, Any] = {}
            for v, zv in z3_vars.items():
                val = model.eval(zv, model_completion=True)
                if z3.is_bool(zv):
                    cand[v] = z3.is_true(val)
                elif z3.is_string(zv):
                    cand[v] = val.as_string()
                else:
                    cand[v] = val.as_long()
            return SolveResult(
                kind="CANDIDATE",
                backend="z3",
                reason="Z3 found a candidate distinguishing assignment.",
                candidate=cand,
            )
        return SolveResult(kind="UNKNOWN", backend="z3", reason="Z3 returned unknown/timeout.")
    except Exception:
        return None


def solve_equivalence(
    tree_old: ast.Expression,
    tree_new: ast.Expression,
    free_vars: tuple[str, ...],
    constants: tuple[int, ...],
    assumptions: DomainAssumption,
    max_checks: int = 4096,
    str_constants: tuple[str, ...] = (),
) -> SolveResult:
    """Attempt to prove equivalence or find a candidate counterexample."""
    if not free_vars:
        o1 = eval_python_ast(tree_old, {})
        o2 = eval_python_ast(tree_new, {})
        if outcomes_diverge(o1, o2):
            return SolveResult(
                kind="CANDIDATE",
                backend="builtin-const",
                reason="Constant expressions diverge.",
                candidate={},
            )
        return SolveResult(
            kind="EQUIVALENT",
            backend="builtin-const",
            reason="Constant expressions evaluate identically.",
            z3_unbounded_proof=True,
        )

    if (z3_res := _try_z3_solve(tree_old, tree_new, free_vars, assumptions)) is not None:
        if z3_res.kind in ("EQUIVALENT", "CANDIDATE"):
            return z3_res

    has_none = any(
        isinstance(n, ast.Constant) and n.value is None
        for n in itertools.chain(ast.walk(tree_old), ast.walk(tree_new))
    )
    per_var: list[list[Any]] = []
    all_exhaustive = True
    any_truncated = False
    for v in free_vars:
        vals, exhaustive, truncated = candidate_values_for_var(
            v, assumptions, constants, has_none=has_none, str_constants=str_constants
        )
        per_var.append(vals)
        all_exhaustive = all_exhaustive and exhaustive
        any_truncated = any_truncated or truncated

    total_space = 1
    for vals in per_var:
        total_space *= len(vals)

    checked = 0
    for combo in itertools.product(*per_var):
        if checked >= max_checks:
            all_exhaustive = False
            any_truncated = True
            break
        env = dict(zip(free_vars, combo))
        o1 = eval_python_ast(tree_old, env)
        o2 = eval_python_ast(tree_new, env)
        checked += 1
        if outcomes_diverge(o1, o2):
            return SolveResult(
                kind="CANDIDATE",
                backend="builtin-boundary",
                reason=f"Found distinguishing input after {checked} checks.",
                candidate=env,
            )

    if all_exhaustive and checked == total_space and not any_truncated:
        return SolveResult(
            kind="EQUIVALENT",
            backend="builtin-exhaustive",
            reason=f"Exhaustively verified across all {checked} combinations in declared finite domain.",
            domain_truncated=any_truncated,
        )

    return SolveResult(
        kind="UNKNOWN",
        backend="builtin-boundary",
        reason=(
            f"Checked {checked} boundary/domain combinations without divergence; "
            "cannot prove equivalence over unbounded/truncated domain without Z3 proof or bounded_exhaustive=True."
        ),
        domain_truncated=any_truncated,
    )
