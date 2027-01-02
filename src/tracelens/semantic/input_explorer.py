"""Guided boundary, type-aware, and Z3-guard input exploration for Stage 4."""

from __future__ import annotations

import ast
import copy
import itertools
import math
import struct
from dataclasses import dataclass
from typing import Any, Sequence

from tracelens.contracts import DomainAssumption, InputOrigin
from tracelens.impact.propagation_z3_seeds import extract_model_values
from tracelens.semantic.constructor_hydrator import collect_repo_call_site_inputs
from tracelens.semantic.normalize import normalize_expression
from tracelens.semantic.solver import ast_to_z3, build_z3_vars


@dataclass(frozen=True)
class GeneratedInput:
    """Single candidate input bundle with explicit epistemic origin and selection rationale."""

    inputs: dict[str, Any]
    origin: InputOrigin
    selection_reason: str

    def to_case_dict(self) -> dict[str, Any]:
        return {
            "inputs": dict(self.inputs),
            "origin": self.origin.value,
            "selection_reason": self.selection_reason,
        }


def _extract_ast_seeds(fn_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef]) -> tuple[list[int], list[float], list[str]]:
    cmp_ints: set[int] = set()
    other_ints: set[int] = set()
    floats: set[float] = set()
    strs: list[str] = []
    for fn in fn_nodes:
        for node in ast.walk(fn):
            if isinstance(node, (ast.Compare, ast.If, ast.IfExp)):
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Constant) and type(sub.value) is int and -10000 <= sub.value <= 10000:
                        cmp_ints.update((sub.value - 1, sub.value, sub.value + 1))
            elif isinstance(node, ast.Constant):
                if type(node.value) is int and -10000 <= node.value <= 10000:
                    other_ints.add(node.value)
                elif type(node.value) is float and -1e6 <= node.value <= 1e6:
                    floats.update((node.value - 1.0, node.value, node.value + 1.0))
                elif type(node.value) is str and len(node.value) <= 32 and node.value not in strs:
                    strs.append(node.value)
    ordered_ints = [*sorted(cmp_ints), *sorted(other_ints - cmp_ints)]
    return ordered_ints[:18], sorted(floats)[:8], strs[:8]


def _unwrap_optional(ann: str | None) -> tuple[str | None, bool]:
    if not ann:
        return None, False
    clean = ann.strip()
    if clean.startswith("Optional[") and clean.endswith("]"):
        return clean[9:-1].strip(), True
    if "|" in clean:
        parts = [p.strip() for p in clean.split("|")]
        if "None" in parts:
            rem = [p for p in parts if p != "None"]
            return (rem[0] if len(rem) == 1 else None), True
    return clean, False


def _extract_ast_special_probes(fn_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef]) -> list[tuple[Any, str]]:
    """Synthesize bounded, general probes from AST patterns (collections, float specials, proxies, delimiters, overflow)."""
    probes: list[tuple[Any, str]] = []
    has_proxy_check = False
    delims: list[str] = []
    has_overflow_exc = False
    has_float_ops = False
    has_collection_ops = False
    for fn in fn_nodes:
        for dec in fn.decorator_list:
            d_src = ast.unparse(dec).lower()
            if any(k in d_src for k in ("array", "list", "sequence", "iterable")):
                has_collection_ops = True
        for node in ast.walk(fn):
            if isinstance(node, ast.Attribute) and node.attr == "__class__":
                has_proxy_check = True
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in ("type", "hasattr"):
                    has_proxy_check = True
                elif node.func.id in ("len", "sum", "min", "max", "sorted", "enumerate", "any", "all"):
                    has_collection_ops = True
                elif node.func.id == "float":
                    has_float_ops = True
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in ("split", "partition"):
                    if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                        s = node.args[0].value
                        if s and s not in delims and len(s) <= 4:
                            delims.append(s)
                elif node.func.attr in ("append", "extend", "pop", "insert", "timedelta", "isnan", "isinf", "isfinite"):
                    if node.func.attr in ("timedelta", "isnan", "isinf", "isfinite"):
                        has_float_ops = True
                    else:
                        has_collection_ops = True
            elif isinstance(node, ast.ExceptHandler) and node.type is not None:
                t_src = ast.unparse(node.type)
                if "ValueError" in t_src or "OverflowError" in t_src:
                    has_overflow_exc = True
                    has_float_ops = True
    if has_collection_ops:
        probes.append(([], "ast_collection_probe:[]"))
        probes.append(([2, 1], "ast_collection_probe:[2,1]"))
    if has_float_ops:
        probes.append(({"__tracelens_proxy__": "float_nan"}, "ast_float_probe:nan"))
        probes.append(({"__tracelens_proxy__": "float_inf"}, "ast_float_probe:inf"))
    if has_proxy_check:
        probes.append(({"__tracelens_proxy__": "str_html"}, "ast_proxy_probe:str_html"))
    for sep in delims[:3]:
        probes.append((f"text/plain{sep}q", f"ast_delimiter_probe:{sep!r}"))
        probes.append((f"a;b{sep}", f"ast_delimiter_malformed:{sep!r}"))
    if has_overflow_exc:
        for big in (10**12, 2**63, -(2**63)):
            probes.append((big, f"ast_overflow_probe:{big}"))
    return probes


def _untyped_values_with_reasons(
    ints: list[int], strs: list[str], special: list[tuple[Any, str]] | None = None,
) -> list[tuple[Any, InputOrigin, str]]:
    out: list[tuple[Any, InputOrigin, str]] = []
    seen_raw: set[tuple[str, str]] = set()
    for v, reason in (special or ()):
        vk = (type(v).__qualname__, repr(v))
        if vk not in seen_raw:
            seen_raw.add(vk)
            out.append((v, InputOrigin.STATISTICALLY_INFERRED, reason))
    for v in [0, 1, -1, *ints[:6], "", "a", *strs[:2], [], {}, None]:
        vk = (type(v).__qualname__, repr(v))
        if vk in seen_raw:
            continue
        seen_raw.add(vk)
        lbl = "ast_boundary" if (type(v) is int and v in ints) else "inferred_default"
        out.append((v, InputOrigin.STATISTICALLY_INFERRED, f"{lbl}:{v!r}"))
    return out


def _dedup_float_vals(vals: list[float]) -> list[float]:
    out: list[float] = []
    seen: set[str] = set()
    for v in vals:
        key = "nan" if math.isnan(v) else struct.pack("!d", v).hex()
        if key not in seen:
            seen.add(key)
            out.append(v)
    return out


def _values_with_reasons(
    param: str, ann: str | None, ints: list[int], floats: list[float], strs: list[str],
    special: list[tuple[Any, str]] | None = None,
) -> list[tuple[Any, InputOrigin, str]]:
    base_ann, is_opt = _unwrap_optional(ann)
    out: list[tuple[Any, InputOrigin, str]] = []
    if is_opt:
        out.append((None, InputOrigin.TYPE_ANNOTATION, f"annotation_hint:{ann}"))
    if base_ann == "int":
        for v in dict.fromkeys([0, 1, -1, 2, *ints]):
            out.append((v, InputOrigin.TYPE_ANNOTATION, f"{'ast_boundary' if v in ints else 'annotation_hint:int'}:{v}"))
        out.append((None, InputOrigin.STATISTICALLY_INFERRED, "cross_type_probe:None"))
    elif base_ann == "float":
        for v in _dedup_float_vals([0.0, -0.0, 1.5, -1.5, *floats]):
            out.append((v, InputOrigin.TYPE_ANNOTATION, f"annotation_hint:float:{v}"))
        out.append(({"__tracelens_proxy__": "float_nan"}, InputOrigin.TYPE_ANNOTATION, "annotation_hint:float:nan"))
        out.append(({"__tracelens_proxy__": "float_inf"}, InputOrigin.TYPE_ANNOTATION, "annotation_hint:float:inf"))
        out.append((None, InputOrigin.STATISTICALLY_INFERRED, "cross_type_probe:None"))
    elif base_ann == "bool":
        out.extend([(False, InputOrigin.TYPE_ANNOTATION, "annotation_hint:bool:False"), (True, InputOrigin.TYPE_ANNOTATION, "annotation_hint:bool:True"), (None, InputOrigin.STATISTICALLY_INFERRED, "cross_type_probe:None")])
    elif base_ann == "str":
        for s in dict.fromkeys(["", "a", " a ", "a ", *strs, *(v for v, _ in (special or ()) if isinstance(v, str))]):
            out.append((s, InputOrigin.TYPE_ANNOTATION, f"{'ast_str_literal' if s in strs else 'annotation_hint:str'}:{s!r}"))
        out.append((None, InputOrigin.STATISTICALLY_INFERRED, "cross_type_probe:None"))
    elif base_ann and (base_ann.startswith("list") or base_ann.startswith("Sequence")):
        out.extend([(lv, InputOrigin.TYPE_ANNOTATION, f"annotation_hint:list:{lv!r}") for lv in ([], [2, 1], [0], [1, 2], ["a"])])
        out.append((None, InputOrigin.STATISTICALLY_INFERRED, "cross_type_probe:None"))
    elif base_ann and (base_ann.startswith("dict") or base_ann.startswith("Mapping")):
        out.extend([(dv, InputOrigin.TYPE_ANNOTATION, f"annotation_hint:dict:{dv!r}") for dv in ({}, {"a": 1})])
        out.append((None, InputOrigin.STATISTICALLY_INFERRED, "cross_type_probe:None"))
    else:
        out.extend(_untyped_values_with_reasons(ints, strs, special))
    return out


def _solve_guard_model(
    test_expr: ast.expr, want_true: bool, all_params: list[str], ann_types: dict[str, str], z3: Any,
) -> dict[str, Any] | None:
    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 200)
    var_types = {p: _unwrap_optional(ann_types.get(p))[0] or "int" for p in all_params}
    dom = DomainAssumption(var_types={k: v for k, v in var_types.items() if v in ("int", "bool", "str")})
    z3_vars = build_z3_vars(tuple(all_params), dom, z3, solver, ctx=ctx)
    if not z3_vars:
        return None
    try:
        cond = ast_to_z3(normalize_expression(ast.Expression(body=copy.deepcopy(test_expr))), z3_vars, z3, ctx=ctx)
        cbool = cond if z3.is_bool(cond) else ((cond != z3.StringVal("", ctx=ctx)) if z3.is_string(cond) else (cond != 0))
        solver.add(cbool if want_true else z3.Not(cbool))
    except Exception:
        return None
    if solver.check() != z3.sat:
        return None
    return extract_model_values(z3_vars, solver.model(), z3)


def _z3_branch_inputs(
    fn_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef], all_params: list[str], ann_types: dict[str, str],
) -> list[GeneratedInput]:
    if not all_params:
        return []
    for p in all_params:
        base_a, _ = _unwrap_optional(ann_types.get(p))
        if base_a is not None and base_a not in ("int", "bool", "str"):
            return []
    try:
        import z3
    except ImportError:
        return []
    out: list[GeneratedInput] = []
    seen_guards: set[str] = set()
    for fn in fn_nodes:
        for node in ast.walk(fn):
            if not isinstance(node, (ast.If, ast.IfExp)):
                continue
            g_src = ast.unparse(node.test)
            if g_src in seen_guards or len(seen_guards) >= 6:
                continue
            seen_guards.add(g_src)
            for want in (True, False):
                model = _solve_guard_model(node.test, want, all_params, ann_types, z3)
                if model is not None:
                    out.append(GeneratedInput(model, InputOrigin.STATISTICALLY_INFERRED, f"cfg_guard_z3:{g_src[:32]}={want}"))
    return out


def _dedup_generated(items: list[GeneratedInput], max_cases: int) -> list[GeneratedInput]:
    out: list[GeneratedInput] = []
    seen: set[str] = set()
    for item in items:
        key = repr(sorted((k, type(v).__qualname__, repr(v)) for k, v in item.inputs.items()))
        if key not in seen:
            seen.add(key)
            out.append(item)
            if len(out) >= max_cases:
                break
    return out


def _sweep_single_params(
    all_params: list[str], per_param: list[list[tuple[Any, InputOrigin, str]]],
) -> list[GeneratedInput]:
    out: list[GeneratedInput] = []
    neutral = {p: vals[0][0] for p, vals in zip(all_params, per_param)}
    for p, vals in zip(all_params, per_param):
        for val, orig, reason in vals:
            out.append(GeneratedInput({**neutral, p: val}, orig, reason))
    return out


def _combo_reason(prefix: str, params: list[str], combo: tuple[tuple[Any, InputOrigin, str], ...]) -> str:
    parts = ",".join(f"{p}:{c[2]}" for p, c in zip(params, combo))
    return f"{prefix}[{parts}]"


def _solve_differential_guard_inputs(
    fn_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef], all_params: list[str], ann_types: dict[str, str],
) -> list[GeneratedInput]:
    if len(fn_nodes) < 2 or not all_params:
        return []
    for p in all_params:
        base_a, _ = _unwrap_optional(ann_types.get(p))
        if base_a is not None and base_a not in ("int", "bool", "str"):
            return []
    try:
        import z3
    except ImportError:
        return []
    g_old = [ast.unparse(n.test) for n in ast.walk(fn_nodes[0]) if isinstance(n, (ast.If, ast.IfExp))]
    old_nodes = {ast.unparse(n.test): n.test for n in ast.walk(fn_nodes[0]) if isinstance(n, (ast.If, ast.IfExp))}
    new_nodes = {ast.unparse(n.test): n.test for n in ast.walk(fn_nodes[1]) if isinstance(n, (ast.If, ast.IfExp))}
    out: list[GeneratedInput] = []
    for idx, (o_s, o_n) in enumerate(old_nodes.items()):
        for n_s, n_n in new_nodes.items():
            if o_s == n_s:
                continue
            ctx = z3.Context()
            solver = z3.Solver(ctx=ctx)
            solver.set("timeout", 200)
            var_types = {p: _unwrap_optional(ann_types.get(p))[0] or "int" for p in all_params}
            dom = DomainAssumption(var_types={k: v for k, v in var_types.items() if v in ("int", "bool", "str")})
            z3_vars = build_z3_vars(tuple(all_params), dom, z3, solver, ctx=ctx)
            if not z3_vars:
                continue
            try:
                c1 = ast_to_z3(normalize_expression(ast.Expression(body=copy.deepcopy(o_n))), z3_vars, z3, ctx=ctx)
                c2 = ast_to_z3(normalize_expression(ast.Expression(body=copy.deepcopy(n_n))), z3_vars, z3, ctx=ctx)
                b1 = c1 if z3.is_bool(c1) else (c1 != 0)
                b2 = c2 if z3.is_bool(c2) else (c2 != 0)
                solver.add(b1 != b2)
                if solver.check() == z3.sat:
                    model = extract_model_values(z3_vars, solver.model(), z3)
                    if model is not None:
                        out.append(GeneratedInput(model, InputOrigin.STATISTICALLY_INFERRED, f"cfg_guard_z3_diff:{o_s[:24]}!={n_s[:24]}"))
            except Exception:
                continue
            if len(out) >= 4 or (idx >= 3 and g_old):
                return out
    return out


def _extract_default_inputs(
    fn_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef], all_params: list[str],
) -> list[dict[str, Any]]:
    samples: list[dict[str, Any]] = []
    for fn in fn_nodes:
        pos_all = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args)]
        n_defs = len(fn.args.defaults)
        defaults_map: dict[str, Any] = {}
        if n_defs:
            for pname, dnode in zip(pos_all[-n_defs:], fn.args.defaults):
                if pname in all_params:
                    try:
                        defaults_map[pname] = ast.literal_eval(dnode)
                    except Exception:
                        pass
        for arg, dnode in zip(fn.args.kwonlyargs, fn.args.kw_defaults):
            if dnode is not None and arg.arg in all_params:
                try:
                    defaults_map[arg.arg] = ast.literal_eval(dnode)
                except Exception:
                    pass
        if defaults_map:
            samples.append(defaults_map)
    return samples


def extract_env_var_probes(fn_nodes: Sequence[ast.FunctionDef | ast.AsyncFunctionDef]) -> list[dict[str, str]]:
    """Discover env var names accessed via os.environ/os.getenv to probe inside isolated sandbox children."""
    keys: list[str] = []
    for fn in fn_nodes:
        for node in ast.walk(fn):
            k_val: str | None = None
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("get", "getenv"):
                target_s = ast.unparse(node.func.value)
                if "environ" in target_s or target_s == "os":
                    if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                        k_val = node.args[0].value
            elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                if "environ" in ast.unparse(node.value):
                    k_val = node.slice.value
            if k_val and k_val not in keys and k_val.replace("_", "").isalnum() and len(keys) < 2:
                keys.append(k_val)
    if not keys:
        return []
    return [{k: "1" for k in keys}, {}]


def explore_callable_inputs(
    fn_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef],
    pos: list[str], kwonly: list[str], optional: set[str], ann_types: dict[str, str],
    *, contract_inputs: list[dict[str, Any]] | None = None,
    observed_inputs: list[dict[str, Any]] | None = None,
    repo_sources: dict[str, str] | None = None,
    target_short: str = "",
    max_cases: int = 64,
) -> list[GeneratedInput]:
    """Generate provenance-tagged inputs from contracts, observed traces, call sites, defaults, Z3 guards, and boundaries."""
    items: list[GeneratedInput] = [
        GeneratedInput(dict(s), InputOrigin.EXPLICIT_CONTRACT, "explicit_contract") for s in (contract_inputs or ())
    ]
    items.extend(GeneratedInput(dict(s), InputOrigin.RUNTIME_OBSERVED, "runtime_observed") for s in (observed_inputs or ()))
    all_params = [*pos, *kwonly]
    if not all_params:
        return _dedup_generated([*items, GeneratedInput({}, InputOrigin.STATISTICALLY_INFERRED, "zero_arg_callable")], max_cases)
    if repo_sources and target_short:
        for cs_inp in collect_repo_call_site_inputs(repo_sources, target_short, all_params, max_samples=6):
            if all(p in cs_inp or p in optional for p in all_params):
                items.append(GeneratedInput(cs_inp, InputOrigin.STATISTICALLY_INFERRED, f"repo_call_site_arg:{target_short}"))
    ints, floats, strs = _extract_ast_seeds(fn_nodes)
    special = _extract_ast_special_probes(fn_nodes)
    per_param = [_values_with_reasons(p, ann_types.get(p), ints, floats, strs, special) for p in all_params]
    neutral_base = {p: vals[0][0] for p, vals in zip(all_params, per_param)}
    for dmap in _extract_default_inputs(fn_nodes, all_params):
        merged = {**neutral_base, **dmap}
        items.append(GeneratedInput(merged, InputOrigin.STATISTICALLY_INFERRED, "param_default_seed"))
    items.extend(_z3_branch_inputs(fn_nodes, all_params, ann_types))
    items.extend(_solve_differential_guard_inputs(fn_nodes, all_params, ann_types))
    items.extend(_sweep_single_params(all_params, per_param))
    if optional:
        req_p = [p for p in all_params if p not in optional]
        req_v = [v for p, v in zip(all_params, per_param) if p not in optional]
        if req_p:
            for combo in itertools.islice(itertools.product(*req_v), 12):
                orig = InputOrigin.TYPE_ANNOTATION if all(c[1] == InputOrigin.TYPE_ANNOTATION for c in combo) else InputOrigin.STATISTICALLY_INFERRED
                items.append(GeneratedInput({p: c[0] for p, c in zip(req_p, combo)}, orig, _combo_reason("required_params_combo", req_p, combo)))
        else:
            items.append(GeneratedInput({}, InputOrigin.STATISTICALLY_INFERRED, "all_params_optional"))
    for combo in itertools.islice(itertools.product(*per_param), max_cases):
        orig = InputOrigin.TYPE_ANNOTATION if all(c[1] == InputOrigin.TYPE_ANNOTATION for c in combo) else InputOrigin.STATISTICALLY_INFERRED
        items.append(GeneratedInput({p: c[0] for p, c in zip(all_params, combo)}, orig, _combo_reason("cartesian_guided_probe", all_params, combo)))
    return _dedup_generated(items, max_cases)


_MUTATING_METHOD_NAMES = frozenset({"append", "extend", "insert", "pop", "remove", "clear", "sort", "reverse", "update", "setdefault", "add", "discard"})


def has_stateful_patterns(fn_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef], *, is_method: bool = False) -> bool:
    """Detect stateful indicators: instance methods, globals/nonlocals, mutable defaults, or Store attrs/subscripts."""
    if is_method:
        return True
    for fn in fn_nodes:
        for d in (*fn.args.defaults, *(x for x in fn.args.kw_defaults if x is not None)):
            if isinstance(d, (ast.List, ast.Dict, ast.Set)):
                return True
        for node in ast.walk(fn):
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                return True
            if isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.ctx, (ast.Store, ast.Del)):
                return True
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _MUTATING_METHOD_NAMES:
                return True
    return False


def explore_call_sequences(
    generated_cases: list[GeneratedInput],
    fn_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef],
    *,
    is_method: bool = False,
    max_sequences: int = 4,
) -> list[dict[str, Any]]:
    """Build bounded two-step `(step1, step2)` call sequences to expose order/state contamination bugs."""
    if not generated_cases or max_sequences <= 0 or not has_stateful_patterns(fn_nodes, is_method=is_method):
        return []
    distinct = [g for g in generated_cases if g.origin != InputOrigin.UNEXECUTABLE][:4]
    if not distinct:
        return []
    raw_pairs: list[tuple[GeneratedInput, GeneratedInput, str]] = [(distinct[0], distinct[0], "two_step_repeat_same")]
    if len(distinct) >= 2:
        a, b = distinct[0], distinct[1]
        raw_pairs.append((a, b, "two_step_order_ab"))
        raw_pairs.append((b, a, "two_step_order_ba"))
    if len(distinct) >= 3:
        raw_pairs.append((distinct[0], distinct[2], "two_step_order_ac"))
    out: list[dict[str, Any]] = []
    for s1, s2, reason in raw_pairs[:max_sequences]:
        out.append({
            "steps": [dict(s1.inputs), dict(s2.inputs)],
            "origin": s2.origin.value,
            "selection_reason": reason,
        })
    return out
