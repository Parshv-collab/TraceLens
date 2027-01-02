"""Constructor, factory, and call-site domain hydration with strict provenance (D3)."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Any, Sequence

from tracelens.contracts import InputOrigin

_EXTERNAL_RESOURCE_PARAM_HINTS: frozenset[str] = frozenset(
    {
        "db", "db_url", "dsn", "uri", "url", "endpoint", "conn", "connection",
        "session", "client", "socket", "sock", "token", "secret", "api_key",
        "fp", "file", "stream", "handle", "driver", "engine", "pool",
    }
)


@dataclass(frozen=True)
class ObjectBlueprint:
    """Bounded, JSON-serializable instantiation plan with explicit provenance."""

    class_name: str
    module_name: str
    provenance: str  # repo_factory | repo_call_site | inferred_init_blueprint
    input_origin: InputOrigin = InputOrigin.STATISTICALLY_INFERRED
    factory_name: str | None = None
    factory_module: str | None = None
    init_kwargs: dict[str, Any] = field(default_factory=dict)
    attr_seeds: dict[str, Any] = field(default_factory=dict)
    invariant_verified: bool = False
    selection_reason: str = ""

    def to_payload(self) -> dict[str, Any]:
        return {
            "class_name": self.class_name,
            "module_name": self.module_name,
            "provenance": self.provenance,
            "input_origin": self.input_origin.value,
            "factory_name": self.factory_name,
            "factory_module": self.factory_module,
            "init_kwargs": dict(self.init_kwargs),
            "attr_seeds": dict(self.attr_seeds),
            "invariant_verified": self.invariant_verified,
            "selection_reason": self.selection_reason,
        }


def _safe_eval_literal(node: ast.AST) -> tuple[bool, Any]:
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant):
        if isinstance(node.operand.value, (int, float)) and not isinstance(node.operand.value, bool):
            return True, -node.operand.value
    try:
        val = ast.literal_eval(node)
    except Exception:
        return False, None
    if val is None or isinstance(val, (bool, int, float, str, list, tuple, dict, set)):
        if isinstance(val, set):
            return True, sorted(val, key=repr)
        return True, val
    return False, None


def _matches_call_name(call: ast.Call, target_short: str) -> bool:
    if isinstance(call.func, ast.Name):
        return call.func.id == target_short
    if isinstance(call.func, ast.Attribute):
        return call.func.attr == target_short
    return False


def collect_repo_call_site_inputs(
    sources: dict[str, str],
    target_short: str,
    param_names: Sequence[str],
    *,
    max_samples: int = 8,
) -> list[dict[str, Any]]:
    """Harvest literal argument dictionaries from static repository call sites matching `target_short`."""
    if not sources or not target_short or not param_names:
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    params = list(param_names)
    for rel in sorted(sources):
        src = sources[rel]
        if target_short not in src:
            continue
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not _matches_call_name(node, target_short):
                continue
            if node.keywords and any(k.arg is None for k in node.keywords):
                continue
            if any(isinstance(a, ast.Starred) for a in node.args):
                continue
            sample: dict[str, Any] = {}
            ok = True
            for idx, arg_node in enumerate(node.args):
                if idx >= len(params):
                    ok = False
                    break
                lit_ok, lit_val = _safe_eval_literal(arg_node)
                if not lit_ok:
                    ok = False
                    break
                sample[params[idx]] = lit_val
            if not ok:
                continue
            for kw in node.keywords:
                if kw.arg and kw.arg in params:
                    lit_ok, lit_val = _safe_eval_literal(kw.value)
                    if lit_ok:
                        sample[kw.arg] = lit_val
            if sample:
                key = repr(sorted(sample.items()))
                if key not in seen:
                    seen.add(key)
                    out.append(sample)
                    if len(out) >= max_samples:
                        return out
    return out


def _annotation_str(node: ast.expr | None) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node).strip()
    except Exception:
        return ""


def _default_value_for_type_hint(pname: str, ann: str, cls_map: dict[str, ast.ClassDef]) -> tuple[bool, Any]:
    low_name = pname.lower()
    if low_name in _EXTERNAL_RESOURCE_PARAM_HINTS or any(low_name.endswith(f"_{h}") for h in _EXTERNAL_RESOURCE_PARAM_HINTS):
        return False, None
    clean = ann.strip()
    if clean.startswith("Optional[") and clean.endswith("]"):
        return True, None
    if "|" in clean and any(p.strip() == "None" for p in clean.split("|")):
        return True, None
    if clean == "int":
        return True, 1
    if clean == "float":
        return True, 1.0
    if clean == "bool":
        return True, False
    if clean == "str":
        return True, "sample"
    if clean.startswith(("list", "Sequence", "Iterable")):
        return True, [1, 2]
    if clean.startswith(("dict", "Mapping")):
        return True, {"k": 1}
    if clean.startswith("tuple"):
        return True, (1, 2)
    if clean in cls_map:
        return False, None
    return False, None


def _find_factory_blueprints(
    cls_name: str,
    mod_name: str,
    sources: dict[str, str],
) -> list[ObjectBlueprint]:
    out: list[ObjectBlueprint] = []
    for rel in sorted(sources):
        src = sources[rel]
        if cls_name not in src:
            continue
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        cand_mod = rel.replace("\\", "/").lstrip("./")
        if cand_mod.startswith("src/"):
            cand_mod = cand_mod[4:]
        cand_mod = cand_mod[:-3].replace("/", ".") if cand_mod.endswith(".py") else mod_name
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not isinstance(node, ast.AsyncFunctionDef):
                req_pos = len(node.args.posonlyargs) + len(node.args.args) - len(node.args.defaults)
                req_kw = sum(1 for d in node.args.kw_defaults if d is None)
                if req_pos != 0 or req_kw != 0 or node.args.vararg or node.args.kwarg:
                    continue
                ret_s = _annotation_str(node.returns)
                returns_cls = (ret_s == cls_name or ret_s.endswith(f".{cls_name}")) or any(
                    isinstance(st, ast.Return) and isinstance(st.value, ast.Call) and _matches_call_name(st.value, cls_name)
                    for st in ast.walk(node)
                )
                if returns_cls:
                    out.append(
                        ObjectBlueprint(
                            class_name=cls_name,
                            module_name=mod_name,
                            provenance="repo_factory",
                            input_origin=InputOrigin.STATISTICALLY_INFERRED,
                            factory_name=node.name,
                            factory_module=cand_mod,
                            selection_reason=f"repo_factory:{cand_mod}:{node.name}",
                        )
                    )
    return out[:3]


def _extract_init_kwargs_blueprint(
    cls_node: ast.ClassDef,
    mod_name: str,
    cls_map: dict[str, ast.ClassDef],
) -> tuple[ObjectBlueprint | None, str]:
    init_fn = next(
        (n for n in cls_node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == "__init__"),
        None,
    )
    has_new = any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == "__new__" for n in cls_node.body)
    if has_new and init_fn is None:
        return None, f"Class '{cls_node.name}' defines custom __new__ without resolvable factory."
    if init_fn is None:
        # Check @dataclass / @NamedTuple class annotations without explicit __init__
        is_dc = any((isinstance(d, ast.Name) and d.id == "dataclass") or (isinstance(d, ast.Attribute) and d.attr == "dataclass") for d in cls_node.decorator_list)
        if not is_dc:
            return ObjectBlueprint(class_name=cls_node.name, module_name=mod_name, provenance="zero_arg_inherited", selection_reason="zero_arg_default"), ""
        kwargs: dict[str, Any] = {}
        for st in cls_node.body:
            if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
                fname = st.target.id
                if st.value is not None:
                    ok_l, lval = _safe_eval_literal(st.value)
                    if ok_l:
                        kwargs[fname] = lval
                        continue
                ok_t, tval = _default_value_for_type_hint(fname, _annotation_str(st.annotation), cls_map)
                if not ok_t:
                    return None, f"Dataclass field '{cls_node.name}.{fname}' lacks resolvable invariant-safe default."
                kwargs[fname] = tval
        return ObjectBlueprint(class_name=cls_node.name, module_name=mod_name, provenance="inferred_init_blueprint", init_kwargs=kwargs, selection_reason="dataclass_field_defaults_and_annotations"), ""

    if init_fn.args.vararg is not None or init_fn.args.kwarg is not None:
        return None, f"Class '{cls_node.name}.__init__' uses variadic *args/**kwargs; cannot infer valid constructor state."
    pos_after_self = [*init_fn.args.posonlyargs, *init_fn.args.args][1:]
    n_defs = len(init_fn.args.defaults)
    pos_defs: list[ast.expr | None] = [None] * (len(pos_after_self) - n_defs) + list(init_fn.args.defaults)
    kwargs_out: dict[str, Any] = {}
    for arg_node, d_node in [*zip(pos_after_self, pos_defs), *zip(init_fn.args.kwonlyargs, init_fn.args.kw_defaults)]:
        if d_node is not None:
            ok_d, dval = _safe_eval_literal(d_node)
            if ok_d:
                kwargs_out[arg_node.arg] = dval
                continue
            return None, f"Constructor parameter '{cls_node.name}.{arg_node.arg}' has non-literal default."
        ok_t, tval = _default_value_for_type_hint(arg_node.arg, _annotation_str(arg_node.annotation), cls_map)
        if not ok_t:
            return None, f"Constructor parameter '{cls_node.name}.{arg_node.arg}' requires external or unresolvable resource."
        kwargs_out[arg_node.arg] = tval
    return ObjectBlueprint(
        class_name=cls_node.name,
        module_name=mod_name,
        provenance="inferred_init_blueprint",
        init_kwargs=kwargs_out,
        selection_reason="inferred_init_params",
    ), ""


def synthesize_constructor_blueprints(
    cls_name: str,
    mod_name: str,
    cls_src: str,
    *,
    repo_sources: dict[str, str] | None = None,
    max_blueprints: int = 4,
) -> tuple[list[ObjectBlueprint], str]:
    """Build bounded constructor blueprints preferring repo factories and call sites before __init__ inference."""
    sources = dict(repo_sources or {"_single.py": cls_src})
    try:
        mod = ast.parse(cls_src)
    except SyntaxError as exc:
        return [], f"Class source syntax error: {exc}"
    cls_map = {n.name: n for n in mod.body if isinstance(n, ast.ClassDef)}
    cls_node = cls_map.get(cls_name)
    if cls_node is None:
        return [], f"Class '{cls_name}' not found."

    blueprints: list[ObjectBlueprint] = []
    blueprints.extend(_find_factory_blueprints(cls_name, mod_name, sources))

    init_fn = next((n for n in cls_node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == "__init__"), None)
    init_params = [a.arg for a in (*init_fn.args.posonlyargs, *init_fn.args.args, *init_fn.args.kwonlyargs)][1:] if init_fn else []
    if init_params:
        for cs_kwargs in collect_repo_call_site_inputs(sources, cls_name, init_params, max_samples=3):
            blueprints.append(
                ObjectBlueprint(
                    class_name=cls_name,
                    module_name=mod_name,
                    provenance="repo_call_site",
                    input_origin=InputOrigin.STATISTICALLY_INFERRED,
                    init_kwargs=cs_kwargs,
                    selection_reason=f"repo_call_site:{cls_name}",
                )
            )
    inferred_bp, reason = _extract_init_kwargs_blueprint(cls_node, mod_name, cls_map)
    if inferred_bp is not None:
        blueprints.append(inferred_bp)
    if not blueprints:
        return [], reason or f"Unable to hydrate constructor for '{cls_name}'."
    return blueprints[:max_blueprints], ""
