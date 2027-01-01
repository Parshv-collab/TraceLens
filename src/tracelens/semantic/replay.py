"""Independent isolated subprocess replay for candidate counterexamples."""

from __future__ import annotations

import json
import subprocess
from typing import Any

from tracelens.contracts import ReplayOutcome
from tracelens.security import RedactionPolicy, ResourceLimits, make_posix_rlimit_preexec

SAFE_REPLAY_BUILTINS: dict[str, Any] = {
    "len": len,
    "str": str,
    "int": int,
    "bool": bool,
    "list": list,
    "tuple": tuple,
    "dict": dict,
    "set": set,
    "min": min,
    "max": max,
    "abs": abs,
    "isinstance": isinstance,
    "range": range,
    "ValueError": ValueError,
    "TypeError": TypeError,
    "ZeroDivisionError": ZeroDivisionError,
    "KeyError": KeyError,
    "IndexError": IndexError,
    "Exception": Exception,
}


def _encode_replay_value(val: Any) -> Any:
    """Encode Python primitives and containers (including tuple/set/int-key dict) for JSON."""
    if val is None or isinstance(val, (bool, int, str)):
        return val
    if isinstance(val, list):
        return [_encode_replay_value(item) for item in val]
    if isinstance(val, tuple):
        return {"__tl_type__": "tuple", "items": [_encode_replay_value(item) for item in val]}
    if isinstance(val, set):
        return {
            "__tl_type__": "set",
            "items": [_encode_replay_value(item) for item in sorted(val, key=repr)],
        }
    if isinstance(val, dict):
        return {
            "__tl_type__": "dict",
            "items": [[_encode_replay_value(k), _encode_replay_value(v)] for k, v in val.items()],
        }
    raise TypeError(f"Unsupported replay input type: {type(val).__name__}")


def _encode_inputs(inputs: dict[str, Any]) -> dict[str, Any]:
    return {str(k): _encode_replay_value(v) for k, v in inputs.items()}


_REPLAY_SCRIPT = r"""
import json, sys

SAFE_BUILTINS = {
    "len": len,
    "str": str,
    "int": int,
    "bool": bool,
    "list": list,
    "tuple": tuple,
    "dict": dict,
    "set": set,
    "min": min,
    "max": max,
    "abs": abs,
    "isinstance": isinstance,
    "range": range,
    "ValueError": ValueError,
    "TypeError": TypeError,
    "ZeroDivisionError": ZeroDivisionError,
    "KeyError": KeyError,
    "IndexError": IndexError,
    "Exception": Exception,
}

def decode_val(obj):
    if isinstance(obj, list):
        return [decode_val(x) for x in obj]
    if isinstance(obj, dict) and "__tl_type__" in obj:
        kind = obj["__tl_type__"]
        if kind == "tuple":
            return tuple(decode_val(x) for x in obj["items"])
        if kind == "set":
            return {decode_val(x) for x in obj["items"]}
        if kind == "dict":
            return {decode_val(k): decode_val(v) for k, v in obj["items"]}
    return obj

payload = json.loads(sys.argv[1])
expr_old = payload["expr_old"]
expr_new = payload["expr_new"]
env = {k: decode_val(v) for k, v in payload["inputs"].items()}
builtins_dict = dict(SAFE_BUILTINS) if payload.get("allow_safe_builtins") else {}

def run_one(expr):
    try:
        val = eval(compile(expr, "<expr>", "eval"), {"__builtins__": builtins_dict}, dict(env))
        return {"ok": True, "repr": repr(val), "type": type(val).__name__, "val": val}
    except BaseException as exc:
        return {"ok": False, "exc": f"{type(exc).__name__}: {exc}"}

r_old = run_one(expr_old)
r_new = run_one(expr_new)

if r_old["ok"] != r_new["ok"]:
    diverged = True
elif not r_old["ok"]:
    diverged = r_old["exc"].split(":", 1)[0] != r_new["exc"].split(":", 1)[0]
else:
    v1, v2 = r_old["val"], r_new["val"]
    # Distinguish bool vs int even though True == 1 in Python.
    diverged = (v1 != v2) or (type(v1) is not type(v2))

print(json.dumps({
    "old_repr": r_old.get("repr"),
    "new_repr": r_new.get("repr"),
    "old_exc": r_old.get("exc"),
    "new_exc": r_new.get("exc"),
    "diverged": diverged,
}))
"""


_FUNC_REPLAY_SCRIPT = r"""
import ast, copy, itertools, json, sys

SAFE_BUILTINS = {
    "len": len,
    "str": str,
    "int": int,
    "bool": bool,
    "list": list,
    "tuple": tuple,
    "dict": dict,
    "set": set,
    "min": min,
    "max": max,
    "abs": abs,
    "isinstance": isinstance,
    "range": range,
    "ValueError": ValueError,
    "TypeError": TypeError,
    "ZeroDivisionError": ZeroDivisionError,
    "KeyError": KeyError,
    "IndexError": IndexError,
    "AttributeError": AttributeError,
    "StopIteration": StopIteration,
    "Exception": Exception,
    "property": property,
    "classmethod": classmethod,
    "staticmethod": staticmethod,
    "object": object,
    "type": type,
    "super": super,
    "__build_class__": __build_class__,
}

def decode_val(obj):
    if isinstance(obj, list):
        return [decode_val(x) for x in obj]
    if isinstance(obj, dict) and "__tl_type__" in obj:
        kind = obj["__tl_type__"]
        if kind == "tuple":
            return tuple(decode_val(x) for x in obj["items"])
        if kind == "set":
            return {decode_val(x) for x in obj["items"]}
        if kind == "dict":
            return {decode_val(k): decode_val(v) for k, v in obj["items"]}
    return obj

class _DummySelf:
    pass

_TRUNC = "__TL_TRUNCATED__"

def _materialize(val, limit=16):
    if isinstance(val, (str, bytes, bytearray, list, tuple, dict, set)):
        return val
    if hasattr(val, "__next__") and hasattr(val, "__iter__"):
        out = []
        for item in itertools.islice(val, limit):
            out.append(_materialize(item, limit))
        if len(out) >= limit:
            try:
                next(val)
                out.append(_TRUNC)
            except StopIteration:
                pass
        return out
    return val

def _dec_names(node):
    names = set()
    for dec in node.decorator_list:
        if isinstance(dec, ast.Name):
            names.add(dec.id)
        elif isinstance(dec, ast.Attribute):
            names.add(dec.attr)
    return names

def _find_target(src, target_name):
    mod = ast.parse(src)
    short = target_name.split(".")[-1] if target_name else target_name
    for node in mod.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (not target_name or node.name in (target_name, short)):
            return copy.deepcopy(node), node.name, None, False
        if isinstance(node, ast.ClassDef):
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and (not target_name or sub.name in (target_name, short)):
                    return copy.deepcopy(sub), sub.name, copy.deepcopy(node), True
    raise ValueError(f"Function '{target_name}' not found in source")

def _default_value(node, builtins_dict):
    try:
        return ast.literal_eval(node)
    except Exception:
        ns = {"__builtins__": dict(builtins_dict)}
        return eval(compile(ast.Expression(body=copy.deepcopy(node)), "<default>", "eval"), ns)

def _arg_bind(fn_node, raw, drop_receiver, builtins_dict):
    posonly = [a.arg for a in fn_node.args.posonlyargs]
    regular = [a.arg for a in fn_node.args.args]
    combined = [*posonly, *regular]
    defaults = {}
    if fn_node.args.defaults:
        for p, d in zip(combined[-len(fn_node.args.defaults):], fn_node.args.defaults):
            defaults[p] = d
    if drop_receiver and combined:
        if posonly:
            posonly = posonly[1:]
        else:
            regular = regular[1:]
    call_kwargs = {k: copy.deepcopy(v) for k, v in raw.items() if not k.startswith("self__")}
    pos_args = []
    for name in posonly:
        if name in call_kwargs:
            pos_args.append(call_kwargs.pop(name))
        elif name in defaults:
            pos_args.append(_default_value(defaults[name], builtins_dict))
        else:
            break
    return pos_args, call_kwargs

payload = json.loads(sys.argv[1])
func_old_src = payload["func_old_src"]
func_new_src = payload["func_new_src"]
func_name_old = payload["func_name_old"]
func_name_new = payload["func_name_new"]
raw_inputs = {k: decode_val(v) for k, v in payload["inputs"].items()}
is_method = bool(payload.get("is_method"))
builtins_dict = dict(SAFE_BUILTINS) if payload.get("allow_safe_builtins") else {}

def run_fn(src, fname):
    try:
        fn_node, actual_name, class_node, in_class = _find_target(src, fname)
        decorators = _dec_names(fn_node)
        if class_node is not None:
            if "property" in decorators:
                kind = "property"
            elif "classmethod" in decorators:
                kind = "classmethod"
            elif "staticmethod" in decorators:
                kind = "staticmethod"
            else:
                kind = "instance"
            for item in class_node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name != actual_name:
                    item.decorator_list = []
            mod_node = ast.Module(body=[class_node], type_ignores=[])
            ast.fix_missing_locations(mod_node)
            ns = {"__builtins__": dict(builtins_dict), "__name__": "<replay>"}
            exec(compile(mod_node, "<class>", "exec"), ns)
            cls = ns[class_node.name]
            drop_receiver = kind in ("instance", "classmethod", "property")
            pos_args, call_kwargs = _arg_bind(fn_node, raw_inputs, drop_receiver, builtins_dict)
            if kind in ("staticmethod", "classmethod"):
                val = getattr(cls, actual_name)(*pos_args, **call_kwargs)
            else:
                try:
                    receiver = cls()
                except Exception:
                    receiver = object.__new__(cls)
                for k, v in raw_inputs.items():
                    if k.startswith("self__"):
                        setattr(receiver, k[6:], copy.deepcopy(v))
                if kind == "property":
                    val = getattr(receiver, actual_name)
                else:
                    val = getattr(receiver, actual_name)(*pos_args, **call_kwargs)
        else:
            arg_names = [a.arg for a in fn_node.args.posonlyargs + fn_node.args.args]
            uses_self_arg = (
                is_method
                or ("staticmethod" not in decorators and arg_names and arg_names[0] in ("self", "cls"))
            )
            fn_node.decorator_list = []
            fn_mod = ast.Module(body=[fn_node], type_ignores=[])
            ast.fix_missing_locations(fn_mod)
            ns = {"__builtins__": dict(builtins_dict), "__name__": "<replay>"}
            exec(compile(fn_mod, "<func>", "exec"), ns)
            fn = ns[actual_name]
            if uses_self_arg and arg_names and arg_names[0] in ("self", "cls"):
                pos_args, call_kwargs = _arg_bind(fn_node, raw_inputs, True, builtins_dict)
                dummy = _DummySelf()
                for k, v in raw_inputs.items():
                    if k.startswith("self__"):
                        setattr(dummy, k[6:], copy.deepcopy(v))
                val = fn(dummy, *pos_args, **call_kwargs)
            else:
                pos_args, call_kwargs = _arg_bind(fn_node, raw_inputs, False, builtins_dict)
                val = fn(*pos_args, **call_kwargs)
        val = _materialize(val)
        return {"ok": True, "repr": repr(val), "val": val}
    except BaseException as exc:
        return {"ok": False, "exc": f"{type(exc).__name__}: {exc}"}

r_old = run_fn(func_old_src, func_name_old)
r_new = run_fn(func_new_src, func_name_new)

if r_old["ok"] != r_new["ok"]:
    diverged = True
elif not r_old["ok"]:
    diverged = r_old["exc"] != r_new["exc"]
else:
    v1, v2 = r_old["val"], r_new["val"]
    diverged = (v1 != v2) or (type(v1) is not type(v2))

print(json.dumps({
    "old_repr": r_old.get("repr"),
    "new_repr": r_new.get("repr"),
    "old_exc": r_old.get("exc"),
    "new_exc": r_new.get("exc"),
    "diverged": diverged,
}))
"""


def replay_in_subprocess(
    expr_old: str,
    expr_new: str,
    candidate_inputs: dict[str, Any],
    limits: ResourceLimits | None = None,
    allow_safe_builtins: bool = False,
) -> ReplayOutcome:
    """Replay candidate_inputs against real Python in an isolated child process."""
    lim = limits or ResourceLimits(timeout_s=5.0, max_memory_mb=256)
    policy = RedactionPolicy()
    env = policy.sanitize_env(inherit_all=False)
    try:
        encoded_inputs = _encode_inputs(candidate_inputs)
    except TypeError as exc:
        return ReplayOutcome(inputs=dict(candidate_inputs), diverged=False, error=str(exc))

    payload = json.dumps(
        {
            "expr_old": expr_old,
            "expr_new": expr_new,
            "inputs": encoded_inputs,
            "allow_safe_builtins": bool(allow_safe_builtins),
        },
        separators=(",", ":"),
    )
    preexec = make_posix_rlimit_preexec(lim)
    from tracelens._frozen import python_script_cmd
    try:
        proc = subprocess.run(
            python_script_cmd(_REPLAY_SCRIPT, payload, isolated=True),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=lim.timeout_s,
            stdin=subprocess.DEVNULL,
            env=env,
            preexec_fn=preexec,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return ReplayOutcome(inputs=dict(candidate_inputs), diverged=False, error=str(exc))

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        return ReplayOutcome(inputs=dict(candidate_inputs), diverged=False, error=err)

    try:
        data = json.loads(proc.stdout.strip())
    except json.JSONDecodeError as exc:
        return ReplayOutcome(inputs=dict(candidate_inputs), diverged=False, error=f"Invalid replay JSON: {exc}")

    return ReplayOutcome(
        inputs=dict(candidate_inputs),
        old_value_repr=data.get("old_repr"),
        new_value_repr=data.get("new_repr"),
        old_exception=data.get("old_exc"),
        new_exception=data.get("new_exc"),
        diverged=bool(data.get("diverged")),
    )


def replay_function_in_subprocess(
    func_old_src: str,
    func_new_src: str,
    func_name: str,
    inputs: dict[str, Any],
    limits: ResourceLimits | None = None,
    allow_safe_builtins: bool = True,
    func_name_new: str | None = None,
    is_method: bool = False,
) -> ReplayOutcome:
    """Replay two function/method implementations in an isolated python -B -I subprocess."""
    lim = limits or ResourceLimits(timeout_s=5.0, max_memory_mb=256)
    policy = RedactionPolicy()
    env = policy.sanitize_env(inherit_all=False)
    try:
        encoded_inputs = _encode_inputs(inputs)
    except TypeError as exc:
        return ReplayOutcome(inputs=dict(inputs), diverged=False, error=str(exc))

    payload = json.dumps(
        {
            "func_old_src": func_old_src,
            "func_new_src": func_new_src,
            "func_name_old": func_name,
            "func_name_new": func_name_new or func_name,
            "inputs": encoded_inputs,
            "allow_safe_builtins": bool(allow_safe_builtins),
            "is_method": bool(is_method),
        },
        separators=(",", ":"),
    )
    preexec = make_posix_rlimit_preexec(lim)
    from tracelens._frozen import python_script_cmd
    try:
        proc = subprocess.run(
            python_script_cmd(_FUNC_REPLAY_SCRIPT, payload, isolated=True),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=lim.timeout_s,
            stdin=subprocess.DEVNULL,
            env=env,
            preexec_fn=preexec,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return ReplayOutcome(inputs=dict(inputs), diverged=False, error=str(exc))

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        return ReplayOutcome(inputs=dict(inputs), diverged=False, error=err)

    try:
        data = json.loads(proc.stdout.strip())
    except json.JSONDecodeError as exc:
        return ReplayOutcome(inputs=dict(inputs), diverged=False, error=f"Invalid replay JSON: {exc}")

    return ReplayOutcome(
        inputs=dict(inputs),
        old_value_repr=data.get("old_repr"),
        new_value_repr=data.get("new_repr"),
        old_exception=data.get("old_exc"),
        new_exception=data.get("new_exc"),
        diverged=bool(data.get("diverged")),
    )
