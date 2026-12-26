"""Runtime-guided domain & type mining from recorded ExecutionRecords."""

from __future__ import annotations

import ast
from typing import Any

from tracelens.contracts import DomainAssumption
from tracelens.runtime.history import load_runs

EXTENDED_CONTAINER_TYPES = frozenset(
    {
        "str",
        "list_int",
        "list",
        "tuple_int",
        "tuple",
        "dict_str_int",
        "dict",
        "set_int",
        "set",
    }
)


def _classify_literal_value(val: Any) -> str | None:
    """Classify a literal-evaluated Python value into a domain miner type tag."""
    if val is None:
        return "none"
    if isinstance(val, bool):
        return "bool"
    if isinstance(val, int):
        return "int"
    if isinstance(val, float):
        return "float"
    if isinstance(val, str):
        return "str"
    if isinstance(val, list):
        if not val:
            return "list_empty"
        if all(type(x) is int for x in val):
            return "list_int"
        return "list"
    if isinstance(val, tuple):
        if not val:
            return "tuple_empty"
        if all(type(x) is int for x in val):
            return "tuple_int"
        return "tuple"
    if isinstance(val, dict):
        if not val:
            return "dict_empty"
        if all(type(k) is str and type(v) is int for k, v in val.items()):
            return "dict_str_int"
        return "dict"
    if isinstance(val, set):
        if not val:
            return "set_empty"
        if all(type(x) is int for x in val):
            return "set_int"
        return "set"
    return None


def _resolve_var_type(ts: set[str]) -> str | None:
    """Resolve a set of observed type labels for one variable into a canonical type."""
    if not ts:
        return None
    if ts == {"bool"}:
        return "bool"
    if ts == {"none"}:
        return "none"
    if ts == {"int", "none"}:
        return "int_or_none"
    if ts == {"str"}:
        return "str"
    if ts <= {"list_int", "list_empty"} and "list_int" in ts:
        return "list_int"
    if ts <= {"list", "list_int", "list_empty"}:
        return "list"
    if ts <= {"tuple_int", "tuple_empty"} and "tuple_int" in ts:
        return "tuple_int"
    if ts <= {"tuple", "tuple_int", "tuple_empty"}:
        return "tuple"
    if ts <= {"dict_str_int", "dict_empty"} and "dict_str_int" in ts:
        return "dict_str_int"
    if ts <= {"dict", "dict_str_int", "dict_empty"}:
        return "dict"
    if ts <= {"set_int", "set_empty"} and "set_int" in ts:
        return "set_int"
    if ts <= {"set", "set_int", "set_empty"}:
        return "set"
    if ts == {"float"} or ts == {"int", "float"}:
        return "float"
    if "int" in ts and not (ts & EXTENDED_CONTAINER_TYPES) and "list_empty" not in ts and "dict_empty" not in ts and "tuple_empty" not in ts and "set_empty" not in ts:
        return "int"
    return None


def mine_domain_observations(
    runs: list[dict[str, Any]],
    margin: int = 2,
    include_bounds: bool = False,
) -> dict[str, dict[str, Any]]:
    """Mine detailed per-function type, bound, length, and exception observations."""
    observed: dict[str, dict[str, dict[str, Any]]] = {}
    observed_exceptions: dict[str, set[str]] = {}

    for run in runs:
        rt = run.get("runtime", {})
        if run.get("corrupt") or not rt.get("complete"):
            continue

        # 1. Exact runtime type observations recorded by v2 tracer
        for key, labels in rt.get("type_observations", {}).items():
            if "." not in key or not isinstance(labels, list):
                continue
            fn_key, vname = key.rsplit(".", 1)
            fn_obs = observed.setdefault(fn_key, {})
            entry = fn_obs.setdefault(
                vname, {"types": set(), "ints": [], "str_lens": [], "container_lens": []}
            )
            for lbl in labels:
                if isinstance(lbl, str):
                    entry["types"].add(lbl)

        # 2. Variable snapshots (v1 and v2)
        for snap in rt.get("var_snapshots", []):
            fn_key = f"{snap.get('file')}:{snap.get('func')}"
            vars_map = snap.get("vars", {})
            fn_obs = observed.setdefault(fn_key, {})
            for vname, vrepr in vars_map.items():
                try:
                    val = ast.literal_eval(vrepr)
                except (ValueError, SyntaxError):
                    continue
                tag = _classify_literal_value(val)
                if tag is None:
                    continue
                entry = fn_obs.setdefault(
                    vname, {"types": set(), "ints": [], "str_lens": [], "container_lens": []}
                )
                entry["types"].add(tag)
                if tag == "int":
                    entry["ints"].append(val)
                elif tag == "str":
                    entry["str_lens"].append(len(val))
                elif isinstance(val, (list, tuple, dict, set)):
                    entry["container_lens"].append(len(val))

        # 3. Line-level state transitions (collect scalar bounds/lengths cleanly)
        for tr in rt.get("state_transitions", []):
            fn_key = f"{tr.get('file')}:{tr.get('func')}"
            vname = tr.get("var")
            if not vname:
                continue
            val = tr.get("new")
            fn_obs = observed.setdefault(fn_key, {})
            entry = fn_obs.setdefault(
                vname, {"types": set(), "ints": [], "str_lens": [], "container_lens": []}
            )
            if type(val) is int:
                entry["types"].add("int")
                entry["ints"].append(val)
            elif type(val) is bool:
                entry["types"].add("bool")
            elif val is None:
                entry["types"].add("none")
            elif type(val) is str and val != "[REDACTED]":
                entry["types"].add("str")
                entry["str_lens"].append(len(val))
            elif isinstance(val, (list, dict)):
                entry["container_lens"].append(len(val))

        # 4. Observed exception types per function
        for exc in rt.get("exceptions", []):
            fn_key = f"{exc.get('file')}:{exc.get('func')}"
            exc_type = exc.get("type")
            if exc_type:
                observed_exceptions.setdefault(fn_key, set()).add(str(exc_type))

    results: dict[str, dict[str, Any]] = {}
    all_fn_keys = sorted(set(observed) | set(observed_exceptions))
    for fn_key in all_fn_keys:
        var_map = observed.get(fn_key, {})
        var_types: dict[str, str] = {}
        all_ints: list[int] = []
        all_str_lens: list[int] = []
        all_container_lens: list[int] = []
        for vname, info in sorted(var_map.items()):
            resolved = _resolve_var_type(info["types"])
            if resolved is not None:
                var_types[vname] = resolved
            if info["ints"] and resolved in ("int", "int_or_none", None):
                all_ints.extend(info["ints"])
            all_str_lens.extend(info["str_lens"])
            all_container_lens.extend(info["container_lens"])

        has_ext = any(t in EXTENDED_CONTAINER_TYPES for t in var_types.values())
        int_bounds = (min(all_ints) - margin, max(all_ints) + margin) if (include_bounds and all_ints) else None
        raw_int_range = (min(all_ints), max(all_ints)) if all_ints else None
        str_len_bounds = (min(all_str_lens), max(all_str_lens)) if all_str_lens else None
        container_len_bounds = (min(all_container_lens), max(all_container_lens)) if all_container_lens else None

        str_max_len = max(1, max(all_str_lens) + margin) if (include_bounds and all_str_lens) else 32
        container_max_len = max(1, max(all_container_lens) + margin) if (include_bounds and all_container_lens) else 16

        assumption = DomainAssumption(
            var_types=var_types,
            int_bounds=int_bounds,
            modelled_domain="extended_str_container" if has_ext else "int_bool_none",
            allow_str_container=has_ext,
            allow_exceptions=True,
            str_max_len=str_max_len,
            container_max_len=container_max_len,
        )
        results[fn_key] = {
            "assumption": assumption,
            "observed_exceptions": sorted(observed_exceptions.get(fn_key, set())),
            "raw_int_range": raw_int_range,
            "str_len_bounds": str_len_bounds,
            "container_len_bounds": container_len_bounds,
        }
    return results


def mine_domain_assumptions(
    runs: list[dict[str, Any]],
    margin: int = 2,
    include_bounds: bool = False,
) -> dict[str, DomainAssumption]:
    """Infer per-function DomainAssumption from observed runtime var_snapshots and type_observations."""
    obs = mine_domain_observations(runs, margin=margin, include_bounds=include_bounds)
    return {fn_key: info["assumption"] for fn_key, info in obs.items() if info["assumption"].var_types or info["assumption"].int_bounds is not None}


def mine_project_domains(
    project_dir: str,
    margin: int = 2,
    include_bounds: bool = False,
) -> dict[str, DomainAssumption]:
    """Load recorded runs from project_dir and mine per-function DomainAssumptions."""
    return mine_domain_assumptions(load_runs(project_dir), margin=margin, include_bounds=include_bounds)
