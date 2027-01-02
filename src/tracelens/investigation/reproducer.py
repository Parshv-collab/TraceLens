"""Cross-boundary minimal reproducer and patch suggestion builder."""

from __future__ import annotations

import ast
import difflib
import json
import math
import os
import sys
from typing import Any, Sequence

from tracelens.semantic.constructor_hydrator import synthesize_constructor_blueprints
from tracelens.synthesis.repro_verifier import verify_reproducer


def _extract_impacted_callers(impact_analysis: dict[str, Any], func_name: str) -> list[str]:
    """Return cross-file impacted symbols linked to `func_name`."""
    callers: list[str] = []
    for key in ("affected_symbols", "impacted_symbols", "transitive_callers"):
        items = impact_analysis.get(key) or []
        for item in items:
            if isinstance(item, str) and item not in callers:
                callers.append(item)
            elif isinstance(item, dict):
                sym = item.get("symbol") or item.get("name")
                if isinstance(sym, str) and sym not in callers:
                    callers.append(sym)
    pred = impact_analysis.get("predictive_impact") or {}
    for entry in pred.get("ranked_symbols") or []:
        if isinstance(entry, dict):
            sym = entry.get("symbol")
            if isinstance(sym, str) and sym != func_name and sym not in callers:
                callers.append(sym)
    return callers[:8]


def _extract_dep_changes(dependency_report: dict[str, Any] | None) -> list[str]:
    """Return changed or flagged dependencies from C4 dependency report."""
    if not isinstance(dependency_report, dict):
        return []
    out: list[str] = []
    for key in ("changed_dependencies", "added", "removed", "updated"):
        for item in dependency_report.get(key) or []:
            label = item.get("name") if isinstance(item, dict) else str(item)
            if label and label not in out:
                out.append(label)
    return out[:8]


def _py_literal(value: Any) -> str:
    """Render a witness value as a valid Python literal (never JSON tokens)."""
    if value is None or isinstance(value, (bool, int, str)):
        return repr(value)
    if isinstance(value, float):
        if math.isnan(value):
            return "float('nan')"
        if math.isinf(value):
            return "float('inf')" if value > 0 else "float('-inf')"
        return repr(value)
    if isinstance(value, list):
        return "[" + ", ".join(_py_literal(item) for item in value) + "]"
    if isinstance(value, tuple):
        inner = ", ".join(_py_literal(item) for item in value)
        return f"({inner},)" if len(value) == 1 else f"({inner})"
    if isinstance(value, dict) and "__tracelens_proxy__" in value:
        tag = value.get("__tracelens_proxy__")
        if tag == "float_nan":
            return "float('nan')"
        if tag == "float_inf":
            return "float('inf')"
        if tag == "float_ninf":
            return "float('-inf')"
    if isinstance(value, dict):
        return "{" + ", ".join(
            f"{_py_literal(k)}: {_py_literal(v)}" for k, v in value.items()
        ) + "}"
    if isinstance(value, set):
        if not value:
            return "set()"
        return "{" + ", ".join(sorted((_py_literal(item) for item in value))) + "}"
    return repr(value)


def _read_target_source(file_path: str, module_name: str, repo_root: str | None = None) -> str | None:
    module_rel = module_name.replace(".", os.sep) + ".py"
    candidates = [os.path.join(repo_root, file_path)] if repo_root else []
    if repo_root:
        candidates.extend([os.path.join(repo_root, "src", module_rel), os.path.join(repo_root, module_rel)])
    candidates.append(file_path)
    for entry in sys.path:
        if entry:
            candidates.append(os.path.join(entry, module_rel))
            candidates.append(os.path.join(entry, file_path))
        else:
            candidates.append(module_rel)
    for candidate in candidates:
        try:
            if os.path.isfile(candidate):
                with open(candidate, encoding="utf-8") as handle:
                    return handle.read()
        except OSError:
            continue
    return None


def _decorator_names(decorators: list[ast.expr]) -> set[str]:
    names: set[str] = set()
    for dec in decorators:
        if isinstance(dec, ast.Name):
            names.add(dec.id)
        elif isinstance(dec, ast.Attribute):
            names.add(dec.attr)
    return names


def _locate_target_ast(
    file_path: str, module_name: str, func_name: str, source_text: str | None = None, repo_root: str | None = None,
) -> tuple[ast.FunctionDef | ast.AsyncFunctionDef | None, str, str | None]:
    """Return (function node, callable kind, class name) for the target when source is available."""
    source = source_text if source_text is not None else _read_target_source(file_path, module_name, repo_root=repo_root)
    if source is None:
        return None, "function", None
    try:
        mod = ast.parse(source)
    except SyntaxError:
        return None, "function", None
    parts = func_name.split(".")
    if len(parts) == 1:
        for node in mod.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == parts[0]:
                return node, "function", None
        return None, "function", None
    cls_name, method_name = parts[0], parts[-1]
    for node in mod.body:
        if isinstance(node, ast.ClassDef) and node.name == cls_name:
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == method_name:
                    decs = _decorator_names(item.decorator_list)
                    if "property" in decs:
                        kind = "property"
                    elif "classmethod" in decs:
                        kind = "classmethod"
                    elif "staticmethod" in decs:
                        kind = "staticmethod"
                    else:
                        kind = "instance"
                    return item, kind, cls_name
    return None, "method", cls_name


def _render_invocation(
    receiver: str,
    func_name: str,
    witness: dict[str, Any],
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef | None,
    kind: str,
) -> str:
    if "." not in func_name:
        callee = func_name.split(".")[-1]
    else:
        method = func_name.split(".")[-1]
        callee = f"{receiver}.{method}"
    if kind == "property":
        return callee
    call_witness = {k: v for k, v in witness.items() if not k.startswith("self__")}
    pos_args: list[str] = []
    kw_args: list[str] = []
    if fn_node is not None:
        args_node = fn_node.args
        posonly = [a.arg for a in args_node.posonlyargs]
        regular = [a.arg for a in args_node.args]
        kwonly = [a.arg for a in args_node.kwonlyargs]
        if kind in ("instance", "property", "classmethod"):
            if posonly:
                posonly = posonly[1:]
            elif regular:
                regular = regular[1:]
        combined = [*posonly, *regular]
        defaults = args_node.defaults
        default_map: dict[str, str] = {}
        if defaults:
            for param, default in zip(combined[-len(defaults):], defaults):
                default_map[param] = ast.unparse(default)
        for name in posonly:
            if name in call_witness:
                pos_args.append(_py_literal(call_witness.pop(name)))
            elif name in default_map:
                pos_args.append(default_map[name])
            else:
                break
        for name in regular:
            if name in call_witness:
                kw_args.append(f"{name}={_py_literal(call_witness.pop(name))}")
            elif name in default_map:
                pass
        for name in kwonly:
            if name in call_witness:
                kw_args.append(f"{name}={_py_literal(call_witness.pop(name))}")
        for key, value in call_witness.items():
            if key.isidentifier():
                kw_args.append(f"{key}={_py_literal(value)}")
    else:
        for key, value in call_witness.items():
            if key.isidentifier():
                kw_args.append(f"{key}={_py_literal(value)}")
    all_args = ", ".join([*pos_args, *kw_args])
    return f"{callee}({all_args})"


def _exception_message(exc_str: str) -> tuple[str, str | None]:
    raw = str(exc_str)
    if ":" in raw:
        cls_name, msg = raw.split(":", 1)
        cls_name = cls_name.strip() or "Exception"
        msg = msg.strip()
        return cls_name, (msg or None)
    return raw.strip() or "Exception", None


def _build_repro_script(
    file_path: str,
    func_name: str,
    witness: dict[str, Any],
    replay: dict[str, Any],
    *,
    source_text: str | None = None,
    repo_root: str | None = None,
) -> str:
    """Build a standalone Python minimal reproducer script for a verified witness."""
    module_name = file_path.removesuffix(".py").replace("/", ".").lstrip(".")
    if module_name.startswith("src."):
        module_name = module_name[4:]
    fn_node, kind, class_name = _locate_target_ast(file_path, module_name, func_name, source_text=source_text, repo_root=repo_root)
    old_exc, new_exc = replay.get("old_exception"), replay.get("new_exception")
    expected = replay.get("old_value_repr") or repr(old_exc)
    actual = replay.get("new_value_repr") or repr(new_exc)
    setup_lines: list[str] = []
    receiver = func_name.split(".")[-1]
    import_line: str
    if class_name is not None:
        import_line = f"from {module_name} import {class_name}"
        receiver = "obj" if kind != "classmethod" and kind != "staticmethod" else class_name
        if func_name.split(".")[-1] == "__init__":
            receiver = class_name
        elif kind in ("instance", "property"):
            setup_lines.append(f"    obj = {class_name}()")
            for key, value in witness.items():
                if not key.startswith("self__"):
                    continue
                attr = key[6:]
                if not attr.isidentifier():
                    continue
                setup_lines.append(f"    if not hasattr(obj, {attr!r}):")
                setup_lines.append(f"        obj.{attr} = {_py_literal(value)}")
        elif kind == "classmethod":
            setup_lines.append(f"    obj = {class_name}")
            receiver = class_name
        else:
            receiver = class_name
    else:
        import_line = f"from {module_name} import {func_name.split('.')[-1]}"
        receiver = func_name.split(".")[-1]
    invocation = _render_invocation(receiver, func_name, witness, fn_node, kind)
    header = (
        f'"""Minimal reproducer for {file_path}::{func_name}."""\n'
        f"{import_line}\n\n"
        "def test_minimal_repro() -> None:\n"
        f"    # Verified witness: {json.dumps(witness, default=str)}\n"
        f"    # Old behaviour: {expected} | New behaviour: {actual}\n"
        + ("\n".join(setup_lines) + "\n" if setup_lines else "")
    )
    if old_exc and not new_exc:
        exc_cls, exc_msg = _exception_message(str(old_exc))
        body = (
            "    try:\n"
            f"        result = {invocation}\n"
            "    except BaseException as exc:\n"
            f"        assert type(exc).__name__ == {_py_literal(exc_cls)}\n"
        )
        if exc_msg is not None:
            body += f"        assert str(exc) == {_py_literal(exc_msg)}, repr(exc)\n"
        body += (
            "        return\n"
            f"    raise AssertionError({_py_literal(f'Expected {old_exc}, but returned ')} + repr(result))\n"
        )
        return header + body
    if new_exc and not old_exc:
        return (
            header
            + f"    result = {invocation}\n"
            + f"    assert repr(result) == {_py_literal(str(expected))}, repr(result)\n"
        )
    if old_exc and new_exc:
        exc_cls, _ = _exception_message(str(old_exc))
        return (
            header
            + "    try:\n"
            + f"        result = {invocation}\n"
            + "    except BaseException as exc:\n"
            + f"        assert f'{{type(exc).__name__}}: {{exc}}' == {_py_literal(str(old_exc))}, repr(exc)\n"
            + "        return\n"
            + f"    raise AssertionError({_py_literal(f'Expected {exc_cls}, got ')} + repr(result))\n"
        )
    return (
        header
        + f"    result = {invocation}\n"
        + f"    assert repr(result) == {_py_literal(str(expected))}, (\n"
        + f"        'Regression: expected ' + {_py_literal(str(expected))} + ', got ' + repr(result)\n"
        + "    )\n"
    )


def _build_patch_suggestion(file_path: str, expr_old: str, expr_new: str) -> str:
    """Return a unified-diff patch suggestion restoring pre-regression semantics."""
    if not expr_old or not expr_new or expr_old == expr_new:
        return ""
    diff_lines = list(
        difflib.unified_diff(
            [f"    return {expr_new}\n"],
            [f"    return {expr_old}\n"],
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm="",
        )
    )
    return "\n".join(diff_lines)


def _extract_propagated_callers(
    propagation_reports: Sequence[Any] | None,
    file_path: str,
    func_name: str,
) -> list[dict[str, Any]]:
    """Extract Stage 3 caller propagation evidence linked to a changed root symbol."""
    matched: list[dict[str, Any]] = []
    short_fn = func_name.split(":")[-1].split(".")[-1]
    for raw_rep in propagation_reports or ():
        rep = raw_rep if isinstance(raw_rep, dict) else (raw_rep.to_dict() if hasattr(raw_rep, "to_dict") else {})
        rfile = str(rep.get("root_file") or "")
        rsym = str(rep.get("root_symbol") or "")
        if rfile != file_path and not (rsym == func_name or rsym.endswith(f":{short_fn}") or rsym.endswith(f".{short_fn}")):
            continue
        for imp in rep.get("caller_impacts") or ():
            if isinstance(imp, dict) and imp.get("relationship") in ("experimentally_demonstrated_divergence", "actual_invocation"):
                matched.append({
                    "caller_symbol": imp.get("caller_symbol"), "caller_file": imp.get("caller_file"),
                    "hop_distance": imp.get("hop_distance"), "relationship": imp.get("relationship"),
                    "inversion_status": imp.get("inversion_status"),
                    "arg_mapping_summary": imp.get("arg_mapping_summary"),
                    "param_provenance": list(imp.get("param_provenance") or ()),
                    "tested_caller_input": imp.get("tested_caller_input"),
                    "expected_outcome": imp.get("expected_outcome"), "observed_outcome": imp.get("observed_outcome"),
                    "public_api_confidence": imp.get("public_api_confidence"),
                    "unaffected_scope": imp.get("unaffected_scope"),
                    "uncertainty": imp.get("uncertainty"),
                    "inversion_diagnostics": dict(imp.get("inversion_diagnostics") or {}),
                })
    return matched[:12]


def _build_single_reproducer(
    idx: int, vdict: dict[str, Any], meta: dict[str, Any], *,
    impact_analysis: dict[str, Any], propagation_reports: Sequence[Any] | None, dep_changes: list[str], origin: Any,
    allow_execution: bool = False, sandbox: Any = None, repo_root: str | None = None,
    base_rev: str | None = None, head_rev: str | None = None, source_pairs: dict[str, tuple[str, str]] | None = None,
    old_tree: dict[str, str] | None = None, new_tree: dict[str, str] | None = None, reverse_renames: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    if str(vdict.get("status", "")).upper() != "DIFFERENT":
        return None
    witness = vdict.get("verified_witness")
    if not isinstance(witness, dict):
        return None
    file_path = str(vdict.get("file") or meta.get("file") or "module.py")
    func_name = str(vdict.get("function") or meta.get("symbol") or "target_fn")
    replay = vdict.get("replay_outcome") or {}
    if not witness and not replay.get("diverged"):
        return None
    old_file_path = (reverse_renames or {}).get(file_path, file_path)
    old_s, new_s = (source_pairs or {}).get(file_path, (None, None))
    if old_s is None and old_tree:
        old_s = old_tree.get(old_file_path) or old_tree.get(file_path)
    if new_s is None and new_tree:
        new_s = new_tree.get(file_path)
    callers = _extract_impacted_callers(impact_analysis, func_name)
    prop_callers = _extract_propagated_callers(propagation_reports, file_path, func_name)
    for pc in prop_callers:
        if isinstance(csym := pc.get("caller_symbol"), str) and csym not in callers:
            callers.append(csym)
    item = {
        "id": f"REPRO-{idx:04d}", "file": file_path, "function": func_name, "verified_witness": witness,
        "old_outcome": replay.get("old_value_repr") or replay.get("old_exception"),
        "new_outcome": replay.get("new_value_repr") or replay.get("new_exception"),
        "impacted_callers": callers, "propagated_callers": prop_callers, "dependency_changes": dep_changes,
        "origin_commit": origin, "repro_script": _build_repro_script(file_path, func_name, witness, replay, source_text=new_s or old_s, repo_root=repo_root),
        "patch_suggestion": _build_patch_suggestion(file_path, str(vdict.get("expr_old") or ""), str(vdict.get("expr_new") or "")),
    }
    bp_o = None
    bp_n = None
    if "." in func_name and not func_name.endswith(".__init__") and old_s and new_s:
        cname = func_name.split(".", 1)[0]
        mod_n = file_path.removesuffix(".py").replace("/", ".").lstrip(".")
        if mod_n.startswith("src."):
            mod_n = mod_n[4:]
        bps_o, _ = synthesize_constructor_blueprints(cname, mod_n, old_s, repo_sources=old_tree)
        bps_n, _ = synthesize_constructor_blueprints(cname, mod_n, new_s, repo_sources=new_tree)
        bp_o = bps_o[0].to_payload() if bps_o else None
        bp_n = bps_n[0].to_payload() if bps_n else None
    ver = verify_reproducer(
        item, old_source=old_s, new_source=new_s, repo_root=repo_root,
        base_rev=base_rev, head_rev=head_rev, allow_execution=allow_execution,
        sandbox=sandbox, contract_violated=vdict.get("contract_violated"),
        old_tree=old_tree, new_tree=new_tree, old_file_path=old_file_path,
        blueprint_old=bp_o, blueprint_new=bp_n,
    )
    item["verification"] = ver.to_dict()
    return item


def build_cross_boundary_reproducers(
    *,
    semantic_verdicts: list[Any] | tuple[Any, ...],
    impact_analysis: dict[str, Any],
    dependency_report: dict[str, Any] | None = None,
    history_summary: dict[str, Any] | None = None,
    propagation_reports: Sequence[Any] | None = None,
    semantic_metadata: Sequence[dict[str, Any]] | None = None,
    allow_execution: bool = False,
    sandbox: Any = None,
    repo_root: str | None = None,
    base_rev: str | None = None,
    head_rev: str | None = None,
    source_pairs: dict[str, tuple[str, str]] | None = None,
    old_tree: dict[str, str] | None = None,
    new_tree: dict[str, str] | None = None,
    reverse_renames: dict[str, str] | None = None,
) -> tuple[dict[str, Any], ...]:
    """Synthesize minimal reproducers and patch suggestions for verified divergences."""
    reproducers: list[dict[str, Any]] = []
    bisect_items = (history_summary or {}).get("bisect_results") or []
    origin = bisect_items[0].get("first_bad_commit") if bisect_items and isinstance(bisect_items[0], dict) else None
    dep_changes = _extract_dep_changes(dependency_report)
    meta_list = list(semantic_metadata or ())
    for idx, verdict in enumerate(semantic_verdicts, start=1):
        vdict = verdict.to_dict() if hasattr(verdict, "to_dict") else dict(verdict)
        meta = meta_list[idx - 1] if (idx - 1) < len(meta_list) and isinstance(meta_list[idx - 1], dict) else {}
        item = _build_single_reproducer(
            idx, vdict, meta, impact_analysis=impact_analysis,
            propagation_reports=propagation_reports, dep_changes=dep_changes, origin=origin,
            allow_execution=allow_execution, sandbox=sandbox, repo_root=repo_root,
            base_rev=base_rev, head_rev=head_rev, source_pairs=source_pairs,
            old_tree=old_tree, new_tree=new_tree, reverse_renames=reverse_renames,
        )
        if item is not None:
            reproducers.append(item)
    return tuple(reproducers)
