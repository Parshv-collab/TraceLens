"""Per-module alias binding and call target resolution for Stage 3.1 P2 effect analysis."""

from __future__ import annotations

import ast
from dataclasses import dataclass


@dataclass(frozen=True)
class ModuleBindings:
    """Per-module alias map, local callable nodes, and module-level variables."""

    file_path: str
    mod_name: str
    tree: ast.Module | None
    aliases: dict[str, str]
    top_vars: set[str]
    local_fns: dict[str, ast.FunctionDef | ast.AsyncFunctionDef]
    star_imports: tuple[str, ...]
    parse_failed: bool = False


def dotted_name(node: ast.AST) -> str | None:
    """Return dotted attribute chain (`a.b.c`) when purely static Name/Attribute."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted_name(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def resolve_dotted(name: str, env: dict[str, str]) -> str:
    """Expand a dotted identifier using alias bindings (`_o.unlink` -> `os.unlink`)."""
    parts = name.split(".")
    for i in range(len(parts), 0, -1):
        head = ".".join(parts[:i])
        if head in env:
            tail = parts[i:]
            return ".".join([env[head], *tail]) if tail else env[head]
    return name


def bind_import_node(st: ast.Import | ast.ImportFrom, aliases: dict[str, str], stars: list[str]) -> None:
    """Record import and alias bindings from an Import/ImportFrom AST node."""
    if isinstance(st, ast.Import):
        for al in st.names:
            if al.name == "*":
                continue
            bound = al.asname or al.name.split(".", 1)[0]
            aliases[bound] = al.name if al.asname else al.name.split(".", 1)[0]
            if al.asname is None:
                aliases[al.name] = al.name
        return
    mod = st.module or ""
    for al in st.names:
        if al.name == "*":
            if mod:
                stars.append(mod)
            continue
        bound = al.asname or al.name
        aliases[bound] = f"{mod}.{al.name}" if mod else al.name


def assign_names(tgt: ast.AST) -> list[str]:
    """Extract all target variable names from nested tuple/list/starred unpacks."""
    if isinstance(tgt, ast.Name):
        return [tgt.id]
    if isinstance(tgt, (ast.Tuple, ast.List)):
        return [n for elt in tgt.elts for n in assign_names(elt)]
    if isinstance(tgt, ast.Starred):
        return assign_names(tgt.value)
    return []


def build_module_bindings(src: str, mod_name: str, file_path: str = "<snippet>") -> ModuleBindings:
    """Parse module AST and collect imports, module-level vars, and callable definitions."""
    try:
        tree = ast.parse(src, file_path)
    except (SyntaxError, RecursionError, ValueError):
        return ModuleBindings(file_path, mod_name, None, {}, set(), {}, (), parse_failed=True)
    aliases, top_vars, local_fns, stars = {}, set(), {}, []
    for st in tree.body:
        if isinstance(st, (ast.Import, ast.ImportFrom)):
            bind_import_node(st, aliases, stars)
        elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            local_fns[st.name] = st
            top_vars.add(st.name)
        elif isinstance(st, ast.ClassDef):
            top_vars.add(st.name)
            for item in st.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    local_fns[f"{st.name}.{item.name}"] = item
        elif isinstance(st, ast.Assign):
            _record_top_assign(st, aliases, top_vars)
        elif isinstance(st, ast.AnnAssign):
            top_vars.update(assign_names(st.target))
    return ModuleBindings(file_path, mod_name, tree, aliases, top_vars, local_fns, tuple(stars))


def _record_top_assign(st: ast.Assign, aliases: dict[str, str], top_vars: set[str]) -> None:
    for t in st.targets:
        top_vars.update(assign_names(t))
    if isinstance(st.value, (ast.Name, ast.Attribute)) and (rhs := dotted_name(st.value)):
        resolved = resolve_dotted(rhs, aliases)
        for n in assign_names(st.targets[0]):
            aliases[n] = resolved


def is_write_open_call(call: ast.Call, env: dict[str, str]) -> bool:
    """Check whether `open(...)` or `Path(...).open(...)` opens for write/append/create/+."""
    if isinstance(call.func, ast.Name):
        if resolve_dotted(call.func.id, env) not in ("open", "builtins.open", "io.open"):
            return False
        pos_idx = 1
    elif isinstance(call.func, ast.Attribute) and call.func.attr == "open":
        pos_idx = 0
    else:
        return False
    mode_n = call.args[pos_idx] if len(call.args) > pos_idx else next((k.value for k in call.keywords if k.arg == "mode"), None)
    if isinstance(mode_n, ast.Constant) and isinstance(mode_n.value, str):
        return any(ch in mode_n.value for ch in ("w", "a", "x", "+"))
    return mode_n is not None
