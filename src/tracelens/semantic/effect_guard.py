"""Advisory static side-effect screening (non-security optimization only).

NOTE: AST screening can be bypassed by dynamic Python features and is NEVER a
security boundary. All Tier 2 arbitrary code execution MUST run inside OsSandbox.
"""

from __future__ import annotations

import ast

_DANGEROUS_MODULES: frozenset[str] = frozenset(
    {
        "socket",
        "urllib",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "subprocess",
        "shutil",
        "ctypes",
        "importlib",
        "sqlite3",
        "pty",
    }
)

_DANGEROUS_CALL_NAMES: frozenset[str] = frozenset({"eval", "exec", "__import__", "compile"})
_DANGEROUS_OS_ATTRS: frozenset[str] = frozenset(
    {"system", "popen", "remove", "unlink", "rmdir", "rename", "replace", "chmod", "chown", "fork"}
)
_DANGEROUS_METHOD_ATTRS: frozenset[str] = frozenset(
    {"write_text", "write_bytes", "unlink", "rmdir", "mkdir", "rmtree", "connect", "create_connection"}
)


def _is_write_open(node: ast.Call) -> bool:
    if not (isinstance(node.func, ast.Name) and node.func.id == "open"):
        return False
    mode_node: ast.AST | None = node.args[1] if len(node.args) >= 2 else None
    if mode_node is None:
        for kw in node.keywords:
            if kw.arg == "mode":
                mode_node = kw.value
                break
    if isinstance(mode_node, ast.Constant) and isinstance(mode_node.value, str):
        return any(ch in mode_node.value for ch in ("w", "a", "x", "+"))
    return mode_node is not None


def _check_node_sinks(node: ast.AST, sinks: list[str]) -> None:
    if isinstance(node, ast.Import):
        for alias in node.names:
            top = alias.name.split(".", 1)[0]
            if top in _DANGEROUS_MODULES:
                sinks.append(f"import:{alias.name}")
    elif isinstance(node, ast.ImportFrom) and node.module:
        top = node.module.split(".", 1)[0]
        if top in _DANGEROUS_MODULES:
            sinks.append(f"from:{node.module}")
    elif isinstance(node, ast.Call):
        if _is_write_open(node):
            sinks.append("call:open(write)")
        elif isinstance(node.func, ast.Name) and node.func.id in _DANGEROUS_CALL_NAMES:
            sinks.append(f"call:{node.func.id}")
        elif isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            if isinstance(node.func.value, ast.Name):
                base = node.func.value.id
                if base in _DANGEROUS_MODULES or (base == "os" and attr in _DANGEROUS_OS_ATTRS):
                    sinks.append(f"attr:{base}.{attr}")
            if attr in _DANGEROUS_METHOD_ATTRS:
                sinks.append(f"method:.{attr}")


def detect_external_side_effect_sinks(src: str) -> tuple[str, ...]:
    """Return sorted distinct advisory sink labels found in `src`."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return ()
    sinks: list[str] = []
    for node in ast.walk(tree):
        _check_node_sinks(node, sinks)
    return tuple(dict.fromkeys(sinks))
