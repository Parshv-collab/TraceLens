"""Registered Python manifest extractors (pyproject.toml, requirements*.txt, setup.cfg, setup.py AST)."""

from __future__ import annotations

import ast
import configparser
import posixpath
from typing import Any, Callable

import tomllib

from tracelens.dependencies.models import (
    REQ_FILE_PATTERN,
    ManifestContext,
    ParsedSpecEntry,
    normalize_package_name,
)
from tracelens.dependencies.pep508 import (
    clean_spec_str,
    join_req_continuations,
    parse_pep508_requirement,
    strip_req_comment,
)
from tracelens.dependencies.registry import register_extractor


def _parse_poetry_section(poetry: dict[str, Any], rel_path: str, entries: list[ParsedSpecEntry], self_names: set[str]) -> None:
    p_name = poetry.get("name")
    if isinstance(p_name, str) and p_name.strip():
        self_names.add(normalize_package_name(p_name))
    p_deps = poetry.get("dependencies")
    if not isinstance(p_deps, dict):
        return
    for pkg_name, spec_val in sorted(p_deps.items()):
        if str(pkg_name).strip().lower() == "python":
            continue
        is_opt, spec_str = False, ""
        if isinstance(spec_val, str):
            spec_str = clean_spec_str(spec_val)
        elif isinstance(spec_val, dict):
            is_opt = bool(spec_val.get("optional", False))
            if "version" in spec_val:
                spec_str = clean_spec_str(str(spec_val["version"]))
            elif "git" in spec_val:
                spec_str = f"git:{spec_val['git']}"
            elif "path" in spec_val:
                spec_str = f"path:{spec_val['path']}"
        entries.append(ParsedSpecEntry(str(pkg_name).strip(), normalize_package_name(str(pkg_name)), spec_str, f"{rel_path}[poetry]", is_opt))


def _parse_pyproject_content(content: str, rel_path: str, limitations: list[str]) -> tuple[list[ParsedSpecEntry], set[str]]:
    entries: list[ParsedSpecEntry] = []
    self_names: set[str] = set()
    try:
        data = tomllib.loads(content)
    except tomllib.TOMLDecodeError as exc:
        limitations.append(f"Failed to parse {rel_path}: {exc}")
        return entries, self_names
    if not isinstance(data, dict):
        return entries, self_names
    project = data.get("project")
    if isinstance(project, dict):
        if isinstance(project.get("name"), str) and project["name"].strip():
            self_names.add(normalize_package_name(project["name"]))
        for item in project.get("dependencies") or ():
            if isinstance(item, str) and (p := parse_pep508_requirement(item, rel_path, optional_or_dev=False)):
                entries.append(p)
        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for group, items in sorted(opt_deps.items()):
                for item in items if isinstance(items, list) else ():
                    if isinstance(item, str) and (p := parse_pep508_requirement(item, f"{rel_path}[optional:{group}]", optional_or_dev=True)):
                        entries.append(p)
    tool = data.get("tool")
    if isinstance(tool, dict) and isinstance(tool.get("poetry"), dict):
        _parse_poetry_section(tool["poetry"], rel_path, entries, self_names)
    return entries, self_names


@register_extractor("pyproject", order=10)
def extract_pyproject(ctx: ManifestContext) -> None:
    """Extract dependencies from pyproject.toml."""
    if "pyproject.toml" not in ctx.root_files and "pyproject.toml" not in ctx.extra_candidates:
        return
    if (txt := ctx.read_file("pyproject.toml")) is None:
        return
    ctx.manifest_files.add("pyproject.toml")
    p_entries, p_self = _parse_pyproject_content(txt, "pyproject.toml", ctx.limitations)
    ctx.entries.extend(p_entries)
    ctx.self_names.update(p_self)


def _extract_req_include_target(line: str) -> str | None:
    if line.startswith("--requirement="):
        return line.split("=", 1)[1].strip().strip("'\"")
    if line.startswith("--requirement "):
        return line[len("--requirement ") :].strip().strip("'\"")
    if line in ("-r", "--requirement"):
        return None
    if line.startswith("-r "):
        return line[3:].strip().strip("'\"")
    if line.startswith("-r") and len(line) > 2 and not line.startswith("--"):
        return line[2:].strip().strip("'\"")
    return None


def _parse_requirements_content(
    content: str, rel_path: str, *, read_include: Callable[[str, str], tuple[str, str, str] | None],
    active_stack: set[str], parsed_files: set[str], limitations: list[str],
) -> list[ParsedSpecEntry]:
    entries: list[ParsedSpecEntry] = []
    base = posixpath.basename(rel_path.replace("\\", "/")).lower()
    is_dev = any(tok in base for tok in ("dev", "test", "lint", "doc", "ci", "typing"))
    for logical in join_req_continuations(content):
        line = strip_req_comment(logical)
        if not line:
            continue
        if (inc_target := _extract_req_include_target(line)) is not None:
            if (inc_res := read_include(rel_path, inc_target)) is None:
                continue
            inc_key, inc_rel, inc_text = inc_res
            if inc_key in active_stack:
                limitations.append(f"Cycle detected in requirements includes involving '{inc_rel}'.")
                continue
            if inc_key in parsed_files:
                continue
            parsed_files.add(inc_key)
            entries.extend(_parse_requirements_content(inc_text, inc_rel, read_include=read_include, active_stack=active_stack | {inc_key}, parsed_files=parsed_files, limitations=limitations))
            continue
        if line.startswith(("-e ", "--editable ")):
            target = line.split(None, 1)[1].strip() if " " in line else ""
            if "#egg=" in target:
                egg = target.split("#egg=", 1)[1].split("&", 1)[0].split("[", 1)[0].strip()
                if egg:
                    entries.append(ParsedSpecEntry(egg, normalize_package_name(egg), "editable", rel_path, is_dev))
            continue
        if not line.startswith("-") and (parsed := parse_pep508_requirement(line, rel_path, optional_or_dev=is_dev)):
            entries.append(parsed)
    return entries


@register_extractor("requirements", order=20)
def extract_requirements(ctx: ManifestContext) -> None:
    """Extract dependencies from requirements*.txt with recursive -r and cycle checks."""
    cands = sorted({n for n in (ctx.root_files | ctx.extra_candidates) if REQ_FILE_PATTERN.match(n)})
    if "requirements.txt" in cands:
        cands.remove("requirements.txt")
        cands.insert(0, "requirements.txt")
    parsed_reqs: set[str] = set()
    for req_rel in cands:
        req_key = ctx.resolve_req_key(req_rel)
        if req_key is None or req_key in parsed_reqs:
            continue
        txt = ctx.read_file(req_rel)
        if txt is None:
            continue
        ctx.manifest_files.add(req_rel)
        parsed_reqs.add(req_key)
        ctx.entries.extend(_parse_requirements_content(txt, req_rel, read_include=ctx.read_include, active_stack={req_key}, parsed_files=parsed_reqs, limitations=ctx.limitations))


@register_extractor("setup_cfg", order=30)
def extract_setup_cfg(ctx: ManifestContext) -> None:
    """Extract dependencies from setup.cfg using stdlib configparser."""
    if "setup.cfg" not in ctx.root_files and "setup.cfg" not in ctx.extra_candidates:
        return
    if (content := ctx.read_file("setup.cfg")) is None:
        return
    ctx.manifest_files.add("setup.cfg")
    parser = configparser.ConfigParser()
    try:
        parser.read_string(content)
    except configparser.Error as exc:
        ctx.limitations.append(f"Failed to parse setup.cfg: {exc}")
        return
    if parser.has_option("metadata", "name") and (mname := parser.get("metadata", "name").strip()):
        ctx.self_names.add(normalize_package_name(mname))
    if parser.has_option("options", "install_requires"):
        for line in parser.get("options", "install_requires").splitlines():
            if parsed := parse_pep508_requirement(line, "setup.cfg", optional_or_dev=False):
                ctx.entries.append(parsed)


def _extract_literal_str_list(node: ast.AST, env: dict[str, list[str]]) -> list[str] | None:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        out = [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        return out if len(out) == len(node.elts) else None
    if isinstance(node, ast.Name) and node.id in env:
        return list(env[node.id])
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _extract_literal_str_list(node.left, env), _extract_literal_str_list(node.right, env)
        return [*left, *right] if (left is not None and right is not None) else None
    return None


def _collect_setup_envs(tree: ast.Module) -> tuple[dict[str, str], dict[str, list[str]]]:
    str_env: dict[str, str] = {}
    list_env: dict[str, list[str]] = {}
    for st in tree.body:
        target = st.targets[0] if isinstance(st, ast.Assign) and len(st.targets) == 1 else getattr(st, "target", None)
        val = getattr(st, "value", None)
        if isinstance(target, ast.Name) and val is not None:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                str_env[target.id] = val.value
            elif (lit := _extract_literal_str_list(val, list_env)) is not None:
                list_env[target.id] = lit
    return str_env, list_env


@register_extractor("setup_py_ast", order=40)
def extract_setup_py_ast(ctx: ManifestContext) -> None:
    """Pure AST inspection of setup.py install_requires literals (NEVER exec/eval)."""
    if ("setup.py" not in ctx.root_files and "setup.py" not in ctx.extra_candidates) or (content := ctx.read_file("setup.py")) is None:
        return
    ctx.manifest_files.add("setup.py")
    try:
        tree = ast.parse(content, filename="setup.py")
    except (SyntaxError, RecursionError, ValueError) as exc:
        detail = f"{exc.msg} (line {exc.lineno})" if isinstance(exc, SyntaxError) else str(exc)
        ctx.limitations.append(f"Failed to parse setup.py: {detail}")
        return
    str_env, list_env = _collect_setup_envs(tree)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if not ((isinstance(node.func, ast.Name) and node.func.id == "setup") or (isinstance(node.func, ast.Attribute) and node.func.attr == "setup")):
            continue
        for kw in node.keywords:
            if kw.arg == "name":
                raw_n = kw.value.value if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str) else str_env.get(kw.value.id) if isinstance(kw.value, ast.Name) else None
                if raw_n:
                    ctx.self_names.add(normalize_package_name(raw_n))
            elif kw.arg == "install_requires":
                reqs = _extract_literal_str_list(kw.value, list_env)
                if reqs is None:
                    ctx.limitations.append("setup.py install_requires is not a static literal list; skipped without execution.")
                    continue
                for item in reqs:
                    if parsed := parse_pep508_requirement(item, "setup.py", optional_or_dev=False):
                        ctx.entries.append(parsed)
