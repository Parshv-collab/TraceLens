"""Offline-safe dependency manifest parsing, usage cross-referencing, diffing, and deprecated API analysis (C4)."""

from __future__ import annotations

import ast
import configparser
from dataclasses import dataclass
import importlib.metadata as importlib_metadata
import os
import pathlib
import posixpath
import re
import subprocess
import sys
import tomllib
from typing import Any

from tracelens.contracts import (
    SCHEMA_VERSION,
    DependencyReport,
    DependencyRiskFinding,
    DependencySpec,
)
from tracelens.security import (
    RedactionPolicy,
    safe_resolve_under,
    validate_git_ref,
    validate_rel_path,
)
from tracelens.source.discovery import iter_project_python_files
from tracelens.source.git_scope import get_file_at_revision
from tracelens.source.graph import ProjectGraph, build_project_graph

# Common Python ecosystem import-name -> distribution-name aliases (PEP 503 normalized).
# Supplements importlib.metadata.packages_distributions() so offline inspection works even
# when a project's third-party dependencies are not installed in the current environment.
_COMMON_IMPORT_TO_DISTS: dict[str, tuple[str, ...]] = {
    "aiohttp": ("aiohttp",),
    "attr": ("attrs",),
    "attrs": ("attrs",),
    "bs4": ("beautifulsoup4",),
    "celery": ("celery",),
    "click": ("click",),
    "crypto": ("pycryptodome", "pycryptodomex"),
    "cryptodome": ("pycryptodomex",),
    "cv2": ("opencv-python", "opencv-python-headless", "opencv-contrib-python"),
    "dateutil": ("python-dateutil",),
    "decouple": ("python-decouple",),
    "django": ("django",),
    "docx": ("python-docx",),
    "dotenv": ("python-dotenv",),
    "fastapi": ("fastapi",),
    "fitz": ("pymupdf",),
    "flask": ("flask",),
    "fpdf": ("fpdf2",),
    "gi": ("pygobject",),
    "git": ("gitpython",),
    "google": (
        "google-api-python-client",
        "google-auth",
        "google-cloud-storage",
        "protobuf",
    ),
    "httpx": ("httpx",),
    "hypothesis": ("hypothesis",),
    "itsdangerous": ("itsdangerous",),
    "jinja2": ("jinja2",),
    "jose": ("python-jose",),
    "jwt": ("pyjwt",),
    "lxml": ("lxml",),
    "magic": ("python-magic",),
    "markupsafe": ("markupsafe",),
    "multipart": ("python-multipart",),
    "nacl": ("pynacl",),
    "numpy": ("numpy",),
    "openpyxl": ("openpyxl",),
    "openssl": ("pyopenssl",),
    "packaging": ("packaging",),
    "pandas": ("pandas",),
    "pil": ("pillow",),
    "pkg_resources": ("setuptools",),
    "pptx": ("python-pptx",),
    "pydantic": ("pydantic",),
    "pydantic_settings": ("pydantic-settings",),
    "pytest": ("pytest",),
    "redis": ("redis",),
    "requests": ("requests",),
    "rich": ("rich",),
    "ruamel": ("ruamel-yaml",),
    "scipy": ("scipy",),
    "serial": ("pyserial",),
    "setuptools": ("setuptools",),
    "sklearn": ("scikit-learn",),
    "socks": ("pysocks",),
    "sqlalchemy": ("sqlalchemy",),
    "starlette": ("starlette",),
    "tomli": ("tomli",),
    "torch": ("torch",),
    "typer": ("typer",),
    "typing_extensions": ("typing-extensions",),
    "urllib3": ("urllib3",),
    "usb": ("pyusb",),
    "werkzeug": ("werkzeug",),
    "wx": ("wxpython",),
    "xlrd": ("xlrd",),
    "yaml": ("pyyaml",),
    "z3": ("z3-solver",),
}

_OPTIONAL_NON_RUNTIME_GROUPS: frozenset[str] = frozenset(
    {
        "dev",
        "test",
        "tests",
        "testing",
        "lint",
        "typing",
        "typecheck",
        "docs",
        "doc",
        "ci",
        "style",
        "format",
    }
)

_COLLECTIONS_DEPRECATED_ABCS: frozenset[str] = frozenset(
    {
        "AsyncGenerator",
        "AsyncIterable",
        "AsyncIterator",
        "Awaitable",
        "Buffer",
        "ByteString",
        "Callable",
        "Collection",
        "Container",
        "Coroutine",
        "Generator",
        "Hashable",
        "ItemsView",
        "Iterable",
        "Iterator",
        "KeysView",
        "Mapping",
        "MappingView",
        "MutableMapping",
        "MutableSequence",
        "MutableSet",
        "Reversible",
        "Sequence",
        "Set",
        "Sized",
        "ValuesView",
    }
)

_STDLIB_MODULES: frozenset[str] = frozenset(
    getattr(sys, "stdlib_module_names", frozenset())
) | {"__future__", "builtins"}

_PEP508_RE = re.compile(
    r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?|[A-Za-z0-9])\s*(?:\[([^\]]*)\])?\s*(.*)$"
)
_SPEC_CLAUSE_RE = re.compile(
    r"(===|==|~=|>=|<=|!=|>|<|\^|~)\s*([0-9]+(?:\.[0-9]+)*(?:[A-Za-z0-9.*_-]*)?)"
)
_REQ_FILE_PATTERN = re.compile(r"^requirements.*\.txt$", re.IGNORECASE)


def normalize_package_name(name: str) -> str:
    """Apply PEP 503 package name normalization."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


@dataclass(frozen=True)
class _ParsedSpecEntry:
    name: str
    norm_name: str
    spec: str
    source: str
    optional_or_dev: bool = False


@dataclass(frozen=True)
class _ImportOccurrence:
    top_module: str
    full_module: str
    file: str
    lineno: int
    symbol: str


@dataclass(frozen=True)
class _DeprecatedApiHit:
    package: str
    api: str
    severity: str
    summary: str
    file: str
    lineno: int
    symbol: str


def _is_git_repo(repo_real: str) -> bool:
    try:
        proc = subprocess.run(
            ["git", "-C", repo_real, "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            timeout=5,
            shell=False,
            check=False,
        )
        return proc.returncode == 0 and proc.stdout.strip() == "true"
    except (OSError, subprocess.SubprocessError):
        return False


def _git_rev_exists(repo_real: str, rev: str) -> bool:
    try:
        proc = subprocess.run(
            ["git", "-C", repo_real, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"],
            capture_output=True,
            text=True,
            timeout=5,
            shell=False,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _git_list_root_files(repo_real: str, rev: str) -> list[str]:
    try:
        proc = subprocess.run(
            ["git", "-C", repo_real, "ls-tree", "--name-only", rev, "--"],
            capture_output=True,
            text=True,
            timeout=5,
            shell=False,
            check=False,
        )
        if proc.returncode != 0:
            return []
        return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    except (OSError, subprocess.SubprocessError):
        return []


def _strip_req_comment(line: str) -> str:
    """Strip full-line or inline # comments while preserving URL #egg= fragments."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return ""
    if "://" in stripped or " @ " in stripped:
        return re.sub(r"\s+#.*$", "", stripped).strip()
    return re.sub(r"(?:^|\s+)#.*$", "", stripped).strip()


def _join_req_continuations(content: str) -> list[str]:
    """Join backslash-continued lines in requirements.txt content."""
    logical_lines: list[str] = []
    buf: list[str] = []
    for raw in content.splitlines():
        line = raw.rstrip("\r\n")
        if line.endswith("\\") and not line.endswith("\\\\"):
            buf.append(line[:-1].rstrip())
            continue
        if buf:
            buf.append(line.lstrip())
            logical_lines.append(" ".join(part for part in buf if part))
            buf.clear()
        else:
            logical_lines.append(line)
    if buf:
        logical_lines.append(" ".join(part for part in buf if part))
    return logical_lines


def _clean_spec_str(raw_spec: str) -> str:
    s = raw_spec.strip()
    if s.startswith("(") and s.endswith(")"):
        s = s[1:-1].strip()
    if not s:
        return ""
    if s.startswith("@"):
        return re.sub(r"\s+", " ", s)
    parts = [re.sub(r"\s+", "", p.strip()) for p in s.split(",") if p.strip()]
    return ",".join(parts)


def _parse_pep508_requirement(
    raw: str,
    source: str,
    *,
    optional_or_dev: bool = False,
) -> _ParsedSpecEntry | None:
    """Parse a single PEP 508 requirement line (without network calls)."""
    cleaned = _strip_req_comment(raw)
    if not cleaned:
        return None
    # Strip environment markers `; ...`
    no_marker = cleaned.split(";", 1)[0].strip()
    if not no_marker:
        return None

    # Handle VCS/URL with #egg=<name>
    if "://" in no_marker and "#egg=" in no_marker and not _PEP508_RE.match(no_marker.split("://", 1)[0]):
        egg_part = no_marker.split("#egg=", 1)[1].split("&", 1)[0].strip()
        if egg_part:
            name_only = egg_part.split("[", 1)[0].strip()
            return _ParsedSpecEntry(
                name=name_only,
                norm_name=normalize_package_name(name_only),
                spec=no_marker,
                source=source,
                optional_or_dev=optional_or_dev,
            )
        return None

    match = _PEP508_RE.match(no_marker)
    if not match:
        return None
    name = match.group(1).strip()
    rest = _clean_spec_str(match.group(3) or "")
    return _ParsedSpecEntry(
        name=name,
        norm_name=normalize_package_name(name),
        spec=rest,
        source=source,
        optional_or_dev=optional_or_dev,
    )


def _is_dev_req_filename(rel_path: str) -> bool:
    base = posixpath.basename(rel_path.replace("\\", "/")).lower()
    return any(tok in base for tok in ("dev", "test", "lint", "doc", "ci", "typing"))


def _parse_requirements_content(
    content: str,
    rel_path: str,
    *,
    read_include: Any,
    active_stack: set[str],
    parsed_files: set[str],
    limitations: list[str],
) -> list[_ParsedSpecEntry]:
    """Parse requirements.txt content with recursive -r / --requirement and cycle detection."""
    entries: list[_ParsedSpecEntry] = []
    is_dev = _is_dev_req_filename(rel_path)

    for logical in _join_req_continuations(content):
        line = _strip_req_comment(logical)
        if not line:
            continue

        # Recursive -r / --requirement handling
        inc_target: str | None = None
        if line.startswith("--requirement="):
            inc_target = line.split("=", 1)[1].strip().strip("'\"")
        elif line.startswith("--requirement "):
            inc_target = line[len("--requirement ") :].strip().strip("'\"")
        elif line == "-r" or line == "--requirement":
            continue
        elif line.startswith("-r "):
            inc_target = line[3:].strip().strip("'\"")
        elif line.startswith("-r") and len(line) > 2 and not line.startswith("--"):
            inc_target = line[2:].strip().strip("'\"")

        if inc_target is not None:
            inc_result = read_include(rel_path, inc_target)
            if inc_result is None:
                continue
            inc_key, inc_rel, inc_text = inc_result
            if inc_key in active_stack:
                limitations.append(f"Cycle detected in requirements includes involving '{inc_rel}'.")
                continue
            if inc_key in parsed_files:
                continue
            parsed_files.add(inc_key)
            entries.extend(
                _parse_requirements_content(
                    inc_text,
                    inc_rel,
                    read_include=read_include,
                    active_stack=active_stack | {inc_key},
                    parsed_files=parsed_files,
                    limitations=limitations,
                )
            )
            continue

        # Editable installs
        if line.startswith("-e ") or line.startswith("--editable "):
            target = line.split(None, 1)[1].strip() if " " in line else ""
            if "#egg=" in target:
                egg_name = target.split("#egg=", 1)[1].split("&", 1)[0].split("[", 1)[0].strip()
                if egg_name:
                    entries.append(
                        _ParsedSpecEntry(
                            name=egg_name,
                            norm_name=normalize_package_name(egg_name),
                            spec="editable",
                            source=rel_path,
                            optional_or_dev=is_dev,
                        )
                    )
            continue

        # Other pip option flags (-c, -i, --extra-index-url, --hash, etc.)
        if line.startswith("-"):
            continue

        parsed = _parse_pep508_requirement(line, rel_path, optional_or_dev=is_dev)
        if parsed is not None:
            entries.append(parsed)

    return entries


def _parse_pyproject_content(
    content: str,
    rel_path: str,
    limitations: list[str],
) -> tuple[list[_ParsedSpecEntry], set[str]]:
    """Parse pyproject.toml using stdlib tomllib."""
    entries: list[_ParsedSpecEntry] = []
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
        proj_name = project.get("name")
        if isinstance(proj_name, str) and proj_name.strip():
            self_names.add(normalize_package_name(proj_name))
        deps = project.get("dependencies")
        if isinstance(deps, list):
            for item in deps:
                if isinstance(item, str):
                    parsed = _parse_pep508_requirement(item, rel_path, optional_or_dev=False)
                    if parsed is not None:
                        entries.append(parsed)
        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for group, items in sorted(opt_deps.items()):
                if not isinstance(items, list):
                    continue
                for item in items:
                    if isinstance(item, str):
                        parsed = _parse_pep508_requirement(
                            item,
                            f"{rel_path}[optional:{group}]",
                            optional_or_dev=True,
                        )
                        if parsed is not None:
                            entries.append(parsed)

    tool = data.get("tool")
    if isinstance(tool, dict):
        poetry = tool.get("poetry")
        if isinstance(poetry, dict):
            p_name = poetry.get("name")
            if isinstance(p_name, str) and p_name.strip():
                self_names.add(normalize_package_name(p_name))
            p_deps = poetry.get("dependencies")
            if isinstance(p_deps, dict):
                for pkg_name, spec_val in sorted(p_deps.items()):
                    if str(pkg_name).strip().lower() == "python":
                        continue
                    is_opt = False
                    spec_str = ""
                    if isinstance(spec_val, str):
                        spec_str = _clean_spec_str(spec_val)
                    elif isinstance(spec_val, dict):
                        is_opt = bool(spec_val.get("optional", False))
                        if "version" in spec_val:
                            spec_str = _clean_spec_str(str(spec_val["version"]))
                        elif "git" in spec_val:
                            spec_str = f"git:{spec_val['git']}"
                        elif "path" in spec_val:
                            spec_str = f"path:{spec_val['path']}"
                    entries.append(
                        _ParsedSpecEntry(
                            name=str(pkg_name).strip(),
                            norm_name=normalize_package_name(str(pkg_name)),
                            spec=spec_str,
                            source=f"{rel_path}[poetry]",
                            optional_or_dev=is_opt,
                        )
                    )

    return entries, self_names


def _parse_setup_cfg_content(
    content: str,
    rel_path: str,
    limitations: list[str],
) -> tuple[list[_ParsedSpecEntry], set[str]]:
    """Parse setup.cfg options.install_requires using stdlib configparser."""
    entries: list[_ParsedSpecEntry] = []
    self_names: set[str] = set()
    parser = configparser.ConfigParser()
    try:
        parser.read_string(content)
    except configparser.Error as exc:
        limitations.append(f"Failed to parse {rel_path}: {exc}")
        return entries, self_names

    if parser.has_option("metadata", "name"):
        mname = parser.get("metadata", "name").strip()
        if mname:
            self_names.add(normalize_package_name(mname))

    if parser.has_option("options", "install_requires"):
        raw_reqs = parser.get("options", "install_requires")
        for line in raw_reqs.splitlines():
            parsed = _parse_pep508_requirement(line, rel_path, optional_or_dev=False)
            if parsed is not None:
                entries.append(parsed)

    return entries, self_names


def _extract_literal_str_list(
    node: ast.AST,
    env: dict[str, list[str]],
) -> list[str] | None:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        out: list[str] = []
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                out.append(elt.value)
            else:
                return None
        return out
    if isinstance(node, ast.Name) and node.id in env:
        return list(env[node.id])
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _extract_literal_str_list(node.left, env)
        right = _extract_literal_str_list(node.right, env)
        if left is not None and right is not None:
            return [*left, *right]
    return None


def _parse_setup_py_ast(
    content: str,
    rel_path: str,
    limitations: list[str],
) -> tuple[list[_ParsedSpecEntry], set[str]]:
    """Pure AST inspection of setup.py install_requires list literals (NEVER exec/eval)."""
    entries: list[_ParsedSpecEntry] = []
    self_names: set[str] = set()
    try:
        tree = ast.parse(content, filename=rel_path)
    except SyntaxError as exc:
        limitations.append(f"Failed to parse {rel_path}: {exc.msg} (line {exc.lineno})")
        return entries, self_names

    str_env: dict[str, str] = {}
    list_env: dict[str, list[str]] = {}
    for st in tree.body:
        if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
            tname = st.targets[0].id
            if isinstance(st.value, ast.Constant) and isinstance(st.value.value, str):
                str_env[tname] = st.value.value
            else:
                lit_list = _extract_literal_str_list(st.value, list_env)
                if lit_list is not None:
                    list_env[tname] = lit_list
        elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is not None:
            tname = st.target.id
            if isinstance(st.value, ast.Constant) and isinstance(st.value.value, str):
                str_env[tname] = st.value.value
            else:
                lit_list = _extract_literal_str_list(st.value, list_env)
                if lit_list is not None:
                    list_env[tname] = lit_list

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        is_setup_call = (
            (isinstance(node.func, ast.Name) and node.func.id == "setup")
            or (isinstance(node.func, ast.Attribute) and node.func.attr == "setup")
        )
        if not is_setup_call:
            continue
        for kw in node.keywords:
            if kw.arg == "name":
                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    self_names.add(normalize_package_name(kw.value.value))
                elif isinstance(kw.value, ast.Name) and kw.value.id in str_env:
                    self_names.add(normalize_package_name(str_env[kw.value.id]))
            elif kw.arg == "install_requires":
                reqs = _extract_literal_str_list(kw.value, list_env)
                if reqs is None:
                    limitations.append(
                        f"{rel_path} install_requires is not a static literal list; skipped without execution."
                    )
                    continue
                for item in reqs:
                    parsed = _parse_pep508_requirement(item, rel_path, optional_or_dev=False)
                    if parsed is not None:
                        entries.append(parsed)

    return entries, self_names


def _collect_manifests_from_fs(
    project_real: str,
    limitations: list[str],
) -> tuple[list[_ParsedSpecEntry], set[str], set[str]]:
    """Collect and parse manifests from the working directory safely."""
    entries: list[_ParsedSpecEntry] = []
    self_names: set[str] = set()
    manifest_files: set[str] = set()

    def _safe_read_rel(rel: str) -> str | None:
        try:
            abs_p = safe_resolve_under(project_real, rel)
        except ValueError as exc:
            limitations.append(f"Skipped unsafe manifest path '{rel}': {exc}")
            return None
        if not os.path.isfile(abs_p):
            return None
        try:
            return pathlib.Path(abs_p).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            limitations.append(f"Failed to read '{rel}': {exc}")
            return None

    # 1. pyproject.toml
    if (pyproject_txt := _safe_read_rel("pyproject.toml")) is not None:
        manifest_files.add("pyproject.toml")
        p_entries, p_self = _parse_pyproject_content(pyproject_txt, "pyproject.toml", limitations)
        entries.extend(p_entries)
        self_names.update(p_self)

    # 2. requirements*.txt (sorted deterministically; requirements.txt first if present)
    try:
        root_names = sorted(os.listdir(project_real))
    except OSError:
        root_names = []
    req_candidates = [n for n in root_names if _REQ_FILE_PATTERN.match(n)]
    if "requirements.txt" in req_candidates:
        req_candidates.remove("requirements.txt")
        req_candidates.insert(0, "requirements.txt")

    def _read_req_include(parent_rel: str, inc_target: str) -> tuple[str, str, str] | None:
        if "\x00" in inc_target or not inc_target:
            limitations.append(f"Skipped invalid requirement include '{inc_target}' in '{parent_rel}'.")
            return None
        parent_dir = os.path.dirname(os.path.join(project_real, parent_rel))
        candidate = inc_target if os.path.isabs(inc_target) else os.path.join(parent_dir, inc_target)
        try:
            resolved_abs = safe_resolve_under(project_real, candidate)
        except ValueError:
            limitations.append(
                f"Blocked requirement include '{inc_target}' in '{parent_rel}' escaping project root."
            )
            return None
        if not os.path.isfile(resolved_abs):
            limitations.append(f"Requirement include '{inc_target}' referenced from '{parent_rel}' not found.")
            return None
        rel_disp = os.path.relpath(resolved_abs, project_real).replace(os.sep, "/")
        try:
            text = pathlib.Path(resolved_abs).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            limitations.append(f"Failed to read requirement include '{rel_disp}': {exc}")
            return None
        return resolved_abs, rel_disp, text

    parsed_reqs: set[str] = set()
    for req_name in req_candidates:
        try:
            req_abs = safe_resolve_under(project_real, req_name)
        except ValueError as exc:
            limitations.append(f"Skipped unsafe requirement file '{req_name}': {exc}")
            continue
        if not os.path.isfile(req_abs):
            continue
        manifest_files.add(req_name)
        if req_abs in parsed_reqs:
            continue
        parsed_reqs.add(req_abs)
        req_txt = _safe_read_rel(req_name)
        if req_txt is not None:
            entries.extend(
                _parse_requirements_content(
                    req_txt,
                    req_name,
                    read_include=_read_req_include,
                    active_stack={req_abs},
                    parsed_files=parsed_reqs,
                    limitations=limitations,
                )
            )

    # 3. setup.cfg
    if (cfg_txt := _safe_read_rel("setup.cfg")) is not None:
        manifest_files.add("setup.cfg")
        c_entries, c_self = _parse_setup_cfg_content(cfg_txt, "setup.cfg", limitations)
        entries.extend(c_entries)
        self_names.update(c_self)

    # 4. setup.py (AST only)
    if (setup_txt := _safe_read_rel("setup.py")) is not None:
        manifest_files.add("setup.py")
        s_entries, s_self = _parse_setup_py_ast(setup_txt, "setup.py", limitations)
        entries.extend(s_entries)
        self_names.update(s_self)

    return entries, self_names, manifest_files


def _collect_manifests_at_revision(
    repo_real: str,
    rev: str,
    extra_candidates: set[str],
    limitations: list[str],
) -> tuple[list[_ParsedSpecEntry], set[str]]:
    """Collect and parse manifests at a git revision via get_file_at_revision()."""
    entries: list[_ParsedSpecEntry] = []
    self_names: set[str] = set()

    root_files = set(_git_list_root_files(repo_real, rev))
    req_candidates = sorted(
        {
            name
            for name in (root_files | extra_candidates)
            if _REQ_FILE_PATTERN.match(name)
        }
    )
    if "requirements.txt" in req_candidates:
        req_candidates.remove("requirements.txt")
        req_candidates.insert(0, "requirements.txt")

    if "pyproject.toml" in root_files or "pyproject.toml" in extra_candidates:
        if (txt := get_file_at_revision(repo_real, rev, "pyproject.toml")) is not None:
            p_entries, p_self = _parse_pyproject_content(txt, "pyproject.toml", limitations)
            entries.extend(p_entries)
            self_names.update(p_self)

    def _read_git_include(parent_rel: str, inc_target: str) -> tuple[str, str, str] | None:
        if not inc_target or "\x00" in inc_target:
            return None
        parent_dir = posixpath.dirname(parent_rel.replace("\\", "/"))
        joined = posixpath.normpath(posixpath.join(parent_dir, inc_target.replace("\\", "/")))
        try:
            clean_rel = validate_rel_path(joined)
        except ValueError:
            limitations.append(
                f"Blocked requirement include '{inc_target}' in '{parent_rel}' at {rev} escaping repo root."
            )
            return None
        text = get_file_at_revision(repo_real, rev, clean_rel)
        if text is None:
            return None
        return clean_rel, clean_rel, text

    parsed_reqs: set[str] = set()
    for req_rel in req_candidates:
        if req_rel in parsed_reqs:
            continue
        txt = get_file_at_revision(repo_real, rev, req_rel)
        if txt is None:
            continue
        parsed_reqs.add(req_rel)
        entries.extend(
            _parse_requirements_content(
                txt,
                req_rel,
                read_include=_read_git_include,
                active_stack={req_rel},
                parsed_files=parsed_reqs,
                limitations=limitations,
            )
        )

    if "setup.cfg" in root_files or "setup.cfg" in extra_candidates:
        if (txt := get_file_at_revision(repo_real, rev, "setup.cfg")) is not None:
            c_entries, c_self = _parse_setup_cfg_content(txt, "setup.cfg", limitations)
            entries.extend(c_entries)
            self_names.update(c_self)

    if "setup.py" in root_files or "setup.py" in extra_candidates:
        if (txt := get_file_at_revision(repo_real, rev, "setup.py")) is not None:
            s_entries, s_self = _parse_setup_py_ast(txt, "setup.py", limitations)
            entries.extend(s_entries)
            self_names.update(s_self)

    return entries, self_names


def _query_local_environment() -> tuple[dict[str, str], dict[str, set[str]]]:
    """Query local installed distributions offline via importlib.metadata."""
    installed_versions: dict[str, str] = {}
    import_to_dists: dict[str, set[str]] = {}

    for imp_name, dists in _COMMON_IMPORT_TO_DISTS.items():
        norm_set = {normalize_package_name(d) for d in dists}
        import_to_dists.setdefault(imp_name.lower(), set()).update(norm_set)
        import_to_dists.setdefault(normalize_package_name(imp_name), set()).update(norm_set)

    try:
        for dist in importlib_metadata.distributions():
            meta = dist.metadata
            raw_name = meta.get("Name") if meta is not None else None
            if raw_name:
                norm = normalize_package_name(str(raw_name))
                if dist.version:
                    installed_versions.setdefault(norm, str(dist.version))
    except Exception:
        pass

    try:
        pkg_dists = importlib_metadata.packages_distributions()
        for top_pkg, dist_names in pkg_dists.items():
            norm_dists = {normalize_package_name(d) for d in dist_names if d}
            if norm_dists:
                import_to_dists.setdefault(top_pkg.lower(), set()).update(norm_dists)
                import_to_dists.setdefault(normalize_package_name(top_pkg), set()).update(norm_dists)
    except Exception:
        pass

    return installed_versions, import_to_dists


def _file_to_mod_prefix(rel_path: str) -> str:
    norm = rel_path.replace("\\", "/").lstrip("./")
    if norm.startswith("src/"):
        norm = norm[4:]
    if norm.endswith("/__init__.py"):
        return norm[: -len("/__init__.py")].replace("/", ".")
    if norm == "__init__.py":
        return "__init__"
    if norm.endswith(".py"):
        norm = norm[:-3]
    return norm.replace("/", ".")


def _resolve_import_candidates(
    imp_top: str,
    import_to_dists: dict[str, set[str]],
) -> set[str]:
    norm = normalize_package_name(imp_top)
    cands = {norm}
    cands.update(import_to_dists.get(imp_top.lower(), set()))
    cands.update(import_to_dists.get(norm, set()))
    return cands


def _inspect_source_ast_and_graph(
    project_real: str,
    src_rel: str,
    graph: ProjectGraph,
    internal_tops: set[str],
    limitations: list[str],
) -> tuple[list[_ImportOccurrence], list[_DeprecatedApiHit]]:
    """Inspect external imports (ProjectGraph + AST) and deprecated API usage."""
    occurrences: list[_ImportOccurrence] = []
    deprecated_hits: list[_DeprecatedApiHit] = []
    seen_occ: set[tuple[str, str, int, str]] = set()
    seen_dep: set[tuple[str, str, str, int]] = set()

    def _in_src_scope(rel_path: str) -> bool:
        if src_rel == ".":
            return True
        norm = rel_path.replace("\\", "/").lstrip("./")
        return norm == src_rel or norm.startswith(src_rel + "/")

    # 1. Extract external:<pkg> references & calls already resolved in ProjectGraph
    for sym_q, sym_info in sorted(graph.symbols.items()):
        if not _in_src_scope(sym_info.file):
            continue
        for ext in (*sym_info.calls, *sym_info.refs):
            if not isinstance(ext, str) or not ext.startswith("external:"):
                continue
            target = ext[len("external:") :]
            top_mod = target.split(".", 1)[0]
            if not top_mod or top_mod in _STDLIB_MODULES or top_mod in internal_tops:
                continue
            key = (top_mod, sym_info.file, sym_info.lineno, sym_q)
            if key not in seen_occ:
                seen_occ.add(key)
                occurrences.append(
                    _ImportOccurrence(
                        top_module=top_mod,
                        full_module=target,
                        file=sym_info.file,
                        lineno=sym_info.lineno,
                        symbol=sym_q,
                    )
                )

    # 2. Walk Python AST directly for all Import / ImportFrom (including bare imports) and deprecated APIs
    _, py_files = iter_project_python_files(project_real)
    for rel_path, full_path in py_files:
        if not _in_src_scope(rel_path):
            continue
        try:
            source_text = pathlib.Path(full_path).read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(source_text, filename=rel_path)
        except SyntaxError as exc:
            limitations.append(f"SyntaxError in {rel_path}: {exc.msg} (line {exc.lineno})")
            continue
        except OSError:
            continue

        mod_prefix = _file_to_mod_prefix(rel_path)
        # Track local import aliases per file (and nested scopes) for deprecated API detection
        col_mod_aliases: set[str] = set()
        col_abc_aliases: set[str] = set()
        asyncio_mod_aliases: set[str] = set()
        asyncio_coro_aliases: set[str] = set()
        yaml_mod_aliases: set[str] = set()
        yaml_load_aliases: set[str] = set()

        def _add_dep_hit(pkg: str, api: str, severity: str, summary: str, lineno: int, sym: str) -> None:
            dkey = (pkg, api, rel_path, lineno)
            if dkey in seen_dep:
                return
            seen_dep.add(dkey)
            deprecated_hits.append(
                _DeprecatedApiHit(
                    package=pkg,
                    api=api,
                    severity=severity,
                    summary=summary,
                    file=rel_path,
                    lineno=lineno,
                    symbol=sym,
                )
            )

        def _walk_scope(stmts: list[ast.stmt], scope_sym: str) -> None:
            for st in stmts:
                if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    node_sym = (
                        f"{scope_sym}.{st.name}"
                        if ":" in scope_sym
                        else f"{mod_prefix}:{st.name}"
                    )
                else:
                    node_sym = scope_sym
                for node in _iter_shallow_nodes(st):
                    ln = getattr(node, "lineno", 1)
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            if alias.name == "*":
                                continue
                            top = alias.name.split(".", 1)[0]
                            bound = alias.asname or top
                            if top == "collections" and alias.name == "collections":
                                col_mod_aliases.add(bound)
                            elif top == "asyncio" and alias.name == "asyncio":
                                asyncio_mod_aliases.add(bound)
                            elif top == "yaml" and alias.name == "yaml":
                                yaml_mod_aliases.add(bound)

                            if top == "imp":
                                _add_dep_hit(
                                    "imp",
                                    "imp",
                                    "high",
                                    f"Deprecated/removed stdlib module 'imp' imported in {rel_path}:{ln}.",
                                    ln,
                                    node_sym,
                                )
                            elif top == "distutils":
                                _add_dep_hit(
                                    "distutils",
                                    "distutils",
                                    "high",
                                    f"Deprecated/removed module 'distutils' imported in {rel_path}:{ln}.",
                                    ln,
                                    node_sym,
                                )
                            elif top == "cgi":
                                _add_dep_hit(
                                    "cgi",
                                    "cgi",
                                    "high",
                                    f"Deprecated/removed stdlib module 'cgi' imported in {rel_path}:{ln}.",
                                    ln,
                                    node_sym,
                                )
                            elif top == "pkg_resources":
                                _add_dep_hit(
                                    "pkg_resources",
                                    "pkg_resources",
                                    "medium",
                                    f"Deprecated 'pkg_resources' imported in {rel_path}:{ln}; prefer importlib.metadata.",
                                    ln,
                                    node_sym,
                                )

                            if top not in _STDLIB_MODULES and top not in internal_tops:
                                okey = (top, rel_path, ln, node_sym)
                                if okey not in seen_occ:
                                    seen_occ.add(okey)
                                    occurrences.append(
                                        _ImportOccurrence(
                                            top_module=top,
                                            full_module=alias.name,
                                            file=rel_path,
                                            lineno=ln,
                                            symbol=node_sym,
                                        )
                                    )

                    elif isinstance(node, ast.ImportFrom):
                        if node.level > 0 or not node.module:
                            continue
                        top = node.module.split(".", 1)[0]
                        if node.module == "collections":
                            for alias in node.names:
                                if alias.name in _COLLECTIONS_DEPRECATED_ABCS:
                                    col_abc_aliases.add(alias.asname or alias.name)
                                    _add_dep_hit(
                                        "collections",
                                        f"collections.{alias.name}",
                                        "high",
                                        f"Deprecated collections.{alias.name} imported in {rel_path}:{ln}; use collections.abc.{alias.name}.",
                                        ln,
                                        node_sym,
                                    )
                        elif node.module == "asyncio":
                            for alias in node.names:
                                if alias.name == "coroutine":
                                    asyncio_coro_aliases.add(alias.asname or alias.name)
                                    _add_dep_hit(
                                        "asyncio",
                                        "asyncio.coroutine",
                                        "high",
                                        f"Deprecated/removed asyncio.coroutine imported in {rel_path}:{ln}; use 'async def'.",
                                        ln,
                                        node_sym,
                                    )
                        elif top == "imp":
                            _add_dep_hit(
                                "imp",
                                f"imp.{node.module}",
                                "high",
                                f"Deprecated/removed stdlib module 'imp' imported in {rel_path}:{ln}.",
                                ln,
                                node_sym,
                            )
                        elif top == "distutils":
                            _add_dep_hit(
                                "distutils",
                                node.module,
                                "high",
                                f"Deprecated/removed module 'distutils' ({node.module}) imported in {rel_path}:{ln}.",
                                ln,
                                node_sym,
                            )
                        elif top == "cgi":
                            _add_dep_hit(
                                "cgi",
                                node.module,
                                "high",
                                f"Deprecated/removed stdlib module 'cgi' imported in {rel_path}:{ln}.",
                                ln,
                                node_sym,
                            )
                        elif top == "pkg_resources":
                            _add_dep_hit(
                                "pkg_resources",
                                node.module,
                                "medium",
                                f"Deprecated 'pkg_resources' imported in {rel_path}:{ln}; prefer importlib.metadata.",
                                ln,
                                node_sym,
                            )
                        elif node.module == "yaml":
                            for alias in node.names:
                                if alias.name == "load":
                                    yaml_load_aliases.add(alias.asname or alias.name)

                        if top not in _STDLIB_MODULES and top not in internal_tops:
                            okey = (top, rel_path, ln, node_sym)
                            if okey not in seen_occ:
                                seen_occ.add(okey)
                                occurrences.append(
                                    _ImportOccurrence(
                                        top_module=top,
                                        full_module=node.module,
                                        file=rel_path,
                                        lineno=ln,
                                        symbol=node_sym,
                                    )
                                )

                    elif isinstance(node, ast.Attribute):
                        if (
                            isinstance(node.value, ast.Name)
                            and node.value.id in col_mod_aliases
                            and node.attr in _COLLECTIONS_DEPRECATED_ABCS
                        ):
                            _add_dep_hit(
                                "collections",
                                f"collections.{node.attr}",
                                "high",
                                f"Deprecated collections.{node.attr} accessed in {rel_path}:{ln}; use collections.abc.{node.attr}.",
                                ln,
                                node_sym,
                            )
                        elif (
                            isinstance(node.value, ast.Name)
                            and node.value.id in asyncio_mod_aliases
                            and node.attr == "coroutine"
                        ):
                            _add_dep_hit(
                                "asyncio",
                                "asyncio.coroutine",
                                "high",
                                f"Deprecated/removed asyncio.coroutine used in {rel_path}:{ln}; use 'async def'.",
                                ln,
                                node_sym,
                            )

                    elif isinstance(node, ast.Call):
                        # Detect yaml.load(...) or load(...) without Loader
                        is_yaml_load = False
                        if (
                            isinstance(node.func, ast.Attribute)
                            and node.func.attr == "load"
                            and isinstance(node.func.value, ast.Name)
                            and node.func.value.id in yaml_mod_aliases
                        ):
                            is_yaml_load = True
                        elif isinstance(node.func, ast.Name) and node.func.id in yaml_load_aliases:
                            is_yaml_load = True

                        if is_yaml_load:
                            has_loader_kw = any(kw.arg == "Loader" for kw in node.keywords)
                            has_kw_splat = any(kw.arg is None for kw in node.keywords)
                            has_loader_pos = len(node.args) >= 2
                            if not has_loader_kw and not has_loader_pos and not has_kw_splat:
                                _add_dep_hit(
                                    "pyyaml",
                                    "yaml.load",
                                    "high",
                                    f"Unsafe/deprecated yaml.load() call without Loader in {rel_path}:{ln}; use yaml.safe_load() or pass Loader=.",
                                    ln,
                                    node_sym,
                                )

                # Recurse into nested functions/classes with proper qualified symbol name
                if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for dec in st.decorator_list:
                        if isinstance(dec, ast.Name) and dec.id in asyncio_coro_aliases:
                            _add_dep_hit(
                                "asyncio",
                                "asyncio.coroutine",
                                "high",
                                f"Deprecated/removed @asyncio.coroutine decorator in {rel_path}:{dec.lineno}; use 'async def'.",
                                dec.lineno,
                                node_sym,
                            )
                    _walk_scope(st.body, node_sym)
                elif isinstance(st, ast.ClassDef):
                    _walk_scope(st.body, node_sym)

        _walk_scope(tree.body, mod_prefix)

    return occurrences, deprecated_hits


def _iter_shallow_nodes(stmt: ast.stmt) -> list[ast.AST]:
    """Yield AST nodes within stmt without descending into nested def/class bodies."""
    result: list[ast.AST] = []
    stack: list[ast.AST] = [stmt]
    while stack:
        cur = stack.pop()
        result.append(cur)
        for child in ast.iter_child_nodes(cur):
            if cur is not stmt and isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if cur is stmt and isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                # Only inspect signature/decorators/bases, not body (walked separately)
                if child in getattr(stmt, "body", ()):
                    continue
            stack.append(child)
    return result


@dataclass(frozen=True)
class _ParsedVersionSpec:
    is_unpinned: bool
    has_upper_bound: bool
    lower: tuple[int, int, int] | None
    upper: tuple[int, int, int] | None
    primary: tuple[int, int, int] | None


def _ver_tuple(ver_str: str) -> tuple[int, int, int] | None:
    nums: list[int] = []
    for part in ver_str.split("."):
        m = re.match(r"^(\d+)", part)
        if not m:
            break
        nums.append(int(m.group(1)))
        if len(nums) == 3:
            break
    if not nums:
        return None
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def _analyze_spec(spec: str) -> _ParsedVersionSpec:
    s = spec.strip()
    if not s or s == "*":
        return _ParsedVersionSpec(True, False, None, None, None)

    clauses = _SPEC_CLAUSE_RE.findall(s)
    if not clauses:
        return _ParsedVersionSpec(False, False, None, None, None)

    lower: tuple[int, int, int] | None = None
    upper: tuple[int, int, int] | None = None
    primary: tuple[int, int, int] | None = None
    has_upper = False

    for op, ver_raw in clauses:
        vt = _ver_tuple(ver_raw)
        if vt is None:
            continue
        if primary is None:
            primary = vt
        if op in ("==", "==="):
            if "*" in ver_raw:
                has_upper = True
                seg_count = len([p for p in ver_raw.split(".") if p != "*"])
                if seg_count <= 1:
                    upper = (vt[0] + 1, 0, 0)
                else:
                    upper = (vt[0], vt[1] + 1, 0)
                lower = vt if lower is None else max(lower, vt)
            else:
                has_upper = True
                lower = vt if lower is None else max(lower, vt)
                upper = vt if upper is None else min(upper, vt)
        elif op in (">=", ">"):
            lower = vt if lower is None else max(lower, vt)
        elif op in ("<=", "<"):
            has_upper = True
            upper = vt if upper is None else min(upper, vt)
        elif op == "~=":
            has_upper = True
            lower = vt if lower is None else max(lower, vt)
            parts = ver_raw.split(".")
            if len(parts) <= 2:
                cand_u = (vt[0] + 1, 0, 0)
            else:
                cand_u = (vt[0], vt[1] + 1, 0)
            upper = cand_u if upper is None else min(upper, cand_u)
        elif op == "^":
            has_upper = True
            lower = vt if lower is None else max(lower, vt)
            if vt[0] > 0:
                cand_u = (vt[0] + 1, 0, 0)
            elif vt[1] > 0:
                cand_u = (0, vt[1] + 1, 0)
            else:
                cand_u = (0, 0, vt[2] + 1)
            upper = cand_u if upper is None else min(upper, cand_u)
        elif op == "~":
            has_upper = True
            lower = vt if lower is None else max(lower, vt)
            parts = ver_raw.split(".")
            if len(parts) <= 1:
                cand_u = (vt[0] + 1, 0, 0)
            else:
                cand_u = (vt[0], vt[1] + 1, 0)
            upper = cand_u if upper is None else min(upper, cand_u)

    return _ParsedVersionSpec(False, has_upper, lower, upper, primary)


def _diff_dependency_specs(
    base_entries: list[_ParsedSpecEntry],
    head_entries: list[_ParsedSpecEntry],
    pkg_usage: dict[str, tuple[tuple[str, ...], tuple[str, ...]]],
    base_rev: str,
    head_label: str,
) -> list[DependencyRiskFinding]:
    """Diff base vs head dependency specs to detect major/minor bumps, widening, additions, removals."""
    findings: list[DependencyRiskFinding] = []

    base_by_pkg: dict[str, list[_ParsedSpecEntry]] = {}
    for e in base_entries:
        base_by_pkg.setdefault(e.norm_name, []).append(e)

    head_by_pkg: dict[str, list[_ParsedSpecEntry]] = {}
    for e in head_entries:
        head_by_pkg.setdefault(e.norm_name, []).append(e)

    all_pkgs = sorted(set(base_by_pkg) | set(head_by_pkg))
    for pkg in all_pkgs:
        imp_files, imp_syms = pkg_usage.get(pkg, ((), ()))
        b_list = base_by_pkg.get(pkg, [])
        h_list = head_by_pkg.get(pkg, [])

        if not b_list and h_list:
            new_e = h_list[0]
            findings.append(
                DependencyRiskFinding(
                    package=pkg,
                    risk_kind="added_dep",
                    severity="low",
                    summary=f"Dependency '{new_e.name}' ({new_e.spec or 'unpinned'}) added in {head_label} relative to {base_rev}.",
                    old_spec=None,
                    new_spec=new_e.spec or "*",
                    impacted_files=imp_files,
                    impacted_symbols=imp_syms,
                )
            )
            continue

        if b_list and not h_list:
            old_e = b_list[0]
            if imp_files:
                findings.append(
                    DependencyRiskFinding(
                        package=pkg,
                        risk_kind="removed_dep_still_imported",
                        severity="high",
                        summary=(
                            f"Dependency '{old_e.name}' ({old_e.spec or 'unpinned'}) was removed in {head_label} "
                            f"but is still imported in {len(imp_files)} file(s)."
                        ),
                        old_spec=old_e.spec or "*",
                        new_spec=None,
                        impacted_files=imp_files,
                        impacted_symbols=imp_syms,
                    )
                )
            continue

        # Present in both: match by same source if possible, else primary
        b_src_map = {e.source: e for e in b_list}
        matched_pairs: list[tuple[_ParsedSpecEntry, _ParsedSpecEntry]] = []
        for h_e in h_list:
            if h_e.source in b_src_map:
                matched_pairs.append((b_src_map[h_e.source], h_e))
        if not matched_pairs:
            matched_pairs.append((b_list[0], h_list[0]))

        seen_pair_keys: set[tuple[str, str]] = set()
        for old_e, new_e in matched_pairs:
            if old_e.spec == new_e.spec:
                continue
            pkey = (old_e.spec, new_e.spec)
            if pkey in seen_pair_keys:
                continue
            seen_pair_keys.add(pkey)

            old_p = _analyze_spec(old_e.spec)
            new_p = _analyze_spec(new_e.spec)

            if not old_p.is_unpinned and new_p.is_unpinned:
                findings.append(
                    DependencyRiskFinding(
                        package=pkg,
                        risk_kind="unpinned",
                        severity="high" if imp_files else "medium",
                        summary=f"Dependency '{new_e.name}' became unpinned ('{old_e.spec}' -> '{new_e.spec or '*'}').",
                        old_spec=old_e.spec,
                        new_spec=new_e.spec or "*",
                        impacted_files=imp_files,
                        impacted_symbols=imp_syms,
                    )
                )
                continue

            if old_p.primary and new_p.primary:
                if new_p.primary[0] > old_p.primary[0]:
                    findings.append(
                        DependencyRiskFinding(
                            package=pkg,
                            risk_kind="major_bump",
                            severity="high" if imp_files else "medium",
                            summary=f"Major version bump for '{new_e.name}' ('{old_e.spec}' -> '{new_e.spec}').",
                            old_spec=old_e.spec,
                            new_spec=new_e.spec,
                            impacted_files=imp_files,
                            impacted_symbols=imp_syms,
                        )
                    )
                    continue
                if new_p.primary[0] == old_p.primary[0] and new_p.primary[1] > old_p.primary[1]:
                    findings.append(
                        DependencyRiskFinding(
                            package=pkg,
                            risk_kind="minor_bump",
                            severity="medium" if imp_files else "low",
                            summary=f"Minor version bump for '{new_e.name}' ('{old_e.spec}' -> '{new_e.spec}').",
                            old_spec=old_e.spec,
                            new_spec=new_e.spec,
                            impacted_files=imp_files,
                            impacted_symbols=imp_syms,
                        )
                    )
                    continue

            widened = False
            if old_p.has_upper_bound and not new_p.has_upper_bound:
                widened = True
            elif old_p.upper is not None and new_p.upper is not None and new_p.upper > old_p.upper:
                widened = True
            elif old_p.lower is not None and new_p.lower is not None and new_p.lower < old_p.lower:
                widened = True

            if widened:
                findings.append(
                    DependencyRiskFinding(
                        package=pkg,
                        risk_kind="spec_widened",
                        severity="medium",
                        summary=f"Version constraint widened for '{new_e.name}' ('{old_e.spec}' -> '{new_e.spec}').",
                        old_spec=old_e.spec,
                        new_spec=new_e.spec,
                        impacted_files=imp_files,
                        impacted_symbols=imp_syms,
                    )
                )

    return findings


def analyze_dependencies(
    project_dir: str,
    base_rev: str | None = None,
    head_rev: str | None = None,
    src: str = ".",
) -> DependencyReport:
    """Perform offline-safe dependency manifest, import usage, diff, and deprecated-API analysis."""
    policy = RedactionPolicy()
    project_real = os.path.realpath(project_dir)
    if not os.path.isdir(project_real):
        raise FileNotFoundError(f"Project directory not found: {project_dir}")

    src_abs = safe_resolve_under(project_real, src)
    src_rel = os.path.relpath(src_abs, project_real).replace(os.sep, "/")
    if src_rel == "":
        src_rel = "."

    if base_rev is not None:
        validate_git_ref(base_rev)
    if head_rev is not None:
        validate_git_ref(head_rev)

    limitations: list[str] = []
    if src_rel != "." and not os.path.isdir(src_abs):
        limitations.append(f"Source directory '{src}' does not exist under project root.")

    # 1. Local environment query (strictly offline)
    installed_versions, import_to_dists = _query_local_environment()

    # 2. Parse working-tree manifests safely
    wt_entries, wt_self_names, wt_manifest_files = _collect_manifests_from_fs(project_real, limitations)

    # 3. Git revision extraction if base_rev provided
    base_entries: list[_ParsedSpecEntry] = []
    head_entries: list[_ParsedSpecEntry] = wt_entries
    self_names = set(wt_self_names)
    can_diff = False

    if base_rev is not None:
        if not _is_git_repo(project_real):
            limitations.append(
                "Project directory is not a git repository; skipped revision dependency diffing."
            )
        elif not _git_rev_exists(project_real, base_rev):
            limitations.append(
                f"Base revision '{base_rev}' is unavailable in git repository; skipped revision dependency diffing."
            )
        elif head_rev is not None and not _git_rev_exists(project_real, head_rev):
            limitations.append(
                f"Head revision '{head_rev}' is unavailable in git repository; skipped revision dependency diffing."
            )
        else:
            can_diff = True
            base_entries, b_self = _collect_manifests_at_revision(
                project_real,
                base_rev,
                wt_manifest_files,
                limitations,
            )
            self_names.update(b_self)
            if head_rev is not None:
                head_entries, h_self = _collect_manifests_at_revision(
                    project_real,
                    head_rev,
                    wt_manifest_files,
                    limitations,
                )
                self_names.update(h_self)

    # 4. Build ProjectGraph & inspect external imports + deprecated APIs
    graph = build_project_graph(project_real)
    internal_tops: set[str] = set()
    for sym_q, sym_info in graph.symbols.items():
        if sym_info.kind == "module":
            internal_tops.add(sym_q.split(".", 1)[0])
    # Also treat top-level directories with .py files or direct root .py stems as internal
    for sym_info in graph.symbols.values():
        norm_f = sym_info.file.replace("\\", "/").lstrip("./")
        if src_rel != "." and norm_f.startswith(src_rel + "/"):
            sub_f = norm_f[len(src_rel) + 1 :]
            if "/" in sub_f:
                internal_tops.add(sub_f.split("/", 1)[0])
            elif sub_f.endswith(".py"):
                internal_tops.add(sub_f[:-3])
        if norm_f.startswith("src/"):
            norm_f = norm_f[4:]
        if "/" in norm_f:
            internal_tops.add(norm_f.split("/", 1)[0])
        elif norm_f.endswith(".py"):
            internal_tops.add(norm_f[:-3])

    occurrences, deprecated_hits = _inspect_source_ast_and_graph(
        project_real,
        src_rel,
        graph,
        internal_tops,
        limitations,
    )

    # 5. Build DependencySpec list & normalize declared packages
    declared_by_norm: dict[str, list[_ParsedSpecEntry]] = {}
    for e in head_entries:
        declared_by_norm.setdefault(e.norm_name, []).append(e)

    dep_specs: list[DependencySpec] = []
    seen_dep_specs: set[tuple[str, str, str]] = set()
    for e in head_entries:
        key = (e.norm_name, e.spec, e.source)
        if key in seen_dep_specs:
            continue
        seen_dep_specs.add(key)
        dep_specs.append(
            DependencySpec(
                name=e.name,
                spec=e.spec,
                source=e.source,
                installed_version=installed_versions.get(e.norm_name),
            )
        )

    # 6. Cross-reference imports against declared dependencies
    pkg_files: dict[str, set[str]] = {}
    pkg_symbols: dict[str, set[str]] = {}
    missing_imports: dict[str, tuple[set[str], set[str]]] = {}

    for occ in occurrences:
        cands = _resolve_import_candidates(occ.top_module, import_to_dists)
        if self_names & cands:
            continue
        matched_declared = sorted(cands & set(declared_by_norm))
        if matched_declared:
            for norm_pkg in matched_declared:
                pkg_files.setdefault(norm_pkg, set()).add(occ.file)
                pkg_symbols.setdefault(norm_pkg, set()).add(occ.symbol)
        else:
            # Determine canonical missing package name (prefer known distribution name if unique, else import)
            known_dists = sorted(
                import_to_dists.get(occ.top_module.lower(), set())
                or import_to_dists.get(normalize_package_name(occ.top_module), set())
            )
            miss_key = known_dists[0] if len(known_dists) == 1 else occ.top_module
            fset, sset = missing_imports.setdefault(miss_key, (set(), set()))
            fset.add(occ.file)
            sset.add(occ.symbol)
            # Also record under normalize(occ.top_module) for diffing removed_dep_still_imported
            for c in cands:
                pkg_files.setdefault(c, set()).add(occ.file)
                pkg_symbols.setdefault(c, set()).add(occ.symbol)

    pkg_usage: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
        k: (tuple(sorted(pkg_files[k])), tuple(sorted(pkg_symbols.get(k, set()))))
        for k in pkg_files
    }

    # 7. Detect unused declared deps & missing/undeclared imports
    unused_or_missing: list[str] = []
    findings: list[DependencyRiskFinding] = []

    for norm_pkg in sorted(declared_by_norm):
        entries_for_pkg = declared_by_norm[norm_pkg]
        if norm_pkg not in pkg_files and all(not e.optional_or_dev for e in entries_for_pkg):
            unused_or_missing.append(f"unused:{norm_pkg}")
            findings.append(
                DependencyRiskFinding(
                    package=norm_pkg,
                    risk_kind="unused_dep",
                    severity="low",
                    summary=f"Declared dependency '{entries_for_pkg[0].name}' ({entries_for_pkg[0].source}) is not imported in analyzed Python files.",
                    old_spec=entries_for_pkg[0].spec or None,
                    new_spec=entries_for_pkg[0].spec or None,
                    impacted_files=(),
                    impacted_symbols=(),
                )
            )

    for miss_pkg in sorted(missing_imports):
        fset, sset = missing_imports[miss_pkg]
        unused_or_missing.append(f"missing:{miss_pkg}")
        findings.append(
            DependencyRiskFinding(
                package=miss_pkg,
                risk_kind="missing_dep",
                severity="medium",
                summary=f"Imported third-party package '{miss_pkg}' is not declared in project manifests.",
                old_spec=None,
                new_spec=None,
                impacted_files=tuple(sorted(fset)),
                impacted_symbols=tuple(sorted(sset)),
            )
        )

    # 8. Revision diff findings
    if can_diff and base_rev is not None:
        head_label = head_rev if head_rev is not None else "working tree"
        findings.extend(
            _diff_dependency_specs(
                base_entries,
                head_entries,
                pkg_usage,
                base_rev,
                head_label,
            )
        )

    # 9. Deprecated API findings (grouped deterministically per package+api)
    dep_grouped: dict[tuple[str, str, str], list[_DeprecatedApiHit]] = {}
    for hit in deprecated_hits:
        dep_grouped.setdefault((hit.package, hit.api, hit.severity), []).append(hit)
    for (pkg, api, sev), hits in sorted(dep_grouped.items()):
        imp_f = tuple(sorted({h.file for h in hits}))
        imp_s = tuple(sorted({h.symbol for h in hits}))
        findings.append(
            DependencyRiskFinding(
                package=pkg,
                risk_kind="deprecated_api",
                severity=sev,
                summary=policy.redact_text(hits[0].summary if len(hits) == 1 else f"Deprecated API '{api}' used {len(hits)} times across {len(imp_f)} file(s)."),
                old_spec=None,
                new_spec=None,
                impacted_files=imp_f,
                impacted_symbols=imp_s,
            )
        )

    clean_limitations = tuple(policy.redact_text(lim) for lim in dict.fromkeys(limitations))

    return DependencyReport(
        project_dir=project_real,
        dependencies=tuple(dep_specs),
        findings=tuple(findings),
        unused_or_missing=tuple(unused_or_missing),
        offline_mode=True,
        limitations=clean_limitations,
        schema_version=SCHEMA_VERSION,
    )
