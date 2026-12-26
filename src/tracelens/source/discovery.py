"""Static project discovery, SHA-256 fingerprinting, and AST span extraction."""

from __future__ import annotations

import ast
import hashlib
import os
import pathlib

from tracelens.contracts import AstSpan, FileChangeSummary, SourceChangeSet

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".venv",
        "venv",
        ".tracelens",
        ".mutasnap",
        "node_modules",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".eggs",
    }
)
ROOT_SKIP: frozenset[str] = frozenset({"env", "build", "dist"})


def extract_ast_spans(tree: ast.AST, rel_path: str) -> tuple[AstSpan, ...]:
    """Extract ordered AST spans with structural signatures."""
    spans: list[AstSpan] = []
    tracked = (
        ast.Import,
        ast.ImportFrom,
        ast.FunctionDef,
        ast.AsyncFunctionDef,
        ast.ClassDef,
        ast.If,
        ast.While,
        ast.Compare,
        ast.NamedExpr,
        ast.Assign,
        ast.AugAssign,
        ast.AnnAssign,
        ast.Return,
        ast.Call,
    )
    for node in ast.walk(tree):
        if not isinstance(node, tracked):
            continue
        lineno = getattr(node, "lineno", 0)
        col = getattr(node, "col_offset", 0)
        end_lineno = getattr(node, "end_lineno", lineno) or lineno
        end_col = getattr(node, "end_col_offset", col) or col
        name = getattr(node, "name", "") or ""
        try:
            snippet = " ".join(ast.unparse(node).split())[:80]
        except Exception:
            snippet = ""
        spans.append(
            AstSpan(
                file=rel_path,
                kind=type(node).__name__,
                name=name,
                lineno=lineno,
                col_offset=col,
                end_lineno=end_lineno,
                end_col_offset=end_col,
                signature=ast.dump(node),
                source_snippet=snippet,
            )
        )
    spans.sort(key=lambda s: (s.lineno, s.col_offset, s.kind))
    return tuple(spans)


def iter_project_python_files(project_dir: str) -> tuple[str, list[tuple[str, str]]]:
    """Return (real_root, sorted [(rel_path, full_path), ...]) skipping ignored dirs & external symlinks."""
    root = os.path.realpath(project_dir)
    if not os.path.isdir(root):
        raise FileNotFoundError(f"Project directory not found: {project_dir}")

    collected: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        is_root = os.path.realpath(dirpath) == root
        dirnames[:] = sorted(
            n
            for n in dirnames
            if n not in SKIP_DIRS
            and not (is_root and n in ROOT_SKIP)
            and not n.startswith(".")
            and not os.path.islink(os.path.join(dirpath, n))
            and not pathlib.Path(dirpath, n, "pyvenv.cfg").exists()
        )
        for filename in sorted(name for name in filenames if name.endswith(".py")):
            full_path = os.path.join(dirpath, filename)
            if os.path.islink(full_path):
                real_target = os.path.realpath(full_path)
                try:
                    if os.path.commonpath([root, real_target]) != root:
                        continue
                except ValueError:
                    continue
                if not os.path.isfile(real_target):
                    continue
            rel_path = os.path.relpath(full_path, root).replace(os.sep, "/")
            collected.append((rel_path, full_path))
    return root, collected


def discover_project(
    project_dir: str,
    changed_map: dict[str, set[int]] | None = None,
) -> SourceChangeSet:
    """Discover .py files, compute SHA-256 fingerprint, and extract AST spans."""
    root, py_files = iter_project_python_files(project_dir)

    files: list[FileChangeSummary] = []
    fingerprint = hashlib.sha256()

    for rel_path, full_path in py_files:
        raw_bytes = pathlib.Path(full_path).read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()
        fingerprint.update(f"{rel_path}:{digest}\n".encode("utf-8"))

        changed = tuple(sorted(changed_map.get(rel_path, ()))) if changed_map else ()
        try:
            tree = ast.parse(raw_bytes.decode("utf-8", "replace"), rel_path)
            spans = extract_ast_spans(tree, rel_path)
            files.append(
                FileChangeSummary(
                    rel_path=rel_path,
                    sha256=digest,
                    changed_lines=changed,
                    spans=spans,
                )
            )
        except SyntaxError as error:
            files.append(
                FileChangeSummary(
                    rel_path=rel_path,
                    sha256=digest,
                    changed_lines=changed,
                    syntax_error=f"{error.msg} (line {error.lineno})",
                )
            )

    return SourceChangeSet(
        repo_root=root,
        fingerprint=fingerprint.hexdigest(),
        files=tuple(files),
    )
