"""Incremental SHA-256 + schema-versioned AST discovery cache (Department A)."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import pathlib
from typing import Any

from tracelens.contracts import SCHEMA_VERSION, AstSpan, FileChangeSummary, SourceChangeSet
from tracelens.security import safe_resolve_under
from tracelens.source.discovery import extract_ast_spans, iter_project_python_files

CACHE_REL_PATH = ".tracelens/cache/source_index.json"


def _cache_path(repo_root: str) -> str:
    return safe_resolve_under(repo_root, CACHE_REL_PATH)


def _span_to_dict(span: AstSpan) -> dict[str, Any]:
    return {
        "file": span.file,
        "kind": span.kind,
        "name": span.name,
        "lineno": span.lineno,
        "col_offset": span.col_offset,
        "end_lineno": span.end_lineno,
        "end_col_offset": span.end_col_offset,
        "signature": span.signature,
        "source_snippet": span.source_snippet,
    }


def _dict_to_span(data: dict[str, Any]) -> AstSpan | None:
    try:
        return AstSpan(
            file=str(data["file"]),
            kind=str(data["kind"]),
            name=str(data["name"]),
            lineno=int(data["lineno"]),
            col_offset=int(data["col_offset"]),
            end_lineno=int(data["end_lineno"]),
            end_col_offset=int(data["end_col_offset"]),
            signature=str(data["signature"]),
            source_snippet=str(data.get("source_snippet", "")),
        )
    except (KeyError, TypeError, ValueError):
        return None


def load_source_cache(repo_root: str) -> dict[str, dict[str, Any]]:
    """Load cached AST index entries keyed by rel_path; return {} on missing, corrupt, or stale schema."""
    try:
        path = _cache_path(repo_root)
    except ValueError:
        return {}
    if not os.path.isfile(path):
        return {}
    try:
        raw = pathlib.Path(path).read_text(encoding="utf-8", errors="replace")
        payload = json.loads(raw)
    except (OSError, json.JSONDecodeError, ValueError):
        return {}

    if not isinstance(payload, dict):
        return {}
    if payload.get("schema_version") != SCHEMA_VERSION:
        return {}
    entries_raw = payload.get("entries")
    if not isinstance(entries_raw, dict):
        return {}

    valid: dict[str, dict[str, Any]] = {}
    for rel_path, entry in entries_raw.items():
        if not isinstance(rel_path, str) or not isinstance(entry, dict):
            continue
        if entry.get("schema_version") != SCHEMA_VERSION:
            continue
        if not isinstance(entry.get("sha256"), str):
            continue
        spans_raw = entry.get("spans")
        if not isinstance(spans_raw, list):
            continue
        syntax_error = entry.get("syntax_error")
        if syntax_error is not None and not isinstance(syntax_error, str):
            continue
        valid[rel_path] = entry
    return valid


def save_source_cache(repo_root: str, entries: dict[str, dict[str, Any]]) -> None:
    """Persist AST index entries under `.tracelens/cache/source_index.json` safely."""
    path = _cache_path(repo_root)
    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    # Re-verify after directory creation in case a symlink component existed.
    path = _cache_path(repo_root)

    normalized: dict[str, dict[str, Any]] = {}
    for rel_path, entry in sorted(entries.items()):
        normalized[rel_path] = {
            "rel_path": rel_path,
            "sha256": str(entry.get("sha256", "")),
            "schema_version": SCHEMA_VERSION,
            "spans": list(entry.get("spans", [])),
            "syntax_error": entry.get("syntax_error"),
        }

    payload = {
        "schema_version": SCHEMA_VERSION,
        "entries": normalized,
    }
    tmp_path = f"{path}.{os.getpid()}.tmp"
    pathlib.Path(tmp_path).write_text(
        json.dumps(payload, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )
    os.replace(tmp_path, path)


def discover_project_incremental(
    project_dir: str,
    changed_map: dict[str, set[int]] | None = None,
) -> SourceChangeSet:
    """Discover .py files incrementally using SHA-256 + schema_version cache."""
    root, py_files = iter_project_python_files(project_dir)
    cache = load_source_cache(root)

    files: list[FileChangeSummary] = []
    new_entries: dict[str, dict[str, Any]] = {}
    fingerprint = hashlib.sha256()

    for rel_path, full_path in py_files:
        raw_bytes = pathlib.Path(full_path).read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()
        fingerprint.update(f"{rel_path}:{digest}\n".encode("utf-8"))

        changed = tuple(sorted(changed_map.get(rel_path, ()))) if changed_map else ()
        cached_entry = cache.get(rel_path)

        reused = False
        if (
            cached_entry is not None
            and cached_entry.get("sha256") == digest
            and cached_entry.get("schema_version") == SCHEMA_VERSION
        ):
            parsed_spans: list[AstSpan] = []
            ok = True
            for s_dict in cached_entry.get("spans", []):
                if not isinstance(s_dict, dict):
                    ok = False
                    break
                sp = _dict_to_span(s_dict)
                if sp is None:
                    ok = False
                    break
                parsed_spans.append(sp)
            if ok:
                syntax_err = cached_entry.get("syntax_error")
                files.append(
                    FileChangeSummary(
                        rel_path=rel_path,
                        sha256=digest,
                        changed_lines=changed,
                        spans=tuple(parsed_spans),
                        syntax_error=syntax_err,
                    )
                )
                new_entries[rel_path] = cached_entry
                reused = True

        if not reused:
            try:
                tree = ast.parse(raw_bytes.decode("utf-8", "replace"), rel_path)
                spans = extract_ast_spans(tree, rel_path)
                syntax_err = None
            except SyntaxError as error:
                spans = ()
                syntax_err = f"{error.msg} (line {error.lineno})"

            files.append(
                FileChangeSummary(
                    rel_path=rel_path,
                    sha256=digest,
                    changed_lines=changed,
                    spans=spans,
                    syntax_error=syntax_err,
                )
            )
            new_entries[rel_path] = {
                "rel_path": rel_path,
                "sha256": digest,
                "schema_version": SCHEMA_VERSION,
                "spans": [_span_to_dict(s) for s in spans],
                "syntax_error": syntax_err,
            }

    save_source_cache(root, new_entries)

    return SourceChangeSet(
        repo_root=root,
        fingerprint=fingerprint.hexdigest(),
        files=tuple(files),
    )
