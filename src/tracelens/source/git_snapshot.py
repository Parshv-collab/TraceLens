"""Batched exact Git tree snapshot loader preserving historical and working-tree semantics."""

from __future__ import annotations

import os
import posixpath
import subprocess
from pathlib import Path

from tracelens.security import validate_git_ref, validate_rel_path
from tracelens.source.discovery import ROOT_SKIP, SKIP_DIRS, iter_project_python_files


def _is_allowed_snapshot_py_path(rel_path: str) -> bool:
    try:
        clean = validate_rel_path(rel_path)
    except ValueError:
        return False
    norm = posixpath.normpath(clean.replace("\\", "/"))
    if norm.startswith(("/", "..")):
        return False
    parts = norm.split("/")
    if not parts[-1].endswith(".py") or parts[-1].startswith("."):
        return False
    if any(seg in SKIP_DIRS or seg.startswith(".") for seg in parts[:-1]):
        return False
    return not (len(parts) > 1 and parts[0] in ROOT_SKIP)


def _list_git_py_blobs(repo_root: str, rev: str, *, allow_unborn: bool = False) -> list[tuple[str, str]]:
    validate_git_ref(rev)
    res = subprocess.run(
        ["git", "-C", repo_root, "ls-tree", "-r", "--full-tree", "-z", rev],
        capture_output=True,
        shell=False,
        check=False,
    )
    if res.returncode != 0:
        if allow_unborn:
            return []
        err = res.stderr.decode("utf-8", errors="replace").strip().splitlines()
        raise RuntimeError(err[0] if err else f"git ls-tree failed for {rev}")
    entries: list[tuple[str, str]] = []
    for raw_rec in res.stdout.split(b"\x00"):
        if not raw_rec or b"\t" not in raw_rec:
            continue
        meta_b, path_b = raw_rec.split(b"\t", 1)
        meta_parts = meta_b.split(b" ")
        if len(meta_parts) < 3 or meta_parts[1] != b"blob":
            continue
        rel = path_b.decode("utf-8", errors="replace").replace("\\", "/")
        if _is_allowed_snapshot_py_path(rel):
            entries.append((rel, meta_parts[2].decode("ascii")))
    return entries


def _batch_read_git_blobs(repo_root: str, shas: set[str]) -> dict[str, str]:
    if not shas:
        return {}
    req = b"".join(f"{sha}\n".encode("ascii") for sha in sorted(shas))
    res = subprocess.run(
        ["git", "-C", repo_root, "cat-file", "--batch"],
        input=req,
        capture_output=True,
        shell=False,
        check=False,
    )
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip().splitlines()
        raise RuntimeError(err[0] if err else "git cat-file --batch failed")
    out: dict[str, str] = {}
    raw = res.stdout
    pos, n = 0, len(raw)
    while pos < n:
        nl = raw.find(b"\n", pos)
        if nl == -1:
            break
        header = raw[pos:nl].decode("ascii", errors="replace").split(" ")
        pos = nl + 1
        if len(header) >= 3 and header[1] == "blob" and header[2].isdigit():
            size = int(header[2])
            out[header[0]] = raw[pos : pos + size].decode("utf-8", errors="replace")
            pos += size + 1
    return out


def _entries_to_tree(entries: list[tuple[str, str]], blobs: dict[str, str]) -> dict[str, str]:
    return {rel: blobs[sha] for rel, sha in entries if sha in blobs}


def _load_working_tree_py_files(repo_root: str) -> dict[str, str]:
    _, py_files = iter_project_python_files(repo_root)
    tree: dict[str, str] = {}
    for rel, full in py_files:
        norm = rel.replace("\\", "/")
        if os.path.isfile(full):
            tree[norm] = Path(full).read_text(encoding="utf-8", errors="replace")
    return tree


def load_revision_trees(
    repo_root: str,
    base_rev: str | None,
    head_rev: str | None,
    *,
    is_git: bool = True,
) -> tuple[dict[str, str], dict[str, str]]:
    """Load exact `(old_tree, new_tree)` snapshots via batched Git object reads.

    Never substitutes working-tree files for a requested historical Git revision.
    """
    if not is_git or not base_rev:
        wt = _load_working_tree_py_files(repo_root)
        return dict(wt), dict(wt)
    if head_rev and base_rev != head_rev:
        old_entries = _list_git_py_blobs(repo_root, base_rev, allow_unborn=False)
        new_entries = _list_git_py_blobs(repo_root, head_rev, allow_unborn=False)
        blobs = _batch_read_git_blobs(repo_root, {s for _, s in (*old_entries, *new_entries)})
        return _entries_to_tree(old_entries, blobs), _entries_to_tree(new_entries, blobs)
    old_entries = _list_git_py_blobs(repo_root, base_rev, allow_unborn=(base_rev == "HEAD"))
    blobs = _batch_read_git_blobs(repo_root, {s for _, s in old_entries})
    return _entries_to_tree(old_entries, blobs), _load_working_tree_py_files(repo_root)
