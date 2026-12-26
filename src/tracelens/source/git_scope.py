"""Git diff scoping, rename detection, and revision-aware file retrieval."""

from __future__ import annotations

import os
import posixpath
import re
import subprocess
from typing import Any

from tracelens.security import validate_git_ref, validate_rel_path
from tracelens.source.discovery import ROOT_SKIP, SKIP_DIRS


def is_test_file(rel_path: str) -> bool:
    """Return True if rel_path is a test file or inside a test directory."""
    parts = os.path.normpath(rel_path).split(os.sep)
    return any(p.lower() in ("test", "tests") for p in parts[:-1]) or (
        parts[-1].startswith("test") or parts[-1].endswith("_test.py") or parts[-1] == "conftest.py"
    )


def parse_diff(diff_text: str, include_empty_hunks: bool = False) -> dict[str, set[int]]:
    """Parse unified -U0 diff text into {rel_path: set_of_changed_linenos}."""
    changed: dict[str, set[int]] = {}
    cur: str | None = None
    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            cur = line[6:].strip() if line.startswith("+++ b/") else None
            if cur and include_empty_hunks:
                changed.setdefault(cur, set())
        elif cur and (m := re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", line)):
            if (count := int(m.group(2) or 1)) > 0:
                changed.setdefault(cur, set()).update(range(int(m.group(1)), int(m.group(1)) + count))
    return changed


def parse_diff_renames(diff_text: str) -> dict[str, str]:
    """Parse `rename from` / `rename to` pairs from `git diff -M` output -> {old_path: new_path}."""
    renames: dict[str, str] = {}
    pending_old: str | None = None
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            pending_old = None
        elif line.startswith("rename from "):
            pending_old = line[len("rename from ") :].strip()
        elif line.startswith("rename to ") and pending_old is not None:
            new_path = line[len("rename to ") :].strip()
            if new_path:
                renames[pending_old] = new_path
            pending_old = None
    return renames


def _validate_ref(ref: str) -> str:
    try:
        return validate_git_ref(ref)
    except ValueError as exc:
        raise RuntimeError(str(exc)) from exc


def _is_filtered_py_path(rel_path: str, src: str = ".") -> bool:
    norm = os.path.normpath(rel_path)
    if not (norm.endswith(".py") and not is_test_file(norm)):
        return False
    parts = norm.split(os.sep)
    if (set(parts[:-1]) & SKIP_DIRS) or (len(parts) > 1 and parts[0] in ROOT_SKIP):
        return False
    s = os.path.normpath(src)
    if s != "." and not (norm == s or norm.startswith(s + os.sep)):
        return False
    return True


def get_raw_diff(
    repo_root: str,
    base: str,
    head: str | None = None,
    detect_renames: bool = True,
    src: str | None = None,
    unified: int = 3,
) -> str:
    """Return raw git diff text with safe ref/path validation, shell=False, and `--` separator."""
    _validate_ref(base)
    if head is not None:
        _validate_ref(head)

    cmd = [
        "git",
        "-C",
        repo_root,
        "-c",
        "color.diff=never",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
        "-c",
        "core.quotePath=false",
        "diff",
    ]
    if detect_renames:
        cmd.append("-M")
    cmd.extend([f"-U{int(unified)}", "--relative", base])
    if head is not None:
        cmd.append(head)
    cmd.append("--")
    if src is not None and src != ".":
        clean_src = validate_rel_path(src).replace("\\", "/")
        cmd.append(clean_src)

    res = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError((res.stderr.strip() or "git diff failed").splitlines()[0])
    return res.stdout


def changed_renames(
    repo_root: str,
    base: str = "HEAD",
    head: str | None = None,
    src: str = ".",
) -> dict[str, str]:
    """Return {old_rel_path: new_rel_path} for renamed non-test .py files via `git diff -M`."""
    raw = get_raw_diff(repo_root, base=base, head=head, detect_renames=True, unified=0)
    out: dict[str, str] = {}
    for old_p, new_p in parse_diff_renames(raw).items():
        if _is_filtered_py_path(new_p, src=src):
            out[old_p.replace(os.sep, "/")] = new_p.replace(os.sep, "/")
    return out


def changed_lines(
    root: str,
    base: str = "HEAD",
    src: str = ".",
    head: str | None = None,
    include_deletions: bool = False,
    detect_renames: bool = False,
) -> dict[str, set[int]]:
    """Return {rel_path: set_of_linenos} for changed non-test .py files."""
    _validate_ref(base)
    if head is not None:
        _validate_ref(head)

    cmd = [
        "git",
        "-C",
        root,
        "-c",
        "color.diff=never",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
        "-c",
        "core.quotePath=false",
        "diff",
        "-M",
        "-U0",
        "--relative",
        base,
    ]
    if head is not None:
        cmd.append(head)
    cmd.append("--")

    res = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError((res.stderr.strip() or "git diff failed").splitlines()[0])

    out: dict[str, set[int]] = {}
    for k, v in parse_diff(res.stdout, include_empty_hunks=include_deletions).items():
        if not (k.endswith(".py") and not is_test_file(k) and (v or include_deletions)):
            continue
        if head is None and not os.path.isfile(os.path.join(root, k)):
            continue
        if not _is_filtered_py_path(k, src=src):
            continue
        out[k.replace(os.sep, "/")] = v

    if detect_renames:
        for _, new_p in parse_diff_renames(res.stdout).items():
            if head is None and not os.path.isfile(os.path.join(root, new_p)):
                continue
            if _is_filtered_py_path(new_p, src=src):
                out.setdefault(new_p.replace(os.sep, "/"), set())
    return out


def get_file_at_revision(root: str, rev: str, rel_path: str) -> str | None:
    """Return file content at git revision rev, or None if absent at that revision."""
    _validate_ref(rev)
    clean_rel = validate_rel_path(rel_path)
    git_path = posixpath.normpath(clean_rel.replace("\\", "/"))
    res = subprocess.run(
        ["git", "-C", root, "show", f"{rev}:{git_path}"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        check=False,
    )
    if res.returncode != 0:
        return None
    return res.stdout


def get_commit_metadata(repo_root: str, rev: str) -> dict[str, Any]:
    """Return commit metadata (sha, author_name, author_email, author_date, parents, subject)."""
    _validate_ref(rev)
    res = subprocess.run(
        [
            "git",
            "-C",
            repo_root,
            "show",
            "-s",
            "--format=%H%x1f%an%x1f%ae%x1f%aI%x1f%P%x1f%s",
            rev,
            "--",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError((res.stderr.strip() or f"git show failed for {rev}").splitlines()[0])
    raw = res.stdout.rstrip("\r\n")
    parts = raw.split("\x1f")
    if len(parts) < 6:
        raise RuntimeError(f"Unexpected git metadata format for {rev!r}")
    sha, author_name, author_email, author_date, parents_raw, subject = parts[:6]
    return {
        "sha": sha,
        "author_name": author_name,
        "author_email": author_email,
        "author_date": author_date,
        "parents": [p for p in parents_raw.split() if p],
        "subject": subject,
    }
