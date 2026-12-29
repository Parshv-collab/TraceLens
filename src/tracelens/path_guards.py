"""Shared path, symlink-escape, and Git repository guard helpers."""

from __future__ import annotations

import os
import pathlib
import subprocess

from tracelens.security import get_git_revision


def validate_no_control_chars(path: str, label: str = "path") -> None:
    """Reject non-strings, blank strings, NUL bytes, and ASCII control characters."""
    if not isinstance(path, str) or not path.strip():
        raise ValueError(f"Invalid {label}: must be a non-empty string.")
    if "\x00" in path or any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        raise ValueError(f"Invalid {label}: contains NUL or control characters.")


def check_parts_no_escaping_symlinks(
    parts: tuple[str, ...],
    start_cur: str,
    raw_path: str,
    *,
    is_abs: bool,
    label: str = "Path",
) -> None:
    """Walk path components and raise ValueError if any symlink escapes its parent."""
    cur = start_cur
    rest = parts[1:] if is_abs else parts
    for part in rest:
        if part in (".", ".."):
            cur = os.path.join(cur, part)
            continue
        parent = cur
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            parent_real = os.path.realpath(parent)
            target_real = os.path.realpath(cur)
            if os.path.commonpath([parent_real, target_real]) != parent_real:
                raise ValueError(f"{label} contains symlink escaping parent directory: {raw_path}")


def validate_no_escaping_symlinks(path: str, *, label: str = "Path") -> pathlib.Path:
    """Validate path against control chars and escaping symlinks (raw and collapsed)."""
    validate_no_control_chars(path, label.lower())
    raw_parts = pathlib.Path(path).parts
    if os.path.isabs(path):
        check_parts_no_escaping_symlinks(raw_parts, raw_parts[0], path, is_abs=True, label=label)
    else:
        check_parts_no_escaping_symlinks(
            raw_parts, os.path.realpath(os.getcwd()), path, is_abs=False, label=label
        )

    abs_parts = pathlib.Path(os.path.abspath(path)).parts
    check_parts_no_escaping_symlinks(abs_parts, abs_parts[0], path, is_abs=True, label=label)
    return pathlib.Path(path)


def is_git_repo(repo_path: str) -> bool:
    """Return True if repo_path is inside a Git working tree."""
    if get_git_revision(repo_path) is not None:
        return True
    try:
        proc = subprocess.run(
            ["git", "-C", repo_path, "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            timeout=5,
            shell=False,
            check=False,
        )
        return proc.returncode == 0 and proc.stdout.strip() == "true"
    except (OSError, subprocess.SubprocessError):
        return False
