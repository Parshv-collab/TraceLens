"""Security-hardened package snapshot staging for isolated old/new execution (D1)."""

from __future__ import annotations

import os
import posixpath
import shutil
import stat
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Sequence

from tracelens.path_guards import validate_no_control_chars, validate_no_escaping_symlinks
from tracelens.security import safe_resolve_under, validate_rel_path
from tracelens.source.discovery import ROOT_SKIP, SKIP_DIRS
from tracelens.source.git_snapshot import load_revision_trees

DEFAULT_STAGING_MAX_FILES = 800
DEFAULT_STAGING_MAX_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class StagedPackagePair:
    """Validated read-only temporary `(old_dir, new_dir)` package snapshot pair."""

    root_dir: Path
    old_dir: Path
    new_dir: Path
    old_subpaths: tuple[str, ...]
    new_subpaths: tuple[str, ...]
    staged_files_old: int
    staged_files_new: int
    truncated: bool = False
    truncated_reason: str = ""
    warnings: tuple[str, ...] = ()

    def cleanup(self) -> None:
        """Restore permissions inside temp snapshot dir and remove it safely."""
        _rmtree_readonly_safe(self.root_dir)


def _rmtree_readonly_safe(root: Path) -> None:
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        dp = Path(dirpath)
        for fn in filenames:
            try:
                os.chmod(dp / fn, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass
        for dn in dirnames:
            try:
                os.chmod(dp / dn, stat.S_IRWXU)
            except OSError:
                pass
    try:
        os.chmod(root, stat.S_IRWXU)
    except OSError:
        pass
    shutil.rmtree(root, ignore_errors=True)


def mod_name_from_rel(rel_path: str) -> str:
    """Convert repo-relative Python file path into an importable dotted module name."""
    norm = rel_path.replace("\\", "/").lstrip("./")
    if norm.startswith("src/"):
        norm = norm[4:]
    if norm.endswith("/__init__.py"):
        return norm[: -len("/__init__.py")].replace("/", ".")
    if norm == "__init__.py":
        return ""
    return norm[:-3].replace("/", ".") if norm.endswith(".py") else norm.replace("/", ".")


def _normalize_candidate_rel(rel_path: str) -> str | None:
    validate_no_control_chars(rel_path, "snapshot relative path")
    try:
        clean = validate_rel_path(rel_path)
    except ValueError:
        return None
    norm = posixpath.normpath(clean.replace("\\", "/"))
    if norm.startswith(("/", "..")):
        return None
    parts = norm.split("/")
    if not parts[-1].endswith(".py") or parts[-1].startswith("."):
        return None
    if any(seg in SKIP_DIRS or seg.startswith(".") for seg in parts[:-1]):
        return None
    if len(parts) > 1 and parts[0] in ROOT_SKIP:
        return None
    return norm


def _priority_key(norm: str, focus_pkgs: set[str], focus_set: set[str]) -> tuple[int, str]:
    if norm in focus_set:
        return (0, norm)
    if norm.endswith("/__init__.py") or norm == "__init__.py":
        return (1, norm)
    parent = posixpath.dirname(norm)
    if parent in focus_pkgs:
        return (2, norm)
    return (3, norm)


def validate_snapshot_entries(
    tree: dict[str, str],
    *,
    source_root: str | None = None,
    priority_files: Sequence[str] = (),
    max_files: int = DEFAULT_STAGING_MAX_FILES,
    max_total_bytes: int = DEFAULT_STAGING_MAX_BYTES,
) -> tuple[dict[str, str], bool, str, tuple[str, ...]]:
    """Validate relative paths, reject symlink escapes, and enforce file/byte caps."""
    root_real = os.path.realpath(source_root) if source_root else None
    focus_set = {p.replace("\\", "/").lstrip("./") for p in priority_files if p}
    focus_pkgs = {posixpath.dirname(p) for p in focus_set if "/" in p}

    candidates: list[tuple[str, str]] = []
    warnings: list[str] = []
    for raw_rel, content in sorted(tree.items()):
        try:
            norm = _normalize_candidate_rel(raw_rel)
        except ValueError as exc:
            warnings.append(f"Rejected unsafe snapshot path {raw_rel!r}: {exc}")
            continue
        if norm is None:
            continue
        if root_real is not None:
            disk_path = os.path.join(root_real, norm)
            if os.path.lexists(disk_path):
                try:
                    safe_resolve_under(root_real, norm)
                    validate_no_escaping_symlinks(disk_path, label="Snapshot file")
                except ValueError as exc:
                    warnings.append(f"Blocked symlink/path escape for {norm!r}: {exc}")
                    continue
        candidates.append((norm, content))

    candidates.sort(key=lambda item: _priority_key(item[0], focus_pkgs, focus_set))
    selected: dict[str, str] = {}
    used_bytes = 0
    truncated = False
    reasons: list[str] = []
    for norm, content in candidates:
        bsize = len(content.encode("utf-8", errors="replace"))
        if len(selected) >= max_files:
            truncated = True
            reasons.append(f"file cap reached ({max_files})")
            break
        if used_bytes + bsize > max_total_bytes and selected:
            truncated = True
            reasons.append(f"byte cap reached ({max_total_bytes} bytes)")
            break
        selected[norm] = content
        used_bytes += bsize
    return selected, truncated, "; ".join(dict.fromkeys(reasons)), tuple(warnings)


def _write_readonly_tree(base_dir: Path, tree: dict[str, str]) -> tuple[int, tuple[str, ...]]:
    base_dir.mkdir(parents=True, exist_ok=True)
    base_real = str(base_dir.resolve())
    has_src_layout = False
    count = 0
    dirs_seen: list[Path] = [base_dir]
    for rel, content in sorted(tree.items()):
        dest_str = safe_resolve_under(base_real, rel)
        dest = Path(dest_str)
        dest.parent.mkdir(parents=True, exist_ok=True)
        for p in dest.parents:
            if p == base_dir or p in dirs_seen:
                break
            dirs_seen.append(p)
        dest.write_text(content, encoding="utf-8")
        try:
            os.chmod(dest, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        except OSError:
            pass
        if rel.startswith("src/"):
            has_src_layout = True
        count += 1
    for d in sorted(set(dirs_seen), key=lambda x: len(x.parts), reverse=True):
        try:
            os.chmod(d, stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
        except OSError:
            pass
    subpaths = ("src", ".") if has_src_layout else (".",)
    return count, subpaths


def build_staged_package_pair(
    old_tree: dict[str, str],
    new_tree: dict[str, str],
    *,
    source_root: str | None = None,
    working_tree_is_new: bool = False,
    priority_files: Sequence[str] = (),
    max_files: int = DEFAULT_STAGING_MAX_FILES,
    max_total_bytes: int = DEFAULT_STAGING_MAX_BYTES,
    work_parent: str | None = None,
) -> StagedPackagePair:
    """Validate and materialize read-only `pkg_old`/`pkg_new` directories outside the target repo."""
    sel_old, tr_old, r_old, w_old = validate_snapshot_entries(
        old_tree,
        source_root=None,
        priority_files=priority_files,
        max_files=max_files,
        max_total_bytes=max_total_bytes,
    )
    sel_new, tr_new, r_new, w_new = validate_snapshot_entries(
        new_tree,
        source_root=source_root if working_tree_is_new else None,
        priority_files=priority_files,
        max_files=max_files,
        max_total_bytes=max_total_bytes,
    )
    root_dir = Path(tempfile.mkdtemp(prefix="tracelens_pkgpair_", dir=work_parent))
    try:
        old_dir = root_dir / "pkg_old"
        new_dir = root_dir / "pkg_new"
        cnt_old, sub_old = _write_readonly_tree(old_dir, sel_old)
        cnt_new, sub_new = _write_readonly_tree(new_dir, sel_new)
    except Exception:
        _rmtree_readonly_safe(root_dir)
        raise
    tr_reasons = [r for r in (r_old, r_new) if r]
    return StagedPackagePair(
        root_dir=root_dir,
        old_dir=old_dir,
        new_dir=new_dir,
        old_subpaths=sub_old,
        new_subpaths=sub_new,
        staged_files_old=cnt_old,
        staged_files_new=cnt_new,
        truncated=tr_old or tr_new,
        truncated_reason="; ".join(tr_reasons),
        warnings=tuple(dict.fromkeys([*w_old, *w_new])),
    )


@contextmanager
def stage_package_snapshot_pair(
    *,
    old_tree: dict[str, str] | None = None,
    new_tree: dict[str, str] | None = None,
    repo_root: str | None = None,
    base_rev: str | None = None,
    head_rev: str | None = None,
    is_git: bool = True,
    priority_files: Sequence[str] = (),
    max_files: int = DEFAULT_STAGING_MAX_FILES,
    max_total_bytes: int = DEFAULT_STAGING_MAX_BYTES,
    work_parent: str | None = None,
) -> Iterator[StagedPackagePair]:
    """Context manager staging validated `(old, new)` trees and cleaning up deterministically."""
    if old_tree is None or new_tree is None:
        if not repo_root:
            raise ValueError("Either old_tree/new_tree or repo_root must be supplied.")
        loaded_old, loaded_new = load_revision_trees(repo_root, base_rev, head_rev, is_git=is_git)
        eff_old = loaded_old if old_tree is None else old_tree
        eff_new = loaded_new if new_tree is None else new_tree
    else:
        eff_old, eff_new = old_tree, new_tree
    wt_new = (not is_git) or (base_rev == head_rev) or (head_rev is None)
    staged = build_staged_package_pair(
        eff_old,
        eff_new,
        source_root=repo_root,
        working_tree_is_new=wt_new,
        priority_files=priority_files,
        max_files=max_files,
        max_total_bytes=max_total_bytes,
        work_parent=work_parent,
    )
    try:
        yield staged
    finally:
        staged.cleanup()


def sys_path_entries_for_staged_root(mount_root: str, subpaths: Sequence[str]) -> list[str]:
    """Build deterministic inside-sandbox sys.path entries from a mounted directory and subpaths."""
    entries: list[str] = []
    base = mount_root.rstrip("/")
    for sp in subpaths:
        clean = sp.strip().strip("/")
        entries.append(base if not clean or clean == "." else f"{base}/{clean}")
    if base not in entries:
        entries.append(base)
    return entries


def build_single_side_snapshot_tree(
    dest_dir: Path,
    tree: dict[str, str],
    *,
    source_root: str | None = None,
    working_tree: bool = False,
    max_files: int = DEFAULT_STAGING_MAX_FILES,
    max_total_bytes: int = DEFAULT_STAGING_MAX_BYTES,
) -> dict[str, Any]:
    """Stage one revision tree into `dest_dir` with full path/symlink validation."""
    sel, tr, reason, warnings = validate_snapshot_entries(
        tree,
        source_root=source_root if working_tree else None,
        max_files=max_files,
        max_total_bytes=max_total_bytes,
    )
    cnt, subpaths = _write_readonly_tree(dest_dir, sel)
    return {"count": cnt, "subpaths": subpaths, "truncated": tr, "reason": reason, "warnings": warnings}
