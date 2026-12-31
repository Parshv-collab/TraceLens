"""Stage 5A: Conservative historical bug-fix candidate discovery and safe snapshot reconstruction."""

from __future__ import annotations

import re
import subprocess
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tracelens.history_intel.commits import _extract_callables
from tracelens.security import validate_git_ref, validate_rel_path
from tracelens.source.git_scope import get_file_at_revision, is_test_file

_BUG_FIX_KEYWORD_RE = re.compile(
    r"\b(fix(?:e[ds]|ing)?|bug(?:fix)?|regress(?:ion)?|hotfix|patch|defect|crash|issue\s*#\d+|cve-\d{4}-\d+)\b",
    re.IGNORECASE,
)
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass(frozen=True)
class HistoricalSnapshotPair:
    """Read-only pre-fix and post-fix file contents for one changed file."""

    file_path: str
    parent_sha: str | None
    commit_sha: str
    old_source: str | None
    new_source: str | None
    status: str  # "loaded" | "renamed" | "added" | "deleted" | "unsupported"
    limitation: str = ""
    old_file_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "old_file_path": self.old_file_path or self.file_path,
            "parent_sha": self.parent_sha,
            "commit_sha": self.commit_sha,
            "old_present": self.old_source is not None,
            "new_present": self.new_source is not None,
            "status": self.status,
            "limitation": self.limitation,
        }


@dataclass(frozen=True)
class HistoricalCandidate:
    """A candidate historical change (never a validated fix by discovery alone)."""

    commit_sha: str
    parent_shas: tuple[str, ...]
    selected_parent_sha: str | None
    is_merge: bool
    is_root: bool
    subject: str
    body: str
    author: str
    timestamp: str
    candidate_signals: tuple[str, ...]
    signal_strength: str  # "strong" | "moderate" | "weak_no_keyword"
    changed_files: tuple[str, ...]
    changed_functions: tuple[str, ...]
    changed_tests: tuple[str, ...]
    status: str  # "candidate" | "unsupported"
    limitations: tuple[str, ...]
    renamed_files: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "commit_sha": self.commit_sha,
            "parent_shas": list(self.parent_shas),
            "selected_parent_sha": self.selected_parent_sha,
            "is_merge": self.is_merge,
            "is_root": self.is_root,
            "subject": self.subject,
            "body": self.body,
            "author": self.author,
            "timestamp": self.timestamp,
            "candidate_signals": list(self.candidate_signals),
            "signal_strength": self.signal_strength,
            "changed_files": list(self.changed_files),
            "renamed_files": [list(pair) for pair in self.renamed_files],
            "changed_functions": list(self.changed_functions),
            "changed_tests": list(self.changed_tests),
            "status": self.status,
            "limitations": list(self.limitations),
        }


@dataclass(frozen=True)
class HistoricalDiscoveryResult:
    """Container for discovered historical candidates and repository history limitations."""

    repo_root: str
    base_rev: str | None
    head_rev: str
    is_shallow: bool
    candidates: tuple[HistoricalCandidate, ...]
    limitations: tuple[str, ...]
    history_complete: bool = True
    missing_objects: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo_root": self.repo_root,
            "base_rev": self.base_rev,
            "head_rev": self.head_rev,
            "is_shallow": self.is_shallow,
            "history_complete": self.history_complete,
            "missing_objects": list(self.missing_objects),
            "candidates": [c.to_dict() for c in self.candidates],
            "limitations": list(self.limitations),
        }


def _run_git(repo_root: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", "-C", repo_root, *args], text=True, capture_output=True, check=False)


def _is_shallow_repo(repo_root: str) -> bool:
    res = _run_git(repo_root, ["rev-parse", "--is-shallow-repository"])
    if res.returncode == 0 and res.stdout.strip().lower() == "true":
        return True
    return (Path(repo_root) / ".git" / "shallow").is_file()


def _resolve_commit_sha(repo_root: str, rev: str) -> str | None:
    res = _run_git(repo_root, ["rev-parse", "--verify", f"{rev}^{{commit}}"])
    return res.stdout.strip() if res.returncode == 0 and res.stdout.strip() else None


def _get_commit_parents(repo_root: str, sha: str) -> tuple[str, ...]:
    res = _run_git(repo_root, ["cat-file", "-p", sha])
    if res.returncode != 0 or not res.stdout:
        return ()
    parents: list[str] = []
    for line in res.stdout.splitlines():
        if not line:
            break
        if line.startswith("parent "):
            parents.append(line.split(" ", 1)[1].strip())
    return tuple(parents)


def _commit_fields(repo_root: str, sha: str) -> tuple[str, str, str, str]:
    res = _run_git(repo_root, ["show", "-s", "--format=%s%x1f%b%x1f%an%x1f%aI", sha])
    if res.returncode != 0:
        return "", "", "", ""
    parts = res.stdout.rstrip("\n").split("\x1f", 3)
    while len(parts) < 4:
        parts.append("")
    return parts[0], parts[1].strip(), parts[2], parts[3]


def _parse_diff_status_and_hunks(
    repo_root: str, parent_sha: str, commit_sha: str,
) -> tuple[tuple[str, ...], dict[str, str], dict[str, set[int]], dict[str, set[int]]]:
    st_res = _run_git(repo_root, ["diff-tree", "--no-commit-id", "--name-status", "-M", "-r", parent_sha, commit_sha])
    files: list[str] = []
    rename_map: dict[str, str] = {}
    for line in st_res.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0].startswith("R"):
            rename_map[parts[2].strip()] = parts[1].strip()
            files.append(parts[2].strip())
        elif len(parts) >= 2 and parts[1].strip():
            files.append(parts[1].strip())
    diff_res = _run_git(repo_root, ["diff", "-M", "-U0", parent_sha, commit_sha])
    old_lines: dict[str, set[int]] = {}
    new_lines: dict[str, set[int]] = {}
    cur_old, cur_new = "", ""
    for line in diff_res.stdout.splitlines():
        if line.startswith("diff --git "):
            cur_old, cur_new = "", ""
        elif line.startswith("--- a/"):
            cur_old = line[6:].strip()
        elif line.startswith("+++ b/"):
            cur_new = line[6:].strip()
        elif m := _HUNK_RE.match(line):
            os_, oc, ns, nc = int(m.group(1)), int(m.group(2) or "1"), int(m.group(3)), int(m.group(4) or "1")
            if cur_old and oc > 0:
                old_lines.setdefault(cur_old, set()).update(range(os_, os_ + oc))
            if cur_new and nc > 0:
                new_lines.setdefault(cur_new, set()).update(range(ns, ns + nc))
    return tuple(files), rename_map, old_lines, new_lines


def _changed_functions_between(
    repo_root: str, parent_sha: str, commit_sha: str, py_files: list[str],
    rename_map: dict[str, str], old_lines: dict[str, set[int]], new_lines: dict[str, set[int]],
) -> tuple[str, ...]:
    funcs: list[str] = []
    for rel in py_files:
        if is_test_file(rel):
            continue
        old_rel = rename_map.get(rel, rel)
        checks = ((parent_sha, old_rel, old_lines.get(old_rel) or set()), (commit_sha, rel, new_lines.get(rel) or set()))
        for rev, path_at_rev, mod_lines in checks:
            if not mod_lines:
                continue
            src = get_file_at_revision(repo_root, rev, path_at_rev)
            if not src:
                continue
            for qn, (start, end, _) in _extract_callables(src).items():
                if any(start <= ln <= end for ln in mod_lines):
                    sym = f"{rel}:{qn}"
                    if sym not in funcs:
                        funcs.append(sym)
    return tuple(funcs)


def _score_candidate_signals(
    subject: str, body: str, changed_funcs: tuple[str, ...], changed_tests: tuple[str, ...],
) -> tuple[tuple[str, ...], str]:
    text = f"{subject}\n{body}"
    kw_hits = sorted({m.group(0).lower() for m in _BUG_FIX_KEYWORD_RE.finditer(text)})
    signals = [f"keyword_match:{kw}" for kw in kw_hits[:4]]
    if changed_tests:
        signals.append("test_file_cochange")
    if changed_funcs:
        signals.append("python_function_modified")
    if kw_hits and (changed_funcs or changed_tests):
        strength = "strong"
    elif kw_hits or (changed_funcs and changed_tests):
        strength = "moderate"
    else:
        strength = "weak_no_keyword"
    return tuple(signals), strength


def _inspect_commit(repo_root: str, sha: str, *, is_shallow: bool) -> HistoricalCandidate:
    subject, body, author, ts = _commit_fields(repo_root, sha)
    parents = _get_commit_parents(repo_root, sha)
    is_root, is_merge = len(parents) == 0, len(parents) > 1
    selected_parent = parents[0] if parents else None
    limitations: list[str] = []
    if is_root:
        msg = "Shallow clone boundary: parent snapshot unavailable beyond shallow graft." if is_shallow else "Root commit has no parent snapshot; pre-fix comparison unsupported."
        return HistoricalCandidate(sha, parents, None, False, True, subject, body, author, ts, (), "weak_no_keyword", (), (), (), "unsupported", (msg,))
    assert selected_parent is not None
    if _resolve_commit_sha(repo_root, selected_parent) is None:
        msg = "Shallow clone boundary: parent commit object is unavailable." if is_shallow else f"Parent commit object '{selected_parent}' is missing."
        return HistoricalCandidate(sha, parents, selected_parent, is_merge, False, subject, body, author, ts, (), "weak_no_keyword", (), (), (), "unsupported", (msg,))
    if is_merge:
        limitations.append("first_parent_comparison: Merge commit compared against first parent only; does not establish behaviour relative to other merge parents.")
    all_files, rename_map, old_lns, new_lns = _parse_diff_status_and_hunks(repo_root, selected_parent, sha)
    py_files = [f for f in all_files if f.endswith(".py")]
    changed_tests = tuple(f for f in py_files if is_test_file(f))
    changed_funcs = _changed_functions_between(repo_root, selected_parent, sha, py_files, rename_map, old_lns, new_lns)
    signals, strength = _score_candidate_signals(subject, body, changed_funcs, changed_tests)
    if not any(s.startswith("keyword_match:") for s in signals):
        limitations.append("No explicit bug-fix keyword in commit message; retained conservatively as candidate.")
    renamed_pairs = tuple((old_p, new_p) for new_p, old_p in sorted(rename_map.items()))
    return HistoricalCandidate(
        sha, parents, selected_parent, is_merge, False, subject, body, author, ts,
        signals, strength, all_files, changed_funcs, changed_tests, "candidate", tuple(limitations), renamed_pairs,
    )


def _traverse_available_history(
    repo_root: str, head_sha: str, stop_sha: str | None, max_commits: int,
) -> tuple[list[str], tuple[str, ...]]:
    """Breadth-first traversal of reachable commits when git rev-list hits missing objects."""
    queue: deque[str] = deque([head_sha])
    visited: set[str] = set()
    shas: list[str] = []
    missing: list[str] = []
    while queue and len(shas) < max(1, int(max_commits)):
        cur = queue.popleft()
        if cur in visited or (stop_sha is not None and cur == stop_sha):
            continue
        visited.add(cur)
        if _resolve_commit_sha(repo_root, cur) is None:
            if cur not in missing:
                missing.append(cur)
            continue
        shas.append(cur)
        for p in _get_commit_parents(repo_root, cur):
            if p not in visited and (stop_sha is None or p != stop_sha):
                queue.append(p)
    return shas, tuple(missing)


def discover_historical_fix_candidates(
    repo_root: str, *, base_rev: str | None = None, head_rev: str = "HEAD", max_commits: int = 20,
) -> HistoricalDiscoveryResult:
    """Conservatively discover candidate historical fix commits using validated Git revisions."""
    validate_git_ref(head_rev)
    if base_rev is not None:
        validate_git_ref(base_rev)
    is_shallow = _is_shallow_repo(repo_root)
    limitations = ["Repository is a shallow clone; parent history beyond shallow boundary may be unavailable."] if is_shallow else []
    head_sha = _resolve_commit_sha(repo_root, head_rev)
    if head_sha is None:
        limitations.append(f"Target head revision '{head_rev}' could not be resolved in Git history.")
        return HistoricalDiscoveryResult(repo_root, base_rev, head_rev, is_shallow, (), tuple(limitations), False, (head_rev,))
    base_sha: str | None = None
    if base_rev is not None:
        base_sha = _resolve_commit_sha(repo_root, base_rev)
        if base_sha is None:
            limitations.append(f"Target base revision '{base_rev}' could not be resolved in Git history.")
            return HistoricalDiscoveryResult(repo_root, base_rev, head_rev, is_shallow, (), tuple(limitations), False, (base_rev,))
        if base_sha == head_sha:
            limitations.append("Identical base and head revisions; no historical commit range to inspect.")
            return HistoricalDiscoveryResult(repo_root, base_rev, head_rev, is_shallow, (), tuple(limitations))
    rev_spec = f"{base_rev}..{head_rev}" if base_rev is not None else head_rev
    log_res = _run_git(repo_root, ["rev-list", f"--max-count={max(1, int(max_commits))}", rev_spec])
    if log_res.returncode == 0:
        shas = [s.strip() for s in log_res.stdout.splitlines() if s.strip()]
        candidates = tuple(_inspect_commit(repo_root, sha, is_shallow=is_shallow) for sha in shas)
        return HistoricalDiscoveryResult(repo_root, base_rev, head_rev, is_shallow, candidates, tuple(limitations), not is_shallow, ())
    shas, missing = _traverse_available_history(repo_root, head_sha, base_sha, max_commits)
    limitations.append(f"Incomplete Git history enumeration for '{rev_spec}'; traversed {len(shas)} reachable commit(s) across available branches.")
    if missing:
        limitations.append(f"Missing Git commit object boundary: {', '.join(missing[:8])}.")
    candidates = tuple(_inspect_commit(repo_root, sha, is_shallow=is_shallow) for sha in shas)
    return HistoricalDiscoveryResult(repo_root, base_rev, head_rev, is_shallow, candidates, tuple(limitations), False, missing)


def reconstruct_commit_snapshots(
    repo_root: str, candidate: HistoricalCandidate, *, file_paths: tuple[str, ...] | None = None,
) -> tuple[HistoricalSnapshotPair, ...]:
    """Safely load read-only pre-fix and post-fix file contents for a historical candidate."""
    validate_git_ref(candidate.commit_sha)
    if candidate.selected_parent_sha is not None:
        validate_git_ref(candidate.selected_parent_sha)
    if candidate.status == "unsupported" or candidate.selected_parent_sha is None:
        reason = "; ".join(candidate.limitations) or "Parent snapshot unavailable."
        targets = file_paths or candidate.changed_files
        if not targets:
            return (HistoricalSnapshotPair("<commit>", candidate.selected_parent_sha, candidate.commit_sha, None, None, "unsupported", reason),)
        for fp in targets:
            validate_rel_path(fp)
        return tuple(HistoricalSnapshotPair(fp, candidate.selected_parent_sha, candidate.commit_sha, None, None, "unsupported", reason) for fp in targets)

    rename_map = {new_p: old_p for old_p, new_p in candidate.renamed_files}
    targets = file_paths or tuple(f for f in candidate.changed_files if f.endswith(".py"))
    pairs: list[HistoricalSnapshotPair] = []
    for rel in targets:
        validate_rel_path(rel)
        old_rel = rename_map.get(rel, rel)
        validate_rel_path(old_rel)
        old_src = get_file_at_revision(repo_root, candidate.selected_parent_sha, old_rel)
        new_src = get_file_at_revision(repo_root, candidate.commit_sha, rel)
        if old_src is not None and new_src is not None:
            st, lim = ("renamed", f"Renamed from {old_rel} to {rel}.") if old_rel != rel else ("loaded", "")
        elif old_src is None and new_src is not None:
            st, lim = "added", "File did not exist in parent snapshot."
        elif old_src is not None and new_src is None:
            st, lim = "deleted", "File was deleted in fix commit."
        else:
            st, lim = "unsupported", "File missing in both parent and fix snapshots."
        pairs.append(HistoricalSnapshotPair(rel, candidate.selected_parent_sha, candidate.commit_sha, old_src, new_src, st, lim, old_rel if old_rel != rel else None))
    return tuple(pairs)
