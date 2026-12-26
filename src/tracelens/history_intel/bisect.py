"""Semantic git bisect: binary search commit history for behavioural divergence."""

from __future__ import annotations

import ast
from dataclasses import dataclass
import subprocess
import textwrap
from typing import Any, Callable

from tracelens.contracts import DomainAssumption, SemanticVerdict, VerdictStatus
from tracelens.security import validate_git_ref, validate_rel_path
from tracelens.semantic.function_lift import compare_functions
from tracelens.semantic.replay import replay_function_in_subprocess
from tracelens.source.git_scope import get_file_at_revision


@dataclass(frozen=True)
class BisectStep:
    """One binary-search probe against a candidate commit."""

    commit: str
    status: VerdictStatus
    verified_witness: dict[str, Any] | None
    reason: str = ""
    snapshot_verified: bool = False


@dataclass(frozen=True)
class SemanticBisectResult:
    """Result of binary-searching good_rev..bad_rev for semantic divergence."""

    good_rev: str
    bad_rev: str
    file: str
    function_name: str
    first_bad_commit: str | None
    verified_witness: dict[str, Any] | None
    steps: tuple[BisectStep, ...]
    reason: str
    ambiguous_commits: tuple[str, ...] = ()
    full_dag: bool = False
    witness_snapshot_verified: bool = False


def _extract_function_src(src: str, func_name: str) -> tuple[str, str, bool] | None:
    """Extract top-level function or ClassName.method_name from source.

    Returns (dedented_src, bare_name, is_method) or None if not found.
    """
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None
    lines = src.splitlines(keepends=True)

    def _slice_node(node: ast.FunctionDef | ast.AsyncFunctionDef, dedent: bool) -> str:
        dec_lines = [d.lineno for d in node.decorator_list] if node.decorator_list else []
        start = min([node.lineno, *dec_lines])
        end = getattr(node, "end_lineno", node.lineno) or node.lineno
        raw = "".join(lines[start - 1 : end])
        return textwrap.dedent(raw) if dedent else raw

    if "." in func_name:
        cls_name, meth_name = func_name.split(".", 1)
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name == cls_name:
                for sub in node.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and sub.name == meth_name:
                        return _slice_node(sub, dedent=True), sub.name, True
        return None

    # Top-level exact match first
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func_name:
            return _slice_node(node, dedent=False), node.name, False

    # Fallback: walk classes for bare method name
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func_name:
            return _slice_node(node, dedent=True), node.name, True
    return None


def semantic_bisect(
    repo_root: str,
    good_rev: str,
    bad_rev: str,
    rel_path: str,
    func_name: str,
    assumptions: DomainAssumption | None = None,
    full_dag: bool = False,
    predicate: Callable[[str, str], SemanticVerdict] | None = None,
    witness_inputs: dict[str, Any] | None = None,
) -> SemanticBisectResult:
    """Binary-search good_rev..bad_rev to find the first commit where func_name diverges."""
    validate_git_ref(good_rev)
    validate_git_ref(bad_rev)
    validate_rel_path(rel_path)

    rev_cmd = ["git", "-C", repo_root, "rev-list"]
    if full_dag:
        rev_cmd.append("--topo-order")
    else:
        rev_cmd.append("--first-parent")
    rev_cmd.extend(["--reverse", f"{good_rev}..{bad_rev}", "--"])

    proc = subprocess.run(
        rev_cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "git rev-list failed")
    commits = [c.strip() for c in proc.stdout.splitlines() if c.strip()]
    if not commits:
        return SemanticBisectResult(
            good_rev=good_rev,
            bad_rev=bad_rev,
            file=rel_path,
            function_name=func_name,
            first_bad_commit=None,
            verified_witness=None,
            steps=(),
            reason="No commits between good_rev and bad_rev.",
            ambiguous_commits=(),
            full_dag=full_dag,
            witness_snapshot_verified=False,
        )

    good_file = get_file_at_revision(repo_root, good_rev, rel_path)
    good_ext = _extract_function_src(good_file, func_name) if good_file else None
    if good_ext is None:
        return SemanticBisectResult(
            good_rev=good_rev,
            bad_rev=bad_rev,
            file=rel_path,
            function_name=func_name,
            first_bad_commit=None,
            verified_witness=None,
            steps=(),
            reason=f"Function '{func_name}' not found in {rel_path} at {good_rev}.",
            ambiguous_commits=(),
            full_dag=full_dag,
            witness_snapshot_verified=False,
        )

    good_fn, bare_name, is_method = good_ext

    steps: list[BisectStep] = []
    ambiguous: list[str] = []
    probed: dict[int, tuple[VerdictStatus, dict[str, Any] | None, bool]] = {}
    best_idx: int | None = None
    best_witness: dict[str, Any] | None = None
    best_snapshot_verified = False
    max_probes = max(32, 4 * (len(commits).bit_length() + 2))

    def _probe(idx: int) -> tuple[VerdictStatus, dict[str, Any] | None, bool]:
        nonlocal best_idx, best_witness, best_snapshot_verified
        if idx in probed:
            return probed[idx]

        c = commits[idx]
        c_file = get_file_at_revision(repo_root, c, rel_path)
        c_ext = _extract_function_src(c_file, func_name) if c_file else None
        if c_ext is None:
            step = BisectStep(
                commit=c,
                status=VerdictStatus.UNKNOWN,
                verified_witness=None,
                reason=f"Symbol '{func_name}' missing or unparseable in {rel_path} at {c[:8]}.",
                snapshot_verified=False,
            )
            steps.append(step)
            if c not in ambiguous:
                ambiguous.append(c)
            probed[idx] = (VerdictStatus.UNKNOWN, None, False)
            return probed[idx]

        c_fn, _, c_is_method = c_ext
        if predicate is not None:
            verdict = predicate(good_fn, c_fn)
        else:
            verdict = compare_functions(good_fn, c_fn, assumptions=assumptions)

        status = verdict.status
        witness = verdict.verified_witness
        reason = verdict.reason
        snap_ok = False

        # Optional explicit witness replay against the exact commit tree snapshots.
        if witness_inputs is not None and status != VerdictStatus.DIFFERENT:
            replay = replay_function_in_subprocess(
                good_fn,
                c_fn,
                bare_name,
                witness_inputs,
                allow_safe_builtins=True,
                is_method=is_method or c_is_method,
            )
            if replay.error is None and replay.diverged:
                status = VerdictStatus.DIFFERENT
                witness = dict(witness_inputs)
                reason = "Explicit witness_inputs diverged on commit tree snapshot replay."
                snap_ok = True

        # Independently verify default-comparator witnesses against tree snapshots.
        if status == VerdictStatus.DIFFERENT and witness is not None and not snap_ok:
            if predicate is None:
                replay = replay_function_in_subprocess(
                    good_fn,
                    c_fn,
                    bare_name,
                    witness,
                    allow_safe_builtins=True,
                    is_method=is_method or c_is_method,
                )
                if replay.error is None and replay.diverged:
                    snap_ok = True
                else:
                    status = VerdictStatus.UNKNOWN
                    witness = None
                    reason = f"Witness failed tree snapshot verification: {replay.error or 'no divergence'}"
            else:
                snap_ok = True

        step = BisectStep(
            commit=c,
            status=status,
            verified_witness=witness,
            reason=reason,
            snapshot_verified=snap_ok,
        )
        steps.append(step)

        if status == VerdictStatus.DIFFERENT:
            if best_idx is None or idx < best_idx:
                best_idx = idx
                best_witness = witness
                best_snapshot_verified = snap_ok
        elif status in (VerdictStatus.UNKNOWN, VerdictStatus.UNSUPPORTED, VerdictStatus.ERROR):
            if c not in ambiguous:
                ambiguous.append(c)

        probed[idx] = (status, witness, snap_ok)
        return probed[idx]

    def _search(lo: int, hi: int) -> None:
        if lo > hi or len(probed) >= max_probes:
            return
        if best_idx is not None and lo >= best_idx:
            return
        mid = (lo + hi) // 2
        status, _, _ = _probe(mid)
        if status == VerdictStatus.DIFFERENT:
            _search(lo, mid - 1)
        elif status == VerdictStatus.EQUIVALENT:
            _search(mid + 1, hi)
        else:
            # Ambiguous (UNKNOWN/UNSUPPORTED/ERROR): never silently assume good!
            # Search earlier half for prior divergence, and later half if none found yet.
            _search(lo, mid - 1)
            if best_idx is None or best_idx > mid:
                _search(mid + 1, hi)

    _search(0, len(commits) - 1)

    first_bad = commits[best_idx] if best_idx is not None else None
    ambiguous_tuple = tuple(c for c in commits if c in set(ambiguous))

    if first_bad and ambiguous_tuple:
        summary_reason = (
            f"Identified diverging commit {first_bad[:8]} in {len(steps)} bisect steps "
            f"({len(ambiguous_tuple)} ambiguous commit(s) encountered)."
        )
    elif first_bad:
        summary_reason = f"Identified first diverging commit {first_bad[:8]} in {len(steps)} bisect steps."
    elif ambiguous_tuple:
        summary_reason = (
            f"Inconclusive: {len(ambiguous_tuple)} ambiguous (UNKNOWN/UNSUPPORTED) commit(s) "
            f"prevented full isolation across {len(steps)} steps."
        )
    else:
        summary_reason = f"No semantic divergence detected across {len(steps)} probed commits."

    return SemanticBisectResult(
        good_rev=good_rev,
        bad_rev=bad_rev,
        file=rel_path,
        function_name=func_name,
        first_bad_commit=first_bad,
        verified_witness=best_witness,
        steps=tuple(steps),
        reason=summary_reason,
        ambiguous_commits=ambiguous_tuple,
        full_dag=full_dag,
        witness_snapshot_verified=best_snapshot_verified,
    )
