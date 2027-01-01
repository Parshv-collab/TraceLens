"""Predictive Change-Impact Intelligence scorer (C1)."""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
from collections import deque
from dataclasses import dataclass
from typing import Any, Sequence

from tracelens.contracts import (
    ExecutionRecord,
    MutantStatus,
    MutationResult,
    PredictiveImpactReport,
    RiskFactor,
    SemanticVerdict,
    SourceChangeSet,
    SymbolRiskScore,
    VerdictStatus,
)
from tracelens.security import (
    RedactionPolicy,
    get_git_revision,
    safe_resolve_under,
    validate_git_ref,
    validate_rel_path,
)
from tracelens.source.ast_diff import diff_source_trees
from tracelens.source.discovery import discover_project
from tracelens.source.git_scope import (
    changed_lines,
    changed_renames,
    get_file_at_revision,
    is_test_file,
)
from tracelens.source.graph import (
    ChangeImpact,
    ProjectGraph,
    build_project_graph,
    compute_change_impact,
)

# Normalized signal weights (sum == 1.00)
_SIGNAL_WEIGHTS: dict[str, float] = {
    "ast_diff_magnitude": 0.20,
    "graph_blast_radius": 0.25,
    "mutation_survival_density": 0.15,
    "semantic_divergence_risk": 0.15,
    "runtime_hotspot_score": 0.10,
    "historical_churn_fix_freq": 0.15,
}

_EDIT_KIND_WEIGHTS: dict[str, float] = {
    "signature_changed": 45.0,
    "added": 35.0,
    "removed": 35.0,
    "body_modified": 30.0,
    "renamed": 20.0,
    "moved": 15.0,
}

_FIX_KEYWORD_RE = re.compile(
    r"\b(?:fix|fixes|fixed|fixing|bug|bugfix|revert|reverted|hotfix|regression)\b",
    re.IGNORECASE,
)


def _norm_file(path: str | None) -> str | None:
    if not path or not isinstance(path, str):
        return None
    norm = path.strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm or None


def _norm_symbol(symbol: str | None) -> str | None:
    if not symbol or not isinstance(symbol, str):
        return None
    s = symbol.strip()
    if s.endswith("()"):
        s = s[:-2]
    if ":" in s:
        s = s.split(":", 1)[1]
    return s or None


def _symbols_match(sym_a: str | None, sym_b: str | None) -> bool:
    na = _norm_symbol(sym_a)
    nb = _norm_symbol(sym_b)
    if not na or not nb:
        return False
    if na == nb:
        return True
    if "." in na and "." not in nb and na.rsplit(".", 1)[1] == nb:
        return True
    if "." in nb and "." not in na and nb.rsplit(".", 1)[1] == na:
        return True
    return False


def _in_src_scope(rel_path: str, rel_src: str) -> bool:
    nf = _norm_file(rel_path) or rel_path
    if is_test_file(nf):
        return False
    if rel_src == ".":
        return True
    return nf == rel_src or nf.startswith(rel_src + "/")


def _risk_tier(score: float) -> str:
    if score >= 75.0:
        return "critical"
    if score >= 50.0:
        return "high"
    if score >= 25.0:
        return "medium"
    return "low"


def _clamp_score(value: float) -> float:
    return round(max(0.0, min(100.0, float(value))), 2)


def _is_git_repo(repo_real: str) -> bool:
    if get_git_revision(repo_real) is not None:
        return True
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


def _read_text_safe(path: str) -> str | None:
    try:
        return pathlib.Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _collect_git_churn(
    repo_real: str,
    head_rev: str,
    rel_src: str,
    max_commits: int,
) -> tuple[dict[str, int], dict[str, int], int, str | None]:
    """Return (touches_by_file, fix_touches_by_file, commit_count, limitation_or_none)."""
    cmd = [
        "git",
        "-C",
        repo_real,
        "log",
        f"-n{max_commits}",
        "--format=__TL_COMMIT__%H\x1f%s",
        "--name-only",
        head_rev,
        "--",
    ]
    if rel_src != ".":
        cmd.append(rel_src)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {}, {}, 0, f"Git history inspection failed ({exc}); historical_churn_fix_freq is 0.0."

    if proc.returncode != 0:
        msg = (proc.stderr.strip() or "git log failed").splitlines()[0]
        return {}, {}, 0, f"Git history unavailable ({msg}); historical_churn_fix_freq is 0.0."

    touches: dict[str, int] = {}
    fix_touches: dict[str, int] = {}
    commit_count = 0
    cur_is_fix = False
    seen_in_commit: set[str] = set()

    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("__TL_COMMIT__"):
            commit_count += 1
            seen_in_commit = set()
            payload = line[len("__TL_COMMIT__") :]
            subject = payload.split("\x1f", 1)[1] if "\x1f" in payload else ""
            cur_is_fix = bool(_FIX_KEYWORD_RE.search(subject))
            continue
        nf = _norm_file(line)
        if not nf or not nf.endswith(".py") or nf in seen_in_commit:
            continue
        seen_in_commit.add(nf)
        touches[nf] = touches.get(nf, 0) + 1
        if cur_is_fix:
            fix_touches[nf] = fix_touches.get(nf, 0) + 1

    if commit_count == 0:
        return touches, fix_touches, 0, "Git history has 0 matching commits; historical_churn_fix_freq is 0.0."
    return touches, fix_touches, commit_count, None


def _build_reverse_adj(graph: ProjectGraph) -> dict[str, set[str]]:
    """Build reverse dependency map (symbol_or_module -> direct dependents)."""
    rev_adj: dict[str, set[str]] = {}

    def _add(target: str, dependent: str) -> None:
        if target in graph.symbols and dependent in graph.symbols and target != dependent:
            rev_adj.setdefault(target, set()).add(dependent)

    for caller, callee, _ in graph.call_edges:
        _add(callee, caller)
        if callee.endswith(".__init__"):
            _add(callee[: -len(".__init__")], caller)

    for cls_q, bases in graph.class_bases.items():
        for b in bases:
            _add(b, cls_q)

    for sym_q, info in graph.symbols.items():
        if info.kind == "method" and ":" in sym_q and "." in sym_q.split(":", 1)[1]:
            cls_q = sym_q.rsplit(".", 1)[0]
            _add(cls_q, sym_q)

    for mod_q, imp_targets in graph.imports.items():
        for tgt in imp_targets:
            _add(tgt, mod_q)

    return rev_adj


def _reverse_dependents(
    start_sym: str,
    rev_adj: dict[str, set[str]],
    graph: ProjectGraph,
) -> tuple[set[str], set[str], tuple[str, ...]]:
    """Return (direct_dependents, all_reverse_dependents, affected_test_files)."""
    direct = set(rev_adj.get(start_sym, ()))
    visited: set[str] = set()
    q: deque[str] = deque(sorted(direct))
    while q:
        cur = q.popleft()
        if cur in visited:
            continue
        visited.add(cur)
        for nxt in sorted(rev_adj.get(cur, ())):
            if nxt not in visited and nxt != start_sym:
                q.append(nxt)

    tests: set[str] = set()
    for dep in visited:
        sinfo = graph.symbols.get(dep)
        if sinfo is not None:
            nf = _norm_file(sinfo.file) or sinfo.file
            if is_test_file(nf):
                tests.add(nf)
    return direct, visited, tuple(sorted(tests))


@dataclass(frozen=True)
class _AstSignal:
    sym_weights: dict[tuple[str, str], float]
    sym_details: dict[tuple[str, str], list[str]]
    file_weights: dict[str, float]
    file_details: dict[str, list[str]]
    removed_edits: list[dict[str, Any]]


@dataclass(frozen=True)
class _MutationSignal:
    file_counts: dict[str, list[int]]
    line_records: list[tuple[str, int, MutantStatus]]


@dataclass(frozen=True)
class _SemanticSignal:
    file_scores: dict[str, list[float]]
    sym_entries: list[tuple[str, str | None, int | None, float, str]]


@dataclass(frozen=True)
class _RuntimeSignal:
    sym_execs: dict[tuple[str, str], int]
    sym_excs: dict[tuple[str, str], int]
    sym_durs: dict[tuple[str, str], list[float]]
    file_execs: dict[str, int]
    file_excs: dict[str, int]
    file_durs: dict[str, list[float]]
    max_sym_execs: int
    max_file_execs: int
    max_duration: float


@dataclass(frozen=True)
class _ChurnSignal:
    touches: dict[str, int]
    fixes: dict[str, int]
    commit_count: int


@dataclass(frozen=True)
class _ScoringContext:
    rel_src: str
    eff_source_change: SourceChangeSet
    eff_graph: ProjectGraph
    eff_impact: ChangeImpact
    rev_adj: dict[str, set[str]]
    directly_changed_set: set[str]
    affected_sym_set: set[str]
    impact_affected_tests: tuple[str, ...]
    changed_map: dict[str, set[int]]
    ast_signal: _AstSignal
    mutation_results: Sequence[MutationResult]
    mutation_signal: _MutationSignal
    semantic_verdicts: Sequence[SemanticVerdict]
    semantic_signal: _SemanticSignal
    runtime_records: Sequence[ExecutionRecord]
    runtime_signal: _RuntimeSignal
    churn_signal: _ChurnSignal


def _validate_impact_inputs(
    repo_root: str,
    base_rev: str,
    head_rev: str,
    src: str,
    max_commits: int,
) -> tuple[str, str]:
    if not isinstance(repo_root, str) or not repo_root or "\x00" in repo_root:
        raise ValueError("Invalid repo_root path")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in repo_root):
        raise ValueError("repo_root contains forbidden control characters")
    repo_real = os.path.realpath(repo_root)
    if not os.path.isdir(repo_real):
        raise FileNotFoundError(f"Repository directory not found: {repo_root}")

    validate_git_ref(base_rev)
    validate_git_ref(head_rev)
    if not isinstance(src, str) or not src:
        raise ValueError(f"Invalid src path: {src!r}")
    if src != ".":
        validate_rel_path(src)
    src_abs = safe_resolve_under(repo_real, src)
    rel_src = "." if src_abs == repo_real else os.path.relpath(src_abs, repo_real).replace(os.sep, "/")

    if not isinstance(max_commits, int) or isinstance(max_commits, bool) or max_commits < 1:
        raise ValueError("max_commits must be a positive integer")
    return repo_real, rel_src


def _prepare_source_artifacts(
    repo_real: str,
    base_rev: str,
    head_rev: str,
    rel_src: str,
    source_change: SourceChangeSet | None,
    tree_diff: dict[str, Any] | None,
    limitations: list[str],
) -> tuple[bool, SourceChangeSet, dict[str, Any], dict[str, set[int]], dict[str, str]]:
    """Resolve git scope, source change and tree diff while recording limitations."""
    is_git = _is_git_repo(repo_real)
    changed_map: dict[str, set[int]] = {}
    renames: dict[str, str] = {}
    if source_change is not None:
        for fc in source_change.files:
            nf = _norm_file(fc.rel_path) or fc.rel_path
            if fc.changed_lines:
                changed_map[nf] = set(fc.changed_lines)

    if is_git:
        if not changed_map or tree_diff is None:
            try:
                head_arg = head_rev if base_rev != head_rev else None
                renames = changed_renames(repo_real, base=base_rev, head=head_arg, src=rel_src)
                if not changed_map:
                    changed_map = changed_lines(
                        repo_real,
                        base=base_rev,
                        src=rel_src,
                        head=head_arg,
                        include_deletions=True,
                        detect_renames=True,
                    )
            except RuntimeError as exc:
                limitations.append(
                    f"Git diff scoping unavailable ({exc}); AST diff signal may be empty."
                )
    else:
        limitations.append("Target directory is not a Git repository; historical_churn_fix_freq is 0.0.")

    eff_source_change = source_change
    if eff_source_change is None:
        eff_source_change = discover_project(repo_real, changed_map=changed_map or None)

    eff_tree_diff = tree_diff
    if eff_tree_diff is None:
        if is_git and changed_map:
            reverse_renames = {v: k for k, v in renames.items()}
            old_tree_files: dict[str, str] = {}
            new_tree_files: dict[str, str] = {}
            for rel_p in sorted(changed_map):
                old_p = reverse_renames.get(rel_p, rel_p)
                o_txt = get_file_at_revision(repo_real, base_rev, old_p)
                if o_txt is not None:
                    old_tree_files[old_p] = o_txt
                if base_rev != head_rev:
                    n_txt = get_file_at_revision(repo_real, head_rev, rel_p)
                else:
                    n_txt = _read_text_safe(os.path.join(repo_real, rel_p))
                if n_txt is not None:
                    new_tree_files[rel_p] = n_txt
            eff_tree_diff = (
                diff_source_trees(old_tree_files, new_tree_files)
                if (old_tree_files or new_tree_files)
                else {"file_diffs": {}, "cross_file_moves": [], "edits": []}
            )
        else:
            eff_tree_diff = {"file_diffs": {}, "cross_file_moves": [], "edits": []}
    return is_git, eff_source_change, eff_tree_diff, changed_map, renames


def _prepare_graph_and_impact(
    repo_real: str,
    project_graph: ProjectGraph | None,
    eff_tree_diff: dict[str, Any],
    eff_impact: ChangeImpact | None,
    changed_map: dict[str, set[int]],
) -> tuple[ProjectGraph, ChangeImpact]:
    eff_graph = project_graph if project_graph is not None else build_project_graph(repo_real)
    if eff_impact is None:
        changed_sym_hints: list[str] = []
        for ed in eff_tree_diff.get("edits", ()):
            if ed.get("edit_kind") in ("body_modified", "signature_changed", "renamed", "added", "removed", "moved"):
                sym_cand = ed.get("symbol_new") or ed.get("symbol_old")
                if sym_cand:
                    changed_sym_hints.append(str(sym_cand))
        eff_impact = compute_change_impact(
            eff_graph,
            changed_map,
            changed_symbols=tuple(dict.fromkeys(changed_sym_hints)),
        )
    return eff_graph, eff_impact


def _collect_ast_signal(
    eff_tree_diff: dict[str, Any],
    changed_map: dict[str, set[int]],
    rel_src: str,
) -> _AstSignal:
    sym_ast_weights: dict[tuple[str, str], float] = {}
    sym_ast_details: dict[tuple[str, str], list[str]] = {}
    file_ast_weights: dict[str, float] = {}
    file_ast_details: dict[str, list[str]] = {}
    removed_symbol_edits: list[dict[str, Any]] = []

    raw_edits = list(eff_tree_diff.get("edits") or ())
    if not raw_edits and isinstance(eff_tree_diff.get("file_diffs"), dict):
        for fd in eff_tree_diff["file_diffs"].values():
            if isinstance(fd, dict):
                raw_edits.extend(fd.get("edits") or ())

    for ed in raw_edits:
        if not isinstance(ed, dict):
            continue
        ekind = str(ed.get("edit_kind", ""))
        weight = _EDIT_KIND_WEIGHTS.get(ekind, 15.0)
        f_tgt = _norm_file(ed.get("file_new") or ed.get("file_old"))
        s_tgt = ed.get("symbol_new") or ed.get("symbol_old")
        if not f_tgt:
            continue
        file_ast_weights[f_tgt] = file_ast_weights.get(f_tgt, 0.0) + weight
        file_ast_details.setdefault(f_tgt, []).append(f"{ekind}:{s_tgt or '<module>'}")
        if s_tgt:
            ns = _norm_symbol(str(s_tgt)) or str(s_tgt)
            sym_ast_weights[(f_tgt, ns)] = sym_ast_weights.get((f_tgt, ns), 0.0) + weight
            sym_ast_details.setdefault((f_tgt, ns), []).append(ekind)
        if ekind == "removed" and ed.get("symbol_old") and _in_src_scope(f_tgt, rel_src):
            removed_symbol_edits.append(ed)

    for f_chg, lns in changed_map.items():
        nf = _norm_file(f_chg) or f_chg
        if nf not in file_ast_weights and lns:
            file_ast_weights[nf] = min(40.0, len(lns) * 4.0)
            file_ast_details.setdefault(nf, []).append(f"{len(lns)} changed line(s)")

    return _AstSignal(
        sym_weights=sym_ast_weights,
        sym_details=sym_ast_details,
        file_weights=file_ast_weights,
        file_details=file_ast_details,
        removed_edits=removed_symbol_edits,
    )


def _collect_mutation_signal(
    mutation_results: Sequence[MutationResult],
    limitations: list[str],
) -> _MutationSignal:
    file_counts: dict[str, list[int]] = {}
    line_records: list[tuple[str, int, MutantStatus]] = []
    if not mutation_results:
        limitations.append("Mutation testing not run; mutation_survival_density is 0.0.")
    else:
        for mr in mutation_results:
            mf = _norm_file(mr.site.file) or mr.site.file
            counts = file_counts.setdefault(mf, [0, 0])
            counts[1] += 1
            if mr.status == MutantStatus.SURVIVED:
                counts[0] += 1
            line_records.append((mf, int(mr.site.lineno), mr.status))
    return _MutationSignal(file_counts=file_counts, line_records=line_records)


def _collect_semantic_signal(
    semantic_verdicts: Sequence[SemanticVerdict],
    semantic_metadata: Sequence[dict[str, Any]],
    limitations: list[str],
) -> _SemanticSignal:
    file_scores: dict[str, list[float]] = {}
    sym_entries: list[tuple[str, str | None, int | None, float, str]] = []
    if not semantic_verdicts:
        limitations.append("No semantic verdicts available; semantic_divergence_risk is 0.0.")
    else:
        for idx, verdict in enumerate(semantic_verdicts):
            meta = semantic_metadata[idx] if idx < len(semantic_metadata) else {}
            vf = _norm_file(meta.get("file")) if isinstance(meta, dict) else None
            vsym = (meta.get("symbol") or meta.get("context")) if isinstance(meta, dict) else None
            vlin = meta.get("lineno") if isinstance(meta, dict) else None
            if verdict.status == VerdictStatus.DIFFERENT:
                risk_score = 100.0 if verdict.verified_witness is not None else 85.0
            elif verdict.status in (VerdictStatus.UNKNOWN, VerdictStatus.UNSUPPORTED, VerdictStatus.ERROR):
                risk_score = 55.0
            else:
                risk_score = 0.0
            if vf:
                file_scores.setdefault(vf, []).append(risk_score)
                sym_entries.append(
                    (
                        vf,
                        str(vsym) if vsym is not None else None,
                        int(vlin) if isinstance(vlin, int) else None,
                        risk_score,
                        verdict.status.value,
                    )
                )
    return _SemanticSignal(file_scores=file_scores, sym_entries=sym_entries)


def _collect_runtime_signal(
    runtime_records: Sequence[ExecutionRecord],
    limitations: list[str],
) -> _RuntimeSignal:
    sym_execs: dict[tuple[str, str], int] = {}
    sym_excs: dict[tuple[str, str], int] = {}
    sym_durs: dict[tuple[str, str], list[float]] = {}
    file_execs: dict[str, int] = {}
    file_excs: dict[str, int] = {}
    file_durs: dict[str, list[float]] = {}
    if not runtime_records:
        limitations.append("No runtime execution records provided; runtime_hotspot_score is 0.0.")
    else:
        for rec in runtime_records:
            seen_fn_in_run: set[tuple[str, str]] = set()
            seen_file_in_run: set[str] = set()
            for fn_file, fn_name in rec.functions_executed:
                nf = _norm_file(fn_file)
                if not nf:
                    continue
                key = (nf, str(fn_name))
                sym_execs[key] = sym_execs.get(key, 0) + 1
                file_execs[nf] = file_execs.get(nf, 0) + 1
                seen_fn_in_run.add(key)
                seen_file_in_run.add(nf)
            if rec.duration_ms is not None:
                for key in seen_fn_in_run:
                    sym_durs.setdefault(key, []).append(float(rec.duration_ms))
                for nf in seen_file_in_run:
                    file_durs.setdefault(nf, []).append(float(rec.duration_ms))
            for exc in rec.exceptions:
                if not isinstance(exc, dict):
                    continue
                ef = _norm_file(exc.get("file"))
                efn = exc.get("func")
                if ef:
                    file_excs[ef] = file_excs.get(ef, 0) + 1
                    if efn:
                        ekey = (ef, str(efn))
                        sym_excs[ekey] = sym_excs.get(ekey, 0) + 1

    max_sym_execs = max(sym_execs.values(), default=0)
    max_file_execs = max(file_execs.values(), default=0)
    all_durations = [d for ds in file_durs.values() for d in ds]
    return _RuntimeSignal(
        sym_execs=sym_execs,
        sym_excs=sym_excs,
        sym_durs=sym_durs,
        file_execs=file_execs,
        file_excs=file_excs,
        file_durs=file_durs,
        max_sym_execs=max_sym_execs,
        max_file_execs=max_file_execs,
        max_duration=max(all_durations, default=0.0),
    )


def _collect_churn_signal(
    repo_real: str,
    head_rev: str,
    rel_src: str,
    max_commits: int,
    is_git: bool,
    limitations: list[str],
) -> _ChurnSignal:
    touches: dict[str, int] = {}
    fixes: dict[str, int] = {}
    commit_count = 0
    if is_git:
        touches, fixes, commit_count, churn_lim = _collect_git_churn(
            repo_real, head_rev, rel_src, max_commits
        )
        if churn_lim:
            limitations.append(churn_lim)
    return _ChurnSignal(touches=touches, fixes=fixes, commit_count=commit_count)


def _file_churn_score(nf: str, churn: _ChurnSignal) -> tuple[float, str]:
    if churn.commit_count <= 0:
        return 0.0, "No git commit history available"
    touches = churn.touches.get(nf, 0)
    fixes = churn.fixes.get(nf, 0)
    if touches == 0 and fixes == 0:
        return 0.0, f"0 touches in last {churn.commit_count} commit(s)"
    touch_part = min(50.0, (touches / churn.commit_count) * 100.0)
    fix_part = min(50.0, fixes * 25.0)
    return _clamp_score(touch_part + fix_part), (
        f"{touches} commit touch(es), {fixes} fix-keyword commit(s) "
        f"in last {churn.commit_count} commit(s)"
    )


def _symbol_ast_factor(
    nf: str,
    short_sym: str,
    lineno: int,
    end_lineno: int,
    changed_map: dict[str, set[int]],
    ast_signal: _AstSignal,
) -> tuple[float, str]:
    ast_raw = ast_signal.sym_weights.get((nf, short_sym), 0.0)
    ast_kinds = ast_signal.sym_details.get((nf, short_sym), [])
    if ast_raw == 0.0 and "." in short_sym:
        bare = short_sym.rsplit(".", 1)[1]
        ast_raw = ast_signal.sym_weights.get((nf, bare), 0.0)
        ast_kinds = ast_signal.sym_details.get((nf, bare), [])
    if ast_raw == 0.0 and nf in changed_map:
        overlap = [ln for ln in changed_map[nf] if lineno <= ln <= end_lineno]
        if overlap:
            ast_raw = min(40.0, len(overlap) * 6.0)
            ast_kinds = [f"{len(overlap)} changed line(s)"]
    detail = (
        f"AST edits: {', '.join(dict.fromkeys(ast_kinds))}"
        if ast_kinds
        else "No AST edits on symbol"
    )
    return _clamp_score(ast_raw), detail


def _symbol_graph_factor(
    qualname: str,
    is_removed: bool,
    ctx: _ScoringContext,
) -> tuple[float, str, tuple[str, ...]]:
    if not is_removed and qualname in ctx.eff_graph.symbols:
        direct_deps, all_deps, sym_tests = _reverse_dependents(qualname, ctx.rev_adj, ctx.eff_graph)
    else:
        direct_deps, all_deps, sym_tests = set(), set(), ()
    is_direct_impact = qualname in ctx.directly_changed_set
    is_trans_impact = qualname in ctx.affected_sym_set
    fan_in_part = min(60.0, len(all_deps) * 12.0 + len(direct_deps) * 8.0)
    impact_bonus = 0.0
    if is_direct_impact:
        impact_bonus = 40.0
    elif is_trans_impact:
        depth = max(1, len(ctx.eff_impact.impact_paths.get(qualname, ())) - 1)
        impact_bonus = max(10.0, 30.0 - 5.0 * (depth - 1))
    combined_tests = tuple(
        sorted(set(sym_tests) | (set(ctx.impact_affected_tests) if is_direct_impact else set()))
    )
    detail = (
        f"{len(direct_deps)} direct caller(s), {len(all_deps)} reverse dependent(s), "
        f"{len(combined_tests)} affected test(s)"
        + (", directly changed" if is_direct_impact else (", impacted" if is_trans_impact else ""))
    )
    return _clamp_score(fan_in_part + impact_bonus), detail, combined_tests


def _symbol_mutation_factor(
    nf: str,
    lineno: int,
    end_lineno: int,
    ctx: _ScoringContext,
) -> tuple[float, str]:
    if not ctx.mutation_results:
        return 0.0, "Mutation testing not run"
    sym_muts = [
        status
        for mf, mln, status in ctx.mutation_signal.line_records
        if mf == nf and lineno <= mln <= end_lineno
    ]
    if not sym_muts:
        return 0.0, "0 mutants in symbol span"
    survived = sum(1 for status in sym_muts if status == MutantStatus.SURVIVED)
    return _clamp_score(100.0 * (survived / len(sym_muts))), (
        f"{survived}/{len(sym_muts)} mutants survived in symbol span"
    )


def _symbol_semantic_factor(
    nf: str,
    short_sym: str,
    lineno: int,
    end_lineno: int,
    ctx: _ScoringContext,
) -> tuple[float, str]:
    if not ctx.semantic_verdicts:
        return 0.0, "No semantic verdicts available"
    matched_sem: list[tuple[float, str]] = []
    for vf, vsym, vlin, risk_score, verdict_status in ctx.semantic_signal.sym_entries:
        if vf != nf:
            continue
        if vsym and _symbols_match(short_sym, vsym):
            matched_sem.append((risk_score, verdict_status))
        elif vlin is not None and lineno <= vlin <= end_lineno:
            matched_sem.append((risk_score, verdict_status))
    if not matched_sem:
        return 0.0, "No semantic verdicts matched symbol"
    statuses = ", ".join(sorted({status for _, status in matched_sem}))
    return _clamp_score(sum(score for score, _ in matched_sem) / len(matched_sem)), (
        f"Matched {len(matched_sem)} verdict(s): {statuses}"
    )


def _symbol_runtime_factor(
    nf: str,
    short_sym: str,
    ctx: _ScoringContext,
) -> tuple[float, str]:
    if not ctx.runtime_records:
        return 0.0, "No runtime records available"
    runtime = ctx.runtime_signal
    exec_cnt = 0
    exc_cnt = 0
    durations: list[float] = []
    for (rf, rfn), count in runtime.sym_execs.items():
        if rf == nf and _symbols_match(short_sym, rfn):
            exec_cnt += count
    for (rf, rfn), count in runtime.sym_excs.items():
        if rf == nf and _symbols_match(short_sym, rfn):
            exc_cnt += count
    for (rf, rfn), ds in runtime.sym_durs.items():
        if rf == nf and _symbols_match(short_sym, rfn):
            durations.extend(ds)
    freq_part = (
        45.0 * exec_cnt / runtime.max_sym_execs
        if (runtime.max_sym_execs > 0 and exec_cnt > 0)
        else 0.0
    )
    exc_part = min(45.0, exc_cnt * 35.0)
    dur_part = (
        10.0 * (sum(durations) / len(durations)) / runtime.max_duration
        if (durations and runtime.max_duration > 0.0)
        else 0.0
    )
    detail = (
        f"{exec_cnt} execution(s), {exc_cnt} exception(s)"
        if (exec_cnt or exc_cnt)
        else "Not observed in runtime traces"
    )
    return _clamp_score(freq_part + exc_part + dur_part), detail


def _score_symbol(
    ctx: _ScoringContext,
    qualname: str,
    rel_file: str,
    lineno: int,
    end_lineno: int,
    *,
    is_removed: bool = False,
) -> SymbolRiskScore:
    nf = _norm_file(rel_file) or rel_file
    short_sym = _norm_symbol(qualname) or qualname

    ast_score, ast_detail = _symbol_ast_factor(
        nf, short_sym, lineno, end_lineno, ctx.changed_map, ctx.ast_signal
    )
    graph_score, graph_detail, combined_tests = _symbol_graph_factor(qualname, is_removed, ctx)
    mut_score, mut_detail = _symbol_mutation_factor(nf, lineno, end_lineno, ctx)
    sem_score, sem_detail = _symbol_semantic_factor(nf, short_sym, lineno, end_lineno, ctx)
    rt_score, rt_detail = _symbol_runtime_factor(nf, short_sym, ctx)
    churn_score, churn_detail = _file_churn_score(nf, ctx.churn_signal)

    factors = (
        RiskFactor("ast_diff_magnitude", ast_score, _SIGNAL_WEIGHTS["ast_diff_magnitude"], ast_detail),
        RiskFactor("graph_blast_radius", graph_score, _SIGNAL_WEIGHTS["graph_blast_radius"], graph_detail),
        RiskFactor(
            "mutation_survival_density",
            mut_score,
            _SIGNAL_WEIGHTS["mutation_survival_density"],
            mut_detail,
        ),
        RiskFactor(
            "semantic_divergence_risk",
            sem_score,
            _SIGNAL_WEIGHTS["semantic_divergence_risk"],
            sem_detail,
        ),
        RiskFactor("runtime_hotspot_score", rt_score, _SIGNAL_WEIGHTS["runtime_hotspot_score"], rt_detail),
        RiskFactor(
            "historical_churn_fix_freq",
            churn_score,
            _SIGNAL_WEIGHTS["historical_churn_fix_freq"],
            churn_detail,
        ),
    )
    total = _clamp_score(sum(factor.score * factor.weight for factor in factors))
    return SymbolRiskScore(
        symbol=short_sym,
        file=nf,
        lineno=lineno,
        score=total,
        risk_tier=_risk_tier(total),
        factors=factors,
        affected_tests=combined_tests,
    )


def _build_symbol_scores(
    ctx: _ScoringContext,
) -> tuple[list[SymbolRiskScore], dict[str, list[SymbolRiskScore]]]:
    symbol_scores_list: list[SymbolRiskScore] = []
    symbol_scores_by_file: dict[str, list[SymbolRiskScore]] = {}

    for qualname, symbol_info in sorted(ctx.eff_graph.symbols.items()):
        if symbol_info.kind not in ("function", "method", "class"):
            continue
        nf = _norm_file(symbol_info.file) or symbol_info.file
        if not _in_src_scope(nf, ctx.rel_src):
            continue
        score = _score_symbol(ctx, qualname, nf, symbol_info.lineno, symbol_info.end_lineno)
        symbol_scores_list.append(score)
        symbol_scores_by_file.setdefault(nf, []).append(score)

    for edit in ctx.ast_signal.removed_edits:
        nf = _norm_file(edit.get("file_old")) or ""
        sym_old = str(edit.get("symbol_old", ""))
        if not nf or not sym_old:
            continue
        lineno = int(edit.get("lineno_old") or 1)
        score = _score_symbol(ctx, sym_old, nf, lineno, lineno, is_removed=True)
        symbol_scores_list.append(score)
        symbol_scores_by_file.setdefault(nf, []).append(score)

    symbol_scores_list.sort(key=lambda s: (-s.score, s.file, s.lineno, s.symbol))
    return symbol_scores_list, symbol_scores_by_file


def _file_ast_factor(nf: str, ctx: _ScoringContext) -> tuple[float, str]:
    score = _clamp_score(ctx.ast_signal.file_weights.get(nf, 0.0))
    details = ctx.ast_signal.file_details.get(nf, [])
    detail = (
        f"Edits: {', '.join(dict.fromkeys(details[:6]))}"
        if details
        else "No AST edits in file"
    )
    return score, detail


def _file_graph_factor(
    nf: str,
    file_syms: list[SymbolRiskScore],
    ctx: _ScoringContext,
    changed_files: set[str],
    affected_files: set[str],
) -> tuple[float, str, set[str]]:
    mod_syms = [
        s for s in ctx.eff_graph.symbols.values()
        if (_norm_file(s.file) or s.file) == nf
    ]
    file_rev_deps: set[str] = set()
    file_tests: set[str] = set()
    for symbol in mod_syms:
        _, deps, test_files = _reverse_dependents(symbol.qualname, ctx.rev_adj, ctx.eff_graph)
        file_rev_deps.update(deps)
        file_tests.update(test_files)

    is_changed = nf in changed_files
    is_affected = nf in affected_files
    if is_changed:
        file_tests.update(ctx.impact_affected_tests)

    max_sym_graph = max(
        (
            factor.score
            for sym in file_syms
            for factor in sym.factors
            if factor.name == "graph_blast_radius"
        ),
        default=0.0,
    )
    graph_raw = max(
        max_sym_graph,
        min(60.0, len(file_rev_deps) * 10.0)
        + (40.0 if is_changed else (20.0 if is_affected else 0.0)),
    )
    detail = (
        f"{len(file_rev_deps)} reverse dependent(s), {len(file_tests)} affected test(s)"
        + (", changed file" if is_changed else (", impacted file" if is_affected else ""))
    )
    return _clamp_score(graph_raw), detail, file_tests


def _file_mutation_factor(nf: str, ctx: _ScoringContext) -> tuple[float, str]:
    if not ctx.mutation_results:
        return 0.0, "Mutation testing not run"
    file_counts = ctx.mutation_signal.file_counts
    if nf in file_counts and file_counts[nf][1] > 0:
        survived, total = file_counts[nf]
        return _clamp_score(100.0 * (survived / total)), (
            f"{survived}/{total} mutants survived in file"
        )
    return 0.0, "0 mutants evaluated in file"


def _file_semantic_factor(nf: str, ctx: _ScoringContext) -> tuple[float, str]:
    if not ctx.semantic_verdicts:
        return 0.0, "No semantic verdicts available"
    file_scores = ctx.semantic_signal.file_scores
    if nf in file_scores and file_scores[nf]:
        score_values = file_scores[nf]
        return _clamp_score(sum(score_values) / len(score_values)), (
            f"{len(score_values)} semantic verdict(s) evaluated"
        )
    return 0.0, "No semantic verdicts matched file"


def _file_runtime_factor(nf: str, ctx: _ScoringContext) -> tuple[float, str]:
    if not ctx.runtime_records:
        return 0.0, "No runtime records available"
    runtime = ctx.runtime_signal
    exec_count = runtime.file_execs.get(nf, 0)
    exc_count = runtime.file_excs.get(nf, 0)
    durations = runtime.file_durs.get(nf, [])
    freq_part = (
        45.0 * exec_count / runtime.max_file_execs
        if (runtime.max_file_execs > 0 and exec_count > 0)
        else 0.0
    )
    exc_part = min(45.0, exc_count * 35.0)
    dur_part = (
        10.0 * (sum(durations) / len(durations)) / runtime.max_duration
        if (durations and runtime.max_duration > 0.0)
        else 0.0
    )
    detail = (
        f"{exec_count} execution(s), {exc_count} exception(s)"
        if (exec_count or exc_count)
        else "Not observed in runtime traces"
    )
    return _clamp_score(freq_part + exc_part + dur_part), detail


def _score_file_entry(
    nf: str,
    file_syms: list[SymbolRiskScore],
    ctx: _ScoringContext,
    changed_files: set[str],
    affected_files: set[str],
) -> dict[str, Any]:
    f_ast, f_ast_detail = _file_ast_factor(nf, ctx)
    f_graph, f_graph_detail, file_tests = _file_graph_factor(
        nf, file_syms, ctx, changed_files, affected_files
    )
    f_mut, f_mut_detail = _file_mutation_factor(nf, ctx)
    f_sem, f_sem_detail = _file_semantic_factor(nf, ctx)
    f_rt, f_rt_detail = _file_runtime_factor(nf, ctx)
    f_churn, f_churn_detail = _file_churn_score(nf, ctx.churn_signal)

    factors = [
        RiskFactor("ast_diff_magnitude", f_ast, _SIGNAL_WEIGHTS["ast_diff_magnitude"], f_ast_detail).to_dict(),
        RiskFactor("graph_blast_radius", f_graph, _SIGNAL_WEIGHTS["graph_blast_radius"], f_graph_detail).to_dict(),
        RiskFactor(
            "mutation_survival_density",
            f_mut,
            _SIGNAL_WEIGHTS["mutation_survival_density"],
            f_mut_detail,
        ).to_dict(),
        RiskFactor(
            "semantic_divergence_risk",
            f_sem,
            _SIGNAL_WEIGHTS["semantic_divergence_risk"],
            f_sem_detail,
        ).to_dict(),
        RiskFactor(
            "runtime_hotspot_score",
            f_rt,
            _SIGNAL_WEIGHTS["runtime_hotspot_score"],
            f_rt_detail,
        ).to_dict(),
        RiskFactor(
            "historical_churn_fix_freq",
            f_churn,
            _SIGNAL_WEIGHTS["historical_churn_fix_freq"],
            f_churn_detail,
        ).to_dict(),
    ]
    total = _clamp_score(sum(factor["score"] * factor["weight"] for factor in factors))
    top_symbols = [
        symbol.symbol
        for symbol in sorted(file_syms, key=lambda item: (-item.score, item.symbol))[:5]
    ]
    return {
        "file": nf,
        "score": total,
        "risk_tier": _risk_tier(total),
        "factors": factors,
        "symbol_count": len(file_syms),
        "top_symbols": top_symbols,
        "affected_tests": sorted(file_tests),
        "churn_commits": ctx.churn_signal.touches.get(nf, 0),
        "fix_commits": ctx.churn_signal.fixes.get(nf, 0),
    }


def _build_file_scores(
    ctx: _ScoringContext,
    symbol_scores_by_file: dict[str, list[SymbolRiskScore]],
) -> list[dict[str, Any]]:
    candidate_files: set[str] = set()
    for file_change in ctx.eff_source_change.files:
        nf = _norm_file(file_change.rel_path) or file_change.rel_path
        if _in_src_scope(nf, ctx.rel_src):
            candidate_files.add(nf)
    for nf in ctx.ast_signal.file_weights:
        if _in_src_scope(nf, ctx.rel_src):
            candidate_files.add(nf)
    for nf in symbol_scores_by_file:
        candidate_files.add(nf)

    changed_files = {(_norm_file(p) or p) for p in ctx.eff_impact.changed_files}
    affected_files = {(_norm_file(p) or p) for p in ctx.eff_impact.affected_files}
    file_scores_list = [
        _score_file_entry(
            nf,
            symbol_scores_by_file.get(nf, []),
            ctx,
            changed_files,
            affected_files,
        )
        for nf in sorted(candidate_files)
    ]
    file_scores_list.sort(key=lambda item: (-item["score"], item["file"]))
    return file_scores_list


def _build_recommended_actions(
    symbol_scores_list: list[SymbolRiskScore],
    file_scores_list: list[dict[str, Any]],
    ctx: _ScoringContext,
) -> list[str]:
    actions: list[str] = []
    high_risk_syms = [s for s in symbol_scores_list if s.risk_tier in ("critical", "high")]
    for symbol_score in high_risk_syms[:5]:
        top_factor = max(symbol_score.factors, key=lambda factor: factor.score * factor.weight)
        if symbol_score.affected_tests:
            actions.append(
                f"Prioritize {symbol_score.risk_tier}-risk symbol "
                f"'{symbol_score.file}:{symbol_score.symbol}' (score={symbol_score.score:.1f}, "
                f"primary={top_factor.name}) and run affected tests: "
                f"{', '.join(symbol_score.affected_tests[:5])}."
            )
        else:
            actions.append(
                f"Add targeted regression tests for {symbol_score.risk_tier}-risk symbol "
                f"'{symbol_score.file}:{symbol_score.symbol}' "
                f"(score={symbol_score.score:.1f}, primary={top_factor.name}; 0 affected tests mapped)."
            )

    if ctx.mutation_results:
        surv_files = [
            nf
            for nf, (survived, _) in sorted(ctx.mutation_signal.file_counts.items())
            if survived > 0
        ]
        if surv_files:
            actions.append(f"Kill surviving mutants in high-risk file(s): {', '.join(surv_files[:5])}.")
    if ctx.semantic_verdicts and any(
        verdict.status == VerdictStatus.DIFFERENT for verdict in ctx.semantic_verdicts
    ):
        actions.append(
            "Verify semantic divergence witnesses against intended specification or add replay assertions."
        )
    if not actions and file_scores_list:
        top_file = file_scores_list[0]
        actions.append(
            f"Review top-ranked file '{top_file['file']}' "
            f"(score={top_file['score']:.1f}, tier={top_file['risk_tier']})."
        )
    if not actions:
        actions.append("No Python source files in scope to prioritize.")
    return actions


def compute_predictive_impact(
    repo_root: str,
    base_rev: str = "HEAD",
    head_rev: str = "HEAD",
    src: str = ".",
    *,
    source_change: SourceChangeSet | None = None,
    project_graph: ProjectGraph | None = None,
    tree_diff: dict[str, Any] | None = None,
    impact: ChangeImpact | None = None,
    runtime_records: Sequence[ExecutionRecord] = (),
    mutation_results: Sequence[MutationResult] = (),
    semantic_verdicts: Sequence[SemanticVerdict] = (),
    semantic_metadata: Sequence[dict[str, Any]] = (),
    max_commits: int = 20,
    precomputed_source_change: SourceChangeSet | None = None,
    precomputed_project_graph: ProjectGraph | None = None,
    precomputed_tree_diff: dict[str, Any] | None = None,
    precomputed_impact: ChangeImpact | None = None,
) -> PredictiveImpactReport:
    """Compute predictive change-impact risk scores across 6 normalized signals (C1).

    Strictly AST/graph/git-read-only (`allow_execution=False` safe); never executes target code.
    """
    repo_real, rel_src = _validate_impact_inputs(
        repo_root, base_rev, head_rev, src, max_commits
    )
    redaction = RedactionPolicy()
    limitations: list[str] = []

    eff_source_change = (
        precomputed_source_change if precomputed_source_change is not None else source_change
    )
    eff_graph = precomputed_project_graph if precomputed_project_graph is not None else project_graph
    eff_tree_diff = precomputed_tree_diff if precomputed_tree_diff is not None else tree_diff
    eff_impact = precomputed_impact if precomputed_impact is not None else impact

    is_git, eff_source_change, eff_tree_diff, changed_map, _renames = _prepare_source_artifacts(
        repo_real, base_rev, head_rev, rel_src, eff_source_change, eff_tree_diff, limitations
    )
    eff_graph, eff_impact = _prepare_graph_and_impact(
        repo_real, eff_graph, eff_tree_diff, eff_impact, changed_map
    )

    ast_signal = _collect_ast_signal(eff_tree_diff, changed_map, rel_src)
    mutation_signal = _collect_mutation_signal(mutation_results, limitations)
    semantic_signal = _collect_semantic_signal(semantic_verdicts, semantic_metadata, limitations)
    runtime_signal = _collect_runtime_signal(runtime_records, limitations)
    churn_signal = _collect_churn_signal(
        repo_real, head_rev, rel_src, max_commits, is_git, limitations
    )

    ctx = _ScoringContext(
        rel_src=rel_src,
        eff_source_change=eff_source_change,
        eff_graph=eff_graph,
        eff_impact=eff_impact,
        rev_adj=_build_reverse_adj(eff_graph),
        directly_changed_set=set(eff_impact.directly_changed_symbols),
        affected_sym_set=set(eff_impact.affected_symbols),
        impact_affected_tests=tuple(sorted(set(eff_impact.affected_tests))),
        changed_map=changed_map,
        ast_signal=ast_signal,
        mutation_results=mutation_results,
        mutation_signal=mutation_signal,
        semantic_verdicts=semantic_verdicts,
        semantic_signal=semantic_signal,
        runtime_records=runtime_records,
        runtime_signal=runtime_signal,
        churn_signal=churn_signal,
    )
    symbol_scores_list, symbol_scores_by_file = _build_symbol_scores(ctx)
    file_scores_list = _build_file_scores(ctx, symbol_scores_by_file)
    actions = _build_recommended_actions(symbol_scores_list, file_scores_list, ctx)

    clean_limitations = tuple(
        dict.fromkeys(redaction.redact_text(msg) for msg in limitations if msg)
    )
    return PredictiveImpactReport(
        repo_root=repo_real,
        base_rev=base_rev,
        head_rev=head_rev,
        file_scores=tuple(file_scores_list),
        symbol_scores=tuple(symbol_scores_list),
        recommended_actions=tuple(dict.fromkeys(redaction.redact_text(a) for a in actions)),
        limitations=clean_limitations,
    )
