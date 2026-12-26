"""Predictive Change-Impact Intelligence scorer (C1)."""

from __future__ import annotations

from collections import deque
import os
import pathlib
import re
import subprocess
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
    SymbolInfo,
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

    eff_source_change = precomputed_source_change if precomputed_source_change is not None else source_change
    eff_graph = precomputed_project_graph if precomputed_project_graph is not None else project_graph
    eff_tree_diff = precomputed_tree_diff if precomputed_tree_diff is not None else tree_diff
    eff_impact = precomputed_impact if precomputed_impact is not None else impact

    redaction = RedactionPolicy()
    limitations: list[str] = []
    is_git = _is_git_repo(repo_real)

    # Derive or compute Department A artifacts if not precomputed
    changed_map: dict[str, set[int]] = {}
    renames: dict[str, str] = {}
    if eff_source_change is not None:
        for fc in eff_source_change.files:
            nf = _norm_file(fc.rel_path) or fc.rel_path
            if fc.changed_lines:
                changed_map[nf] = set(fc.changed_lines)

    if is_git:
        if not changed_map or eff_tree_diff is None:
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
                limitations.append(f"Git diff scoping unavailable ({exc}); AST diff signal may be empty.")
    else:
        limitations.append("Target directory is not a Git repository; historical_churn_fix_freq is 0.0.")

    if eff_source_change is None:
        eff_source_change = discover_project(repo_real, changed_map=changed_map or None)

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

    if eff_graph is None:
        eff_graph = build_project_graph(repo_real)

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

    # -------------------------------------------------------------------------
    # Signal 1: ast_diff_magnitude (0.20)
    # -------------------------------------------------------------------------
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
        w = _EDIT_KIND_WEIGHTS.get(ekind, 15.0)
        f_tgt = _norm_file(ed.get("file_new") or ed.get("file_old"))
        s_tgt = ed.get("symbol_new") or ed.get("symbol_old")
        if not f_tgt:
            continue
        file_ast_weights[f_tgt] = file_ast_weights.get(f_tgt, 0.0) + w
        file_ast_details.setdefault(f_tgt, []).append(f"{ekind}:{s_tgt or '<module>'}")
        if s_tgt:
            ns = _norm_symbol(str(s_tgt)) or str(s_tgt)
            sym_ast_weights[(f_tgt, ns)] = sym_ast_weights.get((f_tgt, ns), 0.0) + w
            sym_ast_details.setdefault((f_tgt, ns), []).append(ekind)
        if ekind == "removed" and ed.get("symbol_old") and _in_src_scope(f_tgt, rel_src):
            removed_symbol_edits.append(ed)

    # Supplement with changed line counts for files without symbol-level AST edits
    for f_chg, lns in changed_map.items():
        nf = _norm_file(f_chg) or f_chg
        if nf not in file_ast_weights and lns:
            lw = min(40.0, len(lns) * 4.0)
            file_ast_weights[nf] = lw
            file_ast_details.setdefault(nf, []).append(f"{len(lns)} changed line(s)")

    # -------------------------------------------------------------------------
    # Signal 2: graph_blast_radius (0.25)
    # -------------------------------------------------------------------------
    rev_adj = _build_reverse_adj(eff_graph)
    directly_changed_set = set(eff_impact.directly_changed_symbols)
    affected_sym_set = set(eff_impact.affected_symbols)
    impact_affected_tests = tuple(sorted(set(eff_impact.affected_tests)))

    # -------------------------------------------------------------------------
    # Signal 3: mutation_survival_density (0.15)
    # -------------------------------------------------------------------------
    mut_file_counts: dict[str, list[int]] = {}  # file -> [survived, total]
    mut_line_records: list[tuple[str, int, MutantStatus]] = []
    if not mutation_results:
        limitations.append("Mutation testing not run; mutation_survival_density is 0.0.")
    else:
        for mr in mutation_results:
            mf = _norm_file(mr.site.file) or mr.site.file
            counts = mut_file_counts.setdefault(mf, [0, 0])
            counts[1] += 1
            if mr.status == MutantStatus.SURVIVED:
                counts[0] += 1
            mut_line_records.append((mf, int(mr.site.lineno), mr.status))

    # -------------------------------------------------------------------------
    # Signal 4: semantic_divergence_risk (0.15)
    # -------------------------------------------------------------------------
    sem_file_scores: dict[str, list[float]] = {}
    sem_sym_entries: list[tuple[str, str | None, int | None, float, str]] = []
    if not semantic_verdicts:
        limitations.append("No semantic verdicts available; semantic_divergence_risk is 0.0.")
    else:
        for idx, verdict in enumerate(semantic_verdicts):
            meta = semantic_metadata[idx] if idx < len(semantic_metadata) else {}
            vf = _norm_file(meta.get("file")) if isinstance(meta, dict) else None
            vsym = (meta.get("symbol") or meta.get("context")) if isinstance(meta, dict) else None
            vlin = meta.get("lineno") if isinstance(meta, dict) else None
            if verdict.status == VerdictStatus.DIFFERENT:
                rscore = 100.0 if verdict.verified_witness is not None else 85.0
            elif verdict.status in (VerdictStatus.UNKNOWN, VerdictStatus.UNSUPPORTED, VerdictStatus.ERROR):
                rscore = 55.0
            else:
                rscore = 0.0
            if vf:
                sem_file_scores.setdefault(vf, []).append(rscore)
                sem_sym_entries.append(
                    (
                        vf,
                        str(vsym) if vsym is not None else None,
                        int(vlin) if isinstance(vlin, int) else None,
                        rscore,
                        verdict.status.value,
                    )
                )

    # -------------------------------------------------------------------------
    # Signal 5: runtime_hotspot_score (0.10)
    # -------------------------------------------------------------------------
    rt_sym_execs: dict[tuple[str, str], int] = {}
    rt_sym_excs: dict[tuple[str, str], int] = {}
    rt_sym_durs: dict[tuple[str, str], list[float]] = {}
    rt_file_execs: dict[str, int] = {}
    rt_file_excs: dict[str, int] = {}
    rt_file_durs: dict[str, list[float]] = {}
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
                rt_sym_execs[key] = rt_sym_execs.get(key, 0) + 1
                rt_file_execs[nf] = rt_file_execs.get(nf, 0) + 1
                seen_fn_in_run.add(key)
                seen_file_in_run.add(nf)
            if rec.duration_ms is not None:
                for key in seen_fn_in_run:
                    rt_sym_durs.setdefault(key, []).append(float(rec.duration_ms))
                for nf in seen_file_in_run:
                    rt_file_durs.setdefault(nf, []).append(float(rec.duration_ms))
            for exc in rec.exceptions:
                if not isinstance(exc, dict):
                    continue
                ef = _norm_file(exc.get("file"))
                efn = exc.get("func")
                if ef:
                    rt_file_excs[ef] = rt_file_excs.get(ef, 0) + 1
                    if efn:
                        ekey = (ef, str(efn))
                        rt_sym_excs[ekey] = rt_sym_excs.get(ekey, 0) + 1

    max_sym_execs = max(rt_sym_execs.values(), default=0)
    max_file_execs = max(rt_file_execs.values(), default=0)
    all_rt_durs = [d for ds in rt_file_durs.values() for d in ds]
    max_rt_dur = max(all_rt_durs, default=0.0)

    # -------------------------------------------------------------------------
    # Signal 6: historical_churn_fix_freq (0.15)
    # -------------------------------------------------------------------------
    churn_touches: dict[str, int] = {}
    churn_fixes: dict[str, int] = {}
    churn_commit_count = 0
    if is_git:
        churn_touches, churn_fixes, churn_commit_count, churn_lim = _collect_git_churn(
            repo_real, head_rev, rel_src, max_commits
        )
        if churn_lim:
            limitations.append(churn_lim)

    def _file_churn_score(nf: str) -> tuple[float, str]:
        if churn_commit_count <= 0:
            return 0.0, "No git commit history available"
        t = churn_touches.get(nf, 0)
        fx = churn_fixes.get(nf, 0)
        if t == 0 and fx == 0:
            return 0.0, f"0 touches in last {churn_commit_count} commit(s)"
        touch_part = min(50.0, (t / churn_commit_count) * 100.0)
        fix_part = min(50.0, fx * 25.0)
        return _clamp_score(touch_part + fix_part), (
            f"{t} commit touch(es), {fx} fix-keyword commit(s) in last {churn_commit_count} commit(s)"
        )

    # -------------------------------------------------------------------------
    # Score symbols
    # -------------------------------------------------------------------------
    symbol_scores_list: list[SymbolRiskScore] = []
    symbol_scores_by_file: dict[str, list[SymbolRiskScore]] = {}

    def _score_symbol(
        qualname: str,
        kind: str,
        rel_file: str,
        lineno: int,
        end_lineno: int,
        *,
        is_removed: bool = False,
    ) -> SymbolRiskScore:
        nf = _norm_file(rel_file) or rel_file
        short_sym = _norm_symbol(qualname) or qualname

        # 1. ast_diff_magnitude
        ast_raw = sym_ast_weights.get((nf, short_sym), 0.0)
        ast_kinds = sym_ast_details.get((nf, short_sym), [])
        if ast_raw == 0.0 and "." in short_sym:
            bare = short_sym.rsplit(".", 1)[1]
            ast_raw = sym_ast_weights.get((nf, bare), 0.0)
            ast_kinds = sym_ast_details.get((nf, bare), [])
        if ast_raw == 0.0 and nf in changed_map:
            overlap = [ln for ln in changed_map[nf] if lineno <= ln <= end_lineno]
            if overlap:
                ast_raw = min(40.0, len(overlap) * 6.0)
                ast_kinds = [f"{len(overlap)} changed line(s)"]
        ast_score = _clamp_score(ast_raw)
        ast_detail = (
            f"AST edits: {', '.join(dict.fromkeys(ast_kinds))}"
            if ast_kinds
            else "No AST edits on symbol"
        )

        # 2. graph_blast_radius
        if not is_removed and qualname in eff_graph.symbols:
            direct_deps, all_deps, sym_tests = _reverse_dependents(qualname, rev_adj, eff_graph)
        else:
            direct_deps, all_deps, sym_tests = set(), set(), ()
        is_direct_impact = qualname in directly_changed_set
        is_trans_impact = qualname in affected_sym_set
        fan_in_part = min(60.0, len(all_deps) * 12.0 + len(direct_deps) * 8.0)
        impact_bonus = 0.0
        if is_direct_impact:
            impact_bonus = 40.0
        elif is_trans_impact:
            depth = max(1, len(eff_impact.impact_paths.get(qualname, ())) - 1)
            impact_bonus = max(10.0, 30.0 - 5.0 * (depth - 1))
        graph_score = _clamp_score(fan_in_part + impact_bonus)
        combined_tests = tuple(
            sorted(set(sym_tests) | (set(impact_affected_tests) if is_direct_impact else set()))
        )
        graph_detail = (
            f"{len(direct_deps)} direct caller(s), {len(all_deps)} reverse dependent(s), "
            f"{len(combined_tests)} affected test(s)"
            + (", directly changed" if is_direct_impact else (", impacted" if is_trans_impact else ""))
        )

        # 3. mutation_survival_density
        if not mutation_results:
            mut_score = 0.0
            mut_detail = "Mutation testing not run"
        else:
            sym_muts = [
                st
                for mf, mln, st in mut_line_records
                if mf == nf and lineno <= mln <= end_lineno
            ]
            if sym_muts:
                surv = sum(1 for st in sym_muts if st == MutantStatus.SURVIVED)
                mut_score = _clamp_score(100.0 * (surv / len(sym_muts)))
                mut_detail = f"{surv}/{len(sym_muts)} mutants survived in symbol span"
            else:
                mut_score = 0.0
                mut_detail = "0 mutants in symbol span"

        # 4. semantic_divergence_risk
        if not semantic_verdicts:
            sem_score = 0.0
            sem_detail = "No semantic verdicts available"
        else:
            matched_sem: list[tuple[float, str]] = []
            for vf, vsym, vlin, rscore, vst in sem_sym_entries:
                if vf != nf:
                    continue
                if vsym and _symbols_match(short_sym, vsym):
                    matched_sem.append((rscore, vst))
                elif vlin is not None and lineno <= vlin <= end_lineno:
                    matched_sem.append((rscore, vst))
            if matched_sem:
                sem_score = _clamp_score(sum(s for s, _ in matched_sem) / len(matched_sem))
                statuses = ", ".join(sorted({st for _, st in matched_sem}))
                sem_detail = f"Matched {len(matched_sem)} verdict(s): {statuses}"
            else:
                sem_score = 0.0
                sem_detail = "No semantic verdicts matched symbol"

        # 5. runtime_hotspot_score
        if not runtime_records:
            rt_score = 0.0
            rt_detail = "No runtime records available"
        else:
            exec_cnt = 0
            exc_cnt = 0
            durs: list[float] = []
            for (rf, rfn), cnt in rt_sym_execs.items():
                if rf == nf and _symbols_match(short_sym, rfn):
                    exec_cnt += cnt
            for (rf, rfn), cnt in rt_sym_excs.items():
                if rf == nf and _symbols_match(short_sym, rfn):
                    exc_cnt += cnt
            for (rf, rfn), ds in rt_sym_durs.items():
                if rf == nf and _symbols_match(short_sym, rfn):
                    durs.extend(ds)
            freq_part = (45.0 * exec_cnt / max_sym_execs) if (max_sym_execs > 0 and exec_cnt > 0) else 0.0
            exc_part = min(45.0, exc_cnt * 35.0)
            dur_part = (
                (10.0 * (sum(durs) / len(durs)) / max_rt_dur)
                if (durs and max_rt_dur > 0.0)
                else 0.0
            )
            rt_score = _clamp_score(freq_part + exc_part + dur_part)
            rt_detail = (
                f"{exec_cnt} execution(s), {exc_cnt} exception(s)"
                if (exec_cnt or exc_cnt)
                else "Not observed in runtime traces"
            )

        # 6. historical_churn_fix_freq
        churn_score, churn_detail = _file_churn_score(nf)

        factors = (
            RiskFactor(
                name="ast_diff_magnitude",
                score=ast_score,
                weight=_SIGNAL_WEIGHTS["ast_diff_magnitude"],
                detail=ast_detail,
            ),
            RiskFactor(
                name="graph_blast_radius",
                score=graph_score,
                weight=_SIGNAL_WEIGHTS["graph_blast_radius"],
                detail=graph_detail,
            ),
            RiskFactor(
                name="mutation_survival_density",
                score=mut_score,
                weight=_SIGNAL_WEIGHTS["mutation_survival_density"],
                detail=mut_detail,
            ),
            RiskFactor(
                name="semantic_divergence_risk",
                score=sem_score,
                weight=_SIGNAL_WEIGHTS["semantic_divergence_risk"],
                detail=sem_detail,
            ),
            RiskFactor(
                name="runtime_hotspot_score",
                score=rt_score,
                weight=_SIGNAL_WEIGHTS["runtime_hotspot_score"],
                detail=rt_detail,
            ),
            RiskFactor(
                name="historical_churn_fix_freq",
                score=churn_score,
                weight=_SIGNAL_WEIGHTS["historical_churn_fix_freq"],
                detail=churn_detail,
            ),
        )
        total = _clamp_score(sum(f.score * f.weight for f in factors))
        return SymbolRiskScore(
            symbol=short_sym,
            file=nf,
            lineno=lineno,
            score=total,
            risk_tier=_risk_tier(total),
            factors=factors,
            affected_tests=combined_tests,
        )

    for qn, sinfo in sorted(eff_graph.symbols.items()):
        if sinfo.kind not in ("function", "method", "class"):
            continue
        nf = _norm_file(sinfo.file) or sinfo.file
        if not _in_src_scope(nf, rel_src):
            continue
        srs = _score_symbol(qn, sinfo.kind, nf, sinfo.lineno, sinfo.end_lineno)
        symbol_scores_list.append(srs)
        symbol_scores_by_file.setdefault(nf, []).append(srs)

    for ed in removed_symbol_edits:
        nf = _norm_file(ed.get("file_old")) or ""
        sym_old = str(ed.get("symbol_old", ""))
        if not nf or not sym_old:
            continue
        ln = int(ed.get("lineno_old") or 1)
        srs = _score_symbol(sym_old, "removed", nf, ln, ln, is_removed=True)
        symbol_scores_list.append(srs)
        symbol_scores_by_file.setdefault(nf, []).append(srs)

    symbol_scores_list.sort(key=lambda s: (-s.score, s.file, s.lineno, s.symbol))

    # -------------------------------------------------------------------------
    # Score files
    # -------------------------------------------------------------------------
    candidate_files: set[str] = set()
    for fc in eff_source_change.files:
        nf = _norm_file(fc.rel_path) or fc.rel_path
        if _in_src_scope(nf, rel_src):
            candidate_files.add(nf)
    for nf in file_ast_weights:
        if _in_src_scope(nf, rel_src):
            candidate_files.add(nf)
    for nf in symbol_scores_by_file:
        candidate_files.add(nf)

    file_scores_list: list[dict[str, Any]] = []
    for nf in sorted(candidate_files):
        file_syms = symbol_scores_by_file.get(nf, [])

        # 1. File ast_diff_magnitude
        f_ast = _clamp_score(file_ast_weights.get(nf, 0.0))
        f_ast_details = file_ast_details.get(nf, [])
        f_ast_detail = (
            f"Edits: {', '.join(dict.fromkeys(f_ast_details[:6]))}"
            if f_ast_details
            else "No AST edits in file"
        )

        # 2. File graph_blast_radius
        mod_syms = [s for s in eff_graph.symbols.values() if (_norm_file(s.file) or s.file) == nf]
        file_rev_deps: set[str] = set()
        file_tests: set[str] = set()
        for ms in mod_syms:
            _, deps, tfiles = _reverse_dependents(ms.qualname, rev_adj, eff_graph)
            file_rev_deps.update(deps)
            file_tests.update(tfiles)
        f_changed = nf in {(_norm_file(p) or p) for p in eff_impact.changed_files}
        f_affected = nf in {(_norm_file(p) or p) for p in eff_impact.affected_files}
        if f_changed:
            file_tests.update(impact_affected_tests)
        max_sym_graph = max((f.score for s in file_syms for f in s.factors if f.name == "graph_blast_radius"), default=0.0)
        f_graph_raw = max(
            max_sym_graph,
            min(60.0, len(file_rev_deps) * 10.0) + (40.0 if f_changed else (20.0 if f_affected else 0.0)),
        )
        f_graph = _clamp_score(f_graph_raw)
        f_graph_detail = (
            f"{len(file_rev_deps)} reverse dependent(s), {len(file_tests)} affected test(s)"
            + (", changed file" if f_changed else (", impacted file" if f_affected else ""))
        )

        # 3. File mutation_survival_density
        if not mutation_results:
            f_mut = 0.0
            f_mut_detail = "Mutation testing not run"
        elif nf in mut_file_counts and mut_file_counts[nf][1] > 0:
            surv, tot = mut_file_counts[nf]
            f_mut = _clamp_score(100.0 * (surv / tot))
            f_mut_detail = f"{surv}/{tot} mutants survived in file"
        else:
            f_mut = 0.0
            f_mut_detail = "0 mutants evaluated in file"

        # 4. File semantic_divergence_risk
        if not semantic_verdicts:
            f_sem = 0.0
            f_sem_detail = "No semantic verdicts available"
        elif nf in sem_file_scores and sem_file_scores[nf]:
            f_sem = _clamp_score(sum(sem_file_scores[nf]) / len(sem_file_scores[nf]))
            f_sem_detail = f"{len(sem_file_scores[nf])} semantic verdict(s) evaluated"
        else:
            f_sem = 0.0
            f_sem_detail = "No semantic verdicts matched file"

        # 5. File runtime_hotspot_score
        if not runtime_records:
            f_rt = 0.0
            f_rt_detail = "No runtime records available"
        else:
            f_execs = rt_file_execs.get(nf, 0)
            f_excs = rt_file_excs.get(nf, 0)
            f_durs = rt_file_durs.get(nf, [])
            freq_p = (45.0 * f_execs / max_file_execs) if (max_file_execs > 0 and f_execs > 0) else 0.0
            exc_p = min(45.0, f_excs * 35.0)
            dur_p = (10.0 * (sum(f_durs) / len(f_durs)) / max_rt_dur) if (f_durs and max_rt_dur > 0.0) else 0.0
            f_rt = _clamp_score(freq_p + exc_p + dur_p)
            f_rt_detail = (
                f"{f_execs} execution(s), {f_excs} exception(s)"
                if (f_execs or f_excs)
                else "Not observed in runtime traces"
            )

        # 6. File historical_churn_fix_freq
        f_churn, f_churn_detail = _file_churn_score(nf)

        f_factors = [
            RiskFactor("ast_diff_magnitude", f_ast, _SIGNAL_WEIGHTS["ast_diff_magnitude"], f_ast_detail).to_dict(),
            RiskFactor("graph_blast_radius", f_graph, _SIGNAL_WEIGHTS["graph_blast_radius"], f_graph_detail).to_dict(),
            RiskFactor("mutation_survival_density", f_mut, _SIGNAL_WEIGHTS["mutation_survival_density"], f_mut_detail).to_dict(),
            RiskFactor("semantic_divergence_risk", f_sem, _SIGNAL_WEIGHTS["semantic_divergence_risk"], f_sem_detail).to_dict(),
            RiskFactor("runtime_hotspot_score", f_rt, _SIGNAL_WEIGHTS["runtime_hotspot_score"], f_rt_detail).to_dict(),
            RiskFactor("historical_churn_fix_freq", f_churn, _SIGNAL_WEIGHTS["historical_churn_fix_freq"], f_churn_detail).to_dict(),
        ]
        f_total = _clamp_score(sum(fd["score"] * fd["weight"] for fd in f_factors))
        top_syms = [
            s.symbol for s in sorted(file_syms, key=lambda item: (-item.score, item.symbol))[:5]
        ]
        file_scores_list.append(
            {
                "file": nf,
                "score": f_total,
                "risk_tier": _risk_tier(f_total),
                "factors": f_factors,
                "symbol_count": len(file_syms),
                "top_symbols": top_syms,
                "affected_tests": sorted(file_tests),
                "churn_commits": churn_touches.get(nf, 0),
                "fix_commits": churn_fixes.get(nf, 0),
            }
        )

    file_scores_list.sort(key=lambda item: (-item["score"], item["file"]))

    # -------------------------------------------------------------------------
    # Recommended actions
    # -------------------------------------------------------------------------
    actions: list[str] = []
    high_risk_syms = [s for s in symbol_scores_list if s.risk_tier in ("critical", "high")]
    for s in high_risk_syms[:5]:
        top_factor = max(s.factors, key=lambda f: f.score * f.weight)
        if s.affected_tests:
            actions.append(
                f"Prioritize {s.risk_tier}-risk symbol '{s.file}:{s.symbol}' (score={s.score:.1f}, "
                f"primary={top_factor.name}) and run affected tests: {', '.join(s.affected_tests[:5])}."
            )
        else:
            actions.append(
                f"Add targeted regression tests for {s.risk_tier}-risk symbol '{s.file}:{s.symbol}' "
                f"(score={s.score:.1f}, primary={top_factor.name}; 0 affected tests mapped)."
            )

    if mutation_results:
        surv_files = [nf for nf, (surv, _) in sorted(mut_file_counts.items()) if surv > 0]
        if surv_files:
            actions.append(
                f"Kill surviving mutants in high-risk file(s): {', '.join(surv_files[:5])}."
            )
    if semantic_verdicts and any(v.status == VerdictStatus.DIFFERENT for v in semantic_verdicts):
        actions.append(
            "Verify semantic divergence witnesses against intended specification or add replay assertions."
        )
    if not actions and file_scores_list:
        top_f = file_scores_list[0]
        actions.append(
            f"Review top-ranked file '{top_f['file']}' (score={top_f['score']:.1f}, tier={top_f['risk_tier']})."
        )
    if not actions:
        actions.append("No Python source files in scope to prioritize.")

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
