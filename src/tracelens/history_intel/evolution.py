"""Historical Intelligence (Area E): multi-commit symbol evolution tracking."""

from __future__ import annotations

from dataclasses import dataclass
import posixpath
import subprocess
from typing import Any

from tracelens.contracts import DomainAssumption, SemanticVerdict, VerdictStatus, _dataclass_to_dict
from tracelens.history_intel.commits import (
    _classify_verdict,
    _extract_callables,
    _parse_raw_diff_hunks,
    _safe_commit_metadata,
    _verify_span_in_diff,
)
from tracelens.security import validate_git_ref, validate_rel_path
from tracelens.semantic.function_lift import compare_functions
from tracelens.semantic.replay import replay_function_in_subprocess
from tracelens.source.ast_diff import diff_ast_sources, diff_source_trees
from tracelens.source.git_scope import (
    changed_lines,
    changed_renames,
    get_file_at_revision,
    get_raw_diff,
)


@dataclass(frozen=True)
class SymbolEvolutionStep:
    """One commit-level evolution step for a tracked function or ClassName.method_name."""

    commit: str
    author_date: str
    subject: str
    file_old: str
    file_new: str
    symbol_old: str
    symbol_new: str
    classification: str
    verdict: SemanticVerdict | None
    verified_witness: dict[str, Any] | None

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class SymbolEvolutionTimeline:
    """Multi-commit behavioural evolution timeline for a single symbol."""

    file: str
    symbol: str
    base_rev: str
    head_rev: str
    steps: tuple[SymbolEvolutionStep, ...]
    first_diverging_commit: str | None
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


def _git_rev_exists(repo_root: str, rev: str) -> bool:
    proc = subprocess.run(
        ["git", "-C", repo_root, "rev-parse", "--verify", rev],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        check=False,
    )
    return proc.returncode == 0


def _compare_and_verify_step(
    repo_root: str,
    prev_rev: str,
    commit_sha: str,
    old_path: str,
    new_path: str,
    old_sym: str,
    new_sym: str,
    old_src: str,
    new_src: str,
    old_span: tuple[int, int],
    new_span: tuple[int, int],
    old_fn_src: str,
    new_fn_src: str,
    assumptions: DomainAssumption | None,
) -> tuple[str, SemanticVerdict, dict[str, Any] | None]:
    raw_diff = get_raw_diff(repo_root, base=prev_rev, head=commit_sha, detect_renames=True, unified=0)
    old_hunks, new_hunks, _ = _parse_raw_diff_hunks(raw_diff)
    diff_ok = _verify_span_in_diff(
        old_path,
        new_path,
        old_span,
        new_span,
        old_fn_src,
        new_fn_src,
        old_src,
        new_src,
        old_hunks,
        new_hunks,
    )
    verdict = compare_functions(old_fn_src, new_fn_src, assumptions=assumptions)

    verified_witness: dict[str, Any] | None = None
    if verdict.status == VerdictStatus.DIFFERENT and verdict.verified_witness is not None and diff_ok:
        is_method = "." in old_sym or "." in new_sym
        bare_old = old_sym.rsplit(".", 1)[-1]
        bare_new = new_sym.rsplit(".", 1)[-1]
        replay = replay_function_in_subprocess(
            old_fn_src,
            new_fn_src,
            bare_old,
            verdict.verified_witness,
            allow_safe_builtins=True,
            func_name_new=bare_new,
            is_method=is_method,
        )
        if replay.error is None and replay.diverged:
            verified_witness = dict(verdict.verified_witness)
        else:
            verdict = SemanticVerdict(
                expr_old=verdict.expr_old,
                expr_new=verdict.expr_new,
                status=VerdictStatus.UNKNOWN,
                reason=f"Evolution witness failed replay verification: {replay.error or 'no divergence'}",
                assumptions=verdict.assumptions,
                solver_backend=verdict.solver_backend,
                solver_candidate=verdict.solver_candidate,
                replay_outcome=replay,
                domain_summary=verdict.domain_summary,
                path_count=verdict.path_count,
                exceptions_modelled=verdict.exceptions_modelled,
                evidence_id=verdict.evidence_id,
            )

    classification = _classify_verdict(verdict, diff_ok)
    return classification, verdict, verified_witness


def track_symbol_evolution(
    repo_root: str,
    rel_path: str,
    symbol_name: str,
    base_rev: str = "HEAD~10",
    head_rev: str = "HEAD",
    max_commits: int = 20,
    assumptions: DomainAssumption | None = None,
) -> SymbolEvolutionTimeline:
    """Track a function or ClassName.method_name across commits, including renames."""
    validate_git_ref(base_rev)
    validate_git_ref(head_rev)
    clean_rel = validate_rel_path(rel_path)
    norm_rel = posixpath.normpath(clean_rel.replace("\\", "/"))

    proc = subprocess.run(
        ["git", "-C", repo_root, "rev-list", "--first-parent", "--reverse", f"{base_rev}..{head_rev}", "--"],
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

    if max_commits > 0 and len(commits) > max_commits:
        commits = commits[-max_commits:]
        parent_ref = f"{commits[0]}^"
        prev_rev = parent_ref if _git_rev_exists(repo_root, parent_ref) else base_rev
    else:
        prev_rev = base_rev

    cur_file = norm_rel
    cur_symbol = symbol_name
    steps: list[SymbolEvolutionStep] = []
    first_diverging: str | None = None

    for c in commits:
        renames = changed_renames(repo_root, base=prev_rev, head=c)
        next_file = renames.get(cur_file, cur_file)
        changes = changed_lines(
            repo_root,
            base=prev_rev,
            head=c,
            include_deletions=True,
            detect_renames=True,
        )

        file_touched = (cur_file in renames) or (cur_file in changes) or (next_file in changes)
        if not file_touched:
            prev_rev = c
            continue

        meta = _safe_commit_metadata(repo_root, c) or {
            "sha": c,
            "author_date": "",
            "subject": "",
        }
        author_date = str(meta.get("author_date", ""))
        subject = str(meta.get("subject", ""))

        old_src = get_file_at_revision(repo_root, prev_rev, cur_file)
        new_src = get_file_at_revision(repo_root, c, next_file)

        # Handle file addition
        if old_src is None and new_src is not None:
            new_calls = _extract_callables(new_src)
            if cur_symbol in new_calls:
                steps.append(
                    SymbolEvolutionStep(
                        commit=c,
                        author_date=author_date,
                        subject=subject,
                        file_old=cur_file,
                        file_new=next_file,
                        symbol_old=cur_symbol,
                        symbol_new=cur_symbol,
                        classification="added_or_deleted",
                        verdict=None,
                        verified_witness=None,
                    )
                )
            cur_file = next_file
            prev_rev = c
            continue

        # Handle file deletion or cross-file move
        if old_src is not None and new_src is None:
            old_calls = _extract_callables(old_src)
            if cur_symbol in old_calls:
                # Check if the symbol moved to another changed Python file in this commit
                old_tree: dict[str, str] = {cur_file: old_src}
                new_tree: dict[str, str] = {}
                for ch_path in sorted(changes):
                    s_new = get_file_at_revision(repo_root, c, ch_path)
                    if s_new is not None:
                        new_tree[ch_path] = s_new
                    s_old = get_file_at_revision(repo_root, prev_rev, ch_path)
                    if s_old is not None:
                        old_tree.setdefault(ch_path, s_old)

                tree_diff = diff_source_trees(old_tree, new_tree)
                moved_target = None
                for mv in tree_diff.get("cross_file_moves", []):
                    if mv.get("file_old") == cur_file and mv.get("symbol_old") == cur_symbol:
                        moved_target = (mv.get("file_new"), mv.get("symbol_new"))
                        break

                if moved_target and moved_target[0] and moved_target[1]:
                    m_file, m_sym = moved_target
                    m_new_src = new_tree.get(m_file, "")
                    m_new_calls = _extract_callables(m_new_src)
                    if m_sym in m_new_calls:
                        o_s, o_e, o_fn = old_calls[cur_symbol]
                        n_s, n_e, n_fn = m_new_calls[m_sym]
                        cls, verdict, witness = _compare_and_verify_step(
                            repo_root,
                            prev_rev,
                            c,
                            cur_file,
                            m_file,
                            cur_symbol,
                            m_sym,
                            old_src,
                            m_new_src,
                            (o_s, o_e),
                            (n_s, n_e),
                            o_fn,
                            n_fn,
                            assumptions,
                        )
                        if first_diverging is None and witness is not None:
                            first_diverging = c
                        steps.append(
                            SymbolEvolutionStep(
                                commit=c,
                                author_date=author_date,
                                subject=subject,
                                file_old=cur_file,
                                file_new=m_file,
                                symbol_old=cur_symbol,
                                symbol_new=m_sym,
                                classification=cls,
                                verdict=verdict,
                                verified_witness=witness,
                            )
                        )
                        cur_file = m_file
                        cur_symbol = m_sym
                        prev_rev = c
                        continue

                steps.append(
                    SymbolEvolutionStep(
                        commit=c,
                        author_date=author_date,
                        subject=subject,
                        file_old=cur_file,
                        file_new=next_file,
                        symbol_old=cur_symbol,
                        symbol_new=cur_symbol,
                        classification="added_or_deleted",
                        verdict=None,
                        verified_witness=None,
                    )
                )
            cur_file = next_file
            prev_rev = c
            continue

        if old_src is None or new_src is None:
            cur_file = next_file
            prev_rev = c
            continue

        ast_diff = diff_ast_sources(old_src, new_src, rel_path=next_file)
        old_calls = _extract_callables(old_src)
        new_calls = _extract_callables(new_src)

        if cur_symbol in ast_diff.unchanged_symbols and cur_file == next_file:
            prev_rev = c
            continue

        matching_edit = None
        for ed in ast_diff.edits:
            if ed.symbol_old == cur_symbol:
                matching_edit = ed
                break
            if ed.edit_kind == "added" and ed.symbol_new == cur_symbol:
                matching_edit = ed
                break

        if matching_edit is None:
            # File changed elsewhere, symbol unchanged (or file renamed without editing symbol)
            if cur_file != next_file and cur_symbol in old_calls and cur_symbol in new_calls:
                o_s, o_e, o_fn = old_calls[cur_symbol]
                n_s, n_e, n_fn = new_calls[cur_symbol]
                verdict = compare_functions(o_fn, n_fn, assumptions=assumptions)
                cls = "equivalent_refactor" if verdict.status == VerdictStatus.EQUIVALENT else "unverified_change"
                steps.append(
                    SymbolEvolutionStep(
                        commit=c,
                        author_date=author_date,
                        subject=subject,
                        file_old=cur_file,
                        file_new=next_file,
                        symbol_old=cur_symbol,
                        symbol_new=cur_symbol,
                        classification=cls,
                        verdict=verdict,
                        verified_witness=None,
                    )
                )
            cur_file = next_file
            prev_rev = c
            continue

        if matching_edit.edit_kind == "moved" and matching_edit.symbol_old == matching_edit.symbol_new and matching_edit.similarity == 1.0 and cur_file == next_file:
            prev_rev = c
            continue

        if matching_edit.edit_kind == "added":
            steps.append(
                SymbolEvolutionStep(
                    commit=c,
                    author_date=author_date,
                    subject=subject,
                    file_old=cur_file,
                    file_new=next_file,
                    symbol_old=cur_symbol,
                    symbol_new=cur_symbol,
                    classification="added_or_deleted",
                    verdict=None,
                    verified_witness=None,
                )
            )
            cur_file = next_file
            prev_rev = c
            continue

        if matching_edit.edit_kind == "removed":
            # Check cross-file move
            moved_target = None
            if len(changes) > 1:
                old_tree = {cur_file: old_src}
                new_tree = {next_file: new_src}
                for ch_path in sorted(changes):
                    if ch_path not in new_tree:
                        s_new = get_file_at_revision(repo_root, c, ch_path)
                        if s_new is not None:
                            new_tree[ch_path] = s_new
                    if ch_path not in old_tree:
                        s_old = get_file_at_revision(repo_root, prev_rev, ch_path)
                        if s_old is not None:
                            old_tree[ch_path] = s_old
                tree_diff = diff_source_trees(old_tree, new_tree)
                for mv in tree_diff.get("cross_file_moves", []):
                    if mv.get("file_old") == cur_file and mv.get("symbol_old") == cur_symbol:
                        moved_target = (mv.get("file_new"), mv.get("symbol_new"))
                        break

            if moved_target and moved_target[0] and moved_target[1]:
                m_file, m_sym = moved_target
                m_new_src = get_file_at_revision(repo_root, c, m_file) or ""
                m_new_calls = _extract_callables(m_new_src)
                if cur_symbol in old_calls and m_sym in m_new_calls:
                    o_s, o_e, o_fn = old_calls[cur_symbol]
                    n_s, n_e, n_fn = m_new_calls[m_sym]
                    cls, verdict, witness = _compare_and_verify_step(
                        repo_root,
                        prev_rev,
                        c,
                        cur_file,
                        m_file,
                        cur_symbol,
                        m_sym,
                        old_src,
                        m_new_src,
                        (o_s, o_e),
                        (n_s, n_e),
                        o_fn,
                        n_fn,
                        assumptions,
                    )
                    if first_diverging is None and witness is not None:
                        first_diverging = c
                    steps.append(
                        SymbolEvolutionStep(
                            commit=c,
                            author_date=author_date,
                            subject=subject,
                            file_old=cur_file,
                            file_new=m_file,
                            symbol_old=cur_symbol,
                            symbol_new=m_sym,
                            classification=cls,
                            verdict=verdict,
                            verified_witness=witness,
                        )
                    )
                    cur_file = m_file
                    cur_symbol = m_sym
                    prev_rev = c
                    continue

            steps.append(
                SymbolEvolutionStep(
                    commit=c,
                    author_date=author_date,
                    subject=subject,
                    file_old=cur_file,
                    file_new=next_file,
                    symbol_old=cur_symbol,
                    symbol_new=cur_symbol,
                    classification="added_or_deleted",
                    verdict=None,
                    verified_witness=None,
                )
            )
            cur_file = next_file
            prev_rev = c
            continue

        # Modified / renamed / same-file moved symbol
        next_symbol = matching_edit.symbol_new or cur_symbol
        if cur_symbol in old_calls and next_symbol in new_calls:
            o_s, o_e, o_fn = old_calls[cur_symbol]
            n_s, n_e, n_fn = new_calls[next_symbol]
            cls, verdict, witness = _compare_and_verify_step(
                repo_root,
                prev_rev,
                c,
                cur_file,
                next_file,
                cur_symbol,
                next_symbol,
                old_src,
                new_src,
                (o_s, o_e),
                (n_s, n_e),
                o_fn,
                n_fn,
                assumptions,
            )
            if first_diverging is None and witness is not None:
                first_diverging = c
            steps.append(
                SymbolEvolutionStep(
                    commit=c,
                    author_date=author_date,
                    subject=subject,
                    file_old=cur_file,
                    file_new=next_file,
                    symbol_old=cur_symbol,
                    symbol_new=next_symbol,
                    classification=cls,
                    verdict=verdict,
                    verified_witness=witness,
                )
            )
            cur_symbol = next_symbol
        cur_file = next_file
        prev_rev = c

    if not steps:
        summary = f"No changes recorded for '{symbol_name}' in {norm_rel} across {base_rev}..{head_rev}."
    else:
        counts: dict[str, int] = {}
        for st in steps:
            counts[st.classification] = counts.get(st.classification, 0) + 1
        parts = [f"{k}={v}" for k, v in sorted(counts.items())]
        div_note = (
            f" First verified behavioural divergence at {first_diverging[:8]}."
            if first_diverging
            else " No verified behavioural divergence observed."
        )
        summary = (
            f"Tracked '{symbol_name}' ({norm_rel}) across {len(steps)} touching commit(s) "
            f"[{', '.join(parts)}].{div_note}"
        )

    return SymbolEvolutionTimeline(
        file=norm_rel,
        symbol=symbol_name,
        base_rev=base_rev,
        head_rev=head_rev,
        steps=tuple(steps),
        first_diverging_commit=first_diverging,
        summary=summary,
    )
