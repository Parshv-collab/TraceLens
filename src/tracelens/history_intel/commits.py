"""Historical Intelligence (Area E): commit-to-commit semantic analysis."""

from __future__ import annotations

import ast
import re
import textwrap
import time
from dataclasses import dataclass
from typing import Any

from tracelens.contracts import DiscoveryBudget, DomainAssumption, SemanticVerdict, VerdictStatus
from tracelens.sandbox import OsSandbox
from tracelens.security import validate_git_ref, validate_rel_path
from tracelens.semantic.diff_runner import compare_callables_sandboxed
from tracelens.semantic.engine import compare_expressions
from tracelens.semantic.function_lift import compare_functions
from tracelens.source.ast_diff import diff_ast_sources, diff_source_trees
from tracelens.source.git_scope import (
    changed_lines,
    changed_renames,
    get_commit_metadata,
    get_file_at_revision,
    get_raw_diff,
    is_test_file,
)
from tracelens.source.git_snapshot import load_revision_trees
from tracelens.source.snapshot_stager import (
    StagedPackagePair,
    build_staged_package_pair,
    mod_name_from_rel,
)


@dataclass(frozen=True)
class HistoricalExpressionDiff:
    """One expression- or callable-level change identified between two Git revisions."""

    file: str
    context: str
    lineno_old: int
    lineno_new: int
    verdict: SemanticVerdict
    symbol_old: str | None = None
    symbol_new: str | None = None
    classification: str = "unverified_change"
    diff_verified: bool = False
    commit_metadata: dict[str, Any] | None = None


def _extract_callables(src: str) -> dict[str, tuple[int, int, str]]:
    """Extract top-level functions and class methods as {qualname: (lineno, end_lineno, dedented_src)}."""
    out: dict[str, tuple[int, int, str]] = {}
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return out
    lines = src.splitlines(keepends=True)

    def _walk(stmts: list[ast.stmt], scope: str) -> None:
        for node in stmts:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qn = f"{scope}.{node.name}" if scope else node.name
                dec_lines = [d.lineno for d in node.decorator_list] if node.decorator_list else []
                start = min([node.lineno, *dec_lines])
                end = getattr(node, "end_lineno", node.lineno) or node.lineno
                raw_slice = "".join(lines[start - 1 : end])
                snippet = textwrap.dedent(raw_slice) if scope else raw_slice
                out[qn] = (node.lineno, end, snippet)
            elif isinstance(node, ast.ClassDef):
                qn = f"{scope}.{node.name}" if scope else node.name
                _walk(node.body, qn)

    _walk(tree.body, "")
    return out


def _extract_named_expressions(src: str) -> dict[str, tuple[int, str, bool]]:
    """Extract context-keyed expressions: {ctx: (lineno, expr_src, is_bool_cond)}."""
    out: dict[str, tuple[int, str, bool]] = {}
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return out

    def walk_body(stmts: list[ast.stmt], prefix: str) -> None:
        ret_idx = 0
        if_counts: dict[str, int] = {}
        for st in stmts:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                walk_body(st.body, f"{prefix}{st.name}.")
            elif isinstance(st, ast.Return) and st.value is not None:
                out[f"{prefix}return[{ret_idx}]"] = (st.lineno, ast.unparse(st.value), False)
                ret_idx += 1
            elif isinstance(st, ast.If):
                cond_src = ast.unparse(st.test)
                occ = if_counts.get(cond_src, 0)
                if_counts[cond_src] = occ + 1
                if_key = f"if({cond_src})[{occ}]"
                out[f"{prefix}{if_key}.test"] = (st.lineno, cond_src, True)
                walk_body(st.body, f"{prefix}{if_key}.then.")
                walk_body(st.orelse, f"{prefix}{if_key}.else.")
            elif isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
                out[f"{prefix}assign:{st.targets[0].id}"] = (st.lineno, ast.unparse(st.value), False)

    walk_body(tree.body, "")
    return out


def _ident_set(expr_src: str) -> set[str]:
    try:
        return {n.id for n in ast.walk(ast.parse(expr_src, mode="eval")) if isinstance(n, ast.Name)}
    except SyntaxError:
        return set()


def _parse_raw_diff_hunks(diff_text: str) -> tuple[dict[str, set[int]], dict[str, set[int]], set[str]]:
    """Parse old/new changed line sets and all touched file paths from unified -U0 git diff."""
    old_lines: dict[str, set[int]] = {}
    new_lines: dict[str, set[int]] = {}
    all_files: set[str] = set()

    cur_old: str | None = None
    cur_new: str | None = None

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            cur_old = None
            cur_new = None
            m_hdr = re.match(r"^diff --git a/(.+?) b/(.+)$", line)
            if m_hdr:
                all_files.add(m_hdr.group(2))
        elif line.startswith("rename from "):
            cur_old = line[len("rename from ") :].strip()
        elif line.startswith("rename to "):
            cur_new = line[len("rename to ") :].strip()
            all_files.add(cur_new)
        elif line.startswith("--- "):
            cur_old = line[6:].strip() if line.startswith("--- a/") else None
        elif line.startswith("+++ "):
            cur_new = line[6:].strip() if line.startswith("+++ b/") else None
            if cur_new:
                all_files.add(cur_new)
        elif m := re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line):
            o_start = int(m.group(1))
            o_count = int(m.group(2)) if m.group(2) is not None else 1
            n_start = int(m.group(3))
            n_count = int(m.group(4)) if m.group(4) is not None else 1
            if cur_old:
                if o_count > 0:
                    old_lines.setdefault(cur_old, set()).update(range(o_start, o_start + o_count))
                else:
                    old_lines.setdefault(cur_old, set()).add(o_start)
            if cur_new:
                if n_count > 0:
                    new_lines.setdefault(cur_new, set()).update(range(n_start, n_start + n_count))
                else:
                    new_lines.setdefault(cur_new, set()).add(n_start)

    return old_lines, new_lines, all_files


def _verify_span_in_diff(
    old_path: str,
    new_path: str,
    old_span: tuple[int, int],
    new_span: tuple[int, int],
    old_fn_src: str,
    new_fn_src: str,
    old_file_src: str,
    new_file_src: str,
    old_hunks: dict[str, set[int]],
    new_hunks: dict[str, set[int]],
) -> bool:
    """Independently verify that claimed change matches actual git diff hunks and tree text."""
    if old_fn_src.strip() == new_fn_src.strip():
        return False

    # Verify extracted source actually appears at expected lines in git tree snapshots.
    o_lines = old_file_src.splitlines()
    n_lines = new_file_src.splitlines()
    o_start, o_end = old_span
    n_start, n_end = new_span
    if o_start < 1 or o_end > len(o_lines) or n_start < 1 or n_end > len(n_lines):
        return False
    o_slice = textwrap.dedent("\n".join(o_lines[o_start - 1 : o_end])).strip()
    n_slice = textwrap.dedent("\n".join(n_lines[n_start - 1 : n_end])).strip()
    if o_slice not in old_fn_src and old_fn_src.strip() not in o_slice:
        return False
    if n_slice not in new_fn_src and new_fn_src.strip() not in n_slice:
        return False

    old_changed = old_hunks.get(old_path, set())
    new_changed = new_hunks.get(new_path, set())
    old_overlap = any(o_start <= ln <= o_end for ln in old_changed)
    new_overlap = any(n_start <= ln <= n_end for ln in new_changed)
    return old_overlap or new_overlap


def _classify_verdict(verdict: SemanticVerdict, diff_verified: bool) -> str:
    if verdict.status == VerdictStatus.EQUIVALENT:
        return "equivalent_refactor"
    if verdict.status == VerdictStatus.DIFFERENT and verdict.verified_witness is not None and diff_verified:
        return "behavioural_change_verified"
    return "unverified_change"


def _is_test_or_doc_path(rel_path: str) -> bool:
    lower = rel_path.lower()
    if is_test_file(rel_path):
        return True
    if lower.endswith((".md", ".rst", ".txt", ".adoc")) or lower.startswith("docs/"):
        return True
    return False


def _safe_commit_metadata(repo_root: str, rev: str) -> dict[str, Any] | None:
    try:
        return get_commit_metadata(repo_root, rev)
    except RuntimeError:
        return None


def analyze_commit_diff(
    repo_root: str,
    base_rev: str,
    head_rev: str = "HEAD",
    src: str = ".",
    assumptions: DomainAssumption | None = None,
    *,
    allow_sandbox_fallback: bool = False,
    allow_constructor_hydration: bool = False,
    old_tree: dict[str, str] | None = None,
    new_tree: dict[str, str] | None = None,
    budget: DiscoveryBudget | None = None,
) -> dict[str, Any]:
    """Compare changed Python files between base_rev and head_rev using Area A + Area B."""
    validate_git_ref(base_rev)
    validate_git_ref(head_rev)
    if src != ".":
        validate_rel_path(src)
    tier2_sandbox = OsSandbox() if allow_sandbox_fallback else None
    eff_budget = budget or DiscoveryBudget()
    tier2_eval_count = [0]
    started_t = time.monotonic()
    budget_notes: list[str] = []
    staged_pair_holder: list[StagedPackagePair | None] = [None]
    trees_holder: list[tuple[dict[str, str], dict[str, str]] | None] = [
        (old_tree, new_tree) if (old_tree is not None and new_tree is not None) else None
    ]

    def _get_trees() -> tuple[dict[str, str], dict[str, str]]:
        if trees_holder[0] is None:
            trees_holder[0] = load_revision_trees(repo_root, base_rev, head_rev, is_git=True)
        return trees_holder[0]

    def _get_staged_pair() -> StagedPackagePair | None:
        if tier2_sandbox is None or not tier2_sandbox.is_available():
            return None
        if staged_pair_holder[0] is not None:
            return staged_pair_holder[0]
        o_t, n_t = _get_trees()
        staged_pair_holder[0] = build_staged_package_pair(
            o_t, n_t, source_root=repo_root, working_tree_is_new=False, priority_files=sorted(changes.keys()),
        )
        return staged_pair_holder[0]

    head_meta = _safe_commit_metadata(repo_root, head_rev)
    base_meta = _safe_commit_metadata(repo_root, base_rev)

    renames = changed_renames(repo_root, base=base_rev, head=head_rev, src=src)
    reverse_renames = {new_p: old_p for old_p, new_p in renames.items()}

    changes = changed_lines(
        repo_root,
        base=base_rev,
        src=src,
        head=head_rev,
        include_deletions=True,
        detect_renames=True,
    )
    raw_diff_all = get_raw_diff(repo_root, base=base_rev, head=head_rev, detect_renames=True, unified=0)
    old_hunks, new_hunks, all_touched_files = _parse_raw_diff_hunks(raw_diff_all)

    def _cleanup_staged() -> None:
        if staged_pair_holder[0] is not None:
            staged_pair_holder[0].cleanup()
            staged_pair_holder[0] = None

    diffs: list[HistoricalExpressionDiff] = []
    classification_records: list[dict[str, Any]] = []
    added_or_deleted_symbols: list[dict[str, Any]] = []
    removed_file_sources: dict[str, str] = {}
    added_file_sources: dict[str, str] = {}

    def _run_commit_body() -> None:
      for rel_path, new_lines in sorted(changes.items()):
        old_rel_path = reverse_renames.get(rel_path, rel_path)
        old_src = get_file_at_revision(repo_root, base_rev, old_rel_path)
        new_src = get_file_at_revision(repo_root, head_rev, rel_path)

        if old_src is None and new_src is not None:
            added_file_sources[rel_path] = new_src
            continue
        if old_src is not None and new_src is None:
            removed_file_sources[old_rel_path] = old_src
            continue
        if old_src is None or new_src is None:
            continue

        # 1. Structural AST pairing across top-level functions AND class methods (including renames/moves).
        ast_diff = diff_ast_sources(old_src, new_src, rel_path=rel_path)
        old_callables = _extract_callables(old_src)
        new_callables = _extract_callables(new_src)

        handled_old_syms: set[str] = set()
        handled_new_syms: set[str] = set()
        for sym in ast_diff.unchanged_symbols:
            handled_old_syms.add(sym)
            handled_new_syms.add(sym)

        unsupported_modified_pairs: list[tuple[str, str, int, int, int, int, bool, SemanticVerdict]] = []

        for edit in ast_diff.edits:
            if edit.edit_kind in ("added", "removed"):
                sym = edit.symbol_new if edit.edit_kind == "added" else edit.symbol_old
                if sym and (sym in new_callables or sym in old_callables):
                    added_or_deleted_symbols.append(
                        {
                            "file": rel_path,
                            "symbol": sym,
                            "edit_kind": edit.edit_kind,
                            "classification": "added_or_deleted",
                        }
                    )
                    classification_records.append(
                        {
                            "file": rel_path,
                            "context": f"{sym}()",
                            "symbol_old": edit.symbol_old,
                            "symbol_new": edit.symbol_new,
                            "classification": "added_or_deleted",
                            "diff_verified": True,
                            "verdict_status": None,
                        }
                    )
                continue

            if edit.symbol_old is None or edit.symbol_new is None:
                continue

            if edit.edit_kind == "moved" and edit.symbol_old == edit.symbol_new and edit.similarity == 1.0:
                handled_old_syms.add(edit.symbol_old)
                handled_new_syms.add(edit.symbol_new)
                continue

            if edit.symbol_old not in old_callables or edit.symbol_new not in new_callables:
                continue

            old_start, old_end, old_fn_src = old_callables[edit.symbol_old]
            new_start, new_end, new_fn_src = new_callables[edit.symbol_new]
            if old_fn_src == new_fn_src and old_rel_path == rel_path:
                handled_old_syms.add(edit.symbol_old)
                handled_new_syms.add(edit.symbol_new)
                continue

            diff_ok = _verify_span_in_diff(
                old_rel_path,
                rel_path,
                (old_start, old_end),
                (new_start, new_end),
                old_fn_src,
                new_fn_src,
                old_src,
                new_src,
                old_hunks,
                new_hunks,
            )

            verdict = compare_functions(old_fn_src, new_fn_src, assumptions=assumptions)
            if verdict.status == VerdictStatus.UNSUPPORTED and tier2_sandbox is not None:
                if budget is not None and (tier2_eval_count[0] >= eff_budget.max_callables or (time.monotonic() - started_t) > eff_budget.total_timeout_s):
                    msg = f"DiscoveryBudget exhausted (callables={tier2_eval_count[0]}/{eff_budget.max_callables}); deferred {edit.symbol_new} as UNKNOWN."
                    budget_notes.append(msg)
                    verdict = SemanticVerdict(
                        expr_old=verdict.expr_old, expr_new=verdict.expr_new,
                        status=VerdictStatus.UNKNOWN, reason=msg, assumptions=verdict.assumptions,
                    )
                else:
                    tier2_eval_count[0] += 1
                    sp = _get_staged_pair()
                    if sp is not None:
                        _, n_t_repo = _get_trees()
                        verdict = compare_callables_sandboxed(
                            old_src, new_src, func_name=edit.symbol_new, func_name_old=edit.symbol_old,
                            assumptions=assumptions, sandbox=tier2_sandbox,
                            package_old_dir=sp.old_dir, package_new_dir=sp.new_dir,
                            module_name=mod_name_from_rel(rel_path), old_module_name=mod_name_from_rel(old_rel_path),
                            old_subpaths=sp.old_subpaths, new_subpaths=sp.new_subpaths,
                            repo_sources=n_t_repo, allow_constructor_hydration=allow_constructor_hydration,
                            max_cases=eff_budget.max_inputs_per_callable,
                            repeat_runs=eff_budget.repeat_runs,
                            timeout_s=eff_budget.per_job_timeout_s,
                        )
                    else:
                        verdict = compare_callables_sandboxed(
                            old_src, new_src, func_name=edit.symbol_new, func_name_old=edit.symbol_old,
                            assumptions=assumptions, sandbox=tier2_sandbox,
                            repo_sources=new_tree, allow_constructor_hydration=allow_constructor_hydration,
                            max_cases=eff_budget.max_inputs_per_callable,
                            repeat_runs=eff_budget.repeat_runs,
                            timeout_s=eff_budget.per_job_timeout_s,
                        )
            if verdict.status != VerdictStatus.UNSUPPORTED:
                handled_old_syms.add(edit.symbol_old)
                handled_new_syms.add(edit.symbol_new)
                cls = _classify_verdict(verdict, diff_ok)
                ctx = (
                    f"{edit.symbol_new}()"
                    if edit.symbol_old == edit.symbol_new
                    else f"{edit.symbol_old}() -> {edit.symbol_new}()"
                )
                diff_obj = HistoricalExpressionDiff(
                    file=rel_path,
                    context=ctx,
                    lineno_old=old_start,
                    lineno_new=new_start,
                    verdict=verdict,
                    symbol_old=edit.symbol_old,
                    symbol_new=edit.symbol_new,
                    classification=cls,
                    diff_verified=diff_ok,
                    commit_metadata=head_meta,
                )
                diffs.append(diff_obj)
                classification_records.append(
                    {
                        "file": rel_path,
                        "context": ctx,
                        "symbol_old": edit.symbol_old,
                        "symbol_new": edit.symbol_new,
                        "classification": cls,
                        "diff_verified": diff_ok,
                        "verdict_status": verdict.status.value,
                    }
                )
            else:
                unsupported_modified_pairs.append(
                    (edit.symbol_old, edit.symbol_new, old_start, old_end, new_start, new_end, diff_ok, verdict)
                )

        # 2. Expression-level fallback only for module-level or non-liftable functions/methods,
        #    guarded by changed-line membership and identifier overlap to prevent mis-pairing.
        old_exprs = _extract_named_expressions(old_src)
        new_exprs = _extract_named_expressions(new_src)
        fallback_syms_covered: set[str] = set()

        def _is_handled_ctx(ctx_str: str) -> bool:
            for sym in handled_new_syms:
                if ctx_str.startswith(f"{sym}."):
                    return True
            return False

        for ctx, (ln_new, expr_new, is_bool_cond) in sorted(new_exprs.items()):
            if _is_handled_ctx(ctx):
                continue
            if ctx not in old_exprs:
                continue
            ln_old, expr_old, _ = old_exprs[ctx]
            if expr_old == expr_new:
                continue
            if new_lines and ln_new not in new_lines:
                continue
            ids_old, ids_new = _ident_set(expr_old), _ident_set(expr_new)
            if ids_old and ids_new and not (ids_old & ids_new):
                continue

            cmp_old = f"True if ({expr_old}) else False" if is_bool_cond else expr_old
            cmp_new = f"True if ({expr_new}) else False" if is_bool_cond else expr_new
            verdict = compare_expressions(cmp_old, cmp_new, assumptions=assumptions)

            diff_ok = (ln_new in new_hunks.get(rel_path, set())) or (ln_old in old_hunks.get(old_rel_path, set()))
            cls = _classify_verdict(verdict, diff_ok)
            sym_guess = ctx.split(".", 1)[0] if "." in ctx else None
            if sym_guess:
                # Could be ClassName.method if >= 2 dots
                parts = ctx.split(".")
                if len(parts) >= 3 and f"{parts[0]}.{parts[1]}" in new_callables:
                    sym_guess = f"{parts[0]}.{parts[1]}"
                fallback_syms_covered.add(sym_guess)

            diffs.append(
                HistoricalExpressionDiff(
                    file=rel_path,
                    context=ctx,
                    lineno_old=ln_old,
                    lineno_new=ln_new,
                    verdict=verdict,
                    symbol_old=sym_guess,
                    symbol_new=sym_guess,
                    classification=cls,
                    diff_verified=diff_ok,
                    commit_metadata=head_meta,
                )
            )
            classification_records.append(
                {
                    "file": rel_path,
                    "context": ctx,
                    "symbol_old": sym_guess,
                    "symbol_new": sym_guess,
                    "classification": cls,
                    "diff_verified": diff_ok,
                    "verdict_status": verdict.status.value,
                }
            )

        for sym_old, sym_new, o_s, _, n_s, _, diff_ok, verdict in unsupported_modified_pairs:
            if sym_new in fallback_syms_covered:
                continue
            ctx = f"{sym_new}()" if sym_old == sym_new else f"{sym_old}() -> {sym_new}()"
            diffs.append(
                HistoricalExpressionDiff(
                    file=rel_path,
                    context=ctx,
                    lineno_old=o_s,
                    lineno_new=n_s,
                    verdict=verdict,
                    symbol_old=sym_old,
                    symbol_new=sym_new,
                    classification="unverified_change",
                    diff_verified=diff_ok,
                    commit_metadata=head_meta,
                )
            )
            classification_records.append(
                {
                    "file": rel_path,
                    "context": ctx,
                    "symbol_old": sym_old,
                    "symbol_new": sym_new,
                    "classification": "unverified_change",
                    "diff_verified": diff_ok,
                    "verdict_status": verdict.status.value,
                }
            )

    # Cross-file move/rename pairing for added/removed files (handles moves even below git -M threshold)
    if removed_file_sources or added_file_sources:
        tree_diff = diff_source_trees(removed_file_sources, added_file_sources)
        moved_old_keys: set[tuple[str, str]] = set()
        moved_new_keys: set[tuple[str, str]] = set()

        old_calls_by_file = {p: _extract_callables(s) for p, s in removed_file_sources.items()}
        new_calls_by_file = {p: _extract_callables(s) for p, s in added_file_sources.items()}

        for mv in tree_diff.get("cross_file_moves", []):
            fp_o = mv.get("file_old")
            fp_n = mv.get("file_new")
            sym_o = mv.get("symbol_old")
            sym_n = mv.get("symbol_new")
            if not (fp_o and fp_n and sym_o and sym_n):
                continue
            if sym_o not in old_calls_by_file.get(fp_o, {}) or sym_n not in new_calls_by_file.get(fp_n, {}):
                continue
            moved_old_keys.add((fp_o, sym_o))
            moved_new_keys.add((fp_n, sym_n))

            o_s, o_e, o_fn = old_calls_by_file[fp_o][sym_o]
            n_s, n_e, n_fn = new_calls_by_file[fp_n][sym_n]
            diff_ok = _verify_span_in_diff(
                fp_o,
                fp_n,
                (o_s, o_e),
                (n_s, n_e),
                o_fn,
                n_fn,
                removed_file_sources[fp_o],
                added_file_sources[fp_n],
                old_hunks,
                new_hunks,
            )
            verdict = compare_functions(o_fn, n_fn, assumptions=assumptions)
            if verdict.status == VerdictStatus.UNSUPPORTED and tier2_sandbox is not None:
                if budget is not None and (tier2_eval_count[0] >= eff_budget.max_callables or (time.monotonic() - started_t) > eff_budget.total_timeout_s):
                    msg = f"DiscoveryBudget exhausted (callables={tier2_eval_count[0]}/{eff_budget.max_callables}); deferred {sym_n} as UNKNOWN."
                    budget_notes.append(msg)
                    verdict = SemanticVerdict(
                        expr_old=verdict.expr_old, expr_new=verdict.expr_new,
                        status=VerdictStatus.UNKNOWN, reason=msg, assumptions=verdict.assumptions,
                    )
                else:
                    tier2_eval_count[0] += 1
                    sp = _get_staged_pair()
                    if sp is not None:
                        _, n_t_repo = _get_trees()
                        verdict = compare_callables_sandboxed(
                            removed_file_sources[fp_o], added_file_sources[fp_n],
                            func_name=sym_n, func_name_old=sym_o, assumptions=assumptions, sandbox=tier2_sandbox,
                            package_old_dir=sp.old_dir, package_new_dir=sp.new_dir,
                            module_name=mod_name_from_rel(fp_n), old_module_name=mod_name_from_rel(fp_o),
                            old_subpaths=sp.old_subpaths, new_subpaths=sp.new_subpaths,
                            repo_sources=n_t_repo, allow_constructor_hydration=allow_constructor_hydration,
                            max_cases=eff_budget.max_inputs_per_callable,
                            repeat_runs=eff_budget.repeat_runs,
                            timeout_s=eff_budget.per_job_timeout_s,
                        )
            cls = _classify_verdict(verdict, diff_ok)
            ctx = f"{sym_o}() -> {sym_n}()" if sym_o != sym_n else f"{sym_n}()"
            diffs.append(
                HistoricalExpressionDiff(
                    file=fp_n,
                    context=ctx,
                    lineno_old=o_s,
                    lineno_new=n_s,
                    verdict=verdict,
                    symbol_old=sym_o,
                    symbol_new=sym_n,
                    classification=cls,
                    diff_verified=diff_ok,
                    commit_metadata=head_meta,
                )
            )
            classification_records.append(
                {
                    "file": fp_n,
                    "context": ctx,
                    "symbol_old": sym_o,
                    "symbol_new": sym_n,
                    "classification": cls,
                    "diff_verified": diff_ok,
                    "verdict_status": verdict.status.value,
                }
            )

        for fp_o, o_calls in sorted(old_calls_by_file.items()):
            if not o_calls:
                added_or_deleted_symbols.append(
                    {"file": fp_o, "symbol": "<module>", "edit_kind": "removed", "classification": "added_or_deleted"}
                )
                classification_records.append(
                    {
                        "file": fp_o,
                        "context": "<module>",
                        "symbol_old": "<module>",
                        "symbol_new": None,
                        "classification": "added_or_deleted",
                        "diff_verified": fp_o in all_touched_files or fp_o in old_hunks,
                        "verdict_status": None,
                    }
                )
                continue
            for sym_o in sorted(o_calls):
                if (fp_o, sym_o) in moved_old_keys:
                    continue
                added_or_deleted_symbols.append(
                    {"file": fp_o, "symbol": sym_o, "edit_kind": "removed", "classification": "added_or_deleted"}
                )
                classification_records.append(
                    {
                        "file": fp_o,
                        "context": f"{sym_o}()",
                        "symbol_old": sym_o,
                        "symbol_new": None,
                        "classification": "added_or_deleted",
                        "diff_verified": fp_o in all_touched_files or fp_o in old_hunks,
                        "verdict_status": None,
                    }
                )

        for fp_n, n_calls in sorted(new_calls_by_file.items()):
            if not n_calls:
                added_or_deleted_symbols.append(
                    {"file": fp_n, "symbol": "<module>", "edit_kind": "added", "classification": "added_or_deleted"}
                )
                classification_records.append(
                    {
                        "file": fp_n,
                        "context": "<module>",
                        "symbol_old": None,
                        "symbol_new": "<module>",
                        "classification": "added_or_deleted",
                        "diff_verified": fp_n in all_touched_files or fp_n in new_hunks,
                        "verdict_status": None,
                    }
                )
                continue
            for sym_n in sorted(n_calls):
                if (fp_n, sym_n) in moved_new_keys:
                    continue
                added_or_deleted_symbols.append(
                    {"file": fp_n, "symbol": sym_n, "edit_kind": "added", "classification": "added_or_deleted"}
                )
                classification_records.append(
                    {
                        "file": fp_n,
                        "context": f"{sym_n}()",
                        "symbol_old": None,
                        "symbol_new": sym_n,
                        "classification": "added_or_deleted",
                        "diff_verified": fp_n in all_touched_files or fp_n in new_hunks,
                        "verdict_status": None,
                    }
                )

    try:
        _run_commit_body()
    finally:
        _cleanup_staged()

    test_or_docs_files = sorted(p for p in all_touched_files if _is_test_or_doc_path(p))
    if not changes and test_or_docs_files:
        for p in test_or_docs_files:
            classification_records.append(
                {
                    "file": p,
                    "context": "<non-production>",
                    "symbol_old": None,
                    "symbol_new": None,
                    "classification": "test_or_docs_only",
                    "diff_verified": True,
                    "verdict_status": None,
                }
            )

    cls_set = {r["classification"] for r in classification_records}
    if "behavioural_change_verified" in cls_set:
        commit_classification = "behavioural_change_verified"
    elif "unverified_change" in cls_set:
        commit_classification = "unverified_change"
    elif "equivalent_refactor" in cls_set:
        commit_classification = "equivalent_refactor"
    elif "added_or_deleted" in cls_set:
        commit_classification = "added_or_deleted"
    elif "test_or_docs_only" in cls_set:
        commit_classification = "test_or_docs_only"
    else:
        commit_classification = "unverified_change"

    regression_candidates = [
        {
            "file": d.file,
            "context": d.context,
            "lineno_new": d.lineno_new,
            "expr_old": d.verdict.expr_old,
            "expr_new": d.verdict.expr_new,
            "verified_witness": d.verdict.verified_witness,
            "diff_verified": d.diff_verified,
            "classification": d.classification,
            "symbol_old": d.symbol_old,
            "symbol_new": d.symbol_new,
            "commit_sha": head_meta["sha"] if head_meta else None,
            "author_date": head_meta["author_date"] if head_meta else None,
            "subject": head_meta["subject"] if head_meta else None,
        }
        for d in diffs
        if d.verdict.status == VerdictStatus.DIFFERENT
        and d.verdict.verified_witness is not None
        and d.diff_verified
    ]

    return {
        "base_rev": base_rev,
        "head_rev": head_rev,
        "base_metadata": base_meta,
        "head_metadata": head_meta,
        "changed_files": sorted(changes.keys()),
        "all_changed_files": sorted(all_touched_files),
        "test_or_docs_files": test_or_docs_files,
        "renames": renames,
        "commit_classification": commit_classification,
        "classifications": classification_records,
        "added_or_deleted": added_or_deleted_symbols,
        "expression_diffs": [
            {
                "file": d.file,
                "context": d.context,
                "lineno_old": d.lineno_old,
                "lineno_new": d.lineno_new,
                "symbol_old": d.symbol_old,
                "symbol_new": d.symbol_new,
                "classification": d.classification,
                "diff_verified": d.diff_verified,
                "commit_metadata": d.commit_metadata,
                "verdict": d.verdict.to_dict(),
            }
            for d in diffs
        ],
        "regression_candidates": regression_candidates,
        "budget_exhausted_notes": budget_notes,
    }
