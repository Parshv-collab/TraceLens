"""Departments C, B, and E stages (Runtime, Semantic, and Historical Intelligence)."""

from __future__ import annotations

import dataclasses
from typing import Any

from tracelens.contracts import ExecutionRecord, VerdictStatus
from tracelens.correlation.graph import _norm_file
from tracelens.history_intel.bisect import semantic_bisect
from tracelens.history_intel.commits import _extract_callables, analyze_commit_diff
from tracelens.history_intel.evolution import track_symbol_evolution
from tracelens.investigation.models import lookup_mined_domain, semantic_verdict_from_dict
from tracelens.investigation.pipeline import InvestigationContext, register_stage
from tracelens.runtime.compare import compare_runs
from tracelens.runtime.domain_miner import mine_domain_assumptions
from tracelens.runtime.history import execution_record_from_dict, load_runs, save_run
from tracelens.runtime.tracer import run_traced
from tracelens.sandbox import OsSandbox
from tracelens.semantic.diff_runner import compare_callables_sandboxed
from tracelens.semantic.function_lift import compare_functions
from tracelens.source.ast_diff import diff_ast_sources
from tracelens.source.git_scope import get_file_at_revision, is_test_file


def _append_in_memory_run(ctx: InvestigationContext, rec: ExecutionRecord) -> None:
    mem_id = f"run-{len(ctx.all_runs) + 1:04d}"
    mem_rec = dataclasses.replace(rec, run_id=mem_id)
    ctx.all_runs.append(
        {
            "id": mem_id,
            "timestamp": mem_rec.timestamp_utc,
            "fingerprint": ctx.source_change.fingerprint,
            "structure": ctx.source_change.to_dict(),
            "runtime": mem_rec.to_dict(),
        }
    )
    ctx.runtime_records.append(mem_rec)


def _trace_and_record_runtime(ctx: InvestigationContext) -> None:
    if ctx.rel_entry is None:
        ctx.extra_limitations.append("run_runtime=True specified without entry script; runtime tracing skipped.")
        return
    rec = run_traced(
        ctx.repo_real, entry=ctx.rel_entry, limits=ctx.effective_policy.limits,
        redaction=ctx.redaction, fingerprint=ctx.source_change.fingerprint, repo_root=ctx.repo_real,
    )
    saved_payload: dict[str, Any] | None = None
    if not ctx.read_only:
        try:
            saved_payload = save_run(ctx.repo_real, ctx.source_change, rec)
        except (OSError, PermissionError):
            ctx.extra_limitations.append("Runtime history directory not writable; kept trace in memory.")
    if saved_payload is not None:
        ctx.all_runs.append(saved_payload)
        ctx.runtime_records.append(execution_record_from_dict(saved_payload["runtime"]))
    else:
        _append_in_memory_run(ctx, rec)


@register_stage("runtime_intelligence", order=20)
def run_runtime_stage(ctx: InvestigationContext) -> None:
    """Execute Department C: load stored runs, optionally trace entry, and mine domains."""
    try:
        stored_runs = load_runs(ctx.repo_real)
    except (OSError, ValueError):
        stored_runs = []
    ctx.all_runs = list(stored_runs)
    for r in stored_runs:
        rt_d = r.get("runtime")
        if isinstance(rt_d, dict):
            try:
                ctx.runtime_records.append(execution_record_from_dict(rt_d))
            except ValueError:
                pass
    if ctx.run_runtime:
        _trace_and_record_runtime(ctx)
    else:
        ctx.extra_limitations.append(
            "AST-only/static inspection default: runtime target execution not run (run_runtime=False)."
        )
    ctx.mined_domains = mine_domain_assumptions(ctx.all_runs, margin=2) if ctx.all_runs else {}
    ctx.runtime_comparison = (
        compare_runs(ctx.all_runs[-2], ctx.all_runs[-1], structural_diff=ctx.tree_diff)
        if len(ctx.all_runs) >= 2
        else None
    )


def _process_commit_diff_verdicts(ctx: InvestigationContext) -> None:
    if ctx.hist is None:
        return
    head_sha = (ctx.hist.get("head_metadata") or {}).get("sha")
    sb = OsSandbox()
    for ed in ctx.hist.get("expression_diffs", ()):
        fpath = str(ed.get("file", ""))
        sym_new = ed.get("symbol_new") or ed.get("symbol_old")
        ln_new = ed.get("lineno_new") or ed.get("lineno_old")
        sha = (ed.get("commit_metadata") or {}).get("sha") or head_sha
        verdict = semantic_verdict_from_dict(ed.get("verdict") or {})
        mined_dom = lookup_mined_domain(ctx.mined_domains, fpath, sym_new)
        old_p = ctx.reverse_renames.get(fpath, fpath)
        o_file_src = ctx.old_tree_files.get(old_p) or get_file_at_revision(ctx.repo_real, ctx.base_rev, old_p)
        n_file_src = ctx.new_tree_files.get(fpath) or get_file_at_revision(ctx.repo_real, ctx.head_rev, fpath)
        if mined_dom is not None and sym_new and o_file_src and n_file_src:
            o_calls, n_calls = _extract_callables(o_file_src), _extract_callables(n_file_src)
            sym_old = ed.get("symbol_old") or sym_new
            if sym_old in o_calls and sym_new in n_calls:
                refined = compare_functions(o_calls[sym_old][2], n_calls[sym_new][2], assumptions=mined_dom)
                if (
                    refined.status == VerdictStatus.UNSUPPORTED
                    and sym_old == sym_new
                    and "." not in str(sym_new)
                ):
                    refined = compare_callables_sandboxed(
                        o_file_src, n_file_src, func_name=str(sym_new), assumptions=mined_dom, sandbox=sb
                    )
                if verdict.status in (VerdictStatus.UNKNOWN, VerdictStatus.UNSUPPORTED) and refined.status in (
                    VerdictStatus.EQUIVALENT,
                    VerdictStatus.DIFFERENT,
                ):
                    verdict = refined
        ctx.semantic_verdicts.append(verdict)
        ctx.semantic_metadata.append({"file": fpath, "symbol": sym_new or ed.get("context"), "lineno": ln_new, "commit": sha})
        if verdict.status == VerdictStatus.DIFFERENT and verdict.verified_witness is not None:
            ctx.callable_sources_for_synth.append((fpath, sym_new, int(ln_new or 1), o_file_src, n_file_src, verdict))


def _process_working_tree_verdicts(ctx: InvestigationContext) -> None:
    sb = OsSandbox()
    for rel_p in sorted(ctx.changed_map):
        old_p = ctx.reverse_renames.get(rel_p, rel_p)
        o_txt, n_txt = ctx.old_tree_files.get(old_p), ctx.new_tree_files.get(rel_p)
        if not o_txt or not n_txt:
            continue
        ast_d = diff_ast_sources(o_txt, n_txt, rel_path=rel_p)
        o_calls, n_calls = _extract_callables(o_txt), _extract_callables(n_txt)
        for edit in ast_d.edits:
            if not edit.symbol_old or not edit.symbol_new:
                continue
            if edit.symbol_old not in o_calls or edit.symbol_new not in n_calls:
                continue
            dom = lookup_mined_domain(ctx.mined_domains, rel_p, edit.symbol_new)
            verdict = compare_functions(o_calls[edit.symbol_old][2], n_calls[edit.symbol_new][2], assumptions=dom)
            if (
                verdict.status == VerdictStatus.UNSUPPORTED
                and edit.symbol_old == edit.symbol_new
                and "." not in edit.symbol_new
            ):
                verdict = compare_callables_sandboxed(
                    o_txt, n_txt, func_name=edit.symbol_new, assumptions=dom, sandbox=sb
                )
            ln_new = n_calls[edit.symbol_new][0]
            ctx.semantic_verdicts.append(verdict)
            ctx.semantic_metadata.append({"file": rel_p, "symbol": edit.symbol_new, "lineno": ln_new})
            if verdict.status == VerdictStatus.DIFFERENT and verdict.verified_witness is not None:
                ctx.callable_sources_for_synth.append((rel_p, edit.symbol_new, int(ln_new or 1), o_txt, n_txt, verdict))


def _collect_evolution_targets(ctx: InvestigationContext) -> list[tuple[str, str]]:
    evo_targets: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    if ctx.hist is not None:
        for rc in ctx.hist.get("regression_candidates", ()):
            rf, rs = str(rc.get("file", "")), rc.get("symbol_new") or rc.get("symbol_old")
            if rf and rs and (rf, str(rs)) not in seen:
                seen.add((rf, str(rs)))
                evo_targets.append((rf, str(rs)))
        for ed in ctx.hist.get("expression_diffs", ()):
            ef, es = str(ed.get("file", "")), ed.get("symbol_new") or ed.get("symbol_old")
            if ef and es and (ef, str(es)) not in seen:
                seen.add((ef, str(es)))
                evo_targets.append((ef, str(es)))
    for rf in sorted(ctx.changed_map):
        if is_test_file(rf):
            continue
        for qn, sinfo in sorted(ctx.project_graph.symbols.items()):
            if sinfo.kind in ("function", "method") and _norm_file(sinfo.file) == _norm_file(rf):
                sym_short = qn.split(":", 1)[1] if ":" in qn else qn
                if (rf, sym_short) not in seen:
                    seen.add((rf, sym_short))
                    evo_targets.append((rf, sym_short))
    return evo_targets[:12]


def _run_evolution_and_bisect(ctx: InvestigationContext) -> None:
    if not (ctx.is_git and ctx.base_rev != ctx.head_rev):
        return
    for ef, esym in _collect_evolution_targets(ctx):
        try:
            dom = lookup_mined_domain(ctx.mined_domains, ef, esym)
            ctx.evolution_timelines.append(
                track_symbol_evolution(
                    ctx.repo_real, ef, esym, base_rev=ctx.base_rev, head_rev=ctx.head_rev, max_commits=ctx.max_commits, assumptions=dom
                )
            )
        except (RuntimeError, ValueError):
            continue
    if not ctx.bisect_on_regression:
        return
    bisect_targets: list[tuple[str, str]] = []
    seen_bis: set[tuple[str, str]] = set()
    if ctx.hist is not None:
        for rc in ctx.hist.get("regression_candidates", ()):
            rf, rs = str(rc.get("file", "")), rc.get("symbol_new") or rc.get("symbol_old")
            if rf and rs and (rf, str(rs)) not in seen_bis:
                seen_bis.add((rf, str(rs)))
                bisect_targets.append((rf, str(rs)))
    for tl in ctx.evolution_timelines:
        if tl.first_diverging_commit and (tl.file, tl.symbol) not in seen_bis:
            seen_bis.add((tl.file, tl.symbol))
            bisect_targets.append((tl.file, tl.symbol))
    for bf, bsym in bisect_targets[:3]:
        try:
            dom = lookup_mined_domain(ctx.mined_domains, bf, bsym)
            ctx.bisect_results.append(semantic_bisect(ctx.repo_real, ctx.base_rev, ctx.head_rev, bf, bsym, assumptions=dom))
        except (RuntimeError, ValueError):
            continue


@register_stage("semantic_and_history", order=30)
def run_semantic_history_stage(ctx: InvestigationContext) -> None:
    """Execute Departments B and E: semantic diff, evolution timelines, and bisect."""
    diff_fn = ctx.hooks.get("analyze_commit_diff", analyze_commit_diff)
    if ctx.is_git and ctx.base_rev != ctx.head_rev:
        try:
            if diff_fn is analyze_commit_diff:
                ctx.hist = diff_fn(
                    ctx.repo_real, ctx.base_rev, ctx.head_rev, src=ctx.rel_src, allow_sandbox_fallback=True
                )
            else:
                ctx.hist = diff_fn(ctx.repo_real, ctx.base_rev, ctx.head_rev, src=ctx.rel_src)
        except RuntimeError as exc:
            ctx.extra_limitations.append(f"Historical commit diff failed ({exc}).")
            ctx.hist = None
    if ctx.hist is not None:
        _process_commit_diff_verdicts(ctx)
    elif ctx.is_git and ctx.base_rev == ctx.head_rev and ctx.changed_map:
        _process_working_tree_verdicts(ctx)
    _run_evolution_and_bisect(ctx)
