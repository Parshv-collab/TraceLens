"""Department D (Mutation Intelligence) and Test Synthesis stage."""

from __future__ import annotations

import os
from typing import Any

from tracelens.correlation.graph import _norm_file
from tracelens.investigation.models import module_name_from_rel, read_text_safe
from tracelens.investigation.pipeline import InvestigationContext, register_stage
from tracelens.mutation.coverage import _detect_runner, build_coverage_details
from tracelens.mutation.operators import find_sites
from tracelens.mutation.runner import compute_mutation_score, default_mutation_jobs, run_mutants
from tracelens.source.git_scope import is_test_file
from tracelens.synthesis.test_synth import (
    synthesize_regression_tests_from_verdicts,
    synthesize_tests_from_mutations,
)


def _collect_mutation_scope(ctx: InvestigationContext) -> dict[str, set[int] | None]:
    scope_files: dict[str, set[int] | None] = {}
    for rf, lines in ctx.changed_map.items():
        if not is_test_file(rf) and os.path.isfile(os.path.join(ctx.repo_real, rf)):
            if lines:
                expanded = set(lines)
                nf = _norm_file(rf) or rf
                for sinfo in ctx.project_graph.symbols.values():
                    if sinfo.kind in ("function", "method") and _norm_file(sinfo.file) == nf:
                        if any(sinfo.lineno <= ln <= sinfo.end_lineno for ln in lines):
                            expanded.update(range(sinfo.lineno, sinfo.end_lineno + 1))
                scope_files[rf] = expanded
            else:
                scope_files[rf] = None
    for af in ctx.impact.affected_files:
        if is_test_file(af):
            continue
        if ctx.rel_src != "." and not (af == ctx.rel_src or af.startswith(ctx.rel_src + "/")):
            continue
        if af not in scope_files and os.path.isfile(os.path.join(ctx.repo_real, af)):
            scope_files[af] = None
    if not scope_files:
        for fc in ctx.source_change.files:
            if is_test_file(fc.rel_path):
                continue
            if ctx.rel_src != "." and not (fc.rel_path == ctx.rel_src or fc.rel_path.startswith(ctx.rel_src + "/")):
                continue
            scope_files[fc.rel_path] = None
    return scope_files


def _run_mutation_phase(ctx: InvestigationContext, tests_exist: bool) -> None:
    if not ctx.run_mutation:
        ctx.extra_limitations.append("Mutation testing not run (run_mutation=False).")
        return
    if not ctx.effective_policy.allow_execution or ctx.read_only:
        ctx.extra_limitations.append("Mutation testing skipped: target execution disabled by read-only or execution policy.")
        return
    if not tests_exist:
        ctx.extra_limitations.append(f"Tests directory '{ctx.rel_tests}' not found; mutation testing skipped.")
        return
    scope_files = _collect_mutation_scope(ctx)
    raw_sites: list[Any] = []
    for rf in sorted(scope_files):
        txt = read_text_safe(os.path.join(ctx.repo_real, rf))
        if txt is None:
            continue
        ctx.originals[rf] = txt
        try:
            raw_sites.extend(find_sites(txt, scope_files[rf], rf))
        except SyntaxError:
            continue
    if not raw_sites:
        return
    try:
        cov = build_coverage_details(ctx.repo_real, tests_dir=ctx.rel_tests, src=ctx.rel_src, limits=ctx.effective_policy.limits)
        ctx.line_map, ctx.imp_lines = cov["line_map"], cov["import_time"]
        dur, chosen_runner = float(cov["duration"]), str(cov["runner"])
        ctx.chosen_framework = chosen_runner
        items = [
            (s, "ALL" if (s.file, s.lineno) in ctx.imp_lines else tuple(ctx.line_map.get((s.file, s.lineno), ())))
            for s in raw_sites
        ]
        ctx.mutation_results = run_mutants(
            ctx.repo_real, ctx.rel_tests, items, ctx.originals, max(5.0, 3.0 * dur),
            jobs=default_mutation_jobs(), src=ctx.rel_src, semantic_check=True, runner=chosen_runner, filter_equivalent_mutants=True,
        )
        ctx.mutation_summary = compute_mutation_score(ctx.mutation_results)
    except RuntimeError as exc:
        ctx.baseline_tests_failed = True
        msg = str(exc)
        ctx.extra_limitations.append(f"Baseline test suite failed during coverage ({msg}); mutation execution skipped.")
        ctx.mutation_summary = {"baseline_error": msg, "baseline_tests_failed": True}


def _run_synthesis_phase(ctx: InvestigationContext) -> None:
    if not ctx.synth_tests:
        return
    if not ctx.effective_policy.allow_execution or ctx.read_only:
        ctx.extra_limitations.append("Test synthesis skipped: target execution disabled by read-only or execution policy.")
        return
    seen_keys: set[tuple[str, str, str]] = set()
    if ctx.mutation_results and ctx.originals:
        try:
            mut_synth = synthesize_tests_from_mutations(
                ctx.repo_real, ctx.originals, ctx.mutation_results, framework=ctx.chosen_framework, src_dir=ctx.rel_src
            )
            for st in mut_synth:
                key = (st.file, st.function_name, repr(sorted(st.witness.items())))
                if key not in seen_keys:
                    seen_keys.add(key)
                    ctx.synthesized_tests.append(st)
        except Exception as exc:
            ctx.extra_limitations.append(f"Mutation test synthesis encountered an issue ({exc}).")
    for vf, vsym, vline, o_src, n_src, verdict in ctx.callable_sources_for_synth:
        mod_name = module_name_from_rel(vf, ctx.rel_src)
        if not mod_name:
            continue
        try:
            v_synth = synthesize_regression_tests_from_verdicts(
                [verdict], mod_name, root=ctx.repo_real, function_name=vsym, file=vf, lineno=vline,
                old_source=o_src, new_source=n_src, framework=ctx.chosen_framework, src_dir=ctx.rel_src,
            )
            for st in v_synth:
                key = (st.file, st.function_name, repr(sorted(st.witness.items())))
                if key not in seen_keys:
                    seen_keys.add(key)
                    ctx.synthesized_tests.append(st)
        except Exception as exc:
            ctx.extra_limitations.append(
                f"Regression test synthesis for '{vf}:{vsym or '?'}' failed ({ctx.redaction.redact_text(str(exc))})."
            )


@register_stage("mutation_and_synthesis", order=40)
def run_mutation_synth_stage(ctx: InvestigationContext) -> None:
    """Execute Department D (mutation testing) and automated regression-test synthesis."""
    tests_exist = os.path.isdir(ctx.tests_abs)
    ctx.chosen_framework = "pytest"
    if tests_exist:
        try:
            ctx.chosen_framework = _detect_runner(ctx.repo_real, ctx.rel_tests, "auto")
        except Exception:
            ctx.chosen_framework = "pytest"
    _run_mutation_phase(ctx, tests_exist)
    _run_synthesis_phase(ctx)
