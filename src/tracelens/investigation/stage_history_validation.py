"""Stage 5D: Opt-in historical bug discovery, intent analysis, and sandboxed fix validation stage."""

from __future__ import annotations

from tracelens.correlation.graph import redact_preserving_schema
from tracelens.history_intel.bug_discovery import _run_git, discover_historical_fix_candidates
from tracelens.history_intel.fix_validator import (
    HistoricalFixVerdict,
    HistoricalValidationResult,
    validate_historical_fix,
)
from tracelens.history_intel.intent_analyzer import analyze_historical_intent
from tracelens.investigation.pipeline import InvestigationContext, register_stage
from tracelens.source.git_scope import is_test_file


@register_stage("history_validation", order=45)
def run_history_validation_stage(ctx: InvestigationContext) -> None:
    """Execute Stage 5A-5C historical validation only when explicitly opted in via `validate_history=True`."""
    if not ctx.validate_history or not ctx.is_git:
        return
    base_arg = ctx.base_rev if ctx.base_rev != ctx.head_rev else None
    disc = discover_historical_fix_candidates(
        ctx.repo_real, base_rev=base_arg, head_rev=ctx.head_rev, max_commits=ctx.max_commits,
    )
    ctx.historical_discovery = redact_preserving_schema(disc.to_dict(), ctx.redaction)
    if not disc.history_complete:
        ctx.extra_limitations.append(
            f"Historical search incomplete ({len(disc.missing_objects)} missing Git object(s))."
        )

    head_sha_res = _run_git(ctx.repo_real, ["rev-parse", "HEAD"])
    st_res = _run_git(ctx.repo_real, ["status", "--porcelain"])
    precomputed_rev = (
        head_sha_res.stdout.strip()
        if ctx.project_graph is not None and head_sha_res.returncode == 0 and not st_res.stdout.strip()
        else None
    )

    for cand in disc.candidates[:5]:
        intent_rec = analyze_historical_intent(
            disc, cand, intent_contract=ctx.active_contract,
            precomputed_graph=ctx.project_graph, precomputed_rev=precomputed_rev,
        )
        targets = [
            fn for fn in cand.changed_functions
            if ":" in fn and not is_test_file(fn.split(":", 1)[0])
        ][:3]
        if not targets:
            first_py = next((f for f in cand.changed_files if f.endswith(".py") and not is_test_file(f)), "<commit>")
            if first_py != "<commit>" and intent_rec.test_specs:
                val_res = validate_historical_fix(
                    disc, cand, file_path=first_py, func_name="<module>",
                    allow_execution=ctx.effective_policy.allow_execution,
                    intent_record=intent_rec, intent_contract=ctx.active_contract,
                    redaction_policy=ctx.redaction,
                )
                ctx.historical_validations.append(redact_preserving_schema(val_res.to_dict(), ctx.redaction))
                continue
            res = HistoricalValidationResult(
                commit_sha=cand.commit_sha, parent_sha=cand.selected_parent_sha,
                file_path=first_py, func_name="<none>",
                classification=HistoricalFixVerdict.HISTORICAL_ANALYSIS_UNSUPPORTED,
                intent_record=intent_rec, reproducer_inputs=None, repro_script="",
                pre_fix_observations=(), post_fix_observations=(), unaffected_observations=(),
                contract_violated=None, additional_behavioural_changes=(), checked_unaffected_count=0,
                history_complete=disc.history_complete, missing_objects=disc.missing_objects,
                limitations=tuple(dict.fromkeys([*cand.limitations, *intent_rec.limitations, "No changed non-test Python function to validate."])),
                evidence_summary="No changed non-test Python function available for historical fix validation.",
            )
            ctx.historical_validations.append(redact_preserving_schema(res.to_dict(), ctx.redaction))
            continue

        for target in targets:
            fp, fn = target.split(":", 1)
            val_res = validate_historical_fix(
                disc, cand, file_path=fp, func_name=fn,
                allow_execution=ctx.effective_policy.allow_execution,
                intent_record=intent_rec, intent_contract=ctx.active_contract,
                redaction_policy=ctx.redaction,
            )
            ctx.historical_validations.append(redact_preserving_schema(val_res.to_dict(), ctx.redaction))
