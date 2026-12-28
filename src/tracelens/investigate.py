"""Central Investigation Orchestrator (Departments A-F) for TraceLens."""

from __future__ import annotations

import dataclasses
import os
import pathlib
import subprocess
from typing import Any

from tracelens.capsule.capsule import export_capsule
from tracelens.contracts import (
    INVESTIGATION_SCHEMA_VERSION,
    SCHEMA_VERSION,
    ChangeIntentContract,
    Contradiction,
    DomainAssumption,
    EpistemicStatus,
    EvidenceEdge,
    EvidenceNode,
    ExecutionRecord,
    InvestigationResult,
    MutantStatus,
    MutationResult,
    ReplayOutcome,
    SemanticVerdict,
    SourceChangeSet,
    TimelineEntry,
    VerdictStatus,
    _dataclass_to_dict,
)
from tracelens.correlation.correlator import build_correlated_report
from tracelens.correlation.graph import (
    _norm_file,
    _parse_runtime_comparison_refs,
    _symbols_match,
    redact_preserving_schema,
)
from tracelens.correlation.refactor import RefactorVerificationItem, verify_refactor
from tracelens.dependencies.analyzer import analyze_dependencies
from tracelens.drift.monitor import detect_behavioural_drift
from tracelens.flakiness.analyzer import analyze_flakiness
from tracelens.history_intel.bisect import SemanticBisectResult, semantic_bisect
from tracelens.history_intel.commits import _extract_callables, analyze_commit_diff
from tracelens.history_intel.evolution import SymbolEvolutionTimeline, track_symbol_evolution
from tracelens.impact.scorer import compute_predictive_impact
from tracelens.intent.evaluator import evaluate_intent
from tracelens.intent.loader import load_intent_contract
from tracelens.mutation.coverage import _detect_runner, build_coverage_details
from tracelens.mutation.operators import find_sites
from tracelens.mutation.runner import compute_mutation_score, run_mutants
from tracelens.runtime.compare import compare_runs
from tracelens.runtime.domain_miner import mine_domain_assumptions
from tracelens.runtime.history import execution_record_from_dict, load_runs, save_run
from tracelens.runtime.tracer import run_traced
from tracelens.security import (
    ExecutionPolicy,
    RedactionPolicy,
    ResourceLimits,
    get_git_revision,
    safe_resolve_under,
    sha256_json,
    validate_git_ref,
)
from tracelens.semantic.function_lift import compare_functions
from tracelens.source.ast_diff import diff_ast_sources, diff_source_trees
from tracelens.source.cache import discover_project_incremental
from tracelens.source.discovery import discover_project
from tracelens.source.git_scope import changed_lines, changed_renames, get_file_at_revision, is_test_file
from tracelens.source.graph import ChangeImpact, ProjectGraph, build_project_graph, compute_change_impact
from tracelens.synthesis.test_synth import (
    SynthesizedTest,
    synthesize_regression_tests_from_verdicts,
    synthesize_tests_from_mutations,
)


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


def _domain_assumption_from_dict(raw: Any) -> DomainAssumption:
    if not isinstance(raw, dict):
        return DomainAssumption()
    bounds_raw = raw.get("int_bounds")
    int_bounds = (
        (int(bounds_raw[0]), int(bounds_raw[1]))
        if isinstance(bounds_raw, (list, tuple)) and len(bounds_raw) == 2
        else None
    )
    vt_raw = raw.get("var_types")
    var_types = {str(k): str(v) for k, v in vt_raw.items()} if isinstance(vt_raw, dict) else {}
    return DomainAssumption(
        var_types=var_types,
        int_bounds=int_bounds,
        modelled_domain=str(raw.get("modelled_domain", "int_bool_none")),
        allow_str_container=bool(raw.get("allow_str_container", False)),
        max_loop_iterations=int(raw.get("max_loop_iterations", 8)),
        allow_exceptions=bool(raw.get("allow_exceptions", True)),
        str_max_len=int(raw.get("str_max_len", 32)),
        container_max_len=int(raw.get("container_max_len", 16)),
        bounded_exhaustive=bool(raw.get("bounded_exhaustive", False)),
    )


def _semantic_verdict_from_dict(raw: dict[str, Any]) -> SemanticVerdict:
    st_raw = str(raw.get("status", VerdictStatus.UNKNOWN.value))
    try:
        status = VerdictStatus(st_raw)
    except ValueError:
        status = VerdictStatus.UNKNOWN

    ro_raw = raw.get("replay_outcome")
    replay_outcome: ReplayOutcome | None = None
    if isinstance(ro_raw, dict):
        replay_outcome = ReplayOutcome(
            inputs=dict(ro_raw.get("inputs") or {}),
            old_value_repr=ro_raw.get("old_value_repr"),
            new_value_repr=ro_raw.get("new_value_repr"),
            old_exception=ro_raw.get("old_exception"),
            new_exception=ro_raw.get("new_exception"),
            diverged=bool(ro_raw.get("diverged", False)),
            error=ro_raw.get("error"),
        )

    return SemanticVerdict(
        expr_old=str(raw.get("expr_old", "")),
        expr_new=str(raw.get("expr_new", "")),
        status=status,
        reason=str(raw.get("reason", "")),
        assumptions=_domain_assumption_from_dict(raw.get("assumptions")),
        solver_backend=str(raw.get("solver_backend", "none")),
        solver_candidate=raw.get("solver_candidate"),
        verified_witness=raw.get("verified_witness"),
        replay_outcome=replay_outcome,
        normalized_old=raw.get("normalized_old"),
        normalized_new=raw.get("normalized_new"),
        schema_version=str(raw.get("schema_version", SCHEMA_VERSION)),
        domain_summary=str(raw.get("domain_summary", "")),
        path_count=int(raw.get("path_count", 0) or 0),
        exceptions_modelled=bool(raw.get("exceptions_modelled", False)),
        evidence_id=raw.get("evidence_id"),
    )


def _lookup_mined_domain(
    mined_domains: dict[str, DomainAssumption],
    rel_path: str,
    symbol: str | None,
) -> DomainAssumption | None:
    if not symbol or not mined_domains:
        return None
    norm = _norm_file(rel_path) or rel_path
    bare = symbol.rsplit(".", 1)[-1]
    for key in (
        f"{rel_path}:{symbol}",
        f"{norm}:{symbol}",
        f"{rel_path}:{bare}",
        f"{norm}:{bare}",
    ):
        if key in mined_domains:
            return mined_domains[key]
    return None


def _read_text_safe(path: str) -> str | None:
    try:
        return pathlib.Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _module_name_from_rel(rel_path: str, src_dir: str = ".") -> str:
    norm = rel_path.replace(os.sep, "/").lstrip("./")
    s_clean = src_dir.replace(os.sep, "/").strip("/")
    if s_clean and s_clean != "." and norm.startswith(s_clean + "/"):
        norm = norm[len(s_clean) + 1 :]
    elif norm.startswith("src/"):
        norm = norm[4:]
    if norm.endswith(".py"):
        norm = norm[:-3]
    if norm.endswith("/__init__"):
        norm = norm[:-9]
    return norm.replace("/", ".")


def _nodes_edges_from_graph_dict(
    graph_dict: dict[str, Any],
) -> tuple[
    tuple[EvidenceNode, ...],
    tuple[EvidenceEdge, ...],
    tuple[Contradiction, ...],
    tuple[TimelineEntry, ...],
]:
    nodes: list[EvidenceNode] = []
    for n in graph_dict.get("nodes") or ():
        if not isinstance(n, dict):
            continue
        try:
            epi = EpistemicStatus(str(n.get("epistemic_status", EpistemicStatus.HYPOTHESIS.value)))
        except ValueError:
            epi = EpistemicStatus.HYPOTHESIS
        nodes.append(
            EvidenceNode(
                evidence_id=str(n.get("evidence_id", "")),
                department=str(n.get("department", "F")),
                epistemic_status=epi,
                kind=str(n.get("kind", "")),
                title=str(n.get("title", "")),
                summary=str(n.get("summary", "")),
                file=n.get("file"),
                lineno=n.get("lineno"),
                symbol=n.get("symbol"),
                commit=n.get("commit"),
                confidence=str(n.get("confidence", "medium")),
                uncertainty=tuple(str(u) for u in (n.get("uncertainty") or ())),
                payload=dict(n.get("payload") or {}),
            )
        )

    edges: list[EvidenceEdge] = []
    for e in graph_dict.get("edges") or ():
        if not isinstance(e, dict):
            continue
        edges.append(
            EvidenceEdge(
                edge_id=str(e.get("edge_id", "")),
                source_id=str(e.get("source_id", "")),
                target_id=str(e.get("target_id", "")),
                relation=str(e.get("relation", "")),
                justification=str(e.get("justification", "")),
                evidence_refs=tuple(str(r) for r in (e.get("evidence_refs") or ())),
            )
        )

    contradictions: list[Contradiction] = []
    for c in graph_dict.get("contradictions") or ():
        if not isinstance(c, dict):
            continue
        contradictions.append(
            Contradiction(
                contradiction_id=str(c.get("contradiction_id", "")),
                evidence_ids=tuple(str(eid) for eid in (c.get("evidence_ids") or ())),
                category=str(c.get("category", "")),
                summary=str(c.get("summary", "")),
                severity=str(c.get("severity", "warning")),
            )
        )

    timeline: list[TimelineEntry] = []
    for t in graph_dict.get("timeline") or ():
        if not isinstance(t, dict):
            continue
        timeline.append(
            TimelineEntry(
                seq=int(t.get("seq", 0)),
                timestamp_utc=t.get("timestamp_utc"),
                commit=t.get("commit"),
                department=str(t.get("department", "F")),
                event_type=str(t.get("event_type", "")),
                summary=str(t.get("summary", "")),
                evidence_ids=tuple(str(eid) for eid in (t.get("evidence_ids") or ())),
            )
        )

    return tuple(nodes), tuple(edges), tuple(contradictions), tuple(timeline)


def _compute_classification_summary(
    *,
    semantic_verdicts: list[SemanticVerdict],
    semantic_metadata: list[dict[str, Any]],
    mutation_results: list[MutationResult],
    runtime_records: list[ExecutionRecord],
    runtime_comparison: dict[str, Any] | None,
    line_map: dict[tuple[str, int], list[str]],
    imp_lines: set[tuple[str, int]],
    baseline_tests_failed: bool,
    changed_tests_files: list[str],
    impact: ChangeImpact | None,
    project_graph: ProjectGraph | None,
) -> dict[str, Any]:
    """Classify behavioural findings strictly without conflating difference with bug."""
    categories: dict[str, list[dict[str, Any]]] = {
        "equivalent_refactor": [],
        "confirmed_regression": [],
        "intentional_change": [],
        "unresolved_behavioural_difference": [],
        "test_gap": [],
        "unknown_unsupported": [],
    }

    rt_labels = set((runtime_comparison or {}).get("labels") or ())
    rt_has_potential_reg = "Potential regression" in rt_labels
    rt_sections = (runtime_comparison or {}).get("sections") or {}
    rt_direct_refs = (
        _parse_runtime_comparison_refs(
            {
                "sections": {
                    "evidence": rt_sections.get("evidence") or (),
                    "consequence": [
                        *(
                            msg
                            for msg in (rt_sections.get("consequence") or ())
                            if " changed (" in str(msg) or "Previously executed functions now skipped:" in str(msg)
                        ),
                        *(
                            msg
                            for msg in ((runtime_comparison or {}).get("state_transition_diffs") or ())
                            if " changed (" in str(msg)
                        ),
                    ],
                }
            }
        )
        if runtime_comparison
        else []
    )

    # Collect runtime-observed exceptions and failing runs across records
    rt_exception_fns: set[tuple[str, str]] = set()
    rt_failing_records: list[ExecutionRecord] = []
    rt_nonzero_exit = False
    for rec in runtime_records:
        has_uncaught = any(exc.get("uncaught", True) for exc in rec.exceptions)
        if rec.exit_status != 0 or has_uncaught:
            rt_failing_records.append(rec)
        if rec.exit_status != 0:
            rt_nonzero_exit = True
        for exc in rec.exceptions:
            if exc.get("uncaught", True):
                ef = _norm_file(exc.get("file"))
                if ef and exc.get("func"):
                    rt_exception_fns.add((ef, str(exc.get("func"))))

    def _has_direct_runtime_signal(
        rel_file: str, sym: str | None, ln: int | None, end_ln: int | None
    ) -> bool:
        nf = _norm_file(rel_file) or rel_file
        if sym and any(
            ef == nf and _symbols_match(sym, efn, allow_method_co_name=True)
            for ef, efn in rt_exception_fns
        ):
            return True
        if rt_has_potential_reg:
            for rf, rs, rln, _ in rt_direct_refs:
                if rf == nf and (
                    (sym and rs and _symbols_match(sym, rs, allow_method_co_name=True))
                    or (rln is not None and ln is not None and ln <= rln <= (end_ln or ln))
                ):
                    return True
        return False

    def _witness_reproduced_in_failing_run(
        rel_file: str, sym: str | None, witness: dict[str, Any] | None
    ) -> bool:
        if not witness or not rt_failing_records:
            return False
        nf = _norm_file(rel_file) or rel_file
        for rec in rt_failing_records:
            for snap in rec.var_snapshots:
                if not isinstance(snap, dict):
                    continue
                sf = _norm_file(snap.get("file"))
                sfn = snap.get("func")
                svars = snap.get("vars")
                if sf != nf or not isinstance(svars, dict):
                    continue
                if sym is not None and not (
                    sfn and _symbols_match(sym, str(sfn), allow_method_co_name=True)
                ):
                    continue
                if all(
                    wk in svars and (svars[wk] == wv or svars[wk] == repr(wv))
                    for wk, wv in witness.items()
                ):
                    return True
        return False

    # Coverage lookup by (file, lineno) -> list of test nodeids
    def _covering_tests_for_span(rel_file: str, start_ln: int | None, end_ln: int | None) -> list[str]:
        if not line_map and not imp_lines:
            return []
        nf = _norm_file(rel_file) or rel_file
        lo = start_ln or 1
        hi = end_ln or lo
        covered: set[str] = set()
        for (cf, cln), tlist in line_map.items():
            if _norm_file(cf) == nf and lo <= cln <= hi:
                covered.update(tlist)
        return sorted(covered)

    # Check whether runtime was actually executed or baseline coverage ran
    coverage_ran = bool(line_map or imp_lines)
    runtime_ran = bool(runtime_records)

    for idx, verdict in enumerate(semantic_verdicts):
        meta = semantic_metadata[idx] if idx < len(semantic_metadata) else {}
        vf = _norm_file(meta.get("file")) or "<unknown>"
        sym = meta.get("symbol")
        ln = meta.get("lineno")
        end_ln = meta.get("end_lineno")
        if end_ln is None and project_graph is not None and sym:
            for qn, sinfo in project_graph.symbols.items():
                if _norm_file(sinfo.file) == vf and _symbols_match(qn, sym):
                    ln = ln or sinfo.lineno
                    end_ln = sinfo.end_lineno
                    break
        end_ln = end_ln or ln

        base_entry: dict[str, Any] = {
            "file": vf,
            "symbol": sym,
            "lineno": ln,
            "evidence_id": verdict.evidence_id,
            "status": verdict.status.value,
            "reason": verdict.reason,
        }
        if verdict.verified_witness is not None:
            base_entry["verified_witness"] = verdict.verified_witness

        if verdict.status == VerdictStatus.EQUIVALENT:
            rt_contradicts = _has_direct_runtime_signal(vf, sym, ln, end_ln) and (
                rt_has_potential_reg
                or (
                    sym is not None
                    and any(
                        ef == vf and _symbols_match(sym, efn, allow_method_co_name=True)
                        for ef, efn in rt_exception_fns
                    )
                )
            )
            if rt_contradicts:
                base_entry["classification_reason"] = (
                    "Semantic EQUIVALENT contradicted by runtime regression observation."
                )
                categories["unknown_unsupported"].append(base_entry)
            else:
                base_entry["classification_reason"] = f"Proven equivalent ({verdict.solver_backend})."
                categories["equivalent_refactor"].append(base_entry)
            continue

        if verdict.status != VerdictStatus.DIFFERENT or verdict.verified_witness is None:
            base_entry["classification_reason"] = f"Semantic verdict is {verdict.status.value}."
            categories["unknown_unsupported"].append(base_entry)
            continue

        # Verdict is DIFFERENT with verified replay witness: apply strict non-conflation corroboration!
        fn_muts = [
            mr
            for mr in mutation_results
            if _norm_file(mr.site.file) == vf
            and (ln is None or (ln <= mr.site.lineno <= (end_ln or ln)))
        ]
        killed_muts = [mr for mr in fn_muts if mr.status == MutantStatus.KILLED]
        survived_diff_muts = [
            mr
            for mr in fn_muts
            if mr.status == MutantStatus.SURVIVED
            and mr.semantic_verdict is not None
            and mr.semantic_verdict.status == VerdictStatus.DIFFERENT
        ]
        cov_tests = _covering_tests_for_span(vf, ln, end_ln)
        rt_reg_hit = _has_direct_runtime_signal(vf, sym, ln, end_ln) or (
            (rt_has_potential_reg or rt_nonzero_exit)
            and _witness_reproduced_in_failing_run(vf, sym, verdict.verified_witness)
        )

        # Signal 1: Confirmed regression if corroborated by independent failure signal
        corroborations: list[str] = []
        if rt_reg_hit:
            corroborations.append("runtime regression / exception observed on altered symbol")
        if survived_diff_muts:
            corroborations.append("surviving semantic-diverging mutant on altered guard/boundary")
        if baseline_tests_failed:
            # Check if symbol is covered/affected by tests or directly changed
            if cov_tests or not coverage_ran:
                corroborations.append("baseline test suite failed")

        if corroborations:
            base_entry["corroboration"] = corroborations
            base_entry["classification_reason"] = "; ".join(corroborations)
            categories["confirmed_regression"].append(base_entry)
            continue

        # Signal 2: Intentional change if covering tests pass and kill mutants without runtime regression
        has_passing_coverage = coverage_ran and not baseline_tests_failed and bool(cov_tests)
        no_surviving_diff = not survived_diff_muts
        no_rt_failure = not rt_reg_hit and not (rt_nonzero_exit and _has_direct_runtime_signal(vf, sym, ln, end_ln))

        if (has_passing_coverage and (killed_muts or not fn_muts) and no_surviving_diff and no_rt_failure) or (
            not coverage_ran and not baseline_tests_failed and changed_tests_files and impact and any(t in impact.affected_tests for t in changed_tests_files) and not runtime_ran
        ):
            # Note: In AST-only mode (no test/runtime execution), do NOT claim intentional_change unless tests were actually executed and passed!
            if has_passing_coverage:
                base_entry["corroboration"] = [
                    f"covered by {len(cov_tests)} passing test(s)",
                    *(["boundary mutant(s) killed by tests"] if killed_muts else []),
                ]
                base_entry["classification_reason"] = (
                    "Behavioural change covered by passing tests without runtime regression or surviving boundary mutant."
                )
                categories["intentional_change"].append(base_entry)
                continue

        # Signal 3: Otherwise, NEVER assume behavioural difference == bug!
        base_entry["classification_reason"] = (
            "Verified behavioural difference lacks corroboration (no failing test, runtime regression, "
            "or covering test suite confirming intentionality)."
        )
        categories["unresolved_behavioural_difference"].append(base_entry)

    # Dept D test gaps and unknown/unsupported mutants
    for mr in mutation_results:
        mf = _norm_file(mr.site.file) or mr.site.file
        if mr.status == MutantStatus.SURVIVED:
            categories["test_gap"].append(
                {
                    "file": mf,
                    "lineno": mr.site.lineno,
                    "orig_src": mr.site.orig_src,
                    "mut_src_segment": mr.mut_src_segment,
                    "evidence_id": mr.evidence_id,
                    "verified_witness": (
                        mr.semantic_verdict.verified_witness
                        if mr.semantic_verdict and mr.semantic_verdict.status == VerdictStatus.DIFFERENT
                        else None
                    ),
                    "classification_reason": mr.explanation or "Mutant survived covering tests without EQUIVALENT proof.",
                }
            )
        elif mr.status in (
            MutantStatus.CRASHED,
            MutantStatus.TIMEOUT,
            MutantStatus.UNCOVERED,
            MutantStatus.UNSUPPORTED,
        ):
            categories["unknown_unsupported"].append(
                {
                    "file": mf,
                    "lineno": mr.site.lineno,
                    "status": mr.status.value,
                    "evidence_id": mr.evidence_id,
                    "classification_reason": mr.detail or f"Mutant status {mr.status.value}.",
                }
            )

    # Incomplete runtime traces -> unknown_unsupported note
    for rec in runtime_records:
        if rec.corrupt or rec.truncated or rec.timed_out or rec.interrupted or not rec.complete:
            categories["unknown_unsupported"].append(
                {
                    "file": _norm_file(rec.entry),
                    "run_id": rec.run_id,
                    "status": "incomplete_runtime_trace",
                    "classification_reason": f"Missing-event reasons: {', '.join(rec.missing_event_reasons) or 'incomplete'}",
                }
            )

    counts = {k: len(v) for k, v in categories.items()}
    return {
        "counts": counts,
        "categories": categories,
    }


def _check_parts_no_escaping_symlinks(
    parts: tuple[str, ...],
    start_cur: str,
    raw_path: str,
    *,
    is_abs: bool,
) -> None:
    cur = start_cur
    rest = parts[1:] if is_abs else parts
    for part in rest:
        if part in (".", ".."):
            cur = os.path.join(cur, part)
            continue
        parent = cur
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            parent_real = os.path.realpath(parent)
            target_real = os.path.realpath(cur)
            if os.path.commonpath([parent_real, target_real]) != parent_real:
                raise ValueError(f"Output path symlink escapes directory: {raw_path}")


def _resolve_output_path(out_path: str) -> str:
    """Resolve and validate an output path against NUL/control bytes, traversal, and escaping symlinks."""
    if not isinstance(out_path, str) or not out_path:
        raise ValueError("Output path must be a non-empty string")
    if "\x00" in out_path or any(ord(ch) < 32 or ord(ch) == 127 for ch in out_path):
        raise ValueError(f"Output path contains forbidden characters: {out_path!r}")
    if not os.path.isabs(out_path):
        base = os.getcwd()
        base_real = os.path.realpath(base)
        raw_parts = pathlib.Path(out_path).parts
        _check_parts_no_escaping_symlinks(raw_parts, base_real, out_path, is_abs=False)
        abs_candidate = os.path.abspath(os.path.join(base_real, out_path))
        abs_parts = pathlib.Path(abs_candidate).parts
        _check_parts_no_escaping_symlinks(abs_parts, abs_parts[0], out_path, is_abs=True)
        return safe_resolve_under(base, out_path)

    raw_parts = pathlib.Path(out_path).parts
    _check_parts_no_escaping_symlinks(raw_parts, raw_parts[0], out_path, is_abs=True)

    abs_path = os.path.abspath(out_path)
    abs_parts = pathlib.Path(abs_path).parts
    _check_parts_no_escaping_symlinks(abs_parts, abs_parts[0], out_path, is_abs=True)

    parent_abs = os.path.dirname(abs_path)
    parent_real = os.path.realpath(parent_abs)
    resolved = os.path.realpath(out_path)
    if os.path.islink(out_path) and os.path.commonpath([parent_real, resolved]) != parent_real:
        raise ValueError(f"Output path symlink escapes directory: {out_path}")
    return resolved


def _validate_output_path(out_path: str) -> str:
    """Validate an output artifact path and ensure its parent directory exists."""
    resolved = _resolve_output_path(out_path)
    parent_dir = os.path.dirname(resolved)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    return resolved


def run_investigation(
    repo_root: str,
    base_rev: str = "HEAD",
    head_rev: str = "HEAD",
    src: str = ".",
    tests_dir: str = "tests",
    entry: str | None = None,
    run_runtime: bool = False,
    run_mutation: bool = False,
    synth_tests: bool = False,
    max_commits: int = 20,
    bisect_on_regression: bool = False,
    policy: ExecutionPolicy | None = None,
    *,
    read_only: bool = False,
    intent_contract_path: str | None = None,
    intent_contract: ChangeIntentContract | None = None,
    export_capsule_path: str | None = None,
    check_drift: bool = False,
    include_flakiness: bool = False,
    run_flakiness: bool = False,
    include_dependencies: bool = False,
) -> InvestigationResult:
    """Orchestrate Departments A-F into a unified, evidence-linked InvestigationResult."""
    if not isinstance(repo_root, str) or "\x00" in repo_root:
        raise ValueError("Invalid repo_root path")
    repo_real = os.path.realpath(repo_root)
    if not os.path.isdir(repo_real):
        raise FileNotFoundError(f"Repository directory not found: {repo_root}")

    if intent_contract_path is not None and intent_contract is not None:
        raise ValueError("Cannot specify both intent_contract_path and intent_contract.")
    active_contract: ChangeIntentContract | None = intent_contract
    if intent_contract_path is not None:
        if (
            not isinstance(intent_contract_path, str)
            or not intent_contract_path
            or "\x00" in intent_contract_path
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in intent_contract_path)
        ):
            raise ValueError(f"Invalid intent contract path: {intent_contract_path!r}")
        active_contract = load_intent_contract(intent_contract_path)

    validated_capsule_out: str | None = None
    if export_capsule_path is not None:
        resolved_cap = _resolve_output_path(export_capsule_path)
        if read_only and os.path.commonpath([repo_real, resolved_cap]) == repo_real:
            raise ValueError(
                f"Cannot export capsule inside repo_root when read_only=True: {export_capsule_path}"
            )
        validated_capsule_out = resolved_cap

    src_abs = safe_resolve_under(repo_real, src)
    tests_abs = safe_resolve_under(repo_real, tests_dir)
    rel_src = "." if src_abs == repo_real else os.path.relpath(src_abs, repo_real).replace(os.sep, "/")
    rel_tests = "." if tests_abs == repo_real else os.path.relpath(tests_abs, repo_real).replace(os.sep, "/")

    rel_entry: str | None = None
    if entry is not None:
        entry_abs = safe_resolve_under(repo_real, entry)
        rel_entry = os.path.relpath(entry_abs, repo_real).replace(os.sep, "/")

    validate_git_ref(base_rev)
    validate_git_ref(head_rev)

    if policy is not None:
        if not policy.allow_execution and (run_runtime or run_mutation or synth_tests or run_flakiness):
            raise ValueError("Target code or test execution requested but disallowed by ExecutionPolicy.")
        effective_policy = policy
    else:
        effective_policy = ExecutionPolicy(
            allow_execution=bool(run_runtime or run_mutation or synth_tests or run_flakiness),
            limits=ResourceLimits(),
            allow_runtime_tracing=bool(run_runtime),
            allow_mutation_execution=bool(run_mutation or synth_tests),
            allow_replay_builtins=False,
        )

    redaction = RedactionPolicy()
    extra_limitations: list[str] = [
        f"ExecutionPolicy: allow_execution={effective_policy.allow_execution}, "
        f"sandbox_claim={effective_policy.sandbox_claim}."
    ]

    is_git = _is_git_repo(repo_real)
    if not is_git:
        extra_limitations.append("Target directory is not a Git repository; historical analysis skipped.")

    # =========================================================================
    # Department A: Source & Change Intelligence
    # =========================================================================
    changed_map: dict[str, set[int]] = {}
    renames: dict[str, str] = {}
    if is_git:
        try:
            head_arg = head_rev if base_rev != head_rev else None
            renames = changed_renames(repo_real, base=base_rev, head=head_arg, src=rel_src)
            changed_map = changed_lines(
                repo_real,
                base=base_rev,
                src=rel_src,
                head=head_arg,
                include_deletions=True,
                detect_renames=True,
            )
        except RuntimeError as exc:
            extra_limitations.append(f"Git diff scoping unavailable ({exc}).")
            changed_map = {}
            renames = {}

    if read_only:
        source_change = discover_project(repo_real, changed_map=changed_map or None)
    else:
        try:
            source_change = discover_project_incremental(repo_real, changed_map=changed_map or None)
        except (OSError, PermissionError, ValueError):
            extra_limitations.append("Source index cache not writable; fell back to non-persistent discovery.")
            source_change = discover_project(repo_real, changed_map=changed_map or None)

    source_change = dataclasses.replace(source_change, base_rev=base_rev, head_rev=head_rev)

    # Structural AST tree diff for base_rev..head_rev (or base_rev vs working tree)
    reverse_renames = {v: k for k, v in renames.items()}
    old_tree_files: dict[str, str] = {}
    new_tree_files: dict[str, str] = {}
    if is_git and changed_map:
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
    tree_diff = (
        diff_source_trees(old_tree_files, new_tree_files)
        if (old_tree_files or new_tree_files)
        else {"file_diffs": {}, "cross_file_moves": [], "edits": []}
    )

    project_graph = build_project_graph(repo_real)
    # Derive changed symbol names from tree_diff to enrich impact computation
    changed_sym_hints: list[str] = []
    for ed in tree_diff.get("edits", ()):
        if ed.get("edit_kind") in ("body_modified", "signature_changed", "renamed", "added", "removed"):
            sym_cand = ed.get("symbol_new") or ed.get("symbol_old")
            if sym_cand:
                changed_sym_hints.append(str(sym_cand))
    impact = compute_change_impact(
        project_graph,
        changed_map,
        changed_symbols=tuple(dict.fromkeys(changed_sym_hints)),
    )

    # =========================================================================
    # Department C: Runtime Intelligence (Load stored runs; execute only if opted in)
    # =========================================================================
    try:
        stored_runs = load_runs(repo_real)
    except (OSError, ValueError):
        stored_runs = []

    all_runs: list[dict[str, Any]] = list(stored_runs)
    runtime_records: list[ExecutionRecord] = []
    for r in stored_runs:
        rt_d = r.get("runtime")
        if isinstance(rt_d, dict):
            try:
                runtime_records.append(execution_record_from_dict(rt_d))
            except ValueError:
                pass

    if run_runtime:
        if rel_entry is None:
            extra_limitations.append("run_runtime=True specified without entry script; runtime tracing skipped.")
        else:
            rec = run_traced(
                repo_real,
                entry=rel_entry,
                limits=effective_policy.limits,
                redaction=redaction,
                fingerprint=source_change.fingerprint,
                repo_root=repo_real,
            )
            saved_payload: dict[str, Any] | None = None
            if not read_only:
                try:
                    saved_payload = save_run(repo_real, source_change, rec)
                except (OSError, PermissionError):
                    extra_limitations.append("Runtime history directory not writable; kept trace in memory.")
            if saved_payload is not None:
                all_runs.append(saved_payload)
                runtime_records.append(execution_record_from_dict(saved_payload["runtime"]))
            else:
                mem_id = f"run-{len(all_runs) + 1:04d}"
                mem_rec = dataclasses.replace(rec, run_id=mem_id)
                all_runs.append(
                    {
                        "id": mem_id,
                        "timestamp": mem_rec.timestamp_utc,
                        "fingerprint": source_change.fingerprint,
                        "structure": source_change.to_dict(),
                        "runtime": mem_rec.to_dict(),
                    }
                )
                runtime_records.append(mem_rec)
    else:
        extra_limitations.append("AST-only/static inspection default: runtime target execution not run (run_runtime=False).")

    mined_domains = mine_domain_assumptions(all_runs, margin=2) if all_runs else {}
    runtime_comparison: dict[str, Any] | None = (
        compare_runs(all_runs[-2], all_runs[-1], structural_diff=tree_diff)
        if len(all_runs) >= 2
        else None
    )

    # =========================================================================
    # Department E (Commit Diff) & Department B (Precision Semantic Intelligence)
    # =========================================================================
    hist: dict[str, Any] | None = None
    semantic_verdicts: list[SemanticVerdict] = []
    semantic_metadata: list[dict[str, Any]] = []
    callable_sources_for_synth: list[tuple[str, str | None, int, str | None, str | None, SemanticVerdict]] = []

    if is_git and base_rev != head_rev:
        try:
            hist = analyze_commit_diff(repo_real, base_rev, head_rev, src=rel_src)
        except RuntimeError as exc:
            extra_limitations.append(f"Historical commit diff failed ({exc}).")
            hist = None

    if hist is not None:
        head_sha = (hist.get("head_metadata") or {}).get("sha")
        for ed in hist.get("expression_diffs", ()):
            fpath = str(ed.get("file", ""))
            sym_new = ed.get("symbol_new") or ed.get("symbol_old")
            ln_new = ed.get("lineno_new") or ed.get("lineno_old")
            sha = (ed.get("commit_metadata") or {}).get("sha") or head_sha
            verdict = _semantic_verdict_from_dict(ed.get("verdict") or {})

            # Apply runtime-mined DomainAssumption if available and helpful
            mined_dom = _lookup_mined_domain(mined_domains, fpath, sym_new)
            old_p = reverse_renames.get(fpath, fpath)
            o_file_src = old_tree_files.get(old_p) or get_file_at_revision(repo_real, base_rev, old_p)
            n_file_src = new_tree_files.get(fpath) or get_file_at_revision(repo_real, head_rev, fpath)
            if mined_dom is not None and sym_new and o_file_src and n_file_src:
                o_calls = _extract_callables(o_file_src)
                n_calls = _extract_callables(n_file_src)
                sym_old = ed.get("symbol_old") or sym_new
                if sym_old in o_calls and sym_new in n_calls:
                    refined = compare_functions(o_calls[sym_old][2], n_calls[sym_new][2], assumptions=mined_dom)
                    if verdict.status in (VerdictStatus.UNKNOWN, VerdictStatus.UNSUPPORTED) and refined.status in (
                        VerdictStatus.EQUIVALENT,
                        VerdictStatus.DIFFERENT,
                    ):
                        verdict = refined

            semantic_verdicts.append(verdict)
            semantic_metadata.append(
                {
                    "file": fpath,
                    "symbol": sym_new or ed.get("context"),
                    "lineno": ln_new,
                    "commit": sha,
                }
            )
            if verdict.status == VerdictStatus.DIFFERENT and verdict.verified_witness is not None:
                callable_sources_for_synth.append(
                    (fpath, sym_new, int(ln_new or 1), o_file_src, n_file_src, verdict)
                )

    elif is_git and base_rev == head_rev and changed_map:
        # Uncommitted working tree changes vs base_rev
        for rel_p in sorted(changed_map):
            old_p = reverse_renames.get(rel_p, rel_p)
            o_txt = old_tree_files.get(old_p)
            n_txt = new_tree_files.get(rel_p)
            if not o_txt or not n_txt:
                continue
            ast_d = diff_ast_sources(o_txt, n_txt, rel_path=rel_p)
            o_calls = _extract_callables(o_txt)
            n_calls = _extract_callables(n_txt)
            for edit in ast_d.edits:
                if not edit.symbol_old or not edit.symbol_new:
                    continue
                if edit.symbol_old not in o_calls or edit.symbol_new not in n_calls:
                    continue
                dom = _lookup_mined_domain(mined_domains, rel_p, edit.symbol_new)
                verdict = compare_functions(o_calls[edit.symbol_old][2], n_calls[edit.symbol_new][2], assumptions=dom)
                ln_new = n_calls[edit.symbol_new][0]
                semantic_verdicts.append(verdict)
                semantic_metadata.append(
                    {
                        "file": rel_p,
                        "symbol": edit.symbol_new,
                        "lineno": ln_new,
                    }
                )
                if verdict.status == VerdictStatus.DIFFERENT and verdict.verified_witness is not None:
                    callable_sources_for_synth.append(
                        (rel_p, edit.symbol_new, int(ln_new or 1), o_txt, n_txt, verdict)
                    )

    # =========================================================================
    # Department E: Multi-commit Symbol Evolution & Optional Bisect
    # =========================================================================
    evolution_timelines: list[SymbolEvolutionTimeline] = []
    bisect_results: list[SemanticBisectResult] = []

    if is_git and base_rev != head_rev:
        evo_targets: list[tuple[str, str]] = []
        seen_evo: set[tuple[str, str]] = set()
        if hist is not None:
            # Prioritize regression candidates, then modified expression diffs
            for rc in hist.get("regression_candidates", ()):
                rf = str(rc.get("file", ""))
                rs = rc.get("symbol_new") or rc.get("symbol_old")
                if rf and rs and (rf, rs) not in seen_evo:
                    seen_evo.add((rf, rs))
                    evo_targets.append((rf, str(rs)))
            for ed in hist.get("expression_diffs", ()):
                ef = str(ed.get("file", ""))
                es = ed.get("symbol_new") or ed.get("symbol_old")
                if ef and es and (ef, es) not in seen_evo:
                    seen_evo.add((ef, es))
                    evo_targets.append((ef, str(es)))
        # Also include callables in directly changed non-test files (catches intermediate churn like fix commits)
        for rf in sorted(changed_map):
            if is_test_file(rf):
                continue
            for qn, sinfo in sorted(project_graph.symbols.items()):
                if sinfo.kind in ("function", "method") and _norm_file(sinfo.file) == _norm_file(rf):
                    sym_short = qn.split(":", 1)[1] if ":" in qn else qn
                    if (rf, sym_short) not in seen_evo:
                        seen_evo.add((rf, sym_short))
                        evo_targets.append((rf, sym_short))

        for ef, esym in evo_targets[:12]:
            try:
                dom = _lookup_mined_domain(mined_domains, ef, esym)
                tl = track_symbol_evolution(
                    repo_real,
                    ef,
                    esym,
                    base_rev=base_rev,
                    head_rev=head_rev,
                    max_commits=max_commits,
                    assumptions=dom,
                )
                evolution_timelines.append(tl)
            except (RuntimeError, ValueError):
                continue

        if bisect_on_regression:
            bisect_targets: list[tuple[str, str]] = []
            seen_bis: set[tuple[str, str]] = set()
            if hist is not None:
                for rc in hist.get("regression_candidates", ()):
                    rf = str(rc.get("file", ""))
                    rs = rc.get("symbol_new") or rc.get("symbol_old")
                    if rf and rs and (rf, rs) not in seen_bis:
                        seen_bis.add((rf, rs))
                        bisect_targets.append((rf, str(rs)))
            for tl in evolution_timelines:
                if tl.first_diverging_commit and (tl.file, tl.symbol) not in seen_bis:
                    seen_bis.add((tl.file, tl.symbol))
                    bisect_targets.append((tl.file, tl.symbol))

            for bf, bsym in bisect_targets[:3]:
                try:
                    dom = _lookup_mined_domain(mined_domains, bf, bsym)
                    bres = semantic_bisect(repo_real, base_rev, head_rev, bf, bsym, assumptions=dom)
                    bisect_results.append(bres)
                except (RuntimeError, ValueError):
                    continue

    # =========================================================================
    # Department D + Synthesis: Diff/Impact-Scoped Mutation Testing & Test Synth
    # =========================================================================
    mutation_results: list[MutationResult] = []
    mutation_summary: dict[str, Any] = {}
    synthesized_tests: list[SynthesizedTest] = []
    line_map: dict[tuple[str, int], list[str]] = {}
    imp_lines: set[tuple[str, int]] = set()
    baseline_tests_failed = False
    originals: dict[str, str] = {}

    tests_exist = os.path.isdir(tests_abs)
    chosen_framework = "pytest"
    if tests_exist:
        try:
            chosen_framework = _detect_runner(repo_real, rel_tests, "auto")
        except Exception:
            chosen_framework = "pytest"

    if run_mutation:
        if not tests_exist:
            extra_limitations.append(f"Tests directory '{rel_tests}' not found; mutation testing skipped.")
        else:
            # Scope to changed and impacted non-test source files under rel_src
            scope_files: dict[str, set[int] | None] = {}
            for rf, lines in changed_map.items():
                if not is_test_file(rf) and os.path.isfile(os.path.join(repo_real, rf)):
                    if lines:
                        expanded = set(lines)
                        nf = _norm_file(rf) or rf
                        for sinfo in project_graph.symbols.values():
                            if sinfo.kind in ("function", "method") and _norm_file(sinfo.file) == nf:
                                if any(sinfo.lineno <= ln <= sinfo.end_lineno for ln in lines):
                                    expanded.update(range(sinfo.lineno, sinfo.end_lineno + 1))
                        scope_files[rf] = expanded
                    else:
                        scope_files[rf] = None
            for af in impact.affected_files:
                if is_test_file(af):
                    continue
                if rel_src != "." and not (af == rel_src or af.startswith(rel_src + "/")):
                    continue
                if af not in scope_files and os.path.isfile(os.path.join(repo_real, af)):
                    scope_files[af] = None
            if not scope_files:
                for fc in source_change.files:
                    if is_test_file(fc.rel_path):
                        continue
                    if rel_src != "." and not (fc.rel_path == rel_src or fc.rel_path.startswith(rel_src + "/")):
                        continue
                    scope_files[fc.rel_path] = None

            raw_sites = []
            for rf in sorted(scope_files):
                txt = _read_text_safe(os.path.join(repo_real, rf))
                if txt is None:
                    continue
                originals[rf] = txt
                try:
                    raw_sites.extend(find_sites(txt, scope_files[rf], rf))
                except SyntaxError:
                    continue

            if raw_sites:
                try:
                    cov = build_coverage_details(
                        repo_real,
                        tests_dir=rel_tests,
                        src=rel_src,
                        limits=effective_policy.limits,
                    )
                    line_map = cov["line_map"]
                    imp_lines = cov["import_time"]
                    dur = float(cov["duration"])
                    chosen_runner = str(cov["runner"])
                    chosen_framework = chosen_runner

                    items = [
                        (s, "ALL" if (s.file, s.lineno) in imp_lines else tuple(line_map.get((s.file, s.lineno), ())))
                        for s in raw_sites
                    ]
                    mutation_results = run_mutants(
                        repo_real,
                        rel_tests,
                        items,
                        originals,
                        max(5.0, 3.0 * dur),
                        jobs=1,
                        src=rel_src,
                        semantic_check=True,
                        runner=chosen_runner,
                        filter_equivalent_mutants=True,
                    )
                    mutation_summary = compute_mutation_score(mutation_results)
                except RuntimeError as exc:
                    baseline_tests_failed = True
                    msg = str(exc)
                    extra_limitations.append(f"Baseline test suite failed during coverage ({msg}); mutation execution skipped.")
                    mutation_summary = {"baseline_error": msg, "baseline_tests_failed": True}
    else:
        extra_limitations.append("Mutation testing not run (run_mutation=False).")

    if synth_tests:
        seen_synth_keys: set[tuple[str, str, str]] = set()
        if mutation_results and originals:
            try:
                mut_synth = synthesize_tests_from_mutations(
                    repo_real,
                    originals,
                    mutation_results,
                    framework=chosen_framework,
                    src_dir=rel_src,
                )
                for st in mut_synth:
                    key = (st.file, st.function_name, repr(sorted(st.witness.items())))
                    if key not in seen_synth_keys:
                        seen_synth_keys.add(key)
                        synthesized_tests.append(st)
            except Exception as exc:
                extra_limitations.append(f"Mutation test synthesis encountered an issue ({exc}).")

        for vf, vsym, vline, o_src, n_src, verdict in callable_sources_for_synth:
            mod_name = _module_name_from_rel(vf, rel_src)
            if not mod_name:
                continue
            try:
                v_synth = synthesize_regression_tests_from_verdicts(
                    [verdict],
                    mod_name,
                    root=repo_real,
                    function_name=vsym,
                    file=vf,
                    lineno=vline,
                    old_source=o_src,
                    new_source=n_src,
                    framework=chosen_framework,
                    src_dir=rel_src,
                )
                for st in v_synth:
                    key = (st.file, st.function_name, repr(sorted(st.witness.items())))
                    if key not in seen_synth_keys:
                        seen_synth_keys.add(key)
                        synthesized_tests.append(st)
            except Exception as exc:
                extra_limitations.append(
                    f"Regression test synthesis for '{vf}:{vsym or '?'}' failed ({redaction.redact_text(str(exc))})."
                )
                continue

    # =========================================================================
    # Department F: Correlated Report, Evidence Graph, Non-Conflation & Hash
    # =========================================================================
    tested_symbols_set: set[str] | None = None
    if line_map:
        tested_symbols_set = set()
        for qn, sinfo in project_graph.symbols.items():
            if sinfo.kind in ("function", "method"):
                sf = _norm_file(sinfo.file) or sinfo.file
                if any(_norm_file(cf) == sf and sinfo.lineno <= cln <= sinfo.end_lineno for cf, cln in line_map):
                    sym_short = qn.split(":", 1)[1] if ":" in qn else qn
                    tested_symbols_set.add(f"{sf}:{sym_short}")

    refactor_items: list[RefactorVerificationItem] = []
    if is_git and base_rev != head_rev:
        try:
            refactor_items = verify_refactor(
                repo_real,
                base_rev=base_rev,
                head_rev=head_rev,
                src=rel_src,
                use_mined_domains=bool(mined_domains),
                tested_symbols=tested_symbols_set,
                mutation_results=mutation_results or None,
                runtime_comparison=runtime_comparison,
            )
        except RuntimeError:
            refactor_items = []

    primary_bisect = bisect_results[0] if bisect_results else None

    verdicts_for_intent: list[tuple[str | None, str, SemanticVerdict]] = []
    for idx, v in enumerate(semantic_verdicts):
        meta = semantic_metadata[idx] if idx < len(semantic_metadata) else {}
        vf = _norm_file(meta.get("file"))
        vsym = str(meta.get("symbol") or meta.get("context") or f"expr_{idx}")
        verdicts_for_intent.append((vf, vsym, v))

    raw_intent_assessments = evaluate_intent(active_contract, verdicts_for_intent)
    intent_assessments_tuple: tuple[dict[str, Any], ...] = tuple(
        redact_preserving_schema(ia.to_dict(), redaction) for ia in raw_intent_assessments
    )

    # =========================================================================
    # Stage 2 Intelligence Subsystems (C1-C4)
    # =========================================================================
    # C1 Predictive Impact (safe AST/graph/history computation; runs by default)
    predictive_impact_obj = compute_predictive_impact(
        repo_real,
        base_rev=base_rev,
        head_rev=head_rev,
        src=rel_src,
        source_change=source_change,
        project_graph=project_graph,
        tree_diff=tree_diff,
        impact=impact,
        runtime_records=runtime_records,
        mutation_results=mutation_results,
        semantic_verdicts=semantic_verdicts,
        semantic_metadata=semantic_metadata,
        max_commits=max_commits,
    )

    # C2 Behavioural Drift (runs passively when default baseline + complete runs exist, or check_drift=True)
    drift_report_obj = None
    drift_report_dict: dict[str, Any] | None = None
    baseline_default_path = os.path.join(repo_real, ".tracelens", "baselines", "default.json")
    has_complete_runs = any(
        not r.corrupt and not r.timed_out and not r.interrupted and r.complete
        for r in runtime_records
    )
    if check_drift or (os.path.isfile(baseline_default_path) and has_complete_runs):
        drift_report_obj = detect_behavioural_drift(
            repo_real,
            baseline_label="default",
            runs=all_runs,
        )
        drift_report_dict = redact_preserving_schema(drift_report_obj.to_dict(), redaction)

    # C3 Flakiness & Nondeterminism (static_only by default when opted in; live only with run_flakiness + allow_execution)
    flakiness_report_obj = None
    flakiness_report_dict: dict[str, Any] | None = None
    if run_flakiness:
        flakiness_report_obj = analyze_flakiness(
            repo_real,
            tests_dir=rel_tests,
            runs=3,
            runner="auto",
            policy=effective_policy,
            static_only=False,
        )
        flakiness_report_dict = redact_preserving_schema(flakiness_report_obj.to_dict(), redaction)
    elif include_flakiness or run_mutation:
        flakiness_report_obj = analyze_flakiness(
            repo_real,
            tests_dir=rel_tests,
            runs=3,
            runner="auto",
            policy=effective_policy,
            static_only=True,
        )
        flakiness_report_dict = redact_preserving_schema(flakiness_report_obj.to_dict(), redaction)

    # C4 Dependency Behaviour Intelligence (offline-safe; runs when include_dependencies=True)
    dependency_report_obj = None
    dependency_report_dict: dict[str, Any] | None = None
    if include_dependencies:
        dependency_report_obj = analyze_dependencies(
            repo_real,
            base_rev=base_rev if (is_git and base_rev != head_rev) else None,
            head_rev=head_rev if (is_git and base_rev != head_rev) else None,
            src=rel_src,
        )
        dependency_report_dict = redact_preserving_schema(dependency_report_obj.to_dict(), redaction)

    correlated_report = build_correlated_report(
        repo_real,
        source_change=source_change,
        semantic_verdicts=semantic_verdicts or None,
        semantic_metadata=semantic_metadata or None,
        runtime_comparison=runtime_comparison,
        mutation_results=mutation_results if run_mutation and not baseline_tests_failed else None,
        historical_analysis=hist,
        source_graph=project_graph,
        impact_analysis=impact,
        runtime_records=runtime_records or None,
        evolution_timelines=evolution_timelines or None,
        bisect_result=primary_bisect,
        refactor_items=refactor_items or None,
        intent_assessments=intent_assessments_tuple or None,
        predictive_impact=predictive_impact_obj,
        drift_report=drift_report_obj,
        flakiness_report=flakiness_report_obj,
        dependency_report=dependency_report_obj,
    )

    changed_tests_files = [
        p
        for p in (hist.get("all_changed_files", ()) if hist else ())
        if is_test_file(p)
    ]
    classification_summary = redact_preserving_schema(
        _compute_classification_summary(
            semantic_verdicts=semantic_verdicts,
            semantic_metadata=semantic_metadata,
            mutation_results=mutation_results,
            runtime_records=runtime_records,
            runtime_comparison=runtime_comparison,
            line_map=line_map,
            imp_lines=imp_lines,
            baseline_tests_failed=baseline_tests_failed,
            changed_tests_files=changed_tests_files,
            impact=impact,
            project_graph=project_graph,
        ),
        redaction,
    )

    nodes, edges, contradictions, timeline = _nodes_edges_from_graph_dict(correlated_report.evidence_graph)

    synth_dicts = tuple(
        redact_preserving_schema(_dataclass_to_dict(t), redaction) for t in synthesized_tests
    )
    history_summary = redact_preserving_schema(
        {
            "base_rev": base_rev,
            "head_rev": head_rev,
            "commit_diff": hist,
            "evolution_timelines": [_dataclass_to_dict(tl) for tl in evolution_timelines],
            "bisect_results": [_dataclass_to_dict(br) for br in bisect_results],
        },
        redaction,
    )
    source_graph_dict = redact_preserving_schema(project_graph.to_dict(), redaction)
    impact_dict = redact_preserving_schema(impact.to_dict(), redaction)
    impact_dict["predictive_impact"] = redact_preserving_schema(predictive_impact_obj.to_dict(), redaction)
    clean_mut_summary = redact_preserving_schema(mutation_summary, redaction)

    combined_limitations = tuple(
        dict.fromkeys([*correlated_report.limitations, *(redaction.redact_text(x) for x in extra_limitations)])
    )

    investigation_id = (
        f"INV-{sha256_json({'repo': repo_real, 'base': base_rev, 'head': head_rev, 'findings': [f.to_dict() for f in correlated_report.findings], 'summary_metrics': correlated_report.summary_metrics, 'classifications': classification_summary, 'intent_assessments': intent_assessments_tuple})[:12]}"
    )

    result = InvestigationResult(
        investigation_id=investigation_id,
        report_sha256=correlated_report.report_sha256,
        provenance=correlated_report.provenance,
        correlated_report=correlated_report,
        source_graph=source_graph_dict,
        impact_analysis=impact_dict,
        semantic_verdicts=tuple(semantic_verdicts),
        runtime_records=tuple(runtime_records),
        runtime_comparison=correlated_report.summary_metrics.get("runtime_comparison") or redact_preserving_schema(runtime_comparison, redaction) if runtime_comparison is not None else None,
        mutation_results=tuple(mutation_results),
        mutation_summary=clean_mut_summary,
        synthesized_tests=synth_dicts,
        history_summary=history_summary,
        nodes=nodes,
        edges=edges,
        contradictions=contradictions,
        timeline=timeline,
        classification_summary=classification_summary,
        limitations=combined_limitations,
        intent_assessments=intent_assessments_tuple,
        drift_report=drift_report_dict,
        flakiness_report=flakiness_report_dict,
        dependency_report=dependency_report_dict,
        schema_version=INVESTIGATION_SCHEMA_VERSION,
    )

    if validated_capsule_out is not None:
        cap_out = _validate_output_path(validated_capsule_out)
        export_capsule(
            result,
            cap_out,
            base_rev=base_rev,
            head_rev=head_rev,
            source_diffs=tree_diff,
        )

    return result
