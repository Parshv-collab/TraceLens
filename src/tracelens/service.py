"""Unified canonical service layer shared by TraceLens CLI and Desktop HTTP server."""

from __future__ import annotations

import json
import os
import pathlib
import sys
from typing import Any, Sequence

from tracelens.capsule.capsule import export_capsule, replay_capsule
from tracelens.contracts import (
    DiscoveryBudget,
    DomainAssumption,
    MutationSite,
    _dataclass_to_dict,
    discovery_budget_from_dict,
    investigation_result_from_dict,
)
from tracelens.correlation.refactor import verify_refactor
from tracelens.dependencies.analyzer import analyze_dependencies
from tracelens.drift.monitor import capture_drift_baseline, detect_behavioural_drift
from tracelens.flakiness.analyzer import analyze_flakiness
from tracelens.history_intel.bisect import semantic_bisect
from tracelens.history_intel.commits import analyze_commit_diff
from tracelens.impact.scorer import compute_predictive_impact
from tracelens.integrations import (
    analyze_pr,
    format_github_comment,
    format_gitlab_note,
    post_github_pr_comment,
    post_gitlab_mr_note,
    render_pr_markdown,
)
from tracelens.investigate import discover_behavioural_bugs, run_investigation
from tracelens.mutation.coverage import build_coverage
from tracelens.mutation.operators import find_sites
from tracelens.mutation.runner import compute_mutation_score, run_mutants
from tracelens.reporting.html_report import render_html_report
from tracelens.reporting.pdf_report import render_pdf_report
from tracelens.reporting.sarif import render_sarif
from tracelens.runtime.compare import compare_runs
from tracelens.runtime.domain_miner import mine_project_domains
from tracelens.runtime.history import load_runs, save_run
from tracelens.runtime.tracer import run_traced
from tracelens.security import (
    ExecutionPolicy,
    ResourceLimits,
    safe_resolve_under,
    sha256_bytes,
    validate_git_ref,
)
from tracelens.semantic.engine import compare_expressions
from tracelens.source.discovery import discover_project
from tracelens.source.git_scope import changed_lines
from tracelens.synthesis.test_synth import render_test_file, synthesize_tests_from_mutations


def _validate_input_path(path: str, label: str = "path") -> str:
    """Validate a path string against emptiness, NUL bytes, and control characters."""
    if not isinstance(path, str) or not path:
        raise ValueError(f"Invalid {label}: {path!r}")
    if "\x00" in path or any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        raise ValueError(f"Invalid {label}: contains forbidden control characters.")
    return path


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


def _resolve_output_path(out_path: str, *, base_dir: str | None = None) -> str:
    """Resolve and validate an output path against NUL/control bytes, traversal, and escaping symlinks."""
    if not isinstance(out_path, str) or not out_path:
        raise ValueError("Output path must be a non-empty string")
    if "\x00" in out_path or any(ord(ch) < 32 or ord(ch) == 127 for ch in out_path):
        raise ValueError(f"Output path contains forbidden characters: {out_path!r}")
    if not os.path.isabs(out_path):
        base = base_dir or os.getcwd()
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


def _validate_output_path(out_path: str, *, base_dir: str | None = None) -> str:
    """Validate an output artifact path and ensure its parent directory exists."""
    resolved = _resolve_output_path(out_path, base_dir=base_dir)
    parent_dir = os.path.dirname(resolved)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    return resolved


def _parse_var_types(items: Sequence[str] | dict[str, str]) -> dict[str, str]:
    if isinstance(items, dict):
        return {str(k).strip(): str(v).strip() for k, v in items.items()}
    out: dict[str, str] = {}
    for item in items:
        if not isinstance(item, str) or "=" not in item:
            raise ValueError(f"--type must be VAR=TYPE, got {item!r}")
        k, v = item.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _collect_mutation_inputs(
    root: str, src: str, tests: str, base: str, use_all: bool
) -> tuple[str, str, dict[str, str], list[MutationSite]]:
    """Collect mutation targets resolving src and tests strictly under root (CWD-independent)."""
    if not isinstance(root, str) or not root or "\x00" in root:
        raise ValueError(f"Invalid project root: {root!r}")
    root_real = os.path.realpath(root)
    if not os.path.isdir(root_real):
        raise FileNotFoundError(f"Project directory not found: {root}")

    src_abs = safe_resolve_under(root_real, src)
    tests_abs = safe_resolve_under(root_real, tests)
    rel_src = "." if src_abs == root_real else os.path.relpath(src_abs, root_real).replace(os.sep, "/")
    rel_tests = "." if tests_abs == root_real else os.path.relpath(tests_abs, root_real).replace(os.sep, "/")

    if use_all:
        cs = discover_project(src_abs)
        scope: dict[str, set[int] | None] = {f.rel_path: None for f in cs.files}
    else:
        validate_git_ref(base)
        scope = changed_lines(root_real, base=base, src=rel_src)

    originals: dict[str, str] = {}
    raw_sites: list[MutationSite] = []
    for rel, allowed in sorted(scope.items()):
        full = os.path.join(src_abs if use_all else root_real, rel)
        rel_from_root = os.path.relpath(full, root_real).replace(os.sep, "/")
        with open(full, "r", encoding="utf-8-sig") as fh:
            originals[rel_from_root] = fh.read()
        raw_sites.extend(find_sites(originals[rel_from_root], allowed, rel_from_root))
    return rel_src, rel_tests, originals, raw_sites


# =============================================================================
# 18 Canonical Service Functions (SPEC §5.1)
# =============================================================================


def svc_check_expr(
    expr_old: str,
    expr_new: str,
    types: Sequence[str] | dict[str, str] = (),
    bounds: tuple[int, int] | list[int] | None = None,
) -> dict[str, Any]:
    """Compare two Python expressions semantically."""
    int_bounds: tuple[int, int] | None = None
    if bounds is not None:
        if len(bounds) != 2:
            raise ValueError("bounds must be a 2-tuple of (LO, HI)")
        int_bounds = (int(bounds[0]), int(bounds[1]))
    dom = DomainAssumption(var_types=_parse_var_types(types), int_bounds=int_bounds)
    verdict = compare_expressions(expr_old, expr_new, assumptions=dom)
    return verdict.to_dict()


def svc_record(
    project: str,
    entry: str | None = None,
    env: Sequence[str] | dict[str, str] = (),
    timeout: float = 30.0,
    interactive: bool = False,
    target_args: Sequence[str] = (),
    allow_interactive: bool = True,
) -> dict[str, Any]:
    """Record an isolated runtime trace and persist it under <project>/.tracelens/runs."""
    if interactive:
        if not allow_interactive or not sys.stdin.isatty():
            raise ValueError("Interactive recording requires an interactive TTY CLI session.")
    if timeout <= 0:
        raise ValueError("timeout must be > 0")

    env_overrides: dict[str, str] = {}
    if isinstance(env, dict):
        env_overrides = {str(k): str(v) for k, v in env.items()}
    else:
        for item in env:
            if not isinstance(item, str) or "=" not in item:
                raise ValueError("--env must be KEY=VALUE")
            k, v = item.split("=", 1)
            env_overrides[k] = v

    structure = discover_project(project)
    rec = run_traced(
        project,
        entry=entry,
        args=list(target_args),
        env_overrides=env_overrides,
        interactive=interactive,
        limits=ResourceLimits(timeout_s=float(timeout)),
        fingerprint=structure.fingerprint,
    )
    return save_run(project, structure, rec)


def svc_compare(
    project: str,
    prev: str | None = None,
    curr: str | None = None,
) -> dict[str, Any]:
    """Compare two recorded runtime runs."""
    runs = load_runs(project)
    by_id = {r["id"]: r for r in runs}
    prev_r = by_id.get(prev) if prev else (runs[-2] if len(runs) >= 2 else None)
    curr_r = by_id.get(curr) if curr else (runs[-1] if len(runs) >= 2 else None)
    if not prev_r or not curr_r:
        raise ValueError("Need at least 2 valid execution IDs to compare.")
    return compare_runs(prev_r, curr_r)


def svc_history(project: str) -> list[dict[str, Any]]:
    """List recorded runtime runs for a project."""
    return load_runs(project)


def svc_mutate(
    project: str,
    src: str = ".",
    tests: str = "tests",
    base: str = "HEAD",
    use_all: bool = False,
    jobs: int | None = None,
    min_score: float | None = None,
    semantic: bool = False,
    runner: str = "auto",
) -> dict[str, Any]:
    """Run diff-scoped or full mutation testing for a project."""
    if jobs is None:
        from tracelens.mutation.runner import default_mutation_jobs

        jobs = default_mutation_jobs()
    if jobs < 1:
        raise ValueError("jobs must be >= 1")
    if runner not in ("auto", "unittest", "pytest"):
        raise ValueError(f"Unsupported runner: {runner!r}")
    _ = min_score  # Threshold enforcement handled by caller/CLI exit code while preserving exact JSON schema.

    root = os.path.realpath(project)
    rel_src, rel_tests, originals, raw_sites = _collect_mutation_inputs(
        root, src, tests, base, use_all
    )
    if not raw_sites:
        return {"summary": compute_mutation_score([]), "results": []}

    line_map, imp, dur = build_coverage(root, rel_tests, rel_src, runner=runner)
    items = [
        (s, "ALL" if (s.file, s.lineno) in imp else tuple(line_map.get((s.file, s.lineno), ())))
        for s in raw_sites
    ]
    results = run_mutants(
        root,
        rel_tests,
        items,
        originals,
        max(5.0, 3.0 * dur),
        jobs,
        rel_src,
        semantic,
        runner,
    )
    summary = compute_mutation_score(results)
    return {"summary": summary, "results": [r.to_dict() for r in results]}


def svc_synth_tests(
    project: str,
    src: str = ".",
    tests: str = "tests",
    base: str = "HEAD",
    use_all: bool = False,
    framework: str = "pytest",
    out: str | None = None,
) -> dict[str, Any]:
    """Synthesize and closed-loop verify tests for surviving mutants."""
    if framework not in ("pytest", "unittest"):
        raise ValueError(f"Unsupported test framework: {framework!r}")
    out_path = _validate_output_path(out) if out is not None else None

    root = os.path.realpath(project)
    rel_src, rel_tests, originals, raw_sites = _collect_mutation_inputs(
        root, src, tests, base, use_all
    )
    if not raw_sites:
        return {
            "tests": [],
            "rendered": "",
            "count": 0,
            "verified_count": 0,
            "out_path": None,
        }

    line_map, imp, dur = build_coverage(root, rel_tests, rel_src)
    items = [
        (s, "ALL" if (s.file, s.lineno) in imp else tuple(line_map.get((s.file, s.lineno), ())))
        for s in raw_sites
    ]
    from tracelens.mutation.runner import default_mutation_jobs

    results = run_mutants(
        root,
        rel_tests,
        items,
        originals,
        max(5.0, 3.0 * dur),
        default_mutation_jobs(),
        rel_src,
        semantic_check=True,
    )
    synth = synthesize_tests_from_mutations(
        root, originals, results, framework=framework, src_dir=rel_src
    )
    rendered = render_test_file(synth, framework=framework)
    if out_path is not None:
        pathlib.Path(out_path).write_text(rendered, encoding="utf-8")

    return {
        "tests": [_dataclass_to_dict(t) for t in synth],
        "rendered": rendered,
        "count": len(synth),
        "verified_count": sum(1 for t in synth if t.verified_kills_mutant),
        "out_path": out_path,
    }


def svc_mine_domains(project: str, margin: int = 2) -> dict[str, Any]:
    """Mine runtime type and bound assumptions."""
    mined = mine_project_domains(project, margin=margin)
    return {k: v.to_dict() for k, v in mined.items()}


def svc_verify_refactor(
    repo: str,
    base: str = "HEAD~1",
    head: str = "HEAD",
    src: str = ".",
) -> list[dict[str, Any]]:
    """Verify function refactors across Git revisions."""
    items = verify_refactor(repo, base_rev=base, head_rev=head, src=src)
    return [
        {
            "file": i.file,
            "function": i.function_name,
            "classification": i.classification,
            "verdict": i.verdict.to_dict(),
        }
        for i in items
    ]


def svc_bisect(
    repo: str,
    good_rev: str,
    bad_rev: str,
    file: str,
    func: str,
) -> dict[str, Any]:
    """Run semantic git bisect for a function."""
    res = semantic_bisect(repo, good_rev, bad_rev, file, func)
    return {
        "first_bad_commit": res.first_bad_commit,
        "verified_witness": res.verified_witness,
        "reason": res.reason,
        "steps": [
            {"commit": s.commit, "status": s.status.value, "witness": s.verified_witness}
            for s in res.steps
        ],
    }


def svc_history_diff(
    repo: str,
    base: str,
    head: str = "HEAD",
    src: str = ".",
) -> dict[str, Any]:
    """Analyze semantic changes between two Git revisions."""
    return analyze_commit_diff(repo, base, head, src=src)


def _resolve_artifact_targets(
    repo: str,
    *,
    read_only: bool,
    export_capsule_path: str | None,
    html: str | None,
    pdf: str | None,
    sarif: str | None,
    out_json: str | None,
) -> tuple[str | None, str | None, str | None, str | None, str | None]:
    capsule_out: str | None = None
    if export_capsule_path is not None:
        resolved_cap = _resolve_output_path(export_capsule_path)
        if read_only:
            repo_real = os.path.realpath(repo)
            if os.path.commonpath([repo_real, resolved_cap]) == repo_real:
                raise ValueError(
                    f"Cannot export capsule inside repo_root when --read-only is set: {export_capsule_path}"
                )
        capsule_out = _validate_output_path(export_capsule_path)
    return (
        capsule_out,
        _validate_output_path(html) if html is not None else None,
        _validate_output_path(pdf) if pdf is not None else None,
        _validate_output_path(sarif) if sarif is not None else None,
        _validate_output_path(out_json) if out_json is not None else None,
    )


def _export_investigation_outputs(
    inv: Any,
    *,
    html_path: str | None,
    pdf_path: str | None,
    sarif_path: str | None,
    json_path: str | None,
) -> dict[str, Any]:
    report = inv.correlated_report
    call_edges = [edge for rec in inv.runtime_records for edge in rec.call_edges] or None
    if html_path is not None:
        pathlib.Path(html_path).write_text(
            render_html_report(report, call_edges=call_edges, investigation=inv),
            encoding="utf-8",
        )
    if pdf_path is not None:
        render_pdf_report(report, pdf_path, investigation=inv)
    if sarif_path is not None:
        pathlib.Path(sarif_path).write_text(
            json.dumps(render_sarif(report, investigation=inv), indent=2),
            encoding="utf-8",
        )
    inv_dict = inv.to_dict()
    if json_path is not None:
        pathlib.Path(json_path).write_text(
            json.dumps(inv_dict, indent=2),
            encoding="utf-8",
        )
    return inv_dict


def svc_investigate(
    repo: str,
    base: str = "HEAD",
    head: str = "HEAD",
    src: str = ".",
    tests: str = "tests",
    entry: str | None = None,
    run_runtime: bool = False,
    run_mutation: bool = False,
    synth_tests: bool = False,
    max_commits: int = 20,
    bisect: bool = False,
    read_only: bool = True,
    intent: str | None = None,
    export_capsule_path: str | None = None,
    html: str | None = None,
    pdf: str | None = None,
    sarif: str | None = None,
    out_json: str | None = None,
    check_drift: bool = False,
    include_flakiness: bool = False,
    run_flakiness: bool = False,
    include_dependencies: bool = False,
    allow_sandboxed_propagation: bool = False,
    validate_history: bool = False,
    verify_patches: bool = False,
    open_ended: bool = False,
    budget: DiscoveryBudget | dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Produce a correlated investigation report and optionally export artifacts."""
    capsule_out, html_path, pdf_path, sarif_path, json_path = _resolve_artifact_targets(
        repo, read_only=read_only, export_capsule_path=export_capsule_path,
        html=html, pdf=pdf, sarif=sarif, out_json=out_json,
    )
    inv = run_investigation(
        repo,
        base_rev=base,
        head_rev=head,
        src=src,
        tests_dir=tests,
        entry=entry,
        run_runtime=run_runtime,
        run_mutation=run_mutation,
        synth_tests=synth_tests,
        max_commits=max_commits,
        bisect_on_regression=bisect,
        read_only=read_only,
        intent_contract_path=intent,
        export_capsule_path=capsule_out,
        check_drift=check_drift,
        include_flakiness=include_flakiness,
        run_flakiness=run_flakiness,
        include_dependencies=include_dependencies,
        allow_sandboxed_propagation=allow_sandboxed_propagation,
        validate_history=validate_history,
        verify_patches=verify_patches,
        open_ended=open_ended,
        budget=budget,
    )
    return _export_investigation_outputs(
        inv, html_path=html_path, pdf_path=pdf_path, sarif_path=sarif_path, json_path=json_path,
    )


def svc_discover(
    repo: str,
    base: str = "HEAD~1",
    head: str = "HEAD",
    src: str = ".",
    tests: str = "tests",
    max_commits: int = 20,
    read_only: bool = True,
    static_only: bool = False,
    verify_patches: bool = True,
    validate_history: bool = False,
    intent: str | None = None,
    export_capsule_path: str | None = None,
    html: str | None = None,
    pdf: str | None = None,
    sarif: str | None = None,
    out_json: str | None = None,
    budget: DiscoveryBudget | dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run unified open-ended behavioural discovery across unfamiliar Python repositories."""
    capsule_out, html_path, pdf_path, sarif_path, json_path = _resolve_artifact_targets(
        repo, read_only=read_only, export_capsule_path=export_capsule_path,
        html=html, pdf=pdf, sarif=sarif, out_json=out_json,
    )
    eff_policy = ExecutionPolicy(allow_execution=False) if static_only else None
    eff_budget = discovery_budget_from_dict(budget) if budget is not None else None
    inv = discover_behavioural_bugs(
        repo,
        base_rev=base,
        head_rev=head,
        src=src,
        tests_dir=tests,
        policy=eff_policy,
        read_only=read_only,
        max_commits=max_commits,
        intent_contract_path=intent,
        export_capsule_path=capsule_out,
        validate_history=validate_history,
        verify_patches=verify_patches and not static_only,
        budget=eff_budget,
    )
    return _export_investigation_outputs(
        inv, html_path=html_path, pdf_path=pdf_path, sarif_path=sarif_path, json_path=json_path,
    )


def svc_export_capsule(
    investigation_json_path: str,
    out_path: str,
    base_rev: str | None = None,
    head_rev: str | None = None,
) -> dict[str, Any]:
    """Export a tamper-evident Investigation Capsule from a serialized InvestigationResult JSON file."""
    _validate_input_path(investigation_json_path, "investigation JSON path")
    raw_inv = json.loads(pathlib.Path(investigation_json_path).read_text(encoding="utf-8"))
    if not isinstance(raw_inv, dict):
        raise ValueError("Investigation JSON must be a JSON object.")
    inv_obj = investigation_result_from_dict(raw_inv)
    validated_out = _validate_output_path(out_path)
    return export_capsule(
        inv_obj,
        validated_out,
        base_rev=base_rev,
        head_rev=head_rev,
    )


def svc_replay_capsule(
    capsule_path: str,
    authorize_exec: bool = False,
    repo_root: str | None = None,
) -> dict[str, Any]:
    """Verify and replay an Investigation Capsule."""
    _validate_input_path(capsule_path, "capsule path")
    if repo_root is not None:
        _validate_input_path(repo_root, "repo path")
    return replay_capsule(
        capsule_path,
        authorize_exec=authorize_exec,
        repo_root=repo_root,
    )


def svc_impact(
    repo: str,
    base: str = "HEAD",
    head: str = "HEAD",
    src: str = ".",
    max_commits: int = 20,
    top: int | None = 20,
) -> dict[str, Any]:
    """Compute predictive change-impact risk scores."""
    if top is not None and top < 1:
        raise ValueError("--top must be >= 1")
    rep = compute_predictive_impact(
        repo,
        base_rev=base,
        head_rev=head,
        src=src,
        max_commits=max_commits,
    )
    payload = rep.to_dict()
    if top is not None:
        payload["symbol_scores"] = payload["symbol_scores"][:top]
        payload["file_scores"] = payload["file_scores"][:top]
    return payload


def svc_drift(
    project: str,
    baseline: str = "default",
    capture_baseline: bool = False,
    window: int = 5,
) -> dict[str, Any]:
    """Capture a drift baseline or detect behavioural drift."""
    if capture_baseline:
        return capture_drift_baseline(project, label=baseline)
    rep = detect_behavioural_drift(
        project,
        baseline_label=baseline,
        window=window,
    )
    return rep.to_dict()


def svc_flakiness(
    project: str,
    tests: str = "tests",
    runs: int = 3,
    runner: str = "auto",
    static_only: bool = True,
    test_filter: str | None = None,
) -> dict[str, Any]:
    """Detect flaky tests and AST nondeterminism hazards."""
    rep = analyze_flakiness(
        project,
        tests_dir=tests,
        runs=runs,
        runner=runner,
        policy=ExecutionPolicy(allow_execution=not static_only),
        static_only=static_only,
        test_filter=test_filter,
    )
    return rep.to_dict()


def svc_deps(
    project: str,
    base: str | None = None,
    head: str | None = None,
    src: str = ".",
) -> dict[str, Any]:
    """Analyze dependency manifests, usage, diffs, and deprecated APIs."""
    rep = analyze_dependencies(
        project,
        base_rev=base,
        head_rev=head,
        src=src,
    )
    return rep.to_dict()


def svc_pr_analyze(
    repo: str,
    base: str = "HEAD~1",
    head: str = "HEAD",
    src: str = ".",
    tests: str = "tests",
    intent: str | None = None,
    comment_out: str | None = None,
    sarif: str | None = None,
    run_runtime: bool = False,
    run_mutation: bool = False,
    post_github: bool = False,
    post_gitlab: bool = False,
) -> dict[str, Any]:
    """Analyze PR/MR changes and optionally write/post review artifacts."""
    gh_cfg: tuple[str, int, str, str] | None = None
    gl_cfg: tuple[str, int, str, str] | None = None

    if post_github:
        gh_token = os.environ.get("GITHUB_TOKEN", "").strip()
        gh_repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
        raw_pr = os.environ.get("PR_NUMBER", "").strip()
        missing_gh: list[str] = []
        if not gh_token:
            missing_gh.append("GITHUB_TOKEN")
        if not gh_repo:
            missing_gh.append("GITHUB_REPOSITORY")
        if not raw_pr:
            missing_gh.append("PR_NUMBER")
        if missing_gh:
            raise ValueError(
                f"Missing required environment variable(s) for --post-github: {', '.join(missing_gh)}"
            )
        try:
            pr_num = int(raw_pr)
        except ValueError:
            raise ValueError(
                f"Invalid PR_NUMBER environment variable: {raw_pr!r}; must be a positive integer."
            ) from None
        if pr_num <= 0:
            raise ValueError(
                f"Invalid PR_NUMBER environment variable: {raw_pr!r}; must be a positive integer."
            )
        gh_api = os.environ.get("GITHUB_API_URL", "https://api.github.com").strip() or "https://api.github.com"
        gh_cfg = (gh_repo, pr_num, gh_token, gh_api)

    if post_gitlab:
        gl_token = os.environ.get("GITLAB_TOKEN", "").strip()
        gl_pid = os.environ.get("CI_PROJECT_ID", "").strip()
        raw_mr = os.environ.get("CI_MERGE_REQUEST_IID", "").strip()
        missing_gl: list[str] = []
        if not gl_token:
            missing_gl.append("GITLAB_TOKEN")
        if not gl_pid:
            missing_gl.append("CI_PROJECT_ID")
        if not raw_mr:
            missing_gl.append("CI_MERGE_REQUEST_IID")
        if missing_gl:
            raise ValueError(
                f"Missing required environment variable(s) for --post-gitlab: {', '.join(missing_gl)}"
            )
        try:
            mr_iid = int(raw_mr)
        except ValueError:
            raise ValueError(
                f"Invalid CI_MERGE_REQUEST_IID environment variable: {raw_mr!r}; must be a positive integer."
            ) from None
        if mr_iid <= 0:
            raise ValueError(
                f"Invalid CI_MERGE_REQUEST_IID environment variable: {raw_mr!r}; must be a positive integer."
            )
        gl_api = (
            os.environ.get("CI_API_V4_URL", "https://gitlab.com/api/v4").strip()
            or "https://gitlab.com/api/v4"
        )
        gl_cfg = (gl_pid, mr_iid, gl_token, gl_api)

    comment_out_path = _validate_output_path(comment_out) if comment_out is not None else None
    sarif_out_path = _validate_output_path(sarif) if sarif is not None else None

    res = analyze_pr(
        repo,
        base_rev=base,
        head_rev=head,
        src=src,
        tests_dir=tests,
        intent_path=intent,
        run_runtime=run_runtime,
        run_mutation=run_mutation,
    )

    markdown_comment = render_pr_markdown(res)
    if comment_out_path is not None:
        pathlib.Path(comment_out_path).write_text(markdown_comment, encoding="utf-8")
    if sarif_out_path is not None:
        pathlib.Path(sarif_out_path).write_text(
            json.dumps(res.sarif, indent=2), encoding="utf-8"
        )

    gh_post_res: dict[str, object] | None = None
    if gh_cfg is not None:
        gh_repo, pr_num, gh_token, gh_api = gh_cfg
        gh_post_res = post_github_pr_comment(
            gh_repo,
            pr_num,
            format_github_comment(res),
            token=gh_token,
            api_url=gh_api,
            dry_run=False,
        )

    gl_post_res: dict[str, object] | None = None
    if gl_cfg is not None:
        gl_pid, mr_iid, gl_token, gl_api = gl_cfg
        gl_post_res = post_gitlab_mr_note(
            gl_pid,
            mr_iid,
            format_gitlab_note(res),
            token=gl_token,
            api_url=gl_api,
            dry_run=False,
        )

    payload = res.to_dict()
    if gh_post_res is not None:
        payload["github_post"] = gh_post_res
    if gl_post_res is not None:
        payload["gitlab_post"] = gl_post_res
    return payload


def generate_report_from_investigation_dict(
    investigation_dict: dict[str, Any],
    fmt: str,
    out_path: str,
) -> dict[str, Any]:
    """Reconstruct InvestigationResult and render HTML/PDF/SARIF/JSON report to out_path."""
    if not isinstance(fmt, str) or not fmt.strip():
        raise ValueError(f"Unsupported report format: {fmt!r}")
    fmt_norm = fmt.strip().lower()
    if fmt_norm not in ("html", "pdf", "sarif", "json"):
        raise ValueError(f"Unsupported report format: {fmt!r}; expected html, pdf, sarif, or json.")

    resolved_out = _validate_output_path(out_path)
    inv = investigation_result_from_dict(investigation_dict)
    report = inv.correlated_report
    call_edges = [edge for rec in inv.runtime_records for edge in rec.call_edges] or None

    if fmt_norm == "html":
        pathlib.Path(resolved_out).write_text(
            render_html_report(report, call_edges=call_edges, investigation=inv),
            encoding="utf-8",
        )
    elif fmt_norm == "pdf":
        render_pdf_report(report, resolved_out, investigation=inv)
    elif fmt_norm == "sarif":
        pathlib.Path(resolved_out).write_text(
            json.dumps(render_sarif(report, investigation=inv), indent=2),
            encoding="utf-8",
        )
    else:
        pathlib.Path(resolved_out).write_text(
            json.dumps(inv.to_dict(), indent=2),
            encoding="utf-8",
        )

    file_bytes = pathlib.Path(resolved_out).read_bytes()
    return {
        "format": fmt_norm,
        "file_path": resolved_out,
        "sha256": sha256_bytes(file_bytes),
        "size_bytes": len(file_bytes),
        "investigation_id": inv.investigation_id,
    }
