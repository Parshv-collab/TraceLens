"""Unified CLI for TraceLens: Program Behaviour Intelligence."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys

from tracelens.capsule.capsule import export_capsule, replay_capsule
from tracelens.contracts import DomainAssumption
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
from tracelens.investigate import _resolve_output_path, run_investigation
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
from tracelens.security import ExecutionPolicy, ResourceLimits, safe_resolve_under
from tracelens.semantic.engine import compare_expressions
from tracelens.source.discovery import discover_project
from tracelens.source.git_scope import changed_lines
from tracelens.synthesis.test_synth import render_test_file, synthesize_tests_from_mutations


def _validate_output_path(out_path: str) -> str:
    """Validate an output artifact path against NUL/control bytes, traversal, and escaping symlinks."""
    if not isinstance(out_path, str) or not out_path:
        raise ValueError("Output path must be a non-empty string")
    if "\x00" in out_path or any(ord(ch) < 32 or ord(ch) == 127 for ch in out_path):
        raise ValueError(f"Output path contains forbidden characters: {out_path!r}")
    if not os.path.isabs(out_path):
        resolved = safe_resolve_under(os.getcwd(), out_path)
    else:
        parent_abs = os.path.dirname(os.path.abspath(out_path))
        parent_real = os.path.realpath(parent_abs)
        resolved = os.path.realpath(out_path)
        if os.path.islink(out_path) and os.path.commonpath([parent_real, resolved]) != parent_real:
            raise ValueError(f"Output path symlink escapes directory: {out_path}")
    parent_dir = os.path.dirname(resolved)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    return resolved


def _parse_var_types(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"--type must be VAR=TYPE, got {item!r}")
        k, v = item.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _collect_mutation_inputs(
    root: str, src: str, tests: str, base: str, use_all: bool
) -> tuple[str, str, dict[str, str], list]:
    safe_resolve_under(root, src)
    safe_resolve_under(root, tests)
    rel_src = os.path.relpath(os.path.realpath(src), root)
    rel_tests = os.path.relpath(os.path.realpath(tests), root)
    if use_all:
        cs = discover_project(os.path.join(root, rel_src))
        scope = {f.rel_path: None for f in cs.files}
    else:
        scope = changed_lines(root, base=base, src=rel_src)

    originals: dict[str, str] = {}
    raw_sites = []
    for rel, allowed in sorted(scope.items()):
        full = os.path.join(root, rel if (rel_src == "." or not use_all) else os.path.join(rel_src, rel))
        rel_from_root = os.path.relpath(full, root).replace(os.sep, "/")
        with open(full, "r", encoding="utf-8-sig") as fh:
            originals[rel_from_root] = fh.read()
        raw_sites.extend(find_sites(originals[rel_from_root], allowed, rel_from_root))
    return rel_src, rel_tests, originals, raw_sites


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    split_at = raw.index("--") if "--" in raw else len(raw)
    cli_args, target_args = raw[:split_at], raw[split_at + 1 :]

    parser = argparse.ArgumentParser(prog="tracelens")
    subs = parser.add_subparsers(dest="cmd", required=True)

    p_expr = subs.add_parser("check-expr", help="Compare two Python expressions semantically")
    p_expr.add_argument("expr_old")
    p_expr.add_argument("expr_new")
    p_expr.add_argument("--type", action="append", default=[], dest="types")
    p_expr.add_argument("--bounds", nargs=2, type=int, metavar=("LO", "HI"))
    p_expr.add_argument("--json", action="store_true")

    p_rec = subs.add_parser("record", help="Record an isolated runtime trace")
    p_rec.add_argument("project")
    p_rec.add_argument("--entry")
    p_rec.add_argument("--env", action="append", default=[])
    p_rec.add_argument("--timeout", type=float, default=30.0)
    p_rec.add_argument("--interactive", action="store_true")

    p_cmp = subs.add_parser("compare", help="Compare two recorded runtime runs")
    p_cmp.add_argument("project")
    p_cmp.add_argument("--prev")
    p_cmp.add_argument("--curr")
    p_cmp.add_argument("--json", action="store_true")

    p_hist = subs.add_parser("history", help="List recorded runtime runs")
    p_hist.add_argument("project")

    p_mut = subs.add_parser("mutate", help="Run diff-scoped or full mutation testing")
    p_mut.add_argument("--src", default=".")
    p_mut.add_argument("--tests", default="tests")
    p_mut.add_argument("--base", default="HEAD")
    p_mut.add_argument("--all", action="store_true")
    p_mut.add_argument("--jobs", type=int, default=1)
    p_mut.add_argument("--min-score", type=float)
    p_mut.add_argument("--semantic", action="store_true")
    p_mut.add_argument("--runner", choices=("auto", "unittest", "pytest"), default="auto")
    p_mut.add_argument("--json", action="store_true")

    p_syn = subs.add_parser("synth-tests", help="Synthesize and verify tests for surviving mutants")
    p_syn.add_argument("--src", default=".")
    p_syn.add_argument("--tests", default="tests")
    p_syn.add_argument("--base", default="HEAD")
    p_syn.add_argument("--all", action="store_true")
    p_syn.add_argument("--framework", choices=("pytest", "unittest"), default="pytest")
    p_syn.add_argument("--out")

    p_mine = subs.add_parser("mine-domains", help="Mine runtime type and bound assumptions")
    p_mine.add_argument("project")
    p_mine.add_argument("--margin", type=int, default=2)
    p_mine.add_argument("--json", action="store_true")

    p_ref = subs.add_parser("verify-refactor", help="Verify function refactors across Git revisions")
    p_ref.add_argument("repo")
    p_ref.add_argument("base", nargs="?", default="HEAD~1")
    p_ref.add_argument("head", nargs="?", default="HEAD")
    p_ref.add_argument("--src", default=".")
    p_ref.add_argument("--json", action="store_true")

    p_bis = subs.add_parser("bisect", help="Semantic git bisect for a function")
    p_bis.add_argument("repo")
    p_bis.add_argument("good_rev")
    p_bis.add_argument("bad_rev")
    p_bis.add_argument("file")
    p_bis.add_argument("func")
    p_bis.add_argument("--json", action="store_true")

    p_hdiff = subs.add_parser("history-diff", help="Analyze semantic changes between two Git revisions")
    p_hdiff.add_argument("repo")
    p_hdiff.add_argument("base")
    p_hdiff.add_argument("head", nargs="?", default="HEAD")
    p_hdiff.add_argument("--src", default=".")
    p_hdiff.add_argument("--json", action="store_true")

    p_inv = subs.add_parser("investigate", help="Produce a correlated investigation report")
    p_inv.add_argument("repo")
    p_inv.add_argument("--base", default="HEAD")
    p_inv.add_argument("--head", default="HEAD")
    p_inv.add_argument("--src", default=".")
    p_inv.add_argument("--tests", default="tests")
    p_inv.add_argument("--entry")
    p_inv.add_argument("--run-runtime", action="store_true")
    p_inv.add_argument("--run-mutation", action="store_true")
    p_inv.add_argument("--synth-tests", action="store_true")
    p_inv.add_argument("--max-commits", type=int, default=20)
    p_inv.add_argument("--bisect", action="store_true")
    p_inv.add_argument("--read-only", action="store_true")
    p_inv.add_argument("--intent", metavar="PATH")
    p_inv.add_argument("--export-capsule", metavar="PATH")
    p_inv.add_argument("--check-drift", action="store_true")
    p_inv.add_argument("--include-flakiness", action="store_true")
    p_inv.add_argument("--run-flakiness", action="store_true")
    p_inv.add_argument("--include-dependencies", action="store_true")
    p_inv.add_argument("--html")
    p_inv.add_argument("--pdf")
    p_inv.add_argument("--sarif")
    p_inv.add_argument("--out-json")
    p_inv.add_argument("--json", action="store_true")

    p_exp = subs.add_parser("export-capsule", help="Export a tamper-evident Investigation Capsule")
    p_exp.add_argument("investigation_json")
    p_exp.add_argument("--out", required=True)
    p_exp.add_argument("--base", dest="base_rev")
    p_exp.add_argument("--head", dest="head_rev")
    p_exp.add_argument("--json", action="store_true")

    p_rep = subs.add_parser("replay-capsule", help="Verify and replay an Investigation Capsule")
    p_rep.add_argument("capsule_path")
    p_rep.add_argument("--authorize-exec", action="store_true")
    p_rep.add_argument("--repo")
    p_rep.add_argument("--json", action="store_true")

    p_imp = subs.add_parser("impact", help="Compute predictive change-impact risk scores")
    p_imp.add_argument("repo")
    p_imp.add_argument("--base", default="HEAD")
    p_imp.add_argument("--head", default="HEAD")
    p_imp.add_argument("--src", default=".")
    p_imp.add_argument("--max-commits", type=int, default=20)
    p_imp.add_argument("--top", type=int)
    p_imp.add_argument("--json", action="store_true")

    p_drf = subs.add_parser("drift", help="Capture drift baseline or detect behavioural drift")
    p_drf.add_argument("project")
    p_drf.add_argument("--baseline", default="default")
    p_drf.add_argument("--capture-baseline", action="store_true")
    p_drf.add_argument("--window", type=int, default=5)
    p_drf.add_argument("--json", action="store_true")

    p_flk = subs.add_parser("flakiness", help="Detect flaky tests and AST nondeterminism hazards")
    p_flk.add_argument("project")
    p_flk.add_argument("--tests", default="tests")
    p_flk.add_argument("--runs", type=int, default=3)
    p_flk.add_argument("--runner", choices=("auto", "pytest", "unittest"), default="auto")
    p_flk.add_argument("--static-only", action="store_true")
    p_flk.add_argument("-k", "--filter", dest="test_filter")
    p_flk.add_argument("--json", action="store_true")

    p_dep = subs.add_parser("deps", help="Analyze dependency manifests, usage, diffs, and deprecated APIs")
    p_dep.add_argument("project")
    p_dep.add_argument("--base")
    p_dep.add_argument("--head")
    p_dep.add_argument("--src", default=".")
    p_dep.add_argument("--json", action="store_true")

    p_pr = subs.add_parser("pr-analyze", help="Analyze PR/MR changes and optionally render/post review comment")
    p_pr.add_argument("repo")
    p_pr.add_argument("--base", default="HEAD~1")
    p_pr.add_argument("--head", default="HEAD")
    p_pr.add_argument("--src", default=".")
    p_pr.add_argument("--tests", default="tests")
    p_pr.add_argument("--intent", metavar="PATH")
    p_pr.add_argument("--comment-out", metavar="PATH")
    p_pr.add_argument("--sarif", metavar="PATH")
    p_pr.add_argument("--run-runtime", action="store_true")
    p_pr.add_argument("--run-mutation", action="store_true")
    p_pr.add_argument("--json", action="store_true")
    p_pr.add_argument("--post-github", action="store_true")
    p_pr.add_argument("--post-gitlab", action="store_true")

    try:
        args = parser.parse_args(cli_args)
    except SystemExit as exc:
        if exc.code == 0:
            raise
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        if args.cmd == "check-expr":
            bounds = tuple(args.bounds) if args.bounds else None
            dom = DomainAssumption(var_types=_parse_var_types(args.types), int_bounds=bounds)  # type: ignore[arg-type]
            verdict = compare_expressions(args.expr_old, args.expr_new, assumptions=dom)
            if args.json:
                print(json.dumps(verdict.to_dict(), indent=2))
            else:
                print(f"Semantic Verdict : {verdict.status.value} (backend: {verdict.solver_backend})")
                print(f"Old Expression   : {verdict.expr_old}")
                print(f"New Expression   : {verdict.expr_new}")
                print(f"Explanation      : {verdict.reason}")
                if verdict.verified_witness is not None:
                    args_str = ", ".join(f"{k}={v!r}" for k, v in verdict.verified_witness.items())
                    print(f"Verified Witness : {args_str}")
                    if verdict.replay_outcome is not None:
                        ro = verdict.replay_outcome
                        old_out = ro.old_exception or ro.old_value_repr
                        new_out = ro.new_exception or ro.new_value_repr
                        print(f"Python Replay    : old -> {old_out} | new -> {new_out}")
            return 0

        if args.cmd == "record":
            env_overrides = {}
            for item in args.env:
                if "=" not in item:
                    raise ValueError("--env must be KEY=VALUE")
                k, v = item.split("=", 1)
                env_overrides[k] = v
            structure = discover_project(args.project)
            rec = run_traced(
                args.project,
                entry=args.entry,
                args=target_args,
                env_overrides=env_overrides,
                interactive=args.interactive,
                limits=ResourceLimits(timeout_s=args.timeout),
                fingerprint=structure.fingerprint,
            )
            saved = save_run(args.project, structure, rec)
            print(
                f"Recorded {saved['id']} | {rec.mode} | exit={rec.exit_status} | "
                f"funcs={len(rec.functions_executed)}"
            )
            return 0

        if args.cmd == "history":
            for run in load_runs(args.project):
                print(run["id"], run.get("timestamp", ""), f"exit={run.get('runtime', {}).get('exit_status')}")
            return 0

        if args.cmd == "compare":
            runs = load_runs(args.project)
            by_id = {r["id"]: r for r in runs}
            prev_r = by_id.get(args.prev) if args.prev else (runs[-2] if len(runs) >= 2 else None)
            curr_r = by_id.get(args.curr) if args.curr else (runs[-1] if len(runs) >= 2 else None)
            if not prev_r or not curr_r:
                raise ValueError("Need at least 2 valid execution IDs to compare.")
            res = compare_runs(prev_r, curr_r)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"Comparing {prev_r['id']} -> {curr_r['id']}\nLabels: {', '.join(res['labels'])}")
                for sec, lines in res["sections"].items():
                    print(f"\n{sec.capitalize()}:\n" + "\n".join(f"  - {l}" for l in lines))
            return 0

        if args.cmd == "mutate":
            root = os.path.realpath(os.getcwd())
            rel_src, rel_tests, originals, raw_sites = _collect_mutation_inputs(
                root, args.src, args.tests, args.base, args.all
            )
            if not raw_sites:
                print("No mutable lines.")
                return 0
            line_map, imp, dur = build_coverage(root, rel_tests, rel_src, runner=args.runner)
            items = [
                (s, "ALL" if (s.file, s.lineno) in imp else tuple(line_map.get((s.file, s.lineno), ())))
                for s in raw_sites
            ]
            results = run_mutants(
                root, rel_tests, items, originals, max(5.0, 3.0 * dur), args.jobs, rel_src, args.semantic, args.runner
            )
            summary = compute_mutation_score(results)
            if args.json:
                print(json.dumps({"summary": summary, "results": [r.to_dict() for r in results]}, indent=2))
            else:
                print(
                    f"MutaSnap/TraceLens: {summary['evaluable']} evaluable mutants | "
                    f"Assertion-killed: {summary['assertion_killed_score']}% | "
                    f"Non-passing: {summary['non_passing_rate']}%"
                )
            if args.min_score is not None and summary["assertion_killed_score"] < args.min_score:
                return 1
            return 0

        if args.cmd == "synth-tests":
            root = os.path.realpath(os.getcwd())
            rel_src, rel_tests, originals, raw_sites = _collect_mutation_inputs(
                root, args.src, args.tests, args.base, args.all
            )
            if not raw_sites:
                print("No mutable lines.")
                return 0
            line_map, imp, dur = build_coverage(root, rel_tests, rel_src)
            items = [
                (s, "ALL" if (s.file, s.lineno) in imp else tuple(line_map.get((s.file, s.lineno), ())))
                for s in raw_sites
            ]
            results = run_mutants(
                root, rel_tests, items, originals, max(5.0, 3.0 * dur), 1, rel_src, semantic_check=True
            )
            synth = synthesize_tests_from_mutations(root, originals, results, framework=args.framework, src_dir=rel_src)
            rendered = render_test_file(synth, framework=args.framework)
            if args.out:
                out_path = _validate_output_path(args.out)
                pathlib.Path(out_path).write_text(rendered, encoding="utf-8")
            print(f"Synthesized {len(synth)} tests ({sum(1 for t in synth if t.verified_kills_mutant)} verified killers).")
            return 0

        if args.cmd == "mine-domains":
            mined = mine_project_domains(args.project, margin=args.margin)
            if args.json:
                print(json.dumps({k: v.to_dict() for k, v in mined.items()}, indent=2))
            else:
                for fn, dom in mined.items():
                    print(f"{fn}: types={dom.var_types} bounds={dom.int_bounds}")
            return 0

        if args.cmd == "verify-refactor":
            items = verify_refactor(args.repo, base_rev=args.base, head_rev=args.head, src=args.src)
            if args.json:
                print(
                    json.dumps(
                        [
                            {
                                "file": i.file,
                                "function": i.function_name,
                                "classification": i.classification,
                                "verdict": i.verdict.to_dict(),
                            }
                            for i in items
                        ],
                        indent=2,
                    )
                )
            else:
                for i in items:
                    print(f"[{i.classification}] {i.file}:{i.function_name} -> {i.verdict.reason}")
            return 0

        if args.cmd == "bisect":
            res = semantic_bisect(args.repo, args.good_rev, args.bad_rev, args.file, args.func)
            if args.json:
                print(
                    json.dumps(
                        {
                            "first_bad_commit": res.first_bad_commit,
                            "verified_witness": res.verified_witness,
                            "reason": res.reason,
                            "steps": [
                                {"commit": s.commit, "status": s.status.value, "witness": s.verified_witness}
                                for s in res.steps
                            ],
                        },
                        indent=2,
                    )
                )
            else:
                print(res.reason)
                if res.verified_witness:
                    print(f"Verified witness: {res.verified_witness}")
            return 0

        if args.cmd == "history-diff":
            res = analyze_commit_diff(args.repo, args.base, args.head, src=args.src)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"History diff {args.base}..{args.head}: {len(res['expression_diffs'])} changed expressions")
                for rc in res["regression_candidates"]:
                    print(f"  REGRESSION CANDIDATE {rc['file']}:{rc['lineno_new']} witness={rc['verified_witness']}")
            return 0

        if args.cmd == "investigate":
            capsule_out: str | None = None
            if args.export_capsule:
                resolved_cap = _resolve_output_path(args.export_capsule)
                if args.read_only:
                    repo_real = os.path.realpath(args.repo)
                    if os.path.commonpath([repo_real, resolved_cap]) == repo_real:
                        raise ValueError(
                            f"Cannot export capsule inside repo_root when --read-only is set: {args.export_capsule}"
                        )
                capsule_out = _validate_output_path(args.export_capsule)

            inv = run_investigation(
                args.repo,
                base_rev=args.base,
                head_rev=args.head,
                src=args.src,
                tests_dir=args.tests,
                entry=args.entry,
                run_runtime=args.run_runtime,
                run_mutation=args.run_mutation,
                synth_tests=args.synth_tests,
                max_commits=args.max_commits,
                bisect_on_regression=args.bisect,
                read_only=args.read_only,
                intent_contract_path=args.intent,
                export_capsule_path=capsule_out,
                check_drift=args.check_drift,
                include_flakiness=args.include_flakiness,
                run_flakiness=args.run_flakiness,
                include_dependencies=args.include_dependencies,
            )
            report = inv.correlated_report
            call_edges = [edge for rec in inv.runtime_records for edge in rec.call_edges] or None
            exported: list[str] = []

            if capsule_out:
                exported.append(args.export_capsule)
            if args.html:
                html_path = _validate_output_path(args.html)
                pathlib.Path(html_path).write_text(
                    render_html_report(report, call_edges=call_edges, investigation=inv),
                    encoding="utf-8",
                )
                exported.append(args.html)
            if args.pdf:
                pdf_path = _validate_output_path(args.pdf)
                render_pdf_report(report, pdf_path, investigation=inv)
                exported.append(args.pdf)
            if args.sarif:
                sarif_path = _validate_output_path(args.sarif)
                pathlib.Path(sarif_path).write_text(
                    json.dumps(render_sarif(report, investigation=inv), indent=2),
                    encoding="utf-8",
                )
                exported.append(args.sarif)
            if args.out_json:
                json_path = _validate_output_path(args.out_json)
                pathlib.Path(json_path).write_text(
                    json.dumps(inv.to_dict(), indent=2),
                    encoding="utf-8",
                )
                exported.append(args.out_json)

            if args.json:
                print(json.dumps(inv.to_dict(), indent=2))
            else:
                cls_counts = inv.classification_summary.get("counts", {})
                print(
                    f"TraceLens Investigation {inv.investigation_id}  |  SHA-256: {inv.report_sha256[:12]}"
                )
                print(
                    f"Repository: {inv.provenance.repo_root}  |  Findings: {len(report.findings)}  |  "
                    f"Contradictions: {len(inv.contradictions)}"
                )
                if cls_counts:
                    summary_str = ", ".join(f"{k}={v}" for k, v in cls_counts.items() if v)
                    if summary_str:
                        print(f"Classifications: {summary_str}")
                if inv.intent_assessments:
                    print(f"Intent Assessments: {len(inv.intent_assessments)}")
                print("-" * 72)
                for f in report.findings:
                    loc = f"{f.file}:{f.lineno}" if f.file and f.lineno else (f.file or "project")
                    print(f"  [{f.evidence_kind.value}] {f.title} ({loc})")
                    print(f"      {f.summary}")
                if exported:
                    print(f"\nExported: {', '.join(exported)}")
            return 0

        if args.cmd == "export-capsule":
            from tracelens.contracts import investigation_result_from_dict

            if (
                not isinstance(args.investigation_json, str)
                or not args.investigation_json
                or "\x00" in args.investigation_json
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in args.investigation_json)
            ):
                raise ValueError(f"Invalid investigation JSON path: {args.investigation_json!r}")
            raw_inv = json.loads(pathlib.Path(args.investigation_json).read_text(encoding="utf-8"))
            if not isinstance(raw_inv, dict):
                raise ValueError("Investigation JSON must be a JSON object.")
            inv_obj = investigation_result_from_dict(raw_inv)
            out_path = _validate_output_path(args.out)
            cap = export_capsule(
                inv_obj,
                out_path,
                base_rev=args.base_rev,
                head_rev=args.head_rev,
            )
            if args.json:
                print(json.dumps(cap, indent=2))
            else:
                print(
                    f"Exported capsule {cap['capsule_id']} (sha256={cap['capsule_sha256'][:12]}) -> {out_path}"
                )
            return 0

        if args.cmd == "replay-capsule":
            if (
                not isinstance(args.capsule_path, str)
                or not args.capsule_path
                or "\x00" in args.capsule_path
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in args.capsule_path)
            ):
                raise ValueError(f"Invalid capsule path: {args.capsule_path!r}")
            if args.repo is not None and (
                not isinstance(args.repo, str)
                or "\x00" in args.repo
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in args.repo)
            ):
                raise ValueError(f"Invalid repo path: {args.repo!r}")
            res = replay_capsule(
                args.capsule_path,
                authorize_exec=args.authorize_exec,
                repo_root=args.repo,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"Capsule {res['capsule_id']} | integrity_ok={res['integrity_ok']} | "
                    f"witnesses={res['witnesses_replayed']} | confirmed={res['all_witnesses_confirmed']}"
                )
            return 0

        if args.cmd == "impact":
            if args.top is not None and args.top < 1:
                raise ValueError("--top must be >= 1")
            rep = compute_predictive_impact(
                args.repo,
                base_rev=args.base,
                head_rev=args.head,
                src=args.src,
                max_commits=args.max_commits,
            )
            payload = rep.to_dict()
            if args.top is not None:
                payload["symbol_scores"] = payload["symbol_scores"][: args.top]
                payload["file_scores"] = payload["file_scores"][: args.top]
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                print(
                    f"Predictive Impact ({rep.base_rev}..{rep.head_rev}): "
                    f"{len(payload['symbol_scores'])} symbol(s), {len(payload['file_scores'])} file(s)"
                )
                for s in payload["symbol_scores"][: args.top or 20]:
                    print(f"  [{s['risk_tier'].upper():8s}] {s['score']:5.1f}  {s['file']}:{s['symbol']}")
            return 0

        if args.cmd == "drift":
            if args.capture_baseline:
                res = capture_drift_baseline(args.project, label=args.baseline)
                if args.json:
                    print(json.dumps(res, indent=2))
                else:
                    print(
                        f"Captured drift baseline '{args.baseline}' from {res['run_count']} complete run(s)."
                    )
            else:
                rep = detect_behavioural_drift(
                    args.project,
                    baseline_label=args.baseline,
                    window=args.window,
                )
                if args.json:
                    print(json.dumps(rep.to_dict(), indent=2))
                else:
                    print(
                        f"Drift check (baseline={rep.baseline_label}, runs={rep.runs_compared}): "
                        f"regression_probability={rep.regression_probability}"
                    )
                    for a in rep.alerts:
                        print(f"  [{a.severity.upper()}] {a.metric}: {a.summary}")
            return 0

        if args.cmd == "flakiness":
            rep = analyze_flakiness(
                args.project,
                tests_dir=args.tests,
                runs=args.runs,
                runner=args.runner,
                policy=ExecutionPolicy(allow_execution=not args.static_only),
                static_only=args.static_only,
                test_filter=args.test_filter,
            )
            if args.json:
                print(json.dumps(rep.to_dict(), indent=2))
            else:
                flaky_cnt = sum(1 for f in rep.findings if f.flaky)
                print(
                    f"Flakiness ({'static-only' if rep.static_only else f'{rep.runs_executed} runs'}): "
                    f"{flaky_cnt} flaky test(s), {len(rep.static_hints)} static hint(s)"
                )
                for f in rep.findings:
                    if f.flaky:
                        print(f"  [FLAKY] {f.nodeid} (pass={f.pass_count}, fail={f.fail_count})")
            return 0

        if args.cmd == "deps":
            rep = analyze_dependencies(
                args.project,
                base_rev=args.base,
                head_rev=args.head,
                src=args.src,
            )
            if args.json:
                print(json.dumps(rep.to_dict(), indent=2))
            else:
                print(
                    f"Dependencies: {len(rep.dependencies)} declared, "
                    f"{len(rep.findings)} risk finding(s), {len(rep.unused_or_missing)} unused/missing"
                )
                for f in rep.findings:
                    print(f"  [{f.severity.upper()}] {f.package} ({f.risk_kind}): {f.summary}")
            return 0

        if args.cmd == "pr-analyze":
            gh_cfg: tuple[str, int, str, str] | None = None
            gl_cfg: tuple[str, int, str, str] | None = None

            if args.post_github:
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

            if args.post_gitlab:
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

            comment_out_path = _validate_output_path(args.comment_out) if args.comment_out else None
            sarif_out_path = _validate_output_path(args.sarif) if args.sarif else None

            res = analyze_pr(
                args.repo,
                base_rev=args.base,
                head_rev=args.head,
                src=args.src,
                tests_dir=args.tests,
                intent_path=args.intent,
                run_runtime=args.run_runtime,
                run_mutation=args.run_mutation,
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

            if args.json:
                payload = res.to_dict()
                if gh_post_res is not None:
                    payload["github_post"] = gh_post_res
                if gl_post_res is not None:
                    payload["gitlab_post"] = gl_post_res
                print(json.dumps(payload, indent=2))
            else:
                print(
                    f"TraceLens PR Analysis {res.investigation_id} ({res.base_rev}..{res.head_rev}) "
                    f"| SHA-256: {res.report_sha256[:12]}"
                )
                print(
                    f"Findings: {res.findings_count} | Contradictions: {res.contradictions_count} | "
                    f"SARIF results: {res.sarif_summary.get('total_results', 0)}"
                )
                if comment_out_path:
                    print(f"Comment written: {comment_out_path}")
                if sarif_out_path:
                    print(f"SARIF written: {sarif_out_path}")
                if gh_post_res:
                    print(f"GitHub PR comment posted: {gh_post_res.get('url')}")
                if gl_post_res:
                    print(f"GitLab MR note posted: {gl_post_res.get('url')}")
            return 0

    except (RuntimeError, OSError, SyntaxError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
