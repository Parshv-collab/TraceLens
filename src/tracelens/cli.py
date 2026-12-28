"""Unified CLI for TraceLens: Program Behaviour Intelligence."""

from __future__ import annotations

import argparse
import json
import os
import sys

from tracelens.service import (
    _collect_mutation_inputs,
    _parse_var_types,
    _validate_output_path,
    svc_bisect,
    svc_check_expr,
    svc_compare,
    svc_deps,
    svc_drift,
    svc_export_capsule,
    svc_flakiness,
    svc_history,
    svc_history_diff,
    svc_impact,
    svc_investigate,
    svc_mine_domains,
    svc_mutate,
    svc_pr_analyze,
    svc_record,
    svc_replay_capsule,
    svc_synth_tests,
    svc_verify_refactor,
)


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
    p_inv.add_argument("--read-only", action="store_true", help="Do not write .tracelens/ artifacts inside repo (default)")
    p_inv.add_argument("--persist", action="store_true", help="Allow writing .tracelens/ cache and run artifacts inside repo")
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

    p_srv = subs.add_parser("serve", help="Start authenticated local loopback server for TraceLens Desktop")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=0)
    p_srv.add_argument("--db")
    p_srv.add_argument("--print-handshake", action="store_true")

    try:
        args = parser.parse_args(cli_args)
    except SystemExit as exc:
        if exc.code == 0:
            raise
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        if args.cmd == "check-expr":
            verdict = svc_check_expr(
                args.expr_old,
                args.expr_new,
                types=args.types,
                bounds=tuple(args.bounds) if args.bounds else None,
            )
            if args.json:
                print(json.dumps(verdict, indent=2))
            else:
                print(f"Semantic Verdict : {verdict['status']} (backend: {verdict['solver_backend']})")
                print(f"Old Expression   : {verdict['expr_old']}")
                print(f"New Expression   : {verdict['expr_new']}")
                print(f"Explanation      : {verdict['reason']}")
                if verdict.get("verified_witness") is not None:
                    args_str = ", ".join(
                        f"{k}={v!r}" for k, v in verdict["verified_witness"].items()
                    )
                    print(f"Verified Witness : {args_str}")
                    ro = verdict.get("replay_outcome")
                    if ro is not None:
                        old_out = ro.get("old_exception") or ro.get("old_value_repr")
                        new_out = ro.get("new_exception") or ro.get("new_value_repr")
                        print(f"Python Replay    : old -> {old_out} | new -> {new_out}")
            return 0

        if args.cmd == "record":
            saved = svc_record(
                args.project,
                entry=args.entry,
                env=args.env,
                timeout=args.timeout,
                interactive=args.interactive,
                target_args=target_args,
                allow_interactive=True,
            )
            rt = saved["runtime"]
            print(
                f"Recorded {saved['id']} | {rt['mode']} | exit={rt['exit_status']} | "
                f"funcs={len(rt['functions_executed'])}"
            )
            return 0

        if args.cmd == "history":
            for run in svc_history(args.project):
                print(
                    run["id"],
                    run.get("timestamp", ""),
                    f"exit={run.get('runtime', {}).get('exit_status')}",
                )
            return 0

        if args.cmd == "compare":
            res = svc_compare(args.project, prev=args.prev, curr=args.curr)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                runs = svc_history(args.project)
                prev_id = args.prev or (runs[-2]["id"] if len(runs) >= 2 else "?")
                curr_id = args.curr or (runs[-1]["id"] if len(runs) >= 2 else "?")
                print(f"Comparing {prev_id} -> {curr_id}\nLabels: {', '.join(res['labels'])}")
                for sec, lines in res["sections"].items():
                    print(f"\n{sec.capitalize()}:\n" + "\n".join(f"  - {l}" for l in lines))
            return 0

        if args.cmd == "mutate":
            root = os.path.realpath(os.getcwd())
            res = svc_mutate(
                root,
                src=args.src,
                tests=args.tests,
                base=args.base,
                use_all=args.all,
                jobs=args.jobs,
                min_score=args.min_score,
                semantic=args.semantic,
                runner=args.runner,
            )
            if not res["results"]:
                print("No mutable lines.")
                return 0
            summary = res["summary"]
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"TraceLens Mutation: {summary['evaluable']} evaluable mutants | "
                    f"Assertion-killed: {summary['assertion_killed_score']}% | "
                    f"Non-passing: {summary['non_passing_rate']}%"
                )
            if args.min_score is not None and summary["assertion_killed_score"] < args.min_score:
                return 1
            return 0

        if args.cmd == "synth-tests":
            root = os.path.realpath(os.getcwd())
            res = svc_synth_tests(
                root,
                src=args.src,
                tests=args.tests,
                base=args.base,
                use_all=args.all,
                framework=args.framework,
                out=args.out,
            )
            if res["rendered"] == "" and res["count"] == 0:
                print("No mutable lines.")
                return 0
            print(
                f"Synthesized {res['count']} tests ({res['verified_count']} verified killers)."
            )
            return 0

        if args.cmd == "mine-domains":
            mined = svc_mine_domains(args.project, margin=args.margin)
            if args.json:
                print(json.dumps(mined, indent=2))
            else:
                for fn, dom in mined.items():
                    bounds = (
                        tuple(dom["int_bounds"])
                        if dom.get("int_bounds") is not None
                        else None
                    )
                    print(f"{fn}: types={dom['var_types']} bounds={bounds}")
            return 0

        if args.cmd == "verify-refactor":
            items = svc_verify_refactor(
                args.repo, base=args.base, head=args.head, src=args.src
            )
            if args.json:
                print(json.dumps(items, indent=2))
            else:
                for i in items:
                    print(
                        f"[{i['classification']}] {i['file']}:{i['function']} -> {i['verdict']['reason']}"
                    )
            if any(i.get("classification") == "SILENT_BUG_DETECTED" for i in items):
                return 1
            return 0

        if args.cmd == "bisect":
            res = svc_bisect(
                args.repo, args.good_rev, args.bad_rev, args.file, args.func
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(res["reason"])
                if res.get("verified_witness"):
                    print(f"Verified witness: {res['verified_witness']}")
            return 0

        if args.cmd == "history-diff":
            res = svc_history_diff(args.repo, args.base, head=args.head, src=args.src)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"History diff {args.base}..{args.head}: "
                    f"{len(res['expression_diffs'])} changed expressions"
                )
                for rc in res["regression_candidates"]:
                    print(
                        f"  REGRESSION CANDIDATE {rc['file']}:{rc['lineno_new']} "
                        f"witness={rc['verified_witness']}"
                    )
            return 0

        if args.cmd == "investigate":
            inv_dict = svc_investigate(
                args.repo,
                base=args.base,
                head=args.head,
                src=args.src,
                tests=args.tests,
                entry=args.entry,
                run_runtime=args.run_runtime,
                run_mutation=args.run_mutation,
                synth_tests=args.synth_tests,
                max_commits=args.max_commits,
                bisect=args.bisect,
                read_only=False if args.persist else True,
                intent=args.intent,
                export_capsule_path=args.export_capsule,
                html=args.html,
                pdf=args.pdf,
                sarif=args.sarif,
                out_json=args.out_json,
                check_drift=args.check_drift,
                include_flakiness=args.include_flakiness,
                run_flakiness=args.run_flakiness,
                include_dependencies=args.include_dependencies,
            )
            if args.json:
                print(json.dumps(inv_dict, indent=2))
            else:
                report = inv_dict["correlated_report"]
                findings = report["findings"]
                cls_counts = (inv_dict.get("classification_summary") or {}).get("counts", {})
                print(
                    f"TraceLens Investigation {inv_dict['investigation_id']}  |  "
                    f"SHA-256: {inv_dict['report_sha256'][:12]}"
                )
                print(
                    f"Repository: {inv_dict['provenance']['repo_root']}  |  "
                    f"Findings: {len(findings)}  |  "
                    f"Contradictions: {len(inv_dict['contradictions'])}"
                )
                if cls_counts:
                    summary_str = ", ".join(f"{k}={v}" for k, v in cls_counts.items() if v)
                    if summary_str:
                        print(f"Classifications: {summary_str}")
                if inv_dict.get("intent_assessments"):
                    print(f"Intent Assessments: {len(inv_dict['intent_assessments'])}")
                print("-" * 72)
                for f in findings:
                    f_file = f.get("file")
                    f_line = f.get("lineno")
                    loc = f"{f_file}:{f_line}" if f_file and f_line else (f_file or "project")
                    print(f"  [{f['evidence_kind']}] {f['title']} ({loc})")
                    print(f"      {f['summary']}")
                exported = [
                    p
                    for p in (
                        args.export_capsule,
                        args.html,
                        args.pdf,
                        args.sarif,
                        args.out_json,
                    )
                    if p
                ]
                if exported:
                    print(f"\nExported: {', '.join(exported)}")
            return 0

        if args.cmd == "export-capsule":
            out_path = _validate_output_path(args.out)
            cap = svc_export_capsule(
                args.investigation_json,
                args.out,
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
            res = svc_replay_capsule(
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
            payload = svc_impact(
                args.repo,
                base=args.base,
                head=args.head,
                src=args.src,
                max_commits=args.max_commits,
                top=args.top,
            )
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                print(
                    f"Predictive Impact ({payload['base_rev']}..{payload['head_rev']}): "
                    f"{len(payload['symbol_scores'])} symbol(s), {len(payload['file_scores'])} file(s)"
                )
                for s in payload["symbol_scores"][: args.top or 20]:
                    print(
                        f"  [{s['risk_tier'].upper():8s}] {s['score']:5.1f}  {s['file']}:{s['symbol']}"
                    )
            return 0

        if args.cmd == "drift":
            res = svc_drift(
                args.project,
                baseline=args.baseline,
                capture_baseline=args.capture_baseline,
                window=args.window,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            elif args.capture_baseline:
                print(
                    f"Captured drift baseline '{args.baseline}' from {res['run_count']} complete run(s)."
                )
            else:
                print(
                    f"Drift check (baseline={res['baseline_label']}, runs={res['runs_compared']}): "
                    f"regression_probability={res['regression_probability']}"
                )
                for a in res["alerts"]:
                    print(f"  [{a['severity'].upper()}] {a['metric']}: {a['summary']}")
            return 0

        if args.cmd == "flakiness":
            res = svc_flakiness(
                args.project,
                tests=args.tests,
                runs=args.runs,
                runner=args.runner,
                static_only=args.static_only,
                test_filter=args.test_filter,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                flaky_cnt = sum(1 for f in res["findings"] if f["flaky"])
                mode_str = "static-only" if res["static_only"] else f"{res['runs_executed']} runs"
                print(
                    f"Flakiness ({mode_str}): "
                    f"{flaky_cnt} flaky test(s), {len(res['static_hints'])} static hint(s)"
                )
                for f in res["findings"]:
                    if f["flaky"]:
                        print(
                            f"  [FLAKY] {f['nodeid']} (pass={f['pass_count']}, fail={f['fail_count']})"
                        )
            return 0

        if args.cmd == "deps":
            res = svc_deps(
                args.project,
                base=args.base,
                head=args.head,
                src=args.src,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"Dependencies: {len(res['dependencies'])} declared, "
                    f"{len(res['findings'])} risk finding(s), {len(res['unused_or_missing'])} unused/missing"
                )
                for f in res["findings"]:
                    print(
                        f"  [{f['severity'].upper()}] {f['package']} ({f['risk_kind']}): {f['summary']}"
                    )
            return 0

        if args.cmd == "pr-analyze":
            comment_out_path = _validate_output_path(args.comment_out) if args.comment_out else None
            sarif_out_path = _validate_output_path(args.sarif) if args.sarif else None
            payload = svc_pr_analyze(
                args.repo,
                base=args.base,
                head=args.head,
                src=args.src,
                tests=args.tests,
                intent=args.intent,
                comment_out=args.comment_out,
                sarif=args.sarif,
                run_runtime=args.run_runtime,
                run_mutation=args.run_mutation,
                post_github=args.post_github,
                post_gitlab=args.post_gitlab,
            )
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                print(
                    f"TraceLens PR Analysis {payload['investigation_id']} ({payload['base_rev']}..{payload['head_rev']}) "
                    f"| SHA-256: {payload['report_sha256'][:12]}"
                )
                print(
                    f"Findings: {payload['findings_count']} | Contradictions: {payload['contradictions_count']} | "
                    f"SARIF results: {(payload.get('sarif_summary') or {}).get('total_results', 0)}"
                )
                if comment_out_path:
                    print(f"Comment written: {comment_out_path}")
                if sarif_out_path:
                    print(f"SARIF written: {sarif_out_path}")
                if payload.get("github_post"):
                    print(f"GitHub PR comment posted: {payload['github_post'].get('url')}")
                if payload.get("gitlab_post"):
                    print(f"GitLab MR note posted: {payload['gitlab_post'].get('url')}")
            return 0

        if args.cmd == "serve":
            from tracelens.server import serve

            serve(
                host=args.host,
                port=args.port,
                db_path=args.db,
                print_handshake=args.print_handshake,
            )
            return 0

    except (RuntimeError, OSError, SyntaxError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


__all__ = [
    "_collect_mutation_inputs",
    "_parse_var_types",
    "_validate_output_path",
    "main",
]


if __name__ == "__main__":
    raise SystemExit(main())
