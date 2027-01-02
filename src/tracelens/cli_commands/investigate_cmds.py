"""Investigation & capsule CLI subcommands (investigate, export-capsule, replay-capsule)."""

from __future__ import annotations

import argparse
import json
from typing import Any

from tracelens.cli_commands.registry import register_command
from tracelens.service import (
    _validate_output_path,
    svc_discover,
    svc_export_capsule,
    svc_investigate,
    svc_replay_capsule,
)


def _cfg_investigate(p: argparse.ArgumentParser) -> None:
    p.add_argument("repo")
    p.add_argument("--base", default="HEAD")
    p.add_argument("--head", default="HEAD")
    p.add_argument("--src", default=".")
    p.add_argument("--tests", default="tests")
    p.add_argument("--entry")
    p.add_argument("--run-runtime", action="store_true")
    p.add_argument("--run-mutation", action="store_true")
    p.add_argument("--synth-tests", action="store_true")
    p.add_argument("--max-commits", type=int, default=20)
    p.add_argument("--bisect", action="store_true")
    p.add_argument("--read-only", action="store_true", help="Do not write .tracelens/ artifacts inside repo (default)")
    p.add_argument("--persist", action="store_true", help="Allow writing .tracelens/ cache and run artifacts inside repo")
    p.add_argument("--intent", metavar="PATH")
    p.add_argument("--export-capsule", metavar="PATH")
    p.add_argument("--check-drift", action="store_true")
    p.add_argument("--include-flakiness", action="store_true")
    p.add_argument("--run-flakiness", action="store_true")
    p.add_argument("--include-dependencies", action="store_true")
    p.add_argument("--sandboxed-propagation", action="store_true", help="Authorize fail-closed OsSandbox execution during Stage 3 caller propagation")
    p.add_argument("--open-ended", action="store_true", help="Enable full D1-D5 open-ended discovery mode inside fail-closed OsSandbox")
    p.add_argument("--verify-patches", action="store_true", help="Verify repair candidate patches inside isolated snapshots")
    p.add_argument("--budget-max-callables", type=int, dest="budget_max_callables")
    p.add_argument("--budget-max-inputs", type=int, dest="budget_max_inputs")
    p.add_argument("--budget-timeout", type=float, dest="budget_timeout")
    p.add_argument("--validate-history", action="store_true", help="Run opt-in Stage 5 historical bug validation")
    p.add_argument("--html")
    p.add_argument("--pdf")
    p.add_argument("--sarif")
    p.add_argument("--out-json")
    p.add_argument("--json", action="store_true")


def _print_root_cause_groups(inv_dict: dict[str, Any]) -> None:
    groups = inv_dict.get("root_cause_groups") or ()
    if not groups:
        return
    print(f"Root-Cause Groups ({len(groups)}):")
    for g in groups:
        sev = str(g.get("severity") or "medium").upper()
        reg_cls = str(g.get("regression_classification") or "unclassified")
        print(f"  [{g.get('group_id')}] [{sev}] {g.get('root_symbol')} (classification={reg_cls})")
        for c in (g.get("affected_callers") or ())[:6]:
            rel = c.get("relationship")
            line = f"      -> {c.get('caller_symbol')} [{rel}]"
            if c.get("expected_outcome") or c.get("observed_outcome"):
                line += f": {c.get('expected_outcome')} -> {c.get('observed_outcome')}"
            elif c.get("unaffected_scope"):
                line += f": {c.get('unaffected_scope')}"
            print(line)


def _print_investigation_summary(inv_dict: dict[str, Any], args: argparse.Namespace) -> None:
    report = inv_dict["correlated_report"]
    findings = report["findings"]
    cls_counts = (inv_dict.get("classification_summary") or {}).get("counts", {})
    print(f"TraceLens Investigation {inv_dict['investigation_id']}  |  SHA-256: {inv_dict['report_sha256'][:12]}")
    print(
        f"Repository: {inv_dict['provenance']['repo_root']}  |  "
        f"Findings: {len(findings)}  |  Contradictions: {len(inv_dict['contradictions'])}"
    )
    if cls_counts:
        summary_str = ", ".join(f"{k}={v}" for k, v in cls_counts.items() if v)
        if summary_str:
            print(f"Classifications: {summary_str}")
    if inv_dict.get("intent_assessments"):
        print(f"Intent Assessments: {len(inv_dict['intent_assessments'])}")
    _print_root_cause_groups(inv_dict)
    print("-" * 72)
    for finding in findings:
        f_file, f_line = finding.get("file"), finding.get("lineno")
        loc = f"{f_file}:{f_line}" if f_file and f_line else (f_file or "project")
        print(f"  [{finding['evidence_kind']}] {finding['title']} ({loc})")
        print(f"      {finding['summary']}")
    exported = [p for p in (args.export_capsule, args.html, args.pdf, args.sarif, args.out_json) if p]
    if exported:
        print(f"\nExported: {', '.join(exported)}")


def _budget_from_args(args: argparse.Namespace) -> dict[str, Any] | None:
    raw: dict[str, Any] = {}
    if getattr(args, "budget_max_callables", None) is not None:
        raw["max_callables"] = args.budget_max_callables
    if getattr(args, "budget_max_inputs", None) is not None:
        raw["max_inputs_per_callable"] = args.budget_max_inputs
    if getattr(args, "budget_timeout", None) is not None:
        raw["total_timeout_s"] = args.budget_timeout
    return raw or None


@register_command("investigate", "Produce a correlated investigation report", _cfg_investigate)
def _cmd_investigate(args: argparse.Namespace, _target_args: list[str]) -> int:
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
        read_only=not args.persist,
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
        allow_sandboxed_propagation=args.sandboxed_propagation or args.open_ended,
        validate_history=args.validate_history,
        verify_patches=args.verify_patches or args.open_ended,
        open_ended=args.open_ended,
        budget=_budget_from_args(args),
    )
    if args.json:
        print(json.dumps(inv_dict, indent=2))
    else:
        _print_investigation_summary(inv_dict, args)
    return 0


def _cfg_discover(p: argparse.ArgumentParser) -> None:
    p.add_argument("repo")
    p.add_argument("--base", default="HEAD~1")
    p.add_argument("--head", default="HEAD")
    p.add_argument("--src", default=".")
    p.add_argument("--tests", default="tests")
    p.add_argument("--max-commits", type=int, default=20)
    p.add_argument("--persist", action="store_true", help="Allow writing .tracelens/ cache and run artifacts inside repo")
    p.add_argument("--static-only", action="store_true", help="Disable target execution cleanly (reports UNSUPPORTED where execution needed)")
    p.add_argument("--no-verify-patches", action="store_true")
    p.add_argument("--validate-history", action="store_true")
    p.add_argument("--budget-max-callables", type=int, dest="budget_max_callables")
    p.add_argument("--budget-max-inputs", type=int, dest="budget_max_inputs")
    p.add_argument("--budget-timeout", type=float, dest="budget_timeout")
    p.add_argument("--intent", metavar="PATH")
    p.add_argument("--export-capsule", metavar="PATH")
    p.add_argument("--html")
    p.add_argument("--pdf")
    p.add_argument("--sarif")
    p.add_argument("--out-json")
    p.add_argument("--json", action="store_true")


@register_command("discover", "Run open-ended whole-repo behavioural bug discovery", _cfg_discover)
def _cmd_discover(args: argparse.Namespace, _target_args: list[str]) -> int:
    inv_dict = svc_discover(
        args.repo,
        base=args.base,
        head=args.head,
        src=args.src,
        tests=args.tests,
        max_commits=args.max_commits,
        read_only=not args.persist,
        static_only=args.static_only,
        verify_patches=not args.no_verify_patches,
        validate_history=args.validate_history,
        intent=args.intent,
        export_capsule_path=args.export_capsule,
        html=args.html,
        pdf=args.pdf,
        sarif=args.sarif,
        out_json=args.out_json,
        budget=_budget_from_args(args),
    )
    if args.json:
        print(json.dumps(inv_dict, indent=2))
    else:
        _print_investigation_summary(inv_dict, args)
    return 0


def _cfg_export_capsule(p: argparse.ArgumentParser) -> None:
    p.add_argument("investigation_json")
    p.add_argument("--out", required=True)
    p.add_argument("--base", dest="base_rev")
    p.add_argument("--head", dest="head_rev")
    p.add_argument("--json", action="store_true")


@register_command("export-capsule", "Export a tamper-evident Investigation Capsule", _cfg_export_capsule)
def _cmd_export_capsule(args: argparse.Namespace, _target_args: list[str]) -> int:
    out_path = _validate_output_path(args.out)
    cap = svc_export_capsule(
        args.investigation_json, args.out, base_rev=args.base_rev, head_rev=args.head_rev
    )
    if args.json:
        print(json.dumps(cap, indent=2))
    else:
        print(f"Exported capsule {cap['capsule_id']} (sha256={cap['capsule_sha256'][:12]}) -> {out_path}")
    return 0


def _cfg_replay_capsule(p: argparse.ArgumentParser) -> None:
    p.add_argument("capsule_path")
    p.add_argument("--authorize-exec", action="store_true")
    p.add_argument("--repo")
    p.add_argument("--json", action="store_true")


@register_command("replay-capsule", "Verify and replay an Investigation Capsule", _cfg_replay_capsule)
def _cmd_replay_capsule(args: argparse.Namespace, _target_args: list[str]) -> int:
    res = svc_replay_capsule(
        args.capsule_path, authorize_exec=args.authorize_exec, repo_root=args.repo
    )
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"Capsule {res['capsule_id']} | integrity_ok={res['integrity_ok']} | "
            f"witnesses={res['witnesses_replayed']} | confirmed={res['all_witnesses_confirmed']}"
        )
    return 0
