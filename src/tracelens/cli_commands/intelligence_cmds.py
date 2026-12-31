"""Next-Gen intelligence CLI subcommands (impact, drift, flakiness, deps)."""

from __future__ import annotations

import argparse
import json

from tracelens.cli_commands.registry import register_command
from tracelens.service import svc_deps, svc_drift, svc_flakiness, svc_impact


def _cfg_impact(p: argparse.ArgumentParser) -> None:
    p.add_argument("repo")
    p.add_argument("--base", default="HEAD")
    p.add_argument("--head", default="HEAD")
    p.add_argument("--src", default=".")
    p.add_argument("--max-commits", type=int, default=20)
    p.add_argument("--top", type=int)
    p.add_argument("--json", action="store_true")


@register_command("impact", "Compute predictive change-impact risk scores", _cfg_impact)
def _cmd_impact(args: argparse.Namespace, _target_args: list[str]) -> int:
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
        return 0
    print(
        f"Predictive Impact ({payload['base_rev']}..{payload['head_rev']}): "
        f"{len(payload['symbol_scores'])} symbol(s), {len(payload['file_scores'])} file(s)"
    )
    for s in payload["symbol_scores"][: args.top or 20]:
        print(f"  [{s['risk_tier'].upper():8s}] {s['score']:5.1f}  {s['file']}:{s['symbol']}")
    return 0


def _cfg_drift(p: argparse.ArgumentParser) -> None:
    p.add_argument("project")
    p.add_argument("--baseline", default="default")
    p.add_argument("--capture-baseline", action="store_true")
    p.add_argument("--window", type=int, default=5)
    p.add_argument("--json", action="store_true")


@register_command("drift", "Capture drift baseline or detect behavioural drift", _cfg_drift)
def _cmd_drift(args: argparse.Namespace, _target_args: list[str]) -> int:
    res = svc_drift(
        args.project,
        baseline=args.baseline,
        capture_baseline=args.capture_baseline,
        window=args.window,
    )
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    if args.capture_baseline:
        print(f"Captured drift baseline '{args.baseline}' from {res['run_count']} complete run(s).")
        return 0
    print(
        f"Drift check (baseline={res['baseline_label']}, runs={res['runs_compared']}): "
        f"regression_probability={res['regression_probability']}"
    )
    for a in res["alerts"]:
        print(f"  [{a['severity'].upper()}] {a['metric']}: {a['summary']}")
    return 0


def _cfg_flakiness(p: argparse.ArgumentParser) -> None:
    p.add_argument("project")
    p.add_argument("--tests", default="tests")
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--runner", choices=("auto", "pytest", "unittest"), default="auto")
    p.add_argument("--static-only", action="store_true")
    p.add_argument("--execute", action="store_true")
    p.add_argument("-k", "--filter", dest="test_filter")
    p.add_argument("--json", action="store_true")


@register_command("flakiness", "Detect flaky tests and AST nondeterminism hazards", _cfg_flakiness)
def _cmd_flakiness(args: argparse.Namespace, _target_args: list[str]) -> int:
    static_only = True if args.static_only else not args.execute
    res = svc_flakiness(
        args.project,
        tests=args.tests,
        runs=args.runs,
        runner=args.runner,
        static_only=static_only,
        test_filter=args.test_filter,
    )
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    flaky_cnt = sum(1 for f in res["findings"] if f["flaky"])
    mode_str = "static-only" if res["static_only"] else f"{res['runs_executed']} runs"
    print(f"Flakiness ({mode_str}): {flaky_cnt} flaky test(s), {len(res['static_hints'])} static hint(s)")
    for f in res["findings"]:
        if f["flaky"]:
            print(f"  [FLAKY] {f['nodeid']} (pass={f['pass_count']}, fail={f['fail_count']})")
    return 0


def _cfg_deps(p: argparse.ArgumentParser) -> None:
    p.add_argument("project")
    p.add_argument("--base")
    p.add_argument("--head")
    p.add_argument("--src", default=".")
    p.add_argument("--json", action="store_true")


@register_command("deps", "Analyze dependency manifests, usage, diffs, and deprecated APIs", _cfg_deps)
def _cmd_deps(args: argparse.Namespace, _target_args: list[str]) -> int:
    res = svc_deps(args.project, base=args.base, head=args.head, src=args.src)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    print(
        f"Dependencies: {len(res['dependencies'])} declared, "
        f"{len(res['findings'])} risk finding(s), {len(res['unused_or_missing'])} unused/missing"
    )
    for f in res["findings"]:
        print(f"  [{f['severity'].upper()}] {f['package']} ({f['risk_kind']}): {f['summary']}")
    return 0
