"""Mutation testing & test-synthesis CLI subcommands (mutate, synth-tests)."""

from __future__ import annotations

import argparse
import json
import os

from tracelens.cli_commands.registry import register_command
from tracelens.service import svc_mutate, svc_synth_tests


def _cfg_mutate(p: argparse.ArgumentParser) -> None:
    p.add_argument("--src", default=".")
    p.add_argument("--tests", default="tests")
    p.add_argument("--base", default="HEAD")
    p.add_argument("--all", action="store_true")
    p.add_argument("--jobs", type=int, default=None)
    p.add_argument("--min-score", type=float)
    p.add_argument("--semantic", action="store_true")
    p.add_argument("--runner", choices=("auto", "unittest", "pytest"), default="auto")
    p.add_argument("--json", action="store_true")


@register_command("mutate", "Run diff-scoped or full mutation testing", _cfg_mutate)
def _cmd_mutate(args: argparse.Namespace, _target_args: list[str]) -> int:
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


def _cfg_synth_tests(p: argparse.ArgumentParser) -> None:
    p.add_argument("--src", default=".")
    p.add_argument("--tests", default="tests")
    p.add_argument("--base", default="HEAD")
    p.add_argument("--all", action="store_true")
    p.add_argument("--framework", choices=("pytest", "unittest"), default="pytest")
    p.add_argument("--out")


@register_command("synth-tests", "Synthesize and verify tests for surviving mutants", _cfg_synth_tests)
def _cmd_synth_tests(args: argparse.Namespace, _target_args: list[str]) -> int:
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
    print(f"Synthesized {res['count']} tests ({res['verified_count']} verified killers).")
    return 0
