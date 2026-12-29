"""Semantic & Git-history CLI subcommands (check-expr, verify-refactor, bisect, history-diff)."""

from __future__ import annotations

import argparse
import json

from tracelens.cli_commands.registry import register_command
from tracelens.service import svc_bisect, svc_check_expr, svc_history_diff, svc_verify_refactor


def _cfg_check_expr(p: argparse.ArgumentParser) -> None:
    p.add_argument("expr_old")
    p.add_argument("expr_new")
    p.add_argument("--type", action="append", default=[], dest="types")
    p.add_argument("--bounds", nargs=2, type=int, metavar=("LO", "HI"))
    p.add_argument("--json", action="store_true")


@register_command("check-expr", "Compare two Python expressions semantically", _cfg_check_expr)
def _cmd_check_expr(args: argparse.Namespace, _target_args: list[str]) -> int:
    verdict = svc_check_expr(
        args.expr_old,
        args.expr_new,
        types=args.types,
        bounds=tuple(args.bounds) if args.bounds else None,
    )
    if args.json:
        print(json.dumps(verdict, indent=2))
        return 0
    print(f"Semantic Verdict : {verdict['status']} (backend: {verdict['solver_backend']})")
    print(f"Old Expression   : {verdict['expr_old']}")
    print(f"New Expression   : {verdict['expr_new']}")
    print(f"Explanation      : {verdict['reason']}")
    if verdict.get("verified_witness") is not None:
        args_str = ", ".join(f"{k}={v!r}" for k, v in verdict["verified_witness"].items())
        print(f"Verified Witness : {args_str}")
        ro = verdict.get("replay_outcome")
        if ro is not None:
            old_out = ro.get("old_exception") or ro.get("old_value_repr")
            new_out = ro.get("new_exception") or ro.get("new_value_repr")
            print(f"Python Replay    : old -> {old_out} | new -> {new_out}")
    return 0


def _cfg_verify_refactor(p: argparse.ArgumentParser) -> None:
    p.add_argument("repo")
    p.add_argument("base", nargs="?", default="HEAD~1")
    p.add_argument("head", nargs="?", default="HEAD")
    p.add_argument("--src", default=".")
    p.add_argument("--json", action="store_true")


@register_command("verify-refactor", "Verify function refactors across Git revisions", _cfg_verify_refactor)
def _cmd_verify_refactor(args: argparse.Namespace, _target_args: list[str]) -> int:
    items = svc_verify_refactor(args.repo, base=args.base, head=args.head, src=args.src)
    if args.json:
        print(json.dumps(items, indent=2))
    else:
        for item in items:
            print(f"[{item['classification']}] {item['file']}:{item['function']} -> {item['verdict']['reason']}")
    return 1 if any(i.get("classification") == "SILENT_BUG_DETECTED" for i in items) else 0


def _cfg_bisect(p: argparse.ArgumentParser) -> None:
    p.add_argument("repo")
    p.add_argument("good_rev")
    p.add_argument("bad_rev")
    p.add_argument("file")
    p.add_argument("func")
    p.add_argument("--json", action="store_true")


@register_command("bisect", "Semantic git bisect for a function", _cfg_bisect)
def _cmd_bisect(args: argparse.Namespace, _target_args: list[str]) -> int:
    res = svc_bisect(args.repo, args.good_rev, args.bad_rev, args.file, args.func)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    print(res["reason"])
    if res.get("verified_witness"):
        print(f"Verified witness: {res['verified_witness']}")
    return 0


def _cfg_history_diff(p: argparse.ArgumentParser) -> None:
    p.add_argument("repo")
    p.add_argument("base")
    p.add_argument("head", nargs="?", default="HEAD")
    p.add_argument("--src", default=".")
    p.add_argument("--json", action="store_true")


@register_command("history-diff", "Analyze semantic changes between two Git revisions", _cfg_history_diff)
def _cmd_history_diff(args: argparse.Namespace, _target_args: list[str]) -> int:
    res = svc_history_diff(args.repo, args.base, head=args.head, src=args.src)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    print(f"History diff {args.base}..{args.head}: {len(res['expression_diffs'])} changed expressions")
    for rc in res["regression_candidates"]:
        print(f"  REGRESSION CANDIDATE {rc['file']}:{rc['lineno_new']} witness={rc['verified_witness']}")
    return 0
