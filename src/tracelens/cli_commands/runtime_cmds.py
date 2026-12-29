"""Runtime tracing & domain-mining CLI subcommands (record, compare, history, mine-domains)."""

from __future__ import annotations

import argparse
import json

from tracelens.cli_commands.registry import register_command
from tracelens.service import svc_compare, svc_history, svc_mine_domains, svc_record


def _cfg_record(p: argparse.ArgumentParser) -> None:
    p.add_argument("project")
    p.add_argument("--entry")
    p.add_argument("--env", action="append", default=[])
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--interactive", action="store_true")


@register_command("record", "Record an isolated runtime trace", _cfg_record)
def _cmd_record(args: argparse.Namespace, target_args: list[str]) -> int:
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


def _cfg_compare(p: argparse.ArgumentParser) -> None:
    p.add_argument("project")
    p.add_argument("--prev")
    p.add_argument("--curr")
    p.add_argument("--json", action="store_true")


@register_command("compare", "Compare two recorded runtime runs", _cfg_compare)
def _cmd_compare(args: argparse.Namespace, _target_args: list[str]) -> int:
    res = svc_compare(args.project, prev=args.prev, curr=args.curr)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    runs = svc_history(args.project)
    prev_id = args.prev or (runs[-2]["id"] if len(runs) >= 2 else "?")
    curr_id = args.curr or (runs[-1]["id"] if len(runs) >= 2 else "?")
    print(f"Comparing {prev_id} -> {curr_id}\nLabels: {', '.join(res['labels'])}")
    for sec, lines in res["sections"].items():
        print(f"\n{sec.capitalize()}:\n" + "\n".join(f"  - {line}" for line in lines))
    return 0


def _cfg_history(p: argparse.ArgumentParser) -> None:
    p.add_argument("project")


@register_command("history", "List recorded runtime runs", _cfg_history)
def _cmd_history(args: argparse.Namespace, _target_args: list[str]) -> int:
    for run in svc_history(args.project):
        print(
            run["id"],
            run.get("timestamp", ""),
            f"exit={run.get('runtime', {}).get('exit_status')}",
        )
    return 0


def _cfg_mine_domains(p: argparse.ArgumentParser) -> None:
    p.add_argument("project")
    p.add_argument("--margin", type=int, default=2)
    p.add_argument("--json", action="store_true")


@register_command("mine-domains", "Mine runtime type and bound assumptions", _cfg_mine_domains)
def _cmd_mine_domains(args: argparse.Namespace, _target_args: list[str]) -> int:
    mined = svc_mine_domains(args.project, margin=args.margin)
    if args.json:
        print(json.dumps(mined, indent=2))
        return 0
    for fn, dom in mined.items():
        bounds = tuple(dom["int_bounds"]) if dom.get("int_bounds") is not None else None
        print(f"{fn}: types={dom['var_types']} bounds={bounds}")
    return 0
