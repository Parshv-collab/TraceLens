"""CI/PR & Desktop server CLI subcommands (pr-analyze, serve)."""

from __future__ import annotations

import argparse
import json

from tracelens.cli_commands.registry import register_command
from tracelens.service import _validate_output_path, svc_pr_analyze


def _cfg_pr_analyze(p: argparse.ArgumentParser) -> None:
    p.add_argument("repo")
    p.add_argument("--base", default="HEAD~1")
    p.add_argument("--head", default="HEAD")
    p.add_argument("--src", default=".")
    p.add_argument("--tests", default="tests")
    p.add_argument("--intent", metavar="PATH")
    p.add_argument("--comment-out", metavar="PATH")
    p.add_argument("--sarif", metavar="PATH")
    p.add_argument("--run-runtime", action="store_true")
    p.add_argument("--run-mutation", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument("--post-github", action="store_true")
    p.add_argument("--post-gitlab", action="store_true")


@register_command("pr-analyze", "Analyze PR/MR changes and optionally render/post review comment", _cfg_pr_analyze)
def _cmd_pr_analyze(args: argparse.Namespace, _target_args: list[str]) -> int:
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
        return 0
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


def _cfg_serve(p: argparse.ArgumentParser) -> None:
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--db")
    p.add_argument("--print-handshake", action="store_true")


@register_command("serve", "Start authenticated local loopback server for TraceLens Desktop", _cfg_serve)
def _cmd_serve(args: argparse.Namespace, _target_args: list[str]) -> int:
    from tracelens.server import serve

    serve(
        host=args.host,
        port=args.port,
        db_path=args.db,
        print_handshake=args.print_handshake,
    )
    return 0
