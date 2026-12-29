"""Integrated terminal command validation and execution route."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
from http import HTTPStatus
from typing import Any

from tracelens._frozen import tracelens_cli_cmd
from tracelens.correlation.graph import redact_preserving_schema
from tracelens.security import ResourceLimits, make_posix_rlimit_preexec
from tracelens.server_routes.http_utils import parse_positive_float, resolve_project_id_for_repo
from tracelens.server_routes.router import ApiError, RouteContext, route

ALLOWED_TERMINAL_SUBCOMMANDS: frozenset[str] = frozenset(
    {
        "check-expr",
        "record",
        "compare",
        "history",
        "mutate",
        "synth-tests",
        "mine-domains",
        "verify-refactor",
        "bisect",
        "history-diff",
        "investigate",
        "export-capsule",
        "replay-capsule",
        "impact",
        "drift",
        "flakiness",
        "deps",
        "pr-analyze",
    }
)
_SHELL_OPERATOR_TOKENS: frozenset[str] = frozenset({"&", "&&", "|", "||", ";", ">", ">>", "<", "<<"})


def _has_unquoted_shell_syntax(command: str) -> str | None:
    in_single = in_double = escaped = False
    i, n = 0, len(command)
    while i < n:
        ch = command[i]
        if escaped:
            escaped = False
        elif ch == "\\" and not in_single:
            escaped = True
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in (";", "|", "&", "<", ">", "`"):
                return f"Forbidden unquoted shell operator {ch!r}"
            if ch == "$" and i + 1 < n and command[i + 1] in ("(", "{"):
                return "Forbidden command substitution or variable expansion syntax"
        elif in_double and (ch == "`" or (ch == "$" and i + 1 < n and command[i + 1] == "(")):
            return "Forbidden command substitution syntax"
        i += 1
    return "Unclosed quote in command" if (in_single or in_double) else None


def parse_terminal_command(command: str) -> list[str]:
    """Parse and validate a terminal command string against the non-serve allowlist."""
    if not isinstance(command, str) or not command.strip():
        raise ValueError("command must be a non-empty string")
    if "\x00" in command or any(ord(ch) < 32 or ord(ch) == 127 for ch in command):
        raise ValueError("command contains forbidden control characters")
    syntax_err = _has_unquoted_shell_syntax(command)
    if syntax_err is not None:
        raise ValueError(syntax_err)
    tokens = shlex.split(command, posix=True)
    if not tokens:
        raise ValueError("command parsed to empty argument list")
    for tok in tokens:
        if tok in _SHELL_OPERATOR_TOKENS:
            raise ValueError(f"Forbidden shell operator token: {tok!r}")
    if tokens[0] == "tracelens":
        tokens = tokens[1:]
    if not tokens:
        raise ValueError("Missing TraceLens subcommand")
    if tokens[0] == "serve" or tokens[0] not in ALLOWED_TERMINAL_SUBCOMMANDS:
        raise ValueError(f"Subcommand {tokens[0]!r} is not in the terminal allowlist")
    for tok in tokens[1:]:
        flag_part = tok.lower().split("=", 1)[0]
        if flag_part.startswith("--i") and "--interactive".startswith(flag_part):
            raise ValueError("--interactive is forbidden in Desktop terminal mode")
    return tokens


def _validate_terminal_cwd(ctx: RouteContext, cwd: str | None) -> str:
    projects = ctx.server.store.list_projects()
    if cwd is None or not str(cwd).strip():
        for p in projects:
            if os.path.isdir(p["repo_path"]):
                return p["repo_path"]
        return ctx.server.safe_cwd
    if not isinstance(cwd, str) or "\x00" in cwd or any(ord(ch) < 32 or ord(ch) == 127 for ch in cwd):
        raise ValueError("Invalid cwd path")
    real_cwd = os.path.realpath(os.path.expanduser(cwd))
    if not os.path.isdir(real_cwd):
        raise ValueError(f"cwd directory does not exist: {cwd}")
    for p in projects:
        proj_real = os.path.realpath(p["repo_path"])
        try:
            if os.path.commonpath([proj_real, real_cwd]) == proj_real:
                return real_cwd
        except ValueError:
            continue
    safe_real = os.path.realpath(ctx.server.safe_cwd)
    if safe_real != os.path.sep:
        try:
            if os.path.commonpath([safe_real, real_cwd]) == safe_real:
                return real_cwd
        except ValueError:
            pass
    raise ApiError(HTTPStatus.FORBIDDEN, f"cwd is not under a registered project or safe directory: {cwd}")


@route("POST", "/api/v1/terminal/exec")
def _terminal_exec(ctx: RouteContext) -> tuple[int, Any]:
    command = ctx.body.get("command")
    if not isinstance(command, str):
        raise ApiError(HTTPStatus.BAD_REQUEST, "Missing 'command' string")
    args = parse_terminal_command(command)
    validated_cwd = _validate_terminal_cwd(ctx, ctx.body.get("cwd"))
    raw_timeout = ctx.body.get("timeout", 30.0)
    timeout_s = max(1.0, min(parse_positive_float(raw_timeout, "timeout"), 60.0))
    limits = ResourceLimits(timeout_s=timeout_s)
    src_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    existing_pp = os.environ.get("PYTHONPATH", "")
    pp_val = f"{src_root}{os.pathsep}{existing_pp}" if existing_pp else src_root
    env = ctx.server.policy.sanitize_env(overrides={"PYTHONPATH": pp_val, "PYTHONSAFEPATH": "1"})
    try:
        proc = subprocess.run(
            tracelens_cli_cmd(*args),
            cwd=validated_cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=limits.timeout_s,
            shell=False,
            preexec_fn=make_posix_rlimit_preexec(limits),
            check=False,
        )
    except subprocess.TimeoutExpired:
        ctx.server.store.record_activity(
            op_name="terminal.exec",
            status="failed",
            summary=f"Terminal command timed out: {args[0]}",
            project_id=resolve_project_id_for_repo(ctx.server, validated_cwd),
            details={"args": args, "cwd": validated_cwd, "timeout_s": limits.timeout_s},
        )
        raise ApiError(HTTPStatus.GATEWAY_TIMEOUT, "Terminal command timed out") from None

    max_out = limits.max_output_bytes
    raw_out = (proc.stdout or "")[:max_out]
    raw_err = (proc.stderr or "")[:max_out]
    parsed_json: Any = None
    if "--json" in args and proc.returncode == 0 and raw_out.strip():
        try:
            parsed_json = redact_preserving_schema(json.loads(raw_out), ctx.server.policy)
        except json.JSONDecodeError:
            parsed_json = None
    pid = resolve_project_id_for_repo(ctx.server, validated_cwd)
    ctx.server.store.record_activity(
        op_name="terminal.exec",
        status="completed" if proc.returncode == 0 else "failed",
        summary=f"tracelens {args[0]} (exit={proc.returncode})",
        project_id=pid,
        details={"args": args, "cwd": validated_cwd, "returncode": proc.returncode},
    )
    return HTTPStatus.OK, {
        "returncode": proc.returncode,
        "stdout": ctx.server.policy.redact_text(raw_out),
        "stderr": ctx.server.policy.redact_text(raw_err),
        "parsed_json": parsed_json,
        "args": args,
        "cwd": validated_cwd,
    }
