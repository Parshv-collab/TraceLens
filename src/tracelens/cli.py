"""Unified CLI entrypoint for TraceLens: Program Behaviour Intelligence."""

from __future__ import annotations

import sys

from tracelens.cli_commands import build_parser, dispatch_command
from tracelens.service import (
    _collect_mutation_inputs,
    _parse_var_types,
    _validate_output_path,
)


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments and dispatch to the registered subcommand handler."""
    raw = list(sys.argv[1:] if argv is None else argv)
    split_at = raw.index("--") if "--" in raw else len(raw)
    cli_args, target_args = raw[:split_at], raw[split_at + 1 :]

    parser = build_parser()
    try:
        args = parser.parse_args(cli_args)
    except SystemExit as exc:
        if exc.code == 0:
            raise
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        return dispatch_command(args, target_args)
    except (RuntimeError, OSError, SyntaxError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


__all__ = [
    "_collect_mutation_inputs",
    "_parse_var_types",
    "_validate_output_path",
    "main",
]


if __name__ == "__main__":
    raise SystemExit(main())
