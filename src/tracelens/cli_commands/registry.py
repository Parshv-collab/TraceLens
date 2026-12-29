"""Open/Closed CLI subcommand registry for TraceLens."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import dataclass

ConfigureParser = Callable[[argparse.ArgumentParser], None]
CommandHandler = Callable[[argparse.Namespace, list[str]], int]


@dataclass(frozen=True)
class CommandSpec:
    """Registered CLI subcommand specification."""

    name: str
    help_text: str
    configure: ConfigureParser
    handler: CommandHandler


_REGISTRY: dict[str, CommandSpec] = {}


def register_command(
    name: str,
    help_text: str,
    configure: ConfigureParser,
) -> Callable[[CommandHandler], CommandHandler]:
    """Decorator registering a CLI subcommand handler without modifying the central router."""

    def _decorator(handler: CommandHandler) -> CommandHandler:
        _REGISTRY[name] = CommandSpec(
            name=name,
            help_text=help_text,
            configure=configure,
            handler=handler,
        )
        return handler

    return _decorator


def registered_commands() -> dict[str, CommandSpec]:
    """Return a shallow copy of registered CLI commands."""
    return dict(_REGISTRY)


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level ArgumentParser from all registered subcommands."""
    parser = argparse.ArgumentParser(prog="tracelens")
    subs = parser.add_subparsers(dest="cmd", required=True)
    for spec in _REGISTRY.values():
        sub = subs.add_parser(spec.name, help=spec.help_text)
        spec.configure(sub)
    return parser


def dispatch_command(args: argparse.Namespace, target_args: list[str]) -> int:
    """Dispatch parsed CLI arguments to the matching registered handler."""
    spec = _REGISTRY.get(args.cmd)
    if spec is None:
        raise ValueError(f"Unknown command: {args.cmd}")
    return spec.handler(args, target_args)
