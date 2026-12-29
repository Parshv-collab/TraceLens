"""CLI subcommand modules — importing this package registers all commands."""

from tracelens.cli_commands import integration_cmds as _integration_cmds
from tracelens.cli_commands import intelligence_cmds as _intelligence_cmds
from tracelens.cli_commands import investigate_cmds as _investigate_cmds
from tracelens.cli_commands import mutation_cmds as _mutation_cmds
from tracelens.cli_commands import runtime_cmds as _runtime_cmds
from tracelens.cli_commands import semantic_cmds as _semantic_cmds
from tracelens.cli_commands.registry import (
    build_parser,
    dispatch_command,
    register_command,
    registered_commands,
)

__all__ = [
    "build_parser",
    "dispatch_command",
    "register_command",
    "registered_commands",
    "_intelligence_cmds",
    "_integration_cmds",
    "_investigate_cmds",
    "_mutation_cmds",
    "_runtime_cmds",
    "_semantic_cmds",
]
