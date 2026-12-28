"""Subprocess command builders supporting both standard Python and frozen PyInstaller sidecars."""

from __future__ import annotations

import sys


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller/frozen standalone executable."""
    return bool(getattr(sys, "frozen", False))


def python_script_cmd(script: str, *args: str, isolated: bool = True) -> list[str]:
    """Build a command to execute an inline Python script with arguments."""
    if is_frozen():
        return [sys.executable, "--internal-eval-script", script, *args]
    flags = ["-B", "-I"] if isolated else ["-B"]
    return [sys.executable, *flags, "-c", script, *args]


def python_module_cmd(module: str, *args: str) -> list[str]:
    """Build a command to execute a Python module (pytest, unittest, tracelens submodules)."""
    if is_frozen():
        return [sys.executable, "--internal-module", module, *args]
    return [sys.executable, "-B", "-m", module, *args]


def tracelens_cli_cmd(*args: str) -> list[str]:
    """Build a command to invoke the TraceLens CLI."""
    if is_frozen():
        return [sys.executable, *args]
    return [sys.executable, "-m", "tracelens", *args]
