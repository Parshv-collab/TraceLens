"""Open/Closed AST statement registries for CFG lifting and evaluation."""

from __future__ import annotations

import ast
from typing import Any, Callable

STMT_LIFT_REGISTRY: dict[type[ast.stmt], Callable[..., list[Any]]] = {}
STMT_EXEC_REGISTRY: dict[type[ast.stmt], Callable[..., None]] = {}


def register_stmt_lifter(
    *stmt_types: type[ast.stmt],
) -> Callable[[Callable[..., list[Any]]], Callable[..., list[Any]]]:
    """Register a CFG lifting handler for one or more AST statement classes."""

    def _decorator(fn: Callable[..., list[Any]]) -> Callable[..., list[Any]]:
        for st_type in stmt_types:
            STMT_LIFT_REGISTRY[st_type] = fn
        return fn

    return _decorator


def register_stmt_executor(
    *stmt_types: type[ast.stmt],
) -> Callable[[Callable[..., None]], Callable[..., None]]:
    """Register an AST execution handler for one or more AST statement classes."""

    def _decorator(fn: Callable[..., None]) -> Callable[..., None]:
        for st_type in stmt_types:
            STMT_EXEC_REGISTRY[st_type] = fn
        return fn

    return _decorator
