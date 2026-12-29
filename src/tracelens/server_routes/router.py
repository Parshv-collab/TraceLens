"""Open/Closed HTTP router and context for TraceLens Desktop API."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from http import HTTPStatus
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from tracelens.server import TraceLensHTTPServer


class ApiError(Exception):
    """HTTP-status-carrying API error."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class RouteContext:
    """Request context passed to every registered HTTP route handler."""

    server: TraceLensHTTPServer
    method: str
    path: str
    query: dict[str, list[str]]
    body: dict[str, Any]
    params: dict[str, str] = field(default_factory=dict)


RouteHandler = Callable[[RouteContext], tuple[int, Any]]


@dataclass(frozen=True)
class _RouteEntry:
    method: str
    pattern: str
    regex: re.Pattern[str] | None
    handler: RouteHandler


_ROUTES: list[_RouteEntry] = []


def _compile_pattern(pattern: str) -> re.Pattern[str] | None:
    if "{" not in pattern:
        return None
    escaped = re.sub(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}", r"(?P<\1>[^/]+)", pattern)
    return re.compile(f"^{escaped}$")


def route(method: str, pattern: str) -> Callable[[RouteHandler], RouteHandler]:
    """Register an HTTP route handler for a given method and path pattern."""
    upper_method = method.upper()
    compiled = _compile_pattern(pattern)

    def _decorator(handler: RouteHandler) -> RouteHandler:
        _ROUTES.append(_RouteEntry(upper_method, pattern, compiled, handler))
        return handler

    return _decorator


def dispatch_route(ctx: RouteContext) -> tuple[int, Any]:
    """Match and invoke the registered route handler, or raise 404 ApiError."""
    for entry in _ROUTES:
        if entry.method != ctx.method:
            continue
        if entry.regex is None:
            if ctx.path == entry.pattern:
                return entry.handler(ctx)
        else:
            m = entry.regex.fullmatch(ctx.path)
            if m is not None:
                ctx.params = m.groupdict()
                return entry.handler(ctx)
    raise ApiError(HTTPStatus.NOT_FOUND, f"Unknown endpoint: {ctx.method} {ctx.path}")
