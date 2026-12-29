"""Shared HTTP request validation, repo resolution, and service-call helpers."""

from __future__ import annotations

import json
import math
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from typing import TYPE_CHECKING, Any

from tracelens.server_routes.router import ApiError

if TYPE_CHECKING:
    from tracelens.server import TraceLensHTTPServer

MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB
_LOCAL_ORIGIN_RE = re.compile(r"^http://(localhost|127\.0\.0\.1)(?::(\d{1,5}))?$", re.IGNORECASE)
_TAURI_ORIGINS: frozenset[str] = frozenset(
    {"tauri://localhost", "http://tauri.localhost", "https://tauri.localhost"}
)


def svc() -> Any:
    """Lazy-import tracelens.service to preserve monkeypatchability."""
    from tracelens import service

    return service


def is_allowed_origin(origin: str) -> bool:
    """Return True only for loopback HTTP or Tauri app origins."""
    if not origin or any(ord(ch) < 32 or ord(ch) == 127 for ch in origin):
        return False
    low = origin.strip().lower()
    if low in _TAURI_ORIGINS:
        return True
    m = _LOCAL_ORIGIN_RE.fullmatch(low)
    if not m:
        return False
    port_str = m.group(2)
    if port_str is not None:
        port_num = int(port_str)
        if port_num < 1 or port_num > 65535:
            return False
    return True


def is_allowed_host(host_header: str | None, server_port: int) -> bool:
    """Return True only when Host matches the bound loopback address and port."""
    if not host_header:
        return False
    cleaned = host_header.strip().lower()
    allowed = {f"127.0.0.1:{server_port}", f"localhost:{server_port}"}
    if server_port == 80:
        allowed.update({"127.0.0.1", "localhost"})
    return cleaned in allowed


def read_json_body(handler: BaseHTTPRequestHandler) -> dict[str, Any]:
    """Read and validate a bounded JSON object body from an HTTP request."""
    te = (handler.headers.get("Transfer-Encoding") or "").strip().lower()
    if te and te != "identity":
        raise ApiError(HTTPStatus.BAD_REQUEST, "Unsupported Transfer-Encoding")
    raw_cl = handler.headers.get("Content-Length")
    if raw_cl is None:
        return {}
    try:
        length = int(raw_cl.strip())
    except ValueError:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid Content-Length header") from None
    if length < 0:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Negative Content-Length header")
    if length > MAX_REQUEST_BODY_BYTES:
        raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Payload exceeds 10 MiB limit")
    if length == 0:
        return {}
    raw = handler.rfile.read(length)
    if len(raw) != length:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Incomplete request body")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ApiError(HTTPStatus.BAD_REQUEST, f"Invalid JSON body: {exc}") from None
    if not isinstance(parsed, dict):
        raise ApiError(HTTPStatus.BAD_REQUEST, "JSON request body must be an object")
    return parsed


def resolve_project_id_for_repo(server: TraceLensHTTPServer, repo_path: str | None) -> str | None:
    """Look up a registered project_id by repository path, returning None on miss."""
    if not repo_path:
        return None
    try:
        proj = server.store.get_project_by_path(repo_path)
        return proj["project_id"] if proj is not None else None
    except ValueError:
        return None


def resolve_repo_from_body(
    server: TraceLensHTTPServer, body: dict[str, Any], key: str = "repo"
) -> tuple[str, str | None, dict[str, Any] | None]:
    """Resolve (repo_path, project_id, project_dict) from body[key] or body['project_id']."""
    project_id = body.get("project_id")
    proj: dict[str, Any] | None = None
    if isinstance(project_id, str) and project_id.strip():
        proj = server.store.get_project(project_id.strip())
        if proj is None:
            raise ApiError(HTTPStatus.NOT_FOUND, f"Unknown project_id: {project_id}")
    raw_repo = body.get(key) or (body.get("project") if key == "repo" else body.get("repo"))
    if raw_repo:
        repo_str = str(raw_repo)
        if proj is None:
            pid = resolve_project_id_for_repo(server, repo_str)
            proj = server.store.get_project(pid) if pid else None
        return repo_str, (proj["project_id"] if proj else None), proj
    if proj is not None:
        return proj["repo_path"], proj["project_id"], proj
    raise ApiError(HTTPStatus.BAD_REQUEST, f"Missing required {key!r} or 'project_id'")


def parse_strict_int(raw: Any, field: str, *, min_val: int | None = None, max_val: int | None = None) -> int:
    """Validate and parse a non-boolean integer field, raising ApiError 400 on invalid type/range."""
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ApiError(HTTPStatus.BAD_REQUEST, f"{field} must be an integer")
    if min_val is not None and raw < min_val:
        raise ApiError(HTTPStatus.BAD_REQUEST, f"{field} must be >= {min_val}")
    if max_val is not None and raw > max_val:
        raise ApiError(HTTPStatus.BAD_REQUEST, f"{field} must be <= {max_val}")
    return raw


def parse_positive_float(raw: Any, field: str) -> float:
    """Validate a finite positive float (rejecting booleans, strings, NaN, and Inf)."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ApiError(HTTPStatus.BAD_REQUEST, f"Invalid {field}")
    val = float(raw)
    if not math.isfinite(val) or val <= 0.0:
        raise ApiError(HTTPStatus.BAD_REQUEST, f"Invalid {field}")
    return val


def call_service_with_activity(
    server: TraceLensHTTPServer,
    op_name: str,
    project_id: str | None,
    summary: str,
    fn: Any,
    details_fn: Any = None,
) -> Any:
    """Execute a service callable and record completed/failed activity in SQLite."""
    try:
        result = fn()
    except ApiError:
        raise
    except (ValueError, SyntaxError, TypeError) as exc:
        server.store.record_activity(
            op_name=op_name,
            status="failed",
            summary=f"{summary} failed: {exc}",
            project_id=project_id,
            details={"error": str(exc)},
        )
        raise ApiError(HTTPStatus.BAD_REQUEST, str(exc)) from None
    except Exception as exc:
        server.store.record_activity(
            op_name=op_name,
            status="failed",
            summary=f"{summary} error: {exc}",
            project_id=project_id,
            details={"error": str(exc)},
        )
        raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, str(exc)) from None

    det = details_fn(result) if details_fn is not None else {}
    server.store.record_activity(
        op_name=op_name,
        status="completed",
        summary=summary,
        project_id=project_id,
        details=det,
    )
    return result
