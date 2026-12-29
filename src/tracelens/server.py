"""Authenticated loopback HTTP API server for TraceLens Desktop (D3)."""

from __future__ import annotations

import hmac
import json
import os
import secrets
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from tracelens.contracts import PLATFORM_VERSION
from tracelens.correlation.graph import redact_preserving_schema
from tracelens.monitor import BackgroundMonitor
from tracelens.security import RedactionPolicy
from tracelens.server_routes import ApiError, RouteContext, dispatch_route
from tracelens.server_routes.artifact_routes import generate_report_from_investigation_dict
from tracelens.server_routes.http_utils import (
    MAX_REQUEST_BODY_BYTES,
    is_allowed_host,
    is_allowed_origin,
    read_json_body,
)
from tracelens.server_routes.terminal_routes import (
    ALLOWED_TERMINAL_SUBCOMMANDS,
    parse_terminal_command,
)
from tracelens.storage import TraceLensStore

ALLOWED_BIND_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost"})


class TraceLensHTTPServer(ThreadingHTTPServer):
    """Loopback-only ThreadingHTTPServer holding store, monitor, and auth token."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        *,
        store: TraceLensStore,
        monitor: BackgroundMonitor,
        api_token: str,
        safe_cwd: str,
    ) -> None:
        self.store = store
        self.monitor = monitor
        self.api_token = api_token
        self.safe_cwd = safe_cwd
        self.policy = RedactionPolicy()
        super().__init__(server_address, handler_cls)

    def server_close(self) -> None:
        try:
            self.monitor.stop()
        finally:
            try:
                self.store.close()
            finally:
                super().server_close()


class TraceLensRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler enforcing loopback auth, Host/Origin, and size bounds."""

    server: TraceLensHTTPServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # pragma: no cover
        return

    def _write_json(self, status: int, payload: Any, *, allow_origin: str | None = None) -> None:
        scrubbed = redact_preserving_schema(payload, self.server.policy)
        body = json.dumps(scrubbed, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        if allow_origin is not None:
            self.send_header("Access-Control-Allow-Origin", allow_origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _validate_host_and_origin(self) -> str | None:
        if not is_allowed_host(self.headers.get("Host"), self.server.server_port):
            raise ApiError(HTTPStatus.FORBIDDEN, "Invalid Host header")
        raw_origin = self.headers.get("Origin")
        origin = raw_origin.strip() if raw_origin else None
        if origin is not None:
            if not is_allowed_origin(origin):
                raise ApiError(HTTPStatus.FORBIDDEN, "Origin not allowed")
            return origin
        return None

    def _require_auth(self) -> None:
        auth = self.headers.get("Authorization")
        if not auth or not auth.startswith("Bearer "):
            raise ApiError(HTTPStatus.UNAUTHORIZED, "Missing or invalid Authorization header")
        provided = auth[len("Bearer ") :].strip()
        if not provided or not hmac.compare_digest(provided, self.server.api_token):
            raise ApiError(HTTPStatus.UNAUTHORIZED, "Invalid bearer token")

    def do_OPTIONS(self) -> None:
        try:
            allow_origin = self._validate_host_and_origin()
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Content-Length", "0")
            self.send_header("X-Content-Type-Options", "nosniff")
            if allow_origin is not None:
                self.send_header("Access-Control-Allow-Origin", allow_origin)
                self.send_header("Vary", "Origin")
                self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
            self.end_headers()
        except ApiError as exc:
            self._write_json(exc.status, {"error": exc.message, "status": exc.status})

    def do_GET(self) -> None:
        self._handle_request("GET")

    def do_POST(self) -> None:
        self._handle_request("POST")

    def do_PUT(self) -> None:
        self._handle_request("PUT")

    def do_DELETE(self) -> None:
        self._handle_request("DELETE")

    def _handle_request(self, method: str) -> None:
        allow_origin: str | None = None
        try:
            allow_origin = self._validate_host_and_origin()
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            if method == "GET" and path == "/api/health":
                self._write_json(
                    HTTPStatus.OK,
                    {"status": "ok", "version": PLATFORM_VERSION},
                    allow_origin=allow_origin,
                )
                return
            self._require_auth()
            body = read_json_body(self) if method in {"POST", "PUT", "PATCH"} else {}
            ctx = RouteContext(self.server, method, path, parse_qs(parsed.query), body)
            status, payload = dispatch_route(ctx)
            self._write_json(status, payload, allow_origin=allow_origin)
        except ApiError as exc:
            self._write_json(
                exc.status, {"error": exc.message, "status": int(exc.status)}, allow_origin=allow_origin
            )
        except (ValueError, SyntaxError, TypeError) as exc:
            self._write_json(
                HTTPStatus.BAD_REQUEST,
                {"error": str(exc), "status": int(HTTPStatus.BAD_REQUEST)},
                allow_origin=allow_origin,
            )
        except Exception as exc:  # pragma: no cover
            self._write_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": str(exc), "status": int(HTTPStatus.INTERNAL_SERVER_ERROR)},
                allow_origin=allow_origin,
            )


def create_server(
    host: str = "127.0.0.1",
    port: int = 0,
    db_path: str | None = None,
    token: str | None = None,
    monitor_interval_s: float = 30.0,
) -> TraceLensHTTPServer:
    """Create and bind an authenticated loopback-only TraceLens HTTP server."""
    if host not in ALLOWED_BIND_HOSTS:
        raise ValueError(f"Refusing non-loopback host {host!r}; only '127.0.0.1' or 'localhost' allowed")
    api_token = token or os.environ.get("TRACELENS_API_TOKEN") or secrets.token_urlsafe(32)
    store = TraceLensStore(db_path=db_path)
    monitor = BackgroundMonitor(store, interval_s=monitor_interval_s)
    safe_cwd = os.path.realpath(os.getcwd())
    try:
        return TraceLensHTTPServer(
            ("127.0.0.1", int(port)),
            TraceLensRequestHandler,
            store=store,
            monitor=monitor,
            api_token=api_token,
            safe_cwd=safe_cwd,
        )
    except Exception:
        store.close()
        raise


def serve(
    host: str = "127.0.0.1",
    port: int = 0,
    db_path: str | None = None,
    token: str | None = None,
    print_handshake: bool = False,
) -> int:
    """Start the authenticated loopback server and block until interrupted."""
    srv = create_server(host=host, port=port, db_path=db_path, token=token)
    if print_handshake:
        print(
            json.dumps(
                {
                    "port": srv.server_port,
                    "host": "127.0.0.1",
                    "token": srv.api_token,
                    "pid": os.getpid(),
                    "version": PLATFORM_VERSION,
                }
            ),
            flush=True,
        )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


__all__ = [
    "ALLOWED_BIND_HOSTS",
    "ALLOWED_TERMINAL_SUBCOMMANDS",
    "MAX_REQUEST_BODY_BYTES",
    "TraceLensHTTPServer",
    "TraceLensRequestHandler",
    "create_server",
    "generate_report_from_investigation_dict",
    "parse_terminal_command",
    "serve",
]
