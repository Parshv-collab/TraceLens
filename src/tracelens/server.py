"""Authenticated loopback HTTP API server for TraceLens Desktop (D3)."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import inspect
import json
import math
import os
import pathlib
import re
import secrets
import shlex
import subprocess
import sys
from typing import Any
from urllib.parse import parse_qs, urlparse

from tracelens.contracts import PLATFORM_VERSION, investigation_result_from_dict
from tracelens.correlation.graph import redact_preserving_schema
from tracelens.monitor import BackgroundMonitor
from tracelens.reporting.html_report import render_html_report
from tracelens.reporting.pdf_report import render_pdf_report
from tracelens.reporting.sarif import render_sarif
from tracelens.security import (
    RedactionPolicy,
    ResourceLimits,
    make_posix_rlimit_preexec,
    sha256_bytes,
)
from tracelens.service import _validate_output_path
from tracelens.storage import TraceLensStore

MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB

ALLOWED_BIND_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost"})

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

_SHELL_OPERATOR_TOKENS: frozenset[str] = frozenset(
    {"&", "&&", "|", "||", ";", ">", ">>", "<", "<<"}
)

_LOCAL_ORIGIN_RE = re.compile(r"^http://(localhost|127\.0\.0\.1)(?::(\d{1,5}))?$", re.IGNORECASE)
_TAURI_ORIGINS: frozenset[str] = frozenset(
    {"tauri://localhost", "http://tauri.localhost", "https://tauri.localhost"}
)


def _svc() -> Any:
    from tracelens import service

    return service


def _is_allowed_origin(origin: str) -> bool:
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


def _is_allowed_host(host_header: str | None, server_port: int) -> bool:
    if not host_header:
        return False
    cleaned = host_header.strip().lower()
    allowed = {f"127.0.0.1:{server_port}", f"localhost:{server_port}"}
    if server_port == 80:
        allowed.update({"127.0.0.1", "localhost"})
    return cleaned in allowed


def _has_unquoted_shell_syntax(command: str) -> str | None:
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue
        if not in_single and not in_double:
            if ch in (";", "|", "&", "<", ">", "`"):
                return f"Forbidden unquoted shell operator {ch!r}"
            if ch == "$" and i + 1 < n and command[i + 1] in ("(", "{"):
                return "Forbidden command substitution or variable expansion syntax"
        elif in_double:
            if ch == "`":
                return "Forbidden command substitution syntax"
            if ch == "$" and i + 1 < n and command[i + 1] == "(":
                return "Forbidden command substitution syntax"
        i += 1
    if in_single or in_double:
        return "Unclosed quote in command"
    return None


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

    subcmd = tokens[0]
    if subcmd == "serve" or subcmd not in ALLOWED_TERMINAL_SUBCOMMANDS:
        raise ValueError(f"Subcommand {subcmd!r} is not in the terminal allowlist")

    for tok in tokens[1:]:
        tok_lower = tok.lower()
        flag_part = tok_lower.split("=", 1)[0]
        if flag_part.startswith("--i") and "--interactive".startswith(flag_part):
            raise ValueError("--interactive is forbidden in Desktop terminal mode")

    return tokens


def generate_report_from_investigation_dict(
    investigation_dict: dict[str, Any],
    fmt: str,
    out_path: str,
) -> dict[str, Any]:
    """Reconstruct InvestigationResult + CorrelatedReport and write HTML/PDF/SARIF/JSON report."""
    if not isinstance(investigation_dict, dict):
        raise ValueError("investigation payload must be a dict")
    norm_fmt = str(fmt or "").strip().lower()
    if norm_fmt not in {"html", "pdf", "sarif", "json"}:
        raise ValueError(f"Unsupported report format {fmt!r}; expected one of html, pdf, sarif, json")

    resolved_out = _validate_output_path(out_path)
    inv = investigation_result_from_dict(investigation_dict)
    report = inv.correlated_report
    call_edges = [edge for rec in inv.runtime_records for edge in rec.call_edges] or None

    if norm_fmt == "html":
        content = render_html_report(report, call_edges=call_edges, investigation=inv)
        pathlib.Path(resolved_out).write_text(content, encoding="utf-8")
    elif norm_fmt == "pdf":
        render_pdf_report(report, resolved_out, investigation=inv)
    elif norm_fmt == "sarif":
        sarif_obj = render_sarif(report, investigation=inv)
        pathlib.Path(resolved_out).write_text(json.dumps(sarif_obj, indent=2), encoding="utf-8")
    else:
        pathlib.Path(resolved_out).write_text(json.dumps(inv.to_dict(), indent=2), encoding="utf-8")

    file_sha = sha256_bytes(pathlib.Path(resolved_out).read_bytes())
    return {
        "format": norm_fmt,
        "file_path": resolved_out,
        "sha256": file_sha,
        "investigation_id": inv.investigation_id,
    }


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


class _ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class TraceLensRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler enforcing loopback auth, Host/Origin, and size bounds."""

    server: TraceLensHTTPServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # pragma: no cover - quiet server logs
        return

    def _origin_header(self) -> str | None:
        origin = self.headers.get("Origin")
        return origin.strip() if origin else None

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
        if not _is_allowed_host(self.headers.get("Host"), self.server.server_port):
            raise _ApiError(HTTPStatus.FORBIDDEN, "Invalid Host header")
        origin = self._origin_header()
        if origin is not None:
            if not _is_allowed_origin(origin):
                raise _ApiError(HTTPStatus.FORBIDDEN, "Origin not allowed")
            return origin
        return None

    def _require_auth(self) -> None:
        auth = self.headers.get("Authorization")
        if not auth or not auth.startswith("Bearer "):
            raise _ApiError(HTTPStatus.UNAUTHORIZED, "Missing or invalid Authorization header")
        provided = auth[len("Bearer ") :].strip()
        if not provided or not hmac.compare_digest(provided, self.server.api_token):
            raise _ApiError(HTTPStatus.UNAUTHORIZED, "Invalid bearer token")

    def _read_json_body(self) -> dict[str, Any]:
        te = (self.headers.get("Transfer-Encoding") or "").strip().lower()
        if te and te != "identity":
            raise _ApiError(HTTPStatus.BAD_REQUEST, "Unsupported Transfer-Encoding")

        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None:
            return {}
        try:
            length = int(raw_cl.strip())
        except ValueError:
            raise _ApiError(HTTPStatus.BAD_REQUEST, "Invalid Content-Length header") from None
        if length < 0:
            raise _ApiError(HTTPStatus.BAD_REQUEST, "Negative Content-Length header")
        if length > MAX_REQUEST_BODY_BYTES:
            raise _ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Payload exceeds 10 MiB limit")
        if length == 0:
            return {}

        raw = self.rfile.read(length)
        if len(raw) != length:
            raise _ApiError(HTTPStatus.BAD_REQUEST, "Incomplete request body")
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _ApiError(HTTPStatus.BAD_REQUEST, f"Invalid JSON body: {exc}") from None
        if not isinstance(parsed, dict):
            raise _ApiError(HTTPStatus.BAD_REQUEST, "JSON request body must be an object")
        return parsed

    def _resolve_project_id_for_repo(self, repo_path: str | None) -> str | None:
        if not repo_path:
            return None
        try:
            proj = self.server.store.get_project_by_path(repo_path)
            return proj["project_id"] if proj is not None else None
        except ValueError:
            return None

    def _resolve_repo_from_body(self, body: dict[str, Any], key: str = "repo") -> tuple[str, str | None, dict[str, Any] | None]:
        project_id = body.get("project_id")
        proj: dict[str, Any] | None = None
        if isinstance(project_id, str) and project_id.strip():
            proj = self.server.store.get_project(project_id.strip())
            if proj is None:
                raise _ApiError(HTTPStatus.NOT_FOUND, f"Unknown project_id: {project_id}")
        raw_repo = body.get(key) or (body.get("project") if key == "repo" else body.get("repo"))
        if raw_repo:
            repo_str = str(raw_repo)
            if proj is None:
                pid = self._resolve_project_id_for_repo(repo_str)
                proj = self.server.store.get_project(pid) if pid else None
            return repo_str, (proj["project_id"] if proj else None), proj
        if proj is not None:
            return proj["repo_path"], proj["project_id"], proj
        raise _ApiError(HTTPStatus.BAD_REQUEST, f"Missing required {key!r} or 'project_id'")

    def _validate_terminal_cwd(self, cwd: str | None) -> str:
        projects = self.server.store.list_projects()
        if cwd is None or not str(cwd).strip():
            for p in projects:
                if os.path.isdir(p["repo_path"]):
                    return p["repo_path"]
            return self.server.safe_cwd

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

        safe_real = os.path.realpath(self.server.safe_cwd)
        if safe_real != os.path.sep:
            try:
                if os.path.commonpath([safe_real, real_cwd]) == safe_real:
                    return real_cwd
            except ValueError:
                pass

        raise _ApiError(HTTPStatus.FORBIDDEN, f"cwd is not under a registered project or safe directory: {cwd}")

    def _call_service_with_activity(
        self,
        op_name: str,
        project_id: str | None,
        summary: str,
        fn: Any,
        details_fn: Any = None,
    ) -> Any:
        try:
            result = fn()
        except _ApiError:
            raise
        except (ValueError, SyntaxError, TypeError) as exc:
            self.server.store.record_activity(
                op_name=op_name,
                status="failed",
                summary=f"{summary} failed: {exc}",
                project_id=project_id,
                details={"error": str(exc)},
            )
            raise _ApiError(HTTPStatus.BAD_REQUEST, str(exc)) from None
        except Exception as exc:
            self.server.store.record_activity(
                op_name=op_name,
                status="failed",
                summary=f"{summary} error: {exc}",
                project_id=project_id,
                details={"error": str(exc)},
            )
            raise _ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, str(exc)) from None

        det = details_fn(result) if details_fn is not None else {}
        self.server.store.record_activity(
            op_name=op_name,
            status="completed",
            summary=summary,
            project_id=project_id,
            details=det,
        )
        return result

    def do_OPTIONS(self) -> None:
        allow_origin: str | None = None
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
        except _ApiError as exc:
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
            query = parse_qs(parsed.query)

            if method == "GET" and path == "/api/health":
                self._write_json(
                    HTTPStatus.OK,
                    {"status": "ok", "version": PLATFORM_VERSION},
                    allow_origin=allow_origin,
                )
                return

            self._require_auth()
            body = self._read_json_body() if method in {"POST", "PUT", "PATCH"} else {}
            status, payload = self._dispatch(method, path, query, body)
            self._write_json(status, payload, allow_origin=allow_origin)
        except _ApiError as exc:
            self._write_json(
                exc.status,
                {"error": exc.message, "status": int(exc.status)},
                allow_origin=allow_origin,
            )
        except (ValueError, SyntaxError, TypeError) as exc:
            self._write_json(
                HTTPStatus.BAD_REQUEST,
                {"error": str(exc), "status": int(HTTPStatus.BAD_REQUEST)},
                allow_origin=allow_origin,
            )
        except Exception as exc:  # pragma: no cover - defensive boundary
            self._write_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": str(exc), "status": int(HTTPStatus.INTERNAL_SERVER_ERROR)},
                allow_origin=allow_origin,
            )

    def _dispatch(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        body: dict[str, Any],
    ) -> tuple[int, Any]:
        store = self.server.store
        monitor = self.server.monitor

        # Overview
        if method == "GET" and path == "/api/v1/overview":
            ov = store.get_overview()
            ov["monitor"] = monitor.status()
            ov["version"] = PLATFORM_VERSION
            return HTTPStatus.OK, ov

        # Projects
        if method == "GET" and path == "/api/v1/projects":
            return HTTPStatus.OK, {"projects": store.list_projects()}

        if method == "POST" and path == "/api/v1/projects":
            repo_path = body.get("repo_path") or body.get("path")
            if not repo_path:
                raise _ApiError(HTTPStatus.BAD_REQUEST, "Missing 'repo_path'")
            proj = store.register_project(
                repo_path=str(repo_path),
                name=body.get("name"),
                src_dir=str(body.get("src_dir") or "."),
                tests_dir=str(body.get("tests_dir") or "tests"),
                config=body.get("config") if isinstance(body.get("config"), dict) else None,
            )
            store.record_activity(
                op_name="projects.register",
                status="completed",
                summary=f"Registered project {proj['name']}",
                project_id=proj["project_id"],
                details={"repo_path": proj["repo_path"]},
            )
            return HTTPStatus.CREATED, proj

        if method == "DELETE" and path.startswith("/api/v1/projects/"):
            pid = path[len("/api/v1/projects/") :]
            if not pid or "/" in pid:
                raise _ApiError(HTTPStatus.NOT_FOUND, "Project not found")
            deleted = store.delete_project(pid)
            if not deleted:
                raise _ApiError(HTTPStatus.NOT_FOUND, f"Project not found: {pid}")
            store.record_activity(
                op_name="projects.delete",
                status="completed",
                summary=f"Removed project {pid}",
                project_id=None,
                details={"project_id": pid},
            )
            return HTTPStatus.OK, {"deleted": True, "project_id": pid}

        # Investigations
        if method == "GET" and path == "/api/v1/investigations":
            pid = query.get("project_id", [None])[0]
            raw_limit = query.get("limit", ["50"])[0]
            try:
                limit = int(raw_limit)
            except ValueError:
                raise _ApiError(HTTPStatus.BAD_REQUEST, "Invalid limit parameter") from None
            return HTTPStatus.OK, {"investigations": store.list_investigations(project_id=pid, limit=limit)}

        if method == "GET" and path.startswith("/api/v1/investigations/"):
            iid = path[len("/api/v1/investigations/") :]
            if not iid or "/" in iid:
                raise _ApiError(HTTPStatus.NOT_FOUND, "Investigation not found")
            inv = store.get_investigation(iid)
            if inv is None:
                raise _ApiError(HTTPStatus.NOT_FOUND, f"Investigation not found: {iid}")
            return HTTPStatus.OK, inv

        if method == "POST" and path == "/api/v1/investigations/run":
            repo, pid, proj = self._resolve_repo_from_body(body, key="repo")
            svc = _svc()
            sig_params = inspect.signature(svc.svc_investigate).parameters
            kwargs: dict[str, Any] = {
                "repo": repo,
                "base": str(body.get("base") or "HEAD"),
                "head": str(body.get("head") or "HEAD"),
                "src": str(body.get("src") or (proj["src_dir"] if proj else ".")),
                "tests": str(body.get("tests") or (proj["tests_dir"] if proj else "tests")),
                "entry": body.get("entry"),
                "run_runtime": bool(body.get("run_runtime", False)),
                "run_mutation": bool(body.get("run_mutation", False)),
                "synth_tests": bool(body.get("synth_tests", False)),
                "max_commits": int(body.get("max_commits", 20)),
                "bisect": bool(body.get("bisect", False)),
                "read_only": bool(body.get("read_only", False)),
                "intent": body.get("intent"),
                "export_capsule_path": body.get("export_capsule_path") or body.get("export_capsule"),
                "html": body.get("html"),
                "pdf": body.get("pdf"),
                "sarif": body.get("sarif"),
                "out_json": body.get("out_json"),
            }
            for extra_key in ("check_drift", "include_flakiness", "run_flakiness", "include_dependencies"):
                if extra_key in sig_params and extra_key in body:
                    kwargs[extra_key] = bool(body[extra_key])

            inv_dict = self._call_service_with_activity(
                "investigations.run",
                pid,
                f"Investigation on {repo} ({kwargs['base']}..{kwargs['head']})",
                lambda: svc.svc_investigate(**kwargs),
                lambda r: {
                    "investigation_id": r.get("investigation_id"),
                    "report_sha256": r.get("report_sha256"),
                },
            )
            saved = store.save_investigation(
                inv_dict,
                project_id=pid,
                base_rev=kwargs["base"],
                head_rev=kwargs["head"],
            )
            _ = saved
            return HTTPStatus.OK, inv_dict

        # Analysis
        if method == "POST" and path == "/api/v1/analysis/check-expr":
            expr_old = body.get("expr_old")
            expr_new = body.get("expr_new")
            if not isinstance(expr_old, str) or not isinstance(expr_new, str):
                raise _ApiError(HTTPStatus.BAD_REQUEST, "expr_old and expr_new must be strings")
            types_arg = body.get("types") or ()
            if isinstance(types_arg, dict):
                types_seq = tuple(f"{k}={v}" for k, v in types_arg.items())
            elif isinstance(types_arg, list):
                types_seq = tuple(str(x) for x in types_arg)
            else:
                raise _ApiError(HTTPStatus.BAD_REQUEST, "types must be a list of VAR=TYPE or a dict")
            bounds_arg = body.get("bounds")
            if bounds_arg is not None:
                if not isinstance(bounds_arg, (list, tuple)) or len(bounds_arg) != 2:
                    raise _ApiError(HTTPStatus.BAD_REQUEST, "bounds must be [lo, hi]")
                bounds = (int(bounds_arg[0]), int(bounds_arg[1]))
            else:
                bounds = None
            svc = _svc()
            res = self._call_service_with_activity(
                "analysis.check-expr",
                None,
                "Semantic check-expr comparison",
                lambda: svc.svc_check_expr(expr_old, expr_new, types=types_seq, bounds=bounds),
                lambda r: {"status": r.get("status"), "solver_backend": r.get("solver_backend")},
            )
            return HTTPStatus.OK, res

        if method == "POST" and path == "/api/v1/analysis/verify-refactor":
            repo, pid, proj = self._resolve_repo_from_body(body, key="repo")
            base = str(body.get("base") or "HEAD~1")
            head = str(body.get("head") or "HEAD")
            src = str(body.get("src") or (proj["src_dir"] if proj else "."))
            svc = _svc()
            items = self._call_service_with_activity(
                "analysis.verify-refactor",
                pid,
                f"Verify refactor {base}..{head}",
                lambda: svc.svc_verify_refactor(repo, base=base, head=head, src=src),
                lambda r: {"count": len(r) if isinstance(r, list) else 0},
            )
            return HTTPStatus.OK, {"items": items, "results": items}

        if method == "POST" and path == "/api/v1/analysis/mine-domains":
            project, pid, _ = self._resolve_repo_from_body(body, key="project")
            margin = int(body.get("margin", 2))
            svc = _svc()
            res = self._call_service_with_activity(
                "analysis.mine-domains",
                pid,
                f"Mine domains for {project}",
                lambda: svc.svc_mine_domains(project, margin=margin),
                lambda r: {"functions_count": len(r) if isinstance(r, dict) else 0},
            )
            return HTTPStatus.OK, res

        if method == "POST" and path == "/api/v1/analysis/pr":
            repo, pid, proj = self._resolve_repo_from_body(body, key="repo")
            svc = _svc()
            res = self._call_service_with_activity(
                "analysis.pr",
                pid,
                f"PR analysis on {repo}",
                lambda: svc.svc_pr_analyze(
                    repo,
                    base=str(body.get("base") or "HEAD~1"),
                    head=str(body.get("head") or "HEAD"),
                    src=str(body.get("src") or (proj["src_dir"] if proj else ".")),
                    tests=str(body.get("tests") or (proj["tests_dir"] if proj else "tests")),
                    intent=body.get("intent"),
                    comment_out=body.get("comment_out"),
                    sarif=body.get("sarif"),
                    run_runtime=bool(body.get("run_runtime", False)),
                    run_mutation=bool(body.get("run_mutation", False)),
                    post_github=bool(body.get("post_github", False)),
                    post_gitlab=bool(body.get("post_gitlab", False)),
                ),
                lambda r: {"investigation_id": r.get("investigation_id")},
            )
            return HTTPStatus.OK, res

        # Capsules
        if method == "POST" and path == "/api/v1/capsule/export":
            out_path = body.get("out") or body.get("out_path")
            if not out_path:
                raise _ApiError(HTTPStatus.BAD_REQUEST, "Missing 'out' path")
            inv_json_path = body.get("investigation_json_path") or body.get("investigation_json")
            inv_id = body.get("investigation_id")
            base_rev = body.get("base") or body.get("base_rev")
            head_rev = body.get("head") or body.get("head_rev")

            if inv_json_path:
                svc = _svc()
                res = self._call_service_with_activity(
                    "capsule.export",
                    None,
                    f"Export capsule -> {out_path}",
                    lambda: svc.svc_export_capsule(
                        str(inv_json_path),
                        str(out_path),
                        base_rev=base_rev,
                        head_rev=head_rev,
                    ),
                    lambda r: {"capsule_id": r.get("capsule_id"), "capsule_sha256": r.get("capsule_sha256")},
                )
                return HTTPStatus.OK, res

            if inv_id:
                rec = store.get_investigation(str(inv_id))
                if rec is None:
                    raise _ApiError(HTTPStatus.NOT_FOUND, f"Investigation not found: {inv_id}")
                from tracelens.capsule.capsule import export_capsule

                def _export_from_store() -> dict[str, Any]:
                    inv_obj = investigation_result_from_dict(rec["result"])
                    resolved = _validate_output_path(str(out_path))
                    return export_capsule(inv_obj, resolved, base_rev=base_rev, head_rev=head_rev)

                res = self._call_service_with_activity(
                    "capsule.export",
                    rec.get("project_id"),
                    f"Export capsule for {inv_id}",
                    _export_from_store,
                    lambda r: {"capsule_id": r.get("capsule_id"), "capsule_sha256": r.get("capsule_sha256")},
                )
                return HTTPStatus.OK, res

            raise _ApiError(HTTPStatus.BAD_REQUEST, "Provide 'investigation_json_path' or 'investigation_id'")

        if method == "POST" and path == "/api/v1/capsule/replay":
            cap_path = body.get("capsule_path")
            if not cap_path:
                raise _ApiError(HTTPStatus.BAD_REQUEST, "Missing 'capsule_path'")
            authorize_exec = bool(body.get("authorize_exec", False))
            repo_root = body.get("repo_root") or body.get("repo")
            svc = _svc()
            res = self._call_service_with_activity(
                "capsule.replay",
                self._resolve_project_id_for_repo(str(repo_root)) if repo_root else None,
                f"Replay capsule {cap_path} (authorize_exec={authorize_exec})",
                lambda: svc.svc_replay_capsule(
                    str(cap_path),
                    authorize_exec=authorize_exec,
                    repo_root=str(repo_root) if repo_root else None,
                ),
                lambda r: {"integrity_ok": r.get("integrity_ok"), "witnesses_replayed": r.get("witnesses_replayed")},
            )
            return HTTPStatus.OK, res

        # Runtime
        if method == "POST" and path == "/api/v1/runtime/record":
            if bool(body.get("interactive", False)):
                raise _ApiError(
                    HTTPStatus.BAD_REQUEST,
                    "interactive=True is not supported via Desktop API",
                )
            project, pid, _ = self._resolve_repo_from_body(body, key="project")
            env_arg = body.get("env") or ()
            if isinstance(env_arg, dict):
                env_seq = tuple(f"{k}={v}" for k, v in env_arg.items())
            elif isinstance(env_arg, (list, tuple)):
                env_seq = tuple(str(x) for x in env_arg)
            else:
                raise _ApiError(HTTPStatus.BAD_REQUEST, "env must be a list of KEY=VALUE or a dict")
            target_args = tuple(str(x) for x in (body.get("target_args") or ()))
            svc = _svc()
            rec_params = inspect.signature(svc.svc_record).parameters
            rec_kwargs: dict[str, Any] = {
                "entry": body.get("entry"),
                "env": env_seq,
                "timeout": float(body.get("timeout", 30.0)),
                "interactive": False,
                "target_args": target_args,
            }
            if "allow_interactive" in rec_params:
                rec_kwargs["allow_interactive"] = False
            res = self._call_service_with_activity(
                "runtime.record",
                pid,
                f"Record runtime trace for {project}",
                lambda: svc.svc_record(project, **rec_kwargs),
                lambda r: {"id": r.get("id"), "exit_status": r.get("exit_status")},
            )
            return HTTPStatus.OK, res

        if method == "POST" and path == "/api/v1/runtime/history":
            project, pid, _ = self._resolve_repo_from_body(body, key="project")
            svc = _svc()
            runs = self._call_service_with_activity(
                "runtime.history",
                pid,
                f"List runtime history for {project}",
                lambda: svc.svc_history(project),
                lambda r: {"count": len(r) if isinstance(r, list) else 0},
            )
            return HTTPStatus.OK, {"runs": runs}

        if method == "POST" and path == "/api/v1/runtime/compare":
            project, pid, _ = self._resolve_repo_from_body(body, key="project")
            svc = _svc()
            res = self._call_service_with_activity(
                "runtime.compare",
                pid,
                f"Compare runtime runs for {project}",
                lambda: svc.svc_compare(project, prev=body.get("prev"), curr=body.get("curr")),
                lambda r: {"labels": r.get("labels", [])},
            )
            return HTTPStatus.OK, res

        if method == "POST" and path == "/api/v1/runtime/drift":
            project, pid, _ = self._resolve_repo_from_body(body, key="project")
            baseline = str(body.get("baseline") or "default")
            capture = bool(body.get("capture_baseline", False))
            window = int(body.get("window", 5))
            svc = _svc()
            res = self._call_service_with_activity(
                "runtime.drift",
                pid,
                f"Behavioural drift ({'capture' if capture else 'detect'}) for {project}",
                lambda: svc.svc_drift(
                    project,
                    baseline=baseline,
                    capture_baseline=capture,
                    window=window,
                ),
                lambda r: {"baseline": baseline, "capture_baseline": capture},
            )
            store.save_drift_snapshot(label=baseline, payload=res, project_id=pid)
            return HTTPStatus.OK, res

        # Mutation & Flakiness
        if method == "POST" and path == "/api/v1/mutation/run":
            project, pid, proj = self._resolve_repo_from_body(body, key="project")
            svc = _svc()
            res = self._call_service_with_activity(
                "mutation.run",
                pid,
                f"Run mutation testing on {project}",
                lambda: svc.svc_mutate(
                    project,
                    src=str(body.get("src") or (proj["src_dir"] if proj else ".")),
                    tests=str(body.get("tests") or (proj["tests_dir"] if proj else "tests")),
                    base=str(body.get("base") or "HEAD"),
                    use_all=bool(body.get("all", body.get("use_all", False))),
                    jobs=int(body.get("jobs", 1)),
                    min_score=float(body["min_score"]) if body.get("min_score") is not None else None,
                    semantic=bool(body.get("semantic", False)),
                    runner=str(body.get("runner") or "auto"),
                ),
                lambda r: {"summary": r.get("summary", {})},
            )
            return HTTPStatus.OK, res

        if method == "POST" and path == "/api/v1/mutation/synth-tests":
            project, pid, proj = self._resolve_repo_from_body(body, key="project")
            svc = _svc()
            res = self._call_service_with_activity(
                "mutation.synth-tests",
                pid,
                f"Synthesize tests for {project}",
                lambda: svc.svc_synth_tests(
                    project,
                    src=str(body.get("src") or (proj["src_dir"] if proj else ".")),
                    tests=str(body.get("tests") or (proj["tests_dir"] if proj else "tests")),
                    base=str(body.get("base") or "HEAD"),
                    use_all=bool(body.get("all", body.get("use_all", False))),
                    framework=str(body.get("framework") or "pytest"),
                    out=body.get("out"),
                ),
                lambda r: {"synthesized_count": r.get("count", len(r.get("tests", [])))},
            )
            return HTTPStatus.OK, res

        if method == "POST" and path == "/api/v1/mutation/flakiness":
            project, pid, proj = self._resolve_repo_from_body(body, key="project")
            svc = _svc()
            res = self._call_service_with_activity(
                "mutation.flakiness",
                pid,
                f"Flakiness analysis for {project}",
                lambda: svc.svc_flakiness(
                    project,
                    tests=str(body.get("tests") or (proj["tests_dir"] if proj else "tests")),
                    runs=int(body.get("runs", 3)),
                    runner=str(body.get("runner") or "auto"),
                    static_only=bool(body.get("static_only", False)),
                    test_filter=body.get("test_filter") or body.get("filter"),
                ),
                lambda r: {"runs_executed": r.get("runs_executed"), "static_only": r.get("static_only")},
            )
            return HTTPStatus.OK, res

        # History
        if method == "POST" and path == "/api/v1/history/diff":
            repo, pid, proj = self._resolve_repo_from_body(body, key="repo")
            base = body.get("base")
            if not base:
                raise _ApiError(HTTPStatus.BAD_REQUEST, "Missing 'base' revision")
            head = str(body.get("head") or "HEAD")
            src = str(body.get("src") or (proj["src_dir"] if proj else "."))
            svc = _svc()
            res = self._call_service_with_activity(
                "history.diff",
                pid,
                f"History diff {base}..{head}",
                lambda: svc.svc_history_diff(repo, str(base), head=head, src=src),
                lambda r: {"expression_diffs": len(r.get("expression_diffs", []))},
            )
            return HTTPStatus.OK, res

        if method == "POST" and path == "/api/v1/history/bisect":
            repo, pid, _ = self._resolve_repo_from_body(body, key="repo")
            good_rev = body.get("good_rev") or body.get("good")
            bad_rev = body.get("bad_rev") or body.get("bad")
            file_path = body.get("file")
            func_name = body.get("func")
            if not (good_rev and bad_rev and file_path and func_name):
                raise _ApiError(HTTPStatus.BAD_REQUEST, "good_rev, bad_rev, file, and func are required")
            svc = _svc()
            res = self._call_service_with_activity(
                "history.bisect",
                pid,
                f"Semantic bisect {good_rev}..{bad_rev} on {file_path}:{func_name}",
                lambda: svc.svc_bisect(repo, str(good_rev), str(bad_rev), str(file_path), str(func_name)),
                lambda r: {"first_bad_commit": r.get("first_bad_commit")},
            )
            return HTTPStatus.OK, res

        # Dependencies & Impact
        if method == "POST" and path == "/api/v1/dependencies/analyze":
            project, pid, proj = self._resolve_repo_from_body(body, key="project")
            svc = _svc()
            res = self._call_service_with_activity(
                "dependencies.analyze",
                pid,
                f"Dependency analysis for {project}",
                lambda: svc.svc_deps(
                    project,
                    base=body.get("base"),
                    head=body.get("head"),
                    src=str(body.get("src") or (proj["src_dir"] if proj else ".")),
                ),
                lambda r: {"findings_count": len(r.get("findings", []))},
            )
            return HTTPStatus.OK, res

        if method == "POST" and path == "/api/v1/impact/analyze":
            repo, pid, proj = self._resolve_repo_from_body(body, key="repo")
            svc = _svc()
            res = self._call_service_with_activity(
                "impact.analyze",
                pid,
                f"Predictive impact analysis for {repo}",
                lambda: svc.svc_impact(
                    repo,
                    base=str(body.get("base") or "HEAD"),
                    head=str(body.get("head") or "HEAD"),
                    src=str(body.get("src") or (proj["src_dir"] if proj else ".")),
                    max_commits=int(body.get("max_commits", 20)),
                    top=int(body.get("top", 20)),
                ),
                lambda r: {"symbols_count": len(r.get("symbol_scores", []))},
            )
            return HTTPStatus.OK, res

        # Reports
        if method == "GET" and path == "/api/v1/reports":
            pid = query.get("project_id", [None])[0]
            iid = query.get("investigation_id", [None])[0]
            return HTTPStatus.OK, {"reports": store.list_reports(project_id=pid, investigation_id=iid)}

        if method == "POST" and path == "/api/v1/reports/generate":
            fmt = str(body.get("format") or "html").strip().lower()
            out_path = body.get("out_path") or body.get("output_path") or body.get("out")
            if not out_path:
                raise _ApiError(HTTPStatus.BAD_REQUEST, "Missing 'out_path'")
            inv_id = body.get("investigation_id")
            inv_payload = body.get("investigation")
            project_id = body.get("project_id")

            if inv_payload is None:
                if not inv_id:
                    raise _ApiError(HTTPStatus.BAD_REQUEST, "Provide 'investigation_id' or 'investigation'")
                stored = store.get_investigation(str(inv_id))
                if stored is None:
                    raise _ApiError(HTTPStatus.NOT_FOUND, f"Investigation not found: {inv_id}")
                inv_payload = stored["result"]
                if project_id is None:
                    project_id = stored.get("project_id")

            svc = _svc()
            gen_fn = getattr(svc, "generate_report_from_investigation_dict", generate_report_from_investigation_dict)
            gen = self._call_service_with_activity(
                "reports.generate",
                project_id,
                f"Generate {fmt.upper()} report -> {out_path}",
                lambda: gen_fn(inv_payload, fmt, str(out_path)),
                lambda r: {"format": r["format"], "sha256": r["sha256"], "file_path": r["file_path"]},
            )
            saved_rpt = store.save_report(
                format_name=gen["format"],
                file_path=gen["file_path"],
                sha256=gen["sha256"],
                investigation_id=gen.get("investigation_id") or inv_id,
                project_id=project_id,
            )
            return HTTPStatus.OK, saved_rpt

        # Activities & Settings
        if method == "GET" and path == "/api/v1/activities":
            pid = query.get("project_id", [None])[0]
            op_name = query.get("op_name", [None])[0]
            raw_limit = query.get("limit", ["100"])[0]
            try:
                limit = int(raw_limit)
            except ValueError:
                raise _ApiError(HTTPStatus.BAD_REQUEST, "Invalid limit parameter") from None
            return HTTPStatus.OK, {"activities": store.list_activities(project_id=pid, op_name=op_name, limit=limit)}

        if method == "GET" and path == "/api/v1/settings":
            return HTTPStatus.OK, {"settings": store.get_all_settings()}

        if method == "PUT" and path == "/api/v1/settings":
            updates = body.get("settings") if isinstance(body.get("settings"), dict) else body
            if not isinstance(updates, dict):
                raise _ApiError(HTTPStatus.BAD_REQUEST, "Settings payload must be an object")
            if "monitor_interval_s" in updates:
                raw_iv = updates["monitor_interval_s"]
                if isinstance(raw_iv, bool) or not isinstance(raw_iv, (int, float)):
                    raise _ApiError(HTTPStatus.BAD_REQUEST, "Invalid monitor_interval_s")
                iv_val = float(raw_iv)
                if not math.isfinite(iv_val) or iv_val <= 0.0:
                    raise _ApiError(HTTPStatus.BAD_REQUEST, "Invalid monitor_interval_s")
                monitor.set_interval(iv_val)
            updated = store.update_settings(updates)
            store.record_activity(
                op_name="settings.update",
                status="completed",
                summary=f"Updated {len(updates)} setting(s)",
                details={"keys": sorted(updates.keys())},
            )
            return HTTPStatus.OK, {"settings": updated}

        # Monitor controls
        if method == "GET" and path == "/api/v1/monitor/status":
            return HTTPStatus.OK, monitor.status()

        if method == "POST" and path == "/api/v1/monitor/start":
            if "interval_s" in body and body["interval_s"] is not None:
                monitor.set_interval(body["interval_s"])
            st = monitor.start()
            store.record_activity(
                op_name="monitor.start",
                status="completed",
                summary=f"Started AST-only background monitor (interval={st['interval_s']}s)",
                details=st,
            )
            return HTTPStatus.OK, st

        if method == "POST" and path == "/api/v1/monitor/stop":
            st = monitor.stop()
            store.record_activity(
                op_name="monitor.stop",
                status="completed",
                summary="Stopped background monitor",
                details=st,
            )
            return HTTPStatus.OK, st

        # Integrated Terminal
        if method == "POST" and path == "/api/v1/terminal/exec":
            command = body.get("command")
            if not isinstance(command, str):
                raise _ApiError(HTTPStatus.BAD_REQUEST, "Missing 'command' string")
            args = parse_terminal_command(command)
            validated_cwd = self._validate_terminal_cwd(body.get("cwd"))
            timeout_s = max(1.0, min(float(body.get("timeout", 30.0)), 60.0))
            limits = ResourceLimits(timeout_s=timeout_s)
            src_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            existing_pp = os.environ.get("PYTHONPATH", "")
            pp_val = f"{src_root}{os.pathsep}{existing_pp}" if existing_pp else src_root
            env = self.server.policy.sanitize_env(
                overrides={"PYTHONPATH": pp_val, "PYTHONSAFEPATH": "1"}
            )
            preexec = make_posix_rlimit_preexec(limits)

            from tracelens._frozen import tracelens_cli_cmd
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
                    preexec_fn=preexec,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                store.record_activity(
                    op_name="terminal.exec",
                    status="failed",
                    summary=f"Terminal command timed out: {args[0]}",
                    project_id=self._resolve_project_id_for_repo(validated_cwd),
                    details={"args": args, "cwd": validated_cwd, "timeout_s": limits.timeout_s},
                )
                raise _ApiError(HTTPStatus.GATEWAY_TIMEOUT, "Terminal command timed out") from None

            max_out = limits.max_output_bytes
            raw_out = (proc.stdout or "")[:max_out]
            raw_err = (proc.stderr or "")[:max_out]
            scrubbed_out = self.server.policy.redact_text(raw_out)
            scrubbed_err = self.server.policy.redact_text(raw_err)
            parsed_json: Any = None
            if "--json" in args and proc.returncode == 0 and raw_out.strip():
                try:
                    parsed_json = redact_preserving_schema(json.loads(raw_out), self.server.policy)
                except json.JSONDecodeError:
                    parsed_json = None

            pid = self._resolve_project_id_for_repo(validated_cwd)
            store.record_activity(
                op_name="terminal.exec",
                status="completed" if proc.returncode == 0 else "failed",
                summary=f"tracelens {args[0]} (exit={proc.returncode})",
                project_id=pid,
                details={"args": args, "cwd": validated_cwd, "returncode": proc.returncode},
            )
            return HTTPStatus.OK, {
                "returncode": proc.returncode,
                "stdout": scrubbed_out,
                "stderr": scrubbed_err,
                "parsed_json": parsed_json,
                "args": args,
                "cwd": validated_cwd,
            }

        raise _ApiError(HTTPStatus.NOT_FOUND, f"Unknown endpoint: {method} {path}")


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
        handshake = {
            "port": srv.server_port,
            "host": "127.0.0.1",
            "token": srv.api_token,
            "pid": os.getpid(),
            "version": PLATFORM_VERSION,
        }
        print(json.dumps(handshake), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0
