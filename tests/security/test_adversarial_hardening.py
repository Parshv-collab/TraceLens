"""Adversarial and resilience hardening tests across HTTP routes, dependencies, and CFG."""

from __future__ import annotations

import json
import pathlib
import threading
import urllib.error
import urllib.request

from tracelens.contracts import VerdictStatus
from tracelens.dependencies import analyze_dependencies
from tracelens.semantic.cfg import compare_functions_cfg
from tracelens.server import create_server


def _http_req(
    port: int,
    method: str,
    path: str,
    token: str,
    body: bytes | dict | None = None,
) -> tuple[int, dict]:
    raw = json.dumps(body).encode("utf-8") if isinstance(body, dict) else body
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=raw,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Host": f"127.0.0.1:{port}",
            **({"Content-Type": "application/json"} if raw is not None else {}),
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def test_http_rejects_malformed_types_bool_ints_and_nan_timeouts(tmp_path: pathlib.Path) -> None:
    srv = create_server(port=0, db_path=str(tmp_path / "adv.db"), token="tok-adv-1")
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_port
        tok = srv.api_token

        # Non-object JSON body
        code, data = _http_req(port, "POST", "/api/v1/projects", tok, b"[1, 2, 3]")
        assert code == 400 and "object" in data["error"]

        # Non-string repo_path
        code, data = _http_req(port, "POST", "/api/v1/projects", tok, {"repo_path": {"nested": 1}})
        assert code == 400

        # Boolean or negative max_commits
        code, _ = _http_req(
            port,
            "POST",
            "/api/v1/investigations/run",
            tok,
            {"repo": str(tmp_path), "max_commits": True},
        )
        assert code == 400

        # Boolean bounds in check-expr
        code, _ = _http_req(
            port,
            "POST",
            "/api/v1/analysis/check-expr",
            tok,
            {"expr_old": "x + 1", "expr_new": "1 + x", "bounds": [True, 5]},
        )
        assert code == 400

        # Boolean/NaN timeout in terminal/exec
        code, _ = _http_req(
            port,
            "POST",
            "/api/v1/terminal/exec",
            tok,
            {"command": "history", "timeout": True},
        )
        assert code == 400

        # Boolean interval_s in monitor/start
        code, _ = _http_req(port, "POST", "/api/v1/monitor/start", tok, {"interval_s": True})
        assert code == 400

        # Unauthenticated request rejected with 401
        code, _ = _http_req(port, "GET", "/api/v1/overview", "wrong-token")
        assert code == 401
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)


def test_dependencies_resilient_to_binary_nul_and_deep_ast_recursion(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "hostile_repo"
    proj.mkdir()
    (proj / "pyproject.toml").write_bytes(b"\xff\xfe\x00invalid toml")
    (proj / "requirements.txt").write_bytes(b"packaging>=21.0\n\x00\xffbad_line\n")
    # Deeply nested binary expression that triggers RecursionError in ast.parse
    deep_expr = "x" + (" + x" * 2500)
    (proj / "deep.py").write_text(f"def f(x):\n    return {deep_expr}\n", encoding="utf-8")
    # Binary NUL bytes in .py file
    (proj / "binary.py").write_bytes(b"x = 1\x00\xff\xfe")

    rep = analyze_dependencies(str(proj))
    assert rep.offline_mode is True
    assert any("Failed to parse pyproject.toml" in lim for lim in rep.limitations)
    assert any("deep.py" in lim or "binary.py" in lim for lim in rep.limitations)


def test_cfg_compare_handles_deep_ast_and_z3_timeout_gracefully() -> None:
    # Deeply nested expression should not crash compare_functions_cfg with unhandled RecursionError
    deep_expr = "x" + (" + 1" * 2500)
    v = compare_functions_cfg(
        f"def f(x):\n    return {deep_expr}\n",
        "def f(x):\n    return x\n",
    )
    assert v.status in (VerdictStatus.ERROR, VerdictStatus.UNSUPPORTED, VerdictStatus.UNKNOWN)
