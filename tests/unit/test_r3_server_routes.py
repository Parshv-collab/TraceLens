"""Characterization tests for TraceLens HTTP server routes and security boundaries (Milestone R3)."""

from __future__ import annotations

import http.client
import json
import pathlib
import threading

import pytest

from tracelens.server import create_server, parse_terminal_command


@pytest.fixture()
def api_server(tmp_path: pathlib.Path):
    srv = create_server(
        host="127.0.0.1",
        port=0,
        db_path=str(tmp_path / "r3_test.db"),
        token="r3-secret-token",
    )
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=3)


def _req(
    srv,
    method: str,
    path: str,
    *,
    token: str | None = "r3-secret-token",
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
    hdrs: dict[str, str] = {}
    if token is not None:
        hdrs["Authorization"] = f"Bearer {token}"
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    payload = json.dumps(body).encode("utf-8") if body is not None else None
    try:
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        return resp.status, json.loads(raw) if raw else {}
    finally:
        conn.close()


def test_health_auth_host_and_origin_enforcement(api_server) -> None:
    st, data = _req(api_server, "GET", "/api/health", token=None)
    assert st == 200 and data["status"] == "ok"

    st_unauth, _ = _req(api_server, "GET", "/api/v1/overview", token=None)
    assert st_unauth == 401

    st_bad_tok, _ = _req(api_server, "GET", "/api/v1/overview", token="wrong")
    assert st_bad_tok == 401

    st_bad_host, _ = _req(
        api_server, "GET", "/api/health", token=None, headers={"Host": "evil.example.com:80"}
    )
    assert st_bad_host == 403

    st_bad_origin, _ = _req(
        api_server, "GET", "/api/health", token=None, headers={"Origin": "https://evil.example.com"}
    )
    assert st_bad_origin == 403

    st_tauri_origin, _ = _req(
        api_server, "GET", "/api/health", token=None, headers={"Origin": "tauri://localhost"}
    )
    assert st_tauri_origin == 200


def test_projects_investigations_settings_monitor_and_unknown_routes(
    api_server, tmp_path: pathlib.Path
) -> None:
    repo = tmp_path / "proj"
    repo.mkdir()
    (repo / "app.py").write_text("def x():\n    return 1\n", encoding="utf-8")

    # Overview & Projects CRUD
    st, ov = _req(api_server, "GET", "/api/v1/overview")
    assert st == 200 and "counts" in ov and "monitor" in ov

    st, proj = _req(api_server, "POST", "/api/v1/projects", body={"repo_path": str(repo), "name": "Demo"})
    assert st == 201 and proj["name"] == "Demo"
    pid = proj["project_id"]

    st, plist = _req(api_server, "GET", "/api/v1/projects")
    assert st == 200 and len(plist["projects"]) == 1

    st, _ = _req(api_server, "DELETE", "/api/v1/projects/nonexistent-id")
    assert st == 404

    st, del_res = _req(api_server, "DELETE", f"/api/v1/projects/{pid}")
    assert st == 200 and del_res["deleted"] is True

    # Investigations list & 404
    st, ilist = _req(api_server, "GET", "/api/v1/investigations?limit=10")
    assert st == 200 and ilist["investigations"] == []
    st, _ = _req(api_server, "GET", "/api/v1/investigations/missing-id")
    assert st == 404
    st, _ = _req(api_server, "GET", "/api/v1/investigations?limit=abc")
    assert st == 400

    # Settings & Monitor & Activities & Reports
    st, s_put = _req(api_server, "PUT", "/api/v1/settings", body={"monitor_interval_s": 5.0})
    assert st == 200 and "settings" in s_put
    st, _ = _req(api_server, "PUT", "/api/v1/settings", body={"monitor_interval_s": -1})
    assert st == 400
    st, s_get = _req(api_server, "GET", "/api/v1/settings")
    assert st == 200 and "settings" in s_get

    st, m_start = _req(api_server, "POST", "/api/v1/monitor/start", body={"interval_s": 10})
    assert st == 200 and m_start["running"] is True
    st, m_stat = _req(api_server, "GET", "/api/v1/monitor/status")
    assert st == 200 and m_stat["running"] is True
    st, m_stop = _req(api_server, "POST", "/api/v1/monitor/stop", body={})
    assert st == 200 and m_stop["running"] is False

    st, acts = _req(api_server, "GET", "/api/v1/activities?limit=10")
    assert st == 200 and len(acts["activities"]) >= 1
    st, rpts = _req(api_server, "GET", "/api/v1/reports")
    assert st == 200 and rpts["reports"] == []

    # Analysis check-expr & Terminal validation & 404
    st, expr = _req(
        api_server,
        "POST",
        "/api/v1/analysis/check-expr",
        body={"expr_old": "x > 0", "expr_new": "x >= 0", "types": ["x=int"]},
    )
    assert st == 200 and expr["status"] == "DIFFERENT"

    st, term = _req(
        api_server, "POST", "/api/v1/terminal/exec", body={"command": 'check-expr "x + 1" "1 + x" --json'}
    )
    assert st == 200 and term["returncode"] == 0 and term["parsed_json"]["status"] == "EQUIVALENT"

    st, unk = _req(api_server, "GET", "/api/v1/does-not-exist")
    assert st == 404 and "Unknown endpoint" in unk["error"]


def test_parse_terminal_command_validation() -> None:
    assert parse_terminal_command('check-expr "x + 1" "1 + x" --json')[0] == "check-expr"
    with pytest.raises(ValueError):
        parse_terminal_command("serve --port 8080")
    with pytest.raises(ValueError):
        parse_terminal_command("check-expr 1 1; id")
