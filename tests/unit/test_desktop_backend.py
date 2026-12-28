"""Black-box unit, security, concurrency, and API tests for Stage 4 Desktop Backend."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
import pathlib
import sqlite3
import subprocess
import sys
import time

import pytest

from tracelens.contracts import PLATFORM_VERSION
from tracelens.monitor import BackgroundMonitor
from tracelens.storage import TraceLensStore

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


def _init_git_repo(path: pathlib.Path) -> None:
    subprocess.run(["git", "-C", str(path), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Tester"], check=True, capture_output=True)


def _git_commit(path: pathlib.Path, msg: str) -> str:
    subprocess.run(["git", "-C", str(path), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "commit", "-m", msg], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _http_call(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    token: str | None = None,
    body: dict | bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=30)
    try:
        hdrs: dict[str, str] = {}
        if token is not None:
            hdrs["Authorization"] = f"Bearer {token}"
        raw_body: bytes | None = None
        if isinstance(body, dict):
            raw_body = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        elif isinstance(body, bytes):
            raw_body = body
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=raw_body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, data
    finally:
        conn.close()


class _ServeProcess:
    """Context manager launching `tracelens serve --port 0 --print-handshake`."""

    def __init__(self, db_path: pathlib.Path):
        self.db_path = db_path
        self.proc: subprocess.Popen[str] | None = None
        self.handshake: dict = {}

    def __enter__(self) -> "_ServeProcess":
        env = {
            **os.environ,
            "PYTHONPATH": str(REPO_ROOT / "src"),
            "TRACELENS_DB_PATH": str(self.db_path),
        }
        cmd = [
            sys.executable,
            "-m",
            "tracelens",
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--db",
            str(self.db_path),
            "--print-handshake",
        ]
        self.proc = subprocess.Popen(
            cmd,
            cwd=str(REPO_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline()
        if not line:
            stderr = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"Server exited before printing handshake: {stderr}")
        self.handshake = json.loads(line)
        return self

    def __exit__(self, *args) -> None:
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


def test_storage_wal_schema_and_env_default(tmp_path, monkeypatch):
    db_path = tmp_path / "desktop.db"
    monkeypatch.setenv("TRACELENS_DB_PATH", str(db_path))

    store = TraceLensStore()
    assert db_path.is_file()

    with sqlite3.connect(str(db_path)) as conn:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(mode).lower() == "wal"
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()
        }
        assert {
            "projects",
            "investigations",
            "activities",
            "reports",
            "drift_snapshots",
            "settings",
        }.issubset(tables)

        # Verify all 6 tables have expected key columns
        cols_by_tbl = {
            tbl: {r[1] for r in conn.execute(f"PRAGMA table_info({tbl});").fetchall()}
            for tbl in ("projects", "investigations", "activities", "reports", "drift_snapshots", "settings")
        }
        assert {"project_id", "name", "repo_path", "src_dir", "tests_dir"}.issubset(cols_by_tbl["projects"])
        assert {"investigation_id", "project_id", "report_sha256", "result_json"}.issubset(cols_by_tbl["investigations"])
        assert {"activity_id", "op_name", "status", "summary"}.issubset(cols_by_tbl["activities"])
        assert {"report_id", "investigation_id", "format", "file_path", "sha256"}.issubset(cols_by_tbl["reports"])
        assert {"snapshot_id", "project_id", "label", "payload_json"}.issubset(cols_by_tbl["drift_snapshots"])
        assert {"key", "value_json", "updated_at"}.issubset(cols_by_tbl["settings"])

    # Also verify foreign_keys ON by attempting an investigation insert with nonexistent project_id
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("PRAGMA foreign_keys=ON;")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO investigations (investigation_id, project_id, base_rev, head_rev, report_sha256, status, created_at, result_json) "
                "VALUES ('inv-bad', 'no-such-proj', 'HEAD', 'HEAD', 'abc', 'ok', '2026-01-01', '{}')"
            )
    del store


def test_background_monitor_defaults_clamping_ast_only_and_fast_stop(tmp_path):
    db_path = tmp_path / "mon.db"
    store = TraceLensStore(str(db_path))

    # Stopped by default & interval_s clamped to >= 1.0
    mon = BackgroundMonitor(store, interval_s=0.05)
    assert mon.interval_s >= 1.0
    st0 = mon.status()
    assert st0["running"] is False

    # Create a project with a python file containing a side-effect sentinel
    proj = tmp_path / "mon_proj"
    proj.mkdir()
    sentinel = tmp_path / "mon_executed.txt"
    py_file = proj / "mod.py"
    py_file.write_text(
        f"import pathlib\npathlib.Path({str(sentinel)!r}).write_text('RAN')\ndef f():\n    return 1\n",
        encoding="utf-8",
    )

    # Register project via server or store
    with _ServeProcess(db_path) as srv:
        host, port, token = srv.handshake["host"], srv.handshake["port"], srv.handshake["token"]
        code, _, _ = _http_call(
            host,
            port,
            "POST",
            "/api/v1/projects",
            token=token,
            body={"name": "mon_proj", "repo_path": str(proj)},
        )
        assert code in (200, 201)

    mon.start()
    assert mon.status()["running"] is True
    # Trigger file change while monitor is running
    time.sleep(0.1)
    py_file.write_text(
        f"import pathlib\npathlib.Path({str(sentinel)!r}).write_text('RAN')\ndef f():\n    return 2\n",
        encoding="utf-8",
    )
    time.sleep(1.3)
    t_stop = time.monotonic()
    mon.stop()
    assert time.monotonic() - t_stop < 0.5
    assert mon.status()["running"] is False
    assert not sentinel.exists()

    with sqlite3.connect(str(db_path)) as conn:
        act_count = conn.execute("SELECT COUNT(*) FROM activities;").fetchone()[0]
        assert act_count >= 1


def test_server_loopback_handshake_auth_security_and_rest_api(tmp_path):
    # Reject 0.0.0.0 binding
    proc_bad = subprocess.run(
        [sys.executable, "-m", "tracelens", "serve", "--host", "0.0.0.0", "--port", "0"],
        cwd=str(REPO_ROOT),
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")},
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc_bad.returncode != 0

    repo = tmp_path / "srv_repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "calc.py").write_text("def fee(x):\n    return 0 if x >= 10 else 5\n", encoding="utf-8")
    c1 = _git_commit(repo, "c1")
    (repo / "calc.py").write_text("def fee(x):\n    return 0 if x > 10 else 5\n", encoding="utf-8")
    c2 = _git_commit(repo, "c2")

    db_path = tmp_path / "srv.db"
    with _ServeProcess(db_path) as srv:
        hs = srv.handshake
        host = hs["host"]
        port = hs["port"]
        token = hs["token"]
        assert host == "127.0.0.1"
        assert isinstance(port, int) and port > 0
        assert isinstance(token, str) and len(token) >= 24
        assert hs["pid"] == srv.proc.pid
        assert hs["version"] == PLATFORM_VERSION

        # Health check (unauthenticated)
        st, _, data = _http_call(host, port, "GET", "/api/health")
        assert st == 200
        health_json = json.loads(data)
        assert health_json["status"] == "ok"
        assert health_json["version"] == PLATFORM_VERSION

        # 401 missing/wrong bearer token
        st, _, _ = _http_call(host, port, "GET", "/api/v1/overview")
        assert st == 401
        st, _, _ = _http_call(host, port, "GET", "/api/v1/overview", token="wrong-token")
        assert st == 401

        # 403 bad Host (DNS rebinding) & bad Origin
        st, _, _ = _http_call(host, port, "GET", "/api/v1/overview", token=token, headers={"Host": "evil.example:8080"})
        assert st == 403
        st, _, _ = _http_call(
            host, port, "GET", "/api/v1/overview", token=token, headers={"Origin": "https://evil.example"}
        )
        assert st == 403

        # 204 local CORS preflight for allowed local origins
        for allowed_origin in ("http://localhost:5173", "http://127.0.0.1:5173", "tauri://localhost", "https://tauri.localhost"):
            st, hdrs, _ = _http_call(
                host, port, "OPTIONS", "/api/v1/projects", headers={"Origin": allowed_origin}
            )
            assert st == 204
            assert hdrs.get("access-control-allow-origin") == allowed_origin

        st, _, _ = _http_call(
            host, port, "OPTIONS", "/api/v1/projects", headers={"Origin": "https://attacker.example"}
        )
        assert st == 403

        # 413 >10 MiB Content-Length, 400 negative/malformed Content-Length
        st, _, _ = _http_call(
            host,
            port,
            "POST",
            "/api/v1/projects",
            token=token,
            body=b"{}",
            headers={"Content-Length": str(11 * 1024 * 1024)},
        )
        assert st == 413
        st, _, _ = _http_call(
            host,
            port,
            "POST",
            "/api/v1/projects",
            token=token,
            body=b"{}",
            headers={"Content-Length": "-5"},
        )
        assert st == 400
        st, _, _ = _http_call(
            host,
            port,
            "POST",
            "/api/v1/projects",
            token=token,
            body=b"{}",
            headers={"Content-Length": "not-an-int"},
        )
        assert st == 400

        # 400 interactive=True on /api/v1/runtime/record
        st, _, _ = _http_call(
            host,
            port,
            "POST",
            "/api/v1/runtime/record",
            token=token,
            body={"project": str(repo), "interactive": True},
        )
        assert st == 400

        # Project CRUD
        st, _, pdata = _http_call(
            host,
            port,
            "POST",
            "/api/v1/projects",
            token=token,
            body={"name": "srv_repo", "repo_path": str(repo)},
        )
        assert st in (200, 201)
        proj_obj = json.loads(pdata)
        proj_id = proj_obj["project_id"]

        st, _, plist_data = _http_call(host, port, "GET", "/api/v1/projects", token=token)
        assert st == 200
        assert any(p["project_id"] == proj_id for p in json.loads(plist_data)["projects"])

        # Investigation run + persistence
        st, _, inv_data = _http_call(
            host,
            port,
            "POST",
            "/api/v1/investigations/run",
            token=token,
            body={"repo": str(repo), "base": c1, "head": c2, "project_id": proj_id, "read_only": True},
        )
        assert st == 200
        inv_obj = json.loads(inv_data)
        inv_id = inv_obj["investigation_id"]

        st, _, inv_list = _http_call(host, port, "GET", "/api/v1/investigations", token=token)
        assert st == 200
        assert any(i["investigation_id"] == inv_id for i in json.loads(inv_list)["investigations"])

        st, _, inv_get = _http_call(host, port, "GET", f"/api/v1/investigations/{inv_id}", token=token)
        assert st == 200
        assert json.loads(inv_get)["report_sha256"] == inv_obj["report_sha256"]

        # Reports generate (html, pdf, sarif, json) via investigation_result_from_dict()
        for fmt, ext in (("html", "html"), ("pdf", "pdf"), ("sarif", "sarif"), ("json", "json")):
            out_file = tmp_path / f"gen_report.{ext}"
            st, _, rep_data = _http_call(
                host,
                port,
                "POST",
                "/api/v1/reports/generate",
                token=token,
                body={"investigation_id": inv_id, "format": fmt, "output_path": str(out_file)},
            )
            assert st == 200, rep_data
            assert out_file.is_file()

        assert (tmp_path / "gen_report.pdf").read_bytes().startswith(b"%PDF-")
        assert json.loads((tmp_path / "gen_report.sarif").read_text(encoding="utf-8"))["version"] == "2.1.0"

        st, _, rep_list = _http_call(host, port, "GET", "/api/v1/reports", token=token)
        assert st == 200
        assert len(json.loads(rep_list)["reports"]) >= 4

        # Settings CRUD
        st, _, _ = _http_call(
            host,
            port,
            "PUT",
            "/api/v1/settings",
            token=token,
            body={"theme": "dark", "max_commits": 25},
        )
        assert st == 200
        st, _, set_data = _http_call(host, port, "GET", "/api/v1/settings", token=token)
        assert st == 200
        settings_obj = json.loads(set_data)
        assert settings_obj["settings"]["theme"] == "dark"

        # Monitor start/status/stop
        st, _, mon_s0 = _http_call(host, port, "GET", "/api/v1/monitor/status", token=token)
        assert st == 200
        assert json.loads(mon_s0)["running"] is False

        st, _, _ = _http_call(host, port, "POST", "/api/v1/monitor/start", token=token, body={"interval_s": 1.0})
        assert st == 200
        st, _, mon_s1 = _http_call(host, port, "GET", "/api/v1/monitor/status", token=token)
        assert st == 200
        assert json.loads(mon_s1)["running"] is True

        st, _, _ = _http_call(host, port, "POST", "/api/v1/monitor/stop", token=token, body={})
        assert st == 200
        st, _, mon_s2 = _http_call(host, port, "GET", "/api/v1/monitor/status", token=token)
        assert st == 200
        assert json.loads(mon_s2)["running"] is False

        # Terminal exec: allows quoted < / >, rejects serve / --interactive / shell operators, scrubs secrets
        st, _, term_ok = _http_call(
            host,
            port,
            "POST",
            "/api/v1/terminal/exec",
            token=token,
            body={"command": 'check-expr "x > 0" "x >= 0" --type x=int --json', "cwd": str(repo)},
        )
        assert st == 200
        t_json = json.loads(term_ok)
        assert t_json["returncode"] == 0
        assert t_json["parsed_json"]["status"] == "DIFFERENT"

        for bad_cmd in (
            "serve --port 0",
            "record . --interactive",
            "check-expr x x; id",
            "check-expr x x | cat",
            "check-expr x x & id",
            "unknown-cmd foo",
        ):
            st, _, _ = _http_call(
                host,
                port,
                "POST",
                "/api/v1/terminal/exec",
                token=token,
                body={"command": bad_cmd, "cwd": str(repo)},
            )
            assert st == 400

        st, _, term_sec = _http_call(
            host,
            port,
            "POST",
            "/api/v1/terminal/exec",
            token=token,
            body={"command": 'check-expr "sk-AbCdEfGhIjKlMnOpQrStUv" "sk-AbCdEfGhIjKlMnOpQrStUv" --json', "cwd": str(repo)},
        )
        assert st == 200
        assert "sk-AbCdEfGhIjKlMnOpQrStUv" not in term_sec.decode("utf-8")

        # Activities audit trail captured API operations
        st, _, act_data = _http_call(host, port, "GET", "/api/v1/activities", token=token)
        assert st == 200
        ops = {a["op_name"] for a in json.loads(act_data)["activities"]}
        assert any("investigat" in op for op in ops)
        assert any("report" in op for op in ops)
        assert any("terminal" in op for op in ops)

        # Thread-safety: concurrent GET/POST against live server + WAL store
        def _worker(idx: int) -> int:
            code, _, _ = _http_call(
                host,
                port,
                "PUT",
                "/api/v1/settings",
                token=token,
                body={f"k_{idx}": idx},
            )
            code2, _, _ = _http_call(host, port, "GET", "/api/v1/overview", token=token)
            return 0 if (code == 200 and code2 == 200) else 1

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(_worker, range(12)))
        assert all(r == 0 for r in results)

        # Delete project
        st, _, _ = _http_call(host, port, "DELETE", f"/api/v1/projects/{proj_id}", token=token)
        assert st == 200
