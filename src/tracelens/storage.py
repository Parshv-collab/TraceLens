"""Thread-safe SQLite persistence for TraceLens Desktop (D2)."""

from __future__ import annotations

import datetime
import json
import os
import pathlib
import sqlite3
import threading
import uuid
from typing import Any

from tracelens.contracts import _serialize_value
from tracelens.correlation.graph import redact_preserving_schema
from tracelens.security import RedactionPolicy, safe_resolve_under


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _validate_text_arg(value: str, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string")
    if "\x00" in value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{label} contains forbidden control characters")
    return value


def _validate_db_path(raw_path: str) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("Database path must be a non-empty string")
    if "\x00" in raw_path or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        raise ValueError("Database path contains forbidden control characters")
    if raw_path == ":memory:":
        return ":memory:"
    expanded = os.path.expanduser(raw_path)
    abs_path = os.path.abspath(expanded)
    parent_abs = os.path.dirname(abs_path)
    parent_real = os.path.realpath(parent_abs)
    resolved = os.path.realpath(abs_path)
    if os.path.islink(abs_path) and os.path.commonpath([parent_real, resolved]) != parent_real:
        raise ValueError(f"Database path symlink escapes directory: {raw_path}")
    if parent_real:
        os.makedirs(parent_real, exist_ok=True)
    return resolved


class TraceLensStore:
    """Thread-safe SQLite store backing TraceLens Desktop API and BackgroundMonitor."""

    def __init__(self, db_path: str | None = None) -> None:
        raw = db_path or os.environ.get("TRACELENS_DB_PATH") or os.path.expanduser("~/.tracelens/desktop.db")
        self.db_path: str = _validate_db_path(raw)
        self._lock = threading.RLock()
        self._local = threading.local()
        self._connections: set[sqlite3.Connection] = set()
        self._memory_conn: sqlite3.Connection | None = None
        self._closed = False
        self._policy = RedactionPolicy()
        self._init_schema()

    def _configure_connection(self, conn: sqlite3.Connection) -> sqlite3.Connection:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _get_conn(self) -> sqlite3.Connection:
        with self._lock:
            if self._closed:
                raise RuntimeError("TraceLensStore is closed")
            if self.db_path == ":memory:":
                if self._memory_conn is None:
                    self._memory_conn = self._configure_connection(
                        sqlite3.connect(":memory:", timeout=30.0, check_same_thread=False)
                    )
                    self._connections.add(self._memory_conn)
                return self._memory_conn
            conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
            if conn is None:
                conn = self._configure_connection(
                    sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
                )
                self._local.conn = conn
                self._connections.add(conn)
            return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._get_conn()
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS projects (
                    project_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    repo_path TEXT NOT NULL UNIQUE,
                    src_dir TEXT NOT NULL DEFAULT '.',
                    tests_dir TEXT NOT NULL DEFAULT 'tests',
                    created_at TEXT NOT NULL,
                    last_opened_at TEXT NOT NULL,
                    config_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS investigations (
                    investigation_id TEXT PRIMARY KEY,
                    project_id TEXT REFERENCES projects(project_id) ON DELETE CASCADE,
                    base_rev TEXT,
                    head_rev TEXT,
                    report_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    result_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS activities (
                    activity_id TEXT PRIMARY KEY,
                    project_id TEXT,
                    op_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    summary TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS reports (
                    report_id TEXT PRIMARY KEY,
                    investigation_id TEXT,
                    project_id TEXT,
                    format TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS drift_snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    project_id TEXT,
                    label TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_investigations_project_created
                    ON investigations(project_id, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_activities_project_started
                    ON activities(project_id, started_at DESC);
                CREATE INDEX IF NOT EXISTS idx_reports_project_created
                    ON reports(project_id, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_drift_project_created
                    ON drift_snapshots(project_id, created_at DESC);
                """
            )
            conn.commit()

    def close(self) -> None:
        with self._lock:
            self._closed = True
            for conn in list(self._connections):
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            self._connections.clear()
            self._memory_conn = None
            if hasattr(self._local, "conn"):
                delattr(self._local, "conn")

    def __enter__(self) -> TraceLensStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _scrub_json(self, value: Any) -> str:
        clean = redact_preserving_schema(_serialize_value(value), self._policy)
        return json.dumps(clean, ensure_ascii=False, default=str)

    def _scrub_text(self, text: str) -> str:
        return self._policy.redact_text(text)

    @staticmethod
    def _row_to_project(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "project_id": row["project_id"],
            "name": row["name"],
            "repo_path": row["repo_path"],
            "src_dir": row["src_dir"],
            "tests_dir": row["tests_dir"],
            "created_at": row["created_at"],
            "last_opened_at": row["last_opened_at"],
            "config": json.loads(row["config_json"] or "{}"),
        }

    @staticmethod
    def _row_to_activity(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "activity_id": row["activity_id"],
            "project_id": row["project_id"],
            "op_name": row["op_name"],
            "status": row["status"],
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
            "summary": row["summary"],
            "details": json.loads(row["details_json"] or "{}"),
        }

    @staticmethod
    def _row_to_report(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "report_id": row["report_id"],
            "investigation_id": row["investigation_id"],
            "project_id": row["project_id"],
            "format": row["format"],
            "file_path": row["file_path"],
            "sha256": row["sha256"],
            "created_at": row["created_at"],
        }

    @staticmethod
    def _row_to_drift(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "snapshot_id": row["snapshot_id"],
            "project_id": row["project_id"],
            "label": row["label"],
            "created_at": row["created_at"],
            "payload": json.loads(row["payload_json"] or "{}"),
        }

    @staticmethod
    def _row_to_investigation_summary(row: sqlite3.Row) -> dict[str, Any]:
        parsed = json.loads(row["result_json"] or "{}")
        cr = parsed.get("correlated_report") if isinstance(parsed, dict) else {}
        findings = cr.get("findings") if isinstance(cr, dict) else []
        contras = parsed.get("contradictions") if isinstance(parsed, dict) else []
        return {
            "investigation_id": row["investigation_id"],
            "project_id": row["project_id"],
            "base_rev": row["base_rev"],
            "head_rev": row["head_rev"],
            "report_sha256": row["report_sha256"],
            "status": row["status"],
            "created_at": row["created_at"],
            "findings_count": len(findings) if isinstance(findings, list) else 0,
            "contradictions_count": len(contras) if isinstance(contras, list) else 0,
            "classification_summary": parsed.get("classification_summary", {}) if isinstance(parsed, dict) else {},
        }

    # --- Projects CRUD ---

    def register_project(
        self,
        repo_path: str,
        name: str | None = None,
        src_dir: str = ".",
        tests_dir: str = "tests",
        config: dict[str, Any] | None = None,
        project_id: str | None = None,
    ) -> dict[str, Any]:
        _validate_text_arg(repo_path, "repo_path")
        real_repo = os.path.realpath(os.path.expanduser(repo_path))
        if not os.path.isdir(real_repo):
            raise ValueError(f"Project directory does not exist: {repo_path}")

        _validate_text_arg(src_dir, "src_dir")
        _validate_text_arg(tests_dir, "tests_dir")
        safe_resolve_under(real_repo, src_dir)
        safe_resolve_under(real_repo, tests_dir)

        display_name = (
            _validate_text_arg(name, "name").strip()
            if name is not None and str(name).strip()
            else (pathlib.Path(real_repo).name or real_repo)
        )
        now = _utc_now()
        cfg_json = self._scrub_json(config if isinstance(config, dict) else {})

        with self._lock:
            conn = self._get_conn()
            existing = conn.execute(
                "SELECT * FROM projects WHERE repo_path = ?",
                (real_repo,),
            ).fetchone()
            if existing is not None:
                pid = existing["project_id"]
                conn.execute(
                    """
                    UPDATE projects
                    SET name = ?, src_dir = ?, tests_dir = ?, last_opened_at = ?, config_json = ?
                    WHERE project_id = ?
                    """,
                    (
                        self._scrub_text(display_name),
                        src_dir,
                        tests_dir,
                        now,
                        cfg_json if config is not None else existing["config_json"],
                        pid,
                    ),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM projects WHERE project_id = ?", (pid,)).fetchone()
                assert row is not None
                return self._row_to_project(row)

            pid = project_id or f"PRJ-{uuid.uuid4().hex[:12]}"
            conn.execute(
                """
                INSERT INTO projects (
                    project_id, name, repo_path, src_dir, tests_dir, created_at, last_opened_at, config_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pid,
                    self._scrub_text(display_name),
                    real_repo,
                    src_dir,
                    tests_dir,
                    now,
                    now,
                    cfg_json,
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM projects WHERE project_id = ?", (pid,)).fetchone()
            assert row is not None
            return self._row_to_project(row)

    def list_projects(self) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                "SELECT * FROM projects ORDER BY last_opened_at DESC, created_at DESC"
            ).fetchall()
            return [self._row_to_project(r) for r in rows]

    def get_project(self, project_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                "SELECT * FROM projects WHERE project_id = ?",
                (project_id,),
            ).fetchone()
            return self._row_to_project(row) if row is not None else None

    def get_project_by_path(self, repo_path: str) -> dict[str, Any] | None:
        _validate_text_arg(repo_path, "repo_path")
        real_repo = os.path.realpath(os.path.expanduser(repo_path))
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                "SELECT * FROM projects WHERE repo_path = ?",
                (real_repo,),
            ).fetchone()
            return self._row_to_project(row) if row is not None else None

    def touch_project(self, project_id: str) -> dict[str, Any] | None:
        now = _utc_now()
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                "UPDATE projects SET last_opened_at = ? WHERE project_id = ?",
                (now, project_id),
            )
            conn.commit()
            return self.get_project(project_id)

    def delete_project(self, project_id: str) -> bool:
        with self._lock:
            conn = self._get_conn()
            cur = conn.execute("DELETE FROM projects WHERE project_id = ?", (project_id,))
            conn.commit()
            return cur.rowcount > 0

    # --- Investigations CRUD ---

    def save_investigation(
        self,
        result: dict[str, Any],
        project_id: str | None = None,
        base_rev: str | None = None,
        head_rev: str | None = None,
        status: str = "completed",
    ) -> dict[str, Any]:
        if not isinstance(result, dict):
            raise ValueError("Investigation result must be a dict")
        inv_id = str(result.get("investigation_id") or f"INV-{uuid.uuid4().hex[:12]}")
        report_sha256 = str(result.get("report_sha256") or "")
        prov = result.get("provenance") if isinstance(result.get("provenance"), dict) else {}
        hist = result.get("history_summary") if isinstance(result.get("history_summary"), dict) else {}
        eff_base = base_rev if base_rev is not None else hist.get("base_rev")
        eff_head = head_rev if head_rev is not None else hist.get("head_rev")

        resolved_pid = project_id
        if resolved_pid is None and isinstance(prov, dict) and prov.get("repo_root"):
            proj = self.get_project_by_path(str(prov["repo_root"]))
            if proj is not None:
                resolved_pid = proj["project_id"]

        created_at = _utc_now()
        result_json = self._scrub_json(result)

        with self._lock:
            conn = self._get_conn()
            conn.execute(
                """
                INSERT INTO investigations (
                    investigation_id, project_id, base_rev, head_rev, report_sha256, status, created_at, result_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(investigation_id) DO UPDATE SET
                    project_id = excluded.project_id,
                    base_rev = excluded.base_rev,
                    head_rev = excluded.head_rev,
                    report_sha256 = excluded.report_sha256,
                    status = excluded.status,
                    result_json = excluded.result_json
                """,
                (
                    inv_id,
                    resolved_pid,
                    eff_base,
                    eff_head,
                    report_sha256,
                    status,
                    created_at,
                    result_json,
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM investigations WHERE investigation_id = ?",
                (inv_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_investigation_summary(row)

    def list_investigations(
        self,
        project_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        capped = max(1, min(int(limit), 500))
        with self._lock:
            conn = self._get_conn()
            if project_id is not None:
                rows = conn.execute(
                    "SELECT * FROM investigations WHERE project_id = ? ORDER BY created_at DESC LIMIT ?",
                    (project_id, capped),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM investigations ORDER BY created_at DESC LIMIT ?",
                    (capped,),
                ).fetchall()
            return [self._row_to_investigation_summary(r) for r in rows]

    def get_investigation(self, investigation_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                "SELECT * FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            if row is None:
                return None
            summary = self._row_to_investigation_summary(row)
            summary["result"] = json.loads(row["result_json"] or "{}")
            return summary

    # --- Activities CRUD ---

    def record_activity(
        self,
        op_name: str,
        status: str,
        summary: str,
        project_id: str | None = None,
        details: dict[str, Any] | None = None,
        started_at: str | None = None,
        finished_at: str | None = None,
        activity_id: str | None = None,
    ) -> dict[str, Any]:
        aid = activity_id or f"ACT-{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        start_ts = started_at or now
        fin_ts = finished_at if finished_at is not None else (now if status in {"completed", "failed", "error"} else None)
        details_json = self._scrub_json(details or {})
        clean_summary = self._scrub_text(str(summary))

        with self._lock:
            conn = self._get_conn()
            conn.execute(
                """
                INSERT INTO activities (
                    activity_id, project_id, op_name, status, started_at, finished_at, summary, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (aid, project_id, op_name, status, start_ts, fin_ts, clean_summary, details_json),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM activities WHERE activity_id = ?", (aid,)).fetchone()
            assert row is not None
            return self._row_to_activity(row)

    def update_activity(
        self,
        activity_id: str,
        status: str,
        summary: str | None = None,
        details: dict[str, Any] | None = None,
        finished_at: str | None = None,
    ) -> dict[str, Any] | None:
        fin_ts = finished_at or _utc_now()
        with self._lock:
            conn = self._get_conn()
            existing = conn.execute(
                "SELECT * FROM activities WHERE activity_id = ?",
                (activity_id,),
            ).fetchone()
            if existing is None:
                return None
            new_summary = self._scrub_text(summary) if summary is not None else existing["summary"]
            new_details = self._scrub_json(details) if details is not None else existing["details_json"]
            conn.execute(
                """
                UPDATE activities
                SET status = ?, finished_at = ?, summary = ?, details_json = ?
                WHERE activity_id = ?
                """,
                (status, fin_ts, new_summary, new_details, activity_id),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM activities WHERE activity_id = ?", (activity_id,)).fetchone()
            return self._row_to_activity(row) if row is not None else None

    def list_activities(
        self,
        project_id: str | None = None,
        op_name: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        capped = max(1, min(int(limit), 500))
        clauses: list[str] = []
        params: list[Any] = []
        if project_id is not None:
            clauses.append("project_id = ?")
            params.append(project_id)
        if op_name is not None:
            clauses.append("op_name = ?")
            params.append(op_name)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(capped)
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                f"SELECT * FROM activities {where} ORDER BY started_at DESC, rowid DESC LIMIT ?",
                tuple(params),
            ).fetchall()
            return [self._row_to_activity(r) for r in rows]

    # --- Reports CRUD ---

    def save_report(
        self,
        format_name: str,
        file_path: str,
        sha256: str,
        investigation_id: str | None = None,
        project_id: str | None = None,
        report_id: str | None = None,
    ) -> dict[str, Any]:
        rid = report_id or f"RPT-{uuid.uuid4().hex[:12]}"
        created_at = _utc_now()
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                """
                INSERT INTO reports (
                    report_id, investigation_id, project_id, format, file_path, sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (rid, investigation_id, project_id, format_name, file_path, sha256, created_at),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM reports WHERE report_id = ?", (rid,)).fetchone()
            assert row is not None
            return self._row_to_report(row)

    def list_reports(
        self,
        project_id: str | None = None,
        investigation_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        capped = max(1, min(int(limit), 500))
        clauses: list[str] = []
        params: list[Any] = []
        if project_id is not None:
            clauses.append("project_id = ?")
            params.append(project_id)
        if investigation_id is not None:
            clauses.append("investigation_id = ?")
            params.append(investigation_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(capped)
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                f"SELECT * FROM reports {where} ORDER BY created_at DESC, rowid DESC LIMIT ?",
                tuple(params),
            ).fetchall()
            return [self._row_to_report(r) for r in rows]

    def get_report(self, report_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT * FROM reports WHERE report_id = ?", (report_id,)).fetchone()
            return self._row_to_report(row) if row is not None else None

    # --- Drift Snapshots CRUD ---

    def save_drift_snapshot(
        self,
        label: str,
        payload: dict[str, Any],
        project_id: str | None = None,
        snapshot_id: str | None = None,
    ) -> dict[str, Any]:
        sid = snapshot_id or f"DRF-{uuid.uuid4().hex[:12]}"
        created_at = _utc_now()
        payload_json = self._scrub_json(payload)
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                """
                INSERT INTO drift_snapshots (
                    snapshot_id, project_id, label, created_at, payload_json
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (sid, project_id, label, created_at, payload_json),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM drift_snapshots WHERE snapshot_id = ?", (sid,)).fetchone()
            assert row is not None
            return self._row_to_drift(row)

    def list_drift_snapshots(
        self,
        project_id: str | None = None,
        label: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        capped = max(1, min(int(limit), 500))
        clauses: list[str] = []
        params: list[Any] = []
        if project_id is not None:
            clauses.append("project_id = ?")
            params.append(project_id)
        if label is not None:
            clauses.append("label = ?")
            params.append(label)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(capped)
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                f"SELECT * FROM drift_snapshots {where} ORDER BY created_at DESC, rowid DESC LIMIT ?",
                tuple(params),
            ).fetchall()
            return [self._row_to_drift(r) for r in rows]

    # --- Settings CRUD ---

    def get_setting(self, key: str, default: Any = None) -> Any:
        _validate_text_arg(key, "setting key")
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT value_json FROM settings WHERE key = ?", (key,)).fetchone()
            if row is None:
                return default
            return json.loads(row["value_json"])

    def get_all_settings(self) -> dict[str, Any]:
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute("SELECT key, value_json FROM settings ORDER BY key ASC").fetchall()
            return {row["key"]: json.loads(row["value_json"]) for row in rows}

    def set_setting(self, key: str, value: Any) -> dict[str, Any]:
        _validate_text_arg(key, "setting key")
        now = _utc_now()
        value_json = self._scrub_json(value)
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                """
                INSERT INTO settings (key, value_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value_json = excluded.value_json,
                    updated_at = excluded.updated_at
                """,
                (key, value_json, now),
            )
            conn.commit()
            return {"key": key, "value": json.loads(value_json), "updated_at": now}

    def update_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(updates, dict):
            raise ValueError("Settings updates must be a dict")
        with self._lock:
            for k, v in updates.items():
                self.set_setting(str(k), v)
            return self.get_all_settings()

    # --- Overview ---

    def get_overview(self) -> dict[str, Any]:
        with self._lock:
            conn = self._get_conn()
            counts = {
                "projects_count": int(conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0]),
                "investigations_count": int(conn.execute("SELECT COUNT(*) FROM investigations").fetchone()[0]),
                "activities_count": int(conn.execute("SELECT COUNT(*) FROM activities").fetchone()[0]),
                "reports_count": int(conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]),
                "drift_snapshots_count": int(conn.execute("SELECT COUNT(*) FROM drift_snapshots").fetchone()[0]),
            }
            return {
                "counts": counts,
                "recent_projects": self.list_projects()[:5],
                "recent_investigations": self.list_investigations(limit=10),
                "recent_activities": self.list_activities(limit=15),
                "recent_reports": self.list_reports(limit=10),
            }
