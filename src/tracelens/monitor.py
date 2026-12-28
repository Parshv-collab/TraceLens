"""Opt-in AST-only/read-only background monitor for registered TraceLens projects."""

from __future__ import annotations

import datetime
import hashlib
import math
import os
import pathlib
import threading
from typing import Any

from tracelens.drift.monitor import detect_behavioural_drift
from tracelens.impact.scorer import compute_predictive_impact
from tracelens.security import ExecutionPolicy, get_git_revision
from tracelens.source.discovery import discover_project, iter_project_python_files
from tracelens.storage import TraceLensStore


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _fingerprint_file(full_path: str) -> tuple[int, int, str] | None:
    try:
        st = os.stat(full_path)
        raw = pathlib.Path(full_path).read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        return (int(st.st_mtime_ns), int(st.st_size), digest)
    except OSError:
        return None


def _normalize_interval(interval_s: Any) -> float:
    if isinstance(interval_s, bool) or not isinstance(interval_s, (int, float)):
        raise ValueError(f"interval_s must be a finite positive number, got {interval_s!r}")
    val = float(interval_s)
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError(f"interval_s must be a finite positive number, got {interval_s!r}")
    return max(1.0, val)


class BackgroundMonitor:
    """AST-only, read-only background project monitor (stopped by default)."""

    def __init__(self, store: TraceLensStore, interval_s: float = 30.0) -> None:
        self._store = store
        self._interval_s = _normalize_interval(interval_s)
        self._policy = ExecutionPolicy(allow_execution=False)
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._poll_count = 0
        self._last_poll_at: str | None = None
        self._last_error: str | None = None
        self._watched_projects = 0
        # project_id -> {rel_path: (mtime_ns, size, sha256)}
        self._snapshots: dict[str, dict[str, tuple[int, int, str]]] = {}

    @property
    def interval_s(self) -> float:
        with self._lock:
            return self._interval_s

    def set_interval(self, interval_s: float) -> float:
        normalized = _normalize_interval(interval_s)
        with self._lock:
            self._interval_s = normalized
            return self._interval_s

    def status(self) -> dict[str, Any]:
        with self._lock:
            alive = self._thread is not None and self._thread.is_alive()
            return {
                "running": bool(self._running and alive),
                "interval_s": self._interval_s,
                "poll_count": self._poll_count,
                "last_poll_at": self._last_poll_at,
                "last_error": self._last_error,
                "watched_projects": self._watched_projects,
                "allow_execution": self._policy.allow_execution,
            }

    def start(self) -> dict[str, Any]:
        with self._lock:
            if self._running and self._thread is not None and self._thread.is_alive():
                return self.status()
            self._stop_event.clear()
            self._running = True
            self._thread = threading.Thread(
                target=self._run_loop,
                name="tracelens-background-monitor",
                daemon=True,
            )
            self._thread.start()
            return self.status()

    def stop(self, timeout: float = 0.45) -> dict[str, Any]:
        with self._lock:
            self._running = False
            self._stop_event.set()
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(0.05, min(float(timeout), 0.49)))
        with self._lock:
            if self._thread is not None and not self._thread.is_alive():
                self._thread = None
            return self.status()

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.poll_once()
            except Exception as exc:  # pragma: no cover - defensive loop isolation
                with self._lock:
                    self._last_error = str(exc)
            with self._lock:
                wait_s = self._interval_s
            if self._stop_event.wait(wait_s):
                break

    def _scan_project(self, project: dict[str, Any]) -> dict[str, tuple[int, int, str]]:
        repo_path = str(project["repo_path"])
        pid = str(project["project_id"])
        with self._lock:
            prev = dict(self._snapshots.get(pid, {}))

        _, py_files = iter_project_python_files(repo_path)
        current: dict[str, tuple[int, int, str]] = {}
        for rel_path, full_path in py_files:
            try:
                st = os.stat(full_path)
            except OSError:
                continue
            mtime_ns = int(st.st_mtime_ns)
            size = int(st.st_size)
            prior = prev.get(rel_path)
            if prior is not None and prior[0] == mtime_ns and prior[1] == size:
                current[rel_path] = prior
            else:
                fp = _fingerprint_file(full_path)
                if fp is not None:
                    current[rel_path] = fp
        return current

    def _assess_changes_ast_only(
        self,
        project: dict[str, Any],
        added: list[str],
        modified: list[str],
        removed: list[str],
    ) -> dict[str, Any]:
        """Run strictly AST-only / read-only diagnostics on changed project files."""
        assert not self._policy.allow_execution
        repo_path = str(project["repo_path"])
        src_dir = str(project.get("src_dir") or ".")
        details: dict[str, Any] = {
            "added": added,
            "modified": modified,
            "removed": removed,
            "allow_execution": False,
        }

        try:
            cs = discover_project(repo_path)
            syntax_errors = [
                {"file": f.rel_path, "error": f.syntax_error}
                for f in cs.files
                if f.syntax_error
            ]
            details["fingerprint"] = cs.fingerprint
            details["syntax_errors"] = syntax_errors
        except Exception as exc:
            details["discovery_error"] = str(exc)

        if get_git_revision(repo_path) is not None:
            try:
                imp = compute_predictive_impact(
                    repo_path,
                    base_rev="HEAD",
                    head_rev="HEAD",
                    src=src_dir,
                )
                top_symbols = [
                    {
                        "symbol": s.symbol,
                        "file": s.file,
                        "score": s.score,
                        "risk_tier": s.risk_tier,
                    }
                    for s in imp.symbol_scores[:5]
                ]
                details["predictive_impact"] = {
                    "symbol_count": len(imp.symbol_scores),
                    "top_symbols": top_symbols,
                }
            except Exception as exc:
                details["impact_error"] = str(exc)

        baseline_file = os.path.join(repo_path, ".tracelens", "baselines", "default.json")
        if os.path.isfile(baseline_file):
            try:
                drift = detect_behavioural_drift(repo_path, baseline_label="default")
                details["drift"] = {
                    "regression_probability": drift.regression_probability,
                    "alerts_count": len(drift.alerts),
                    "runs_compared": drift.runs_compared,
                }
            except Exception as exc:
                details["drift_error"] = str(exc)

        return details

    def poll_once(self) -> list[dict[str, Any]]:
        """Execute a single AST-only/read-only scan across registered projects."""
        projects = self._store.list_projects()
        events: list[dict[str, Any]] = []
        active_ids: set[str] = set()
        watched = 0
        last_err: str | None = None

        for proj in projects:
            pid = str(proj["project_id"])
            repo_path = str(proj["repo_path"])
            active_ids.add(pid)
            if not os.path.isdir(repo_path):
                continue
            watched += 1
            try:
                current = self._scan_project(proj)
            except Exception as exc:
                last_err = str(exc)
                continue

            with self._lock:
                previous = self._snapshots.get(pid)
                self._snapshots[pid] = current

            if previous is None:
                continue

            added = sorted(p for p in current if p not in previous)
            removed = sorted(p for p in previous if p not in current)
            modified = sorted(
                p for p in current if p in previous and current[p][2] != previous[p][2]
            )
            if not (added or modified or removed):
                continue

            details = self._assess_changes_ast_only(proj, added, modified, removed)
            summary = (
                f"AST change scan for {proj['name']}: "
                f"+{len(added)} ~{len(modified)} -{len(removed)} .py file(s)"
            )
            act = self._store.record_activity(
                op_name="monitor.change_detected",
                status="completed",
                summary=summary,
                project_id=pid,
                details=details,
            )
            events.append(act)

        with self._lock:
            stale = [pid for pid in self._snapshots if pid not in active_ids]
            for pid in stale:
                del self._snapshots[pid]
            self._poll_count += 1
            self._last_poll_at = _utc_now()
            self._watched_projects = watched
            if last_err is not None:
                self._last_error = last_err

        return events
