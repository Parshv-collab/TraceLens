"""Reusable pre-forked POSIX test-runner supervisor for fast isolated mutant execution."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import threading
from typing import Any

from tracelens._frozen import is_frozen
from tracelens.security import ResourceLimits

_ORIG_SUBPROCESS_RUN = subprocess.run

_SUPERVISOR_CODE = r"""
import base64, json, os, selectors, signal, sys, time

runner = sys.argv[1]
if runner == "pytest":
    import pytest
else:
    import unittest

try:
    import resource
except ImportError:
    resource = None

def _apply_rlimits(timeout_s, max_memory_mb):
    if resource is None:
        return
    if max_memory_mb is not None and max_memory_mb > 0:
        mem_bytes = int(max_memory_mb) * 1024 * 1024
        try:
            _soft, hard = resource.getrlimit(resource.RLIMIT_AS)
            new_hard = mem_bytes if hard == resource.RLIM_INFINITY else min(hard, mem_bytes)
            resource.setrlimit(resource.RLIMIT_AS, (min(mem_bytes, new_hard), new_hard))
        except (ValueError, OSError):
            pass
    if timeout_s > 0:
        cpu_s = max(1, int(timeout_s) + 1)
        try:
            _soft, hard = resource.getrlimit(resource.RLIMIT_CPU)
            new_hard = cpu_s if hard == resource.RLIM_INFINITY else min(hard, cpu_s)
            resource.setrlimit(resource.RLIMIT_CPU, (min(cpu_s, new_hard), new_hard))
        except (ValueError, OSError):
            pass

for raw_line in sys.stdin:
    if not raw_line.strip():
        continue
    req = json.loads(raw_line)
    args = list(req["args"])
    timeout_s = float(req["timeout_s"])
    max_memory_mb = req.get("max_memory_mb")

    sys.stdout.flush()
    sys.stderr.flush()
    out_r, out_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()
        except OSError:
            pass
        os.close(out_r)
        try:
            devnull_fd = os.open(os.devnull, os.O_RDONLY)
            os.dup2(devnull_fd, 0)
            if devnull_fd > 2:
                os.close(devnull_fd)
        except OSError:
            pass
        os.dup2(out_w, 1)
        os.dup2(out_w, 2)
        if out_w > 2:
            os.close(out_w)
        _apply_rlimits(timeout_s, max_memory_mb)
        rc = 1
        try:
            if runner == "pytest":
                rc = int(pytest.main(args))
            else:
                unittest.main(module=None, argv=["unittest", *args])
                rc = 0
        except SystemExit as exc:
            code = exc.code
            rc = code if isinstance(code, int) else (1 if code else 0)
        except BaseException as exc:
            try:
                sys.stderr.write(f"INTERNALERROR> {type(exc).__name__}: {exc}\n")
            except BaseException:
                pass
            rc = 3
        finally:
            try:
                sys.stdout.flush()
                sys.stderr.flush()
            except BaseException:
                pass
            os._exit(rc)

    os.close(out_w)
    os.set_blocking(out_r, False)
    sel = selectors.DefaultSelector()
    sel.register(out_r, selectors.EVENT_READ)
    chunks = []
    timed_out = False
    deadline = time.monotonic() + timeout_s
    try:
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                timed_out = True
                break
            events = sel.select(timeout=rem)
            if not events:
                timed_out = True
                break
            try:
                data = os.read(out_r, 65536)
            except BlockingIOError:
                continue
            if not data:
                break
            chunks.append(data)
    finally:
        sel.close()
        os.close(out_r)

    if timed_out:
        try:
            os.killpg(pid, signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            os.waitpid(pid, 0)
        except OSError:
            pass
        sys.stdout.write(json.dumps({"timed_out": True}) + "\n")
        sys.stdout.flush()
        continue

    _, status = os.waitpid(pid, 0)
    if os.WIFEXITED(status):
        rc = os.WEXITSTATUS(status)
    elif os.WIFSIGNALED(status):
        rc = -os.WTERMSIG(status)
    else:
        rc = 1
    out_b64 = base64.b64encode(b"".join(chunks)).decode("ascii")
    sys.stdout.write(json.dumps({"timed_out": False, "rc": rc, "out_b64": out_b64}) + "\n")
    sys.stdout.flush()
"""


def can_use_forked_executor() -> bool:
    """Return True when safe pre-forked POSIX worker execution is available and unpatched."""
    return (
        os.name == "posix"
        and hasattr(os, "fork")
        and not is_frozen()
        and subprocess.run is _ORIG_SUBPROCESS_RUN
    )


class ForkedTestRunner:
    """Long-lived worker supervisor that forks sterile child processes after framework import."""

    def __init__(self, runner: str, cwd: str, env: dict[str, str], limits: ResourceLimits) -> None:
        if runner not in ("pytest", "unittest"):
            raise ValueError(f"Unsupported runner for ForkedTestRunner: {runner!r}")
        self.runner = runner
        self.cwd = cwd
        self.env = dict(env)
        self.limits = limits
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None

    def _ensure_started(self) -> subprocess.Popen[str]:
        if self._proc is None or self._proc.poll() is not None:
            cmd = [sys.executable, "-B", "-c", _SUPERVISOR_CODE, self.runner]
            self._proc = subprocess.Popen(
                cmd,
                cwd=self.cwd,
                env=self.env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )
        return self._proc

    def run(self, args: list[str], *, timeout_s: float) -> tuple[int, bytes] | None:
        """Execute ``args`` inside a forked child; returns ``(returncode, out_bytes)`` or ``None`` if unavailable."""
        with self._lock:
            try:
                proc = self._ensure_started()
                assert proc.stdin is not None and proc.stdout is not None
                req: dict[str, Any] = {
                    "args": args,
                    "timeout_s": timeout_s,
                    "max_memory_mb": self.limits.max_memory_mb,
                }
                proc.stdin.write(json.dumps(req) + "\n")
                proc.stdin.flush()
                resp_line = proc.stdout.readline()
                if not resp_line:
                    self._terminate_locked()
                    return None
                resp = json.loads(resp_line)
            except (OSError, ValueError, json.JSONDecodeError):
                self._terminate_locked()
                return None

        if resp.get("timed_out"):
            raise subprocess.TimeoutExpired(cmd=[self.runner, *args], timeout=timeout_s)
        return int(resp["rc"]), base64.b64decode(resp["out_b64"])

    def _terminate_locked(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except OSError:
            pass
        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except OSError:
            pass
        try:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=1.0)
        except (OSError, subprocess.TimeoutExpired):
            try:
                proc.kill()
                proc.wait(timeout=1.0)
            except (OSError, subprocess.TimeoutExpired):
                pass

    def close(self) -> None:
        with self._lock:
            self._terminate_locked()

    def __enter__(self) -> ForkedTestRunner:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()
