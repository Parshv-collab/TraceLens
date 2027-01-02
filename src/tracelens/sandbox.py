"""Fail-closed OS-level sandbox driver for Tier 2 arbitrary code execution."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass

from tracelens.security import ResourceLimits, make_posix_rlimit_preexec

_SANDBOX_AVAIL_CACHE: dict[tuple[str, int, str], bool] = {}


class SandboxUnavailableError(RuntimeError):
    """Raised when no verified OS-level sandbox backend is available."""


@dataclass(frozen=True)
class SandboxResult:
    """Execution outcome from an OS-sandboxed Python worker."""

    returncode: int
    stdout: str
    stderr: str
    backend: str = "bwrap"


def _resolve_bwrap_binary(custom_path: str | None) -> str | None:
    if custom_path is not None:
        return custom_path if (os.path.isfile(custom_path) and os.access(custom_path, os.X_OK)) else None
    return shutil.which("bwrap")


def _resolve_python_binary() -> str:
    exe_real = os.path.realpath(sys.executable)
    if os.path.exists(exe_real):
        return exe_real
    return shutil.which("python3") or sys.executable


def _append_std_rootfs_args(cmd: list[str], py_real: str) -> None:
    if os.path.isdir("/usr"):
        cmd.extend(["--ro-bind", "/usr", "/usr"])
    for root_entry in ("/bin", "/lib", "/lib64", "/sbin"):
        if os.path.islink(root_entry):
            target = os.readlink(root_entry)
            cmd.extend(["--symlink", target, root_entry])
        elif os.path.isdir(root_entry):
            cmd.extend(["--ro-bind", root_entry, root_entry])
    for etc_path in ("/etc/ld.so.cache", "/etc/alternatives", "/etc/ssl"):
        if os.path.exists(etc_path):
            cmd.extend(["--ro-bind-try", etc_path, etc_path])
    py_prefix = os.path.realpath(sys.base_prefix)
    if py_prefix != "/usr" and os.path.isdir(py_prefix) and not py_prefix.startswith(("/home/", "/root/")):
        cmd.extend(["--ro-bind", py_prefix, py_prefix])
    if not py_real.startswith("/usr") and not py_real.startswith(py_prefix):
        py_parent = os.path.dirname(py_real)
        if os.path.isdir(py_parent) and not py_parent.startswith(("/home/", "/root/")):
            cmd.extend(["--ro-bind", py_parent, py_parent])


def _append_runtime_env_args(cmd: list[str], python_paths: list[str]) -> None:
    cmd.extend(
        [
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "HOME",
            "/sandbox/work",
            "--setenv",
            "TMPDIR",
            "/tmp",
            "--setenv",
            "PYTHONDONTWRITEBYTECODE",
            "1",
            "--setenv",
            "PYTHONNOUSERSITE",
            "1",
        ]
    )
    if python_paths:
        cmd.extend(["--setenv", "PYTHONPATH", os.pathsep.join(python_paths)])


def _kill_process_group(proc: subprocess.Popen[str]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.SubprocessError:
        pass


def _run_popen_with_timeout(cmd: list[str], lim: ResourceLimits) -> tuple[int, str, str]:
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        close_fds=True,
        start_new_session=True,
        preexec_fn=make_posix_rlimit_preexec(lim),
    )
    try:
        stdout, stderr = proc.communicate(timeout=lim.timeout_s)
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
        raise
    return proc.returncode, stdout, stderr


class OsSandbox:
    """Least-privilege Bubblewrap OS sandbox for running untrusted code safely."""

    def __init__(
        self,
        *,
        bwrap_path: str | None = None,
        work_parent: str | None = None,
        limits: ResourceLimits | None = None,
    ) -> None:
        self._custom_bwrap = bwrap_path
        self.work_parent = work_parent
        self.limits = limits or ResourceLimits(timeout_s=10.0, max_memory_mb=256)
        self._verified_available: bool | None = None

    def _get_bwrap(self) -> str | None:
        if os.name != "posix" or sys.platform != "linux":
            return None
        return _resolve_bwrap_binary(self._custom_bwrap)

    def _build_bwrap_cmd(
        self,
        *,
        bwrap: str,
        work_dir: str,
        snapshot_dir: str | None,
        site_packages: tuple[str, ...],
        script: str,
        script_args: tuple[str, ...],
    ) -> list[str]:
        py_real = _resolve_python_binary()
        cmd = [bwrap, "--unshare-all", "--new-session", "--die-with-parent"]
        _append_std_rootfs_args(cmd, py_real)
        cmd.extend(["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"])

        py_paths: list[str] = []
        if snapshot_dir is not None:
            snap_real = os.path.realpath(snapshot_dir)
            cmd.extend(["--ro-bind", snap_real, "/sandbox/snap"])
            py_paths.append("/sandbox/snap")
        for idx, sp in enumerate(site_packages):
            sp_real = os.path.realpath(sp)
            if os.path.isdir(sp_real):
                target = f"/sandbox/site_pkg_{idx}"
                cmd.extend(["--ro-bind", sp_real, target])
                py_paths.append(target)

        cmd.extend(["--bind", work_dir, "/sandbox/work", "--chdir", "/sandbox/work"])
        _append_runtime_env_args(cmd, py_paths)
        cmd.extend([py_real, "-I", "-B", "-c", script, *script_args])
        return cmd

    def _exec_bwrap(
        self,
        *,
        bwrap: str,
        script: str,
        script_args: tuple[str, ...] = (),
        snapshot_dir: str | None = None,
        site_packages: tuple[str, ...] = (),
        timeout_s: float | None = None,
    ) -> SandboxResult:
        eff_timeout = float(timeout_s if timeout_s is not None else self.limits.timeout_s)
        lim = ResourceLimits(
            timeout_s=eff_timeout,
            max_events=self.limits.max_events,
            max_memory_mb=self.limits.max_memory_mb,
            max_output_bytes=self.limits.max_output_bytes,
        )
        work_dir = tempfile.mkdtemp(prefix="tracelens_sb_", dir=self.work_parent)
        try:
            cmd = self._build_bwrap_cmd(
                bwrap=bwrap, work_dir=work_dir, snapshot_dir=snapshot_dir,
                site_packages=site_packages, script=script, script_args=script_args,
            )
            rc, stdout, stderr = _run_popen_with_timeout(cmd, lim)
            return SandboxResult(returncode=rc, stdout=stdout, stderr=stderr, backend="bwrap")
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)

    def is_available(self) -> bool:
        """Verify live bwrap execution with kernel namespace + mount isolation."""
        if self._verified_available is not None:
            return self._verified_available
        bwrap = self._get_bwrap()
        if bwrap is None:
            self._verified_available = False
            return False
        cache_key = (os.path.realpath(bwrap), os.getuid() if hasattr(os, "getuid") else -1, _resolve_python_binary())
        use_global_cache = (
            self._custom_bwrap is None
            and "_exec_bwrap" not in self.__dict__
            and type(self)._exec_bwrap is OsSandbox._exec_bwrap
        )
        if use_global_cache and cache_key in _SANDBOX_AVAIL_CACHE:
            self._verified_available = _SANDBOX_AVAIL_CACHE[cache_key]
            return self._verified_available
        probe = (
            "import os, pathlib, socket; "
            "assert not os.path.exists('/home'); "
            "assert os.environ.get('HOME') == '/sandbox/work'; "
            "ro_ok = False\n"
            "try:\n pathlib.Path('/usr/__tracelens_ro_probe').write_text('x')\nexcept OSError:\n ro_ok = True\n"
            "assert ro_ok; "
            "pathlib.Path('/sandbox/work/__tl_ok').write_text('1'); "
            "s = socket.socket(); s.settimeout(0.5); "
            "net_ok = False\n"
            "try:\n s.connect(('127.0.0.1', 9))\nexcept OSError:\n net_ok = True\n"
            "assert net_ok\nprint('OK')"
        )
        try:
            res = self._exec_bwrap(bwrap=bwrap, script=probe, timeout_s=3.0)
            self._verified_available = res.returncode == 0 and res.stdout.strip() == "OK"
        except (OSError, subprocess.SubprocessError):
            self._verified_available = False
        if use_global_cache:
            _SANDBOX_AVAIL_CACHE[cache_key] = self._verified_available
        return self._verified_available

    def run_python_script(
        self,
        script: str,
        *,
        script_args: tuple[str, ...] = (),
        snapshot_dir: str | None = None,
        site_packages: tuple[str, ...] = (),
        timeout_s: float | None = None,
    ) -> SandboxResult:
        """Execute `script` inside verified OS sandbox; fail closed if unavailable."""
        if not self.is_available():
            raise SandboxUnavailableError(
                "OS-level sandbox unavailable (bwrap/user namespaces required for Tier 2 execution)."
            )
        bwrap = self._get_bwrap()
        if bwrap is None:
            raise SandboxUnavailableError("OS-level sandbox binary disappeared.")
        return self._exec_bwrap(
            bwrap=bwrap,
            script=script,
            script_args=script_args,
            snapshot_dir=snapshot_dir,
            site_packages=site_packages,
            timeout_s=timeout_s,
        )
