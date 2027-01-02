"""Adversarial security verification tests for OsSandbox (Bubblewrap isolation)."""

from __future__ import annotations

import json
import os
import pathlib
import socket
import subprocess
import threading
import time

import pytest

from tracelens.sandbox import OsSandbox, SandboxUnavailableError
from tracelens.security import ResourceLimits


def _make_host_repo_and_secret(tmp_path: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    repo_dir = tmp_path / "host_orig_repo"
    repo_dir.mkdir()
    (repo_dir / "secret_repo_file.py").write_text("SECRET_TOKEN = 'original_repo_secret'\n", encoding="utf-8")

    host_target = tmp_path / "host_write_target.txt"
    host_target.write_text("INTACT_HOST_DATA", encoding="utf-8")

    cred_file = tmp_path / "host_credentials.txt"
    cred_file.write_text("AWS_SECRET=host_fd_secret_999", encoding="utf-8")
    return repo_dir, host_target, cred_file


@pytest.mark.smoke
def test_sandbox_hides_original_repo_blocks_symlink_escape_and_restricts_writes(tmp_path: pathlib.Path) -> None:
    """Confirm original repo is inaccessible and symlinks / traversals cannot modify host files."""
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host; fail-closed behavior tested separately")

    repo_dir, host_target, _ = _make_host_repo_and_secret(tmp_path)
    snap_dir = tmp_path / "snapshot_ro"
    snap_dir.mkdir()
    (snap_dir / "sample.py").write_text("VALUE = 42\n", encoding="utf-8")

    script = f"""
import json, os, pathlib

orig_readable = os.path.exists({str(repo_dir)!r})
snap_write_blocked = False
try:
    pathlib.Path('/sandbox/snap/evil.txt').write_text('pwn')
except OSError:
    snap_write_blocked = True

symlink_blocked = False
try:
    os.symlink({str(host_target)!r}, '/sandbox/work/host_link')
    pathlib.Path('/sandbox/work/host_link').write_text('OVERWRITTEN')
except OSError:
    symlink_blocked = True

traversal_blocked = False
try:
    pathlib.Path('/sandbox/work/../../../tmp/escape_probe').write_text('escape')
except OSError:
    traversal_blocked = True

proc_root_blocked = False
try:
    open('/proc/1/root' + {str(host_target)!r}, 'w').write('escape')
except OSError:
    proc_root_blocked = True

pathlib.Path('/sandbox/work/allowed.txt').write_text('ok')
print(json.dumps({{
    'orig_readable': orig_readable,
    'snap_write_blocked': snap_write_blocked,
    'symlink_blocked': symlink_blocked,
    'traversal_blocked': traversal_blocked,
    'proc_root_blocked': proc_root_blocked,
    'work_written': pathlib.Path('/sandbox/work/allowed.txt').exists(),
}}))
"""
    res = sb.run_python_script(script, snapshot_dir=str(snap_dir), timeout_s=5.0)
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout.strip())
    assert data["orig_readable"] is False
    assert data["snap_write_blocked"] is True
    assert data["symlink_blocked"] is True
    assert data["proc_root_blocked"] is True
    assert data["work_written"] is True
    assert host_target.read_text(encoding="utf-8") == "INTACT_HOST_DATA"


def test_sandbox_strips_env_and_inherited_file_descriptors(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Confirm worker cannot read host env credentials or inherited parent file descriptors."""
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    _, _, cred_file = _make_host_repo_and_secret(tmp_path)
    monkeypatch.setenv("TRACELENS_HOST_SECRET_TOKEN", "do_not_leak_env_secret")

    fd = os.open(str(cred_file), os.O_RDONLY)
    os.set_inheritable(fd, True)
    try:
        script = f"""
import json, os

fd_val = None
try:
    fd_val = os.read({fd}, 128).decode('utf-8', 'replace')
except OSError as exc:
    fd_val = f'ERR:{{exc.errno}}'

print(json.dumps({{
    'env_secret': os.environ.get('TRACELENS_HOST_SECRET_TOKEN'),
    'fd_val': fd_val,
    'env_keys': sorted(os.environ.keys()),
}}))
"""
        res = sb.run_python_script(script, timeout_s=5.0)
        assert res.returncode == 0, res.stderr
        data = json.loads(res.stdout.strip())
        assert data["env_secret"] is None
        assert "host_fd_secret_999" not in str(data["fd_val"])
    finally:
        os.close(fd)


def test_sandbox_blocks_network_independently_of_python_hooks() -> None:
    """Open real TCP listener on host loopback; verify raw sockets inside sandbox fail and server sees 0 hits."""
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    accepted_connections: list[tuple[str, int]] = []
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    server.settimeout(0.2)
    port = server.getsockname()[1]
    stop_flag = threading.Event()

    def _serve() -> None:
        while not stop_flag.is_set():
            try:
                conn, addr = server.accept()
                accepted_connections.append(addr)
                conn.close()
            except OSError:
                continue

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        # Pure Python socket inside unshared kernel net namespace (zero Python hooks needed).
        script = f"""
import json, socket
blocked = False
err = None
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.0)
    s.connect(('127.0.0.1', {port}))
except OSError as exc:
    blocked = True
    err = exc.strerror
print(json.dumps({{'blocked': blocked, 'err': err}}))
"""
        res = sb.run_python_script(script, timeout_s=5.0)
        assert res.returncode == 0, res.stderr
        data = json.loads(res.stdout.strip())
        assert data["blocked"] is True
        assert accepted_connections == []
    finally:
        stop_flag.set()
        t.join(timeout=2.0)
        server.close()


def test_sandbox_failure_never_falls_back_to_unisolated_execution(tmp_path: pathlib.Path) -> None:
    """Unavailable/broken bwrap must raise SandboxUnavailableError and NEVER execute unisolated code."""
    marker = tmp_path / "should_never_exist.txt"
    sb = OsSandbox(bwrap_path="/nonexistent/bwrap_missing_binary")
    assert sb.is_available() is False

    evil_script = f"import pathlib; pathlib.Path({str(marker)!r}).write_text('UNISOLATED')"
    with pytest.raises(SandboxUnavailableError):
        sb.run_python_script(evil_script, timeout_s=2.0)
    assert not marker.exists()


def test_sandbox_cleans_up_tempdirs_and_child_processes_on_crash_and_timeout(tmp_path: pathlib.Path) -> None:
    """Crash and timeout must clean up ephemeral work dirs and terminate all worker/child processes."""
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    # 1. Crash test (sys.exit(3) after writing a file into /sandbox/work and spawning a child sleep)
    crash_script = """
import pathlib, subprocess, sys
subprocess.Popen(['/usr/bin/python3', '-c', 'import time; time.sleep(30)', 'tracelens_orphan_probe_xyz987'])
pathlib.Path('/sandbox/work/crash.dat').write_text('temp')
sys.exit(3)
"""
    res_crash = sb.run_python_script(crash_script, timeout_s=5.0)
    assert res_crash.returncode == 3
    leftover_dirs = [p for p in tmp_path.iterdir() if p.name.startswith("tracelens_sb_")]
    assert leftover_dirs == []

    # 2. Timeout test: worker sleeps 30s with a child process; verify timeout occurs quickly and tempdir cleaned
    timeout_script = """
import subprocess, time
subprocess.Popen(['/usr/bin/python3', '-c', 'import time; time.sleep(30)', 'tracelens_orphan_probe_xyz987'])
time.sleep(30)
"""
    t0 = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        sb.run_python_script(timeout_script, timeout_s=0.4)
    elapsed = time.monotonic() - t0
    assert elapsed < 3.0
    leftover_after_to = [p for p in tmp_path.iterdir() if p.name.startswith("tracelens_sb_")]
    assert leftover_after_to == []

    ps = subprocess.run(["pgrep", "-f", "tracelens_orphan_probe_xyz987"], capture_output=True, text=True, check=False)
    assert ps.stdout.strip() == ""


def test_sandbox_extended_fd_udp_ipv6_hardlink_dotfiles_and_rlimit(tmp_path: pathlib.Path) -> None:
    """Verify pipe FDs, UDP/IPv6 sockets, hardlinks, dotfiles, /etc/shadow, and RLIMIT_AS."""
    sb = OsSandbox(limits=ResourceLimits(timeout_s=5.0, max_memory_mb=128))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    r_pipe, w_pipe = os.pipe()
    os.set_inheritable(r_pipe, True)
    os.set_inheritable(w_pipe, True)
    os.write(w_pipe, b"TOP_SECRET_PIPE_DATA")

    host_file = tmp_path / "host_hardlink_target.txt"
    host_file.write_text("CANNOT_LINK", encoding="utf-8")
    dot_ssh = os.path.expanduser("~/.ssh")

    udp_server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_server.bind(("127.0.0.1", 0))
    udp_server.settimeout(0.25)
    udp_port = udp_server.getsockname()[1]

    try:
        script = f"""
import json, os, socket

pipe_leaked = False
try:
    data = os.read({r_pipe}, 64)
    if b'TOP_SECRET_PIPE_DATA' in data:
        pipe_leaked = True
except OSError:
    pass

open_fds = [int(f) for f in os.listdir('/proc/self/fd') if f.isdigit()]

# Own net-namespace lo is isolated from host lo; sending to external UDP fails ENETUNREACH
# and sending to host udp_port never reaches host's UDP socket.
ext_udp_blocked = False
try:
    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    us.connect(('8.8.8.8', 53))
    us.send(b'hi')
except OSError:
    ext_udp_blocked = True

try:
    us_lo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    us_lo.sendto(b'HOST_MUST_NOT_SEE', ('127.0.0.1', {udp_port}))
except OSError:
    pass

v6_blocked = False
try:
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s6.settimeout(0.5)
    s6.connect(('::1', 9))
except OSError:
    v6_blocked = True

hardlink_blocked = False
try:
    os.link({str(host_file)!r}, '/sandbox/work/hl.txt')
except OSError:
    hardlink_blocked = True

shadow_readable = os.access('/etc/shadow', os.R_OK)
ssh_visible = os.path.exists({dot_ssh!r})

alloc_capped = False
try:
    _ = bytearray(512 * 1024 * 1024)
except MemoryError:
    alloc_capped = True

print(json.dumps({{
    'pipe_leaked': pipe_leaked,
    'max_fd_ok': len(open_fds) <= 12,
    'ext_udp_blocked': ext_udp_blocked,
    'v6_blocked': v6_blocked,
    'hardlink_blocked': hardlink_blocked,
    'shadow_readable': shadow_readable,
    'ssh_visible': ssh_visible,
    'alloc_capped': alloc_capped,
}}))
"""
        res = sb.run_python_script(script, timeout_s=5.0)
        assert res.returncode == 0, res.stderr
        data = json.loads(res.stdout.strip())
        assert data["pipe_leaked"] is False
        assert data["max_fd_ok"] is True
        assert data["ext_udp_blocked"] is True
        with pytest.raises(OSError):
            udp_server.recvfrom(128)
        assert data["v6_blocked"] is True
        assert data["hardlink_blocked"] is True
        assert data["shadow_readable"] is False
        assert data["ssh_visible"] is False
        assert data["alloc_capped"] is True
    finally:
        udp_server.close()
        os.close(r_pipe)
        os.close(w_pipe)
