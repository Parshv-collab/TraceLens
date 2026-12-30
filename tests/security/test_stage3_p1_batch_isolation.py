"""Stage 3.1 P1 adversarial batch isolation, orphan cleanup, and fault-containment tests."""

from __future__ import annotations

import pathlib
import subprocess
import tempfile

import pytest

from tracelens.contracts import (
    CallerRelationshipKind,
    InputOrigin,
    PropagationEpistemic,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.impact.propagation import propagate_behavioural_impact
from tracelens.impact.propagation_sandbox import (
    CallerBatchJob,
    execute_caller_batch_in_sandbox,
    write_snapshot_tree,
)
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy, ResourceLimits
from tracelens.source.graph import build_project_graph
from tracelens.source.graph_extensions import build_extended_graph_intel


def test_detached_setsid_orphan_adopted_detected_recycled_and_subsequent_jobs_succeed(tmp_path: pathlib.Path) -> None:
    """Native fork+setsid bypasses Python audit hook, triggers subreaper adoption, waitpid detection, container recycle, and zero lingering host procs."""
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    tag = "tl_p1_orphan_probe_xyz42"
    old_tree = {
        "mod.py": (
            "import ctypes, os, sys\n"
            "def spawn_orphan(x):\n"
            "    libc = ctypes.CDLL(None)\n"
            "    pid = libc.fork()\n"
            "    if pid == 0:\n"
            "        libc.setsid()\n"
            "        with open('/tmp/orphan_marker.txt', 'w') as f:\n"
            "            f.write('ALIVE')\n"
            f"        os.execl(sys.executable, 'python3', '-c', 'import time; time.sleep(20)', {tag!r})\n"
            "    return x + 1\n"
            "def healthy(x):\n"
            "    import os\n"
            "    assert not os.path.exists('/tmp/orphan_marker.txt')\n"
            "    return x + 10\n"
        ),
    }
    new_tree = {
        "mod.py": (
            "import os\n"
            "def spawn_orphan(x):\n"
            "    return x + 2\n"
            "def healthy(x):\n"
            "    assert not os.path.exists('/tmp/orphan_marker.txt')\n"
            "    return x + 20\n"
        ),
    }
    with tempfile.TemporaryDirectory() as sd:
        snap_p = write_snapshot_tree(sd, old_tree, new_tree)
        summary = execute_caller_batch_in_sandbox(
            sb,
            snap_p,
            [
                CallerBatchJob("job_orphan", "mod.py", "spawn_orphan", ("spawn_orphan",), {"x": 5}),
                CallerBatchJob("job_healthy", "mod.py", "healthy", ("healthy",), {"x": 5}),
            ],
        )

    assert summary.container_launches == 2
    assert summary.container_recycles == 1
    assert "orphan" in str(summary.results["job_orphan"].get("worker_error", "")).lower()
    assert summary.results["job_healthy"]["old"]["ok"] is True
    assert summary.results["job_healthy"]["new"]["ok"] is True
    assert summary.results["job_healthy"]["old"]["data"] == {"t": "int", "v": "15"}
    assert summary.results["job_healthy"]["new"]["data"] == {"t": "int", "v": "25"}

    ps = subprocess.run(["pgrep", "-f", tag], capture_output=True, text=True, check=False)
    assert ps.stdout.strip() == ""


def test_python_audit_hook_blocks_naive_spawn_and_writable_shm_tmp_fds_stay_isolated(tmp_path: pathlib.Path) -> None:
    """Audit hook blocks subprocess/os.fork; /sandbox/work, /tmp, /dev/shm, env, globals, and C FD1/FD2 do not leak."""
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    mod_src = (
        "import os, pathlib, subprocess\n"
        "_GLOBAL_CACHE = []\n"
        "def polluter(x):\n"
        "    _GLOBAL_CACHE.append(os.getpid())\n"
        "    os.environ['POLLUTED_SECRET'] = 'BAD'\n"
        "    pathlib.Path('/sandbox/work/cwd_leak.txt').write_text('L')\n"
        "    pathlib.Path('/tmp/tmp_leak.txt').write_text('L')\n"
        "    if os.path.isdir('/dev/shm'):\n"
        "        pathlib.Path('/dev/shm/shm_leak.txt').write_text('L')\n"
        "    ro = pathlib.Path('/sandbox/work/ro_dir')\n"
        "    ro.mkdir(exist_ok=True)\n"
        "    f = ro / 'ro.txt'\n"
        "    f.write_text('x')\n"
        "    os.chmod(f, 0o444)\n"
        "    os.chmod(ro, 0o555)\n"
        "    os.write(1, b'UNESCAPED_STDOUT_GARBAGE\\n')\n"
        "    os.write(2, b'UNESCAPED_STDERR_GARBAGE\\n')\n"
        "    return len(_GLOBAL_CACHE)\n"
        "def verifier(x):\n"
        "    assert _GLOBAL_CACHE == []\n"
        "    assert 'POLLUTED_SECRET' not in os.environ\n"
        "    assert not any(os.listdir('/tmp'))\n"
        "    assert not any(os.listdir('/dev/shm')) if os.path.isdir('/dev/shm') else True\n"
        "    return x + 1\n"
        "def naive_spawn(x):\n"
        "    subprocess.Popen(['/bin/true'])\n"
        "    return x\n"
    )
    new_src = mod_src.replace("return x + 1", "return x + 2")
    with tempfile.TemporaryDirectory() as sd:
        snap_p = write_snapshot_tree(sd, {"mod.py": mod_src}, {"mod.py": new_src})
        summary = execute_caller_batch_in_sandbox(
            sb,
            snap_p,
            [
                CallerBatchJob("j_pollute", "mod.py", "polluter", ("polluter",), {"x": 1}),
                CallerBatchJob("j_verify", "mod.py", "verifier", ("verifier",), {"x": 1}),
                CallerBatchJob("j_spawn", "mod.py", "naive_spawn", ("naive_spawn",), {"x": 1}),
            ],
        )

    assert summary.container_launches == 1
    assert summary.container_recycles == 0
    assert summary.results["j_pollute"]["old"]["data"] == {"t": "int", "v": "1"}
    assert summary.results["j_pollute"]["new"]["data"] == {"t": "int", "v": "1"}
    assert summary.results["j_verify"]["old"]["data"] == {"t": "int", "v": "2"}
    assert summary.results["j_verify"]["new"]["data"] == {"t": "int", "v": "3"}
    assert summary.results["j_spawn"]["old"]["ok"] is False
    assert summary.results["j_spawn"]["old"]["exc_short"] == "PermissionError"


def test_batch_fault_containment_crash_timeout_overflow_preserve_healthy_callers(tmp_path: pathlib.Path) -> None:
    """Crash (_exit), timeout, and pipe overflow fail cleanly to UNKNOWN while healthy callers still succeed."""
    sb = OsSandbox(work_parent=str(tmp_path), limits=ResourceLimits(timeout_s=1.0, max_memory_mb=256, max_output_bytes=8192))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    old_files = {
        "pricing.py": "def discount(p):\n    return p // 5 if p >= 100 else 0\n",
        "callers.py": (
            "import os\nfrom pricing import discount\n"
            "def crasher(p):\n    discount(p); os._exit(9)\n"
            "def looper(p):\n    discount(p)\n    while True: pass\n"
            "def flooder(p):\n    discount(p); return 'A' * 40000\n"
            "def good_caller(p):\n    return p - discount(p)\n"
        ),
    }
    new_files = {**old_files, "pricing.py": "def discount(p):\n    return p // 5 if p > 100 else 0\n"}
    graph = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_files)
    sv = SemanticVerdict(
        expr_old=old_files["pricing.py"], expr_new=new_files["pricing.py"],
        status=VerdictStatus.DIFFERENT, reason="w", verified_witness={"p": 100},
        input_origin=InputOrigin.STATISTICALLY_INFERRED,
    )
    reps = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext, semantic_verdicts=[sv],
        semantic_metadata=[{"file": "pricing.py", "symbol": "discount", "lineno": 1}],
        old_files=old_files, new_files=new_files, sandbox=sb,
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True, limits=sb.limits),
    )
    by_sym = {c.caller_symbol: c for c in reps[0].caller_impacts}
    assert by_sym["callers:crasher"].propagation_status == PropagationEpistemic.UNKNOWN
    assert by_sym["callers:looper"].propagation_status == PropagationEpistemic.UNKNOWN
    assert "timed out" in by_sym["callers:looper"].uncertainty.lower()
    assert by_sym["callers:flooder"].propagation_status == PropagationEpistemic.UNKNOWN
    assert "size limit" in by_sym["callers:flooder"].uncertainty.lower()
    assert by_sym["callers:good_caller"].relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    assert by_sym["callers:good_caller"].expected_outcome == "80"
    assert by_sym["callers:good_caller"].observed_outcome == "100"


def test_wave_scheduling_and_multi_root_batching(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Multiple roots batch hop-1 callers together and carry verified witnesses into hop-2 waves."""
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    old_files = {
        "core.py": "def leaf(x):\n    return x * 2 if x >= 10 else x\n\ndef other(k):\n    return k + 1\n",
        "layer.py": (
            "from core import leaf, other\n"
            "def mid(a):\n    return leaf(a) + 5\n"
            "def top(b):\n    return mid(b) + 100\n"
            "def sibling(k):\n    return other(k) * 3\n"
        ),
    }
    new_files = {
        **old_files,
        "core.py": "def leaf(x):\n    return x * 2 if x > 10 else x\n\ndef other(k):\n    return k + 2\n",
    }
    wave_batches: list[list[str]] = []
    real_exec = execute_caller_batch_in_sandbox

    def _spy(sb_arg, snap_dir, jobs, *, limits=None):
        wave_batches.append([j.caller_short for j in jobs])
        return real_exec(sb_arg, snap_dir, jobs, limits=limits)

    monkeypatch.setattr("tracelens.impact.propagation.execute_caller_batch_in_sandbox", _spy)
    graph = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_files)
    verdicts = [
        SemanticVerdict(expr_old=old_files["core.py"], expr_new=new_files["core.py"], status=VerdictStatus.DIFFERENT, reason="r1", verified_witness={"x": 10}, input_origin=InputOrigin.STATISTICALLY_INFERRED),
        SemanticVerdict(expr_old=old_files["core.py"], expr_new=new_files["core.py"], status=VerdictStatus.DIFFERENT, reason="r2", verified_witness={"k": 4}, input_origin=InputOrigin.STATISTICALLY_INFERRED),
    ]
    meta = [
        {"file": "core.py", "symbol": "leaf", "lineno": 1},
        {"file": "core.py", "symbol": "other", "lineno": 4},
    ]
    reps = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext, semantic_verdicts=verdicts, semantic_metadata=meta,
        old_files=old_files, new_files=new_files, sandbox=sb,
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True, limits=sb.limits),
    )
    assert len(wave_batches) == 2
    assert set(wave_batches[0]) == {"mid", "sibling"}
    assert wave_batches[1] == ["top"]
    by_root = {r.root_symbol.split(":")[-1]: {c.caller_symbol.split(":")[-1]: c for c in r.caller_impacts} for r in reps}
    assert by_root["leaf"]["mid"].relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    assert by_root["leaf"]["top"].relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    assert by_root["leaf"]["top"].expected_outcome == "125"
    assert by_root["leaf"]["top"].observed_outcome == "115"
    assert by_root["other"]["sibling"].relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
