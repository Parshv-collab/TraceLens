"""Subprocess-isolated per-test coverage mapping supporting unittest and pytest."""

from __future__ import annotations

import ast
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from functools import lru_cache
from typing import Any

from tracelens.security import RedactionPolicy, ResourceLimits, make_posix_rlimit_preexec, safe_resolve_under


def _detect_runner(root: str, tests_dir: str, runner: str) -> str:
    if runner in ("unittest", "pytest"):
        return runner
    tdir = os.path.join(root, tests_dir)
    if os.path.isfile(os.path.join(tdir, "conftest.py")) or os.path.isfile(
        os.path.join(tdir, "pytest.ini")
    ):
        return "pytest"
    pyproject = os.path.join(root, "pyproject.toml")
    if os.path.isfile(pyproject):
        try:
            if "[tool.pytest" in pathlib.Path(pyproject).read_text(encoding="utf-8", errors="replace"):
                return "pytest"
        except OSError:
            pass
    has_unittest = False
    has_test_func = False
    for dirpath, _, files in os.walk(tdir):
        for fn in files:
            if fn.endswith(".py") and (fn.startswith("test") or fn.endswith("_test.py")):
                try:
                    txt = pathlib.Path(dirpath, fn).read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if "import pytest" in txt or "from pytest" in txt:
                    return "pytest"
                if "import unittest" in txt or "from unittest" in txt or "TestCase" in txt:
                    has_unittest = True
                try:
                    tree = ast.parse(txt)
                    if any(
                        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                        and node.name.startswith("test_")
                        for node in tree.body
                    ):
                        has_test_func = True
                except SyntaxError:
                    if any(line.startswith(("def test_", "async def test_")) for line in txt.splitlines()):
                        has_test_func = True
    if has_test_func and not has_unittest:
        return "pytest"
    return "unittest"


def _collect_unittest(root: str, tests_dir: str, src: str, out_path: str) -> None:
    tdir = os.path.join(root, tests_dir)
    has_pkg = os.path.isfile(os.path.join(tdir, "__init__.py"))
    sys.path[:0] = [root] + ([os.path.join(root, src)] if src != "." else []) + ([] if has_pkg else [tdir])

    line_map: dict[tuple[str, int], set[str]] = {}
    imp: set[tuple[str, int]] = set()
    cur: list[str | None] = [None]
    rp = lru_cache(None)(os.path.realpath)
    lock = threading.Lock()

    def trace(frame: Any, event: str, arg: Any) -> Any:
        fn = frame.f_code.co_filename
        if fn.startswith("<") or not (afn := rp(fn)).startswith(root + os.sep):
            return None
        if event == "line":
            key = (os.path.normpath(os.path.relpath(afn, root)).replace(os.sep, "/"), frame.f_lineno)
            with lock:
                t = frame.f_code.co_flags & 1 and cur[0]
                if t:
                    line_map.setdefault(key, set()).add(t)
                else:
                    imp.add(key)
        return trace

    class CovResult(unittest.TestResult):
        def startTest(self, test: unittest.TestCase) -> None:
            cur[0] = None if "<" in test.id() else test.id()

        def stopTest(self, test: unittest.TestCase) -> None:
            cur[0] = None

    t0 = time.monotonic()
    sys.settrace(trace)
    threading.settrace(trace)
    try:
        suite = unittest.TestLoader().discover(tdir, top_level_dir=root if has_pkg else None)
        if suite.countTestCases() == 0:
            raise RuntimeError("No tests found.")
        res = suite.run(CovResult())
    finally:
        threading.settrace(None)
        sys.settrace(None)

    dur = time.monotonic() - t0
    if not res.wasSuccessful():
        errs = res.errors + res.failures
        msg = errs[0][1].strip().splitlines()[-1] if errs else "unexpected success"
        raise RuntimeError(f"Baseline test suite failed: {msg}")

    payload = {
        "runner": "unittest",
        "line_map": {f"{k[0]}::{k[1]}": sorted(v) for k, v in line_map.items()},
        "import_time": [list(k) for k in sorted(imp)],
        "duration": dur,
    }
    pathlib.Path(out_path).write_text(json.dumps(payload), encoding="utf-8")


def _collect_pytest(root: str, tests_dir: str, src: str, out_path: str) -> None:
    import pytest

    sys.path[:0] = [root] + ([os.path.join(root, src)] if src != "." else [])
    line_map: dict[tuple[str, int], set[str]] = {}
    imp: set[tuple[str, int]] = set()
    cur: list[str | None] = [None]
    rp = lru_cache(None)(os.path.realpath)
    lock = threading.Lock()

    def trace(frame: Any, event: str, arg: Any) -> Any:
        fn = frame.f_code.co_filename
        if fn.startswith("<") or not (afn := rp(fn)).startswith(root + os.sep):
            return None
        if event == "line":
            key = (os.path.normpath(os.path.relpath(afn, root)).replace(os.sep, "/"), frame.f_lineno)
            with lock:
                t = frame.f_code.co_flags & 1 and cur[0]
                if t:
                    line_map.setdefault(key, set()).add(t)
                else:
                    imp.add(key)
        return trace

    class CovPlugin:
        def pytest_runtest_logstart(self, nodeid: str, location: Any) -> None:
            cur[0] = nodeid

        def pytest_runtest_logfinish(self, nodeid: str, location: Any) -> None:
            cur[0] = None

    cache_dir = os.path.join(os.path.dirname(out_path), "pytest_cache")
    t0 = time.monotonic()
    sys.settrace(trace)
    threading.settrace(trace)
    try:
        rc = pytest.main(
            ["-q", "--no-header", "-o", f"cache_dir={cache_dir}", os.path.join(root, tests_dir)],
            plugins=[CovPlugin()],
        )
    finally:
        threading.settrace(None)
        sys.settrace(None)

    dur = time.monotonic() - t0
    if rc != 0:
        raise RuntimeError(f"Baseline pytest suite failed (exit {rc}).")

    payload = {
        "runner": "pytest",
        "line_map": {f"{k[0]}::{k[1]}": sorted(v) for k, v in line_map.items()},
        "import_time": [list(k) for k in sorted(imp)],
        "duration": dur,
    }
    pathlib.Path(out_path).write_text(json.dumps(payload), encoding="utf-8")


def _collect_in_child(root: str, tests_dir: str, src: str, out_path: str, runner: str) -> None:
    root_real = os.path.realpath(root)
    tdir = safe_resolve_under(root_real, tests_dir)
    safe_resolve_under(root_real, src)
    if not os.path.isdir(tdir):
        raise RuntimeError(f"Tests directory not found: {tests_dir}")
    if runner == "pytest":
        _collect_pytest(root_real, tests_dir, src, out_path)
    else:
        _collect_unittest(root_real, tests_dir, src, out_path)


def build_coverage_details(
    root: str,
    tests_dir: str = "tests",
    src: str = ".",
    limits: ResourceLimits | None = None,
    runner: str = "auto",
) -> dict[str, Any]:
    """Run baseline test suite in an isolated child subprocess and return structured coverage."""
    root_real = os.path.realpath(root)
    tdir = safe_resolve_under(root_real, tests_dir)
    safe_resolve_under(root_real, src)
    if not os.path.isdir(tdir):
        raise RuntimeError(f"Tests directory not found: {tests_dir}")

    chosen = _detect_runner(root_real, tests_dir, runner)
    lim = limits or ResourceLimits(timeout_s=60.0)
    policy = RedactionPolicy()
    src_root = str(pathlib.Path(__file__).resolve().parents[2])

    with tempfile.TemporaryDirectory(prefix="tl_cov_") as tmp:
        out_path = os.path.join(tmp, "cov.json")
        pp = os.pathsep.join(p for p in (src_root, os.environ.get("PYTHONPATH", "")) if p)
        env = policy.sanitize_env(overrides={"PYTHONPATH": pp, "PYTHONPYCACHEPREFIX": tmp})
        from tracelens._frozen import python_module_cmd
        cmd = python_module_cmd(
            "tracelens.mutation.coverage",
            root_real,
            tests_dir,
            src,
            out_path,
            chosen,
        )
        proc = subprocess.run(
            cmd,
            cwd=root_real,
            env=env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=lim.timeout_s,
            stdin=subprocess.DEVNULL,
            preexec_fn=make_posix_rlimit_preexec(lim),
            check=False,
        )
        if proc.returncode != 0 or not os.path.isfile(out_path):
            raw_err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
            last_line = raw_err.splitlines()[-1] if raw_err else f"exit {proc.returncode}"
            raise RuntimeError(policy.redact_text(last_line))
        data = json.loads(pathlib.Path(out_path).read_text(encoding="utf-8"))

    line_map: dict[tuple[str, int], list[str]] = {}
    for key_str, tests in data["line_map"].items():
        rel, ln_str = key_str.rsplit("::", 1)
        line_map[(rel, int(ln_str))] = tests
    imp = {(x[0], int(x[1])) for x in data["import_time"]}
    return {
        "runner": data.get("runner", chosen),
        "line_map": line_map,
        "import_time": imp,
        "duration": float(data["duration"]),
        "covered_lines_count": len(line_map),
    }


def build_coverage(
    root: str,
    tests_dir: str = "tests",
    src: str = ".",
    limits: ResourceLimits | None = None,
    runner: str = "auto",
) -> tuple[dict[tuple[str, int], list[str]], set[tuple[str, int]], float]:
    """Run baseline test suite in an isolated child subprocess and return coverage."""
    details = build_coverage_details(root, tests_dir=tests_dir, src=src, limits=limits, runner=runner)
    return details["line_map"], details["import_time"], details["duration"]


if __name__ == "__main__":
    try:
        _collect_in_child(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1)
