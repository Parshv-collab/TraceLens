"""Flaky-test detection, multi-run execution, and AST nondeterminism scanner (C3)."""

from __future__ import annotations

import ast
import json
import math
import os
import pathlib
import re
import statistics
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from typing import Any

from tracelens.contracts import FlakinessReport, FlakyTestFinding
from tracelens.mutation.coverage import _detect_runner
from tracelens.security import (
    ExecutionPolicy,
    RedactionPolicy,
    ResourceLimits,
    make_posix_rlimit_preexec,
    safe_resolve_under,
)
from tracelens.source.discovery import ROOT_SKIP, SKIP_DIRS

_VALID_RUNNERS = frozenset({"auto", "pytest", "unittest"})
_SHELL_METACHARS = frozenset(";|&$`><\\*?{}!~#()'\"")

_RANDOM_ATTRS = frozenset(
    {
        "random",
        "randint",
        "randrange",
        "choice",
        "choices",
        "shuffle",
        "sample",
        "uniform",
        "gauss",
        "normalvariate",
        "expovariate",
        "triangular",
        "betavariate",
        "gammavariate",
        "paretovariate",
        "weibullvariate",
        "vonmisesvariate",
        "lognormvariate",
        "getrandbits",
        "randbytes",
        "Random",
        "SystemRandom",
    }
)

_SECRETS_ATTRS = frozenset(
    {
        "choice",
        "randbelow",
        "randbits",
        "token_bytes",
        "token_hex",
        "token_urlsafe",
        "compare_digest",
    }
)

_CLOCK_CALLS = frozenset(
    {
        "datetime.datetime.now",
        "datetime.datetime.utcnow",
        "datetime.datetime.today",
        "datetime.date.today",
        "time.time",
        "time.time_ns",
        "time.monotonic",
        "time.monotonic_ns",
        "time.perf_counter",
        "time.perf_counter_ns",
    }
)

_CONCURRENCY_CALLS = frozenset(
    {
        "asyncio.create_task",
        "asyncio.gather",
        "asyncio.ensure_future",
        "asyncio.wait",
        "asyncio.wait_for",
        "concurrent.futures.ThreadPoolExecutor",
        "concurrent.futures.ProcessPoolExecutor",
    }
)

_FS_LISTING_ATTRS = frozenset({"glob", "rglob", "iterdir"})
_FS_LISTING_CALLS = frozenset({"os.listdir", "glob.glob", "glob.iglob"})

_TEMPFILE_DIR_POSITIONAL = {
    "tempfile.mkstemp": 2,
    "tempfile.mkdtemp": 2,
}
_TEMPFILE_FUNCS = frozenset(
    {
        "tempfile.NamedTemporaryFile",
        "tempfile.TemporaryFile",
        "tempfile.SpooledTemporaryFile",
        "tempfile.TemporaryDirectory",
        "tempfile.mkstemp",
        "tempfile.mkdtemp",
    }
)

_UNITTEST_RUNNER_CODE = r"""
import fnmatch
import json
import math
import os
import sys
import time
import unittest


class _JsonTestResult(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.records = []
        self._starts = {}
        self._recorded = set()
        self._subtest_failed = {}

    def startTest(self, test):
        super().startTest(test)
        self._starts[id(test)] = time.perf_counter()

    def _elapsed_ms(self, test):
        t0 = self._starts.pop(id(test), None)
        if t0 is None:
            return 0.0
        return round((time.perf_counter() - t0) * 1000.0, 3)

    def addSuccess(self, test):
        super().addSuccess(test)
        self._recorded.add(id(test))
        self.records.append({
            "nodeid": test.id(),
            "status": "pass",
            "duration_ms": self._elapsed_ms(test),
            "detail": "",
        })

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._recorded.add(id(test))
        self.records.append({
            "nodeid": test.id(),
            "status": "fail",
            "duration_ms": self._elapsed_ms(test),
            "detail": self._exc_info_to_string(err, test),
        })

    def addError(self, test, err):
        super().addError(test, err)
        self._recorded.add(id(test))
        self.records.append({
            "nodeid": test.id(),
            "status": "fail",
            "duration_ms": self._elapsed_ms(test),
            "detail": self._exc_info_to_string(err, test),
        })

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self._recorded.add(id(test))
        self.records.append({
            "nodeid": test.id(),
            "status": "skip",
            "duration_ms": self._elapsed_ms(test),
            "detail": str(reason or ""),
        })

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self._recorded.add(id(test))
        self.records.append({
            "nodeid": test.id(),
            "status": "pass",
            "duration_ms": self._elapsed_ms(test),
            "detail": "",
        })

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self._recorded.add(id(test))
        self.records.append({
            "nodeid": test.id(),
            "status": "fail",
            "duration_ms": self._elapsed_ms(test),
            "detail": "unexpected success",
        })

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None:
            self._subtest_failed[id(test)] = self._exc_info_to_string(err, subtest)

    def stopTest(self, test):
        tid = id(test)
        if tid not in self._recorded:
            detail = self._subtest_failed.pop(tid, "")
            status = "fail" if detail else "pass"
            self.records.append({
                "nodeid": test.id(),
                "status": status,
                "duration_ms": self._elapsed_ms(test),
                "detail": detail,
            })
        else:
            self._subtest_failed.pop(tid, None)
        super().stopTest(test)


def _main():
    root_dir, tests_dir, out_path, test_filter = sys.argv[1:5]
    has_pkg = os.path.isfile(os.path.join(tests_dir, "__init__.py"))
    extra = [root_dir]
    src_dir = os.path.join(root_dir, "src")
    if os.path.isdir(src_dir):
        extra.append(src_dir)
    if not has_pkg:
        extra.append(tests_dir)
    sys.path[:0] = extra

    loader = unittest.TestLoader()
    if test_filter:
        parts = [p.strip() for p in test_filter.split(" or ") if p.strip()]
        patterns = [f"*{p}*" if "*" not in p else p for p in (parts or [test_filter])]
        if hasattr(loader, "testNamePatterns"):
            loader.testNamePatterns = patterns

    top_level = root_dir if has_pkg else tests_dir
    suite = loader.discover(tests_dir, top_level_dir=top_level)
    result = _JsonTestResult()
    suite.run(result)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(result.records, fh)


if __name__ == "__main__":
    _main()
"""


def _validate_test_filter(test_filter: str | None) -> str | None:
    if test_filter is None:
        return None
    if not isinstance(test_filter, str):
        raise ValueError("test_filter must be a string or None")
    if not test_filter.strip():
        raise ValueError("test_filter must not be empty")
    if "\x00" in test_filter:
        raise ValueError("test_filter contains NUL byte")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in test_filter):
        raise ValueError("test_filter contains control characters")
    if test_filter.lstrip().startswith("-"):
        raise ValueError("test_filter must not start with '-'")
    if any(ch in _SHELL_METACHARS for ch in test_filter):
        raise ValueError(f"test_filter contains disallowed shell metacharacter: {test_filter!r}")
    return test_filter


def _iter_python_files_under(root_real: str, target_abs: str) -> list[tuple[str, str]]:
    """Return sorted [(rel_path_from_root, full_path), ...] strictly under root_real."""
    if not os.path.exists(target_abs):
        return []
    if os.path.isfile(target_abs):
        if target_abs.endswith(".py"):
            try:
                safe_resolve_under(root_real, target_abs)
            except ValueError:
                return []
            rel = os.path.relpath(target_abs, root_real).replace(os.sep, "/")
            return [(rel, target_abs)]
        return []

    collected: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(target_abs, followlinks=False):
        dirnames[:] = sorted(
            n
            for n in dirnames
            if n not in SKIP_DIRS
            and n not in ROOT_SKIP
            and not n.startswith(".")
            and not os.path.islink(os.path.join(dirpath, n))
            and not pathlib.Path(dirpath, n, "pyvenv.cfg").exists()
        )
        for filename in sorted(name for name in filenames if name.endswith(".py")):
            full_path = os.path.join(dirpath, filename)
            try:
                real_target = safe_resolve_under(root_real, full_path)
            except ValueError:
                continue
            if not os.path.isfile(real_target):
                continue
            rel_path = os.path.relpath(real_target, root_real).replace(os.sep, "/")
            collected.append((rel_path, real_target))
    collected.sort(key=lambda item: item[0])
    return collected


def _resolve_dotted(
    node: ast.AST,
    module_aliases: dict[str, str],
    symbol_aliases: dict[str, str],
) -> str | None:
    if isinstance(node, ast.Name):
        if node.id in symbol_aliases:
            return symbol_aliases[node.id]
        if node.id in module_aliases:
            return module_aliases[node.id]
        return node.id
    if isinstance(node, ast.Attribute):
        base = _resolve_dotted(node.value, module_aliases, symbol_aliases)
        if base:
            return f"{base}.{node.attr}"
    return None


def _is_set_expr(node: ast.AST, set_vars: set[str]) -> bool:
    if isinstance(node, (ast.Set, ast.SetComp)):
        return True
    if isinstance(node, ast.Name):
        return node.id in set_vars
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        return node.func.id in ("set", "frozenset")
    return False


def _is_dict_expr(node: ast.AST, dict_vars: set[str]) -> bool:
    if isinstance(node, (ast.Dict, ast.DictComp)):
        return True
    if isinstance(node, ast.Name):
        return node.id in dict_vars
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        return node.func.id == "dict"
    return False


def _is_dict_view_call(node: ast.AST, dict_vars: set[str]) -> bool:
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr in ("keys", "values", "items") and not node.args:
            if isinstance(node.func.value, ast.Name) and node.func.value.id in dict_vars:
                return True
            if isinstance(node.func.value, (ast.Dict, ast.DictComp)):
                return True
            return node.func.attr in ("keys", "items")
    return False


def _is_fs_listing_call(
    node: ast.AST,
    module_aliases: dict[str, str],
    symbol_aliases: dict[str, str],
) -> bool:
    if not isinstance(node, ast.Call):
        return False
    resolved = _resolve_dotted(node.func, module_aliases, symbol_aliases)
    if resolved in _FS_LISTING_CALLS:
        return True
    if isinstance(node.func, ast.Attribute) and node.func.attr in _FS_LISTING_ATTRS:
        return True
    return False


class _NondeterminismScanner(ast.NodeVisitor):
    """AST visitor detecting five categories of nondeterminism hazards."""

    def __init__(self, rel_path: str) -> None:
        self.rel_path = rel_path
        self.module_aliases: dict[str, str] = {}
        self.symbol_aliases: dict[str, str] = {}
        self._scope_stack: list[str] = []
        self._set_vars_stack: list[set[str]] = [set()]
        self._dict_vars_stack: list[set[str]] = [set()]
        self._unordered_fs_vars_stack: list[set[str]] = [set()]
        self._sorted_arg_ids: set[int] = set()
        self._len_or_set_arg_ids: set[int] = set()
        self._suppress_environ_ids: set[int] = set()
        self._concurrency_imports: list[tuple[int, str]] = []
        self._concurrency_seen_in_file = False
        self.hints: list[dict[str, Any]] = []
        self._seen_keys: set[tuple[int, str, str]] = set()

    @property
    def _current_symbol(self) -> str | None:
        return ".".join(self._scope_stack) if self._scope_stack else None

    @property
    def _set_vars(self) -> set[str]:
        return self._set_vars_stack[-1]

    @property
    def _dict_vars(self) -> set[str]:
        return self._dict_vars_stack[-1]

    @property
    def _unordered_fs_vars(self) -> set[str]:
        return self._unordered_fs_vars_stack[-1]

    def _emit(self, node: ast.AST, category: str, detail: str) -> None:
        lineno = getattr(node, "lineno", 1) or 1
        key = (lineno, category, detail)
        if key in self._seen_keys:
            return
        self._seen_keys.add(key)
        try:
            snippet = " ".join(ast.unparse(node).split())[:100]
        except Exception:
            snippet = ""
        self.hints.append(
            {
                "file": self.rel_path,
                "lineno": int(lineno),
                "symbol": self._current_symbol,
                "category": category,
                "detail": detail,
                "snippet": snippet,
            }
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            mod_name = alias.name
            as_name = alias.asname or mod_name.split(".")[0]
            if alias.asname:
                self.module_aliases[alias.asname] = mod_name
            else:
                self.module_aliases[as_name] = mod_name.split(".")[0]
            top = mod_name.split(".")[0]
            if top in ("threading", "multiprocessing"):
                self._concurrency_imports.append((node.lineno, mod_name))

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                continue
            as_name = alias.asname or alias.name
            full = f"{mod}.{alias.name}" if mod else alias.name
            self.symbol_aliases[as_name] = full
            top = mod.split(".")[0] if mod else ""
            if top in ("threading", "multiprocessing"):
                self._concurrency_imports.append((node.lineno, full))

    def _visit_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._scope_stack.append(node.name)
        self._set_vars_stack.append(set(self._set_vars))
        self._dict_vars_stack.append(set(self._dict_vars))
        self._unordered_fs_vars_stack.append(set(self._unordered_fs_vars))
        self.generic_visit(node)
        self._unordered_fs_vars_stack.pop()
        self._dict_vars_stack.pop()
        self._set_vars_stack.pop()
        self._scope_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_func(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._scope_stack.append(node.name)
        self.generic_visit(node)
        self._scope_stack.pop()

    def _track_assignment(self, targets: list[ast.expr], value: ast.AST | None) -> None:
        if value is None:
            return
        names = [t.id for t in targets if isinstance(t, ast.Name)]
        if not names:
            return
        is_set = _is_set_expr(value, self._set_vars)
        is_dict = _is_dict_expr(value, self._dict_vars)
        is_fs = (
            _is_fs_listing_call(value, self.module_aliases, self.symbol_aliases)
            or (isinstance(value, ast.Name) and value.id in self._unordered_fs_vars)
        )
        for name in names:
            if is_set:
                self._set_vars.add(name)
                self._dict_vars.discard(name)
                self._unordered_fs_vars.discard(name)
            elif is_dict:
                self._dict_vars.add(name)
                self._set_vars.discard(name)
                self._unordered_fs_vars.discard(name)
            elif is_fs:
                self._unordered_fs_vars.add(name)
                self._set_vars.discard(name)
                self._dict_vars.discard(name)
            else:
                self._set_vars.discard(name)
                self._dict_vars.discard(name)
                self._unordered_fs_vars.discard(name)

    def visit_Assign(self, node: ast.Assign) -> None:
        self._track_assignment(node.targets, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._track_assignment([node.target], node.value)
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        if id(node.iter) not in self._sorted_arg_ids:
            if _is_set_expr(node.iter, self._set_vars):
                self._emit(
                    node.iter,
                    "ordering_nondeterminism",
                    "Iterating over set/frozenset without sorted() depends on hash order",
                )
            elif (
                isinstance(node.iter, ast.Name)
                and node.iter.id in self._unordered_fs_vars
            ):
                self._emit(
                    node.iter,
                    "ordering_nondeterminism",
                    "Iterating over unsorted filesystem listing",
                )
        self.generic_visit(node)

    def _check_comprehension_generators(self, generators: list[ast.comprehension]) -> None:
        for gen in generators:
            if id(gen.iter) not in self._sorted_arg_ids:
                if _is_set_expr(gen.iter, self._set_vars):
                    self._emit(
                        gen.iter,
                        "ordering_nondeterminism",
                        "Comprehension iterates over set/frozenset without sorted()",
                    )
                elif (
                    isinstance(gen.iter, ast.Name)
                    and gen.iter.id in self._unordered_fs_vars
                ):
                    self._emit(
                        gen.iter,
                        "ordering_nondeterminism",
                        "Comprehension iterates over unsorted filesystem listing",
                    )

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._check_comprehension_generators(node.generators)
        self.generic_visit(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._check_comprehension_generators(node.generators)
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        val = node.value
        if isinstance(val, ast.Call) and isinstance(val.func, ast.Name) and val.func.id in ("list", "tuple"):
            if val.args:
                arg0 = val.args[0]
                if _is_dict_expr(arg0, self._dict_vars) or _is_dict_view_call(arg0, self._dict_vars):
                    self._emit(
                        node,
                        "ordering_nondeterminism",
                        "Positional indexing on dict keys/values assumes fixed key ordering",
                    )
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if id(node) not in self._suppress_environ_ids:
            resolved = _resolve_dotted(node, self.module_aliases, self.symbol_aliases)
            if resolved == "os.environ":
                self._emit(
                    node,
                    "env_clock_fs",
                    "Reads or mutates global process environment (os.environ)",
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        resolved = _resolve_dotted(node.func, self.module_aliases, self.symbol_aliases)

        if isinstance(node.func, ast.Name):
            if node.func.id == "sorted" and node.args:
                self._sorted_arg_ids.add(id(node.args[0]))
            elif node.func.id in ("len", "set", "frozenset") and node.args:
                self._len_or_set_arg_ids.add(id(node.args[0]))

        if resolved in ("time.sleep", "asyncio.sleep"):
            self._emit(node, "timing_sleep", f"Wall-clock sleep call ({resolved})")

        elif resolved and resolved.startswith("random."):
            attr = resolved.split(".", 1)[1]
            if attr in _RANDOM_ATTRS:
                self._emit(node, "randomness", f"Unseeded/global PRNG call ({resolved})")

        elif resolved and resolved.startswith("secrets."):
            attr = resolved.split(".", 1)[1]
            if attr in _SECRETS_ATTRS or attr:
                self._emit(node, "randomness", f"Cryptographic randomness call ({resolved})")

        elif resolved in ("uuid.uuid4", "uuid.uuid1"):
            self._emit(node, "randomness", f"Nondeterministic UUID generation ({resolved})")

        elif resolved in _CLOCK_CALLS:
            self._emit(node, "env_clock_fs", f"Wall-clock or monotonic time dependency ({resolved})")

        elif resolved and (resolved == "os.getenv" or resolved == "os.putenv" or resolved == "os.unsetenv"):
            self._emit(node, "env_clock_fs", f"Global environment access ({resolved})")

        elif resolved and (resolved == "os.environ" or resolved.startswith("os.environ.")):
            # Suppress double-reporting on the child os.environ Attribute node.
            if isinstance(node.func, ast.Attribute):
                self._suppress_environ_ids.add(id(node.func.value))
            self._emit(node, "env_clock_fs", f"Global environment access ({resolved})")

        elif resolved in ("open", "io.open", "codecs.open"):
            file_arg = node.args[0] if node.args else next(
                (kw.value for kw in node.keywords if kw.arg == "file"), None
            )
            if isinstance(file_arg, ast.Constant) and isinstance(file_arg.value, str):
                self._emit(
                    node,
                    "env_clock_fs",
                    f"Fixed file path in open() ({file_arg.value!r})",
                )

        elif resolved in _TEMPFILE_FUNCS:
            dir_arg = next((kw.value for kw in node.keywords if kw.arg == "dir"), None)
            if dir_arg is None and resolved in _TEMPFILE_DIR_POSITIONAL:
                idx = _TEMPFILE_DIR_POSITIONAL[resolved]
                if len(node.args) > idx:
                    dir_arg = node.args[idx]
            if isinstance(dir_arg, ast.Constant) and isinstance(dir_arg.value, str):
                self._emit(
                    node,
                    "env_clock_fs",
                    f"Fixed directory path in {resolved}() ({dir_arg.value!r})",
                )

        elif resolved == "tempfile.gettempdir":
            self._emit(
                node,
                "env_clock_fs",
                "Uses shared system temporary directory via tempfile.gettempdir()",
            )

        elif resolved in _CONCURRENCY_CALLS or (
            resolved
            and (
                resolved.startswith("threading.")
                or resolved.startswith("multiprocessing.")
            )
        ):
            self._concurrency_seen_in_file = True
            self._emit(node, "concurrency_race", f"Concurrent execution primitive ({resolved})")

        # Ordering nondeterminism checks on calls
        if id(node) not in self._sorted_arg_ids and id(node) not in self._len_or_set_arg_ids:
            if _is_fs_listing_call(node, self.module_aliases, self.symbol_aliases):
                self._emit(
                    node,
                    "ordering_nondeterminism",
                    f"Filesystem listing ({resolved or 'listing'}) without sorted()",
                )

        if isinstance(node.func, ast.Name) and node.func.id in ("list", "tuple") and node.args:
            if id(node) not in self._sorted_arg_ids:
                arg0 = node.args[0]
                if _is_set_expr(arg0, self._set_vars):
                    self._emit(
                        node,
                        "ordering_nondeterminism",
                        f"Converting unordered set via {node.func.id}() without sorted()",
                    )
                elif _is_dict_view_call(arg0, self._dict_vars):
                    self._emit(
                        node,
                        "ordering_nondeterminism",
                        f"Dict key/view ordering assumption via {node.func.id}() without sorted()",
                    )

        if isinstance(node.func, ast.Name) and node.func.id == "next" and node.args:
            arg0 = node.args[0]
            if (
                isinstance(arg0, ast.Call)
                and isinstance(arg0.func, ast.Name)
                and arg0.func.id == "iter"
                and arg0.args
            ):
                inner = arg0.args[0]
                if _is_set_expr(inner, self._set_vars):
                    self._emit(
                        node,
                        "ordering_nondeterminism",
                        "Picking first element of unordered set via next(iter(...))",
                    )
                elif _is_dict_expr(inner, self._dict_vars) or _is_dict_view_call(inner, self._dict_vars):
                    self._emit(
                        node,
                        "ordering_nondeterminism",
                        "Assumes dict key order via next(iter(...))",
                    )

        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "popitem"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self._dict_vars
        ):
            self._emit(
                node,
                "ordering_nondeterminism",
                "Dict .popitem() depends on insertion/key ordering",
            )

        self.generic_visit(node)

    def finalize(self) -> None:
        if not self._concurrency_seen_in_file and self._concurrency_imports:
            lineno, mod = self._concurrency_imports[0]
            self.hints.append(
                {
                    "file": self.rel_path,
                    "lineno": int(lineno),
                    "symbol": None,
                    "category": "concurrency_race",
                    "detail": f"Imports concurrency module ({mod})",
                    "snippet": mod,
                }
            )


def scan_nondeterminism_hints(
    project_dir: str,
    tests_dir: str = "tests",
) -> tuple[dict[str, Any], ...]:
    """Pure AST static scan for nondeterminism hazards under tests_dir (execution-free)."""
    root_real = os.path.realpath(project_dir)
    if not os.path.isdir(root_real):
        raise FileNotFoundError(f"Project directory not found: {project_dir}")
    tests_abs = safe_resolve_under(root_real, tests_dir)
    py_files = _iter_python_files_under(root_real, tests_abs)

    all_hints: list[dict[str, Any]] = []
    for rel_path, full_path in py_files:
        try:
            src = pathlib.Path(full_path).read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(src, filename=rel_path)
            scanner = _NondeterminismScanner(rel_path)
            scanner.visit(tree)
            scanner.finalize()
        except (OSError, SyntaxError, RecursionError, ValueError):
            continue
        all_hints.extend(scanner.hints)

    all_hints.sort(key=lambda h: (h["file"], h["lineno"], h["category"], h["detail"]))
    return tuple(all_hints)


def _build_module_file_index(
    py_files: list[tuple[str, str]],
    tests_dir_rel: str,
) -> dict[str, str]:
    """Map dotted Python module names to project-relative .py file paths."""
    index: dict[str, str] = {}
    tests_prefix = tests_dir_rel.strip("/")
    for rel_path, _ in py_files:
        no_ext = rel_path[:-3] if rel_path.endswith(".py") else rel_path
        dotted_full = no_ext.replace("/", ".")
        index[dotted_full] = rel_path
        if no_ext.endswith("/__init__"):
            index[dotted_full.rsplit(".", 1)[0]] = rel_path
        if tests_prefix and rel_path.startswith(tests_prefix + "/"):
            sub = no_ext[len(tests_prefix) + 1 :].replace("/", ".")
            index.setdefault(sub, rel_path)
    return index


def _resolve_file_from_dotted(
    dotted: str,
    module_index: dict[str, str],
) -> tuple[str | None, str]:
    """Split a dotted JUnit classname or unittest test.id() into (file_rel, remainder)."""
    if not dotted:
        return None, ""
    parts = dotted.split(".")
    for split_at in range(len(parts), 0, -1):
        prefix = ".".join(parts[:split_at])
        if prefix in module_index:
            remainder = "::".join(parts[split_at:])
            return module_index[prefix], remainder
    return None, dotted


def _parse_junit_xml(
    xml_path: str,
    root_real: str,
    module_index: dict[str, str],
    redactor: RedactionPolicy,
) -> list[dict[str, Any]]:
    tree = ET.parse(xml_path)
    root_el = tree.getroot()
    records: list[dict[str, Any]] = []
    for tc in root_el.iter("testcase"):
        name = tc.attrib.get("name", "") or ""
        classname = tc.attrib.get("classname", "") or ""
        file_attr = tc.attrib.get("file")
        try:
            raw_t = float(tc.attrib.get("time", "0") or 0.0)
            dur_ms = round(raw_t * 1000.0, 3) if math.isfinite(raw_t) else 0.0
        except ValueError:
            dur_ms = 0.0

        file_rel: str | None = None
        remainder = ""
        if file_attr:
            try:
                resolved = safe_resolve_under(root_real, file_attr)
                file_rel = os.path.relpath(resolved, root_real).replace(os.sep, "/")
            except ValueError:
                file_rel = file_attr.replace(os.sep, "/")
            _, remainder = _resolve_file_from_dotted(classname, module_index)
            if file_rel and remainder == classname:
                # classname might be dotted module + class; strip module suffix if matched
                mod_dotted = file_rel[:-3].replace("/", ".") if file_rel.endswith(".py") else file_rel
                if classname == mod_dotted:
                    remainder = ""
                elif classname.startswith(mod_dotted + "."):
                    remainder = classname[len(mod_dotted) + 1 :].replace(".", "::")
                else:
                    remainder = ""
        else:
            file_rel, remainder = _resolve_file_from_dotted(classname, module_index)

        if file_rel:
            nodeid = f"{file_rel}::{remainder}::{name}" if remainder else f"{file_rel}::{name}"
        else:
            nodeid = f"{classname}::{name}" if classname else name

        skipped_el = tc.find("skipped")
        failure_el = tc.find("failure")
        error_el = tc.find("error")

        if skipped_el is not None:
            status = "skip"
            detail = skipped_el.attrib.get("message", "") or ""
        elif failure_el is not None or error_el is not None:
            status = "fail"
            el = failure_el if failure_el is not None else error_el
            msg = (el.attrib.get("message", "") if el is not None else "") or ""
            body = (el.text or "") if el is not None else ""
            raw_detail = msg or (body.strip().splitlines()[-1] if body.strip() else "test failed")
            detail = redactor.redact_text(raw_detail)[:200]
        else:
            status = "pass"
            detail = ""

        records.append(
            {
                "nodeid": nodeid,
                "file": file_rel,
                "status": status,
                "duration_ms": dur_ms,
                "detail": detail,
            }
        )
    return records


def _extract_test_symbol_name(nodeid: str) -> str:
    leaf = nodeid.rsplit("::", 1)[-1]
    if "[" in leaf:
        leaf = leaf.split("[", 1)[0]
    return leaf


def analyze_flakiness(
    project_dir: str,
    tests_dir: str = "tests",
    runs: int = 3,
    runner: str = "auto",
    policy: ExecutionPolicy | None = None,
    static_only: bool = False,
    test_filter: str | None = None,
) -> FlakinessReport:
    """Analyze test flakiness via static AST nondeterminism scan and optional multi-run execution."""
    if isinstance(runs, bool) or not isinstance(runs, int) or not (1 <= runs <= 20):
        raise ValueError(f"runs must be an integer between 1 and 20, got {runs!r}")
    if runner not in _VALID_RUNNERS:
        raise ValueError(f"runner must be one of {sorted(_VALID_RUNNERS)}, got {runner!r}")

    root_real = os.path.realpath(project_dir)
    if not os.path.isdir(root_real):
        raise FileNotFoundError(f"Project directory not found: {project_dir}")

    tests_abs = safe_resolve_under(root_real, tests_dir)
    tests_rel = os.path.relpath(tests_abs, root_real).replace(os.sep, "/")
    _validate_test_filter(test_filter)

    if not static_only and (policy is None or not policy.allow_execution):
        raise ValueError(
            "Flakiness multi-run execution requires ExecutionPolicy(allow_execution=True) or static_only=True"
        )

    static_hints = scan_nondeterminism_hints(root_real, tests_dir=tests_dir)
    limitations: list[str] = []

    if not os.path.exists(tests_abs):
        limitations.append(f"Tests path not found: {tests_rel}")
        return FlakinessReport(
            project_dir=root_real,
            runs_executed=0,
            static_only=static_only,
            findings=(),
            static_hints=static_hints,
            limitations=tuple(limitations),
        )

    if static_only:
        limitations.append(
            "static_only=True: multi-run execution skipped; findings require runtime execution."
        )
        return FlakinessReport(
            project_dir=root_real,
            runs_executed=0,
            static_only=True,
            findings=(),
            static_hints=static_hints,
            limitations=tuple(limitations),
        )

    assert policy is not None
    redactor = RedactionPolicy()
    limits = policy.limits if policy.limits is not None else ResourceLimits()
    chosen_runner = _detect_runner(root_real, tests_rel, runner)
    py_files = _iter_python_files_under(root_real, tests_abs)
    module_index = _build_module_file_index(py_files, tests_rel)

    # Index static hints by file and (file, leaf_symbol) for fast cross-referencing.
    hints_by_file: dict[str, list[dict[str, Any]]] = {}
    for h in static_hints:
        hints_by_file.setdefault(h["file"], []).append(h)

    per_test: dict[str, dict[str, Any]] = {}
    runs_executed = 0

    pp_parts = [root_real]
    src_sub = os.path.join(root_real, "src")
    if os.path.isdir(src_sub):
        pp_parts.append(src_sub)
    if os.path.isdir(tests_abs) and not os.path.isfile(os.path.join(tests_abs, "__init__.py")):
        pp_parts.append(tests_abs)
    pythonpath_val = os.pathsep.join(pp_parts)

    with tempfile.TemporaryDirectory(prefix="tl_flaky_") as tmp_dir:
        pycache_dir = os.path.join(tmp_dir, "pycache")
        pytest_cache_dir = os.path.join(tmp_dir, "pytest_cache")

        for run_idx in range(runs):
            env_overrides: dict[str, str] = {
                "PYTHONPATH": pythonpath_val,
                "PYTHONPYCACHEPREFIX": pycache_dir,
            }
            hash_seed: str | None = None
            if runs >= 2:
                hash_seed = str(1000 + run_idx * 7919)
                env_overrides["PYTHONHASHSEED"] = hash_seed
            env = redactor.sanitize_env(overrides=env_overrides)

            from tracelens._frozen import python_module_cmd, python_script_cmd
            if chosen_runner == "pytest":
                xml_path = os.path.join(tmp_dir, f"junit_{run_idx}.xml")
                cmd = python_module_cmd(
                    "pytest",
                    f"--junitxml={xml_path}",
                    "-o",
                    f"cache_dir={pytest_cache_dir}",
                    "--no-header",
                    "-q",
                )
                if test_filter is not None:
                    cmd.extend(["-k", test_filter])
                cmd.extend(["--", tests_abs])
            else:
                out_json_path = os.path.join(tmp_dir, f"unittest_{run_idx}.json")
                cmd = python_script_cmd(
                    _UNITTEST_RUNNER_CODE,
                    root_real,
                    tests_abs,
                    out_json_path,
                    test_filter or "",
                    isolated=False,
                )

            try:
                proc = subprocess.run(
                    cmd,
                    cwd=root_real,
                    env=env,
                    capture_output=True,
                    timeout=limits.timeout_s,
                    stdin=subprocess.DEVNULL,
                    preexec_fn=make_posix_rlimit_preexec(limits),
                    shell=False,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                limitations.append(
                    f"Run {run_idx + 1}/{runs} ({chosen_runner}) timed out after {limits.timeout_s:.1f}s."
                )
                continue

            runs_executed += 1
            run_records: list[dict[str, Any]] = []

            if chosen_runner == "pytest":
                if os.path.isfile(xml_path):
                    try:
                        run_records = _parse_junit_xml(xml_path, root_real, module_index, redactor)
                    except ET.ParseError as exc:
                        limitations.append(f"Run {run_idx + 1}: failed to parse JUnit XML ({exc}).")
                if not run_records and proc.returncode not in (0, 1):
                    raw_err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
                    last_line = redactor.redact_text(raw_err.splitlines()[-1]) if raw_err else f"rc={proc.returncode}"
                    limitations.append(
                        f"Run {run_idx + 1}: pytest exited with code {proc.returncode}: {last_line}"
                    )
            else:
                if os.path.isfile(out_json_path):
                    try:
                        raw_items = json.loads(pathlib.Path(out_json_path).read_text(encoding="utf-8"))
                        if isinstance(raw_items, list):
                            for item in raw_items:
                                if not isinstance(item, dict):
                                    continue
                                raw_nid = str(item.get("nodeid", ""))
                                file_rel, rem = _resolve_file_from_dotted(raw_nid, module_index)
                                norm_nid = f"{file_rel}::{rem}" if file_rel and rem else raw_nid
                                raw_det = str(item.get("detail", "") or "")
                                det_line = (
                                    redactor.redact_text(raw_det.strip().splitlines()[-1])[:200]
                                    if raw_det.strip()
                                    else ""
                                )
                                run_records.append(
                                    {
                                        "nodeid": norm_nid,
                                        "file": file_rel,
                                        "status": str(item.get("status", "fail")),
                                        "duration_ms": float(item.get("duration_ms", 0.0) or 0.0),
                                        "detail": det_line,
                                    }
                                )
                    except (OSError, json.JSONDecodeError, ValueError) as exc:
                        limitations.append(f"Run {run_idx + 1}: failed to parse unittest JSON ({exc}).")
                if not run_records and proc.returncode != 0:
                    raw_err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
                    last_line = redactor.redact_text(raw_err.splitlines()[-1]) if raw_err else f"rc={proc.returncode}"
                    limitations.append(
                        f"Run {run_idx + 1}: unittest runner exited with code {proc.returncode}: {last_line}"
                    )

            for rec in run_records:
                nid = rec["nodeid"]
                entry = per_test.setdefault(
                    nid,
                    {
                        "file": rec["file"],
                        "pass_count": 0,
                        "fail_count": 0,
                        "skip_count": 0,
                        "durations": [],
                        "fail_runs": [],
                        "fail_details": [],
                    },
                )
                if entry["file"] is None and rec["file"] is not None:
                    entry["file"] = rec["file"]
                status = rec["status"]
                if status == "pass":
                    entry["pass_count"] += 1
                    entry["durations"].append(float(rec["duration_ms"]))
                elif status == "fail":
                    entry["fail_count"] += 1
                    entry["durations"].append(float(rec["duration_ms"]))
                    seed_note = f"run {run_idx + 1} (PYTHONHASHSEED={hash_seed})" if hash_seed else f"run {run_idx + 1}"
                    entry["fail_runs"].append(seed_note)
                    if rec["detail"] and rec["detail"] not in entry["fail_details"]:
                        entry["fail_details"].append(rec["detail"])
                elif status == "skip":
                    entry["skip_count"] += 1

    if runs_executed > 0 and not per_test:
        limitations.append("No test cases were recorded across executed runs.")

    findings: list[FlakyTestFinding] = []
    for nid, entry in per_test.items():
        pass_count = int(entry["pass_count"])
        fail_count = int(entry["fail_count"])
        is_flaky = pass_count > 0 and fail_count > 0
        durations = entry["durations"]
        stddev_ms = round(statistics.pstdev(durations), 3) if len(durations) >= 2 else 0.0

        file_rel = entry["file"]
        leaf_sym = _extract_test_symbol_name(nid)
        file_hints = hints_by_file.get(file_rel, []) if file_rel else []
        matched_hints = [
            h
            for h in file_hints
            if h.get("symbol") is None or h.get("symbol") == leaf_sym or h.get("symbol", "").endswith(f".{leaf_sym}")
        ]
        if not matched_hints and file_hints:
            matched_hints = file_hints

        root_causes_list: list[str] = []
        for h in matched_hints:
            cat = str(h["category"])
            if cat not in root_causes_list:
                root_causes_list.append(cat)
        if is_flaky and not root_causes_list:
            root_causes_list.append("nondeterministic_execution")

        evidence_list: list[str] = []
        total_exec = pass_count + fail_count
        if total_exec > 0:
            evidence_list.append(
                f"Executed {total_exec} time(s): {pass_count} passed, {fail_count} failed."
            )
        if entry["skip_count"]:
            evidence_list.append(f"Skipped in {entry['skip_count']} run(s).")
        if entry["fail_runs"]:
            evidence_list.append(f"Failed in: {', '.join(entry['fail_runs'][:5])}.")
        for det in entry["fail_details"][:2]:
            evidence_list.append(f"Failure detail: {det}")
        for h in matched_hints[:4]:
            evidence_list.append(
                f"Static hint [{h['category']}] at {h['file']}:{h['lineno']}: {h['detail']}"
            )

        findings.append(
            FlakyTestFinding(
                nodeid=nid,
                file=file_rel,
                pass_count=pass_count,
                fail_count=fail_count,
                flaky=is_flaky,
                duration_stddev_ms=stddev_ms,
                root_causes=tuple(root_causes_list),
                evidence=tuple(evidence_list),
                quarantine_recommended=is_flaky,
            )
        )

    findings.sort(key=lambda f: (not f.flaky, -f.fail_count, f.nodeid))

    return FlakinessReport(
        project_dir=root_real,
        runs_executed=runs_executed,
        static_only=False,
        findings=tuple(findings),
        static_hints=static_hints,
        limitations=tuple(limitations),
    )
