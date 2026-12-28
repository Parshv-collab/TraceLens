"""Independent Differential, Hypothesis Property-Based, Adversarial Security & Reliability Tests (R4).

Covers all six TraceLens departments (A-F) and platform security invariants without
modifying any product source files under `src/`.
"""

from __future__ import annotations

import ast
from dataclasses import replace
import json
import logging
import os
import pathlib
import re
import subprocess
import sys
import zlib

from hypothesis import HealthCheck, given, settings, strategies as st
import pytest

from tracelens.contracts import (
    CorrelatedFinding,
    CorrelatedReport,
    DomainAssumption,
    EpistemicStatus,
    EvidenceKind,
    ExecutionRecord,
    MutantStatus,
    MutationResult,
    MutationSite,
    ReplayOutcome,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.history_intel import analyze_commit_diff, semantic_bisect
from tracelens.investigate import run_investigation
from tracelens.logging_config import RedactingFilter
from tracelens.mutation.coverage import build_coverage
from tracelens.mutation.operators import find_sites, make_mutant
from tracelens.mutation.runner import compute_mutation_score, run_mutants
from tracelens.reporting.html_report import render_html_report
from tracelens.reporting.pdf_report import render_pdf_report
from tracelens.reporting.sarif import render_sarif
from tracelens.runtime.compare import compare_runs
from tracelens.runtime.history import load_runs
from tracelens.runtime.tracer import run_traced
from tracelens.security import (
    RedactionPolicy,
    ResourceLimits,
    build_provenance,
    safe_resolve_under,
    validate_git_ref,
    validate_rel_path,
)
from tracelens.semantic.cfg import compare_functions_cfg, lift_function_cfg
from tracelens.semantic.engine import compare_expressions
from tracelens.semantic.replay import SAFE_REPLAY_BUILTINS
from tracelens.semantic.solver import eval_python_ast
from tracelens.source.ast_diff import diff_ast_sources, diff_source_trees
from tracelens.source.cache import discover_project_incremental, load_source_cache
from tracelens.source.discovery import discover_project
from tracelens.source.git_scope import changed_lines, get_file_at_revision
from tracelens.source.graph import build_project_graph
from tracelens.synthesis.test_synth import (
    SynthesizedTest,
    synthesize_regression_tests_from_verdicts,
    synthesize_tests_from_mutations,
)


# ---------------------------------------------------------------------------
# Helpers & Independent Oracles
# ---------------------------------------------------------------------------


def _init_git_repo(path: pathlib.Path) -> None:
    subprocess.run(["git", "-C", str(path), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "verify@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Verifier"], check=True, capture_output=True)


def _git_commit(path: pathlib.Path, msg: str) -> str:
    subprocess.run(["git", "-C", str(path), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "commit", "-m", msg], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _independent_ast_symbol_oracle(tree: ast.Module) -> set[tuple[str, str, int]]:
    """Independent AST oracle collecting (kind, qualname_suffix, lineno) for functions/classes/methods."""
    found: set[tuple[str, str, int]] = set()

    def _walk(stmts: list[ast.stmt], cls_prefix: str | None) -> None:
        for node in stmts:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qn = f"{cls_prefix}.{node.name}" if cls_prefix else node.name
                kind = "method" if cls_prefix else "function"
                found.add((kind, qn, node.lineno))
            elif isinstance(node, ast.ClassDef):
                qn = f"{cls_prefix}.{node.name}" if cls_prefix else node.name
                found.add(("class", qn, node.lineno))
                _walk(node.body, qn)

    _walk(tree.body, None)
    return found


def _real_python_eval(expr: str, env: dict[str, object], allow_safe_builtins: bool = False) -> tuple[bool, object]:
    builtins_dict = dict(SAFE_REPLAY_BUILTINS) if allow_safe_builtins else {}
    try:
        return True, eval(compile(expr, "<oracle>", "eval"), {"__builtins__": builtins_dict}, dict(env))
    except BaseException as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _outcomes_diverge_oracle(o1: tuple[bool, object], o2: tuple[bool, object]) -> bool:
    if o1[0] != o2[0]:
        return True
    if not o1[0]:
        return str(o1[1]).split(":")[0] != str(o2[1]).split(":")[0]
    return (o1[1] != o2[1]) or (type(o1[1]) is not type(o2[1]))


def _extract_pdf_text_bytes(pdf_bytes: bytes) -> str:
    chunks: list[str] = []
    for m in re.finditer(rb"stream\r?\n", pdf_bytes):
        tail = pdf_bytes[m.end() :]
        try:
            decompressed = zlib.decompressobj().decompress(tail).decode("latin-1", errors="replace")
            chunks.append(decompressed)
        except zlib.error:
            end = tail.find(b"endstream")
            if end != -1:
                chunks.append(tail[:end].decode("latin-1", errors="replace"))
    text_tokens = re.findall(r"\(((?:\\.|[^\\()])*)\)", "\n".join(chunks))
    cleaned = [t.replace(r"\(", "(").replace(r"\)", ")").replace(r"\\", "\\") for t in text_tokens]
    return " ".join(cleaned)


# ---------------------------------------------------------------------------
# 1. Department A: Source & Change Intelligence
# ---------------------------------------------------------------------------


def test_dept_a_build_project_graph_matches_independent_ast_oracle(tmp_path):
    """Differential check: build_project_graph discovers all functions/classes/methods found by AST oracle."""
    (tmp_path / "src" / "acme" / "sub").mkdir(parents=True)
    (tmp_path / "tests").mkdir()

    files_content = {
        "src/acme/__init__.py": "from .core import Engine\n",
        "src/acme/core.py": (
            "CONST = 42\n"
            "\n"
            "def helper(x, y=1):\n"
            "    return x + y\n"
            "\n"
            "class Engine:\n"
            "    class NestedConfig:\n"
            "        def validate(self):\n"
            "            return True\n"
            "\n"
            "    def __init__(self, rate):\n"
            "        self.rate = rate\n"
            "\n"
            "    @staticmethod\n"
            "    def scale(v):\n"
            "        return v * 2\n"
            "\n"
            "    def compute(self, n):\n"
            "        return helper(n, self.rate)\n"
        ),
        "src/acme/sub/__init__.py": "",
        "src/acme/sub/async_mod.py": (
            "from ..core import Engine\n"
            "\n"
            "async def fetch_score(item_id):\n"
            "    return item_id + 10\n"
            "\n"
            "class AsyncRunner(Engine):\n"
            "    async def run(self, n):\n"
            "        return self.compute(n)\n"
        ),
        "tests/test_acme.py": (
            "from acme.core import Engine\n"
            "\n"
            "def test_engine():\n"
            "    assert Engine(2).compute(3) == 5\n"
        ),
        "src/acme/broken_syntax.py": "def broken(:\n    pass\n",
    }

    for rel, content in files_content.items():
        (tmp_path / rel).write_text(content, encoding="utf-8")

    graph = build_project_graph(str(tmp_path))

    by_file_actual: dict[str, set[tuple[str, str, int]]] = {}
    for qn, sym in graph.symbols.items():
        if sym.kind in ("function", "class", "method"):
            suffix = qn.split(":", 1)[1] if ":" in qn else qn
            by_file_actual.setdefault(sym.file, set()).add((sym.kind, suffix, sym.lineno))

    for rel, content in files_content.items():
        try:
            tree = ast.parse(content, rel)
        except SyntaxError:
            # Syntax-error resilience: module symbol still exists, no crash
            assert any(s.file == rel and s.kind == "module" for s in graph.symbols.values())
            continue
        expected = _independent_ast_symbol_oracle(tree)
        actual = by_file_actual.get(rel, set())
        assert expected.issubset(actual), f"Missing symbols in {rel}: {expected - actual}"


@given(
    old_fn=st.sampled_from(["calc_fee", "compute_tax", "apply_discount"]),
    new_fn=st.sampled_from(["get_fee", "derive_tax", "calculate_discount"]),
    old_p=st.sampled_from(["amount", "subtotal", "price"]),
    new_p=st.sampled_from(["val", "total", "cost"]),
    k=st.integers(min_value=1, max_value=50),
)
@settings(max_examples=20)
def test_dept_a_property_structural_ast_diff_renames_and_cross_file_moves(
    old_fn: str, new_fn: str, old_p: str, new_p: str, k: int
):
    """Property check: function+param renames and cross-file moves are paired accurately."""
    old_src = (
        f"def {old_fn}({old_p}):\n"
        f"    if {old_p} <= 0:\n"
        f"        return 0\n"
        f"    return ({old_p} * {k}) + 1\n"
    )
    new_src = (
        f"def {new_fn}({new_p}):\n"
        f"    if {new_p} <= 0:\n"
        f"        return 0\n"
        f"    return ({new_p} * {k}) + 1\n"
    )

    same_file_diff = diff_ast_sources(old_src, new_src, rel_path="mod.py")
    assert same_file_diff.syntax_error is None
    assert any(
        e.edit_kind == "renamed"
        and e.symbol_old == old_fn
        and e.symbol_new == new_fn
        and e.similarity >= 0.95
        for e in same_file_diff.edits
    )

    tree_diff = diff_source_trees({"old_pkg/m1.py": old_src}, {"old_pkg/m1.py": "", "new_pkg/m2.py": new_src})
    assert len(tree_diff["cross_file_moves"]) == 1
    mv = tree_diff["cross_file_moves"][0]
    assert mv["file_old"] == "old_pkg/m1.py"
    assert mv["file_new"] == "new_pkg/m2.py"
    assert mv["symbol_old"] == old_fn
    assert mv["symbol_new"] == new_fn
    assert mv["similarity"] >= 0.95

    # Syntax-error resilience in both diff_ast_sources and diff_source_trees
    broken = "def incomplete(x:\n    return x\n"
    err_diff = diff_ast_sources(old_src, broken, rel_path="broken.py")
    assert err_diff.syntax_error is not None
    assert err_diff.edits == ()
    mixed_tree = diff_source_trees(
        {"good.py": old_src, "bad.py": old_src},
        {"good.py": new_src, "bad.py": broken},
    )
    assert mixed_tree["file_diffs"]["bad.py"]["syntax_error"] is not None
    assert any(e["edit_kind"] == "renamed" for e in mixed_tree["file_diffs"]["good.py"]["edits"])


def test_dept_a_incremental_cache_equivalence_across_edits_deletes_and_corruption(tmp_path):
    """discover_project_incremental matches fresh discover_project across edits, deletes, and corrupt caches."""
    (tmp_path / "pkg").mkdir()
    f_a = tmp_path / "pkg" / "a.py"
    f_b = tmp_path / "pkg" / "b.py"
    f_a.write_text("def fa(x):\n    return x + 1\n", encoding="utf-8")
    f_b.write_text("def fb(y):\n    return y * 2\n", encoding="utf-8")

    def _assert_equiv(changed_map=None):
        inc = discover_project_incremental(str(tmp_path), changed_map=changed_map)
        fresh = discover_project(str(tmp_path), changed_map=changed_map)
        assert inc.fingerprint == fresh.fingerprint
        assert inc.files == fresh.files

    # 1. Cold + warm
    _assert_equiv()
    _assert_equiv()

    # 2. Modify a.py + add c.py
    f_a.write_text("def fa(x):\n    return x + 99\n", encoding="utf-8")
    f_c = tmp_path / "pkg" / "c.py"
    f_c.write_text("def fc():\n    return [1, 2]\n", encoding="utf-8")
    _assert_equiv({"pkg/a.py": {2}})

    # 3. Delete b.py
    f_b.unlink()
    _assert_equiv()

    # 4. Corrupt cache variants: truncated JSON, non-dict JSON, stale schema, malformed entry
    cache_path = tmp_path / ".tracelens" / "cache" / "source_index.json"
    for bad_payload in (
        "{truncated_json",
        "[]",
        json.dumps({"schema_version": "0.0.0", "entries": {}}),
        json.dumps(
            {
                "schema_version": "1.0.0",
                "entries": {
                    "pkg/a.py": {
                        "sha256": discover_project(str(tmp_path)).files[0].sha256,
                        "schema_version": "1.0.0",
                        "spans": [{"corrupt": True}],
                    }
                },
            }
        ),
    ):
        cache_path.write_text(bad_payload, encoding="utf-8")
        _assert_equiv()

    assert isinstance(load_source_cache(str(tmp_path)), dict)


# ---------------------------------------------------------------------------
# 2. Department B: Precision Semantic Intelligence
# ---------------------------------------------------------------------------


_INT_EXPR_LEAVES = st.sampled_from(["x", "y", "0", "1", "-1", "2", "1000", "True", "False", "None"])


_IS_LEAVES = st.sampled_from(["x", "y", "True", "False", "None"])


def _build_int_bool_none_exprs():
    return st.recursive(
        _INT_EXPR_LEAVES,
        lambda children: st.one_of(
            st.tuples(children, st.sampled_from(["+", "-", "*", "//", "%"]), children).map(
                lambda t: f"({t[0]} {t[1]} {t[2]})"
            ),
            st.tuples(
                children,
                st.sampled_from(["<", "<=", ">", ">=", "==", "!="]),
                children,
            ).map(lambda t: f"({t[0]} {t[1]} {t[2]})"),
            st.tuples(
                _IS_LEAVES,
                st.sampled_from(["is", "is not"]),
                st.sampled_from(["None", "True", "False"]),
            ).map(lambda t: f"({t[0]} {t[1]} {t[2]})"),
            st.tuples(children, st.sampled_from(["and", "or"]), children).map(
                lambda t: f"({t[0]} {t[1]} {t[2]})"
            ),
            children.map(lambda c: f"(not {c})"),
            st.tuples(children, children, children).map(lambda t: f"({t[0]} if {t[1]} else {t[2]})"),
        ),
        max_leaves=5,
    )


_INT_BOOL_EXPR_STRAT = _build_int_bool_none_exprs()


@given(
    expr=_INT_BOOL_EXPR_STRAT,
    x=st.one_of(st.integers(min_value=-10, max_value=10), st.just(1000), st.booleans(), st.none()),
    y=st.one_of(st.integers(min_value=-10, max_value=10), st.booleans(), st.none()),
)
@settings(max_examples=80, suppress_health_check=[HealthCheck.too_slow])
def test_dept_b_hypothesis_eval_python_ast_matches_real_eval_int_bool_none(expr: str, x, y):
    """Differential check: eval_python_ast matches real Python eval on int/bool/None expressions."""
    env = {"x": x, "y": y}
    tree = ast.parse(expr, mode="eval")
    ok_ast, val_ast = eval_python_ast(tree, env)
    ok_real, val_real = _real_python_eval(expr, env, allow_safe_builtins=False)

    assert ok_ast == ok_real
    if ok_ast:
        assert val_ast == val_real
        assert type(val_ast) is type(val_real)
    else:
        assert str(val_ast).split(":")[0] == str(val_real).split(":")[0]


@given(
    e_old=_INT_BOOL_EXPR_STRAT,
    e_new=_INT_BOOL_EXPR_STRAT,
    bounded=st.booleans(),
)
@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.too_slow])
def test_dept_b_hypothesis_compare_expressions_soundness_int_bool_none(
    e_old: str, e_new: str, bounded: bool
):
    """Verify soundness invariants across randomized pure int/bool/None expression pairs."""
    dom = (
        DomainAssumption(var_types={"x": "int", "y": "int"}, int_bounds=(-3, 3), bounded_exhaustive=True)
        if bounded
        else DomainAssumption(var_types={"x": "int", "y": "int"})
    )
    verdict = compare_expressions(e_old, e_new, assumptions=dom)

    if verdict.status == VerdictStatus.DIFFERENT:
        assert verdict.verified_witness is not None
        o_old = _real_python_eval(e_old, verdict.verified_witness)
        o_new = _real_python_eval(e_new, verdict.verified_witness)
        assert _outcomes_diverge_oracle(o_old, o_new), (
            f"Unsound DIFFERENT: {e_old!r} vs {e_new!r} witness={verdict.verified_witness} "
            f"old={o_old} new={o_new}"
        )

    elif verdict.status == VerdictStatus.EQUIVALENT:
        probe_vals = range(-3, 4) if bounded else (-1000, -2, -1, 0, 1, 2, 1000)
        for xv in probe_vals:
            for yv in (-2, 0, 1, 2) if bounded else (-1000, 0, 1, 1000):
                if bounded and yv not in range(-3, 4):
                    continue
                env = {"x": xv, "y": yv}
                o_old = _real_python_eval(e_old, env)
                o_new = _real_python_eval(e_new, env)
                assert not _outcomes_diverge_oracle(o_old, o_new), (
                    f"Soundness violation: EQUIVALENT claimed for {e_old!r} vs {e_new!r} "
                    f"under {dom} ({verdict.solver_backend}), but diverged at {env}: {o_old} vs {o_new}"
                )


def test_dept_b_adversarial_z3_soundness_probes_ifexp_and_is_identity():
    """Explicit adversarial soundness probes against Z3 IfExp bool/int coercion and int `is` identity."""
    dom = DomainAssumption(var_types={"x": "int"})

    # Probe 1: Mixed bool/int IfExp vs int constant
    v_ifexp = compare_expressions("True if x > 0 else 1", "1", assumptions=dom)
    if v_ifexp.status == VerdictStatus.EQUIVALENT:
        o1 = _real_python_eval("True if x > 0 else 1", {"x": 1})
        o2 = _real_python_eval("1", {"x": 1})
        assert not _outcomes_diverge_oracle(o1, o2), (
            f"Unsound EQUIVALENT ({v_ifexp.solver_backend}): 'True if x > 0 else 1' vs '1' "
            f"diverges in Python at x=1 ({o1} vs {o2})"
        )

    # Probe 2: `is` identity vs `==` value equality on unbounded int
    v_is = compare_expressions("x is 1000", "x == 1000", assumptions=dom)
    if v_is.status == VerdictStatus.EQUIVALENT:
        o1 = _real_python_eval("x is 1000", {"x": 1000})
        o2 = _real_python_eval("x == 1000", {"x": 1000})
        assert not _outcomes_diverge_oracle(o1, o2), (
            f"Unsound EQUIVALENT ({v_is.solver_backend}): 'x is 1000' vs 'x == 1000' "
            f"diverges in Python at x=1000 ({o1} vs {o2})"
        )


_STR_CONTAINER_EXPRS = st.sampled_from(
    [
        "len(s)",
        "len(s + 'a')",
        "len(s) + 1",
        "s.strip()",
        "s.lower()",
        "s.upper()",
        "s.startswith('a')",
        "s[:1] == 'a'",
        "s.endswith('b')",
        "'ab' in (s + 'ab')",
        "len(xs)",
        "xs[0] if len(xs) > 0 else -1",
        "d.get('k', 0)",
        "d['k'] if 'k' in d else 0",
        "len(d)",
    ]
)


@given(
    expr=_STR_CONTAINER_EXPRS,
    s=st.text(alphabet="abAB ", min_size=0, max_size=5),
    xs=st.lists(st.integers(min_value=-5, max_value=5), min_size=0, max_size=4),
    d=st.dictionaries(st.sampled_from(["k", "a", "b"]), st.integers(min_value=-5, max_value=5), max_size=3),
)
@settings(max_examples=60)
def test_dept_b_hypothesis_str_container_eval_matches_real_python(expr: str, s: str, xs: list[int], d: dict[str, int]):
    """Differential check: eval_python_ast matches real Python eval on str/list_int/dict_str_int."""
    env = {"s": s, "xs": xs, "d": d}
    ok_ast, val_ast = eval_python_ast(ast.parse(expr, mode="eval"), env)
    ok_real, val_real = _real_python_eval(expr, env, allow_safe_builtins=True)
    assert ok_ast == ok_real
    if ok_ast:
        assert val_ast == val_real
        assert type(val_ast) is type(val_real)
    else:
        assert str(val_ast).split(":")[0] == str(val_real).split(":")[0]


@given(
    pair=st.sampled_from(
        [
            ("len(s + 'a')", "len(s) + 1"),
            ("s.startswith('a')", "s[:1] == 'a'"),
            ("s.strip() == 'a'", "s == 'a'"),
            ("d.get('k', 0)", "d.get('k', 1)"),
            ("len(xs) > 0", "xs[0] >= 0"),
            ("'ab' in (s + 'ab')", "True"),
        ]
    )
)
@settings(max_examples=12, deadline=None)
def test_dept_b_str_container_compare_expressions_soundness(pair: tuple[str, str]):
    e_old, e_new = pair
    dom = DomainAssumption(
        var_types={"s": "str", "xs": "list_int", "d": "dict_str_int"},
        allow_str_container=True,
        str_max_len=16,
        container_max_len=8,
    )
    verdict = compare_expressions(e_old, e_new, assumptions=dom)
    if verdict.status == VerdictStatus.DIFFERENT:
        assert verdict.verified_witness is not None
        o1 = _real_python_eval(e_old, verdict.verified_witness, allow_safe_builtins=True)
        o2 = _real_python_eval(e_new, verdict.verified_witness, allow_safe_builtins=True)
        assert _outcomes_diverge_oracle(o1, o2)
    elif verdict.status == VerdictStatus.EQUIVALENT:
        for sv in ("", " ", "a", "ab", "b", " a "):
            for xsv in ([], [0], [-1, 2]):
                for dv in ({}, {"k": 0}, {"k": 5}):
                    env = {"s": sv, "xs": xsv, "d": dv}
                    o1 = _real_python_eval(e_old, env, allow_safe_builtins=True)
                    o2 = _real_python_eval(e_new, env, allow_safe_builtins=True)
                    assert not _outcomes_diverge_oracle(o1, o2)


def test_dept_b_cfg_short_circuit_try_except_and_capped_loop_soundness():
    """Verify CFG handles ZeroDivisionError short-circuit masking, try/except, and never claims EQUIVALENT on capped loops."""
    # 1. Short-circuit ZeroDivisionError masking
    f_safe = "def ratio(x, y):\n    if y != 0 and (x // y) > 1:\n        return 1\n    return 0\n"
    f_unsafe = "def ratio(x, y):\n    if (x // y) > 1 and y != 0:\n        return 1\n    return 0\n"
    v_sc = compare_functions_cfg(f_safe, f_unsafe, DomainAssumption(var_types={"x": "int", "y": "int"}))
    assert v_sc.status == VerdictStatus.DIFFERENT
    assert v_sc.verified_witness is not None and v_sc.verified_witness["y"] == 0
    assert v_sc.replay_outcome is not None and "ZeroDivisionError" in (v_sc.replay_outcome.new_exception or "")

    # 2. try/except vs explicit guard
    f_try = (
        "def safe_div(x, y):\n"
        "    try:\n"
        "        return x // y\n"
        "    except ZeroDivisionError:\n"
        "        return -1\n"
    )
    f_guard = (
        "def safe_div(x, y):\n"
        "    if y == 0:\n"
        "        return -1\n"
        "    return x // y\n"
    )
    v_try = compare_functions_cfg(
        f_try, f_guard, DomainAssumption(var_types={"x": "int", "y": "int"}, int_bounds=(-2, 2))
    )
    assert v_try.status == VerdictStatus.EQUIVALENT

    # 3. Capped loop MUST NEVER claim EQUIVALENT
    f_loop_10 = "def s(x):\n    t = 0\n    for i in range(10):\n        t += i\n    return t + x\n"
    f_direct = "def s(x):\n    return 45 + x\n"
    plan_cap = lift_function_cfg(f_loop_10, DomainAssumption(max_loop_iterations=4))
    assert plan_cap.bounded_by_loop_cap is True
    assert plan_cap.loop_bound_proven is False
    v_cap = compare_functions_cfg(
        f_loop_10, f_direct, DomainAssumption(var_types={"x": "int"}, max_loop_iterations=4)
    )
    assert v_cap.status != VerdictStatus.EQUIVALENT
    assert v_cap.status == VerdictStatus.UNKNOWN

    # Same loop within proven bound -> EQUIVALENT
    v_unrolled = compare_functions_cfg(
        f_loop_10, f_direct, DomainAssumption(var_types={"x": "int"}, max_loop_iterations=12)
    )
    assert v_unrolled.status == VerdictStatus.EQUIVALENT


# ---------------------------------------------------------------------------
# 3. Department C: Runtime Intelligence
# ---------------------------------------------------------------------------


def test_dept_c_multithreaded_no_cross_thread_edge_leakage(tmp_path):
    """Verify multi-threaded execution records threads_observed >= 2 and isolates per-thread call stacks."""
    (tmp_path / "mt_app.py").write_text(
        "import threading, time\n"
        "\n"
        "barrier = threading.Barrier(3)\n"
        "\n"
        "def leaf_1(v): return v + 1\n"
        "def leaf_2(v): return v + 2\n"
        "def leaf_3(v): return v + 3\n"
        "\n"
        "def w1():\n"
        "    barrier.wait()\n"
        "    time.sleep(0.01)\n"
        "    return leaf_1(1)\n"
        "\n"
        "def w2():\n"
        "    barrier.wait()\n"
        "    time.sleep(0.005)\n"
        "    return leaf_2(2)\n"
        "\n"
        "def w3():\n"
        "    barrier.wait()\n"
        "    return leaf_3(3)\n"
        "\n"
        "def main():\n"
        "    ts = [threading.Thread(target=f) for f in (w1, w2, w3)]\n"
        "    for t in ts: t.start()\n"
        "    for t in ts: t.join()\n"
        "\n"
        "main()\n",
        encoding="utf-8",
    )
    rec = run_traced(str(tmp_path), entry="mt_app.py", trace_threads=True)
    assert rec.complete is True
    assert rec.threads_observed >= 4
    edges = set(rec.call_edges)
    for w, leaf in (("w1", "leaf_1"), ("w2", "leaf_2"), ("w3", "leaf_3")):
        assert (("mt_app.py", w), ("mt_app.py", leaf)) in edges
        for other_leaf in ("leaf_1", "leaf_2", "leaf_3"):
            if other_leaf != leaf:
                assert (("mt_app.py", w), ("mt_app.py", other_leaf)) not in edges


def test_dept_c_adversarial_secret_redaction_containers_exceptions_and_logs(tmp_path):
    """Verify sk-, ghp_, AKIA, JWT, Bearer, and secret var names are scrubbed everywhere."""
    secrets = {
        "openai": "sk-proj1234567890abcdefghij",
        "github": "ghp_1234567890abcdefghijklmnop",
        "aws": "AKIAIOSFODNN7EXAMPLE",
        "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "bearer": "Bearer topsecretbearertoken12345",
        "pwd": "SuperSecretPasswordValue99",
    }

    (tmp_path / "sec_app.py").write_text(
        "def run_secrets():\n"
        f"    password = {secrets['pwd']!r}\n"
        f"    api_key = {secrets['openai']!r}\n"
        "    bag = {\n"
        f"        'token': {secrets['github']!r},\n"
        "        'nested': (\n"
        f"            [{secrets['aws']!r}, {secrets['jwt']!r}],\n"
        f"            {{{secrets['bearer']!r}}},\n"
        "        ),\n"
        "    }\n"
        "    try:\n"
        f"        raise RuntimeError('leak ' + {secrets['openai']!r} + ' ' + {secrets['aws']!r} + ' ' + {secrets['jwt']!r})\n"
        "    except RuntimeError:\n"
        "        pass\n"
        "    return len(bag)\n"
        "\n"
        "run_secrets()\n",
        encoding="utf-8",
    )

    rec = run_traced(str(tmp_path), entry="sec_app.py", trace_lines=True)
    assert rec.complete is True
    serialized = json.dumps(rec.to_dict())
    for label, sec_val in secrets.items():
        assert sec_val not in serialized, f"Secret {label} leaked in ExecutionRecord!"
    assert "topsecretbearertoken12345" not in serialized

    # Also verify RedactionPolicy & RedactingFilter on logging
    pol = RedactionPolicy()
    nested = {
        "credential": secrets["pwd"],
        "items": [{"sk": secrets["openai"], "gh": secrets["github"]}, (secrets["aws"], secrets["jwt"], secrets["bearer"])],
    }
    redacted_struct = pol.redact_structure(nested)
    assert redacted_struct["credential"] == "[REDACTED]"
    dumped = json.dumps(redacted_struct, default=str)
    for sec_val in secrets.values():
        assert sec_val not in dumped

    filt = RedactingFilter(pol)
    log_rec = logging.LogRecord(
        "tracelens", logging.INFO, __file__, 1,
        "Auth %s %s %s %s", (secrets["openai"], secrets["github"], secrets["aws"], secrets["bearer"]), None
    )
    assert filt.filter(log_rec) is True
    rendered_log = log_rec.getMessage()
    for k in ("openai", "github", "aws", "bearer"):
        assert secrets[k] not in rendered_log


def test_dept_c_corrupt_incomplete_truncated_timed_out_and_caveats(tmp_path):
    """Verify corrupt JSON, truncated, timed-out runs, and observed_vs_guaranteed caveats."""
    runs_dir = tmp_path / ".tracelens" / "runs"
    runs_dir.mkdir(parents=True)
    (runs_dir / "run-0001.json").write_text("{corrupt", encoding="utf-8")
    (runs_dir / "run-0002.json").write_text("[]", encoding="utf-8")

    loaded = load_runs(str(tmp_path))
    assert len(loaded) == 2
    assert all(r.get("corrupt") is True and r["runtime"]["complete"] is False for r in loaded)

    # Timed-out & truncated runs via run_traced
    (tmp_path / "busy.py").write_text(
        "def f(n):\n    return n + 1\nfor i in range(50):\n    f(i)\n",
        encoding="utf-8",
    )
    rec_trunc = run_traced(str(tmp_path), entry="busy.py", limits=ResourceLimits(max_events=2), trace_lines=True)
    assert rec_trunc.truncated is True
    assert "event_cap_reached_truncated" in rec_trunc.missing_event_reasons

    (tmp_path / "slow.py").write_text("import time\ntime.sleep(5)\n", encoding="utf-8")
    rec_to = run_traced(str(tmp_path), entry="slow.py", limits=ResourceLimits(timeout_s=0.25))
    assert rec_to.timed_out is True
    assert rec_to.complete is False

    cmp_corrupt = compare_runs(loaded[0], {"runtime": rec_to.to_dict(), "fingerprint": "x"})
    assert cmp_corrupt["labels"] == ["Insufficient evidence"]
    ovg = cmp_corrupt["observed_vs_guaranteed"]
    assert ovg["claim_scope"] == "observed_executions_only"
    assert ovg["guarantees_program_equivalence"] is False
    assert ovg["isolation_claim"] == "isolation_only_not_security_sandbox"
    assert any("isolation_only_not_security_sandbox" in c for c in ovg["caveats"])


# ---------------------------------------------------------------------------
# 4. Department D: Mutation Intelligence & Synthesis
# ---------------------------------------------------------------------------


@given(
    op=st.sampled_from(["+", "-", "*", "//", "%", "&", "|", "^"]),
    cmp_op=st.sampled_from(["<", "<=", ">", ">=", "==", "!="]),
    const_i=st.integers(min_value=-10, max_value=10),
    const_s=st.sampled_from(["", "abc", "x"]),
    use_slice=st.booleans(),
    use_loop=st.booleans(),
)
@settings(max_examples=40)
def test_dept_d_hypothesis_find_sites_always_produces_valid_python_mutants(
    op: str, cmp_op: str, const_i: int, const_s: str, use_slice: bool, use_loop: bool
):
    """Property check: every site from find_sites on valid functions yields valid compilable Python."""
    body_lines = [
        f"    val = (a {op} {const_i})",
        f"    tag = {const_s!r}",
        "    items = [1, 2, 3]",
        "    if not (a < b):",
        f"        if a {cmp_op} b:",
        "            return val + len(tag)",
    ]
    if use_slice:
        body_lines.append("    part = items[0:2:1]")
        body_lines.append("    val += len(part)")
    if use_loop:
        body_lines.extend(
            [
                "    for i in items:",
                "        if i == 0:",
                "            break",
                "        continue",
            ]
        )
    body_lines.append("    return val")
    src = "def target(a, b):\n" + "\n".join(body_lines) + "\n"

    sites = find_sites(src, None, "prop.py")
    assert len(sites) > 0
    for site in sites:
        res = make_mutant(src, site)
        assert res is not None, f"make_mutant failed for {site}"
        mut_src, _, _, _ = res
        ast.parse(mut_src)
        compile(mut_src, "<mutant>", "exec")


def test_dept_d_strict_mutant_scoring_invariant():
    """Verify assertion_killed_score ONLY counts KILLED / evaluable and never inflates."""
    site = MutationSite("m.py", 0, "op", None, 1, 1, "a + b")

    def _mr(status: MutantStatus) -> MutationResult:
        return MutationResult(site=site, mut_src_segment="a - b", status=status, attributed_tests=("t",))

    base = [_mr(MutantStatus.KILLED), _mr(MutantStatus.SURVIVED)]
    base_score = compute_mutation_score(base)
    assert base_score["assertion_killed_score"] == 50.0

    # Adding CRASHED, TIMEOUT, UNCOVERED, or EQUIVALENT must NEVER inflate assertion_killed_score
    for extra in (MutantStatus.CRASHED, MutantStatus.TIMEOUT, MutantStatus.UNCOVERED, MutantStatus.EQUIVALENT):
        expanded = [*base, _mr(extra), _mr(extra)]
        s = compute_mutation_score(expanded)
        assert s["assertion_killed_score"] < base_score["assertion_killed_score"]
        assert s["assertion_killed_score"] == round(100.0 * 1 / 4, 1)

    # Adding UNSUPPORTED must NOT change assertion_killed_score at all (excluded from evaluable)
    with_unsup = [*base, _mr(MutantStatus.UNSUPPORTED), _mr(MutantStatus.UNSUPPORTED)]
    s_unsup = compute_mutation_score(with_unsup)
    assert s_unsup["evaluable"] == 2
    assert s_unsup["assertion_killed_score"] == 50.0

    # All non-killing failures -> 0.0% assertion_killed_score
    no_kills = [_mr(MutantStatus.CRASHED), _mr(MutantStatus.TIMEOUT), _mr(MutantStatus.UNCOVERED)]
    assert compute_mutation_score(no_kills)["assertion_killed_score"] == 0.0


def test_dept_d_closed_loop_witness_test_synthesis_real_pytest(tmp_path):
    """Verify synthesized tests pass on original code and fail on mutant/regressed code under real pytest."""
    (tmp_path / "tests").mkdir()
    orig_src = (
        "def discount_rate(total):\n"
        "    if total >= 100:\n"
        "        return 20\n"
        "    return 0\n"
    )
    (tmp_path / "pricing.py").write_text(orig_src, encoding="utf-8")
    (tmp_path / "tests" / "test_pricing.py").write_text(
        "from pricing import discount_rate\n"
        "def test_non_boundary():\n"
        "    assert discount_rate(50) == 0\n"
        "    assert discount_rate(150) == 20\n",
        encoding="utf-8",
    )

    sites = find_sites(orig_src, None, "pricing.py")
    cmp_site = next(s for s in sites if s.kind == "cmp")
    line_map, imp, _ = build_coverage(str(tmp_path), "tests", ".", runner="pytest")
    cov = "ALL" if ("pricing.py", cmp_site.lineno) in imp else tuple(line_map.get(("pricing.py", cmp_site.lineno), ()))

    results = run_mutants(
        str(tmp_path), "tests", [(cmp_site, cov)], {"pricing.py": orig_src},
        timeout=5.0, semantic_check=True, runner="pytest",
    )
    assert results[0].status == MutantStatus.SURVIVED
    assert results[0].semantic_verdict is not None
    assert results[0].semantic_verdict.verified_witness == {"total": 100}

    synth_mut = synthesize_tests_from_mutations(str(tmp_path), {"pricing.py": orig_src}, results, framework="pytest")
    assert len(synth_mut) == 1
    st_mut = synth_mut[0]
    assert st_mut.verified_passes_original is True
    assert st_mut.verified_kills_mutant is True

    # Also synthesize from verdict directly and run real pytest independently
    mut_src = make_mutant(orig_src, cmp_site)[0]
    synth_reg = synthesize_regression_tests_from_verdicts(
        [results[0].semantic_verdict],
        "pricing",
        root=str(tmp_path),
        function_name="discount_rate",
        file="pricing.py",
        old_source=orig_src,
        new_source=mut_src,
        framework="pytest",
    )
    assert len(synth_reg) == 1
    assert synth_reg[0].verified_passes_original is True
    assert synth_reg[0].verified_kills_mutant is True

    synth_test_file = tmp_path / "tests" / "test_synth_verify.py"
    synth_test_file.write_text(synth_reg[0].code, encoding="utf-8")

    p_orig = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", str(synth_test_file)],
        cwd=str(tmp_path), capture_output=True, text=True, check=False,
    )
    assert p_orig.returncode == 0

    (tmp_path / "pricing.py").write_text(mut_src, encoding="utf-8")
    try:
        p_mut = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", str(synth_test_file)],
            cwd=str(tmp_path), capture_output=True, text=True, check=False,
        )
        assert p_mut.returncode != 0
    finally:
        (tmp_path / "pricing.py").write_text(orig_src, encoding="utf-8")


# ---------------------------------------------------------------------------
# 5. Department E: Historical Intelligence
# ---------------------------------------------------------------------------


def test_dept_e_git_show_cross_verification_and_bisect_ambiguous_commits(tmp_path):
    """Cross-verify analyze_commit_diff witnesses against raw git show, and bisect with ambiguous commits."""
    _init_git_repo(tmp_path)
    mod = tmp_path / "rules.py"

    mod.write_text(
        "def fee(amount, vip):\n"
        "    if vip:\n"
        "        return 0\n"
        "    if amount >= 100:\n"
        "        return 5\n"
        "    return 15\n",
        encoding="utf-8",
    )
    c0 = _git_commit(tmp_path, "c0 good")

    # c1: introduces divergence (>= -> >)
    mod.write_text(
        "def fee(amount, vip):\n"
        "    if vip:\n"
        "        return 0\n"
        "    if amount > 100:\n"
        "        return 5\n"
        "    return 15\n",
        encoding="utf-8",
    )
    c1 = _git_commit(tmp_path, "c1 introduce boundary shift")

    # c2: unsupported construct -> UNKNOWN/UNSUPPORTED (ambiguous)
    mod.write_text(
        "def fee(amount, vip):\n"
        "    lookup = {k: k for k in range(2)}\n"
        "    if vip:\n"
        "        return len(lookup) - 2\n"
        "    if amount > 100:\n"
        "        return 5\n"
        "    return 15\n",
        encoding="utf-8",
    )
    c2 = _git_commit(tmp_path, "c2 unsupported comprehension")

    # c3: back to liftable diverging version
    mod.write_text(
        "def fee(amount, vip):\n"
        "    if vip:\n"
        "        return 0\n"
        "    if amount > 100:\n"
        "        return 5\n"
        "    return 15\n",
        encoding="utf-8",
    )
    c3 = _git_commit(tmp_path, "c3 restore liftable")

    # Independent git diff & git show verification on c0..c1
    hist = analyze_commit_diff(str(tmp_path), c0, c1)
    assert hist["commit_classification"] == "behavioural_change_verified"
    assert len(hist["regression_candidates"]) == 1
    rc = hist["regression_candidates"][0]
    witness = rc["verified_witness"]

    old_git_src = subprocess.run(
        ["git", "-C", str(tmp_path), "show", f"{c0}:rules.py"],
        check=True, capture_output=True, text=True,
    ).stdout
    new_git_src = subprocess.run(
        ["git", "-C", str(tmp_path), "show", f"{c1}:rules.py"],
        check=True, capture_output=True, text=True,
    ).stdout
    ns_old: dict[str, object] = {}
    ns_new: dict[str, object] = {}
    exec(compile(old_git_src, "<git-old>", "exec"), ns_old)
    exec(compile(new_git_src, "<git-new>", "exec"), ns_new)
    assert ns_old["fee"](**witness) != ns_new["fee"](**witness)

    # Semantic bisect isolates c1 even with ambiguous c2 in range
    bis = semantic_bisect(str(tmp_path), c0, c3, "rules.py", "fee")
    assert c2 in bis.ambiguous_commits
    assert bis.first_bad_commit == c1
    assert bis.verified_witness == {"amount": 100, "vip": False}
    assert bis.witness_snapshot_verified is True

    # Also test ambiguous commit BEFORE introducing commit
    repo2 = tmp_path / "repo2"
    repo2.mkdir()
    _init_git_repo(repo2)
    f2 = repo2 / "gate.py"
    f2.write_text("def allow(x):\n    return x >= 10\n", encoding="utf-8")
    b0 = _git_commit(repo2, "b0 good")
    f2.write_text("def allow(x):\n    d = {i: i for i in range(2)}\n    return x >= 10 + len(d) - 2\n", encoding="utf-8")
    b1 = _git_commit(repo2, "b1 ambiguous")
    f2.write_text("def allow(x):\n    return x > 10\n", encoding="utf-8")
    b2 = _git_commit(repo2, "b2 bad")
    f2.write_text("def allow(x):\n    # comment\n    return x > 10\n", encoding="utf-8")
    b3 = _git_commit(repo2, "b3 bad2")

    bis2 = semantic_bisect(str(repo2), b0, b3, "gate.py", "allow")
    assert b1 in bis2.ambiguous_commits
    assert bis2.first_bad_commit == b2


# ---------------------------------------------------------------------------
# 6. Department F & Platform Security
# ---------------------------------------------------------------------------


def test_dept_f_xss_escaping_pdf_unicode_and_sarif_v2(tmp_path):
    """Verify XSS escaping in HTML, extractable long/Unicode text in PDF, and SARIF v2.1.0 schema."""
    xss_sym = "</script><script>alert('xss')</script><img src=x onerror=alert(1)>"
    xss_file = "pkg/\" onclick=\"alert(1)>.py"
    xss_commit = "deadbeef<svg onload=alert(1)>"

    prov = replace(build_provenance(str(tmp_path)), git_revision=xss_commit)
    finding = CorrelatedFinding(
        finding_id="REC-0001",
        evidence_kind=EvidenceKind.RECOMMENDATION,
        title=f"XSS & Unicode — → ≥ ≤ ≠ {xss_sym}",
        summary=("LongTokenWithoutSpaces_" + "Z" * 180 + " ") * 3 + f" café naïve résumé {xss_sym}",
        file=xss_file,
        lineno=7,
        evidence_id="EV-B-XSS1",
        epistemic_status=EpistemicStatus.INDEPENDENTLY_VERIFIED,
        confidence="high",
        uncertainty_reasons=("Domain bounded ≥ 0",),
    )
    report = CorrelatedReport(
        report_sha256="a" * 64,
        provenance=prov,
        findings=(finding,),
        limitations=("isolation_only_not_security_sandbox",),
        timeline=(
            {
                "seq": 1,
                "timestamp_utc": "2026-12-26T00:00:00Z",
                "commit": xss_commit,
                "department": "E",
                "event_type": "commit_diff",
                "summary": f"Changed {xss_sym}",
                "evidence_ids": ["EV-B-XSS1"],
            },
        ),
        contradictions=(
            {
                "contradiction_id": "CONTRA-1",
                "evidence_ids": ["EV-B-XSS1"],
                "category": "test_contra",
                "summary": f"Contradiction {xss_sym}",
                "severity": "warning",
            },
        ),
    )
    synth = [
        SynthesizedTest(
            name=f"test_{xss_sym}",
            file=xss_file,
            lineno=7,
            function_name=xss_sym,
            witness={"x": xss_sym},
            code=f"assert {xss_sym!r}",
            framework="pytest",
            verified_passes_original=True,
            verified_kills_mutant=True,
        )
    ]

    html_out = render_html_report(
        report,
        synthesized_tests=synth,
        call_edges=[((xss_file, xss_sym), ("b.py", "fn"))],
    )
    assert "<script>alert" not in html_out
    assert "<img src=x onerror=alert(1)>" not in html_out
    assert "<svg onload=alert(1)>" not in html_out
    assert "http://" not in html_out and "https://" not in html_out
    m_json = re.search(r'<script id="tl-summary-data" type="application/json">(.*?)</script>', html_out, flags=re.DOTALL)
    assert m_json is not None and "</script>" not in m_json.group(1)

    pdf_path = tmp_path / "adversarial.pdf"
    render_pdf_report(report, str(pdf_path), synthesized_tests=synth)
    pdf_bytes = pdf_path.read_bytes()
    assert pdf_bytes.startswith(b"%PDF-")
    extracted = _extract_pdf_text_bytes(pdf_bytes)
    assert "Provenance Manifest" in extracted
    assert "LongTokenWithoutSpaces_" in extracted
    assert "caf" in extracted

    sarif = render_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run0 = sarif["runs"][0]
    assert len(run0["tool"]["driver"]["rules"]) >= 1
    assert run0["results"][0]["properties"]["epistemicStatus"] == "independently_verified"


def test_platform_security_traversal_symlink_nul_control_and_git_ref_injection(tmp_path):
    """Verify path traversal, outside symlinks, NUL/control bytes, and git ref injection are rejected."""
    proj = tmp_path / "proj"
    proj.mkdir()
    _init_git_repo(proj)
    (proj / "app.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    _git_commit(proj, "init")

    outside = tmp_path / "outside"
    outside.mkdir()
    secret_f = outside / "secret.py"
    secret_f.write_text("SECRET = 1\n", encoding="utf-8")
    os.symlink(secret_f, proj / "sym_escape.py")
    os.symlink(outside / "dangling.py", proj / "sym_dangling.py")

    for bad_path in ("../outside/secret.py", "../../etc/passwd", "/etc/passwd", "sym_escape.py", "sym_dangling.py", "a\x00b.py"):
        with pytest.raises(ValueError):
            safe_resolve_under(str(proj), bad_path)

    for bad_rel in ("../x.py", "/etc/passwd", "a\x00b.py", "a\nb.py", "a\x1fb.py", "a\x7fb.py"):
        with pytest.raises(ValueError):
            validate_rel_path(bad_rel)

    for bad_ref in ("--upload-pack=evil", "-c", "HEAD..main", "main branch", "HEAD\x00", "HEAD@{0}", "main.lock"):
        with pytest.raises(ValueError):
            validate_git_ref(bad_ref)
        with pytest.raises(RuntimeError):
            changed_lines(str(proj), base=bad_ref)
        with pytest.raises(RuntimeError):
            get_file_at_revision(str(proj), bad_ref, "app.py")
        with pytest.raises(ValueError):
            analyze_commit_diff(str(proj), bad_ref, "HEAD")
        with pytest.raises(ValueError):
            semantic_bisect(str(proj), bad_ref, "HEAD", "app.py", "f")
        with pytest.raises(ValueError):
            run_investigation(str(proj), base_rev=bad_ref, head_rev="HEAD")

    with pytest.raises(ValueError, match="escapes project root"):
        run_traced(str(proj), entry="sym_escape.py")
    with pytest.raises(ValueError, match="escapes project root"):
        run_investigation(str(proj), entry="sym_escape.py")


def test_dept_f_non_conflation_consistency(tmp_path):
    """DIFFERENT without corroboration MUST stay unresolved_behavioural_difference, never confirmed_regression."""
    repo = tmp_path / "nc_repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "rules.py").write_text("def gate(x):\n    return x >= 10\n", encoding="utf-8")
    c1 = _git_commit(repo, "v1")
    (repo / "rules.py").write_text("def gate(x):\n    return x > 10\n", encoding="utf-8")
    c2 = _git_commit(repo, "v2")

    inv = run_investigation(str(repo), base_rev=c1, head_rev=c2, read_only=True)
    cats = inv.classification_summary["categories"]
    assert any(item["symbol"] == "gate" for item in cats["unresolved_behavioural_difference"])
    assert cats["confirmed_regression"] == []
    assert cats["intentional_change"] == []
