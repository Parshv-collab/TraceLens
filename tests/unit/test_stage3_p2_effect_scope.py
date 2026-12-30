"""Stage 3.1 P2 tests: function-scoped, transitive, import-time, alias, global mutation, and dynamic effect analysis."""

from __future__ import annotations

import pathlib

import pytest

from tracelens.contracts import (
    CallerRelationshipKind,
    InputOrigin,
    PropagationEpistemic,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.impact.propagation import propagate_behavioural_impact
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.semantic.diff_runner import compare_callables_sandboxed
from tracelens.semantic.effect_rules import EffectKind
from tracelens.semantic.effect_scope import analyze_callable_effects, analyze_repo_symbol_effects
from tracelens.source.graph import build_project_graph
from tracelens.source.graph_extensions import build_extended_graph_intel


def test_function_scoping_ignores_unrelated_impure_siblings(tmp_path: pathlib.Path) -> None:
    """Impure sibling functions in the same module must not taint pure target functions."""
    old_src = (
        "import subprocess\n"
        "from pathlib import Path\n"
        "TAX_RATE = 5\n"
        "def impure_sibling(path):\n"
        "    subprocess.run(['echo', path])\n"
        "    Path(path).write_text('log')\n"
        "def pure_helper(x):\n"
        "    return x + TAX_RATE\n"
        "def pure_caller(price):\n"
        "    local_buf = []\n"
        "    local_buf.append(pure_helper(price))\n"
        "    return local_buf[0] * (2 if price >= 100 else 1)\n"
    )
    new_src = old_src.replace("price >= 100", "price > 100")

    prof = analyze_callable_effects(new_src, "pure_caller")
    assert not prof.has_blocking_sinks
    assert not prof.has_state_mutation
    assert not prof.has_unresolved_dynamic

    prof_imp = analyze_callable_effects(new_src, "impure_sibling")
    assert prof_imp.has_blocking_sinks
    assert {f.kind for f in prof_imp.blocking_sinks} == {EffectKind.EXTERNAL_IO}

    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    v = compare_callables_sandboxed(old_src, new_src, func_name="pure_caller", sandbox=sb, observed_inputs=[{"price": 100}])
    assert v.status == VerdictStatus.DIFFERENT
    assert v.verified_witness == {"price": 100}


def test_aliased_destructured_rebinding_and_reflection_sinks_detected() -> None:
    """Renamed imports, destructured imports, local aliases, and eval/exec/importlib/getattr are flagged."""
    snippets = [
        ("import os as _o\ndef f(p): _o.unlink(p)", EffectKind.EXTERNAL_IO),
        ("from subprocess import Popen as Spawn\ndef f(c): return Spawn(c)", EffectKind.EXTERNAL_IO),
        ("import requests as rq\ndef f(u):\n    post_fn = rq.post\n    return post_fn(u)", EffectKind.EXTERNAL_IO),
        ("from pathlib import Path as P\ndef f(x):\n    target = P\n    return target(x).open('wb')", EffectKind.EXTERNAL_IO),
        ("def f(s): return eval(s)", EffectKind.DYNAMIC_CODE),
        ("def f(s): exec(s)", EffectKind.DYNAMIC_CODE),
        ("def f(m): return __import__(m)", EffectKind.DYNAMIC_CODE),
        ("import importlib as il\ndef f(m): return il.import_module(m)", EffectKind.DYNAMIC_CODE),
        ("import os\ndef f(a): return getattr(os, a)", EffectKind.DYNAMIC_CODE),
    ]
    for code, expected_kind in snippets:
        prof = analyze_callable_effects(code, "f")
        assert prof.has_blocking_sinks, f"Missed blocking sink in: {code}"
        assert expected_kind in {x.kind for x in prof.blocking_sinks}, f"Expected {expected_kind} in: {code}"


def test_transitive_repo_helpers_decorators_callbacks_and_cycles_resolved(tmp_path: pathlib.Path) -> None:
    """Transitive cross-module helper, decorator, and callback sinks flag callers with full chain; cycles terminate."""
    files = {
        "io_leaf.py": "import sqlite3\ndef persist_row(k):\n    conn = sqlite3.connect(':memory:')\n    return conn\n",
        "mid.py": "from io_leaf import persist_row\ndef audit(k):\n    return persist_row(k)\n",
        "web.py": (
            "from mid import audit\n"
            "def with_audit(fn):\n"
            "    def wrap(x):\n        audit(x)\n        return fn(x)\n"
            "    return wrap\n"
            "@with_audit\n"
            "def endpoint(x):\n    return x + 1\n"
            "def cyc_a(n):\n    return cyc_b(n - 1) if n > 0 else 0\n"
            "def cyc_b(n):\n    return cyc_a(n - 1) if n > 0 else 0\n"
        ),
    }
    graph = build_project_graph(str(tmp_path), files=files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=files)

    p_ep = analyze_repo_symbol_effects("web:endpoint", files, graph=graph, ext_intel=ext)
    assert p_ep.has_blocking_sinks
    chains = [f.call_chain for f in p_ep.blocking_sinks]
    assert any("io_leaf:persist_row" in c and c[0] == "web:endpoint" for c in chains)

    p_cyc = analyze_repo_symbol_effects("web:cyc_a", files, graph=graph, ext_intel=ext)
    assert not p_cyc.has_blocking_sinks
    assert not p_cyc.has_state_mutation


def test_module_import_side_effects_detected_without_flagging_pure_logging(tmp_path: pathlib.Path) -> None:
    """Top-level I/O on imported modules flags callers as IMPORT_EFFECT; logging.getLogger stays clean."""
    files = {
        "bad_boot.py": "import urllib.request as ur\n_PING = ur.urlopen('https://example.invalid')\ndef val(): return 1\n",
        "good_boot.py": "import logging\nimport os\nlogger = logging.getLogger('app')\nLIMIT = 10\ndef cap(x): return min(x, LIMIT)\n",
        "app_bad.py": "from bad_boot import val\ndef run(x): return val() + x\n",
        "app_good.py": "from good_boot import cap\ndef run(x): return cap(x)\n",
    }
    graph = build_project_graph(str(tmp_path), files=files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=files)

    p_bad = analyze_repo_symbol_effects("app_bad:run", files, graph=graph, ext_intel=ext)
    assert p_bad.has_blocking_sinks
    assert any(f.kind == EffectKind.IMPORT_EFFECT for f in p_bad.blocking_sinks)

    p_good = analyze_repo_symbol_effects("app_good:run", files, graph=graph, ext_intel=ext)
    assert not p_good.has_blocking_sinks
    assert not p_good.has_state_mutation


def test_global_mutation_policy_sandbox_execution_and_unknown_on_match(tmp_path: pathlib.Path) -> None:
    """Global-mutating callers execute inside OsSandbox: divergence proves DIFFERENT; match returns UNKNOWN."""
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    old_files = {
        "core.py": "def step(x):\n    return x * 2 if x >= 10 else x\n",
        "stateful.py": (
            "from core import step\n"
            "_COUNTER = 0\n"
            "_LOG = []\n"
            "def mutate_and_return(x):\n"
            "    global _COUNTER\n"
            "    _COUNTER += step(x)\n"
            "    return step(x)\n"
            "def mutate_same_return(x):\n"
            "    _LOG.append(step(x))\n"
            "    return 1\n"
            "def local_mutation_pure(x):\n"
            "    tmp = []\n"
            "    tmp.append(step(x))\n"
            "    return tmp[0]\n"
        ),
    }
    new_files = {**old_files, "core.py": "def step(x):\n    return x * 2 if x > 10 else x\n"}
    graph = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_files)
    sv = SemanticVerdict(
        expr_old=old_files["core.py"], expr_new=new_files["core.py"],
        status=VerdictStatus.DIFFERENT, reason="w", verified_witness={"x": 10},
        input_origin=InputOrigin.STATISTICALLY_INFERRED,
    )
    reps = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext, semantic_verdicts=[sv],
        semantic_metadata=[{"file": "core.py", "symbol": "step", "lineno": 1}],
        old_files=old_files, new_files=new_files, sandbox=sb,
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True),
    )
    by_sym = {c.caller_symbol: c for c in reps[0].caller_impacts}

    # 1. Global mutation where return value also diverges -> DEMONSTRATED_DIVERGENCE
    div = by_sym["stateful:mutate_and_return"]
    assert div.relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE

    # 2. Global mutation where return value matches (1 == 1) -> UNKNOWN (not proven absorbed!)
    same = by_sym["stateful:mutate_same_return"]
    assert same.relationship == CallerRelationshipKind.ACTUAL_INVOCATION
    assert same.propagation_status == PropagationEpistemic.UNKNOWN
    assert "state mutation" in same.uncertainty.lower()

    # 3. Local container mutation stays cleanly observed & absorbed/diverged without state caveat
    loc = by_sym["stateful:local_mutation_pure"]
    assert loc.relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    assert loc.uncertainty == ""

    # 4. Tier 2 diff_runner isolates globals per case and does not leak state across inputs
    t2_old = "_ACC = []\ndef f(x):\n    _ACC.append(x)\n    return len(_ACC)\n"
    t2_new = "_ACC = []\ndef f(x):\n    _ACC.append(x)\n    return len(_ACC)\n"
    t2_res = compare_callables_sandboxed(t2_old, t2_new, func_name="f", sandbox=sb, observed_inputs=[{"x": 1}, {"x": 2}])
    assert t2_res.status == VerdictStatus.UNKNOWN
    assert "state mutation" in t2_res.reason.lower()


def test_unresolved_internal_dispatch_runs_in_sandbox_with_uncertainty(tmp_path: pathlib.Path) -> None:
    """Unresolved internal callback / subscript dispatch runs in OsSandbox, records uncertainty, and blocks equivalence claims."""
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    old_files = {
        "core.py": "def fn(x):\n    return 5 if x == 0 else 1\n",
        "router.py": (
            "from core import fn\n"
            "def _a(v): return fn(v)\n"
            "def _b(v): return 99\n"
            "def dispatch_equal_on_probe(x):\n"
            "    routes = {'go': lambda v: v + 1, 'stay': lambda v: 99}\n"
            "    idx = 'stay'\n"
            "    return routes[idx](fn(x))\n"
            "def invoke_cb(cb, x):\n    return cb(x)\n"
        ),
    }
    new_files = {**old_files, "core.py": "def fn(x):\n    return 7 if x == 0 else 1\n"}

    p_dyn = analyze_repo_symbol_effects("router:dispatch_equal_on_probe", new_files, graph=build_project_graph(str(tmp_path), files=new_files))
    assert not p_dyn.has_blocking_sinks
    assert p_dyn.has_unresolved_dynamic

    p_cb = analyze_callable_effects(old_files["router.py"], "invoke_cb")
    assert not p_cb.has_blocking_sinks
    assert p_cb.has_unresolved_dynamic

    graph = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_files)
    sv = SemanticVerdict(
        expr_old=old_files["core.py"], expr_new=new_files["core.py"],
        status=VerdictStatus.DIFFERENT, reason="w", verified_witness={"x": 0},
        input_origin=InputOrigin.STATISTICALLY_INFERRED,
    )
    reps = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext, semantic_verdicts=[sv],
        semantic_metadata=[{"file": "core.py", "symbol": "fn", "lineno": 1}],
        old_files=old_files, new_files=new_files, sandbox=sb,
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True),
    )
    by_sym = {c.caller_symbol: c for c in reps[0].caller_impacts}
    disp = by_sym["router:dispatch_equal_on_probe"]
    assert disp.propagation_status != PropagationEpistemic.PROVEN
    assert "unresolved" in disp.uncertainty.lower() or "dynamic" in disp.uncertainty.lower()

    # Unknown third-party external calls emit UNRESOLVED_DYNAMIC while pure stdlib helpers stay clean
    ext_files = {
        "pure_lib.py": "import math, os.path\ndef ok(x): return os.path.join('a', str(math.floor(x)))\n",
        "ext_mod.py": "from acme_sdk import send_metric\ndef ping(x): return send_metric(x)\n",
    }
    ext_graph = build_project_graph(str(tmp_path), files=ext_files)
    p_pure = analyze_repo_symbol_effects("pure_lib:ok", ext_files, graph=ext_graph)
    assert not p_pure.has_blocking_sinks and not p_pure.has_state_mutation and not p_pure.has_unresolved_dynamic
    p_ext = analyze_repo_symbol_effects("ext_mod:ping", ext_files, graph=ext_graph)
    assert not p_ext.has_blocking_sinks
    assert p_ext.has_unresolved_dynamic
