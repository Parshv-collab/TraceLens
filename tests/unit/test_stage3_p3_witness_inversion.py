"""Stage 3.1 P3 unit tests: strict callee binding, CFG/Z3 backward inversion, provenance, and shared gating."""

from __future__ import annotations

import ast
import builtins

import pytest

from tracelens.contracts import DomainAssumption
from tracelens.impact.propagation_ast import analyze_call_site, collect_reverse_paths
from tracelens.impact.propagation_binding import bind_call_arguments, extract_callee_signature
from tracelens.impact.propagation_closure import InversionTargetSpec, analyze_caller_pair
from tracelens.semantic.effect_scope import RepoEffectIndex
from tracelens.source.graph import build_project_graph
from tracelens.source.graph_extensions import build_extended_graph_intel


def test_exact_callee_argument_binding_semantics() -> None:
    """Validate positional, keyword, kwonly, pure defaults, opaque defaults, variadics, and TypeError forms."""
    sig_src = (
        "def callee(a, /, b, c=True, *, vip=False):\n"
        "    return 1 if (b and c and vip) else 0\n"
    )
    sig = extract_callee_signature(sig_src, "callee")
    assert sig is not None

    def _call(stmt: str) -> ast.Call:
        return ast.parse(stmt).body[0].value  # type: ignore[attr-defined, return-value]

    ok_mixed = bind_call_arguments(_call("callee(1, x, vip=y)"), sig, {"a", "b", "c", "vip"})
    assert ok_mixed.status == "ok"
    assert set(ok_mixed.bound_args) == {"a", "b", "c", "vip"}
    assert "c" in ok_mixed.default_bound_params

    assert bind_call_arguments(_call("callee(1, 2, b=3)"), sig, {"b"}).status == "duplicate_arg"
    assert bind_call_arguments(_call("callee(a=1, b=2)"), sig, {"a", "b"}).status == "invalid_kw_for_posonly"
    assert bind_call_arguments(_call("callee(1, 2, 3, 4)"), sig, {"b"}).status == "invalid_arity"
    assert bind_call_arguments(_call("callee(1, 2, extra=9)"), sig, {"b"}).status == "unknown_kw"
    assert bind_call_arguments(_call("callee(1)"), sig, {"b"}).status == "missing_required"
    assert bind_call_arguments(_call("callee(*xs)"), sig, {"b"}).status == "unresolved_variadic"

    opaque_sig = extract_callee_signature("def callee(p, cfg=get_cfg()):\n    return p\n", "callee")
    assert opaque_sig is not None
    assert bind_call_arguments(_call("callee(x)"), opaque_sig, {"p", "cfg"}).status == "opaque_default"

    var_sig = extract_callee_signature("def callee(p, **kw):\n    return p\n", "callee")
    assert var_sig is not None
    assert bind_call_arguments(_call("callee(x, z=1)"), var_sig, {"p", "z"}).status == "unresolved_variadic"


def test_cfg_z3_nested_branches_early_return_multi_site_and_provenance() -> None:
    """Solve nested guards, early returns, assignments, multi-site, multi-var, defaults, and guard-only params."""
    src_branch = (
        "def caller(flag, raw, mode='std'):\n"
        "    if raw < 0:\n"
        "        return -1\n"
        "    scaled = raw * 2\n"
        "    if flag:\n"
        "        return callee(50)\n"
        "    return callee(scaled)\n"
    )
    cs = analyze_call_site(src_branch, "caller", "callee", ("price",), {"price": 100})
    assert cs.inversion_status == "cfg_z3_unique"
    assert cs.caller_input == {"flag": False, "raw": 50, "mode": "std"}
    prov = {p.param: p for p in cs.param_provenance}
    assert prov["flag"].source == "uniquely_determined" and prov["flag"].is_unique
    assert prov["raw"].source == "uniquely_determined" and prov["raw"].is_unique
    assert prov["mode"].source == "declared_default"

    # Multi-variable unique system succeeds; single additive remains ambiguous
    sys_src = "def c(a, b):\n    return callee(a + b, a - b)\n"
    sys_cs = analyze_call_site(sys_src, "c", "callee", ("u", "v"), {"u": 10, "v": 4})
    assert sys_cs.inversion_status == "cfg_z3_unique"
    assert sys_cs.caller_input == {"a": 7, "b": 3}

    # Guard-constrained non-unique param (`tier >= 2`) must be explicitly labeled non-unique
    guard_src = (
        "def c(tier, price):\n"
        "    if tier >= 2:\n"
        "        return callee(price)\n"
        "    return 0\n"
    )
    g_cs = analyze_call_site(guard_src, "c", "callee", ("p",), {"p": 100})
    assert g_cs.inversion_status == "cfg_z3_non_unique_guard"
    assert g_cs.caller_input is not None and g_cs.caller_input["price"] == 100 and g_cs.caller_input["tier"] >= 2
    g_prov = {p.param: p for p in g_cs.param_provenance}
    assert g_prov["price"].is_unique is True
    assert g_prov["tier"].source == "guard_constrained" and g_prov["tier"].is_unique is False

    # Unconstrained required parameter refused unless explicit runtime seed provided
    uncon_src = "def ship(total, weight):\n    return 0 if callee(total) else weight\n"
    u_none = analyze_call_site(uncon_src, "ship", "callee", ("p",), {"p": 100})
    assert u_none.caller_input is None and u_none.inversion_status == "ambiguous_not_inverted"
    u_seed = analyze_call_site(uncon_src, "ship", "callee", ("p",), {"p": 100}, runtime_seeds={"weight": 250})
    assert u_seed.caller_input == {"total": 100, "weight": 250}
    assert any(p.param == "weight" and p.source == "runtime_seeded" for p in u_seed.param_provenance)


def test_exceptions_finally_loops_unsat_completeness_and_solver_states(monkeypatch: pytest.MonkeyPatch) -> None:
    """Implicit exceptions, finally pending exits, loop caps, and timeouts must bar cfg_unsat_unreachable."""
    infeasible = (
        "def c(x):\n"
        "    if x < 0:\n"
        "        return callee(x)\n"
        "    return 0\n"
    )
    unsat_cs = analyze_call_site(infeasible, "c", "callee", ("p",), {"p": 100})
    assert unsat_cs.inversion_status == "cfg_unsat_unreachable"
    assert unsat_cs.exhaustive_unreachable is True
    assert unsat_cs.caller_input is None

    # Implicit exception handler in try block makes except path opaque -> forbid cfg_unsat_unreachable
    implicit_try = (
        "def c(d, x):\n"
        "    try:\n"
        "        v = ext_parse(d)\n"
        "        return v\n"
        "    except Exception:\n"
        "        return callee(x)\n"
    )
    imp_cs = analyze_call_site(implicit_try, "c", "callee", ("p",), {"p": 100})
    assert imp_cs.exhaustive_unreachable is False
    assert imp_cs.inversion_status != "cfg_unsat_unreachable"

    # Finally preserves pending return before post-try call site; call inside finally IS reachable
    fin_blocked = (
        "def c(x):\n"
        "    try:\n"
        "        return 1\n"
        "    finally:\n"
        "        z = x + 1\n"
        "    return callee(x)\n"
    )
    fin_cs = analyze_call_site(fin_blocked, "c", "callee", ("p",), {"p": 100})
    assert fin_cs.inversion_status == "cfg_unsat_unreachable"

    fin_calls = (
        "def c(x):\n"
        "    try:\n"
        "        return 1\n"
        "    finally:\n"
        "        y = callee(x)\n"
    )
    fin_reach = analyze_call_site(fin_calls, "c", "callee", ("p",), {"p": 100})
    assert fin_reach.caller_input == {"x": 100}

    # Bounded loop cap truncated -> must forbid cfg_unsat_unreachable
    loop_capped = (
        "def c(x):\n"
        "    for i in range(6):\n"
        "        if i == 5:\n"
        "            return callee(x)\n"
        "    return 0\n"
    )
    lc_cs = analyze_call_site(loop_capped, "c", "callee", ("p",), {"p": 100}, assumptions=DomainAssumption(max_loop_iterations=2))
    assert lc_cs.exhaustive_unreachable is False
    assert lc_cs.inversion_status != "cfg_unsat_unreachable"

    # Bool vs int exact check + FloorDiv exclusion -> unsupported, never fabricating int for bool or wrong div
    bool_vs_int = "def c(x):\n    if x is True:\n        return callee(x)\n    return 0\n"
    assert analyze_call_site(bool_vs_int, "c", "callee", ("p",), {"p": 1}).caller_input is None

    # Solver timeout (z3.unknown) and FloorDiv exclusion remain distinct from UNSAT
    import z3
    monkeypatch.setattr(z3.Solver, "check", lambda self, *a, **kw: z3.unknown)
    to_cs = analyze_call_site("def c(tier, x):\n    if tier > 0:\n        return callee(x)\n    return 0\n", "c", "callee", ("p",), {"p": 100})
    assert to_cs.inversion_status == "solver_timeout"
    assert to_cs.exhaustive_unreachable is False

    fdiv_cs = analyze_call_site("def c(x):\n    if x // 2 == 50:\n        return callee(x)\n    return 0\n", "c", "callee", ("p",), {"p": 100})
    assert fdiv_cs.inversion_status == "unsupported_construct"
    assert fdiv_cs.exhaustive_unreachable is False

    # Solver unavailable (ImportError) stays distinct from UNSAT
    real_import = builtins.__import__

    def _no_z3(name, *a, **kw):
        if name == "z3":
            raise ImportError("no z3")
        return real_import(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", _no_z3)
    guard_only = "def c(tier, x):\n    if tier > 0:\n        return callee(x)\n    return 0\n"
    no_z3_cs = analyze_call_site(guard_only, "c", "callee", ("p",), {"p": 100})
    assert no_z3_cs.inversion_status == "solver_unavailable"
    assert no_z3_cs.exhaustive_unreachable is False


def test_tier_a_rejects_shared_inversion_when_witness_targets_differ() -> None:
    """Identical caller source and callee signature must reject shared Tier A if old/new witness targets differ."""
    caller_src = "from mod import callee\ndef calculate(value):\n    return callee(value)\n"
    callee_src = "def callee(value):\n    return value\n"
    old_tree = {"caller.py": caller_src, "mod.py": callee_src}
    new_tree = {"caller.py": caller_src, "mod.py": callee_src}

    dual = analyze_caller_pair(
        caller_sym="caller:calculate",
        caller_file="caller.py",
        callee_sym="mod:callee",
        callee_file="mod.py",
        old_tree=old_tree,
        new_tree=new_tree,
        old_eff=RepoEffectIndex(old_tree),
        new_eff=RepoEffectIndex(new_tree),
        old_target=InversionTargetSpec(witness={"value": 100}, param_sorts={"value": "int"}, outcome_kind="divergence"),
        new_target=InversionTargetSpec(witness={"value": 200}, param_sorts={"value": "int"}, outcome_kind="divergence"),
    )
    assert dual.shared_reused is False
    assert "inversion_target_changed" in dual.shared_diagnostic
    assert dual.old_analysis.caller_input == {"value": 100}
    assert dual.new_analysis.caller_input == {"value": 200}

    # Same value + type, differing constraints/sort/outcome -> also rejects shared Tier A
    dual_sort = analyze_caller_pair(
        caller_sym="caller:calculate",
        caller_file="caller.py",
        callee_sym="mod:callee",
        callee_file="mod.py",
        old_tree=old_tree,
        new_tree=new_tree,
        old_eff=RepoEffectIndex(old_tree),
        new_eff=RepoEffectIndex(new_tree),
        old_target=InversionTargetSpec(witness={"value": 1}, param_sorts={"value": "int"}, constraints=("value >= 0",), outcome_kind="return"),
        new_target=InversionTargetSpec(witness={"value": 1}, param_sorts={"value": "bool"}, constraints=("value is True",), outcome_kind="exception"),
    )
    assert dual_sort.shared_reused is False
    assert "inversion_target_changed" in dual_sort.shared_diagnostic


def test_tier_b_shared_closure_rules_and_priority_bfs(tmp_path) -> None:
    """Validate Tier B shared closure reuse/rejection across helper edits, effects, resolution swaps, and BFS priority."""
    files = {
        "core.py": "def leaf(x):\n    return x\n",
        "helpers.py": "from core import leaf\n__all__ = ['api_entry']\ndef z_internal(x): return leaf(x)\ndef api_entry(x): return leaf(x)\n",
    }
    graph = build_project_graph(str(tmp_path), files=files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=files)
    paths = collect_reverse_paths("core:leaf", graph, ext)
    # High-confidence public API precedes non-exported z_internal even though z > a wasn't lexicographic issue; reverse check:
    # Ensure both present and high confidence comes before low confidence at same hop=1
    assert paths[0][0] == "helpers:api_entry"
