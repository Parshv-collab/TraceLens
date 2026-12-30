"""Phase 2 regression tests: sort inference, runtime seeds, query budget, and Python binding."""

from __future__ import annotations

from tracelens.contracts import DomainAssumption
from tracelens.impact.propagation_ast import analyze_call_site
from tracelens.impact.propagation_binding import bind_call_arguments, extract_callee_signature
from tracelens.impact.propagation_cfg import extract_caller_call_paths
from tracelens.impact.propagation_closure import InversionTargetSpec, analyze_caller_pair
from tracelens.impact.propagation_z3 import solve_caller_cfg_paths
from tracelens.semantic.effect_scope import RepoEffectIndex


def test_reversed_and_chained_comparisons_preserve_bool_sort_and_var_types() -> None:
    """Reversed/chained comparisons preserve bool vs int; DomainAssumption.var_types holds in Tier A/B."""
    rev = analyze_call_site("def c(flag, x):\n    if True == flag:\n        return callee(x)\n    return 0\n", "c", "callee", ("x",), {"x": 5})
    assert rev.caller_input == {"flag": True, "x": 5}
    assert type(rev.caller_input["flag"]) is bool

    rev_ne = analyze_call_site("def c(flag, x):\n    if False != flag:\n        return callee(x)\n    return 0\n", "c", "callee", ("x",), {"x": 5})
    assert rev_ne.caller_input is not None and type(rev_ne.caller_input["flag"]) is bool and rev_ne.caller_input["flag"] is True

    chained_id = analyze_call_site("def c(a, b, x):\n    if False is a is b:\n        return callee(x)\n    return 0\n", "c", "callee", ("x",), {"x": 5})
    assert chained_id.caller_input == {"a": False, "b": False, "x": 5}
    assert type(chained_id.caller_input["a"]) is bool and type(chained_id.caller_input["b"]) is bool

    chained_range = analyze_call_site("def c(a, x):\n    if 10 <= a <= 10:\n        return callee(x)\n    return 0\n", "c", "callee", ("x",), {"x": 5})
    assert chained_range.inversion_status == "cfg_z3_unique"
    assert chained_range.caller_input == {"a": 10, "x": 5}

    # Tier A & Tier B must obey DomainAssumption.var_types strictly (bool != int)
    tier_a_mismatch = analyze_call_site(
        "def c(x):\n    return callee(x)\n", "c", "callee", ("x",), {"x": True},
        dom=DomainAssumption(var_types={"x": "int"}),
    )
    assert tier_a_mismatch.caller_input is None

    tier_b_mismatch = analyze_call_site(
        "def c(t, x):\n    if t >= 0:\n        return callee(x)\n    return 0\n",
        "c", "callee", ("p",), {"p": 1}, dom=DomainAssumption(var_types={"x": "str"}),
    )
    assert tier_b_mismatch.caller_input is None


def test_runtime_seeds_constrain_solver_and_reject_incompatible_snapshot_reuse() -> None:
    """Seeds resolve ambiguity/guards before arbitrary Z3 completion, surface conflicts, and never leak."""
    # 1. Irrelevant or superseded seed still lets unique query succeed
    uniq = analyze_call_site(
        "def c(x):\n    return callee(x)\n", "c", "callee", ("p",), {"p": 10},
        runtime_seeds={"x": 999, "extra_ignored": 42},
    )
    assert uniq.inversion_status == "direct" and uniq.caller_input == {"x": 10}

    # 2. Ambiguous linear relation resolved by relevant runtime seed
    amb_resolved = analyze_call_site(
        "def c(a, b):\n    return callee(a + b)\n", "c", "callee", ("p",), {"p": 10},
        runtime_seeds={"b": 4},
    )
    assert amb_resolved.caller_input == {"a": 6, "b": 4}
    prov = {p.param: p for p in amb_resolved.param_provenance}
    assert prov["b"].source == "runtime_seeded" and prov["b"].is_unique is False
    assert prov["a"].source == "uniquely_determined"

    # 3. Guarded non-unique parameter takes seeded value instead of arbitrary Z3 model completion
    guard_seeded = analyze_call_site(
        "def c(tier, price):\n    if tier >= 2:\n        return callee(price)\n    return 0\n",
        "c", "callee", ("p",), {"p": 100}, runtime_seeds={"tier": 7},
    )
    assert guard_seeded.caller_input == {"tier": 7, "price": 100}
    assert {p.param: p.source for p in guard_seeded.param_provenance}["tier"] == "runtime_seeded"

    # 4. Conflicting seeds return AMBIGUOUS / record conflict rather than false UNSAT
    conflict_amb = analyze_call_site(
        "def c(a, b):\n    return callee(a + b)\n", "c", "callee", ("p",), {"p": 10},
        runtime_seeds={"a": 3, "b": 4},
    )
    assert conflict_amb.caller_input is None
    assert conflict_amb.exhaustive_unreachable is False
    assert conflict_amb.inversion_status != "cfg_unsat_unreachable"
    assert conflict_amb.diagnostics.get("diagnostics")

    conflict_guard = analyze_call_site(
        "def c(tier, price):\n    if tier >= 2:\n        return callee(price)\n    return 0\n",
        "c", "callee", ("p",), {"p": 100}, runtime_seeds={"tier": 0},
    )
    assert conflict_guard.exhaustive_unreachable is False
    assert any("seed" in d for d in conflict_guard.diagnostics.get("diagnostics", ()))

    # 5. Seeds observed on changed new snapshot must not leak into old snapshot
    old_t = {"core.py": "def callee(x):\n    return x\n", "c.py": "from core import callee\ndef run(a):\n    return callee(a)\n"}
    new_t = {"core.py": "def callee(x):\n    return x + 1\n", "c.py": "from core import callee\ndef run(a, b):\n    return callee(a + b)\n"}
    dual = analyze_caller_pair(
        caller_sym="c:run", caller_file="c.py", callee_sym="core:callee", callee_file="core.py",
        old_tree=old_t, new_tree=new_t, old_eff=RepoEffectIndex(old_t), new_eff=RepoEffectIndex(new_t),
        old_target=InversionTargetSpec(witness={"x": 10}), new_target=InversionTargetSpec(witness={"x": 10}),
        runtime_seeds={"b": 4}, old_runtime_seeds={},
    )
    assert dual.shared_reused is False
    assert dual.old_analysis.caller_input == {"a": 10}
    assert dual.new_analysis.caller_input == {"a": 6, "b": 4}


def test_query_budget_searches_past_non_unique_for_unique_and_flags_exhaustion() -> None:
    """Solver prefers later unique site over earlier non-unique guard and distinguishes budget cap from UNSAT."""
    prefer_unique_src = (
        "def caller(tier, price):\n"
        "    if tier >= 2:\n"
        "        return callee(price)\n"
        "    if tier == 1:\n"
        "        return callee(price)\n"
        "    return 0\n"
    )
    res = analyze_call_site(prefer_unique_src, "caller", "callee", ("p",), {"p": 100})
    assert res.inversion_status == "cfg_z3_unique"
    assert res.caller_input == {"tier": 1, "price": 100}

    # Budget cap of 1 leaves 2nd site unexamined -> UNSAT on site 1 must NOT become cfg_unsat_unreachable
    capped_src = (
        "def caller(tier, price):\n"
        "    if tier < 0:\n"
        "        return callee(price - price - 1)\n"
        "    if tier == 1:\n"
        "        return callee(price)\n"
        "    return 0\n"
    )
    csig = extract_callee_signature("def callee(p):\n    return p\n", "callee")
    assert csig is not None
    cfg = extract_caller_call_paths(capped_src, "caller", "callee", csig, {"p"})
    assert cfg is not None and len(cfg.call_sites) == 2
    capped_out = solve_caller_cfg_paths(capped_src, "caller", cfg, {"p": 100}, max_queries=1)
    assert capped_out.exhaustive_unreachable is False
    assert capped_out.inversion_status != "cfg_unsat_unreachable"
    assert capped_out.budget_exhausted is True


def test_full_python_parameter_binding_and_helper_kwonly_preservation() -> None:
    """Verify full Python parameter categories, invalid bindings, and helper parameter forwarding."""
    import ast

    sig = extract_callee_signature(
        "def target(pos_o, /, mid, opt=5, *, kw_req, kw_opt='ok'):\n    return mid\n",
        "target",
    )
    assert sig is not None
    call_ok = ast.parse("target(1, mid=x, kw_req=z)").body[0].value  # type: ignore[attr-defined]
    b_ok = bind_call_arguments(call_ok, sig, {"pos_o", "mid", "opt", "kw_req", "kw_opt"})
    assert b_ok.status == "ok" and set(b_ok.bound_args) == {"pos_o", "mid", "opt", "kw_req", "kw_opt"}

    call_missing_kw = ast.parse("target(1, 2)").body[0].value  # type: ignore[attr-defined]
    assert bind_call_arguments(call_missing_kw, sig, {"mid"}).status == "missing_required"

    call_posonly_kw = ast.parse("target(pos_o=1, mid=2, kw_req=3)").body[0].value  # type: ignore[attr-defined]
    assert bind_call_arguments(call_posonly_kw, sig, {"mid"}).status == "invalid_kw_for_posonly"

    # Helper with kwonly + default preserves both args when invoked via keyword/positional mix
    old_t = {
        "core.py": "def callee(x):\n    return 1 if x == 30 else 0\n",
        "helpers.py": "from core import callee\ndef fwd(a, *, b=10, c=2): return callee((a + b) * c)\n",
        "entry.py": "from helpers import fwd\ndef run(v): return fwd(v, b=5)\n",
    }
    dual = analyze_caller_pair(
        caller_sym="entry:run", caller_file="entry.py", callee_sym="core:callee", callee_file="core.py",
        old_tree=old_t, new_tree={**old_t, "core.py": "def callee(x):\n    return 2 if x == 30 else 0\n"},
        old_eff=RepoEffectIndex(old_t), new_eff=RepoEffectIndex(old_t),
        old_target=InversionTargetSpec(witness={"x": 30}), new_target=InversionTargetSpec(witness={"x": 30}),
    )
    assert dual.new_analysis.caller_input == {"v": 10}
