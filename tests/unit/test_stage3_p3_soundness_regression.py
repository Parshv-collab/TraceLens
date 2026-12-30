"""Phase 1 regression tests: UNSAT gating, helper expansion, expr guards, methods, try/except."""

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
from tracelens.impact.propagation_ast import analyze_call_site
from tracelens.impact.propagation_binding import extract_callee_signature
from tracelens.impact.propagation_cfg_models import ExtractedCallerCfg, SolverPathStatus
from tracelens.impact.propagation_closure import InversionTargetSpec, analyze_caller_pair
from tracelens.impact.propagation_compare import build_sandbox_outcome_record
from tracelens.impact.propagation_z3 import solve_caller_cfg_paths
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.semantic.effect_scope import RepoEffectIndex
from tracelens.source.graph import build_project_graph
from tracelens.source.graph_extensions import build_extended_graph_intel


def _sv(old_src: str, new_src: str, witness: dict[str, object]) -> SemanticVerdict:
    return SemanticVerdict(
        expr_old=old_src, expr_new=new_src, status=VerdictStatus.DIFFERENT,
        reason="w", verified_witness=witness, input_origin=InputOrigin.STATISTICALLY_INFERRED,
    )


def test_empty_cfg_and_incomplete_paths_never_claim_cfg_unsat_unreachable() -> None:
    """Empty call sites, mixed unmodelled paths, and opaque helpers must forbid UNSAT proof."""
    empty_out = solve_caller_cfg_paths(
        "def caller(x):\n    return 0\n",
        "caller",
        ExtractedCallerCfg(call_sites=()),
        {"x": 10},
    )
    assert empty_out.inversion_status != "cfg_unsat_unreachable"
    assert empty_out.exhaustive_unreachable is False
    assert empty_out.status in (SolverPathStatus.UNKNOWN, SolverPathStatus.AMBIGUOUS, SolverPathStatus.UNSUPPORTED)

    no_calls = analyze_call_site("def caller(x):\n    return x + 1\n", "caller", "callee", ("x",), {"x": 10})
    assert no_calls.exhaustive_unreachable is False
    assert no_calls.inversion_status == "not_attempted"

    mixed_src = (
        "def caller(x, y):\n"
        "    if x < 0:\n"
        "        return callee(x)\n"
        "    if y > 0:\n"
        "        return unknown_helper(y)\n"
        "    return 0\n"
    )
    mixed = analyze_call_site(mixed_src, "caller", "callee", ("p",), {"p": 10})
    assert mixed.exhaustive_unreachable is False
    assert mixed.inversion_status != "cfg_unsat_unreachable"

    genuine_unsat = analyze_call_site(
        "def caller(x):\n    if x < 0:\n        return callee(x)\n    return 0\n",
        "caller", "callee", ("p",), {"p": 10},
    )
    assert genuine_unsat.inversion_status == "cfg_unsat_unreachable"
    assert genuine_unsat.exhaustive_unreachable is True


def test_helper_expansion_dotted_keyword_default_kwonly_variadic_and_depth_cap() -> None:
    """Supported wrappers solve accurately; unexpanded/variadic/depth-capped helpers stay uncertain."""
    base_core = "def callee(x):\n    return 1 if x == 20 else 0\n"
    new_core = "def callee(x):\n    return 2 if x == 20 else 0\n"

    cases = [
        (
            "dotted",
            {
                "core.py": base_core,
                "helpers.py": "from core import callee\ndef helper(v): return callee(v)\n",
                "entry.py": "import helpers\ndef run(v): return helpers.helper(v)\n",
            },
            {"v": 20},
        ),
        (
            "keyword",
            {
                "core.py": base_core,
                "helpers.py": "from core import callee\ndef helper(v, k=2): return callee(v * k)\n",
                "entry.py": "from helpers import helper\ndef run(v): return helper(v=v)\n",
            },
            {"v": 10},
        ),
        (
            "defaulted",
            {
                "core.py": base_core,
                "helpers.py": "from core import callee\ndef helper(v, scale=2): return callee(v * scale)\n",
                "entry.py": "from helpers import helper\ndef run(v): return helper(v)\n",
            },
            {"v": 10},
        ),
        (
            "kwonly",
            {
                "core.py": base_core,
                "helpers.py": "from core import callee\ndef helper(v, *, scale=2): return callee(v * scale)\n",
                "entry.py": "from helpers import helper\ndef run(v): return helper(v, scale=4)\n",
            },
            {"v": 5},
        ),
    ]
    for label, old_t, expected_in in cases:
        new_t = {**old_t, "core.py": new_core}
        dual = analyze_caller_pair(
            caller_sym="entry:run", caller_file="entry.py", callee_sym="core:callee", callee_file="core.py",
            old_tree=old_t, new_tree=new_t, old_eff=RepoEffectIndex(old_t), new_eff=RepoEffectIndex(new_t),
            old_target=InversionTargetSpec(witness={"x": 20}), new_target=InversionTargetSpec(witness={"x": 20}),
        )
        assert dual.new_analysis.exhaustive_unreachable is False, label
        assert dual.new_analysis.caller_input == expected_in, label

    # Depth-capped 3-hop helper chain must NOT claim cfg_unsat_unreachable
    deep_old = {
        "core.py": base_core,
        "h3.py": "from core import callee\ndef f3(v): return callee(v)\n",
        "h2.py": "from h3 import f3\ndef f2(v): return f3(v)\n",
        "h1.py": "from h2 import f2\ndef f1(v): return f2(v)\n",
        "entry.py": "from h1 import f1\ndef run(v): return f1(v)\n",
    }
    deep_new = {**deep_old, "core.py": new_core}
    deep_dual = analyze_caller_pair(
        caller_sym="entry:run", caller_file="entry.py", callee_sym="core:callee", callee_file="core.py",
        old_tree=deep_old, new_tree=deep_new, old_eff=RepoEffectIndex(deep_old), new_eff=RepoEffectIndex(deep_new),
        old_target=InversionTargetSpec(witness={"x": 20}), new_target=InversionTargetSpec(witness={"x": 20}),
    )
    assert deep_dual.new_analysis.inversion_status != "cfg_unsat_unreachable"
    assert deep_dual.new_analysis.exhaustive_unreachable is False
    assert deep_dual.new_analysis.arg_mapping_summary

    # Variadic helper call and arity-mismatch wrapper must stay uncertain, never UNSAT
    var_old = {
        "core.py": base_core,
        "helpers.py": "from core import callee\ndef helper(v, *extra): return callee(v)\n",
        "entry.py": "from helpers import helper\ndef run(v): return helper(v, 1)\n",
    }
    var_dual = analyze_caller_pair(
        caller_sym="entry:run", caller_file="entry.py", callee_sym="core:callee", callee_file="core.py",
        old_tree=var_old, new_tree={**var_old, "core.py": new_core},
        old_eff=RepoEffectIndex(var_old), new_eff=RepoEffectIndex(var_old),
        old_target=InversionTargetSpec(witness={"x": 20}), new_target=InversionTargetSpec(witness={"x": 20}),
    )
    assert var_dual.new_analysis.inversion_status != "cfg_unsat_unreachable"
    assert var_dual.new_analysis.exhaustive_unreachable is False


def test_conditional_short_circuit_lambda_and_comprehension_execution() -> None:
    """Distinguish definite, conditional, dead, deferred, and indeterminate call expressions."""
    assert analyze_call_site("def c(x):\n    return callee(x)\n", "c", "callee", ("x",), {"x": 5}).caller_input == {"x": 5}

    cond_miss = analyze_call_site("def c(x):\n    return callee(x) if x < 0 else 0\n", "c", "callee", ("x",), {"x": 5})
    assert cond_miss.caller_input is None
    cond_hit = analyze_call_site("def c(x):\n    return callee(x) if x < 0 else 0\n", "c", "callee", ("x",), {"x": -5})
    assert cond_hit.caller_input == {"x": -5}

    bool_guard = analyze_call_site("def c(flag, x):\n    return flag and callee(x)\n", "c", "callee", ("x",), {"x": 5})
    assert bool_guard.caller_input == {"flag": True, "x": 5} or bool_guard.caller_input == {"flag": 1, "x": 5}

    dead_ifexp = analyze_call_site("def c(x):\n    return callee(x) if False else 0\n", "c", "callee", ("x",), {"x": 5})
    dead_bool = analyze_call_site("def c(x):\n    return False and callee(x)\n", "c", "callee", ("x",), {"x": 5})
    dead_comp = analyze_call_site("def c(x):\n    return [callee(x) for _ in []]\n", "c", "callee", ("x",), {"x": 5})
    for cs in (dead_ifexp, dead_bool, dead_comp):
        assert cs.caller_input is None

    deferred_lam = analyze_call_site("def c(x):\n    fn = lambda: callee(x)\n    return 0\n", "c", "callee", ("x",), {"x": 5})
    assert deferred_lam.caller_input is None and deferred_lam.exhaustive_unreachable is False
    assert "deferred" in deferred_lam.inversion_status

    indet_comp = analyze_call_site("def c(x, values):\n    return [callee(x) for _ in values]\n", "c", "callee", ("x",), {"x": 5})
    assert indet_comp.caller_input is None and indet_comp.exhaustive_unreachable is False
    assert indet_comp.inversion_status != "direct"


def test_method_classification_dispatch_and_top_level_self_cls(tmp_path: pathlib.Path) -> None:
    """Top-level self/cls params are preserved; static/class methods invoke; instance methods never falsely match."""
    sig_top_self = extract_callee_signature("def top_fn(self, value):\n    return self + value\n", "top_fn")
    sig_top_cls = extract_callee_signature("def top_fn(cls, value):\n    return value\n", "top_fn")
    assert sig_top_self is not None and sig_top_self.is_method is False and sig_top_self.all_named_params == ("self", "value")
    assert sig_top_cls is not None and sig_top_cls.is_method is False and sig_top_cls.all_named_params == ("cls", "value")

    cs_top = analyze_call_site("def top_fn(cls, value):\n    return callee(value)\n", "top_fn", "callee", ("p",), {"p": 100}, runtime_seeds={"cls": "cfg"})
    assert cs_top.caller_input == {"cls": "cfg", "value": 100}

    sig_inst = extract_callee_signature("class B:\n    def m(self, price):\n        return price\n", "B.m")
    sig_cls = extract_callee_signature("class B:\n    @classmethod\n    def m(cls, price):\n        return price\n", "B.m")
    sig_stat = extract_callee_signature("class B:\n    @staticmethod\n    def m(self, price):\n        return self + price\n", "B.m")
    assert sig_inst and sig_inst.is_method and sig_inst.method_kind == "instance" and sig_inst.all_named_params == ("price",)
    assert sig_cls and sig_cls.is_method and sig_cls.method_kind == "classmethod" and sig_cls.all_named_params == ("price",)
    assert sig_stat and sig_stat.is_method and sig_stat.method_kind == "staticmethod" and sig_stat.all_named_params == ("self", "price")

    # Setup/dispatch failure inside build_sandbox_outcome_record must NEVER yield EXPERIMENTALLY_OBSERVED
    disp_fail = build_sandbox_outcome_record(
        {"caller_symbol": "m:C.f", "caller_file": "m.py", "caller_lineno": 1, "hop_distance": 1, "call_path": ("c:g", "m:C.f"), "public_api_evidence": (), "public_api_confidence": "none"},
        arg_mapping_summary="p <- price", inversion_status="direct", caller_input={"price": 100}, witness_origin=InputOrigin.STATISTICALLY_INFERRED,
        payload={
            "old": {"ok": False, "dispatch_error": True, "invoked": False, "exc_type": "builtins.AttributeError", "exc_short": "AttributeError", "args_serializable": True, "exc_args": [{"t": "str", "v": "missing"}]},
            "new": {"ok": False, "dispatch_error": True, "invoked": False, "exc_type": "builtins.AttributeError", "exc_short": "AttributeError", "args_serializable": True, "exc_args": [{"t": "str", "v": "missing"}]},
        },
    )
    assert disp_fail.propagation_status != PropagationEpistemic.EXPERIMENTALLY_OBSERVED
    assert disp_fail.relationship == CallerRelationshipKind.POSSIBLE_INVOCATION

    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    old_f = {
        "core.py": "def discount(p):\n    return p // 5 if p >= 100 else 0\n",
        "billing.py": (
            "from core import discount\n"
            "class Billing:\n"
            "    def inst_charge(self, price):\n        return price - discount(price)\n"
            "    @classmethod\n"
            "    def cls_charge(cls, price):\n        return price - discount(price)\n"
            "    @staticmethod\n"
            "    def stat_charge(price):\n        return price - discount(price)\n"
        ),
    }
    new_f = {**old_f, "core.py": "def discount(p):\n    return p // 5 if p > 100 else 0\n"}
    g = build_project_graph(str(tmp_path), files=new_f)
    ext = build_extended_graph_intel(str(tmp_path), g, files=new_f)
    reps = propagate_behavioural_impact(
        str(tmp_path), graph=g, ext_intel=ext, semantic_verdicts=[_sv(old_f["core.py"], new_f["core.py"], {"p": 100})],
        semantic_metadata=[{"file": "core.py", "symbol": "discount", "lineno": 1}],
        old_files=old_f, new_files=new_f, sandbox=sb, policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True),
    )
    by_sym = {c.caller_symbol: c for c in reps[0].caller_impacts}
    assert by_sym["billing:Billing.inst_charge"].propagation_status == PropagationEpistemic.UNSUPPORTED
    assert by_sym["billing:Billing.cls_charge"].relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    assert by_sym["billing:Billing.stat_charge"].relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE


def test_try_except_handler_fallthrough_and_finally_pending_exits() -> None:
    """Implicit/explicit handler assignments flow into post-try and finally without silent drop."""
    explicit_src = (
        "def caller(flag, x):\n"
        "    y = x\n"
        "    try:\n"
        "        if flag:\n"
        "            raise ValueError('bad')\n"
        "    except ValueError:\n"
        "        y = x * 2\n"
        "    return callee(y)\n"
    )
    exp_cs = analyze_call_site(explicit_src, "caller", "callee", ("y",), {"y": 20})
    assert exp_cs.caller_input in ({"flag": False, "x": 20}, {"flag": True, "x": 10})

    implicit_src = (
        "def caller(d, x):\n"
        "    y = 0\n"
        "    try:\n"
        "        d[0]\n"
        "    except KeyError:\n"
        "        y = x * 2\n"
        "    except IndexError:\n"
        "        y = x + 5\n"
        "    finally:\n"
        "        z = y\n"
        "    return callee(z)\n"
    )
    from tracelens.impact.propagation_binding import signature_from_param_tuple
    from tracelens.impact.propagation_cfg import extract_caller_call_paths

    cfg = extract_caller_call_paths(implicit_src, "caller", "callee", signature_from_param_tuple("callee", ("y",)), {"y"})
    assert cfg is not None
    # Normal path kept y=0 plus two handler fallthrough paths yielding z=x*2 and z=x+5
    bound_srcs = sorted({s.bound_exprs["y"].__class__.__name__ + ":" + str(getattr(s.bound_exprs["y"], "value", "")) for s in cfg.call_sites if "y" in s.bound_exprs})
    assert len(cfg.call_sites) >= 3, bound_srcs
    assert cfg.has_opaque_exception_paths is True
    # Pending return before finally must still visit call inside finally while blocking post-try calls
    pending_src = (
        "def caller(x):\n"
        "    try:\n"
        "        return 1\n"
        "    finally:\n"
        "        y = callee(x)\n"
        "    return callee(x + 99)\n"
    )
    pen_cs = analyze_call_site(pending_src, "caller", "callee", ("p",), {"p": 10})
    assert pen_cs.caller_input == {"x": 10}
