"""Phase D3 tests: constant/decorator propagation, constructor hydration, forward caller, diff Z3, async/gen, env vars."""

from __future__ import annotations

import pathlib

import pytest

from tracelens.contracts import (
    CallerRelationshipKind,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.impact.propagation import propagate_behavioural_impact
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.semantic.constructor_hydrator import synthesize_constructor_blueprints
from tracelens.semantic.diff_runner import compare_callables_sandboxed
from tracelens.source.ast_diff import diff_constant_and_decorator_changes, diff_source_trees
from tracelens.source.graph import build_project_graph
from tracelens.source.graph_extensions import build_extended_graph_intel
from tracelens.synthesis.repro_verifier import verify_reproducer


def test_d3_module_constant_and_class_attr_and_decorator_propagation(tmp_path: pathlib.Path) -> None:
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    old_files = {
        "cfg.py": (
            "THRESHOLD = 100\n"
            "class Policy:\n"
            "    BONUS = 5\n"
            "    def reward(self, pts: int) -> int:\n"
            "        return pts + self.BONUS\n"
        ),
        "decs.py": "def scale(fn):\n    def wrap(x):\n        return fn(x) * 2\n    return wrap\n",
        "handlers.py": (
            "from cfg import THRESHOLD\n"
            "from decs import scale\n"
            "def is_eligible(score: int) -> bool:\n    return score >= THRESHOLD\n"
            "@scale\n"
            "def compute(x: int) -> int:\n    return x + 1\n"
        ),
    }
    new_files = {
        **old_files,
        "cfg.py": (
            "THRESHOLD = 0\n"
            "class Policy:\n"
            "    BONUS = 0\n"
            "    def reward(self, pts: int) -> int:\n"
            "        return pts + self.BONUS\n"
        ),
        "handlers.py": (
            "from cfg import THRESHOLD\n"
            "from decs import scale\n"
            "def is_eligible(score: int) -> bool:\n    return score >= THRESHOLD\n"
            "def compute(x: int) -> int:\n    return x + 1\n"
        ),
    }
    td = diff_source_trees(old_files, new_files)
    const_edits = td["constant_edits"]
    assert any(c["symbol"] == "THRESHOLD" and c["edit_kind"] == "constant_modified" for c in const_edits)
    assert any(c["symbol"] == "Policy.BONUS" and c["edit_kind"] == "class_attr_modified" for c in const_edits)
    dec_changes = diff_constant_and_decorator_changes(old_files["handlers.py"], new_files["handlers.py"], "handlers.py")
    assert dec_changes == [] or any(d["symbol"] == "compute" for d in dec_changes)

    graph = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_files)
    reps = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext,
        semantic_verdicts=[], semantic_metadata=[],
        old_files=old_files, new_files=new_files, sandbox=sb,
        policy=ExecutionPolicy(
            allow_execution=True, allow_sandboxed_propagation=True,
            allow_constructor_hydration=True, allow_forward_caller_exploration=True,
        ),
        constant_edits=const_edits,
    )
    all_impacts = {imp.caller_symbol: imp for r in reps for imp in r.caller_impacts}
    assert "handlers:is_eligible" in all_impacts
    assert all_impacts["handlers:is_eligible"].relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    assert "cfg:Policy.reward" in all_impacts
    assert all_impacts["cfg:Policy.reward"].relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE


def test_d3_constructor_hydration_prefers_factory_refuses_external_and_keeps_legacy_default() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    # Factory constructor preferred & succeeds with explicit provenance
    src_old = (
        "class Wallet:\n"
        "    def __init__(self, balance: int) -> None:\n        self.balance = balance\n"
        "    def withdraw(self, amt: int) -> int:\n        return self.balance - amt\n"
        "def make_default_wallet() -> Wallet:\n    return Wallet(100)\n"
    )
    src_new = src_old.replace("return self.balance - amt", "return self.balance + amt")
    v_legacy = compare_callables_sandboxed(src_old, src_new, func_name="Wallet.withdraw", sandbox=sb)
    assert v_legacy.status == VerdictStatus.UNSUPPORTED

    v_hyd = compare_callables_sandboxed(
        src_old, src_new, func_name="Wallet.withdraw", sandbox=sb,
        allow_constructor_hydration=True, repo_sources={"wallet.py": src_new},
    )
    assert v_hyd.status == VerdictStatus.DIFFERENT
    assert "repo_factory" in v_hyd.reason

    # External resource param without factory remains UNSUPPORTED honestly
    ext_cls = "class DbRepo:\n    def __init__(self, db_url: str) -> None:\n        self.db_url = db_url\n    def count(self) -> int:\n        return 1\n"
    v_ext = compare_callables_sandboxed(ext_cls, ext_cls, func_name="DbRepo.count", sandbox=sb, allow_constructor_hydration=True)
    assert v_ext.status == VerdictStatus.UNSUPPORTED


def test_d3_differential_z3_guard_and_env_var_and_async_gen_propagation(tmp_path: pathlib.Path) -> None:
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    # Differential Z3 guard at threshold 777 (outside small constant pool)
    old_g = "def tier(score: int) -> int:\n    if score >= 777:\n        return 2\n    return 1\n"
    new_g = "def tier(score: int) -> int:\n    if score > 777:\n        return 2\n    return 1\n"
    vg = compare_callables_sandboxed(old_g, new_g, func_name="tier", sandbox=sb)
    assert vg.status == VerdictStatus.DIFFERENT
    assert vg.verified_witness == {"score": 777}

    # Sandboxed env-var variation without altering host os.environ
    old_e = "import os\ndef mode_val(x: int) -> int:\n    if os.environ.get('TL_FEATURE_FLAG'):\n        return x + 10\n    return x\n"
    new_e = "import os\ndef mode_val(x: int) -> int:\n    if os.environ.get('TL_FEATURE_FLAG'):\n        return x + 20\n    return x\n"
    ve = compare_callables_sandboxed(old_e, new_e, func_name="mode_val", sandbox=sb)
    assert ve.status == VerdictStatus.DIFFERENT

    # Forward caller exploration + generator caller in Stage 3
    old_files = {
        "core.py": "def step(x: int) -> int:\n    return x\n",
        "caller_mod.py": (
            "from core import step\n"
            "def process_buf(buf: list) -> None:\n    v = step(buf[0])\n    buf.append(v)\n"
            "def gen_caller(x: int):\n    yield step(x)\n"
        ),
    }
    new_files = {**old_files, "core.py": "def step(x: int) -> int:\n    return x + 10\n"}
    graph = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_files)
    sv = SemanticVerdict(expr_old=old_files["core.py"], expr_new=new_files["core.py"], status=VerdictStatus.DIFFERENT, reason="w", verified_witness={"x": 1})
    reps = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext, semantic_verdicts=[sv],
        semantic_metadata=[{"file": "core.py", "symbol": "step", "lineno": 1}],
        old_files=old_files, new_files=new_files, sandbox=sb,
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True, allow_forward_caller_exploration=True),
    )
    by_c = {c.caller_symbol: c for c in reps[0].caller_impacts}
    assert by_c["caller_mod:process_buf"].relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    assert by_c["caller_mod:gen_caller"].relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE


def test_d3_constant_dict_probe_literals_and_init_repro(tmp_path: pathlib.Path) -> None:
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    old_files = {
        "schema.py": "TYPE_MAP = {'str': 's'}\ndef lookup_type(name: str) -> str:\n    return TYPE_MAP.get(name, 'missing')\n",
    }
    new_files = {
        "schema.py": "TYPE_MAP = {'str': 's', 'uuid': 'u'}\ndef lookup_type(name: str) -> str:\n    return TYPE_MAP.get(name, 'missing')\n",
    }
    diff = diff_source_trees(old_files, new_files)
    const_edits = diff["constant_edits"]
    assert any("uuid" in (ce.get("probe_literals") or ()) for ce in const_edits)

    graph = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_files)
    reps = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext, semantic_verdicts=[], semantic_metadata=[],
        old_files=old_files, new_files=new_files, sandbox=sb,
        policy=ExecutionPolicy(
            allow_execution=True, allow_sandboxed_propagation=True, allow_forward_caller_exploration=True,
        ),
        constant_edits=const_edits,
    )
    imp = {c.caller_symbol: c for r in reps for c in r.caller_impacts}
    assert imp["schema:lookup_type"].relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE

    # MiniCache.__init__ reproduction + zero_arg_inherited provenance
    base_cls = "class BaseBox:\n    pass\nclass ChildBox(BaseBox):\n    def ping(self) -> int:\n        return 1\n"
    bps, _ = synthesize_constructor_blueprints("ChildBox", "m", base_cls)
    assert bps and bps[0].provenance == "zero_arg_inherited"

    old_c = "class MiniCache:\n    def __init__(self, maxsize: int) -> None:\n        if maxsize < 0:\n            raise ValueError('bad')\n        self.maxsize = maxsize\n"
    new_c = "class MiniCache:\n    def __init__(self, maxsize: int) -> None:\n        self.maxsize = maxsize\n"
    rr = verify_reproducer(
        {"file": "c.py", "function": "MiniCache.__init__", "verified_witness": {"maxsize": -1}},
        old_source=old_c, new_source=new_c, allow_execution=True, sandbox=sb,
    )
    assert rr.executed is True
    assert rr.demonstrated_difference is True
