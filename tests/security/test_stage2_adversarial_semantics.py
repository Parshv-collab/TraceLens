"""Stage 2 adversarial semantic correctness & sandboxed Tier 2 differential tests."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import zlib

import pytest

from tracelens.capsule.capsule import export_capsule, replay_capsule
from tracelens.contracts import (
    ChangeIntentContract,
    InputOrigin,
    IntentClassification,
    IntentRequirement,
    ReplayOutcome,
    SemanticVerdict,
    VerdictStatus,
    investigation_result_from_dict,
)
from tracelens.correlation.refactor import verify_refactor
from tracelens.intent.evaluator import evaluate_intent
from tracelens.investigate import run_investigation
from tracelens.reporting.html_report import render_html_report
from tracelens.reporting.pdf_report import render_pdf_report
from tracelens.reporting.sarif import render_sarif
from tracelens.sandbox import OsSandbox
from tracelens.semantic.cfg import compare_functions_cfg
from tracelens.semantic.diff_runner import compare_callables_sandboxed
from tracelens.semantic.function_lift import UnsupportedFunctionError, compare_functions, lift_function


def test_both_branch_overwrite_of_raising_expr_does_not_drop_exception() -> None:
    """If both if/else branches overwrite `y = 1 // x`, function_lift must not drop ZeroDivisionError."""
    old_src = (
        "def f(x):\n"
        "    y = 1 // x\n"
        "    if x > 0:\n"
        "        y = 0\n"
        "    else:\n"
        "        y = 1\n"
        "    return y\n"
    )
    new_src = "def f(x):\n    return 0 if x > 0 else 1\n"

    with pytest.raises(UnsupportedFunctionError):
        lift_function(old_src)

    v = compare_functions(old_src, new_src)
    assert v.status == VerdictStatus.DIFFERENT
    assert v.verified_witness == {"x": 0}


def test_default_parameter_change_with_required_arg_finds_divergence() -> None:
    """Changed default param with required arg causing ZeroDivision on 0 must still probe non-zero."""
    old_src = "def f(a, x=1):\n    return x // a\n"
    new_src = "def f(a, x=2):\n    return x // a\n"

    v = compare_functions_cfg(old_src, new_src)
    assert v.status == VerdictStatus.DIFFERENT
    assert v.verified_witness == {"a": 1}


def test_tier2_sandboxed_diff_supports_decorators_kwonly_generators_async_closures() -> None:
    """Verify Tier 2 sandboxed diff catches divergence across complex Python constructs safely."""
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host; fail-closed tested separately")

    # 1. Decorators preserved (not stripped!)
    dec_old = (
        "def double_out(fn):\n"
        "    return lambda x: fn(x) * 2\n"
        "@double_out\n"
        "def calc(x):\n"
        "    return x + 1\n"
    )
    dec_new = (
        "def triple_out(fn):\n"
        "    return lambda x: fn(x) * 3\n"
        "@triple_out\n"
        "def calc(x):\n"
        "    return x + 1\n"
    )
    v_dec = compare_callables_sandboxed(dec_old, dec_new, func_name="calc", sandbox=sb)
    assert v_dec.status == VerdictStatus.DIFFERENT
    assert v_dec.analysis_tier == "tier2_sandboxed_diff"
    assert v_dec.input_origin == InputOrigin.STATISTICALLY_INFERRED

    # 2. Keyword-only params
    kw_old = "def scale(x, *, factor=2):\n    return x * factor\n"
    kw_new = "def scale(x, *, factor=3):\n    return x * factor\n"
    v_kw = compare_callables_sandboxed(kw_old, kw_new, func_name="scale", sandbox=sb)
    assert v_kw.status == VerdictStatus.DIFFERENT

    # 3. Generators (yield)
    gen_old = "def gen(n):\n    for i in range(n):\n        yield i\n"
    gen_new = "def gen(n):\n    for i in range(n):\n        yield i + 1\n"
    v_gen = compare_callables_sandboxed(gen_old, gen_new, func_name="gen", sandbox=sb)
    assert v_gen.status == VerdictStatus.DIFFERENT

    # 4. Async/await
    async_old = "async def helper(x):\n    return x + 1\nasync def run(x):\n    return await helper(x)\n"
    async_new = "async def helper(x):\n    return x + 2\nasync def run(x):\n    return await helper(x)\n"
    v_async = compare_callables_sandboxed(async_old, async_new, func_name="run", sandbox=sb)
    assert v_async.status == VerdictStatus.DIFFERENT

    # 5. Closures
    cl_old = "def outer(x):\n    def inner(y):\n        return y + 1\n    return inner(x)\n"
    cl_new = "def outer(x):\n    def inner(y):\n        return y + 2\n    return inner(x)\n"
    v_cl = compare_callables_sandboxed(cl_old, cl_new, func_name="outer", sandbox=sb)
    assert v_cl.status == VerdictStatus.DIFFERENT


def test_tier2_sampling_never_claims_equivalent_and_blocks_side_effects_and_no_sandbox(tmp_path: pathlib.Path) -> None:
    """Sampling equal outputs yields UNKNOWN (never EQUIVALENT); missing sandbox/sinks stay UNSUPPORTED."""
    sb = OsSandbox()
    if sb.is_available():
        eq_a = "async def f(x):\n    return (x + 1) + 1\n"
        eq_b = "async def f(x):\n    return x + 2\n"
        v_eq = compare_callables_sandboxed(eq_a, eq_b, func_name="f", sandbox=sb)
        assert v_eq.status == VerdictStatus.UNKNOWN

        sink_a = "import socket\ndef ping(x):\n    return socket.socket()\n"
        sink_b = "def ping(x):\n    return None\n"
        v_sink = compare_callables_sandboxed(sink_a, sink_b, func_name="ping", sandbox=sb)
        assert v_sink.status == VerdictStatus.UNSUPPORTED
        assert v_sink.input_origin == InputOrigin.UNEXECUTABLE

    # Fail closed when sandbox unavailable: never executes host marker file
    marker = tmp_path / "must_not_run.txt"
    broken_sb = OsSandbox(bwrap_path="/nonexistent/bwrap_missing")
    s_a = f"import pathlib\ndef f(x):\n    pathlib.Path({str(marker)!r}).write_text('pwn')\n    return x\n"
    s_b = "def f(x):\n    return x + 1\n"
    v_fail = compare_callables_sandboxed(s_a, s_b, func_name="f", sandbox=broken_sb)
    assert v_fail.status == VerdictStatus.UNSUPPORTED
    assert v_fail.input_origin == InputOrigin.UNEXECUTABLE
    assert not marker.exists()


def test_explicit_contract_requires_verified_violation_not_mere_difference() -> None:
    """Old != New satisfying explicit postcondition must be INTENDED_CHANGE; broken postcondition -> regression."""
    verdict = SemanticVerdict(
        expr_old="old",
        expr_new="new",
        status=VerdictStatus.DIFFERENT,
        reason="Diverged",
        verified_witness={"price": 100},
        replay_outcome=ReplayOutcome(inputs={"price": 100}, old_value_repr="20", new_value_repr="10", diverged=True),
        input_origin=InputOrigin.EXPLICIT_CONTRACT,
    )

    # 1. Satisfied postcondition with expected_change=True -> INTENDED_CHANGE (not violation even though old != new)
    c_ok = ChangeIntentContract(
        contract_id="C1",
        title="Discount cap",
        requirements=(
            IntentRequirement(
                req_id="R1",
                description="Discount must stay non-negative",
                target_file="pricing.py",
                target_symbol="calc",
                expected_change=True,
                postcondition_expr="result >= 0",
            ),
        ),
    )
    a_ok = evaluate_intent(c_ok, [("pricing.py", "calc", verdict)])[0]
    assert a_ok.classification == IntentClassification.INTENDED_CHANGE
    assert a_ok.violated_checks == ()

    # 2. Invalid/uncheckable postcondition expression must NOT produce false contract violation
    c_err = ChangeIntentContract(
        contract_id="C2",
        title="Bad expr",
        requirements=(
            IntentRequirement(
                req_id="R2",
                description="References missing var",
                target_file="pricing.py",
                target_symbol="calc",
                postcondition_expr="missing_var > 0",
            ),
        ),
    )
    a_err = evaluate_intent(c_err, [("pricing.py", "calc", verdict)])[0]
    assert a_err.classification == IntentClassification.DIFFERENT_INTENT_UNKNOWN
    assert a_err.violated_checks == ()

    # 3. Actually verified postcondition failure -> POTENTIAL_UNINTENDED_REGRESSION
    c_bad = ChangeIntentContract(
        contract_id="C3",
        title="Minimum discount",
        requirements=(
            IntentRequirement(
                req_id="R3",
                description="Discount must be >= 15 for price >= 100",
                target_file="pricing.py",
                target_symbol="calc",
                postcondition_expr="result >= 15",
            ),
        ),
    )
    a_bad = evaluate_intent(c_bad, [("pricing.py", "calc", verdict)])[0]
    assert a_bad.classification == IntentClassification.POTENTIAL_UNINTENDED_REGRESSION
    assert len(a_bad.violated_checks) == 1


def test_compare_functions_tier2_fallback_gating() -> None:
    """compare_functions keeps Tier 1 UNSUPPORTED by default and uses OsSandbox only when enabled."""
    async_a = "async def compute(x: int):\n    return x + 1\n"
    async_b = "async def compute(x: int):\n    return x + 2\n"

    t1 = compare_functions(async_a, async_b)
    assert t1.status == VerdictStatus.UNSUPPORTED

    sb = OsSandbox()
    if sb.is_available():
        t2 = compare_functions(async_a, async_b, allow_sandbox_fallback=True, sandbox=sb)
        assert t2.status == VerdictStatus.DIFFERENT
        assert t2.analysis_tier == "tier2_sandboxed_diff"
        assert t2.input_origin == InputOrigin.TYPE_ANNOTATION

    broken_sb = OsSandbox(bwrap_path="/nonexistent/bwrap_missing")
    t2_broken = compare_functions(async_a, async_b, allow_sandbox_fallback=True, sandbox=broken_sb)
    assert t2_broken.status == VerdictStatus.UNSUPPORTED
    assert t2_broken.input_origin == InputOrigin.UNEXECUTABLE


def test_tier2_reachable_through_investigation_pipeline_and_provenance_in_reports(tmp_path: pathlib.Path) -> None:
    """Verify Tier 2 is reached inside run_investigation & provenance survives JSON/PDF/HTML/SARIF/capsule."""
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "async_mod.py").write_text(
        "def double_out(fn):\n"
        "    return lambda x: fn(x) * 2\n\n"
        "async def helper(x: int) -> int:\n"
        "    return x + 1\n\n"
        "@double_out\n"
        "def decorated_calc(x: int) -> int:\n"
        "    return x + 1\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "a@b.c"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "a"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "v1"], cwd=repo, check=True, capture_output=True)

    (repo / "async_mod.py").write_text(
        "def double_out(fn):\n"
        "    return lambda x: fn(x) * 2\n\n"
        "async def helper(x: int) -> int:\n"
        "    return x + 2\n\n"
        "@double_out\n"
        "def decorated_calc(x: int) -> int:\n"
        "    return x + 3\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "commit", "-am", "v2"], cwd=repo, check=True, capture_output=True)

    # 1. verify_refactor reaches Tier 2 on both async def and custom-decorated callable
    ref_items = verify_refactor(str(repo), base_rev="HEAD~1", head_rev="HEAD")
    ref_by_name = {i.function_name: i for i in ref_items}
    assert ref_by_name["helper"].verdict.status == VerdictStatus.DIFFERENT
    assert ref_by_name["helper"].verdict.analysis_tier == "tier2_sandboxed_diff"
    assert ref_by_name["decorated_calc"].verdict.status == VerdictStatus.DIFFERENT
    assert ref_by_name["decorated_calc"].verdict.analysis_tier == "tier2_sandboxed_diff"

    # 2. run_investigation reaches Tier 2 when execution is explicitly authorised while read_only=True preserves repo files
    from tracelens.security import ExecutionPolicy

    inv = run_investigation(str(repo), base_rev="HEAD~1", head_rev="HEAD", read_only=True, policy=ExecutionPolicy(allow_execution=True))
    assert any(sv.analysis_tier == "tier2_sandboxed_diff" and sv.status == VerdictStatus.DIFFERENT for sv in inv.semantic_verdicts)

    rehydrated = investigation_result_from_dict(json.loads(json.dumps(inv.to_dict())))
    assert rehydrated.to_dict() == inv.to_dict()

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    pdf_path = out_dir / "report.pdf"
    cap_path = out_dir / "inv.tlcapsule.json"

    render_pdf_report(inv.correlated_report, str(pdf_path), investigation=inv)
    html_str = render_html_report(inv.correlated_report, investigation=inv)
    sarif_obj = render_sarif(inv.correlated_report, investigation=inv)
    export_capsule(inv, str(cap_path), base_rev="HEAD~1", head_rev="HEAD")

    assert "tier2_sandboxed_diff" in html_str
    assert "type_annotation" in html_str
    sarif_props = [r.get("properties", {}) for r in sarif_obj["runs"][0]["results"]]
    assert any(p.get("analysisTier") == "tier2_sandboxed_diff" and p.get("inputOrigin") == "type_annotation" for p in sarif_props)

    raw_pdf = pdf_path.read_bytes()
    pdf_streams = [
        zlib.decompressobj().decompress(m.group(1)).decode("latin-1", errors="replace")
        for m in re.finditer(rb"stream\r?\n(.*?)endstream", raw_pdf, re.DOTALL)
    ]
    pdf_text = "\n".join(pdf_streams)
    assert "tier2_sandboxed_diff" in pdf_text
    assert "type_annotation" in pdf_text

    replay_res = replay_capsule(str(cap_path))
    assert replay_res["integrity_ok"] is True
    assert replay_res["all_witnesses_confirmed"] is True
    cap_obj = json.loads(cap_path.read_text(encoding="utf-8"))
    cap_verdicts = cap_obj["semantic_verdicts"]
    assert any(sv.get("analysis_tier") == "tier2_sandboxed_diff" and sv.get("input_origin") == "type_annotation" for sv in cap_verdicts)


def test_pre_stage2_stored_investigation_backward_compatibility() -> None:
    """Stored pre-Stage-2 investigation JSON (lacking input_origin/analysis_tier) deserializes cleanly."""
    v2_sample = pathlib.Path("docs/validation/artifacts_v2/orderflow_v2.json")
    raw = json.loads(v2_sample.read_text(encoding="utf-8"))
    restored = investigation_result_from_dict(raw)
    assert restored.investigation_id == raw["investigation_id"]
    assert all(sv.analysis_tier == "tier1_static" for sv in restored.semantic_verdicts)
    assert all(sv.input_origin is None for sv in restored.semantic_verdicts)
