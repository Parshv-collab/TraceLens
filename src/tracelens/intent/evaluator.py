"""Evaluate behavioural differences against Change-Intent Contracts."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

from tracelens.contracts import (
    ChangeIntentContract,
    IntentAssessment,
    IntentClassification,
    IntentRequirement,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.security import RedactionPolicy, ResourceLimits, make_posix_rlimit_preexec


def _check_postcondition(
    postcondition_expr: str,
    inputs: dict[str, Any],
    result_repr: str | None,
) -> tuple[bool, str]:
    """Evaluate a pure postcondition expression against `result` and `inputs` in subprocess."""
    script = (
        "import ast, json, sys\n"
        "p = json.loads(sys.argv[1])\n"
        "env = dict(p['inputs'])\n"
        "env['result'] = ast.literal_eval(p['result_repr']) if p['result_repr'] is not None else None\n"
        "try:\n"
        "    val = bool(eval(compile(p['expr'], '<post>', 'eval'), {'__builtins__': {}}, env))\n"
        "    print(json.dumps({'ok': True, 'val': val}))\n"
        "except BaseException as e:\n"
        "    print(json.dumps({'ok': False, 'err': f'{type(e).__name__}: {e}'}))\n"
    )
    payload = json.dumps({"expr": postcondition_expr, "inputs": inputs, "result_repr": result_repr})
    lim = ResourceLimits(timeout_s=3.0, max_memory_mb=128)
    proc = subprocess.run(
        [sys.executable, "-B", "-I", "-c", script, payload],
        capture_output=True,
        text=True,
        timeout=lim.timeout_s,
        stdin=subprocess.DEVNULL,
        env=RedactionPolicy().sanitize_env(),
        preexec_fn=make_posix_rlimit_preexec(lim),
        check=False,
    )
    if proc.returncode != 0:
        return False, "Postcondition evaluation failed in subprocess."
    data = json.loads(proc.stdout.strip())
    if not data.get("ok"):
        return False, str(data.get("err", "error"))
    return bool(data["val"]), "ok"


def _matches_req(req: IntentRequirement, file_path: str | None, symbol: str) -> bool:
    if req.target_file and file_path and req.target_file.replace("\\", "/") != file_path.replace("\\", "/"):
        return False
    if req.target_symbol:
        clean_sym = symbol.rstrip("()")
        if req.target_symbol.rstrip("()") != clean_sym:
            return False
    return True


def evaluate_intent(
    contract: ChangeIntentContract | None,
    verdicts: list[tuple[str | None, str, SemanticVerdict]],
) -> tuple[IntentAssessment, ...]:
    """Classify each (file, symbol, SemanticVerdict) against optional ChangeIntentContract.

    Never infers developer intent when no matching requirement exists.
    """
    assessments: list[IntentAssessment] = []

    for file_path, symbol, v in verdicts:
        ev_ids = (v.evidence_id,) if v.evidence_id else ()
        if v.status in (VerdictStatus.UNKNOWN, VerdictStatus.UNSUPPORTED, VerdictStatus.ERROR):
            assessments.append(
                IntentAssessment(
                    symbol=symbol,
                    file=file_path,
                    semantic_status=v.status.value,
                    classification=IntentClassification.INCONCLUSIVE,
                    explanation=f"Semantic analysis was {v.status.value}: {v.reason}",
                    evidence_ids=ev_ids,
                )
            )
            continue

        if contract is None:
            if v.status == VerdictStatus.DIFFERENT:
                assessments.append(
                    IntentAssessment(
                        symbol=symbol,
                        file=file_path,
                        semantic_status=v.status.value,
                        classification=IntentClassification.DIFFERENT_INTENT_UNKNOWN,
                        explanation="Verified behavioural difference, but no Change-Intent Contract was supplied.",
                        evidence_ids=ev_ids,
                    )
                )
            continue

        matching = [r for r in contract.requirements if _matches_req(r, file_path, symbol)]
        if not matching:
            if v.status == VerdictStatus.DIFFERENT:
                assessments.append(
                    IntentAssessment(
                        symbol=symbol,
                        file=file_path,
                        semantic_status=v.status.value,
                        classification=IntentClassification.DIFFERENT_INTENT_UNKNOWN,
                        explanation="Verified behavioural difference; no matching requirement in contract.",
                        evidence_ids=ev_ids,
                    )
                )
            continue

        # Check for conflicting expected_change flags across matching requirements.
        exp_flags = {r.expected_change for r in matching if r.expected_change is not None}
        if len(exp_flags) > 1:
            assessments.append(
                IntentAssessment(
                    symbol=symbol,
                    file=file_path,
                    semantic_status=v.status.value,
                    classification=IntentClassification.REQUIREMENT_CONFLICT,
                    explanation="Matching requirements disagree on whether behaviour was expected to change.",
                    matched_req_ids=tuple(r.req_id for r in matching),
                    conflicts=("Conflicting expected_change values (True vs False) across requirements.",),
                    evidence_ids=ev_ids,
                )
            )
            continue

        satisfied: list[str] = []
        violated: list[str] = []
        req_ids = tuple(r.req_id for r in matching)

        for r in matching:
            if v.status == VerdictStatus.DIFFERENT:
                if r.expected_change is False:
                    violated.append(f"{r.req_id}: expected no behavioural change, but witness {v.verified_witness} diverged.")
                elif r.expected_change is True:
                    satisfied.append(f"{r.req_id}: behavioural change explicitly expected ({r.description}).")
                if r.postcondition_expr and v.replay_outcome and v.verified_witness is not None:
                    if v.replay_outcome.new_exception is not None:
                        violated.append(f"{r.req_id}: new implementation raised {v.replay_outcome.new_exception}.")
                    else:
                        ok, msg = _check_postcondition(r.postcondition_expr, v.verified_witness, v.replay_outcome.new_value_repr)
                        if ok:
                            satisfied.append(f"{r.req_id}: postcondition '{r.postcondition_expr}' satisfied on witness.")
                        else:
                            violated.append(f"{r.req_id}: postcondition '{r.postcondition_expr}' violated ({msg}).")
            elif v.status == VerdictStatus.EQUIVALENT:
                if r.expected_change is True:
                    violated.append(f"{r.req_id}: expected behaviour change, but implementations are EQUIVALENT.")
                else:
                    satisfied.append(f"{r.req_id}: equivalence preserved.")

        if violated and satisfied and len(matching) > 1:
            cls = IntentClassification.REQUIREMENT_CONFLICT
            expl = "Some requirements were satisfied while others were violated."
        elif violated:
            cls = IntentClassification.POTENTIAL_UNINTENDED_REGRESSION
            expl = "; ".join(violated)
        elif satisfied:
            cls = IntentClassification.INTENDED_CHANGE
            expl = "; ".join(satisfied)
        else:
            cls = IntentClassification.DIFFERENT_INTENT_UNKNOWN if v.status == VerdictStatus.DIFFERENT else IntentClassification.INCONCLUSIVE
            expl = "Requirements matched symbol but specified no checkable expectation."

        assessments.append(
            IntentAssessment(
                symbol=symbol,
                file=file_path,
                semantic_status=v.status.value,
                classification=cls,
                explanation=expl,
                matched_req_ids=req_ids,
                satisfied_checks=tuple(satisfied),
                violated_checks=tuple(violated),
                evidence_ids=ev_ids,
            )
        )

    return tuple(assessments)
