"""Evaluate behavioural differences against Change-Intent Contracts."""

from __future__ import annotations

import ast
import json
import subprocess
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
from tracelens.semantic.replay import SAFE_REPLAY_BUILTINS, _encode_inputs


def _norm_file(path: str | None) -> str | None:
    if not path or not isinstance(path, str):
        return None
    norm = path.strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm or None


def _norm_symbol(symbol: str | None) -> str | None:
    if not symbol or not isinstance(symbol, str):
        return None
    s = symbol.strip()
    if s.endswith("()"):
        s = s[:-2]
    if ":" in s:
        s = s.split(":", 1)[1]
    return s or None


def _values_equal(a: Any, b: Any) -> bool:
    """Compare Python values while distinguishing bool vs int and nested containers."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return len(a) == len(b) and all(k in b and _values_equal(v, b[k]) for k, v in a.items())
    if isinstance(a, (list, tuple)):
        return len(a) == len(b) and all(_values_equal(x, y) for x, y in zip(a, b))
    return a == b


def _check_postcondition_status(
    postcondition_expr: str,
    inputs: dict[str, Any],
    result_repr: str | None,
) -> tuple[bool, bool, str]:
    """Evaluate a pure postcondition in subprocess, returning (evaluated_ok, passed, msg)."""
    script = (
        "import ast, builtins, json, sys\n"
        "def decode_val(obj):\n"
        "    if isinstance(obj, list):\n"
        "        return [decode_val(x) for x in obj]\n"
        "    if isinstance(obj, dict) and '__tl_type__' in obj:\n"
        "        kind = obj['__tl_type__']\n"
        "        if kind == 'tuple':\n"
        "            return tuple(decode_val(x) for x in obj['items'])\n"
        "        if kind == 'set':\n"
        "            return {decode_val(x) for x in obj['items']}\n"
        "        if kind == 'dict':\n"
        "            return {decode_val(k): decode_val(v) for k, v in obj['items']}\n"
        "    return obj\n"
        "p = json.loads(sys.argv[1])\n"
        "env = {k: decode_val(v) for k, v in p['inputs'].items()}\n"
        "try:\n"
        "    env['result'] = ast.literal_eval(p['result_repr']) if p['result_repr'] is not None else None\n"
        "except (ValueError, SyntaxError) as e:\n"
        "    print(json.dumps({'ok': False, 'err': f'Invalid result_repr: {e}'}))\n"
        "    sys.exit(0)\n"
        "safe_b = {name: getattr(builtins, name) for name in p['allowed_builtins'] if hasattr(builtins, name)}\n"
        "try:\n"
        "    val = bool(eval(compile(p['expr'], '<post>', 'eval'), {'__builtins__': safe_b}, env))\n"
        "    print(json.dumps({'ok': True, 'val': val}))\n"
        "except BaseException as e:\n"
        "    print(json.dumps({'ok': False, 'err': f'{type(e).__name__}: {e}'}))\n"
    )
    try:
        encoded_inputs = _encode_inputs(inputs)
        payload = json.dumps(
            {
                "expr": postcondition_expr,
                "inputs": encoded_inputs,
                "result_repr": result_repr,
                "allowed_builtins": sorted(SAFE_REPLAY_BUILTINS.keys()),
            }
        )
    except (TypeError, ValueError) as exc:
        return False, False, f"Invalid postcondition inputs: {exc}"

    lim = ResourceLimits(timeout_s=3.0, max_memory_mb=128)
    from tracelens._frozen import python_script_cmd
    try:
        proc = subprocess.run(
            python_script_cmd(script, payload, isolated=True),
            capture_output=True,
            text=True,
            timeout=lim.timeout_s,
            stdin=subprocess.DEVNULL,
            env=RedactionPolicy().sanitize_env(),
            preexec_fn=make_posix_rlimit_preexec(lim),
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
        return False, False, f"Postcondition evaluation error: {exc}"

    if proc.returncode != 0:
        return False, False, "Postcondition evaluation failed in subprocess."
    try:
        data = json.loads(proc.stdout.strip())
    except (json.JSONDecodeError, ValueError) as exc:
        return False, False, f"Malformed postcondition output: {exc}"
    if not isinstance(data, dict):
        return False, False, "Malformed postcondition output: expected JSON object."
    if not data.get("ok"):
        return False, False, str(data.get("err", "error"))
    return True, bool(data["val"]), "ok"


def _check_postcondition(
    postcondition_expr: str,
    inputs: dict[str, Any],
    result_repr: str | None,
) -> tuple[bool, str]:
    """Backward-compatible wrapper returning (passed, msg)."""
    eval_ok, passed, msg = _check_postcondition_status(postcondition_expr, inputs, result_repr)
    return (passed if eval_ok else False), msg


def _matches_req(req: IntentRequirement, file_path: str | None, symbol: str) -> bool:
    if req.target_file:
        nf_req = _norm_file(req.target_file)
        nf_cur = _norm_file(file_path)
        if not nf_cur or nf_req != nf_cur:
            return False
    if req.target_symbol:
        ns_req = _norm_symbol(req.target_symbol)
        ns_cur = _norm_symbol(symbol)
        if not ns_cur or ns_req != ns_cur:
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
        unverified_notes: list[str] = []
        req_ids = tuple(r.req_id for r in matching)

        for r in matching:
            if v.status == VerdictStatus.DIFFERENT:
                if r.expected_change is False:
                    violated.append(f"{r.req_id}: expected no behavioural change, but witness {v.verified_witness} diverged.")
                elif r.expected_change is True:
                    satisfied.append(f"{r.req_id}: behavioural change explicitly expected ({r.description}).")
                if r.postcondition_expr:
                    if v.replay_outcome is not None and v.verified_witness is not None:
                        if v.replay_outcome.new_exception is not None:
                            violated.append(f"{r.req_id}: new implementation raised {v.replay_outcome.new_exception}.")
                        else:
                            eval_ok, passed, msg = _check_postcondition_status(
                                r.postcondition_expr,
                                v.verified_witness,
                                v.replay_outcome.new_value_repr,
                            )
                            if not eval_ok:
                                unverified_notes.append(
                                    f"{r.req_id}: postcondition '{r.postcondition_expr}' could not be evaluated ({msg})."
                                )
                            elif passed:
                                satisfied.append(f"{r.req_id}: postcondition '{r.postcondition_expr}' satisfied on witness.")
                            else:
                                violated.append(f"{r.req_id}: postcondition '{r.postcondition_expr}' violated ({msg}).")
                    else:
                        unverified_notes.append(
                            f"{r.req_id}: postcondition '{r.postcondition_expr}' could not be checked without verified_witness/replay_outcome."
                        )

                for ex_idx, ex in enumerate(r.expected_examples):
                    if not isinstance(ex, dict) or "inputs" not in ex or "expected" not in ex:
                        unverified_notes.append(f"{r.req_id}: expected_example[{ex_idx}] malformed.")
                        continue
                    ex_inputs = ex["inputs"]
                    ex_expected = ex["expected"]
                    if (
                        v.verified_witness is not None
                        and v.replay_outcome is not None
                        and isinstance(ex_inputs, dict)
                        and _values_equal(v.verified_witness, ex_inputs)
                    ):
                        if v.replay_outcome.new_exception is not None:
                            violated.append(
                                f"{r.req_id}: expected_example[{ex_idx}] raised {v.replay_outcome.new_exception}, expected {ex_expected!r}."
                            )
                        else:
                            try:
                                actual_val = (
                                    ast.literal_eval(v.replay_outcome.new_value_repr)
                                    if v.replay_outcome.new_value_repr is not None
                                    else None
                                )
                                matched = _values_equal(actual_val, ex_expected)
                            except (ValueError, SyntaxError):
                                matched = v.replay_outcome.new_value_repr == repr(ex_expected)
                            if matched:
                                satisfied.append(
                                    f"{r.req_id}: expected_example[{ex_idx}] matched ({ex_inputs} -> {ex_expected!r})."
                                )
                            else:
                                violated.append(
                                    f"{r.req_id}: expected_example[{ex_idx}] mismatch on {ex_inputs}: "
                                    f"expected {ex_expected!r}, got {v.replay_outcome.new_value_repr}."
                                )
                    else:
                        unverified_notes.append(
                            f"{r.req_id}: expected_example[{ex_idx}] unverified (witness {v.verified_witness} does not match {ex_inputs})."
                        )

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
            expl = "; ".join(unverified_notes) if unverified_notes else "Requirements matched symbol but specified no checkable expectation."

        if unverified_notes and (violated or satisfied):
            expl = f"{expl} ({'; '.join(unverified_notes)})"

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
