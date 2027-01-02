"""Lossless typed outcome comparison and display formatting for Stage 3.1 propagation."""

from __future__ import annotations

import json
import math
import struct
from dataclasses import dataclass
from typing import Any

from tracelens.contracts import (
    CallerImpactRecord,
    CallerRelationshipKind,
    InputOrigin,
    ParamProvenance,
    PropagationEpistemic,
)
from tracelens.semantic.effect_rules import EffectKind, FunctionEffectProfile

CHILD_TYPED_ENCODER_SRC = r"""
def _canonical_sort_key(item):
    return json.dumps(item, sort_keys=True, separators=(',', ':'))

def _encode_typed(val, depth=0, seen=None, max_depth=32):
    if seen is None:
        seen = set()
    if depth > max_depth:
        return {'serializable': False, 'reason': 'max_depth_exceeded', 'value_type': type(val).__qualname__}
    if val is None:
        return {'serializable': True, 'data': {'t': 'none'}}
    t = type(val)
    if t is bool:
        return {'serializable': True, 'data': {'t': 'bool', 'v': val}}
    if t is int:
        return {'serializable': True, 'data': {'t': 'int', 'v': str(val)}}
    if t is float:
        if math.isnan(val):
            return {'serializable': True, 'data': {'t': 'float_nan'}}
        return {'serializable': True, 'data': {'t': 'float_bits', 'v': struct.pack('!d', val).hex()}}
    if t is str:
        return {'serializable': True, 'data': {'t': 'str', 'v': val}}
    if t is bytes:
        return {'serializable': True, 'data': {'t': 'bytes', 'v': val.hex()}}
    if t in (list, tuple, set, frozenset, dict):
        vid = id(val)
        if vid in seen:
            return {'serializable': False, 'reason': 'cyclic_container', 'value_type': t.__qualname__}
        seen.add(vid)
        try:
            if t in (list, tuple):
                items = []
                for x in val:
                    sub = _encode_typed(x, depth + 1, seen, max_depth)
                    if not sub['serializable']:
                        return sub
                    items.append(sub['data'])
                return {'serializable': True, 'data': {'t': 'list' if t is list else 'tuple', 'v': items}}
            if t in (set, frozenset):
                items = []
                for x in val:
                    sub = _encode_typed(x, depth + 1, seen, max_depth)
                    if not sub['serializable']:
                        return sub
                    items.append(sub['data'])
                items.sort(key=_canonical_sort_key)
                return {'serializable': True, 'data': {'t': 'set' if t is set else 'frozenset', 'v': items}}
            pairs = []
            for k, v in val.items():
                ek = _encode_typed(k, depth + 1, seen, max_depth)
                if not ek['serializable']:
                    return ek
                ev = _encode_typed(v, depth + 1, seen, max_depth)
                if not ev['serializable']:
                    return ev
                pairs.append([ek['data'], ev['data']])
            pairs.sort(key=_canonical_sort_key)
            return {'serializable': True, 'data': {'t': 'dict', 'v': pairs}}
        finally:
            seen.remove(vid)
    mod = getattr(t, '__module__', '') or ''
    qname = f'{mod}.{t.__qualname__}' if mod else t.__qualname__
    return {'serializable': False, 'reason': 'unsupported_type', 'value_type': qname}
"""


@dataclass(frozen=True)
class OutcomeComparison:
    """Typed comparison decision between isolated old and new executions."""

    comparable: bool
    diverged: bool
    expected_display: str
    observed_display: str
    reason: str = ""


def format_typed_data(data: dict[str, Any] | None) -> str:
    """Render deterministic human/report string from typed encoding without calling custom repr."""
    if not isinstance(data, dict):
        return "None"
    tag = data.get("t")
    if tag == "none":
        return "None"
    if tag == "bool":
        return "True" if data.get("v") else "False"
    if tag == "int":
        return str(data.get("v"))
    if tag == "float_nan":
        return "nan"
    if tag == "float_bits":
        val = struct.unpack("!d", bytes.fromhex(str(data.get("v", "0" * 16))))[0]
        return "-0.0" if (val == 0.0 and math.copysign(1.0, val) < 0) else repr(val)
    if tag == "str":
        return repr(str(data.get("v", "")))
    if tag == "bytes":
        return repr(bytes.fromhex(str(data.get("v", ""))))
    if tag == "list":
        return f"[{', '.join(format_typed_data(x) for x in data.get('v') or ())}]"
    if tag == "tuple":
        elts = [format_typed_data(x) for x in data.get("v") or ()]
        inner = f"{elts[0]}," if len(elts) == 1 else ", ".join(elts)
        return f"({inner})"
    if tag in ("set", "frozenset"):
        elts = ", ".join(format_typed_data(x) for x in data.get("v") or ())
        return f"{{{elts}}}" if tag == "set" else f"frozenset({{{elts}}})"
    if tag == "dict":
        items = [f"{format_typed_data(k)}: {format_typed_data(v)}" for k, v in data.get("v") or ()]
        return f"{{{', '.join(items)}}}"
    if tag == "unserializable":
        return f"<unserialisable:{data.get('value_type', 'object')}>"
    return str(data)


def _format_side_outcome(side: dict[str, Any]) -> str:
    if side.get("ok"):
        if not side.get("serializable"):
            return f"<unserialisable:{side.get('value_type', 'object')}>"
        return format_typed_data(side.get("data"))
    exc_short = str(side.get("exc_short") or side.get("exc_type") or "Exception")
    args = [format_typed_data(a) for a in (side.get("exc_args") or ())]
    return f"{exc_short}({', '.join(args)})"


def compare_isolated_outcomes(r_old: dict[str, Any], r_new: dict[str, Any]) -> OutcomeComparison:
    """Compare old/new worker outputs conservatively without unsafe repr() assumptions."""
    exp_s = _format_side_outcome(r_old)
    obs_s = _format_side_outcome(r_new)
    if bool(r_old.get("ok")) != bool(r_new.get("ok")):
        return OutcomeComparison(True, True, exp_s, obs_s, "Return vs exception divergence.")
    if not r_old.get("ok"):
        t_old, t_new = r_old.get("exc_type"), r_new.get("exc_type")
        if t_old != t_new:
            return OutcomeComparison(True, True, exp_s, obs_s, f"Exception type changed ({t_old} vs {t_new}).")
        if not (r_old.get("args_serializable") and r_new.get("args_serializable")):
            return OutcomeComparison(
                False, False, exp_s, obs_s,
                f"Both sides raised {t_old} with non-serialisable arguments; cannot verify equality.",
            )
        same_args = json.dumps(r_old.get("exc_args"), sort_keys=True) == json.dumps(r_new.get("exc_args"), sort_keys=True)
        return OutcomeComparison(True, not same_args, exp_s, obs_s, "" if same_args else "Exception args differ.")
    if not (r_old.get("serializable") and r_new.get("serializable")):
        return OutcomeComparison(
            False, False, exp_s, obs_s,
            f"Non-serialisable return value ({r_old.get('value_type')} vs {r_new.get('value_type')}) cannot be compared without custom repr().",
        )
    if (r_old.get("warnings") or ()) != (r_new.get("warnings") or ()):
        return OutcomeComparison(True, True, exp_s, obs_s, "Warnings differed between old and new execution.")
    if json.dumps(r_old.get("mutated_args") or {}, sort_keys=True) != json.dumps(r_new.get("mutated_args") or {}, sort_keys=True):
        return OutcomeComparison(True, True, exp_s, obs_s, "Mutated argument state differed between old and new execution.")
    same_val = json.dumps(r_old.get("data"), sort_keys=True) == json.dumps(r_new.get("data"), sort_keys=True)
    if not same_val:
        return OutcomeComparison(True, True, exp_s, obs_s, "Typed values differ.")
    if r_old.get("state_incomplete") or r_new.get("state_incomplete"):
        keys = sorted(set(r_old.get("state_incomplete_keys") or ()) | set(r_new.get("state_incomplete_keys") or ()))
        return OutcomeComparison(False, False, exp_s, obs_s, f"Incomplete state snapshot ({', '.join(keys) or 'unserialisable'}); cannot verify equivalence.")
    return OutcomeComparison(True, False, exp_s, obs_s, "")


def _apply_effect_caveats(
    rel: CallerRelationshipKind, epistemic: PropagationEpistemic, scope: str | None,
    diverged: bool, effect_profile: FunctionEffectProfile | None,
) -> tuple[CallerRelationshipKind, PropagationEpistemic, str | None, str]:
    if effect_profile is None:
        return rel, epistemic, scope, ""
    notes: list[str] = []
    if not diverged and effect_profile.has_state_mutation:
        epistemic = PropagationEpistemic.UNKNOWN
        scope = None
        notes.append(
            f"Global/nonlocal state mutations detected ({effect_profile.format_chains({EffectKind.GLOBAL_MUTATION})}); "
            "return-value equality alone cannot confirm identical observable behaviour."
        )
    if effect_profile.has_unresolved_dynamic:
        notes.append(
            f"Unresolved dynamic dispatch ({effect_profile.format_chains({EffectKind.UNRESOLVED_DYNAMIC})}); "
            "matching output cannot establish general equivalence."
        )
    return rel, epistemic, scope, " ".join(notes)


def _dispatch_error_record(
    base_args: dict[str, Any], cmp: OutcomeComparison, common: dict[str, Any],
) -> CallerImpactRecord:
    return CallerImpactRecord(
        **base_args, relationship=CallerRelationshipKind.POSSIBLE_INVOCATION, propagation_status=PropagationEpistemic.UNSUPPORTED,
        expected_outcome=cmp.expected_display, observed_outcome=cmp.observed_display,
        uncertainty=f"Caller dispatch/setup failed ({cmp.expected_display} | {cmp.observed_display}); callee reachability unverified.",
        **{**common, "input_origin": InputOrigin.UNEXECUTABLE},
    )


def build_sandbox_outcome_record(
    base_args: dict[str, Any], *, arg_mapping_summary: str, inversion_status: str,
    caller_input: dict[str, Any], witness_origin: InputOrigin | None, payload: dict[str, Any] | None,
    effect_profile: FunctionEffectProfile | None = None,
    param_provenance: tuple[ParamProvenance, ...] = (), inversion_diagnostics: dict[str, Any] | None = None,
) -> CallerImpactRecord:
    """Convert raw batched worker payload for one job into a typed CallerImpactRecord."""
    common = {"arg_mapping_summary": arg_mapping_summary, "inversion_status": inversion_status, "tested_caller_input": caller_input, "input_origin": witness_origin or InputOrigin.STATISTICALLY_INFERRED, "param_provenance": param_provenance, "inversion_diagnostics": dict(inversion_diagnostics or {})}
    if payload is None or payload.get("worker_error"):
        err_msg = str((payload or {}).get("worker_error") or "Caller sandboxed replay failed or timed out.")
        return CallerImpactRecord(**base_args, relationship=CallerRelationshipKind.POSSIBLE_INVOCATION, propagation_status=PropagationEpistemic.UNKNOWN, uncertainty=err_msg, **common)
    r_old, r_new = payload["old"], payload["new"]
    glob_old = r_old.get("global_state_diff") or {}
    glob_new = r_new.get("global_state_diff") or {}
    glob_diff = json.dumps(glob_old, sort_keys=True) != json.dumps(glob_new, sort_keys=True)
    if glob_diff:
        common["inversion_diagnostics"]["global_state_diff"] = {"old": glob_old, "new": glob_new}
    cmp = compare_isolated_outcomes(r_old, r_new)
    if r_old.get("dispatch_error") or r_new.get("dispatch_error"):
        return _dispatch_error_record(base_args, cmp, common)
    invoked = bool(r_old.get("invoked") or r_new.get("invoked"))
    if not cmp.comparable:
        rel = CallerRelationshipKind.ACTUAL_INVOCATION if invoked else CallerRelationshipKind.POSSIBLE_INVOCATION
        return CallerImpactRecord(**base_args, relationship=rel, propagation_status=PropagationEpistemic.UNKNOWN, expected_outcome=cmp.expected_display, observed_outcome=cmp.observed_display, uncertainty=cmp.reason, **common)
    rel = CallerRelationshipKind.DEMONSTRATED_DIVERGENCE if (cmp.diverged and invoked) else (CallerRelationshipKind.ACTUAL_INVOCATION if invoked else CallerRelationshipKind.POSSIBLE_INVOCATION)
    scope = None if rel == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE else (f"absorbed_on_tested_caller_input:{json.dumps(caller_input)} (individual tested input only; not universal unaffectedness)" if invoked else f"callee_not_invoked_on_tested_input:{json.dumps(caller_input)} (branch not reached on tested input)")
    rel, epistemic, scope, unc = _apply_effect_caveats(rel, PropagationEpistemic.EXPERIMENTALLY_OBSERVED, scope, cmp.diverged and invoked, effect_profile)
    if glob_diff:
        g_note = f"Module global state delta differed ({glob_old} -> {glob_new})."
        unc = f"{unc} {g_note}".strip()
        if not cmp.diverged and not (effect_profile and effect_profile.has_state_mutation):
            rel = CallerRelationshipKind.DEMONSTRATED_DIVERGENCE if invoked else CallerRelationshipKind.POSSIBLE_INVOCATION
            epistemic = PropagationEpistemic.EXPERIMENTALLY_OBSERVED
            scope = None
    return CallerImpactRecord(**base_args, relationship=rel, propagation_status=epistemic, unaffected_scope=scope, expected_outcome=cmp.expected_display, observed_outcome=cmp.observed_display, uncertainty=unc, **common)


def _record_priority_key(rec: CallerImpactRecord) -> tuple[int, str]:
    if rec.relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE:
        rank = 0
    elif rec.propagation_status in (PropagationEpistemic.UNKNOWN, PropagationEpistemic.UNSUPPORTED):
        rank = 1
    elif rec.relationship == CallerRelationshipKind.ACTUAL_INVOCATION:
        rank = 2
    else:
        rank = 3
    return rank, json.dumps(rec.tested_caller_input or {}, sort_keys=True)


def merge_dual_sandbox_records(records: list[CallerImpactRecord]) -> CallerImpactRecord:
    """Deterministically merge dual `(old, new)` probes while retaining probe summaries."""
    ordered = sorted(records, key=_record_priority_key)
    best = ordered[0]
    if len(ordered) == 1:
        return best
    probes = [
        {"input": r.tested_caller_input, "relationship": r.relationship.value, "status": r.propagation_status.value, "expected": r.expected_outcome, "observed": r.observed_outcome, "scope": r.unaffected_scope}
        for r in ordered
    ]
    diag = {**best.inversion_diagnostics, "dual_probes": probes}
    return CallerImpactRecord(
        caller_symbol=best.caller_symbol, caller_file=best.caller_file, caller_lineno=best.caller_lineno,
        hop_distance=best.hop_distance, call_path=best.call_path, relationship=best.relationship,
        propagation_status=best.propagation_status, unaffected_scope=best.unaffected_scope,
        arg_mapping_summary=best.arg_mapping_summary, inversion_status=best.inversion_status,
        tested_caller_input=best.tested_caller_input, input_origin=best.input_origin,
        expected_outcome=best.expected_outcome, observed_outcome=best.observed_outcome,
        public_api_evidence=best.public_api_evidence, public_api_confidence=best.public_api_confidence,
        uncertainty=best.uncertainty, param_provenance=best.param_provenance, inversion_diagnostics=diag,
    )
