"""Canonical evidence views shared by JSON, HTML, PDF, and SARIF reports.

The data model in :mod:`tracelens.contracts` is the source of truth.  This
module only reshapes and redacts that data; it never fabricates findings,
observations, verdicts, or verification states.  Missing source values stay
``None`` (or an empty list) so every renderer can show that evidence is absent
instead of implying that an assertion was established.
"""

from __future__ import annotations

from dataclasses import is_dataclass
from typing import Any, Sequence

from tracelens.contracts import (
    CorrelatedFinding,
    InvestigationResult,
    _dataclass_to_dict,
)
from tracelens.correlation.graph import redact_preserving_schema
from tracelens.security import RedactionPolicy
from tracelens.synthesis.test_synth import SynthesizedTest


def _as_plain(value: Any) -> Any:
    """Convert dataclasses or report objects into plain JSON-compatible data."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if is_dataclass(value) and not isinstance(value, type):
        return _dataclass_to_dict(value)
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        return to_dict()
    return value


def _clean(value: Any, policy: RedactionPolicy) -> Any:
    """Redact an arbitrary evidence value without changing its schema."""
    if value is None:
        return None
    if isinstance(value, str):
        return policy.redact_text(value)
    return redact_preserving_schema(value, policy)


def _enum_value(value: Any) -> Any:
    return getattr(value, "value", value)


def finding_evidence_view(finding: CorrelatedFinding, policy: RedactionPolicy) -> dict[str, Any]:
    """Return the canonical, redacted evidence contract for one finding.

    The keys intentionally match the concepts required by S-02: identity,
    classification, confidence/severity when present, semantic verdict,
    reproduction inputs, before/after observations, contract violation,
    uncertainty, related provenance, and the raw redacted details payload.
    """
    details = _clean(dict(finding.details or {}), policy)
    severity: Any = None
    if isinstance(details, dict):
        severity = details.get("severity")

    semantic: dict[str, Any] | None = None
    sv = finding.semantic_verdict
    if sv is not None:
        sv_dict = _clean(_as_plain(sv.to_dict()), policy)
        replay = sv.replay_outcome
        before = None
        after = None
        if replay is not None:
            before = {
                "value": _clean(replay.old_value_repr, policy),
                "exception": _clean(replay.old_exception, policy),
            }
            after = {
                "value": _clean(replay.new_value_repr, policy),
                "exception": _clean(replay.new_exception, policy),
            }
        semantic = {
            "status": _enum_value(sv.status),
            "reason": _clean(sv.reason, policy),
            "solver_backend": _clean(sv.solver_backend, policy),
            "analysis_tier": _clean(sv.analysis_tier, policy),
            "input_origin": _enum_value(sv.input_origin) if sv.input_origin is not None else None,
            "contract_violated": sv.contract_violated,
            "verified_witness": _clean(sv.verified_witness, policy),
            "reproducer_inputs": _clean(replay.inputs, policy) if replay is not None else None,
            "before_observation": before,
            "after_observation": after,
            "replay_diverged": replay.diverged if replay is not None else None,
            "replay_error": _clean(replay.error, policy) if replay is not None else None,
            "additional_witnesses": _clean(sv.additional_witnesses, policy),
            "nondeterminism": _clean(sv.nondeterminism, policy),
            "raw": sv_dict,
        }

    mutation: dict[str, Any] | None = None
    mr = finding.mutation_result
    if mr is not None:
        mutation = _clean(_as_plain(mr.to_dict()), policy)

    return {
        "finding_id": _clean(finding.finding_id, policy),
        "evidence_kind": _enum_value(finding.evidence_kind),
        "epistemic_status": (
            _enum_value(finding.epistemic_status) if finding.epistemic_status is not None else None
        ),
        "confidence": _clean(finding.confidence, policy),
        "severity": _clean(severity, policy),
        "title": _clean(finding.title, policy),
        "summary": _clean(finding.summary, policy),
        "file": _clean(finding.file, policy) if finding.file else None,
        "lineno": finding.lineno,
        "evidence_id": _clean(finding.evidence_id, policy) if finding.evidence_id else None,
        "related_evidence_ids": [_clean(x, policy) for x in (finding.related_evidence_ids or ())],
        "uncertainty_reasons": [_clean(x, policy) for x in (finding.uncertainty_reasons or ())],
        "semantic": semantic,
        "mutation": mutation,
        "details": details if isinstance(details, dict) else {"value": details},
    }


def extract_intent_assessments(
    investigation: InvestigationResult | None,
    graph_nodes: Sequence[dict[str, Any]],
    policy: RedactionPolicy,
) -> list[dict[str, Any]]:
    """Return every developer-intent assessment in one shared redacted view."""
    raw_intent: list[dict[str, Any]] = []
    if investigation is not None and getattr(investigation, "intent_assessments", ()):
        raw_intent = [dict(x) for x in investigation.intent_assessments if isinstance(x, dict)]
    else:
        raw_intent = [
            dict(n.get("payload") or {})
            for n in graph_nodes
            if n.get("kind") == "intent_assessment" and isinstance(n.get("payload"), dict)
        ]
    return list(redact_preserving_schema(raw_intent, policy))


def extract_synthesized_tests(
    tests_input: Sequence[SynthesizedTest | dict[str, Any]] | None,
    policy: RedactionPolicy,
) -> list[dict[str, Any]]:
    """Normalize synthesized tests/proposed fixes and their verification flags."""
    out: list[dict[str, Any]] = []
    for item in tests_input or ():
        plain = _as_plain(item)
        if isinstance(plain, dict):
            out.append(_clean(plain, policy))
    return out


def extract_reproducer_records(
    investigation: InvestigationResult | None,
    policy: RedactionPolicy,
) -> list[dict[str, Any]]:
    """Return the complete reproducer/patch-suggestion evidence view.

    ``verification_status`` is derived only from the existing verification
    record: absent/failed execution is ``not_evaluated``, never success.
    """
    if investigation is None:
        return []
    out: list[dict[str, Any]] = []
    for rep in getattr(investigation, "reproducers", ()) or ():
        if not isinstance(rep, dict):
            continue
        ver = rep.get("verification") if isinstance(rep.get("verification"), dict) else {}
        executed = bool(ver.get("executed", False))
        status = "evaluated" if executed else "not_evaluated"
        clean_ver = _clean(ver, policy)
        out.append({
            "id": _clean(str(rep.get("id") or ""), policy),
            "file": _clean(str(rep.get("file") or ""), policy),
            "function": _clean(str(rep.get("function") or ""), policy),
            "verified_witness": _clean(rep.get("verified_witness"), policy),
            "old_outcome": _clean(rep.get("old_outcome"), policy),
            "new_outcome": _clean(rep.get("new_outcome"), policy),
            "repro_script": _clean(rep.get("repro_script"), policy),
            "patch_suggestion": _clean(rep.get("patch_suggestion"), policy),
            "impacted_callers": _clean(rep.get("impacted_callers") or [], policy),
            "propagated_callers": _clean(rep.get("propagated_callers") or [], policy),
            "dependency_changes": _clean(rep.get("dependency_changes") or [], policy),
            "origin_commit": _clean(rep.get("origin_commit"), policy),
            "verification": clean_ver if isinstance(clean_ver, dict) else {},
            "verification_status": status,
            "executed": executed,
            "demonstrated_difference": bool(ver.get("demonstrated_difference", False)),
            "demonstrated_contract_violation": bool(ver.get("demonstrated_contract_violation", False)),
            "verified_regression": bool(ver.get("verified_regression", False)),
            "detail": _clean(str(ver.get("detail") or "Not independently verified."), policy),
            "patch_verification": _clean(rep.get("patch_verification"), policy) if rep.get("patch_verification") else None,
        })
    return out
