"""SARIF v2.1.0 exporter for CI / GitHub Code Scanning integration (Department F)."""

from __future__ import annotations

import urllib.parse
from typing import Any

from tracelens.contracts import (
    PLATFORM_VERSION,
    CorrelatedReport,
    EvidenceKind,
    InvestigationResult,
    _dataclass_to_dict,
)
from tracelens.correlation.graph import redact_preserving_schema
from tracelens.reporting.evidence_contract import (
    extract_intent_assessments,
    extract_synthesized_tests,
    finding_evidence_view,
)
from tracelens.reporting.stage3_sections import (
    collect_all_limitations,
    extract_reproducer_verifications,
    extract_stage3_views,
    stage3_sarif_props,
)
from tracelens.reporting.stage5_sections import stage5_sarif_properties
from tracelens.security import RedactionPolicy

_RULE_DEFINITIONS: dict[str, dict[str, Any]] = {
    "SEM": {
        "name": "SemanticBehaviourAnalysis",
        "shortDescription": "Precision semantic equivalence or divergence finding.",
        "fullDescription": "Reports solver-derived or replay-verified semantic equivalence, divergence, or undecided constructs.",
        "level": "warning",
    },
    "RUN": {
        "name": "RuntimeExecutionObservation",
        "shortDescription": "Observed runtime execution or trace comparison finding.",
        "fullDescription": "Reports observed runtime behaviour, exceptions, state transitions, or trace completeness caveats.",
        "level": "warning",
    },
    "MUT": {
        "name": "MutationIntelligenceFinding",
        "shortDescription": "Mutation testing survival, equivalence, crash, or timeout finding.",
        "fullDescription": "Reports mutation results while distinguishing verified kills, unverified survivors, equivalent mutants, and crashes.",
        "level": "note",
    },
    "REC": {
        "name": "ActionableTestRecommendation",
        "shortDescription": "Actionable test gap backed by a verified counterexample witness.",
        "fullDescription": "Reports a surviving mutant or behavioural change with a Python-replayed distinguishing input witness.",
        "level": "error",
    },
    "HIST": {
        "name": "HistoricalBehaviouralChange",
        "shortDescription": "Historical commit-level semantic change candidate.",
        "fullDescription": "Reports a git-diff-verified semantic change across commits with a replayed witness.",
        "level": "error",
    },
    "CONTRA": {
        "name": "CrossSystemEvidenceContradiction",
        "shortDescription": "Detected contradiction across subsystem evidence.",
        "fullDescription": "Reports conflicting claims across static semantic analysis, runtime observations, mutation results, or git history.",
        "level": "warning",
    },
    "INTENT": {
        "name": "IntentAwareRegressionClassification",
        "shortDescription": "Intent-aware regression or requirement conflict finding.",
        "fullDescription": "Reports behavioural divergences that violate a Change-Intent Contract or reveal conflicting contract requirements.",
        "level": "warning",
    },
    "RCG": {
        "name": "CausalRootCauseGroup",
        "shortDescription": "Grouped root-cause and downstream caller propagation finding.",
        "fullDescription": "Unites propagated caller impacts, affected modules, public APIs, and separated regression classification for a root change.",
        "level": "warning",
    },
    "PROP": {
        "name": "CallerBehaviouralPropagation",
        "shortDescription": "Sandboxed caller propagation observation.",
        "fullDescription": "Reports whether an upstream caller experimentally diverges or absorbs a changed function witness inside OsSandbox.",
        "level": "warning",
    },
}


def _to_sarif_uri(path: str, policy: RedactionPolicy) -> str:
    cleaned = policy.redact_text(str(path)).replace("\\", "/")
    return urllib.parse.quote(cleaned, safe="/:@-._~")


def render_sarif(
    report: CorrelatedReport,
    *,
    investigation: InvestigationResult | None = None,
) -> dict[str, Any]:
    """Convert a CorrelatedReport into a SARIF v2.1.0 dictionary."""
    policy = RedactionPolicy()
    level_map = {
        EvidenceKind.VERIFIED_OBSERVATION: "warning",
        EvidenceKind.RECOMMENDATION: "error",
        EvidenceKind.HYPOTHESIS: "note",
        EvidenceKind.SOLVER_RESULT: "note",
    }

    graph_src = report.evidence_graph or {}
    if not graph_src and investigation is not None:
        graph_src = {"nodes": [_dataclass_to_dict(n) for n in investigation.nodes]}
    graph_clean = redact_preserving_schema(graph_src, policy)
    node_by_id: dict[str, dict[str, Any]] = {
        str(n.get("evidence_id")): n
        for n in (graph_clean.get("nodes") or ())
        if isinstance(n, dict) and n.get("evidence_id")
    }

    used_rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        rule_id = f.finding_id.split("-")[0]
        lvl = level_map.get(f.evidence_kind, "note")
        if rule_id not in used_rules:
            rdef = _RULE_DEFINITIONS.get(rule_id)
            if rdef:
                used_rules[rule_id] = {
                    "id": rule_id,
                    "name": rdef["name"],
                    "shortDescription": {"text": rdef["shortDescription"]},
                    "fullDescription": {"text": rdef["fullDescription"]},
                    "defaultConfiguration": {"level": rdef["level"]},
                }
            else:
                used_rules[rule_id] = {
                    "id": rule_id,
                    "name": f"TraceLens{rule_id}",
                    "shortDescription": {"text": f"TraceLens {rule_id} finding."},
                    "fullDescription": {"text": f"TraceLens correlated evidence finding under rule {rule_id}."},
                    "defaultConfiguration": {"level": lvl},
                }

        loc: dict[str, Any] = {}
        if f.file:
            loc = {
                "physicalLocation": {
                    "artifactLocation": {"uri": _to_sarif_uri(f.file, policy)},
                    "region": {"startLine": max(1, int(f.lineno or 1))},
                }
            }

        related_locations: list[dict[str, Any]] = []
        for rel_idx, rel_id in enumerate(f.related_evidence_ids):
            rel_node = node_by_id.get(rel_id)
            if not rel_node:
                continue
            r_file = rel_node.get("file")
            if not r_file:
                continue
            r_line = rel_node.get("lineno")
            related_locations.append(
                {
                    "id": rel_idx,
                    "physicalLocation": {
                        "artifactLocation": {"uri": _to_sarif_uri(str(r_file), policy)},
                        "region": {"startLine": max(1, int(r_line or 1))},
                    },
                    "message": {
                        "text": policy.redact_text(
                            f"[{rel_id}] {rel_node.get('title', '')}: {rel_node.get('summary', '')}"
                        )
                    },
                }
            )

        ev = finding_evidence_view(f, policy)
        clean_title = ev["title"]
        clean_summary = ev["summary"]
        epi_val = ev["epistemic_status"]

        sv_props: dict[str, Any] = {}
        sigma = ev["semantic"]
        if sigma is not None:
            sv_props = {
                "analysisTier": sigma["analysis_tier"],
                "inputOrigin": sigma["input_origin"],
                "contractViolated": sigma["contract_violated"],
                "semanticStatus": sigma["status"],
                "semanticReason": sigma["reason"],
                "solverBackend": sigma["solver_backend"],
                "verifiedWitness": sigma["verified_witness"],
                "reproducerInputs": sigma["reproducer_inputs"],
                "beforeObservation": sigma["before_observation"],
                "afterObservation": sigma["after_observation"],
                "replayDiverged": sigma["replay_diverged"],
                "replayError": sigma["replay_error"],
                "semanticTechnicalRecord": sigma["raw"],
            }

        properties: dict[str, Any] = {
            "findingId": ev["finding_id"],
            "evidenceId": ev["evidence_id"],
            "evidenceKind": ev["evidence_kind"],
            "title": clean_title,
            "summary": clean_summary,
            "epistemicStatus": epi_val,
            "confidence": ev["confidence"],
            "uncertaintyReasons": ev["uncertainty_reasons"],
            "relatedEvidenceIds": ev["related_evidence_ids"],
            "details": ev["details"],
            **sv_props,
            **stage3_sarif_props(f, policy),
        }
        if ev["severity"] is not None:
            properties["severity"] = ev["severity"]
        if ev["mutation"] is not None:
            properties["mutation"] = ev["mutation"]

        res_obj: dict[str, Any] = {
            "ruleId": rule_id,
            "level": lvl,
            "message": {"text": f"[{ev['evidence_kind']}] {clean_title}: {clean_summary}"},
            "properties": properties,
        }
        if loc:
            res_obj["locations"] = [loc]
        if related_locations:
            res_obj["relatedLocations"] = related_locations
        results.append(res_obj)

    # Every intent assessment is preserved in invocation properties. Results are
    # still emitted only for regression/conflict classifications, but the shared
    # view keeps INTENDED_CHANGE, DIFFERENT_INTENT_UNKNOWN and INCONCLUSIVE visible.
    intent_list = extract_intent_assessments(investigation, graph_clean.get("nodes") or [], policy)
    intent_level_map = {
        "POTENTIAL_UNINTENDED_REGRESSION": "error",
        "REQUIREMENT_CONFLICT": "warning",
    }
    for ia in intent_list:
        cls_val = str(ia.get("classification") or "")
        if cls_val not in intent_level_map:
            continue
        lvl = intent_level_map[cls_val]
        if "INTENT" not in used_rules:
            rdef = _RULE_DEFINITIONS["INTENT"]
            used_rules["INTENT"] = {
                "id": "INTENT",
                "name": rdef["name"],
                "shortDescription": {"text": rdef["shortDescription"]},
                "fullDescription": {"text": rdef["fullDescription"]},
                "defaultConfiguration": {"level": rdef["level"]},
            }
        ia_file = ia.get("file")
        ia_sym = str(ia.get("symbol") or "?")
        ia_expl = str(ia.get("explanation") or "")
        ia_ev_ids = [str(e) for e in (ia.get("evidence_ids") or ()) if e]
        start_ln = 1
        for eid in ia_ev_ids:
            nd = node_by_id.get(eid)
            if nd and isinstance(nd.get("lineno"), int):
                start_ln = max(1, int(nd["lineno"]))
                break
        ia_res: dict[str, Any] = {
            "ruleId": "INTENT",
            "level": lvl,
            "message": {"text": f"[{cls_val}] {ia_sym}: {ia_expl}"},
            "properties": {
                "classification": cls_val,
                "file": ia_file,
                "symbol": ia_sym,
                "semanticStatus": ia.get("semantic_status"),
                "explanation": ia_expl,
                "matchedReqIds": list(ia.get("matched_req_ids") or ()),
                "satisfiedChecks": list(ia.get("satisfied_checks") or ()),
                "violatedChecks": list(ia.get("violated_checks") or ()),
                "conflicts": list(ia.get("conflicts") or ()),
                "evidenceIds": ia_ev_ids,
                "intentAssessment": ia,
            },
        }
        if ia_file:
            ia_res["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": _to_sarif_uri(str(ia_file), policy)},
                        "region": {"startLine": start_ln},
                    }
                }
            ]
        results.append(ia_res)

    prov = report.provenance
    tests_input = None
    if investigation is not None and getattr(investigation, "synthesized_tests", ()):
        tests_input = investigation.synthesized_tests
    invocations = [
        {
            "executionSuccessful": True,
            "endTimeUtc": prov.timestamp_utc,
            "properties": {
                "schemaVersion": prov.schema_version,
                "platformVersion": prov.platform_version,
                "pythonVersion": prov.python_version,
                "repoRoot": policy.redact_text(prov.repo_root),
                "gitRevision": prov.git_revision,
                "reportSha256": report.report_sha256,
                "configSha256": prov.config_sha256,
                "inputSha256": prov.input_sha256,
                "limitations": [policy.redact_text(x) for x in collect_all_limitations(report, investigation)],
                "reproducerVerifications": extract_reproducer_verifications(investigation, policy),
                "historicalValidations": stage5_sarif_properties(investigation, policy),
                "intentAssessments": intent_list,
                "synthesizedTests": extract_synthesized_tests(tests_input, policy),
                "rootCauseGroups": extract_stage3_views(graph_clean.get("nodes") or [], investigation, policy),
                "evidenceGraph": graph_clean,
            },
        }
    ]

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TraceLens",
                        "version": PLATFORM_VERSION,
                        "rules": [used_rules[k] for k in sorted(used_rules)],
                    }
                },
                "invocations": invocations,
                "results": results,
            }
        ],
    }
