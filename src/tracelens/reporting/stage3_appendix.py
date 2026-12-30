"""Structured Stage 3 technical appendix & SARIF property formatters (Phase 4)."""

from __future__ import annotations

import html
import json
from typing import Any, Callable

from tracelens.correlation.graph import redact_preserving_schema
from tracelens.security import RedactionPolicy


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def format_provenance_brief(caller: dict[str, Any], policy: RedactionPolicy) -> str:
    """Return a concise single-line summary of caller inputs and parameter provenance."""
    provs = [p for p in (caller.get("param_provenance") or ()) if isinstance(p, dict)]
    if provs:
        parts = [
            f"{p.get('param')}={policy.redact_text(str(p.get('value_repr')))} ({p.get('source')})"
            for p in provs
        ]
        return ", ".join(parts)
    inp = caller.get("tested_caller_input")
    return policy.redact_text(json.dumps(redact_preserving_schema(inp, policy))) if isinstance(inp, dict) else "-"


def caller_uniqueness_tag(caller: dict[str, Any]) -> str:
    """Classify candidate uniqueness cleanly without inflating non-unique probes."""
    provs = [p for p in (caller.get("param_provenance") or ()) if isinstance(p, dict)]
    if not provs:
        return "unsolved" if caller.get("tested_caller_input") is None else "untagged"
    if all(p.get("is_unique") for p in provs):
        return "unique"
    sources = sorted({str(p.get("source")) for p in provs if not p.get("is_unique")})
    return f"non-unique:{'+'.join(sources)}"


def render_html_inversion_appendix(callers: list[dict[str, Any]], policy: RedactionPolicy) -> str:
    """Render collapsible Technical Inversion Appendix keeping the main report readable."""
    items: list[str] = []
    for c in callers:
        sym = policy.redact_text(str(c.get("caller_symbol") or "?"))
        inv = str(c.get("inversion_status") or "not_attempted")
        amap = policy.redact_text(str(c.get("arg_mapping_summary") or ""))
        diag = redact_preserving_schema(c.get("inversion_diagnostics") or {}, policy)
        if not amap and not diag:
            continue
        diag_json = policy.redact_text(json.dumps(diag, sort_keys=True)) if diag else "{}"
        items.append(
            f"<li><span class=\"mono\">{_esc(sym)}</span> [{_esc(inv)} | {_esc(caller_uniqueness_tag(c))}]"
            f"<div class=\"muted\">mapping: {_esc(amap or '-')}</div>"
            f"<div class=\"mono\">diagnostics: {_esc(diag_json)}</div></li>"
        )
    if not items:
        return ""
    return (
        '<details style="margin-top:8px"><summary>Technical Inversion Appendix '
        f'({len(items)} caller trace details)</summary><ul>{"".join(items)}</ul></details>'
    )


def write_pdf_inversion_appendix(
    pdf: Any, write_block: Callable[[float, str], None], groups: list[dict[str, Any]], policy: RedactionPolicy,
) -> None:
    """Write a compact Technical Inversion Appendix in PDF reports."""
    rows: list[str] = []
    for g in groups:
        for c in (g.get("affected_callers") or ())[:12]:
            if not isinstance(c, dict):
                continue
            amap = policy.redact_text(str(c.get("arg_mapping_summary") or ""))
            diag = redact_preserving_schema(c.get("inversion_diagnostics") or {}, policy)
            if amap or diag:
                rows.append(
                    f"  {c.get('caller_symbol')} [{c.get('inversion_status')} / {caller_uniqueness_tag(c)}] "
                    f"mapping={amap or '-'} | diagnostics={json.dumps(diag, sort_keys=True)}"
                )
    if not rows:
        return
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(15, 23, 42)
    write_block(6, "Technical Inversion Appendix")
    pdf.set_font("Courier", "", 7.5)
    pdf.set_text_color(51, 65, 85)
    for row in rows[:24]:
        write_block(4.0, policy.redact_text(row))
    pdf.ln(2)


def build_stage3_sarif_props(finding_id: str, det: dict[str, Any], policy: RedactionPolicy) -> dict[str, Any]:
    """Build redacted Stage 3 SARIF result properties retaining full inversion provenance."""
    props: dict[str, Any] = {}
    if finding_id.startswith("RCG-"):
        props["regressionClassification"] = det.get("regression_classification")
        props["affectedModules"] = list(det.get("affected_modules") or ())
        props["publicApisImpactedCount"] = len(det.get("public_apis_impacted") or ())
        props["callerInversions"] = [
            {"caller": c.get("caller_symbol"), "inversionStatus": c.get("inversion_status"), "uniqueness": caller_uniqueness_tag(c)}
            for c in (det.get("affected_callers") or ()) if isinstance(c, dict)
        ]
    elif finding_id.startswith("PROP-"):
        props["relationship"] = det.get("relationship")
        props["propagationStatus"] = det.get("propagation_status")
        props["publicApiConfidence"] = det.get("public_api_confidence")
        props["inversionStatus"] = det.get("inversion_status")
        props["uniqueCandidate"] = caller_uniqueness_tag(det)
        props["paramProvenance"] = redact_preserving_schema(det.get("param_provenance") or (), policy)
        props["testedCallerInput"] = redact_preserving_schema(det.get("tested_caller_input"), policy)
        if det.get("arg_mapping_summary"):
            props["argMappingSummary"] = policy.redact_text(str(det["arg_mapping_summary"]))
        if det.get("uncertainty"):
            props["callerUncertainty"] = policy.redact_text(str(det["uncertainty"]))
        if det.get("unaffected_scope"):
            props["unaffectedScope"] = policy.redact_text(str(det["unaffected_scope"]))
        if det.get("inversion_diagnostics"):
            props["inversionDiagnostics"] = redact_preserving_schema(det["inversion_diagnostics"], policy)
    return props
