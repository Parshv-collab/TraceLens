"""Shared Stage 3 formatting helpers for HTML, PDF, and SARIF reporters (Department F)."""

from __future__ import annotations

import html
from typing import Any, Callable

from tracelens.contracts import CorrelatedFinding, InvestigationResult
from tracelens.correlation.graph import redact_preserving_schema
from tracelens.reporting.stage3_appendix import (
    build_stage3_sarif_props,
    caller_uniqueness_tag,
    format_provenance_brief,
    render_html_inversion_appendix,
    write_pdf_inversion_appendix,
)
from tracelens.security import RedactionPolicy


def collect_all_limitations(report: Any, investigation: InvestigationResult | None) -> tuple[str, ...]:
    """Collect deduplicated limitations from CorrelatedReport, InvestigationResult, and PropagationReports."""
    items: list[str] = list(getattr(report, "limitations", ()) or ())
    if investigation is not None:
        items.extend(getattr(investigation, "limitations", ()) or ())
        for pr in getattr(investigation, "propagation_reports", ()) or ():
            pr_lims = pr.get("limitations") if isinstance(pr, dict) else getattr(pr, "limitations", ())
            items.extend(pr_lims or ())
    return tuple(dict.fromkeys(str(x) for x in items if x))


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def extract_stage3_views(
    graph_nodes: list[dict[str, Any]],
    investigation: InvestigationResult | None,
    policy: RedactionPolicy,
) -> list[dict[str, Any]]:
    """Extract redacted RootCauseGroup dicts from InvestigationResult or EvidenceGraph nodes."""
    if investigation is not None and getattr(investigation, "root_cause_groups", ()):
        raw = [dict(g) for g in investigation.root_cause_groups if isinstance(g, dict)]
        return list(redact_preserving_schema(raw, policy))
    raw_nodes = [
        dict(n.get("payload") or {})
        for n in graph_nodes
        if n.get("kind") == "root_cause_group" and isinstance(n.get("payload"), dict)
    ]
    return list(redact_preserving_schema(raw_nodes, policy))


def _render_caller_row(caller: dict[str, Any], policy: RedactionPolicy) -> str:
    rel = str(caller.get("relationship") or "-")
    pstat = str(caller.get("propagation_status") or "-")
    inv_st = str(caller.get("inversion_status") or "not_attempted")
    uniq = caller_uniqueness_tag(caller)
    prov_brief = format_provenance_brief(caller, policy)
    exp_o = policy.redact_text(str(caller.get("expected_outcome") or "-"))
    obs_o = policy.redact_text(str(caller.get("observed_outcome") or "-"))
    outcome = f"{exp_o} -> {obs_o}" if (exp_o != "-" or obs_o != "-") else "-"
    scope = policy.redact_text(str(caller.get("unaffected_scope") or caller.get("uncertainty") or "-"))
    api_conf = str(caller.get("public_api_confidence") or "none")
    return (
        "<tr>"
        f'<td class="mono">{_esc(policy.redact_text(str(caller.get("caller_symbol") or "?")))}</td>'
        f'<td class="mono">{_esc(rel)}<div class="muted">{_esc(pstat)}</div></td>'
        f'<td class="mono">{_esc(inv_st)}<div class="muted">{_esc(uniq)}</div></td>'
        f'<td class="mono">{_esc(prov_brief)}</td>'
        f'<td>{_esc(caller.get("hop_distance", "-"))} / {_esc(api_conf)}</td>'
        f'<td class="mono">{_esc(outcome)}</td>'
        f'<td>{_esc(scope)}</td>'
        "</tr>"
    )


def render_stage3_html_section(groups: list[dict[str, Any]], policy: RedactionPolicy) -> str:
    """Render XSS-safe HTML section for Stage 3 Root-Cause Groups & Causal Propagation."""
    if not groups:
        return ""
    blocks: list[str] = []
    for g in groups:
        sev = str(g.get("severity") or "medium").upper()
        reg_cls = str(g.get("regression_classification") or "unclassified")
        mods = ", ".join(str(m) for m in (g.get("affected_modules") or ())) or "-"
        pubs = ", ".join(
            f"{p.get('caller_symbol')} ({p.get('public_api_confidence', 'none')})"
            for p in (g.get("public_apis_impacted") or ()) if isinstance(p, dict)
        ) or "none"
        callers = [c for c in (g.get("affected_callers") or ()) if isinstance(c, dict)]
        rows = "".join(_render_caller_row(c, policy) for c in callers)
        tbl = (
            '<div class="tbl-wrap"><table><thead><tr>'
            "<th>Caller</th><th>Relationship / Epistemic</th><th>Inversion / Quality</th><th>Input &amp; Provenance</th><th>Hop / API</th><th>Expected -> Observed</th><th>Scope / Uncertainty</th>"
            f"</tr></thead><tbody>{rows}</tbody></table></div>"
            if rows else '<p class="muted">No upstream callers matched for this root change.</p>'
        )
        uncs = "".join(f"<li>{_esc(policy.redact_text(str(u)))}</li>" for u in (g.get("uncertainties") or ()))
        unc_html = f'<ul class="unc-list">{uncs}</ul>' if uncs else ""
        appendix_html = render_html_inversion_appendix(callers, policy)
        blocks.append(
            '<div class="finding">'
            f'<div class="f-head"><span class="badge VERIFIED_OBSERVATION">{_esc(g.get("group_id", "RCG"))}</span>'
            f'<span class="pill">Severity: {_esc(sev)}</span>'
            f'<span class="pill">Regression status: {_esc(reg_cls)}</span>'
            f'<span class="f-title">{_esc(policy.redact_text(str(g.get("root_symbol") or "?")))}</span>'
            f'<span class="f-loc">{_esc(policy.redact_text(str(g.get("root_file") or "")))}:{_esc(g.get("root_lineno", 1))}</span></div>'
            f'<div class="f-sum">{_esc(policy.redact_text(str(g.get("what_changed") or "")))}</div>'
            f'<div class="meta-pills"><span class="pill">Modules: {_esc(policy.redact_text(mods))}</span>'
            f'<span class="pill">Public APIs: {_esc(policy.redact_text(pubs))}</span></div>'
            f"{tbl}{unc_html}{appendix_html}</div>"
        )
    return f"<h2>Root-Cause Groups &amp; Causal Propagation</h2>{''.join(blocks)}"


def _write_pdf_group_block(
    pdf: Any, write_block: Callable[[float, str], None], g: dict[str, Any], policy: RedactionPolicy,
) -> None:
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(15, 23, 42)
    write_block(
        6,
        f"[{g.get('group_id', 'RCG')}] {g.get('root_symbol', '?')} ({g.get('root_file', '')}:{g.get('root_lineno', 1)}) "
        f"| severity={g.get('severity', 'medium')} | classification={g.get('regression_classification', 'unclassified')}",
    )
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(51, 65, 85)
    write_block(5, f"  {policy.redact_text(str(g.get('what_changed') or ''))}")
    pubs = [
        f"{p.get('caller_symbol')} (confidence={p.get('public_api_confidence')}, evidence={p.get('public_api_evidence')})"
        for p in (g.get("public_apis_impacted") or ()) if isinstance(p, dict)
    ]
    if pubs:
        write_block(4.5, f"  Public APIs impacted: {'; '.join(pubs)}")
    for c in (g.get("affected_callers") or ())[:12]:
        if isinstance(c, dict):
            line = (
                f"  Caller {c.get('caller_symbol')} [{c.get('relationship')}/{c.get('propagation_status')}] "
                f"| inv={c.get('inversion_status', 'not_attempted')} ({caller_uniqueness_tag(c)}) "
                f"| input={format_provenance_brief(c, policy)}"
            )
            if c.get("expected_outcome") or c.get("observed_outcome"):
                line += f" | {c.get('expected_outcome')} -> {c.get('observed_outcome')}"
            if c.get("unaffected_scope"):
                line += f" | scope={c.get('unaffected_scope')}"
            if c.get("uncertainty"):
                line += f" | unc={c.get('uncertainty')}"
            write_block(4.5, policy.redact_text(line))
    for u in (g.get("uncertainties") or ())[:5]:
        pdf.set_font("Helvetica", "I", 8.5)
        write_block(4.5, f"  Uncertainty: {policy.redact_text(str(u))}")
    pdf.ln(2)


def write_stage3_pdf_section(
    pdf: Any, write_block: Callable[[float, str], None], groups: list[dict[str, Any]], policy: RedactionPolicy,
) -> None:
    """Write extractable PDF sections summarizing Stage 3 root-cause groups, provenance, and appendix."""
    if not groups:
        return
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    write_block(8, "Root-Cause Groups & Causal Propagation")
    for g in groups:
        _write_pdf_group_block(pdf, write_block, g, policy)
    write_pdf_inversion_appendix(pdf, write_block, groups, policy)


def stage3_sarif_props(finding: CorrelatedFinding, policy: RedactionPolicy) -> dict[str, Any]:
    """Extract Stage 3 SARIF result properties from CorrelatedFinding.details."""
    return build_stage3_sarif_props(finding.finding_id, finding.details or {}, policy)


def extract_reproducer_verifications(
    investigation: InvestigationResult | None, policy: RedactionPolicy,
) -> list[dict[str, Any]]:
    """Extract redacted reproducer verification summaries for JSON/SARIF/HTML/PDF reporting."""
    if investigation is None:
        return []
    out: list[dict[str, Any]] = []
    for rep in getattr(investigation, "reproducers", ()) or ():
        if not isinstance(rep, dict):
            continue
        ver = rep.get("verification") if isinstance(rep.get("verification"), dict) else {}
        out.append({
            "id": str(rep.get("id") or ""),
            "file": policy.redact_text(str(rep.get("file") or "")),
            "function": policy.redact_text(str(rep.get("function") or "")),
            "executed": bool(ver.get("executed", False)),
            "demonstrated_difference": bool(ver.get("demonstrated_difference", False)),
            "demonstrated_contract_violation": bool(ver.get("demonstrated_contract_violation", False)),
            "verified_regression": bool(ver.get("verified_regression", False)),
            "detail": policy.redact_text(str(ver.get("detail") or "Not independently verified.")),
        })
    return out


def render_reproducers_html_section(investigation: InvestigationResult | None, policy: RedactionPolicy) -> str:
    """Render HTML section summarizing independent reproducer verification states."""
    items = extract_reproducer_verifications(investigation, policy)
    if not items:
        return ""
    rows = "".join(
        f"<tr><td>{_esc(x['id'])}</td><td>{_esc(x['file'])}::{_esc(x['function'])}</td>"
        f"<td>{_esc(x['executed'])}</td><td>{_esc(x['demonstrated_difference'])}</td>"
        f"<td>{_esc(x['demonstrated_contract_violation'])}</td><td>{_esc(x['verified_regression'])}</td>"
        f"<td>{_esc(x['detail'])}</td></tr>"
        for x in items
    )
    return (
        "<h2>Reproducers &amp; Independent Verification</h2>"
        "<table><thead><tr><th>ID</th><th>Target</th><th>Executed</th><th>Diff</th>"
        "<th>Contract Violation</th><th>Verified Regression</th><th>Detail</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
    )


def write_reproducers_pdf_section(
    pdf: Any, write_block: Callable[[float, str], None], investigation: InvestigationResult | None, policy: RedactionPolicy,
) -> None:
    """Write extractable PDF summary of independent reproducer verification states."""
    items = extract_reproducer_verifications(investigation, policy)
    if not items:
        return
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    write_block(8, "Reproducers & Independent Verification")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(51, 65, 85)
    for x in items:
        write_block(
            4.5,
            f"  [{x['id']}] {x['file']}::{x['function']} | executed={x['executed']} "
            f"| diff={x['demonstrated_difference']} | contract_violation={x['demonstrated_contract_violation']} "
            f"| verified_regression={x['verified_regression']} | {x['detail']}",
        )
    pdf.ln(2)
