"""Self-contained interactive HTML Behavioural Time-Machine report (Department F)."""

from __future__ import annotations

import html
import json
import math
from typing import Any, Sequence

from tracelens.contracts import (
    CorrelatedReport,
    EpistemicStatus,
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
    extract_stage3_views,
    render_reproducers_html_section,
    render_stage3_html_section,
)
from tracelens.reporting.stage5_sections import render_stage5_html_section
from tracelens.security import RedactionPolicy
from tracelens.synthesis.test_synth import SynthesizedTest

_DEPT_LABELS: dict[str, str] = {
    "A": "Dept A (Source)",
    "B": "Dept B (Semantic)",
    "C": "Dept C (Runtime)",
    "D": "Dept D (Mutation)",
    "E": "Dept E (History)",
    "F": "Dept F (Correlation)",
}


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def _safe_json_for_script(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=True, default=str)
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("</", "<\\/")
    )


def _infer_department(finding_id: str, evidence_id: str | None) -> str:
    if evidence_id and evidence_id.startswith("EV-") and len(evidence_id) >= 5:
        dept = evidence_id[3:4]
        if dept in _DEPT_LABELS:
            return dept
    prefix = finding_id.split("-", 1)[0].upper()
    return {
        "SRC": "A",
        "IMP": "A",
        "SEM": "B",
        "RUN": "C",
        "MUT": "D",
        "REC": "D",
        "HIST": "E",
        "CONTRA": "F",
        "REF": "F",
    }.get(prefix, "F")


def _render_call_graph_svg(call_edges: list[tuple[tuple[str, str], tuple[str, str]]]) -> str:
    if not call_edges:
        return ""
    nodes = sorted({n for e in call_edges for n in e})
    w, h = 680, 260
    cx, cy = w / 2, h / 2
    r = min(w, h) * 0.36
    pos: dict[tuple[str, str], tuple[float, float]] = {}

    for i, n in enumerate(nodes):
        ang = 2 * math.pi * i / max(1, len(nodes))
        pos[n] = (cx + r * 1.3 * math.cos(ang), cy + r * 0.9 * math.sin(ang))

    parts = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" style="background:#0f172a;border-radius:8px;">',
        '<defs><marker id="arr" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">'
        '<path d="M0,0 L0,6 L7,3 z" fill="#38bdf8"/></marker></defs>',
    ]
    for src, dst in call_edges:
        x1, y1 = pos[src]
        x2, y2 = pos[dst]
        parts.append(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
            'stroke="#38bdf8" stroke-width="1.5" marker-end="url(#arr)" opacity="0.7"/>'
        )
    for n, (x, y) in pos.items():
        label = _esc(f"{n[0]}:{n[1]}")
        parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="6" fill="#22d3ee"/>')
        parts.append(
            f'<text x="{x:.1f}" y="{y - 10:.1f}" fill="#e2e8f0" font-size="11" '
            f'text-anchor="middle" font-family="monospace">{label}</text>'
        )
    parts.append("</svg>")
    return "\n".join(parts)


def _render_provenance_graph_svg(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> str:
    if not nodes:
        return ""
    shown_nodes = nodes[:36]
    shown_ids = {n.get("evidence_id") for n in shown_nodes}
    shown_edges = [e for e in edges if e.get("source_id") in shown_ids and e.get("target_id") in shown_ids]

    dept_order = ["A", "B", "C", "D", "E", "F"]
    dept_colors = {
        "A": "#38bdf8",
        "B": "#34d399",
        "C": "#fbbf24",
        "D": "#f472b6",
        "E": "#a78bfa",
        "F": "#fb7185",
    }
    by_dept: dict[str, list[dict[str, Any]]] = {d: [] for d in dept_order}
    for n in shown_nodes:
        d = str(n.get("department", "F"))
        by_dept.setdefault(d, []).append(n)

    w = 960
    max_rows = max((len(v) for v in by_dept.values()), default=1)
    h = max(240, 80 + max_rows * 44)
    col_w = w / len(dept_order)

    pos: dict[str, tuple[float, float]] = {}
    for c_idx, d in enumerate(dept_order):
        items = by_dept.get(d, [])
        x = col_w * (c_idx + 0.5)
        for r_idx, n in enumerate(items):
            y = 58 + r_idx * 42
            pos[str(n.get("evidence_id"))] = (x, y)

    parts = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" style="background:#0f172a;border-radius:8px;">',
        '<defs><marker id="prov-arr" markerWidth="7" markerHeight="7" refX="6" refY="3" orient="auto">'
        '<path d="M0,0 L0,6 L6,3 z" fill="#94a3b8"/></marker></defs>',
    ]
    for c_idx, d in enumerate(dept_order):
        x = col_w * (c_idx + 0.5)
        parts.append(
            f'<text x="{x:.1f}" y="24" fill="{dept_colors[d]}" font-size="12" '
            f'font-weight="bold" text-anchor="middle" font-family="system-ui,sans-serif">Dept {_esc(d)}</text>'
        )

    for e in shown_edges:
        s_id = str(e.get("source_id"))
        t_id = str(e.get("target_id"))
        if s_id not in pos or t_id not in pos:
            continue
        x1, y1 = pos[s_id]
        x2, y2 = pos[t_id]
        rel = str(e.get("relation", ""))
        stroke = "#f87171" if rel == "contradicts" else "#64748b"
        dash = ' stroke-dasharray="4,3"' if rel == "contradicts" else ""
        parts.append(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
            f'stroke="{stroke}" stroke-width="1.5"{dash} marker-end="url(#prov-arr)" opacity="0.8">'
            f'<title>{_esc(rel)}: {_esc(e.get("justification", ""))}</title></line>'
        )

    for n in shown_nodes:
        nid = str(n.get("evidence_id"))
        x, y = pos[nid]
        d = str(n.get("department", "F"))
        col = dept_colors.get(d, "#cbd5e1")
        label = str(n.get("title") or nid)
        if len(label) > 22:
            label = label[:20] + ".."
        parts.append(
            f'<g><title>{_esc(nid)} [{_esc(n.get("epistemic_status"))}] {_esc(n.get("summary"))}</title>'
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="7" fill="{col}"/>'
            f'<text x="{x:.1f}" y="{y + 16:.1f}" fill="#e2e8f0" font-size="10" '
            f'text-anchor="middle" font-family="monospace">{_esc(label)}</text></g>'
        )
    parts.append("</svg>")
    return "\n".join(parts)


def render_html_report(
    report: CorrelatedReport,
    synthesized_tests: Sequence[SynthesizedTest | dict[str, Any]] | None = None,
    call_edges: list[tuple[tuple[str, str], tuple[str, str]]] | None = None,
    *,
    investigation: InvestigationResult | None = None,
    evidence_graph: dict[str, Any] | None = None,
) -> str:
    """Render a zero-CDN, XSS-safe interactive HTML investigation report."""
    policy = RedactionPolicy()

    graph_src = evidence_graph or report.evidence_graph or {}
    if not graph_src and investigation is not None:
        graph_src = {
            "nodes": [_dataclass_to_dict(n) for n in investigation.nodes],
            "edges": [_dataclass_to_dict(e) for e in investigation.edges],
            "contradictions": [_dataclass_to_dict(c) for c in investigation.contradictions],
            "timeline": [_dataclass_to_dict(t) for t in investigation.timeline],
        }
    graph_clean = redact_preserving_schema(graph_src, policy)
    graph_nodes: list[dict[str, Any]] = list(graph_clean.get("nodes") or ())
    graph_edges: list[dict[str, Any]] = list(graph_clean.get("edges") or ())
    node_map = {str(n.get("evidence_id")): n for n in graph_nodes if n.get("evidence_id")}

    contradictions_list: list[dict[str, Any]] = redact_preserving_schema(
        list(report.contradictions)
        or list(graph_clean.get("contradictions") or ())
        or ([_dataclass_to_dict(c) for c in investigation.contradictions] if investigation else []),
        policy,
    )
    timeline_list: list[dict[str, Any]] = redact_preserving_schema(
        list(report.timeline)
        or list(graph_clean.get("timeline") or ())
        or ([_dataclass_to_dict(t) for t in investigation.timeline] if investigation else []),
        policy,
    )

    tests_input = synthesized_tests
    if tests_input is None and investigation is not None and investigation.synthesized_tests:
        tests_input = investigation.synthesized_tests

    intent_list: list[dict[str, Any]] = extract_intent_assessments(investigation, graph_nodes, policy)

    integrity_info: dict[str, Any] | None = None
    raw_ic = (report.summary_metrics or {}).get("integrity_check")
    if isinstance(raw_ic, dict):
        integrity_info = redact_preserving_schema(raw_ic, policy)
    else:
        for n in graph_nodes:
            if n.get("kind") == "integrity_check" and isinstance(n.get("payload"), dict):
                integrity_info = redact_preserving_schema(n["payload"], policy)
                break

    norm_tests: list[dict[str, Any]] = extract_synthesized_tests(tests_input, policy)

    counts = {k.value: 0 for k in EvidenceKind}
    for f in report.findings:
        counts[f.evidence_kind.value] += 1

    cards = [
        ("Findings", str(len(report.findings)), "#38bdf8"),
        ("Verified", str(counts[EvidenceKind.VERIFIED_OBSERVATION.value]), "#34d399"),
        ("Recommendations", str(counts[EvidenceKind.RECOMMENDATION.value]), "#fbbf24"),
        ("Hypotheses", str(counts[EvidenceKind.HYPOTHESIS.value]), "#a78bfa"),
        ("Contradictions", str(len(contradictions_list)), "#fb7185" if contradictions_list else "#64748b"),
        ("Evidence Nodes", str(len(graph_nodes)), "#22d3ee"),
        ("Timeline Events", str(len(timeline_list)), "#c084fc"),
    ]
    if tests_input is not None:
        killed_n = sum(1 for t in norm_tests if t.get("verified_kills_mutant"))
        cards.append(("Auto-Tests Verified", f"{killed_n}/{len(norm_tests)}", "#f472b6"))
    stage3_groups = extract_stage3_views(graph_nodes, investigation, policy)
    if stage3_groups:
        cards.append(("Root-Cause Groups", str(len(stage3_groups)), "#f59e0b"))
    stage3_html = render_stage3_html_section(stage3_groups, policy)
    repro_html = render_reproducers_html_section(investigation, policy)
    stage5_html = render_stage5_html_section(investigation, policy)

    cards_html = "".join(
        f'<div class="card"><div class="c-val" style="color:{col}">{_esc(val)}</div>'
        f'<div class="c-lbl">{_esc(lbl)}</div></div>'
        for lbl, val, col in cards
    )

    rows_html: list[str] = []
    for f in report.findings:
        kind = f.evidence_kind.value
        epi = (
            f.epistemic_status.value
            if f.epistemic_status is not None
            else (
                EpistemicStatus.VERIFIED_OBSERVATION.value
                if hasattr(EpistemicStatus, "VERIFIED_OBSERVATION")
                else EpistemicStatus.HYPOTHESIS.value
            )
        )
        dept = _infer_department(f.finding_id, f.evidence_id)
        if f.evidence_id and f.evidence_id in node_map:
            dept = str(node_map[f.evidence_id].get("department") or dept)
        ev = finding_evidence_view(f, policy)
        loc = f"{ev['file']}:{ev['lineno']}" if ev["file"] and ev["lineno"] else (ev["file"] or "project")
        clean_title = ev["title"]
        clean_sum = ev["summary"]
        extra_parts: list[str] = []
        if ev["evidence_id"]:
            extra_parts.append(f'<span class="pill">ID: {_esc(ev["evidence_id"])}</span>')
        extra_parts.append(f'<span class="pill epi-{_esc(epi)}">{_esc(epi)}</span>')
        extra_parts.append(f'<span class="pill">Dept {_esc(dept)}</span>')
        extra_parts.append(f'<span class="pill">Confidence: {_esc(ev["confidence"])}</span>')
        if ev["severity"] is not None:
            extra_parts.append(f'<span class="pill">Severity: {_esc(ev["severity"])}</span>')
        sigma = ev["semantic"]
        if sigma is not None:
            orig_lbl = sigma["input_origin"] if sigma["input_origin"] is not None else "unspecified"
            extra_parts.append(f'<span class="pill">Semantic: {_esc(sigma["status"])}</span>')
            extra_parts.append(f'<span class="pill">Tier: {_esc(sigma["analysis_tier"])}</span>')
            extra_parts.append(f'<span class="pill">Origin: {_esc(orig_lbl)}</span>')
            if sigma["contract_violated"] is not None:
                extra_parts.append(
                    f'<span class="pill">Contract violated: {_esc(sigma["contract_violated"])}</span>'
                )
        if ev["mutation"] is not None:
            extra_parts.append(
                f'<span class="pill">Mutation: {_esc(ev["mutation"].get("status"))}</span>'
            )
        meta_row = f'<div class="meta-pills">{"".join(extra_parts)}</div>'

        witness_html = ""
        if sigma is not None:
            sem_parts: list[str] = [
                f'<div><strong>Semantic verdict:</strong> {_esc(sigma["status"])} - {_esc(sigma["reason"])}</div>',
                f'<div class="rel-row">Solver backend: {_esc(sigma["solver_backend"])} '
                f'| Contract violated: {_esc(sigma["contract_violated"])}</div>',
            ]
            if sigma["verified_witness"] is not None:
                sem_parts.append(
                    f'<div class="witness">Verified witness: <code>{_esc(repr(sigma["verified_witness"]))}</code></div>'
                )
            sem_parts.append(
                f'<div class="rel-row">Reproducer inputs: <code>{_esc(sigma["reproducer_inputs"])}</code></div>'
            )
            before = sigma["before_observation"]
            after = sigma["after_observation"]
            if before is not None or after is not None:
                sem_parts.append(
                    f'<div class="rel-row">Before: <code>{_esc(before)}</code> -> '
                    f'After: <code>{_esc(after)}</code> | Diverged: {_esc(sigma["replay_diverged"])}</div>'
                )
            if sigma["replay_error"] is not None:
                sem_parts.append(f'<div class="rel-row">Replay error: {_esc(sigma["replay_error"])}</div>')
            witness_html = f'<div class="semantic-evidence">{"".join(sem_parts)}</div>'

        unc_html = ""
        if ev["uncertainty_reasons"]:
            unc_items = "".join(f"<li>{_esc(u)}</li>" for u in ev["uncertainty_reasons"])
            unc_html = f'<ul class="unc-list">{unc_items}</ul>'

        rel_html = ""
        if ev["related_evidence_ids"]:
            rel_tags = " ".join(f'<code class="rel-id">{_esc(r)}</code>' for r in ev["related_evidence_ids"])
            rel_html = f'<div class="rel-row">Linked evidence: {rel_tags}</div>'
        tech_json = html.escape(json.dumps(ev, ensure_ascii=True, sort_keys=True, default=str), quote=True)
        tech_details = (
            '<details class="tech-evidence"><summary>Technical evidence (canonical JSON)</summary>'
            f'<pre>{tech_json}</pre></details>'
        )

        search_blob = f"{ev['finding_id']} {clean_title} {clean_sum} {loc} {epi} {dept}".lower()
        rows_html.append(
            f'<div class="finding" data-kind="{_esc(kind)}" data-finding-id="{_esc(ev["finding_id"])}" '
            f'data-epistemic="{_esc(epi)}" data-dept="{_esc(dept)}" data-search="{_esc(search_blob)}">'
            f'<div class="f-head"><span class="badge {_esc(kind)}">{_esc(kind)}</span>'
            f'<span class="f-title">{_esc(clean_title)}</span>'
            f'<span class="f-loc">{_esc(loc)}</span></div>'
            f'{meta_row}'
            f'<div class="f-sum">{_esc(clean_sum)}</div>'
            f'{witness_html}{unc_html}{rel_html}{tech_details}</div>'
        )

    # Contradictions panel
    if contradictions_list:
        c_blocks = []
        for c in contradictions_list:
            ev_tags = " ".join(f'<code class="rel-id">{_esc(e)}</code>' for e in (c.get("evidence_ids") or ()))
            c_blocks.append(
                f'<div class="contra-card sev-{_esc(c.get("severity", "warning"))}">'
                f'<div class="f-head"><span class="badge RECOMMENDATION">{_esc(c.get("severity", "warning")).upper()}</span>'
                f'<strong>{_esc(c.get("category", "contradiction"))}</strong>'
                f'<span class="f-loc">{_esc(c.get("contradiction_id", ""))}</span></div>'
                f'<div class="f-sum">{_esc(c.get("summary", ""))}</div>'
                f'<div class="rel-row">Evidence IDs: {ev_tags}</div></div>'
            )
        contra_html = f"<h2>Detected Contradictions</h2>{''.join(c_blocks)}"
    else:
        contra_html = '<h2>Detected Contradictions</h2><p class="muted">No cross-system contradictions detected.</p>'

    # Timeline panel
    if timeline_list:
        t_rows = []
        for t in timeline_list:
            ev_tags = " ".join(f'<code class="rel-id">{_esc(e)}</code>' for e in (t.get("evidence_ids") or ()))
            t_rows.append(
                f'<tr><td>{_esc(t.get("seq"))}</td>'
                f'<td><span class="pill">Dept {_esc(t.get("department"))}</span></td>'
                f'<td class="mono">{_esc(t.get("timestamp_utc") or "-")}</td>'
                f'<td class="mono">{_esc((str(t.get("commit"))[:10]) if t.get("commit") else "-")}</td>'
                f'<td class="mono">{_esc(t.get("event_type"))}</td>'
                f'<td>{_esc(t.get("summary"))}</td>'
                f'<td>{ev_tags or "-"}</td></tr>'
            )
        timeline_html = (
            "<h2>Investigation Timeline</h2>"
            '<div class="tbl-wrap"><table><thead><tr>'
            "<th>#</th><th>Dept</th><th>Timestamp</th><th>Commit</th><th>Event</th><th>Summary</th><th>Evidence</th>"
            f"</tr></thead><tbody>{''.join(t_rows)}</tbody></table></div>"
        )
    else:
        timeline_html = ""

    # Provenance graph SVG + Edge table
    prov_graph_html = ""
    if graph_nodes:
        svg_part = _render_provenance_graph_svg(graph_nodes, graph_edges)
        edge_rows = "".join(
            f'<tr><td class="mono">{_esc(e.get("edge_id"))}</td>'
            f'<td class="mono">{_esc(e.get("source_id"))}</td>'
            f'<td><span class="pill">{_esc(e.get("relation"))}</span></td>'
            f'<td class="mono">{_esc(e.get("target_id"))}</td>'
            f'<td>{_esc(e.get("justification"))}</td></tr>'
            for e in graph_edges[:100]
        )
        edge_tbl = (
            '<div class="tbl-wrap"><table><thead><tr>'
            "<th>Edge ID</th><th>Source</th><th>Relation</th><th>Target</th><th>Provenance Justification</th>"
            f"</tr></thead><tbody>{edge_rows}</tbody></table></div>"
            if graph_edges
            else '<p class="muted">No cross-node provenance edges linked.</p>'
        )
        prov_graph_html = f"<h2>Evidence Provenance Graph</h2>{svg_part}{edge_tbl}"

    synth_html = ""
    if norm_tests:
        blocks = []
        for t in norm_tests:
            badge = "VERIFIED KILLS MUTANT" if t.get("verified_kills_mutant") else (
                "VERIFIED PASSES ORIGINAL" if t.get("verified_passes_original") else "GENERATED / NOT VERIFIED"
            )
            t_json = html.escape(json.dumps(t, ensure_ascii=True, sort_keys=True, default=str), quote=True)
            blocks.append(
                f'<div class="synth-box"><div class="f-head"><span class="badge VERIFIED_OBSERVATION">{_esc(badge)}</span>'
                f'<strong>{_esc(t.get("name"))}</strong>'
                f'<span class="f-loc">{_esc(t.get("file"))}:{_esc(t.get("lineno"))}</span></div>'
                f'<div class="meta-pills"><span class="pill">kills_mutant={_esc(t.get("verified_kills_mutant"))}</span>'
                f'<span class="pill">passes_original={_esc(t.get("verified_passes_original"))}</span></div>'
                f'<pre><code>{_esc(t.get("code"))}</code></pre>'
                f'<details class="tech-evidence"><summary>Test technical record</summary><pre>{t_json}</pre></details></div>'
            )
        synth_html = f"<h2>Auto-Synthesized Verification Tests</h2>{''.join(blocks)}"

    call_graph_html = ""
    if call_edges:
        clean_edges = [
            ((policy.redact_text(str(a[0])), policy.redact_text(str(a[1]))), (policy.redact_text(str(b[0])), policy.redact_text(str(b[1]))))
            for a, b in call_edges
        ]
        call_graph_html = f"<h2>Observed Call Graph</h2>{_render_call_graph_svg(clean_edges)}"

    integrity_badge_html = ""
    if integrity_info is not None:
        ic_valid = bool(integrity_info.get("valid"))
        ic_cls = "VERIFIED_OBSERVATION" if ic_valid else "RECOMMENDATION"
        ic_label = "VERIFIED" if ic_valid else "ISSUES DETECTED"
        ic_nodes = integrity_info.get("node_count", len(graph_nodes))
        ic_edges = integrity_info.get("edge_count", len(graph_edges))
        ic_issues = len(integrity_info.get("issues") or ())
        integrity_badge_html = (
            f'<div class="integrity-banner">'
            f'<span class="badge {_esc(ic_cls)}">Evidence Integrity Check: {_esc(ic_label)}</span>'
            f'<span class="pill">Nodes: {_esc(ic_nodes)}</span>'
            f'<span class="pill">Edges: {_esc(ic_edges)}</span>'
            f'<span class="pill">Issues: {_esc(ic_issues)}</span>'
            f'</div>'
        )

    intent_html = ""
    if intent_list:
        i_rows: list[str] = []
        for ia in intent_list:
            cls_val = str(ia.get("classification") or "INCONCLUSIVE")
            badge_cls = {
                "INTENDED_CHANGE": "VERIFIED_OBSERVATION",
                "POTENTIAL_UNINTENDED_REGRESSION": "RECOMMENDATION",
                "REQUIREMENT_CONFLICT": "RECOMMENDATION",
                "DIFFERENT_INTENT_UNKNOWN": "HYPOTHESIS",
            }.get(cls_val, "SOLVER_RESULT")
            reqs = ", ".join(str(r) for r in (ia.get("matched_req_ids") or ())) or "-"
            checks_parts: list[str] = []
            for s_chk in ia.get("satisfied_checks") or ():
                checks_parts.append(f"OK: {policy.redact_text(str(s_chk))}")
            for v_chk in ia.get("violated_checks") or ():
                checks_parts.append(f"VIOLATED: {policy.redact_text(str(v_chk))}")
            for c_chk in ia.get("conflicts") or ():
                checks_parts.append(f"CONFLICT: {policy.redact_text(str(c_chk))}")
            checks_txt = " | ".join(checks_parts) or "-"
            i_rows.append(
                f'<tr>'
                f'<td><span class="badge {_esc(badge_cls)}">{_esc(cls_val)}</span></td>'
                f'<td class="mono">{_esc(policy.redact_text(str(ia.get("file") or "-")))}</td>'
                f'<td class="mono">{_esc(policy.redact_text(str(ia.get("symbol") or "-")))}</td>'
                f'<td class="mono">{_esc(ia.get("semantic_status") or "-")}</td>'
                f'<td class="mono">{_esc(policy.redact_text(reqs))}</td>'
                f'<td>{_esc(policy.redact_text(str(ia.get("explanation") or "")))}</td>'
                f'<td>{_esc(checks_txt)}</td>'
                f'</tr>'
            )
        intent_tech = html.escape(
            json.dumps(intent_list, ensure_ascii=True, sort_keys=True, default=str), quote=True
        )
        intent_html = (
            "<h2>Intent-Aware Classification</h2>"
            '<div class="tbl-wrap"><table><thead><tr>'
            "<th>Classification</th><th>File</th><th>Symbol</th><th>Semantic</th><th>Requirements</th><th>Explanation</th><th>Checks</th>"
            f"</tr></thead><tbody>{''.join(i_rows)}</tbody></table></div>"
            f'<details class="tech-evidence"><summary>Intent technical appendix (all assessments)</summary>'
            f'<pre>{intent_tech}</pre></details>'
        )

    all_lims = collect_all_limitations(report, investigation)
    lim_html = "".join(f"<li>{_esc(policy.redact_text(lim))}</li>" for lim in all_lims)
    prov = report.provenance

    epi_buttons = "".join(
        f'<button data-val="{_esc(s.value)}" onclick="setFilter(\'epistemic\', \'{_esc(s.value)}\', this)">{_esc(s.value)}</button>'
        for s in EpistemicStatus
    )
    dept_buttons = "".join(
        f'<button data-val="{d}" onclick="setFilter(\'dept\', \'{d}\', this)">Dept {d}</button>'
        for d in ("A", "B", "C", "D", "E", "F")
    )

    embedded_summary = _safe_json_for_script(
        {
            "report_sha256": report.report_sha256,
            "node_count": len(graph_nodes),
            "edge_count": len(graph_edges),
            "contradiction_count": len(contradictions_list),
            "timeline_count": len(timeline_list),
            "root_cause_group_count": len(stage3_groups),
            "finding_titles": [policy.redact_text(f.title) for f in report.findings],
        }
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>TraceLens — Behavioural Time-Machine Report</title>
<style>
  body{{background:#0b1120;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;margin:0;padding:24px;line-height:1.5}}
  .wrap{{max-width:1160px;margin:0 auto}}
  h1,h2{{color:#f8fafc;margin-top:28px}}
  .meta{{font-family:monospace;font-size:12px;color:#94a3b8;background:#111827;padding:12px;border-radius:8px;border:1px solid #1e293b}}
  .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:18px 0}}
  .card{{background:#111827;border:1px solid #1e293b;border-radius:10px;padding:14px}}
  .c-val{{font-size:24px;font-weight:700}}
  .c-lbl{{font-size:11px;color:#94a3b8;text-transform:uppercase;letter-spacing:.05em}}
  .filter-bar{{display:flex;flex-direction:column;gap:8px;background:#111827;padding:12px;border-radius:8px;border:1px solid #1e293b;margin-bottom:14px}}
  .filters{{display:flex;flex-wrap:wrap;gap:6px;align-items:center}}
  .filter-lbl{{font-size:11px;color:#94a3b8;text-transform:uppercase;min-width:86px}}
  .filters button{{background:#1e293b;color:#e2e8f0;border:1px solid #334155;border-radius:6px;padding:4px 10px;cursor:pointer;font-size:12px}}
  .filters button.active{{background:#0284c7;border-color:#38bdf8}}
  .search-input{{background:#020617;color:#e2e8f0;border:1px solid #334155;border-radius:6px;padding:6px 10px;width:100%;max-width:420px;font-size:13px}}
  .finding,.synth-box,.contra-card{{background:#111827;border:1px solid #1e293b;border-radius:8px;padding:14px;margin:10px 0}}
  .contra-card.sev-error{{border-color:#ef4444}}
  .contra-card.sev-warning{{border-color:#f59e0b}}
  .f-head{{display:flex;gap:10px;align-items:center;flex-wrap:wrap}}
  .f-title{{font-weight:600;color:#f8fafc}}
  .f-loc{{margin-left:auto;font-family:monospace;font-size:12px;color:#94a3b8}}
  .f-sum{{margin-top:6px;color:#cbd5e1}}
  .meta-pills{{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}}
  .pill{{font-size:11px;font-family:monospace;background:#1e293b;color:#cbd5e1;padding:2px 7px;border-radius:4px}}
  .witness{{margin-top:8px;font-size:13px;color:#34d399}}
  .rel-row{{margin-top:6px;font-size:12px;color:#94a3b8}}
  .rel-id{{background:#020617;padding:1px 5px;border-radius:4px;color:#38bdf8;font-size:11px}}
  .unc-list{{margin:6px 0 0 18px;font-size:12px;color:#fbbf24}}
  .badge{{font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px}}
  .VERIFIED_OBSERVATION{{background:#064e3b;color:#6ee7b7}}
  .RECOMMENDATION{{background:#78350f;color:#fcd34d}}
  .HYPOTHESIS{{background:#4c1d95;color:#ddd6fe}}
  .SOLVER_RESULT{{background:#1e3a8a;color:#93c5fd}}
  .tbl-wrap{{overflow-x:auto;margin-top:10px}}
  table{{width:100%;border-collapse:collapse;background:#111827;border-radius:8px;overflow:hidden;font-size:12px}}
  th,td{{border:1px solid #1e293b;padding:7px 9px;text-align:left;vertical-align:top}}
  th{{background:#0f172a;color:#94a3b8;text-transform:uppercase;font-size:11px}}
  .mono{{font-family:monospace}}
  .muted{{color:#94a3b8;font-style:italic}}
  .integrity-banner{{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:12px;padding:10px 12px;background:#111827;border:1px solid #1e293b;border-radius:8px}}
  pre{{background:#020617;padding:12px;border-radius:6px;overflow-x:auto;border:1px solid #1e293b}}
  ul{{color:#94a3b8}}
</style>
</head>
<body>
<div class="wrap">
  <h1>TraceLens — Behavioural Time-Machine Report</h1>
  <div class="meta">
    Report SHA-256: {_esc(report.report_sha256)} |
    Platform: v{_esc(prov.platform_version)} (schema {_esc(prov.schema_version)}) |
    Git Rev: {_esc(prov.git_revision or 'N/A')} |
    Python: {_esc(prov.python_version)}
  </div>
  {integrity_badge_html}
  <div class="grid">{cards_html}</div>
  {intent_html}
  {stage3_html}
  {repro_html}
  {stage5_html}
  {call_graph_html}
  {contra_html}
  {prov_graph_html}
  {timeline_html}
  <h2>Correlated Evidence</h2>
  <div class="filter-bar">
    <div class="filters" data-group="kind">
      <span class="filter-lbl">Kind:</span>
      <button class="active" data-val="ALL" onclick="setFilter('kind', 'ALL', this)">All</button>
      <button data-val="VERIFIED_OBSERVATION" onclick="setFilter('kind', 'VERIFIED_OBSERVATION', this)">Verified</button>
      <button data-val="RECOMMENDATION" onclick="setFilter('kind', 'RECOMMENDATION', this)">Recommendations</button>
      <button data-val="HYPOTHESIS" onclick="setFilter('kind', 'HYPOTHESIS', this)">Hypotheses</button>
      <button data-val="SOLVER_RESULT" onclick="setFilter('kind', 'SOLVER_RESULT', this)">Solver Results</button>
    </div>
    <div class="filters" data-group="epistemic">
      <span class="filter-lbl">Epistemic:</span>
      <button class="active" data-val="ALL" onclick="setFilter('epistemic', 'ALL', this)">All</button>
      {epi_buttons}
    </div>
    <div class="filters" data-group="dept">
      <span class="filter-lbl">Department:</span>
      <button class="active" data-val="ALL" onclick="setFilter('dept', 'ALL', this)">All</button>
      {dept_buttons}
    </div>
    <input class="search-input" type="search" placeholder="Search findings, symbols, files, or evidence IDs..." oninput="setSearch(this.value)"/>
  </div>
  <div id="findings">{''.join(rows_html) or '<p>No findings recorded.</p>'}</div>
  {synth_html}
  <h2>Explicit Limitations</h2>
  <ul>{lim_html}</ul>
</div>
<script id="tl-summary-data" type="application/json">{embedded_summary}</script>
<script>
const TL_STATE = {{ kind: 'ALL', epistemic: 'ALL', dept: 'ALL', query: '' }};
function applyFilters() {{
  document.querySelectorAll('.finding').forEach(el => {{
    const okKind = TL_STATE.kind === 'ALL' || el.dataset.kind === TL_STATE.kind;
    const okEpi = TL_STATE.epistemic === 'ALL' || el.dataset.epistemic === TL_STATE.epistemic;
    const okDept = TL_STATE.dept === 'ALL' || el.dataset.dept === TL_STATE.dept;
    const okQuery = !TL_STATE.query || (el.dataset.search || '').includes(TL_STATE.query);
    el.style.display = (okKind && okEpi && okDept && okQuery) ? 'block' : 'none';
  }});
}}
function setFilter(group, val, btn) {{
  TL_STATE[group] = val;
  const bar = btn.closest('.filters');
  if (bar) {{
    bar.querySelectorAll('button').forEach(b => b.classList.remove('active'));
  }}
  btn.classList.add('active');
  applyFilters();
}}
function setSearch(val) {{
  TL_STATE.query = (val || '').trim().toLowerCase();
  applyFilters();
}}
function filterKind(kind, btn) {{
  setFilter('kind', kind, btn);
}}
</script>
</body>
</html>
"""
