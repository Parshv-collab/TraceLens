"""Extractable PDF report generator using fpdf2 (Department F)."""

from __future__ import annotations

import json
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
    write_reproducers_pdf_section,
    write_stage3_pdf_section,
)
from tracelens.reporting.stage5_sections import write_stage5_pdf_section
from tracelens.security import RedactionPolicy
from tracelens.synthesis.test_synth import SynthesizedTest


def _pdf_safe(text: str) -> str:
    """Normalize text to Latin-1-safe characters for built-in PDF fonts."""
    replacements = {
        "\u2014": "--",
        "\u2013": "-",
        "\u2192": "->",
        "\u2190": "<-",
        "\u2194": "<->",
        "\u2265": ">=",
        "\u2264": "<=",
        "\u2260": "!=",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2026": "...",
        "\u2022": "*",
    }
    for k, v in replacements.items():
        text = text.replace(k, v)
    return text.encode("latin-1", errors="replace").decode("latin-1")


def render_pdf_report(
    report: CorrelatedReport,
    output_path: str,
    synthesized_tests: Sequence[SynthesizedTest | dict[str, Any]] | None = None,
    *,
    investigation: InvestigationResult | None = None,
) -> str:
    """Render a clean, text-extractable PDF investigation report to output_path."""
    from fpdf import FPDF

    policy = RedactionPolicy()

    graph_src = report.evidence_graph or {}
    if not graph_src and investigation is not None:
        graph_src = {
            "nodes": [_dataclass_to_dict(n) for n in investigation.nodes],
            "edges": [_dataclass_to_dict(e) for e in investigation.edges],
        }
    graph_clean = redact_preserving_schema(graph_src, policy)
    graph_nodes = list(graph_clean.get("nodes") or ())
    graph_edges = list(graph_clean.get("edges") or ())

    contradictions_list = redact_preserving_schema(
        list(report.contradictions)
        or ([_dataclass_to_dict(c) for c in investigation.contradictions] if investigation else []),
        policy,
    )
    timeline_list = redact_preserving_schema(
        list(report.timeline)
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

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    def write_block(h: float, text: str) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(pdf.epw, h, _pdf_safe(policy.redact_text(text)), new_x="LMARGIN", new_y="NEXT")

    # Header Banner
    pdf.set_fill_color(15, 23, 42)
    pdf.set_text_color(248, 250, 252)
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(
        pdf.epw,
        12,
        _pdf_safe("TraceLens -- Program Behaviour Intelligence Report"),
        new_x="LMARGIN",
        new_y="NEXT",
        fill=True,
    )
    pdf.ln(3)

    # Provenance Manifest
    prov = report.provenance
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(15, 23, 42)
    write_block(7, "Provenance Manifest")
    pdf.set_text_color(51, 65, 85)
    pdf.set_font("Helvetica", "", 9)
    for line in (
        f"Report SHA-256 : {report.report_sha256}",
        f"Platform       : v{prov.platform_version} (schema {prov.schema_version}) | Python {prov.python_version}",
        f"Repository     : {prov.repo_root}",
        f"Git Revision   : {prov.git_revision or 'N/A'} | Timestamp: {prov.timestamp_utc}",
        f"Config/Input   : config={prov.config_sha256[:12]} | input={prov.input_sha256[:12]}",
    ):
        write_block(5, line)
    pdf.ln(4)

    # Executive Summary Table
    counts = {k.value: 0 for k in EvidenceKind}
    epi_counts = {s.value: 0 for s in EpistemicStatus}
    for f in report.findings:
        counts[f.evidence_kind.value] += 1
        if f.epistemic_status is not None:
            epi_counts[f.epistemic_status.value] += 1

    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    write_block(8, "Executive Summary")

    pdf.set_font("Helvetica", "B", 9)
    pdf.set_fill_color(226, 232, 240)
    pdf.set_x(pdf.l_margin)
    pdf.cell(100, 7, "Metric", border=1, fill=True)
    pdf.cell(40, 7, "Count", border=1, fill=True, new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "", 9)
    rows: list[tuple[str, int]] = [
        ("Total Findings", len(report.findings)),
        ("Verified Observations", counts[EvidenceKind.VERIFIED_OBSERVATION.value]),
        ("Recommendations", counts[EvidenceKind.RECOMMENDATION.value]),
        ("Hypotheses", counts[EvidenceKind.HYPOTHESIS.value]),
        ("Solver Results", counts[EvidenceKind.SOLVER_RESULT.value]),
        ("Detected Contradictions", len(contradictions_list)),
        ("Evidence Graph Nodes", len(graph_nodes)),
        ("Evidence Graph Edges", len(graph_edges)),
        ("Timeline Events", len(timeline_list)),
    ]
    if tests_input is not None:
        rows.append(
            ("Auto-Synthesized Tests (Verified)", sum(1 for t in norm_tests if t.get("verified_kills_mutant")))
        )

    for label, val in rows:
        pdf.set_x(pdf.l_margin)
        pdf.cell(100, 6, _pdf_safe(label), border=1)
        pdf.cell(40, 6, str(val), border=1, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)

    # Evidence Integrity Check Summary
    if integrity_info is not None:
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(15, 23, 42)
        write_block(8, "Evidence Integrity Check")
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(51, 65, 85)
        ic_valid = bool(integrity_info.get("valid"))
        ic_status = "VERIFIED" if ic_valid else "ISSUES DETECTED"
        write_block(
            5,
            f"Status: {ic_status} | Nodes: {integrity_info.get('node_count', len(graph_nodes))} | "
            f"Edges: {integrity_info.get('edge_count', len(graph_edges))} | "
            f"Issues: {len(integrity_info.get('issues') or ())}",
        )
        for iss in (integrity_info.get("issues") or ())[:10]:
            write_block(4.5, f"  - {iss}")
        pdf.ln(3)

    # Intent-Aware Classification Summary
    if intent_list:
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(15, 23, 42)
        write_block(8, "Intent-Aware Classification")
        for ia in intent_list:
            cls_val = str(ia.get("classification") or "INCONCLUSIVE")
            loc_str = f"{ia.get('file')}:{ia.get('symbol')}" if ia.get("file") else str(ia.get("symbol") or "symbol")
            pdf.set_font("Helvetica", "B", 9.5)
            pdf.set_text_color(15, 23, 42)
            write_block(5.5, f"[{cls_val}] {loc_str} (semantic={ia.get('semantic_status')})")
            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(51, 65, 85)
            write_block(5, f"  {ia.get('explanation', '')}")
            reqs = ia.get("matched_req_ids") or ()
            if reqs:
                write_block(4.5, f"  Requirements: {', '.join(str(r) for r in reqs)}")
            checks = []
            for label, key in (("OK", "satisfied_checks"), ("VIOLATED", "violated_checks"), ("CONFLICT", "conflicts")):
                for cval in ia.get(key) or ():
                    checks.append(f"{label}: {cval}")
            if checks:
                write_block(4.5, f"  Checks: {' | '.join(checks)}")
            if ia.get("evidence_ids"):
                write_block(4, f"  Evidence IDs: {', '.join(str(e) for e in ia['evidence_ids'])}")
        pdf.set_font("Helvetica", "B", 9.5)
        write_block(5.5, "Intent Classification Technical Appendix")
        pdf.set_font("Courier", "", 7.5)
        write_block(4, json.dumps(intent_list, ensure_ascii=True, sort_keys=True, default=str))
        pdf.ln(3)

    # Contradictions
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    write_block(8, "Detected Contradictions")
    if not contradictions_list:
        pdf.set_font("Helvetica", "I", 9)
        pdf.set_text_color(71, 85, 105)
        write_block(5.5, "No cross-system contradictions detected.")
    else:
        for c in contradictions_list:
            pdf.set_font("Helvetica", "B", 9.5)
            pdf.set_text_color(153, 27, 27)
            write_block(
                5.5,
                f"[{str(c.get('severity', 'warning')).upper()}] {c.get('category', 'contradiction')} ({c.get('contradiction_id', '')})",
            )
            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(51, 65, 85)
            write_block(5, f"  {c.get('summary', '')}")
            ev_ids = c.get("evidence_ids") or ()
            if ev_ids:
                write_block(4.5, f"  Evidence IDs: {', '.join(str(e) for e in ev_ids)}")
            pdf.ln(1.5)
    pdf.ln(3)

    # Investigation Timeline
    if timeline_list:
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(15, 23, 42)
        write_block(8, "Investigation Timeline")
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(51, 65, 85)
        for t in timeline_list[:50]:
            ts = t.get("timestamp_utc") or "-"
            commit = str(t.get("commit") or "-")[:10]
            write_block(
                5,
                f"#{t.get('seq')} [Dept {t.get('department')}] {t.get('event_type')} | ts={ts} | commit={commit} -> {t.get('summary')}",
            )
        pdf.ln(3)

    # Provenance Graph Summary
    if graph_nodes:
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(15, 23, 42)
        write_block(8, "Evidence Provenance Graph Summary")
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(51, 65, 85)
        write_block(
            5,
            f"Nodes: {len(graph_nodes)} | Provenance Edges: {len(graph_edges)}",
        )
        for e in graph_edges[:25]:
            write_block(
                4.5,
                f"  {e.get('source_id')} -[{e.get('relation')}]-> {e.get('target_id')} : {e.get('justification')}",
            )
        pdf.ln(3)

    # Root-Cause Groups & Causal Propagation (Stage 3)
    stage3_groups = extract_stage3_views(graph_nodes, investigation, policy)
    write_stage3_pdf_section(pdf, write_block, stage3_groups, policy)
    write_reproducers_pdf_section(pdf, write_block, investigation, policy)
    write_stage5_pdf_section(pdf, write_block, investigation, policy)

    # Correlated Evidence Findings
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    write_block(8, "Correlated Evidence Findings")

    if not report.findings:
        pdf.set_font("Helvetica", "I", 10)
        write_block(6, "No findings recorded.")
    else:
        finding_views = [finding_evidence_view(f, policy) for f in report.findings]
        for ev in finding_views:
            loc = (
                f"{ev['file']}:{ev['lineno']}"
                if ev["file"] and ev["lineno"]
                else (ev["file"] or "project")
            )
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(15, 23, 42)
            write_block(6, f"[{ev['evidence_kind']}] {ev['title']} ({loc})")
            pdf.set_font("Helvetica", "", 8.5)
            pdf.set_text_color(71, 85, 105)
            epi_str = ev["epistemic_status"] or "unspecified"
            sev_str = ev["severity"] if ev["severity"] is not None else "not specified"
            write_block(
                4.5,
                f"  Finding ID: {ev['finding_id']} | Evidence ID: {ev['evidence_id'] or 'N/A'} "
                f"| Epistemic: {epi_str} | Confidence: {ev['confidence']} | Severity: {sev_str}",
            )
            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(51, 65, 85)
            write_block(5, f"  {ev['summary']}")
            sigma = ev["semantic"]
            if sigma is not None:
                orig_lbl = sigma["input_origin"] if sigma["input_origin"] is not None else "unspecified"
                write_block(
                    4.5,
                    f"  Semantic status: {sigma['status']} | Reason: {sigma['reason']} "
                    f"| Solver: {sigma['solver_backend']} | Contract violated: {sigma['contract_violated']}",
                )
                write_block(
                    4.5,
                    f"  Analysis Tier: {sigma['analysis_tier']} | Input Provenance: {orig_lbl}",
                )
                if sigma["verified_witness"] is not None:
                    pdf.set_font("Courier", "", 8)
                    write_block(5, f"  Verified witness: {sigma['verified_witness']!r}")
                write_block(
                    4.5,
                    f"  Reproducer inputs: {sigma['reproducer_inputs']!r}",
                )
                before = sigma["before_observation"]
                after = sigma["after_observation"]
                if before is not None or after is not None:
                    write_block(
                        4.5,
                        f"  Before: {before!r} -> After: {after!r} "
                        f"| Replay diverged: {sigma['replay_diverged']} | Error: {sigma['replay_error']}",
                    )
            if ev["mutation"] is not None:
                write_block(4.5, f"  Mutation: {ev['mutation']}")
            if ev["uncertainty_reasons"]:
                pdf.set_font("Helvetica", "I", 8.5)
                write_block(4.5, f"  Uncertainty: {'; '.join(ev['uncertainty_reasons'])}")
            if ev["related_evidence_ids"]:
                pdf.set_font("Courier", "", 8)
                write_block(4.5, f"  Linked evidence: {', '.join(ev['related_evidence_ids'])}")
            pdf.ln(2)

        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(15, 23, 42)
        write_block(7, "Findings Technical Appendix")
        pdf.set_font("Courier", "", 7.5)
        for ev in finding_views:
            write_block(
                4,
                f"  [{ev['finding_id']}] canonical={json.dumps(ev, ensure_ascii=True, sort_keys=True, default=str)}",
            )
        pdf.ln(2)

    # Synthesized Tests
    if norm_tests:
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(15, 23, 42)
        write_block(8, "Auto-Synthesized Verification Tests")
        for t in norm_tests:
            if t.get("verified_kills_mutant"):
                tag = "VERIFIED KILLS MUTANT"
            elif t.get("verified_passes_original"):
                tag = "VERIFIED PASSES ORIGINAL"
            else:
                tag = "GENERATED / NOT VERIFIED"
            pdf.set_font("Helvetica", "B", 9)
            write_block(6, f"{t.get('name')} [{tag}] ({t.get('file')}:{t.get('lineno')})")
            pdf.set_font("Helvetica", "", 8.5)
            write_block(
                4.5,
                f"  Verification: kills_mutant={t.get('verified_kills_mutant')} "
                f"| passes_original={t.get('verified_passes_original')}",
            )
            pdf.set_font("Courier", "", 8)
            write_block(4.5, str(t.get("code", "")).strip())
            write_block(
                4,
                f"  Technical record: {json.dumps(t, ensure_ascii=True, sort_keys=True, default=str)}",
            )
            pdf.ln(2)

    # Limitations
    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(15, 23, 42)
    write_block(7, "Explicit Limitations & Security Scope")
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(71, 85, 105)
    for lim in collect_all_limitations(report, investigation):
        write_block(5, f"- {lim}")

    pdf.output(output_path)
    return output_path
