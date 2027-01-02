"""HTML, PDF (main + technical appendix), and SARIF reporting helpers for Stage 5 historical validation."""

from __future__ import annotations

import html
from typing import Any, Callable

from tracelens.contracts import InvestigationResult
from tracelens.correlation.graph import redact_preserving_schema
from tracelens.security import RedactionPolicy


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def extract_historical_validations(
    investigation: InvestigationResult | None, policy: RedactionPolicy,
) -> list[dict[str, Any]]:
    """Extract redacted Stage 5 historical validation records from InvestigationResult."""
    if investigation is None:
        return []
    out: list[dict[str, Any]] = []
    for raw in getattr(investigation, "historical_validations", ()) or ():
        if not isinstance(raw, dict):
            continue
        intent = raw.get("intent_record") if isinstance(raw.get("intent_record"), dict) else {}
        out.append({
            "commit_sha": str(raw.get("commit_sha") or ""),
            "parent_sha": str(raw.get("parent_sha") or ""),
            "file_path": policy.redact_text(str(raw.get("file_path") or "")),
            "func_name": policy.redact_text(str(raw.get("func_name") or "")),
            "classification": str(raw.get("classification") or "HISTORICAL_ANALYSIS_UNSUPPORTED"),
            "intent_kind": str(intent.get("intent_kind") or "UNKNOWN_INTENT"),
            "intent_explanation": policy.redact_text(str(intent.get("intent_explanation") or "Not established.")),
            "confidence": str(intent.get("confidence") or "low"),
            "reproducer_inputs": redact_preserving_schema(raw.get("reproducer_inputs"), policy),
            "repro_script": policy.redact_text(str(raw.get("repro_script") or "")),
            "pre_fix_observations": redact_preserving_schema(list(raw.get("pre_fix_observations") or ()), policy),
            "post_fix_observations": redact_preserving_schema(list(raw.get("post_fix_observations") or ()), policy),
            "unaffected_observations": redact_preserving_schema(list(raw.get("unaffected_observations") or ()), policy),
            "contract_violated": raw.get("contract_violated"),
            "additional_behavioural_changes": redact_preserving_schema(
                list(raw.get("additional_behavioural_changes") or ()), policy
            ),
            "checked_unaffected_count": raw.get("checked_unaffected_count"),
            "history_complete": bool(raw.get("history_complete", True)),
            "missing_objects": [str(m) for m in (raw.get("missing_objects") or ())],
            "limitations": [policy.redact_text(str(x)) for x in (raw.get("limitations") or ())],
            "evidence_summary": policy.redact_text(str(raw.get("evidence_summary") or "")),
        })
    return out


def render_stage5_html_section(investigation: InvestigationResult | None, policy: RedactionPolicy) -> str:
    """Render HTML section summarizing Stage 5 historical bug validations."""
    items = extract_historical_validations(investigation, policy)
    if not items:
        return ""
    rows = "".join(
        f"<tr><td>{_esc(x['commit_sha'][:10])}</td><td>{_esc(x['file_path'])}::{_esc(x['func_name'])}</td>"
        f"<td>{_esc(x['intent_kind'])} ({_esc(x['confidence'])})</td><td>{_esc(x['classification'])}</td>"
        f"<td>{_esc(x['history_complete'])}</td><td>{_esc(x['evidence_summary'])}</td>"
        f"<td>{_esc('; '.join(x['limitations'][:3]))}</td></tr>"
        for x in items
    )
    details = []
    for x in items:
        details.append(
            f'<div class="finding"><div class="f-head"><strong>{_esc(x["commit_sha"][:10])}</strong>'
            f'<span class="f-loc">{_esc(x["file_path"])}::{_esc(x["func_name"])}</span></div>'
            f'<div class="meta-pills"><span class="pill">Status: {_esc(x["classification"])}</span>'
            f'<span class="pill">Contract violated: {_esc(x["contract_violated"])}</span>'
            f'<span class="pill">Intent: {_esc(x["intent_kind"])} ({_esc(x["confidence"])})</span></div>'
            f'<div class="rel-row">Parent: <code>{_esc(x["parent_sha"] or "none")}</code> | '
            f'Inputs: <code>{_esc(x["reproducer_inputs"])}</code></div>'
            f'<ul class="unc-list">'
            + "".join(
                f'<li>Pre-fix observation: <code>{_esc(obs)}</code></li>'
                for obs in (x["pre_fix_observations"] or ())
            )
            + "".join(
                f'<li>Post-fix observation: <code>{_esc(obs)}</code></li>'
                for obs in (x["post_fix_observations"] or ())
            )
            + "</ul>"
            f'<pre><code>{_esc(x["repro_script"] or "not available")}</code></pre>'
            f'<div class="rel-row">Missing objects: {_esc(x["missing_objects"])} | '
            f'History complete: {_esc(x["history_complete"])}</div>'
            + "".join(f'<div class="rel-row">Limitation: {_esc(lim)}</div>' for lim in x["limitations"])
            + "</div>"
        )
    return (
        "<h2>Historical Bug Validation (Stage 5)</h2>"
        '<div class="tbl-wrap"><table><thead><tr><th>Commit</th><th>Target</th><th>Intent (Confidence)</th><th>Status</th>'
        "<th>History Complete</th><th>Summary</th><th>Limitations</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></div>"
        f"<details><summary>Stage 5 Historical Technical Appendix</summary>{''.join(details)}</details>"
    )


def write_stage5_pdf_section(
    pdf: Any, write_block: Callable[[float, str], None], investigation: InvestigationResult | None, policy: RedactionPolicy,
) -> None:
    """Write Stage 5 main-report summary and technical appendix to PDF."""
    items = extract_historical_validations(investigation, policy)
    if not items:
        return
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    write_block(8, "Historical Bug Validation (Stage 5)")
    for x in items:
        pdf.set_font("Helvetica", "B", 9.5)
        write_block(
            5,
            f"  [{x['classification']}] {x['file_path']}::{x['func_name']} "
            f"(commit={x['commit_sha'][:10]}, confidence={x['confidence']})",
        )
        pdf.set_font("Helvetica", "", 8.5)
        write_block(4.5, f"    What/Why ({x['intent_kind']}): {x['intent_explanation']}")
        write_block(4.5, f"    Reproduced/Summary: {x['evidence_summary']}")

    pdf.set_font("Helvetica", "B", 11)
    write_block(7, "Stage 5 Technical Appendix")
    pdf.set_font("Helvetica", "", 8.5)
    for x in items:
        pre_obs = x["pre_fix_observations"]
        post_obs = x["post_fix_observations"]
        pre_first = pre_obs[0] if pre_obs else {}
        post_first = post_obs[0] if post_obs else {}
        pre_out = policy.redact_text(str(pre_first.get("return_repr") or pre_first.get("exception_type") or "n/a"))
        post_out = policy.redact_text(str(post_first.get("return_repr") or post_first.get("exception_type") or "n/a"))
        write_block(
            4.5,
            f"  Commit {x['commit_sha']} (parent={x['parent_sha'] or 'none'}) | contract_violated={x['contract_violated']} "
            f"| inputs={policy.redact_text(str(x['reproducer_inputs']))} | pre={pre_out} -> post={post_out}",
        )
        write_block(
            4.5,
            f"    Pre-fix observations ({len(pre_obs)}): {pre_obs}",
        )
        write_block(
            4.5,
            f"    Post-fix observations ({len(post_obs)}): {post_obs}",
        )
        write_block(4.5, f"    Reproducer script: {x['repro_script'] or 'not available'}")
        if x["unaffected_observations"] or x["additional_behavioural_changes"]:
            write_block(
                4.5,
                f"    Unaffected observations: {x['unaffected_observations']} | "
                f"Additional changes: {x['additional_behavioural_changes']}",
            )
        if not x["history_complete"] or x["missing_objects"]:
            write_block(4.5, f"    Incomplete history: missing_objects={', '.join(x['missing_objects']) or 'unspecified'}")
        for lim in x["limitations"]:
            write_block(4.5, f"    Limitation: {lim}")
    pdf.ln(2)


def stage5_sarif_properties(investigation: InvestigationResult | None, policy: RedactionPolicy) -> list[dict[str, Any]]:
    """Build SARIF-safe historical validation summaries preserving epistemic boundaries."""
    items = extract_historical_validations(investigation, policy)
    out: list[dict[str, Any]] = []
    for x in items:
        cls_name = x["classification"]
        epi = (
            "independently_verified"
            if cls_name in ("VALIDATED_HISTORICAL_FIX", "PARTIALLY_VALIDATED", "FIX_NOT_CONFIRMED")
            else "unknown_unsupported"
        )
        out.append({
            "commitSha": x["commit_sha"],
            "parentSha": x["parent_sha"],
            "file": x["file_path"],
            "function": x["func_name"],
            "classification": cls_name,
            "epistemicStatus": epi,
            "intentKind": x["intent_kind"],
            "confidence": x["confidence"],
            "reproducerInputs": x["reproducer_inputs"],
            "reproScript": x["repro_script"],
            "preFixObservations": x["pre_fix_observations"],
            "postFixObservations": x["post_fix_observations"],
            "unaffectedObservations": x["unaffected_observations"],
            "contractViolated": x["contract_violated"],
            "additionalBehaviouralChanges": x["additional_behavioural_changes"],
            "checkedUnaffectedCount": x["checked_unaffected_count"],
            "historyComplete": x["history_complete"],
            "missingObjects": x["missing_objects"],
            "limitations": x["limitations"],
            "summary": x["evidence_summary"],
        })
    return out
