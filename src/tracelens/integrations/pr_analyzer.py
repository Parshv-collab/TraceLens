"""PR/MR behavioural intelligence analyzer and sanitized Markdown renderer (C5)."""

from __future__ import annotations

from dataclasses import dataclass
import os
import re
from typing import Any

from tracelens.contracts import InvestigationResult, SCHEMA_VERSION, _dataclass_to_dict
from tracelens.correlation.graph import redact_preserving_schema
from tracelens.dependencies.analyzer import analyze_dependencies
from tracelens.impact.scorer import compute_predictive_impact
from tracelens.investigate import run_investigation
from tracelens.reporting.sarif import render_sarif
from tracelens.security import RedactionPolicy, validate_git_ref

_MD_IMAGE_INLINE_RE = re.compile(r"!\[([^\]]*)\]\(([^)]*)\)", re.IGNORECASE)
_MD_IMAGE_UNCLOSED_RE = re.compile(
    r"!\[([^\]]*)\]\(\s*(?:https?:|//|data:)[^\n]*", re.IGNORECASE
)
_MD_IMAGE_REF_RE = re.compile(r"!\[([^\]]*)\]\[[^\]]*\]")
_AUTOLINK_RE = re.compile(r"<((?:https?|ftp|mailto):[^>\s]*)>", re.IGNORECASE)
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_HTML_TAG_COMPLETE_RE = re.compile(r"</?[A-Za-z][A-Za-z0-9:_-]*(?:\s[^>]*)?/?>")
_HTML_TAG_OPEN_RE = re.compile(
    r"<(?=(?:/?[A-Za-z][A-Za-z0-9:_-]*(?:[\s/>]|$)|!--|!\[))"
)


@dataclass(frozen=True)
class PRAnalysisResult:
    """Unified PR/MR analysis result combining investigation, impact, deps, and SARIF."""

    repo_root: str
    base_rev: str
    head_rev: str
    investigation_id: str
    report_sha256: str
    findings_count: int
    contradictions_count: int
    classification_summary: dict[str, Any]
    predictive_impact: dict[str, Any]
    dependency_report: dict[str, Any]
    intent_assessments: tuple[dict[str, Any], ...]
    sarif_summary: dict[str, Any]
    sarif: dict[str, Any]
    investigation: InvestigationResult
    limitations: tuple[str, ...] = ()
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return redact_preserving_schema(_dataclass_to_dict(self), RedactionPolicy())


def _summarize_sarif(sarif_payload: dict[str, Any]) -> dict[str, Any]:
    runs = sarif_payload.get("runs") or []
    results_list: list[dict[str, Any]] = []
    if runs and isinstance(runs[0], dict):
        raw_res = runs[0].get("results") or []
        results_list = [r for r in raw_res if isinstance(r, dict)]

    counts_by_level: dict[str, int] = {"error": 0, "warning": 0, "note": 0}
    counts_by_rule: dict[str, int] = {}
    for item in results_list:
        lvl = str(item.get("level", "note")).lower()
        counts_by_level[lvl] = counts_by_level.get(lvl, 0) + 1
        rid = str(item.get("ruleId", "UNKNOWN"))
        counts_by_rule[rid] = counts_by_rule.get(rid, 0) + 1

    return {
        "version": str(sarif_payload.get("version", "2.1.0")),
        "total_results": len(results_list),
        "counts_by_level": counts_by_level,
        "counts_by_rule": counts_by_rule,
    }


def _sanitize_markdown_text(text: str, policy: RedactionPolicy | None = None) -> str:
    """Scrub secrets and neutralize HTML tags / external markdown images in PR markdown."""
    pol = policy or RedactionPolicy()
    out = pol.redact_text(text)

    # Neutralize inline, reference, and unclosed markdown image embeds (e.g., ![alt](https://...))
    for _ in range(3):
        updated = _MD_IMAGE_INLINE_RE.sub(
            lambda m: f"[image stripped: {m.group(1).strip() or 'image'}]", out
        )
        if updated == out:
            break
        out = updated
    out = _MD_IMAGE_UNCLOSED_RE.sub(
        lambda m: f"[image stripped: {m.group(1).strip() or 'image'}]", out
    )
    out = _MD_IMAGE_REF_RE.sub(
        lambda m: f"[image stripped: {m.group(1).strip() or 'image'}]", out
    )

    # Escape HTML comments, autolinks, and raw HTML tags (both complete and unclosed)
    out = _HTML_COMMENT_RE.sub(
        lambda m: m.group(0).replace("<", "&lt;").replace(">", "&gt;"), out
    )
    out = _AUTOLINK_RE.sub(lambda m: f"&lt;{m.group(1)}&gt;", out)
    out = _HTML_TAG_COMPLETE_RE.sub(
        lambda m: m.group(0).replace("<", "&lt;").replace(">", "&gt;"), out
    )
    out = _HTML_TAG_OPEN_RE.sub("&lt;", out)

    # Final redaction pass in case stripping exposed a secret pattern
    return pol.redact_text(out)


def _cell(val: Any, policy: RedactionPolicy, max_len: int = 120) -> str:
    s = "" if val is None else str(val)
    s = " ".join(s.replace("\r", " ").replace("\n", " ").split())
    s = s.replace("|", "\\|")
    if len(s) > max_len:
        s = s[: max_len - 3] + "..."
    return _sanitize_markdown_text(s, policy)


def analyze_pr(
    repo_root: str,
    base_rev: str = "HEAD~1",
    head_rev: str = "HEAD",
    src: str = ".",
    tests_dir: str = "tests",
    intent_path: str | None = None,
    run_runtime: bool = False,
    run_mutation: bool = False,
) -> PRAnalysisResult:
    """Run read-only PR/MR behavioural analysis combining investigation, impact, deps, and SARIF."""
    if not isinstance(repo_root, str) or not repo_root or "\x00" in repo_root:
        raise ValueError("Invalid repo_root path")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in repo_root):
        raise ValueError("repo_root contains forbidden control characters")
    repo_real = os.path.realpath(repo_root)
    if not os.path.isdir(repo_real):
        raise FileNotFoundError(f"Repository directory not found: {repo_root}")

    validate_git_ref(base_rev)
    validate_git_ref(head_rev)

    redaction = RedactionPolicy()

    inv = run_investigation(
        repo_real,
        base_rev=base_rev,
        head_rev=head_rev,
        src=src,
        tests_dir=tests_dir,
        run_runtime=run_runtime,
        run_mutation=run_mutation,
        read_only=True,
        intent_contract_path=intent_path,
        include_dependencies=True,
    )

    predictive_impact = dict((inv.impact_analysis or {}).get("predictive_impact") or {})
    if not predictive_impact:
        pred_obj = compute_predictive_impact(
            repo_real,
            base_rev=base_rev,
            head_rev=head_rev,
            src=src,
            runtime_records=inv.runtime_records,
            mutation_results=inv.mutation_results,
            semantic_verdicts=inv.semantic_verdicts,
        )
        predictive_impact = redact_preserving_schema(pred_obj.to_dict(), redaction)
    else:
        predictive_impact = redact_preserving_schema(predictive_impact, redaction)

    dependency_report = dict(inv.dependency_report or {})
    if not dependency_report:
        dep_obj = analyze_dependencies(
            repo_real,
            base_rev=base_rev if base_rev != head_rev else None,
            head_rev=head_rev if base_rev != head_rev else None,
            src=src,
        )
        dependency_report = redact_preserving_schema(dep_obj.to_dict(), redaction)
    else:
        dependency_report = redact_preserving_schema(dependency_report, redaction)

    sarif_payload = redact_preserving_schema(
        render_sarif(inv.correlated_report, investigation=inv), redaction
    )
    sarif_summary = _summarize_sarif(sarif_payload)

    classification_summary = redact_preserving_schema(dict(inv.classification_summary or {}), redaction)
    intent_assessments = tuple(
        redact_preserving_schema(dict(x), redaction)
        for x in (inv.intent_assessments or ())
        if isinstance(x, dict)
    )
    limitations = tuple(redaction.redact_text(str(x)) for x in (inv.limitations or ()))

    return PRAnalysisResult(
        repo_root=str(inv.provenance.repo_root),
        base_rev=base_rev,
        head_rev=head_rev,
        investigation_id=inv.investigation_id,
        report_sha256=inv.report_sha256,
        findings_count=len(inv.correlated_report.findings),
        contradictions_count=len(inv.contradictions),
        classification_summary=classification_summary,
        predictive_impact=predictive_impact,
        dependency_report=dependency_report,
        intent_assessments=intent_assessments,
        sarif_summary=sarif_summary,
        sarif=sarif_payload,
        investigation=inv,
        limitations=limitations,
    )


def render_pr_markdown(result: PRAnalysisResult) -> str:
    """Render a sanitized, secrets-scrubbed Markdown summary for PR/MR comments."""
    policy = RedactionPolicy()
    lines: list[str] = []

    lines.append("## TraceLens PR Behavioural Intelligence Report")
    lines.append("")
    lines.append(f"- **Investigation ID**: `{_cell(result.investigation_id, policy)}`")
    lines.append(f"- **Revisions**: `{_cell(result.base_rev, policy)}` .. `{_cell(result.head_rev, policy)}`")
    lines.append(f"- **Report SHA-256**: `{_cell(result.report_sha256[:12], policy)}`")
    lines.append(
        f"- **Findings**: {int(result.findings_count)} | "
        f"**Contradictions**: {int(result.contradictions_count)}"
    )

    # Classification summary
    counts = result.classification_summary.get("counts") or {}
    if isinstance(counts, dict) and counts:
        lines.append("")
        lines.append("### Behavioural Classification Summary")
        lines.append("")
        lines.append("| Category | Count |")
        lines.append("|---|---:|")
        for key in (
            "confirmed_regression",
            "unresolved_behavioural_difference",
            "intentional_change",
            "equivalent_refactor",
            "test_gap",
            "unknown_unsupported",
        ):
            if key in counts:
                lines.append(f"| `{_cell(key, policy)}` | {int(counts.get(key, 0))} |")
        for key, val in sorted(counts.items()):
            if key not in (
                "confirmed_regression",
                "unresolved_behavioural_difference",
                "intentional_change",
                "equivalent_refactor",
                "test_gap",
                "unknown_unsupported",
            ):
                lines.append(f"| `{_cell(key, policy)}` | {int(val)} |")

    # Intent assessments
    if result.intent_assessments:
        lines.append("")
        lines.append("### Intent-Aware Assessments")
        lines.append("")
        lines.append("| File | Symbol | Classification | Explanation |")
        lines.append("|---|---|---|---|")
        for ia in result.intent_assessments[:15]:
            lines.append(
                f"| `{_cell(ia.get('file') or '-', policy)}` "
                f"| `{_cell(ia.get('symbol') or '-', policy)}` "
                f"| `{_cell(ia.get('classification') or '-', policy)}` "
                f"| {_cell(ia.get('explanation') or '', policy, max_len=160)} |"
            )

    # Predictive change-impact top risks
    sym_scores = [
        s
        for s in (result.predictive_impact.get("symbol_scores") or ())
        if isinstance(s, dict)
    ]
    if sym_scores:
        lines.append("")
        lines.append("### Predictive Change-Impact Top Risks")
        lines.append("")
        lines.append("| Tier | Score | File | Symbol |")
        lines.append("|---|---:|---|---|")
        for s in sym_scores[:10]:
            tier = _cell(str(s.get("risk_tier", "low")).upper(), policy)
            score_val = float(s.get("score", 0.0) or 0.0)
            lines.append(
                f"| `{tier}` | {score_val:.1f} "
                f"| `{_cell(s.get('file') or '-', policy)}` "
                f"| `{_cell(s.get('symbol') or '-', policy)}` |"
            )

    # Dependency intelligence
    dep_findings = [
        f
        for f in (result.dependency_report.get("findings") or ())
        if isinstance(f, dict)
    ]
    dep_specs = result.dependency_report.get("dependencies") or ()
    unused_or_missing = result.dependency_report.get("unused_or_missing") or ()
    if dep_specs or dep_findings or unused_or_missing:
        lines.append("")
        lines.append("### Dependency Intelligence")
        lines.append("")
        lines.append(
            f"- Declared dependencies: {len(dep_specs)} | "
            f"Risk findings: {len(dep_findings)} | "
            f"Unused/missing: {len(unused_or_missing)}"
        )
        for df in dep_findings[:10]:
            sev = _cell(str(df.get("severity", "info")).upper(), policy)
            pkg = _cell(df.get("package", "?"), policy)
            kind = _cell(df.get("risk_kind", "?"), policy)
            summary = _cell(df.get("summary", ""), policy, max_len=180)
            lines.append(f"- **[{sev}]** `{pkg}` ({kind}): {summary}")

    # SARIF summary
    if result.sarif_summary:
        lines.append("")
        lines.append("### SARIF Summary")
        lines.append("")
        by_lvl = result.sarif_summary.get("counts_by_level") or {}
        lines.append(
            f"- Total results: {int(result.sarif_summary.get('total_results', 0))} "
            f"(error={int(by_lvl.get('error', 0))}, "
            f"warning={int(by_lvl.get('warning', 0))}, "
            f"note={int(by_lvl.get('note', 0))})"
        )

    # Highlighted findings
    inv_obj = result.investigation
    if isinstance(inv_obj, InvestigationResult):
        findings = list(inv_obj.correlated_report.findings)
    elif isinstance(inv_obj, dict):
        findings = list(inv_obj.get("correlated_report", {}).get("findings") or ())
    else:
        findings = []

    if findings:
        lines.append("")
        lines.append("### Key Findings")
        lines.append("")
        for f in findings[:10]:
            if isinstance(f, dict):
                ek_val = f.get("evidence_kind", "HYPOTHESIS")
                title_val = f.get("title", "")
                summary_val = f.get("summary", "")
                f_path = f.get("file")
                f_line = f.get("lineno")
            else:
                ek_val = f.evidence_kind.value
                title_val = f.title
                summary_val = f.summary
                f_path = f.file
                f_line = f.lineno
            ek = _cell(ek_val, policy)
            title = _cell(title_val, policy)
            summary = _cell(summary_val, policy, max_len=180)
            loc = f"{f_path}:{f_line}" if f_path and f_line else (f_path or "project")
            lines.append(f"- `[{ek}]` **{title}** (`{_cell(loc, policy)}`): {summary}")

    if result.limitations:
        lines.append("")
        lines.append("### Limitations & Caveats")
        lines.append("")
        for lim in result.limitations[:10]:
            lines.append(f"- {_cell(lim, policy, max_len=200)}")

    rendered = "\n".join(lines) + "\n"
    return _sanitize_markdown_text(rendered, policy)
