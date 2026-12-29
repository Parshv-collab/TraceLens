"""Deterministic chronological and pipeline timeline builder."""

from __future__ import annotations

from typing import Any, Sequence

from tracelens.contracts import Contradiction, EvidenceNode, SourceChangeSet, TimelineEntry
from tracelens.correlation.graph_utils import _as_dict, _norm_file, _symbols_match
from tracelens.security import RedactionPolicy


def _collect_history_timeline_items(
    nodes: Sequence[EvidenceNode], evolution_timelines: Sequence[Any] | None,
    historical_analysis: dict[str, Any] | None, bisect_result: Any, policy: RedactionPolicy,
    node_by_key: dict[tuple[str, str], list[str]], raw_items: list[tuple[str, int, str, str, str, str | None, str | None, tuple[str, ...]]],
) -> None:
    for tl in evolution_timelines or ():
        tld = _as_dict(tl)
        for step_idx, st in enumerate(tld.get("steps", ()) or ()):
            std = _as_dict(st)
            commit, ts = str(std.get("commit") or ""), str(std.get("author_date") or "") or None
            sym, fpath, cls = std.get("symbol_new") or std.get("symbol_old") or tld.get("symbol", "?"), std.get("file_new") or std.get("file_old") or tld.get("file", "?"), str(std.get("classification", "change"))
            m_ids = tuple(n.evidence_id for n in nodes if n.department == "E" and n.commit == commit and _norm_file(n.file) == _norm_file(fpath))
            raw_items.append((ts or "", step_idx, "E", f"symbol_evolution:{cls}", policy.redact_text(f"{fpath}:{sym} [{cls}] {std.get('subject', '')}".strip()), commit or None, ts, m_ids))
    if historical_analysis:
        head_meta = historical_analysis.get("head_metadata") or {}
        head_sha, head_ts = str(head_meta.get("sha") or historical_analysis.get("head_rev") or ""), str(head_meta.get("author_date") or "") or None
        for diff_idx, ed in enumerate(historical_analysis.get("expression_diffs", ()) or ()):
            c_meta = ed.get("commit_metadata") or head_meta
            sha, ts = str(c_meta.get("sha") or head_sha), str(c_meta.get("author_date") or head_ts or "") or None
            fpath, ctx_s, cls = ed.get("file", "?"), ed.get("context", "?"), ed.get("classification", "unverified_change")
            ev_ids = tuple(n.evidence_id for n in nodes if n.department == "E" and n.kind == "history_diff" and _norm_file(n.file) == _norm_file(fpath) and _symbols_match(n.symbol, ed.get("symbol_new") or ctx_s))
            raw_items.append((ts or "", 100 + diff_idx, "E", f"commit_diff:{cls}", policy.redact_text(f"{fpath}:{ctx_s} ({cls})"), sha or None, ts, ev_ids))
    if bisect_result is not None:
        bd = _as_dict(bisect_result)
        if bd.get("first_bad_commit") or bd.get("steps"):
            bad_c = bd.get("first_bad_commit")
            raw_items.append(("", 200, "E", "semantic_bisect", policy.redact_text(str(bd.get("reason") or f"Bisect on {bd.get('file')}:{bd.get('function_name')}")), str(bad_c) if bad_c else None, None, tuple(node_by_key.get(("E", "bisect_result"), []))))


def _collect_runtime_and_dept_items(
    nodes: Sequence[EvidenceNode], source_change: SourceChangeSet | None,
    runtime_records: Sequence[Any] | None, contradictions: Sequence[Contradiction], policy: RedactionPolicy,
    node_by_key: dict[tuple[str, str], list[str]], raw_items: list[tuple[str, int, str, str, str, str | None, str | None, tuple[str, ...]]],
) -> None:
    if source_change is not None:
        raw_items.append(("", 300, "A", "source_discovery", f"Indexed {len(source_change.files)} file(s) (fingerprint {source_change.fingerprint[:12]}).", source_change.head_rev, None, tuple(node_by_key.get(("A", "source_file"), []))[:8]))
    for idx, n in enumerate(nodes):
        if n.department == "A" and n.kind in ("change_impact", "predictive_impact", "dependency_risk"):
            raw_items.append(("", 310 + idx, "A", n.kind, n.summary, n.commit, None, (n.evidence_id,)))
        elif n.department == "B":
            raw_items.append(("", 400 + idx, "B", n.kind, n.summary, n.commit, None, (n.evidence_id,)))
        elif n.department == "C" and n.kind in ("runtime_comparison", "drift_alert"):
            raw_items.append(("", 550 + idx, "C", n.kind, n.summary, None, None, (n.evidence_id,)))
        elif n.department == "D":
            raw_items.append(("", 600 + idx, "D", n.kind, n.summary, n.commit, None, (n.evidence_id,)))
        elif n.department == "F":
            raw_items.append(("", 700 + idx, "F", n.kind, n.summary, n.commit, None, (n.evidence_id,)))
    for idx, rec in enumerate(runtime_records or ()):
        rd = _as_dict(rec)
        rt = rd.get("runtime") if isinstance(rd.get("runtime"), dict) else rd
        ts, run_id = str(rt.get("timestamp_utc") or "") or None, str(rt.get("run_id") or f"run-{idx + 1}")
        ev_ids = tuple(n.evidence_id for n in nodes if n.department == "C" and n.kind == "runtime_record" and (n.payload or {}).get("run_id") == run_id)
        raw_items.append((ts or "", 500 + idx, "C", "runtime_execution", policy.redact_text(f"Run {run_id} ({rt.get('entry', '?')}): exit={rt.get('exit_status')}, complete={rt.get('complete')}, truncated={rt.get('truncated')}"), None, ts, ev_ids))
    for idx, c in enumerate(contradictions):
        raw_items.append(("", 800 + idx, "F", f"contradiction:{c.category}", c.summary, None, None, c.evidence_ids))


def build_timeline(
    nodes: Sequence[EvidenceNode] = (), *, source_change: SourceChangeSet | None = None,
    runtime_records: Sequence[Any] | None = None, historical_analysis: dict[str, Any] | None = None,
    evolution_timelines: Sequence[Any] | None = None, bisect_result: Any = None,
    contradictions: Sequence[Contradiction] = (),
) -> tuple[TimelineEntry, ...]:
    """Build a deterministic investigation TimelineEntry sequence ordered by timestamp/commit/department."""
    policy = RedactionPolicy()
    raw_items: list[tuple[str, int, str, str, str, str | None, str | None, tuple[str, ...]]] = []
    node_by_key: dict[tuple[str, str], list[str]] = {}
    for n in nodes:
        node_by_key.setdefault((n.department, n.kind), []).append(n.evidence_id)
    _collect_history_timeline_items(nodes, evolution_timelines, historical_analysis, bisect_result, policy, node_by_key, raw_items)
    _collect_runtime_and_dept_items(nodes, source_change, runtime_records, contradictions, policy, node_by_key, raw_items)
    raw_items.sort(key=lambda item: (0 if item[0] else 1, item[0], item[1], item[2], item[3], item[4]))
    return tuple(
        TimelineEntry(seq=seq, timestamp_utc=ts_disp, commit=commit, department=dept, event_type=ev_type, summary=summary, evidence_ids=tuple(dict.fromkeys(ev_ids)))
        for seq, (_, _, dept, ev_type, summary, commit, ts_disp, ev_ids) in enumerate(raw_items, 1)
    )
