"""Cross-system evidence provenance graph, contradiction detection, and timeline builder (Department F)."""

from __future__ import annotations

from dataclasses import dataclass, is_dataclass
import re
from typing import Any, Sequence

from tracelens.contracts import (
    Contradiction,
    EpistemicStatus,
    EvidenceEdge,
    EvidenceNode,
    MutantStatus,
    MutationResult,
    SemanticVerdict,
    SourceChangeSet,
    TimelineEntry,
    VerdictStatus,
    _dataclass_to_dict,
)
from tracelens.security import RedactionPolicy, sha256_json

_BASELINE_INFO_REASONS: frozenset[str] = frozenset(
    {"line_tracing_disabled", "c_extension_frames_untraced"}
)

_SAFE_SCHEMA_KEYS: frozenset[str] = frozenset({"author_date", "author", "author_name"})

_SYMBOL_MAP_KEYS: frozenset[str] = frozenset(
    {
        "symbols",
        "class_bases",
        "imports",
        "impact_paths",
        "var_types",
        "type_observations",
        "type_observation_diffs",
        "domain_assumption_diffs",
        "state_transition_diffs",
        "file_diffs",
    }
)


def redact_preserving_schema(obj: Any, policy: RedactionPolicy | None = None, max_depth: int = 8) -> Any:
    """Scrub secrets via RedactionPolicy while preserving non-secret TraceLens metadata keys like 'author_date'."""
    pol = policy or RedactionPolicy()

    def _walk(val: Any, depth: int, active_ids: set[int], parent_key: str | None = None) -> Any:
        if val is None or isinstance(val, (bool, int, float)):
            return val
        if isinstance(val, str):
            return pol.redact_text(val)
        if isinstance(val, bytes):
            return pol.redact_text(val.decode("utf-8", errors="replace"))
        if isinstance(val, (dict, list, tuple, set, frozenset)):
            oid = id(val)
            if oid in active_ids:
                return "[CYCLE]"
            if depth >= max_depth:
                return "[MAX_DEPTH]"
            next_ids = active_ids | {oid}
            if isinstance(val, dict):
                in_symbol_map = parent_key in _SYMBOL_MAP_KEYS
                out: dict[Any, Any] = {}
                for k, v in val.items():
                    clean_k = pol.redact_text(k) if isinstance(k, str) else _walk(k, depth + 1, next_ids)
                    if (
                        not in_symbol_map
                        and isinstance(k, str)
                        and k not in _SAFE_SCHEMA_KEYS
                        and pol.is_sensitive_name(k)
                    ):
                        out[clean_k] = pol.redacted_marker
                    else:
                        child_parent = None if in_symbol_map else (k if isinstance(k, str) else None)
                        out[clean_k] = _walk(v, depth + 1, next_ids, child_parent)
                return out
            if isinstance(val, list):
                return [_walk(item, depth + 1, next_ids) for item in val]
            if isinstance(val, tuple):
                return tuple(_walk(item, depth + 1, next_ids) for item in val)
            if isinstance(val, set):
                return {_walk(item, depth + 1, next_ids) for item in val}
            return frozenset(_walk(item, depth + 1, next_ids) for item in val)
        return pol.redact_text(repr(val))

    return _walk(obj, 0, set())


def _as_dict(obj: Any) -> dict[str, Any]:
    if obj is None:
        return {}
    if isinstance(obj, dict):
        return obj
    if is_dataclass(obj) and not isinstance(obj, type):
        return _dataclass_to_dict(obj)
    return {}


def _norm_file(path: str | None) -> str | None:
    if not path or not isinstance(path, str):
        return None
    norm = path.strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm or None


def _norm_symbol(symbol: str | None) -> str | None:
    if not symbol or not isinstance(symbol, str):
        return None
    s = symbol.strip()
    if s.endswith("()"):
        s = s[:-2]
    if ":" in s:
        s = s.split(":", 1)[1]
    return s or None


def _symbols_match(
    sym_a: str | None,
    sym_b: str | None,
    *,
    allow_method_co_name: bool = False,
) -> bool:
    """Compare symbol names (caller MUST ensure normalized files already match!)."""
    na = _norm_symbol(sym_a)
    nb = _norm_symbol(sym_b)
    if not na or not nb:
        return False
    if na == nb:
        return True
    if allow_method_co_name:
        if "." in na and "." not in nb and na.rsplit(".", 1)[1] == nb:
            return True
        if "." in nb and "." not in na and nb.rsplit(".", 1)[1] == na:
            return True
    return False


def _ev_id(dept: str, payload: Any) -> str:
    return f"EV-{dept}-{sha256_json(payload)[:12]}"


def _edge_id(source_id: str, target_id: str, relation: str, refs: tuple[str, ...]) -> str:
    return f"EDGE-{sha256_json({'s': source_id, 't': target_id, 'r': relation, 'refs': list(refs)})[:12]}"


def _contra_id(category: str, evidence_ids: tuple[str, ...], summary: str) -> str:
    return f"CONTRA-{sha256_json({'c': category, 'e': list(evidence_ids), 's': summary})[:12]}"


def _is_incomplete_runtime(rt: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons = [str(r) for r in (rt.get("missing_event_reasons") or ()) if r]
    sig_reasons = [r for r in reasons if r not in _BASELINE_INFO_REASONS]
    incomplete = bool(
        rt.get("corrupt")
        or rt.get("truncated")
        or rt.get("timed_out")
        or rt.get("interrupted")
        or (rt.get("complete") is False)
        or sig_reasons
    )
    return incomplete, reasons


def _parse_runtime_comparison_refs(
    runtime_comparison: dict[str, Any],
) -> list[tuple[str | None, str | None, int | None, str]]:
    """Extract (file, symbol, lineno, text) provenance pointers from runtime_comparison sections."""
    refs: list[tuple[str | None, str | None, int | None, str]] = []
    sections = runtime_comparison.get("sections", {}) or {}
    for line in sections.get("change", ()) or ():
        s = str(line)
        # Format 1: "<path>:<lineno>: <kind>:<name> modified..."
        m1 = re.match(r"^([^:\s]+\.py):(\d+):\s*(?:[a-z_]+:)?([A-Za-z_][A-Za-z0-9_.]*)\b", s)
        if m1:
            refs.append((_norm_file(m1.group(1)), m1.group(3), int(m1.group(2)), s))
            continue
        m_f = re.match(r"^([^:\s]+\.py):(\d+):", s)
        if m_f:
            refs.append((_norm_file(m_f.group(1)), None, int(m_f.group(2)), s))
    for line in sections.get("evidence", ()) or ():
        s = str(line)
        m_exc = re.search(r"\bat\s+([^:\s]+\.py):(\d+)\s+in\s+([A-Za-z_<>][A-Za-z0-9_.]*)", s)
        if m_exc:
            refs.append((_norm_file(m_exc.group(1)), m_exc.group(3), int(m_exc.group(2)), s))
    for line in sections.get("consequence", ()) or ():
        s = str(line)
        m_var = re.search(r"(?:var|state transitions)\s+'([^:']+):([A-Za-z_<>][A-Za-z0-9_.]*)\.[^']+'", s)
        if m_var:
            refs.append((_norm_file(m_var.group(1)), m_var.group(2), None, s))
            continue
        for m_fn in re.finditer(r"([A-Za-z0-9_./-]+\.py):([A-Za-z_<>][A-Za-z0-9_.]*)", s):
            refs.append((_norm_file(m_fn.group(1)), m_fn.group(2), None, s))
    return refs


def _normalize_verdict_item(
    item: Any,
    meta: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str | None, str | None, int | None, str | None]:
    """Normalize SemanticVerdict or enriched dict -> (verdict_dict, file, symbol, lineno, commit)."""
    extra = dict(meta or {})
    if isinstance(item, dict) and "verdict" in item:
        for k in ("file", "symbol", "lineno", "commit", "context"):
            if k in item and item[k] is not None:
                extra.setdefault(k, item[k])
        v_dict = _as_dict(item["verdict"])
    else:
        v_dict = _as_dict(item)
    f_path = _norm_file(extra.get("file"))
    sym = extra.get("symbol") or extra.get("context")
    lineno = extra.get("lineno")
    commit = extra.get("commit")
    return v_dict, f_path, sym, (int(lineno) if isinstance(lineno, int) else None), commit


def _epistemic_for_semantic(v_dict: dict[str, Any]) -> tuple[EpistemicStatus, str, tuple[str, ...]]:
    status = str(v_dict.get("status", ""))
    backend = str(v_dict.get("solver_backend", "none"))
    witness = v_dict.get("verified_witness")
    replay = v_dict.get("replay_outcome") or {}
    assumptions = v_dict.get("assumptions") or {}
    reason = str(v_dict.get("reason", ""))
    domain_summary = str(v_dict.get("domain_summary", ""))

    uncertainty: list[str] = []
    if assumptions.get("bounded_exhaustive"):
        uncertainty.append("Equivalence holds only over declared finite bounded domain.")
    if assumptions.get("allow_str_container"):
        uncertainty.append(
            f"String/container bounds: str_max_len={assumptions.get('str_max_len')}, "
            f"container_max_len={assumptions.get('container_max_len')}."
        )
    if domain_summary:
        uncertainty.append(domain_summary)

    if status == VerdictStatus.DIFFERENT.value:
        if witness is not None and replay.get("diverged") is True:
            return EpistemicStatus.INDEPENDENTLY_VERIFIED, "high", tuple(uncertainty)
        if witness is not None:
            uncertainty.append("Replay outcome record missing explicit diverged=True flag.")
            return EpistemicStatus.SOLVER_DERIVED, "medium", tuple(uncertainty)
        uncertainty.append("No verified distinguishing replay witness attached.")
        return EpistemicStatus.HYPOTHESIS, "low", tuple(uncertainty)

    if status == VerdictStatus.EQUIVALENT.value:
        if backend in ("z3", "normalized_ast", "exhaustive", "cfg+z3"):
            conf = "high" if not assumptions.get("bounded_exhaustive") else "medium"
            return EpistemicStatus.SOLVER_DERIVED, conf, tuple(uncertainty)
        return EpistemicStatus.SOLVER_DERIVED, "medium", tuple(uncertainty)

    uncertainty.append(reason or f"Semantic status is {status}.")
    return EpistemicStatus.UNKNOWN_UNSUPPORTED, "low", tuple(uncertainty)


@dataclass(frozen=True)
class EvidenceGraph:
    """Typed, provenance-linked cross-department evidence graph."""

    nodes: tuple[EvidenceNode, ...]
    edges: tuple[EvidenceEdge, ...]
    contradictions: tuple[Contradiction, ...]
    timeline: tuple[TimelineEntry, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [n.to_dict() for n in self.nodes],
            "edges": [e.to_dict() for e in self.edges],
            "contradictions": [c.to_dict() for c in self.contradictions],
            "timeline": [t.to_dict() for t in self.timeline],
            "summary": {
                "node_count": len(self.nodes),
                "edge_count": len(self.edges),
                "contradiction_count": len(self.contradictions),
                "timeline_count": len(self.timeline),
                "departments": sorted({n.department for n in self.nodes}),
                "epistemic_counts": {
                    s.value: sum(1 for n in self.nodes if n.epistemic_status == s)
                    for s in EpistemicStatus
                },
            },
        }


def detect_contradictions(
    nodes: Sequence[EvidenceNode] = (),
    edges: Sequence[EvidenceEdge] = (),
    *,
    runtime_comparison: dict[str, Any] | None = None,
    runtime_records: Sequence[Any] | None = None,
    semantic_verdicts: Sequence[Any] | None = None,
    mutation_results: Sequence[MutationResult] | None = None,
    historical_analysis: dict[str, Any] | None = None,
    evolution_timelines: Sequence[Any] | None = None,
    refactor_items: Sequence[Any] | None = None,
) -> tuple[Contradiction, ...]:
    """Detect concrete cross-system contradictions backed by shared provenance."""
    policy = RedactionPolicy()
    node_list = list(nodes)
    contradictions: list[Contradiction] = []
    seen_keys: set[tuple[str, tuple[str, ...]]] = set()

    def _add(category: str, ev_ids: Sequence[str], summary: str, severity: str = "warning") -> None:
        ordered = tuple(dict.fromkeys(str(e) for e in ev_ids if e))
        key = (category, tuple(sorted(ordered)))
        if key in seen_keys:
            return
        seen_keys.add(key)
        clean_sum = policy.redact_text(summary)
        contradictions.append(
            Contradiction(
                contradiction_id=_contra_id(category, ordered, clean_sum),
                evidence_ids=ordered,
                category=category,
                summary=clean_sum,
                severity=severity,
            )
        )

    # Index semantic equivalence/divergence claims from EvidenceNodes (Dept B, E, F)
    equiv_nodes: list[EvidenceNode] = []
    diff_verified_nodes: list[EvidenceNode] = []
    mut_survived_nodes: list[EvidenceNode] = []
    mut_killed_nodes: list[EvidenceNode] = []
    runtime_div_nodes: list[EvidenceNode] = []
    incomplete_runtime_nodes: list[EvidenceNode] = []
    unchanged_runtime_nodes: list[EvidenceNode] = []
    refactor_nodes: list[EvidenceNode] = []
    history_nodes: list[EvidenceNode] = []

    for n in node_list:
        p = n.payload or {}
        st = str(p.get("verdict_status") or p.get("status") or "")
        cls = str(p.get("classification") or "")
        if n.kind in ("semantic_verdict", "history_diff", "evolution_step", "refactor_item"):
            if st == VerdictStatus.EQUIVALENT.value or cls in ("equivalent_refactor", "EQUIVALENT_REFACTOR"):
                equiv_nodes.append(n)
            elif st == VerdictStatus.DIFFERENT.value and (
                p.get("verified_witness") is not None or n.epistemic_status == EpistemicStatus.INDEPENDENTLY_VERIFIED
            ):
                diff_verified_nodes.append(n)
        if n.kind == "mutation_result":
            mst = str(p.get("mutant_status") or "")
            if mst == MutantStatus.SURVIVED.value:
                mut_survived_nodes.append(n)
            elif mst == MutantStatus.KILLED.value:
                mut_killed_nodes.append(n)
        if n.kind == "runtime_comparison":
            labels = [str(lb) for lb in (p.get("labels") or ())]
            if any(lb in ("Behavioural difference", "Potential regression") for lb in labels):
                runtime_div_nodes.append(n)
            if any("unchanged" in lb.lower() for lb in labels):
                unchanged_runtime_nodes.append(n)
            # Check missing_event_reasons embedded in runtime_comparison
            mer = p.get("missing_event_reasons") or {}
            if isinstance(mer, dict):
                all_r = [*(mer.get("previous") or ()), *(mer.get("current") or ())]
                if any(str(r) not in _BASELINE_INFO_REASONS for r in all_r):
                    incomplete_runtime_nodes.append(n)
        if n.kind == "runtime_record":
            if p.get("incomplete"):
                incomplete_runtime_nodes.append(n)
            if p.get("exceptions"):
                runtime_div_nodes.append(n)
        if n.kind == "refactor_item":
            refactor_nodes.append(n)
        if n.kind in ("history_diff", "evolution_step"):
            history_nodes.append(n)

    # Also inspect direct keyword arguments if nodes were not pre-populated for those signals
    if runtime_comparison and not any(n.kind == "runtime_comparison" for n in node_list):
        rc_id = _ev_id("C", {"kind": "runtime_comparison", "labels": runtime_comparison.get("labels", [])})
        labels = [str(lb) for lb in (runtime_comparison.get("labels") or ())]
        if any(lb in ("Behavioural difference", "Potential regression") for lb in labels):
            runtime_div_nodes.append(
                EvidenceNode(
                    evidence_id=rc_id,
                    department="C",
                    epistemic_status=EpistemicStatus.CORRELATED,
                    kind="runtime_comparison",
                    title="Runtime comparison",
                    summary=", ".join(labels),
                    payload={
                        "labels": labels,
                        "refs": [
                            {"file": f, "symbol": s, "lineno": ln, "text": txt}
                            for f, s, ln, txt in _parse_runtime_comparison_refs(runtime_comparison)
                        ],
                        "missing_event_reasons": runtime_comparison.get("missing_event_reasons", {}),
                    },
                )
            )
        if any("unchanged" in lb.lower() for lb in labels):
            unchanged_runtime_nodes.append(
                EvidenceNode(
                    evidence_id=rc_id,
                    department="C",
                    epistemic_status=EpistemicStatus.CORRELATED,
                    kind="runtime_comparison",
                    title="Runtime comparison",
                    summary=", ".join(labels),
                    payload={
                        "labels": labels,
                        "missing_event_reasons": runtime_comparison.get("missing_event_reasons", {}),
                    },
                )
            )

    # 1. Semantic EQUIVALENT vs Runtime Behavioural difference / Potential regression on same (file, symbol)
    for eq_n in equiv_nodes:
        eq_file = _norm_file(eq_n.file)
        eq_sym = eq_n.symbol
        if not eq_file or not eq_sym:
            continue
        for rt_n in runtime_div_nodes:
            matched_ref = False
            if rt_n.kind == "runtime_comparison":
                for ref in (rt_n.payload or {}).get("refs", ()):
                    rf = _norm_file(ref.get("file"))
                    rs = ref.get("symbol")
                    if rf == eq_file and _symbols_match(eq_sym, rs, allow_method_co_name=True):
                        matched_ref = True
                        break
            elif rt_n.kind == "runtime_record":
                for exc in (rt_n.payload or {}).get("exceptions", ()):
                    ef = _norm_file(exc.get("file"))
                    es = exc.get("func")
                    if ef == eq_file and _symbols_match(eq_sym, es, allow_method_co_name=True):
                        matched_ref = True
                        break
            if matched_ref:
                _add(
                    "semantic_vs_runtime_divergence",
                    (eq_n.evidence_id, rt_n.evidence_id),
                    (
                        f"Semantic equivalence claimed for {eq_file}:{_norm_symbol(eq_sym)}, "
                        f"but runtime observed behavioural difference / regression ({rt_n.summary})."
                    ),
                    severity="error",
                )

    # 2a. Semantic DIFFERENT (with verified replay witness) vs MutantStatus.SURVIVED on altered symbol/guard
    for dn in diff_verified_nodes:
        d_file = _norm_file(dn.file)
        if not d_file:
            continue
        for mn in mut_survived_nodes:
            if mn.evidence_id == dn.evidence_id:
                continue
            m_file = _norm_file(mn.file)
            if m_file != d_file:
                continue
            same_line = dn.lineno is not None and mn.lineno is not None and dn.lineno == mn.lineno
            same_sym = bool(dn.symbol and mn.symbol and _symbols_match(dn.symbol, mn.symbol, allow_method_co_name=True))
            if same_line or same_sym:
                _add(
                    "semantic_vs_mutation_mismatch",
                    (dn.evidence_id, mn.evidence_id),
                    (
                        f"Verified semantic divergence at {d_file}:{dn.lineno or mn.lineno or '?'} "
                        f"({ _norm_symbol(dn.symbol or mn.symbol) or 'guard' }) coincides with SURVIVED mutant "
                        f"'{(mn.payload or {}).get('mut_src_segment', '')}'; covering tests failed to detect divergence."
                    ),
                    severity="warning",
                )

    # 2b. Semantic EQUIVALENT vs KILLED mutant where expected identical
    for mn in mut_killed_nodes:
        mp = mn.payload or {}
        m_file = _norm_file(mn.file)
        # Direct self-contradiction on mutant's own semantic verdict
        if str(mp.get("semantic_status", "")) == VerdictStatus.EQUIVALENT.value:
            _add(
                "semantic_vs_mutation_mismatch",
                (mn.evidence_id,),
                (
                    f"Mutant at {m_file}:{mn.lineno} was KILLED by tests despite semantic verdict EQUIVALENT "
                    f"(possible side-effect, exception, or out-of-domain dependency)."
                ),
                severity="error",
            )
            continue
        for eq_n in equiv_nodes:
            if _norm_file(eq_n.file) != m_file:
                continue
            same_line = eq_n.lineno is not None and mn.lineno is not None and eq_n.lineno == mn.lineno
            same_sym = bool(
                eq_n.symbol and mn.symbol and _symbols_match(eq_n.symbol, mn.symbol, allow_method_co_name=True)
            )
            if same_line or same_sym:
                _add(
                    "semantic_vs_mutation_mismatch",
                    (eq_n.evidence_id, mn.evidence_id),
                    (
                        f"Semantic EQUIVALENT claim at {m_file}:{mn.lineno or eq_n.lineno} contradicts KILLED mutant "
                        f"({mp.get('orig_src', '')} -> {mp.get('mut_src_segment', '')})."
                    ),
                    severity="error",
                )

    # 3. verify_refactor vs history_diff classification mismatch on same (file, symbol)
    def _norm_ref_cls(cls_str: str) -> str:
        c = cls_str.strip()
        if c in ("EQUIVALENT_REFACTOR", "equivalent_refactor"):
            return "equivalent"
        if c in ("SILENT_BUG_DETECTED", "INTENTIONAL_CHANGE", "behavioural_change_verified"):
            return "different"
        return "unresolved"

    for rn in refactor_nodes:
        r_file = _norm_file(rn.file)
        r_sym = rn.symbol
        if not r_file or not r_sym:
            continue
        r_cls = str((rn.payload or {}).get("classification", ""))
        r_bucket = _norm_ref_cls(r_cls)
        for hn in history_nodes:
            if _norm_file(hn.file) != r_file:
                continue
            if not _symbols_match(r_sym, hn.symbol):
                continue
            h_cls = str((hn.payload or {}).get("classification", ""))
            h_bucket = _norm_ref_cls(h_cls)
            if r_bucket != h_bucket:
                _add(
                    "refactor_vs_history_mismatch",
                    (rn.evidence_id, hn.evidence_id),
                    (
                        f"Refactor verifier classified {r_file}:{_norm_symbol(r_sym)} as '{r_cls}', "
                        f"contradicting historical analysis classification '{h_cls}'."
                    ),
                    severity="error" if ("equivalent" in (r_bucket, h_bucket) and "different" in (r_bucket, h_bucket)) else "warning",
                )

    # 4. Truncated/incomplete runtime trace paired with "Unchanged" or "equivalent" claim
    for inc_n in incomplete_runtime_nodes:
        inc_reasons = (inc_n.payload or {}).get("missing_event_reasons", ())
        sig_reasons = [str(r) for r in inc_reasons if str(r) not in _BASELINE_INFO_REASONS]
        reason_desc = ", ".join(sig_reasons) if sig_reasons else "incomplete/truncated trace"
        # Check against unchanged runtime_comparison nodes
        for un_n in unchanged_runtime_nodes:
            _add(
                "incomplete_trace_unchanged_claim",
                (inc_n.evidence_id, un_n.evidence_id),
                (
                    f"Runtime comparison claimed 'Unchanged' despite incomplete/truncated trace "
                    f"({reason_desc})."
                ),
                severity="error",
            )
        # Check against runtime_comparison itself having both Unchanged and missing_event_reasons
        if inc_n.kind == "runtime_comparison" and any(
            "unchanged" in str(lb).lower() for lb in ((inc_n.payload or {}).get("labels") or ())
        ):
            _add(
                "incomplete_trace_unchanged_claim",
                (inc_n.evidence_id,),
                f"Runtime comparison claimed 'Unchanged' with missing_event_reasons ({reason_desc}).",
                severity="error",
            )
        # Check against EQUIVALENT claims sharing the traced file
        traced_files = {_norm_file(f) for f in (inc_n.payload or {}).get("traced_files", ()) if f}
        if inc_n.file:
            traced_files.add(_norm_file(inc_n.file))
        for eq_n in equiv_nodes:
            ef = _norm_file(eq_n.file)
            if ef and ef in traced_files:
                _add(
                    "incomplete_trace_unchanged_claim",
                    (inc_n.evidence_id, eq_n.evidence_id),
                    (
                        f"Equivalence/unchanged claim on {ef}:{_norm_symbol(eq_n.symbol) or '?'} "
                        f"overlaps incomplete runtime trace ({reason_desc})."
                    ),
                    severity="warning",
                )

    # Check direct raw runtime_records if incomplete and paired with Unchanged/EQUIVALENT
    for idx, rec in enumerate(runtime_records or ()):
        rt = _as_dict(rec)
        if "runtime" in rt and isinstance(rt["runtime"], dict):
            rt = rt["runtime"]
        inc, reasons = _is_incomplete_runtime(rt)
        if not inc:
            continue
        rec_id = _ev_id("C", {"kind": "runtime_record", "run_id": rt.get("run_id", idx), "ts": rt.get("timestamp_utc", "")})
        sig = [r for r in reasons if r not in _BASELINE_INFO_REASONS]
        reason_desc = ", ".join(sig) if sig else "incomplete/truncated trace"
        if runtime_comparison and any("unchanged" in str(lb).lower() for lb in runtime_comparison.get("labels", ())):
            rc_id = _ev_id("C", {"kind": "runtime_comparison", "labels": runtime_comparison.get("labels", [])})
            _add(
                "incomplete_trace_unchanged_claim",
                (rec_id, rc_id),
                f"Runtime comparison claimed 'Unchanged' despite incomplete trace ({reason_desc}).",
                severity="error",
            )

    return tuple(contradictions)


def build_timeline(
    nodes: Sequence[EvidenceNode] = (),
    *,
    source_change: SourceChangeSet | None = None,
    runtime_records: Sequence[Any] | None = None,
    historical_analysis: dict[str, Any] | None = None,
    evolution_timelines: Sequence[Any] | None = None,
    bisect_result: Any = None,
    contradictions: Sequence[Contradiction] = (),
) -> tuple[TimelineEntry, ...]:
    """Build a deterministic investigation TimelineEntry sequence ordered by timestamp/commit/department."""
    policy = RedactionPolicy()
    raw_items: list[tuple[str, int, str, str, str, str | None, str, tuple[str, ...]]] = []
    # tuple: (ts_sort, order_hint, dept, event_type, summary, commit, ts_display_or_none, evidence_ids)

    node_by_key: dict[tuple[str, str], list[str]] = {}
    for n in nodes:
        node_by_key.setdefault((n.department, n.kind), []).append(n.evidence_id)

    # 1. History evolution steps (ordered chronologically from base -> head)
    for tl in evolution_timelines or ():
        tld = _as_dict(tl)
        for step_idx, st in enumerate(tld.get("steps", ()) or ()):
            std = _as_dict(st)
            commit = str(std.get("commit") or "")
            ts = str(std.get("author_date") or "") or None
            sym = std.get("symbol_new") or std.get("symbol_old") or tld.get("symbol", "?")
            fpath = std.get("file_new") or std.get("file_old") or tld.get("file", "?")
            cls = str(std.get("classification", "change"))
            matching_ids = tuple(
                n.evidence_id
                for n in nodes
                if n.department == "E" and n.commit == commit and _norm_file(n.file) == _norm_file(fpath)
            )
            raw_items.append(
                (
                    ts or "",
                    step_idx,
                    "E",
                    f"symbol_evolution:{cls}",
                    policy.redact_text(
                        f"{fpath}:{sym} [{cls}] {std.get('subject', '')}".strip()
                    ),
                    commit or None,
                    ts,
                    matching_ids,
                )
            )

    # 2. Historical commit diff
    if historical_analysis:
        head_meta = historical_analysis.get("head_metadata") or {}
        head_sha = str(head_meta.get("sha") or historical_analysis.get("head_rev") or "")
        head_ts = str(head_meta.get("author_date") or "") or None
        for diff_idx, ed in enumerate(historical_analysis.get("expression_diffs", ()) or ()):
            c_meta = ed.get("commit_metadata") or head_meta
            sha = str(c_meta.get("sha") or head_sha)
            ts = str(c_meta.get("author_date") or head_ts or "") or None
            fpath = ed.get("file", "?")
            ctx = ed.get("context", "?")
            cls = ed.get("classification", "unverified_change")
            ev_ids = tuple(
                n.evidence_id
                for n in nodes
                if n.department == "E"
                and n.kind == "history_diff"
                and _norm_file(n.file) == _norm_file(fpath)
                and _symbols_match(n.symbol, ed.get("symbol_new") or ctx)
            )
            raw_items.append(
                (
                    ts or "",
                    100 + diff_idx,
                    "E",
                    f"commit_diff:{cls}",
                    policy.redact_text(f"{fpath}:{ctx} ({cls})"),
                    sha or None,
                    ts,
                    ev_ids,
                )
            )

    # 3. Semantic bisect result
    if bisect_result is not None:
        bd = _as_dict(bisect_result)
        if bd.get("first_bad_commit") or bd.get("steps"):
            bad_c = bd.get("first_bad_commit")
            ev_ids = tuple(node_by_key.get(("E", "bisect_result"), []))
            raw_items.append(
                (
                    "",
                    200,
                    "E",
                    "semantic_bisect",
                    policy.redact_text(str(bd.get("reason") or f"Bisect on {bd.get('file')}:{bd.get('function_name')}")),
                    str(bad_c) if bad_c else None,
                    None,
                    ev_ids,
                )
            )

    # 4. Source discovery & impact
    if source_change is not None:
        ev_ids = tuple(node_by_key.get(("A", "source_file"), []))[:8]
        raw_items.append(
            (
                "",
                300,
                "A",
                "source_discovery",
                f"Indexed {len(source_change.files)} file(s) (fingerprint {source_change.fingerprint[:12]}).",
                source_change.head_rev,
                None,
                ev_ids,
            )
        )
    for idx, n in enumerate(nodes):
        if n.department == "A" and n.kind in ("change_impact", "predictive_impact", "dependency_risk"):
            raw_items.append(
                ("", 310 + idx, "A", n.kind, n.summary, n.commit, None, (n.evidence_id,))
            )

    # 5. Semantic nodes (Dept B)
    for idx, n in enumerate(nodes):
        if n.department == "B":
            raw_items.append(
                ("", 400 + idx, "B", n.kind, n.summary, n.commit, None, (n.evidence_id,))
            )

    # 6. Runtime records & comparison (Dept C)
    for idx, rec in enumerate(runtime_records or ()):
        rd = _as_dict(rec)
        rt = rd.get("runtime") if isinstance(rd.get("runtime"), dict) else rd
        ts = str(rt.get("timestamp_utc") or "") or None
        run_id = str(rt.get("run_id") or f"run-{idx + 1}")
        ev_ids = tuple(
            n.evidence_id
            for n in nodes
            if n.department == "C"
            and n.kind == "runtime_record"
            and (n.payload or {}).get("run_id") == run_id
        )
        raw_items.append(
            (
                ts or "",
                500 + idx,
                "C",
                "runtime_execution",
                policy.redact_text(
                    f"Run {run_id} ({rt.get('entry', '?')}): exit={rt.get('exit_status')}, "
                    f"complete={rt.get('complete')}, truncated={rt.get('truncated')}"
                ),
                None,
                ts,
                ev_ids,
            )
        )
    for idx, n in enumerate(nodes):
        if n.department == "C" and n.kind in ("runtime_comparison", "drift_alert"):
            raw_items.append(
                ("", 550 + idx, "C", n.kind, n.summary, None, None, (n.evidence_id,))
            )

    # 7. Mutation nodes (Dept D)
    for idx, n in enumerate(nodes):
        if n.department == "D":
            raw_items.append(
                ("", 600 + idx, "D", n.kind, n.summary, n.commit, None, (n.evidence_id,))
            )

    # 8. Refactor verification & Contradictions (Dept F)
    for idx, n in enumerate(nodes):
        if n.department == "F":
            raw_items.append(
                ("", 700 + idx, "F", n.kind, n.summary, n.commit, None, (n.evidence_id,))
            )
    for idx, c in enumerate(contradictions):
        raw_items.append(
            (
                "",
                800 + idx,
                "F",
                f"contradiction:{c.category}",
                c.summary,
                None,
                None,
                c.evidence_ids,
            )
        )

    # Sort deterministically: dated events chronologically first, then pipeline order
    raw_items.sort(key=lambda item: (0 if item[0] else 1, item[0], item[1], item[2], item[3], item[4]))

    timeline: list[TimelineEntry] = []
    for seq, (_, _, dept, ev_type, summary, commit, ts_disp, ev_ids) in enumerate(raw_items, 1):
        timeline.append(
            TimelineEntry(
                seq=seq,
                timestamp_utc=ts_disp,
                commit=commit,
                department=dept,
                event_type=ev_type,
                summary=summary,
                evidence_ids=tuple(dict.fromkeys(ev_ids)),
            )
        )
    return tuple(timeline)


def build_evidence_graph(
    *,
    source_change: SourceChangeSet | None = None,
    source_graph: Any = None,
    impact_analysis: Any = None,
    semantic_verdicts: Sequence[Any] | None = None,
    semantic_metadata: Sequence[dict[str, Any]] | None = None,
    runtime_records: Sequence[Any] | None = None,
    runtime_comparison: dict[str, Any] | None = None,
    mutation_results: Sequence[MutationResult] | None = None,
    historical_analysis: dict[str, Any] | None = None,
    evolution_timelines: Sequence[Any] | None = None,
    bisect_result: Any = None,
    refactor_items: Sequence[Any] | None = None,
    intent_assessments: Sequence[Any] | None = None,
    predictive_impact: Any = None,
    drift_report: Any = None,
    flakiness_report: Any = None,
    dependency_report: Any = None,
) -> EvidenceGraph:
    """Construct a typed, provenance-justified EvidenceGraph across Departments A–F."""
    policy = RedactionPolicy()
    nodes: list[EvidenceNode] = []
    node_ids_seen: set[str] = set()
    edges: list[EvidenceEdge] = []
    edge_ids_seen: set[str] = set()

    def _add_node(node: EvidenceNode) -> EvidenceNode:
        if node.evidence_id in node_ids_seen:
            for existing in nodes:
                if existing.evidence_id == node.evidence_id:
                    return existing
        node_ids_seen.add(node.evidence_id)
        nodes.append(node)
        return node

    def _add_edge(src_id: str, dst_id: str, relation: str, justification: str, refs: Sequence[str]) -> None:
        if src_id == dst_id:
            return
        if src_id not in node_ids_seen or dst_id not in node_ids_seen:
            return
        ref_t = tuple(dict.fromkeys(str(r) for r in refs if r))
        eid = _edge_id(src_id, dst_id, relation, ref_t)
        if eid in edge_ids_seen:
            return
        edge_ids_seen.add(eid)
        clean_just = policy.redact_text(justification).strip() or f"{relation}: {src_id} -> {dst_id}"
        edges.append(
            EvidenceEdge(
                edge_id=eid,
                source_id=src_id,
                target_id=dst_id,
                relation=relation,
                justification=clean_just,
                evidence_refs=ref_t,
            )
        )

    # --- Department A: SourceChangeSet, ProjectGraph, ChangeImpact ---
    source_file_nodes: dict[str, EvidenceNode] = {}
    source_span_nodes: list[EvidenceNode] = []
    source_symbol_nodes: dict[str, EvidenceNode] = {}  # qualname -> node

    if source_change is not None:
        for fc in source_change.files:
            nf = _norm_file(fc.rel_path) or fc.rel_path
            nid = _ev_id("A", {"kind": "source_file", "file": nf, "sha256": fc.sha256})
            fn_node = _add_node(
                EvidenceNode(
                    evidence_id=nid,
                    department="A",
                    epistemic_status=EpistemicStatus.DIRECTLY_OBSERVED,
                    kind="source_file",
                    title=f"Source file {nf}",
                    summary=f"{nf} ({len(fc.spans)} AST spans, sha256={fc.sha256[:10]})",
                    file=nf,
                    commit=source_change.head_rev,
                    confidence="high" if not fc.syntax_error else "low",
                    uncertainty=(f"SyntaxError: {fc.syntax_error}",) if fc.syntax_error else (),
                    payload={"sha256": fc.sha256, "changed_lines": list(fc.changed_lines)},
                )
            )
            source_file_nodes[nf] = fn_node
            for sp in fc.spans:
                if sp.kind in ("function", "async_function", "method", "class"):
                    sp_nid = _ev_id(
                        "A",
                        {"kind": "ast_span", "file": nf, "name": sp.name, "lineno": sp.lineno, "sig": sp.signature},
                    )
                    sp_node = _add_node(
                        EvidenceNode(
                            evidence_id=sp_nid,
                            department="A",
                            epistemic_status=EpistemicStatus.DIRECTLY_OBSERVED,
                            kind="ast_span",
                            title=f"AST {sp.kind} {sp.name}",
                            summary=policy.redact_text(f"{nf}:{sp.lineno}-{sp.end_lineno} {sp.kind} {sp.name}"),
                            file=nf,
                            lineno=sp.lineno,
                            symbol=sp.name,
                            commit=source_change.head_rev,
                            confidence="high",
                            payload={"end_lineno": sp.end_lineno, "ast_kind": sp.kind},
                        )
                    )
                    source_span_nodes.append(sp_node)
                    _add_edge(fn_node.evidence_id, sp_node.evidence_id, "contains", f"File {nf} defines {sp.name} at line {sp.lineno}", (nf, sp.name))

    sg_dict = _as_dict(source_graph)
    for qn, sym_d in sorted((sg_dict.get("symbols") or {}).items()):
        if not isinstance(sym_d, dict):
            continue
        sf = _norm_file(sym_d.get("file"))
        nid = _ev_id("A", {"kind": "project_symbol", "qualname": qn, "file": sf, "lineno": sym_d.get("lineno")})
        s_node = _add_node(
            EvidenceNode(
                evidence_id=nid,
                department="A",
                epistemic_status=EpistemicStatus.DIRECTLY_OBSERVED,
                kind="project_symbol",
                title=f"Symbol {qn}",
                summary=f"{qn} ({sym_d.get('kind', 'symbol')}) at {sf}:{sym_d.get('lineno')}",
                file=sf,
                lineno=sym_d.get("lineno"),
                symbol=qn,
                confidence="high",
                payload={"end_lineno": sym_d.get("end_lineno"), "calls": list(sym_d.get("calls") or ())},
            )
        )
        source_symbol_nodes[qn] = s_node
        if sf and sf in source_file_nodes:
            _add_edge(source_file_nodes[sf].evidence_id, s_node.evidence_id, "contains", f"File {sf} contains symbol {qn}", (sf, qn))

    impact_node: EvidenceNode | None = None
    imp_dict = _as_dict(impact_analysis)
    if imp_dict:
        imp_id = str(imp_dict.get("evidence_id") or _ev_id("A", {"kind": "change_impact", "direct": imp_dict.get("directly_changed_symbols", [])}))
        direct_syms = tuple(imp_dict.get("directly_changed_symbols") or ())
        aff_syms = tuple(imp_dict.get("affected_symbols") or ())
        aff_files = tuple(imp_dict.get("affected_files") or ())
        impact_node = _add_node(
            EvidenceNode(
                evidence_id=imp_id,
                department="A",
                epistemic_status=EpistemicStatus.CORRELATED,
                kind="change_impact",
                title="Transitive change impact",
                summary=(
                    f"{len(direct_syms)} directly changed symbol(s), "
                    f"{len(aff_syms)} affected symbol(s) across {len(aff_files)} file(s)"
                ),
                confidence="medium",
                uncertainty=("Static call/import resolution may mark dynamic dispatches unresolved.",),
                payload=redact_preserving_schema(imp_dict, policy),
            )
        )
        for qn in (*direct_syms, *aff_syms):
            if qn in source_symbol_nodes:
                sn = source_symbol_nodes[qn]
                _add_edge(
                    sn.evidence_id,
                    impact_node.evidence_id,
                    "impacts",
                    f"Symbol {qn} ({sn.file}) is in change impact graph",
                    (qn, sn.file or ""),
                )

    # --- Department B: Semantic Verdicts ---
    semantic_nodes: list[EvidenceNode] = []
    meta_list = list(semantic_metadata or ())
    for idx, raw_v in enumerate(semantic_verdicts or ()):
        meta_item = meta_list[idx] if idx < len(meta_list) and isinstance(meta_list[idx], dict) else None
        vd, vf, vsym, vline, vcommit = _normalize_verdict_item(raw_v, meta_item)
        epi, conf, unc = _epistemic_for_semantic(vd)
        vid = str(vd.get("evidence_id") or _ev_id("B", {"idx": idx, "old": vd.get("expr_old"), "new": vd.get("expr_new"), "file": vf, "symbol": vsym, "lineno": vline}))
        st_str = str(vd.get("status", "UNKNOWN"))
        sem_node = _add_node(
            EvidenceNode(
                evidence_id=vid,
                department="B",
                epistemic_status=epi,
                kind="semantic_verdict",
                title=f"Semantic {st_str}" + (f" ({_norm_symbol(vsym)})" if vsym else ""),
                summary=policy.redact_text(
                    f"[{st_str}] '{vd.get('expr_old', '')}' vs '{vd.get('expr_new', '')}': {vd.get('reason', '')}"
                ),
                file=vf,
                lineno=vline,
                symbol=vsym,
                commit=vcommit,
                confidence=conf,
                uncertainty=unc,
                payload=redact_preserving_schema(
                    {
                        "verdict_status": st_str,
                        "solver_backend": vd.get("solver_backend"),
                        "verified_witness": vd.get("verified_witness"),
                        "replay_diverged": (vd.get("replay_outcome") or {}).get("diverged"),
                    },
                    policy,
                ),
            )
        )
        semantic_nodes.append(sem_node)

    # --- Department C: Runtime Records & Runtime Comparison ---
    runtime_record_nodes: list[EvidenceNode] = []
    for idx, raw_rec in enumerate(runtime_records or ()):
        rd = _as_dict(raw_rec)
        rt = rd.get("runtime") if isinstance(rd.get("runtime"), dict) else rd
        run_id = str(rt.get("run_id") or f"run-{idx + 1}")
        inc, reasons = _is_incomplete_runtime(rt)
        funcs = [(_norm_file(fp), fn) for fp, fn in (rt.get("functions_executed") or ()) if fp and fn]
        excs = redact_preserving_schema(list(rt.get("exceptions") or ()), policy)
        traced_files = sorted({fp for fp, _ in funcs if fp} | ({_norm_file(rt.get("entry"))} - {None}))
        unc_list = [f"Trace missing-event reason: {r}" for r in reasons if r not in _BASELINE_INFO_REASONS]
        if inc and not unc_list:
            unc_list.append("Runtime record marked incomplete/truncated/corrupt.")
        unc_list.append("Observed execution covers executed inputs only (not general equivalence).")
        epi = EpistemicStatus.UNKNOWN_UNSUPPORTED if inc else EpistemicStatus.DIRECTLY_OBSERVED
        conf = "low" if inc else ("medium" if int(rt.get("threads_observed", 1) or 1) > 1 else "high")
        rn_id = _ev_id("C", {"kind": "runtime_record", "run_id": run_id, "ts": rt.get("timestamp_utc", "")})
        rn = _add_node(
            EvidenceNode(
                evidence_id=rn_id,
                department="C",
                epistemic_status=epi,
                kind="runtime_record",
                title=f"Runtime trace {run_id}",
                summary=policy.redact_text(
                    f"entry={rt.get('entry', '?')}, exit={rt.get('exit_status')}, "
                    f"funcs={len(funcs)}, excs={len(excs)}, complete={rt.get('complete')}"
                ),
                file=_norm_file(rt.get("entry")),
                confidence=conf,
                uncertainty=tuple(unc_list),
                payload=redact_preserving_schema(
                    {
                        "run_id": run_id,
                        "timestamp_utc": rt.get("timestamp_utc"),
                        "incomplete": inc,
                        "missing_event_reasons": reasons,
                        "functions_executed": funcs,
                        "traced_files": traced_files,
                        "exceptions": excs,
                    },
                    policy,
                ),
            )
        )
        runtime_record_nodes.append(rn)

    runtime_cmp_node: EvidenceNode | None = None
    if runtime_comparison is not None:
        rc_clean = redact_preserving_schema(runtime_comparison, policy)
        labels = [str(lb) for lb in (rc_clean.get("labels") or ())]
        refs = _parse_runtime_comparison_refs(rc_clean)
        mer = rc_clean.get("missing_event_reasons") or {}
        all_reasons = [*(mer.get("previous") or ()), *(mer.get("current") or ())] if isinstance(mer, dict) else []
        sig_reasons = [str(r) for r in all_reasons if str(r) not in _BASELINE_INFO_REASONS]
        is_insuff = "Insufficient evidence" in labels or bool(sig_reasons)
        epi = EpistemicStatus.UNKNOWN_UNSUPPORTED if is_insuff else EpistemicStatus.CORRELATED
        unc_rc = list((rc_clean.get("observed_vs_guaranteed") or {}).get("caveats") or ())
        if sig_reasons:
            unc_rc.append(f"Incomplete trace reasons: {', '.join(sorted(set(sig_reasons)))}")
        rc_id = _ev_id("C", {"kind": "runtime_comparison", "labels": labels})
        runtime_cmp_node = _add_node(
            EvidenceNode(
                evidence_id=rc_id,
                department="C",
                epistemic_status=epi,
                kind="runtime_comparison",
                title=f"Runtime comparison: {', '.join(labels)}",
                summary="; ".join(str(x) for x in (rc_clean.get("sections", {}).get("evidence") or ())) or ", ".join(labels),
                confidence="low" if is_insuff else "high",
                uncertainty=tuple(unc_rc),
                payload={
                    "labels": labels,
                    "missing_event_reasons": mer,
                    "refs": [{"file": f, "symbol": s, "lineno": ln, "text": txt} for f, s, ln, txt in refs],
                },
            )
        )

    # --- Department D: Mutation Results ---
    mutation_nodes: list[EvidenceNode] = []
    for idx, mr in enumerate(mutation_results or ()):
        mf = _norm_file(mr.site.file) or mr.site.file
        # Infer enclosing symbol if available from source_span_nodes or source_symbol_nodes
        enc_sym: str | None = None
        for sp_n in source_span_nodes:
            end_ln = (sp_n.payload or {}).get("end_lineno")
            if _norm_file(sp_n.file) == mf and sp_n.lineno is not None and isinstance(end_ln, int):
                if sp_n.lineno <= mr.site.lineno <= end_ln:
                    enc_sym = sp_n.symbol
                    break
        if enc_sym is None:
            for qn, sn in source_symbol_nodes.items():
                end_ln = (sn.payload or {}).get("end_lineno")
                if _norm_file(sn.file) == mf and sn.lineno is not None and isinstance(end_ln, int):
                    if sn.lineno <= mr.site.lineno <= end_ln and "." not in qn.split(":", 1)[-1]:
                        enc_sym = qn
                    elif sn.lineno <= mr.site.lineno <= end_ln:
                        enc_sym = qn

        sv = mr.semantic_verdict
        sv_status = sv.status.value if sv else None
        sv_witness = redact_preserving_schema(sv.verified_witness, policy) if sv and sv.verified_witness is not None else None
        if mr.status == MutantStatus.KILLED:
            epi, conf = EpistemicStatus.INDEPENDENTLY_VERIFIED, "high"
            unc_m: tuple[str, ...] = ()
        elif mr.status == MutantStatus.EQUIVALENT:
            epi, conf = EpistemicStatus.SOLVER_DERIVED, "high"
            unc_m = (mr.equivalent_reason,) if mr.equivalent_reason else ()
        elif mr.status == MutantStatus.SURVIVED:
            if sv and sv.status == VerdictStatus.DIFFERENT and sv_witness is not None:
                epi, conf = EpistemicStatus.RECOMMENDATION, "high"
                unc_m = ()
            else:
                epi, conf = EpistemicStatus.HYPOTHESIS, "medium"
                unc_m = ("Surviving mutant without EQUIVALENT proof may be a test gap or an equivalent mutant.",)
        else:
            epi, conf = EpistemicStatus.UNKNOWN_UNSUPPORTED, "low"
            unc_m = (mr.detail or f"Mutant status is {mr.status.value}.",)

        mid = str(
            mr.evidence_id
            or _ev_id("D", {"idx": idx, "file": mf, "lineno": mr.site.lineno, "kind": mr.site.kind, "mut": mr.mut_src_segment})
        )
        mn = _add_node(
            EvidenceNode(
                evidence_id=mid,
                department="D",
                epistemic_status=epi,
                kind="mutation_result",
                title=f"Mutant {mr.status.value} ({mf}:{mr.site.lineno})",
                summary=policy.redact_text(
                    mr.explanation or f"{mf}:{mr.site.lineno} '{mr.site.orig_src}' -> '{mr.mut_src_segment}' [{mr.status.value}]"
                ),
                file=mf,
                lineno=mr.site.lineno,
                symbol=enc_sym,
                confidence=conf,
                uncertainty=unc_m,
                payload=redact_preserving_schema(
                    {
                        "mutant_status": mr.status.value,
                        "orig_src": mr.site.orig_src,
                        "mut_src_segment": mr.mut_src_segment,
                        "semantic_status": sv_status,
                        "semantic_evidence_id": sv.evidence_id if sv else None,
                        "verified_witness": sv_witness,
                    },
                    policy,
                ),
            )
        )
        mutation_nodes.append(mn)

    # --- Department E: Historical Diffs, Evolution Timelines, Bisect ---
    history_nodes: list[EvidenceNode] = []
    if historical_analysis is not None:
        hist_clean = redact_preserving_schema(historical_analysis, policy)
        head_meta = hist_clean.get("head_metadata") or {}
        head_sha = head_meta.get("sha")
        for idx, ed in enumerate(hist_clean.get("expression_diffs", ()) or ()):
            hf = _norm_file(ed.get("file"))
            hsym = ed.get("symbol_new") or ed.get("symbol_old") or ed.get("context")
            hln = ed.get("lineno_new") or ed.get("lineno_old")
            verdict_d = ed.get("verdict") or {}
            cls = str(ed.get("classification", "unverified_change"))
            diff_ok = bool(ed.get("diff_verified"))
            sha = (ed.get("commit_metadata") or {}).get("sha") or head_sha
            if cls == "behavioural_change_verified" and verdict_d.get("verified_witness") is not None:
                epi, conf, unc_h = EpistemicStatus.INDEPENDENTLY_VERIFIED, "high", ()
            elif cls == "equivalent_refactor":
                epi, conf, unc_h = EpistemicStatus.SOLVER_DERIVED, "high" if diff_ok else "medium", (() if diff_ok else ("Diff verification flag not confirmed.",))
            elif verdict_d.get("status") in (VerdictStatus.UNKNOWN.value, VerdictStatus.UNSUPPORTED.value, VerdictStatus.ERROR.value):
                epi, conf, unc_h = EpistemicStatus.UNKNOWN_UNSUPPORTED, "low", (str(verdict_d.get("reason", "Unverified historical change")),)
            else:
                epi, conf, unc_h = EpistemicStatus.HYPOTHESIS, "low", ("Behavioural change not independently verified against diff & replay.",)

            hid = _ev_id("E", {"kind": "history_diff", "idx": idx, "file": hf, "ctx": ed.get("context"), "sha": sha})
            hn = _add_node(
                EvidenceNode(
                    evidence_id=hid,
                    department="E",
                    epistemic_status=epi,
                    kind="history_diff",
                    title=f"History {cls}: {ed.get('context', '')}",
                    summary=policy.redact_text(f"{hf}:{hln or '?'} ({ed.get('context', '')}) -> {cls}"),
                    file=hf,
                    lineno=int(hln) if isinstance(hln, int) else None,
                    symbol=hsym,
                    commit=sha,
                    confidence=conf,
                    uncertainty=unc_h,
                    payload={
                        "classification": cls,
                        "verdict_status": verdict_d.get("status"),
                        "verified_witness": verdict_d.get("verified_witness"),
                        "diff_verified": diff_ok,
                    },
                )
            )
            history_nodes.append(hn)

    for tl_idx, raw_tl in enumerate(evolution_timelines or ()):
        tld = redact_preserving_schema(_as_dict(raw_tl), policy)
        tl_file = _norm_file(tld.get("file"))
        for st_idx, st in enumerate(tld.get("steps", ()) or ()):
            std = _as_dict(st)
            sha = std.get("commit")
            sf = _norm_file(std.get("file_new") or std.get("file_old")) or tl_file
            ssym = std.get("symbol_new") or std.get("symbol_old") or tld.get("symbol")
            cls = str(std.get("classification", "unverified_change"))
            vd = std.get("verdict") or {}
            witness = std.get("verified_witness")
            if cls == "behavioural_change_verified" and witness is not None:
                epi, conf, unc_e = EpistemicStatus.INDEPENDENTLY_VERIFIED, "high", ()
            elif cls == "equivalent_refactor":
                epi, conf, unc_e = EpistemicStatus.SOLVER_DERIVED, "high", ()
            elif cls == "added_or_deleted":
                epi, conf, unc_e = EpistemicStatus.DIRECTLY_OBSERVED, "high", ()
            else:
                epi, conf, unc_e = EpistemicStatus.UNKNOWN_UNSUPPORTED, "low", (str(vd.get("reason", "Step unverified")),)
            eid = _ev_id("E", {"kind": "evolution_step", "tl": tl_idx, "st": st_idx, "commit": sha, "sym": ssym})
            hn = _add_node(
                EvidenceNode(
                    evidence_id=eid,
                    department="E",
                    epistemic_status=epi,
                    kind="evolution_step",
                    title=f"Evolution {ssym} ({cls})",
                    summary=policy.redact_text(f"{sf}:{ssym} at {str(sha)[:8]} -> {cls}"),
                    file=sf,
                    symbol=ssym,
                    commit=sha,
                    confidence=conf,
                    uncertainty=unc_e,
                    payload={
                        "classification": cls,
                        "verdict_status": vd.get("status"),
                        "verified_witness": witness,
                    },
                )
            )
            history_nodes.append(hn)

    if bisect_result is not None:
        bd = redact_preserving_schema(_as_dict(bisect_result), policy)
        bf = _norm_file(bd.get("file"))
        bsym = bd.get("function_name")
        bad_c = bd.get("first_bad_commit")
        snap_ok = bool(bd.get("witness_snapshot_verified"))
        amb = tuple(bd.get("ambiguous_commits") or ())
        if bad_c and snap_ok:
            epi, conf = EpistemicStatus.INDEPENDENTLY_VERIFIED, "high" if not amb else "medium"
        elif bad_c:
            epi, conf = EpistemicStatus.CORRELATED, "medium"
        else:
            epi, conf = EpistemicStatus.UNKNOWN_UNSUPPORTED, "low"
        unc_b = [f"Ambiguous commit(s) encountered: {', '.join(str(c)[:8] for c in amb)}"] if amb else []
        bid = _ev_id("E", {"kind": "bisect_result", "file": bf, "fn": bsym, "bad": bad_c})
        bn = _add_node(
            EvidenceNode(
                evidence_id=bid,
                department="E",
                epistemic_status=epi,
                kind="bisect_result",
                title=f"Semantic bisect: {bsym}",
                summary=policy.redact_text(str(bd.get("reason") or f"first_bad={bad_c}")),
                file=bf,
                symbol=bsym,
                commit=bad_c,
                confidence=conf,
                uncertainty=tuple(unc_b),
                payload={
                    "first_bad_commit": bad_c,
                    "verified_witness": bd.get("verified_witness"),
                    "witness_snapshot_verified": snap_ok,
                    "ambiguous_commits": list(amb),
                },
            )
        )
        history_nodes.append(bn)

    # --- Department F: Refactor Verification Items ---
    refactor_nodes: list[EvidenceNode] = []
    for idx, item in enumerate(refactor_items or ()):
        rf = _norm_file(getattr(item, "file", None))
        fn = getattr(item, "function_name", None)
        cls = str(getattr(item, "classification", "UNKNOWN"))
        v_dict = _as_dict(getattr(item, "verdict", None))
        if cls == "EQUIVALENT_REFACTOR":
            epi, conf, unc_r = EpistemicStatus.SOLVER_DERIVED, "high", ()
        elif cls in ("SILENT_BUG_DETECTED", "INTENTIONAL_CHANGE") and v_dict.get("verified_witness") is not None:
            epi, conf, unc_r = EpistemicStatus.INDEPENDENTLY_VERIFIED, "high", ()
        else:
            epi, conf, unc_r = EpistemicStatus.UNKNOWN_UNSUPPORTED, "low", (str(v_dict.get("reason", "Unresolved refactor")),)
        rid = str(getattr(item, "evidence_id", None) or _ev_id("F", {"kind": "refactor_item", "idx": idx, "file": rf, "fn": fn, "cls": cls}))
        rn = _add_node(
            EvidenceNode(
                evidence_id=rid,
                department="F",
                epistemic_status=epi,
                kind="refactor_item",
                title=f"Refactor {cls}: {fn}",
                summary=policy.redact_text(f"{rf}:{fn} -> {cls}"),
                file=rf,
                symbol=fn,
                confidence=conf,
                uncertainty=unc_r,
                payload={
                    "classification": cls,
                    "verdict_status": v_dict.get("status"),
                    "verified_witness": redact_preserving_schema(v_dict.get("verified_witness"), policy),
                },
            )
        )
        refactor_nodes.append(rn)

    # --- Provenance-Backed Edge Linking (NEVER bare function name across unrelated files!) ---
    def _matches_source_to_node(src_n: EvidenceNode, tgt_n: EvidenceNode) -> str | None:
        sf = _norm_file(src_n.file)
        tf = _norm_file(tgt_n.file)
        if not sf or not tf or sf != tf:
            return None
        if tgt_n.symbol and src_n.symbol and _symbols_match(src_n.symbol, tgt_n.symbol):
            return f"exact file+symbol match ({sf}:{_norm_symbol(tgt_n.symbol)})"
        if tgt_n.lineno is not None and src_n.lineno is not None:
            end_ln = (src_n.payload or {}).get("end_lineno")
            if isinstance(end_ln, int) and src_n.lineno <= tgt_n.lineno <= end_ln:
                return f"exact file+span containment ({sf}:{tgt_n.lineno} in {src_n.lineno}..{end_ln})"
            if src_n.lineno == tgt_n.lineno:
                return f"exact file+lineno match ({sf}:{tgt_n.lineno})"
        return None

    all_source_anchors = [*source_span_nodes, *source_symbol_nodes.values()]

    # 1. Source -> Semantic
    for sem_n in semantic_nodes:
        for src_n in all_source_anchors:
            just = _matches_source_to_node(src_n, sem_n)
            if just:
                _add_edge(src_n.evidence_id, sem_n.evidence_id, "models", f"Source -> Semantic: {just}", (sem_n.file or "", sem_n.symbol or str(sem_n.lineno or "")))

    # 2. Source / Semantic -> Runtime
    for rt_n in runtime_record_nodes:
        funcs = (rt_n.payload or {}).get("functions_executed") or ()
        excs = (rt_n.payload or {}).get("exceptions") or ()
        for sem_n in semantic_nodes:
            sf = _norm_file(sem_n.file)
            if not sf or not sem_n.symbol:
                continue
            matched_fn = next(
                (fn for fp, fn in funcs if _norm_file(fp) == sf and _symbols_match(sem_n.symbol, fn, allow_method_co_name=True)),
                None,
            )
            if matched_fn:
                _add_edge(
                    sem_n.evidence_id,
                    rt_n.evidence_id,
                    "reproduces",
                    f"Semantic -> Runtime: exact file+symbol ({sf}:{matched_fn})",
                    (sf, matched_fn),
                )
            else:
                matched_exc = next(
                    (e for e in excs if _norm_file(e.get("file")) == sf and _symbols_match(sem_n.symbol, e.get("func"), allow_method_co_name=True)),
                    None,
                )
                if matched_exc:
                    _add_edge(
                        sem_n.evidence_id,
                        rt_n.evidence_id,
                        "reproduces",
                        f"Semantic -> Runtime exception: exact file+symbol ({sf}:{matched_exc.get('func')})",
                        (sf, str(matched_exc.get("func"))),
                    )
        for src_n in all_source_anchors:
            sf = _norm_file(src_n.file)
            if not sf or not src_n.symbol:
                continue
            if any(_norm_file(fp) == sf and _symbols_match(src_n.symbol, fn, allow_method_co_name=True) for fp, fn in funcs):
                _add_edge(
                    src_n.evidence_id,
                    rt_n.evidence_id,
                    "observed_in",
                    f"Source -> Runtime: exact file+symbol ({sf}:{_norm_symbol(src_n.symbol)})",
                    (sf, _norm_symbol(src_n.symbol) or ""),
                )

    if runtime_cmp_node is not None:
        refs = (runtime_cmp_node.payload or {}).get("refs") or ()
        for ref in refs:
            rf = _norm_file(ref.get("file"))
            rs = ref.get("symbol")
            rln = ref.get("lineno")
            if not rf:
                continue
            for sem_n in semantic_nodes:
                if _norm_file(sem_n.file) == rf and (
                    (rs and sem_n.symbol and _symbols_match(sem_n.symbol, rs, allow_method_co_name=True))
                    or (rln is not None and sem_n.lineno == rln)
                ):
                    _add_edge(
                        sem_n.evidence_id,
                        runtime_cmp_node.evidence_id,
                        "reproduces",
                        f"Semantic -> RuntimeComparison: exact file+symbol/line ({rf}:{rs or rln})",
                        (rf, str(rs or rln)),
                    )

    # 3. Source / Semantic -> Mutation
    for mn in mutation_nodes:
        mf = _norm_file(mn.file)
        mp = mn.payload or {}
        sv_eid = mp.get("semantic_evidence_id")
        for src_n in all_source_anchors:
            just = _matches_source_to_node(src_n, mn)
            if just:
                _add_edge(src_n.evidence_id, mn.evidence_id, "tests", f"Source -> Mutation: {just}", (mf or "", str(mn.lineno or "")))
        for sem_n in semantic_nodes:
            if sv_eid and sem_n.evidence_id == sv_eid:
                _add_edge(sem_n.evidence_id, mn.evidence_id, "tests", f"Semantic -> Mutation: shared evidence_id {sv_eid}", (sv_eid,))
            elif mf and _norm_file(sem_n.file) == mf:
                same_line = sem_n.lineno is not None and mn.lineno is not None and sem_n.lineno == mn.lineno
                same_sym = bool(sem_n.symbol and mn.symbol and _symbols_match(sem_n.symbol, mn.symbol))
                if same_line or same_sym:
                    _add_edge(
                        sem_n.evidence_id,
                        mn.evidence_id,
                        "tests",
                        f"Semantic -> Mutation: exact file+symbol/line ({mf}:{mn.lineno or sem_n.symbol})",
                        (mf, str(mn.lineno or sem_n.symbol)),
                    )

    # 4. History -> Source / Semantic / Runtime / Mutation
    for hn in history_nodes:
        hf = _norm_file(hn.file)
        for src_n in all_source_anchors:
            if hn.commit and src_n.commit and hn.commit == src_n.commit and hf and _norm_file(src_n.file) == hf:
                _add_edge(
                    hn.evidence_id,
                    src_n.evidence_id,
                    "introduces",
                    f"History -> Source: commit {hn.commit[:8]} on {hf}",
                    (hn.commit, hf),
                )
            elif hf and _norm_file(src_n.file) == hf and hn.symbol and src_n.symbol and _symbols_match(hn.symbol, src_n.symbol):
                _add_edge(
                    hn.evidence_id,
                    src_n.evidence_id,
                    "introduces",
                    f"History -> Source: exact file+symbol ({hf}:{_norm_symbol(hn.symbol)})",
                    (hf, _norm_symbol(hn.symbol) or ""),
                )
        for sem_n in semantic_nodes:
            if hn.commit and sem_n.commit and hn.commit == sem_n.commit and (not hf or _norm_file(sem_n.file) == hf):
                _add_edge(
                    hn.evidence_id,
                    sem_n.evidence_id,
                    "verifies",
                    f"History -> Semantic: shared commit {hn.commit[:8]}",
                    (hn.commit,),
                )
            elif hf and _norm_file(sem_n.file) == hf and (
                (hn.symbol and sem_n.symbol and _symbols_match(hn.symbol, sem_n.symbol))
                or (hn.lineno is not None and sem_n.lineno is not None and hn.lineno == sem_n.lineno)
            ):
                _add_edge(
                    hn.evidence_id,
                    sem_n.evidence_id,
                    "verifies",
                    f"History -> Semantic: exact file+symbol/line ({hf}:{_norm_symbol(hn.symbol) or hn.lineno})",
                    (hf, str(_norm_symbol(hn.symbol) or hn.lineno)),
                )
        for rt_n in runtime_record_nodes:
            if not hf or not hn.symbol:
                continue
            funcs = (rt_n.payload or {}).get("functions_executed") or ()
            if any(_norm_file(fp) == hf and _symbols_match(hn.symbol, fn, allow_method_co_name=True) for fp, fn in funcs):
                _add_edge(
                    hn.evidence_id,
                    rt_n.evidence_id,
                    "reproduces",
                    f"History -> Runtime: exact file+symbol ({hf}:{_norm_symbol(hn.symbol)})",
                    (hf, _norm_symbol(hn.symbol) or ""),
                )
        for mn in mutation_nodes:
            if hf and _norm_file(mn.file) == hf and (
                (hn.symbol and mn.symbol and _symbols_match(hn.symbol, mn.symbol))
                or (hn.lineno is not None and mn.lineno is not None and hn.lineno == mn.lineno)
            ):
                _add_edge(
                    hn.evidence_id,
                    mn.evidence_id,
                    "tests",
                    f"History -> Mutation: exact file+symbol/line ({hf}:{_norm_symbol(hn.symbol) or mn.lineno})",
                    (hf, str(_norm_symbol(hn.symbol) or mn.lineno)),
                )

    # 5. Refactor -> Source / Semantic / History
    for rn in refactor_nodes:
        rf = _norm_file(rn.file)
        for src_n in all_source_anchors:
            just = _matches_source_to_node(src_n, rn)
            if just:
                _add_edge(src_n.evidence_id, rn.evidence_id, "verifies", f"Source -> Refactor: {just}", (rf or "", rn.symbol or ""))
        for hn in history_nodes:
            if rf and _norm_file(hn.file) == rf and rn.symbol and hn.symbol and _symbols_match(rn.symbol, hn.symbol):
                _add_edge(
                    hn.evidence_id,
                    rn.evidence_id,
                    "verifies",
                    f"History -> Refactor: exact file+symbol ({rf}:{_norm_symbol(rn.symbol)})",
                    (rf, _norm_symbol(rn.symbol) or ""),
                )

    # 6. Department B: Intent Assessments & Semantic -> IntentAssessment edges
    for raw_ia in intent_assessments or ():
        ia_d = _as_dict(raw_ia)
        if not ia_d:
            continue
        ia_file = _norm_file(ia_d.get("file"))
        ia_sym = ia_d.get("symbol")
        ia_sym_str = str(ia_sym) if ia_sym is not None else None
        ia_cls = str(ia_d.get("classification") or "INCONCLUSIVE")
        ia_expl = str(ia_d.get("explanation") or "")
        ia_ev_ids = tuple(str(x) for x in (ia_d.get("evidence_ids") or ()) if x)

        if ia_cls in ("INTENDED_CHANGE", "POTENTIAL_UNINTENDED_REGRESSION"):
            ia_epi = EpistemicStatus.INDEPENDENTLY_VERIFIED
            ia_conf = "high"
            ia_unc: tuple[str, ...] = ()
        elif ia_cls == "REQUIREMENT_CONFLICT":
            ia_epi = EpistemicStatus.CORRELATED
            ia_conf = "medium"
            ia_unc = tuple(str(c) for c in (ia_d.get("conflicts") or ())) or (
                "Conflicting requirements matched symbol.",
            )
        else:
            ia_epi = EpistemicStatus.UNKNOWN_UNSUPPORTED
            ia_conf = "low"
            ia_unc = (ia_expl or f"Intent classification is {ia_cls}.",)

        ia_id = _ev_id(
            "B",
            {
                "kind": "intent_assessment",
                "file": ia_file,
                "symbol": ia_sym_str,
                "classification": ia_cls,
            },
        )
        ia_node = _add_node(
            EvidenceNode(
                evidence_id=ia_id,
                department="B",
                epistemic_status=ia_epi,
                kind="intent_assessment",
                title=f"Intent {ia_cls}" + (f" ({_norm_symbol(ia_sym_str)})" if ia_sym_str else ""),
                summary=policy.redact_text(
                    ia_expl or f"{ia_file or '<unknown>'}:{ia_sym_str or '?'} -> {ia_cls}"
                ),
                file=ia_file,
                symbol=ia_sym_str,
                confidence=ia_conf,
                uncertainty=ia_unc,
                payload=redact_preserving_schema(ia_d, policy),
            )
        )

        linked_sem = False
        for ev_ref in ia_ev_ids:
            if ev_ref in node_ids_seen:
                for sem_n in semantic_nodes:
                    if sem_n.evidence_id == ev_ref:
                        _add_edge(
                            sem_n.evidence_id,
                            ia_node.evidence_id,
                            "assesses",
                            f"Semantic -> IntentAssessment: shared evidence_id {ev_ref}",
                            (sem_n.evidence_id, ia_node.evidence_id),
                        )
                        linked_sem = True
        if not linked_sem:
            for sem_n in semantic_nodes:
                sem_file = _norm_file(sem_n.file)
                file_ok = (ia_file == sem_file) if (ia_file is not None or sem_file is not None) else True
                if (
                    file_ok
                    and ia_sym_str
                    and sem_n.symbol
                    and _symbols_match(sem_n.symbol, ia_sym_str, allow_method_co_name=True)
                ):
                    _add_edge(
                        sem_n.evidence_id,
                        ia_node.evidence_id,
                        "assesses",
                        (
                            f"Semantic -> IntentAssessment: normalized file+symbol "
                            f"({ia_file or '<none>'}:{_norm_symbol(ia_sym_str)})"
                        ),
                        (sem_n.evidence_id, ia_node.evidence_id),
                    )

    # 7. C1 Predictive Change-Impact Intelligence (Dept A)
    if predictive_impact is not None:
        pi_d = redact_preserving_schema(_as_dict(predictive_impact), policy)
        if pi_d:
            sym_scores = list(pi_d.get("symbol_scores") or ())
            if sym_scores:
                for s_idx, sym_s in enumerate(sym_scores[:20]):
                    if not isinstance(sym_s, dict):
                        continue
                    sf = _norm_file(sym_s.get("file"))
                    ssym = sym_s.get("symbol")
                    ssym_str = str(ssym) if ssym is not None else None
                    sln = sym_s.get("lineno")
                    score = sym_s.get("score", 0.0)
                    tier = str(sym_s.get("risk_tier") or "low")
                    pi_id = _ev_id(
                        "A",
                        {
                            "kind": "predictive_impact",
                            "idx": s_idx,
                            "file": sf,
                            "symbol": ssym_str,
                            "lineno": sln,
                        },
                    )
                    pi_node = _add_node(
                        EvidenceNode(
                            evidence_id=pi_id,
                            department="A",
                            epistemic_status=EpistemicStatus.CORRELATED,
                            kind="predictive_impact",
                            title=f"Predictive impact [{tier}]: {ssym_str or sf or 'symbol'}",
                            summary=policy.redact_text(
                                f"{sf or '?'}:{ssym_str or '?'} risk={score} ({tier})"
                            ),
                            file=sf,
                            lineno=int(sln) if isinstance(sln, int) else None,
                            symbol=ssym_str,
                            confidence="medium",
                            uncertainty=(
                                "Predictive risk score correlates AST, graph, history, and optional runtime/mutation signals.",
                            ),
                            payload=sym_s,
                        )
                    )
                    if sf and ssym_str:
                        for qn, sn in source_symbol_nodes.items():
                            if (
                                sn.evidence_id in node_ids_seen
                                and _norm_file(sn.file) == sf
                                and _symbols_match(qn, ssym_str)
                            ):
                                _add_edge(
                                    pi_node.evidence_id,
                                    sn.evidence_id,
                                    "prioritizes",
                                    f"PredictiveImpact -> Symbol: {sf}:{_norm_symbol(ssym_str)} score={score} ({tier})",
                                    (pi_node.evidence_id, sn.evidence_id),
                                )
                    if impact_node is not None and impact_node.evidence_id in node_ids_seen:
                        _add_edge(
                            pi_node.evidence_id,
                            impact_node.evidence_id,
                            "prioritizes",
                            f"PredictiveImpact -> ChangeImpact: prioritizes {sf or '?'}:{ssym_str or '?'} ({tier})",
                            (pi_node.evidence_id, impact_node.evidence_id),
                        )
            else:
                pi_id = _ev_id(
                    "A",
                    {
                        "kind": "predictive_impact",
                        "base": pi_d.get("base_rev"),
                        "head": pi_d.get("head_rev"),
                        "files": len(pi_d.get("file_scores") or ()),
                    },
                )
                pi_node = _add_node(
                    EvidenceNode(
                        evidence_id=pi_id,
                        department="A",
                        epistemic_status=EpistemicStatus.CORRELATED,
                        kind="predictive_impact",
                        title="Predictive impact summary",
                        summary=policy.redact_text(
                            f"Evaluated {len(pi_d.get('file_scores') or ())} file(s), 0 symbol scores"
                        ),
                        confidence="medium",
                        uncertainty=tuple(str(x) for x in (pi_d.get("limitations") or ())),
                        payload={
                            "file_scores": list(pi_d.get("file_scores") or ())[:10],
                            "recommended_actions": list(pi_d.get("recommended_actions") or ()),
                        },
                    )
                )
                if impact_node is not None and impact_node.evidence_id in node_ids_seen:
                    _add_edge(
                        pi_node.evidence_id,
                        impact_node.evidence_id,
                        "prioritizes",
                        "PredictiveImpact -> ChangeImpact: summary prioritization",
                        (pi_node.evidence_id, impact_node.evidence_id),
                    )

    # 8. C2 Behavioural Drift Monitoring (Dept C)
    if drift_report is not None:
        dr_d = redact_preserving_schema(_as_dict(drift_report), policy)
        if dr_d:
            alerts = [a for a in (dr_d.get("alerts") or ()) if isinstance(a, dict)]
            caveats = [str(c) for c in (dr_d.get("caveats") or ()) if c]
            runs_cmp = int(dr_d.get("runs_compared") or 0)
            baseline_lbl = str(dr_d.get("baseline_label") or "default")
            insufficient = runs_cmp < 1 or any(
                "insufficient_complete_runs" in c or "missing_baseline" in c
                for c in caveats
            )
            dr_epi = (
                EpistemicStatus.UNKNOWN_UNSUPPORTED
                if insufficient
                else EpistemicStatus.CORRELATED
            )
            if alerts:
                for a_idx, al in enumerate(alerts):
                    al_id = str(al.get("alert_id") or f"al-{a_idx}")
                    metric = str(al.get("metric") or "drift")
                    sev = str(al.get("severity") or "medium")
                    dn_id = _ev_id("C", {"kind": "drift_alert", "alert_id": al_id, "metric": metric})
                    dn = _add_node(
                        EvidenceNode(
                            evidence_id=dn_id,
                            department="C",
                            epistemic_status=dr_epi,
                            kind="drift_alert",
                            title=f"Drift alert ({metric}, {sev})",
                            summary=policy.redact_text(str(al.get("summary") or metric)),
                            confidence="low" if insufficient else ("high" if sev in ("critical", "high") else "medium"),
                            uncertainty=tuple(caveats),
                            payload=al,
                        )
                    )
                    for rt_n in runtime_record_nodes:
                        if rt_n.evidence_id in node_ids_seen:
                            _add_edge(
                                dn.evidence_id,
                                rt_n.evidence_id,
                                "drifts_from",
                                f"DriftAlert -> RuntimeRecord: {metric} vs baseline '{baseline_lbl}'",
                                (dn.evidence_id, rt_n.evidence_id),
                            )
            else:
                dn_id = _ev_id(
                    "C",
                    {
                        "kind": "drift_alert",
                        "baseline": baseline_lbl,
                        "runs_compared": runs_cmp,
                        "prob": dr_d.get("regression_probability", 0.0),
                    },
                )
                dr_sum = (
                    "; ".join(caveats)
                    if caveats
                    else f"No drift detected across {runs_cmp} run(s) vs baseline '{baseline_lbl}'."
                )
                dn = _add_node(
                    EvidenceNode(
                        evidence_id=dn_id,
                        department="C",
                        epistemic_status=dr_epi,
                        kind="drift_alert",
                        title=f"Drift check ({baseline_lbl})",
                        summary=policy.redact_text(dr_sum),
                        confidence="low" if insufficient else "medium",
                        uncertainty=tuple(caveats),
                        payload={
                            "baseline_label": baseline_lbl,
                            "runs_compared": runs_cmp,
                            "regression_probability": dr_d.get("regression_probability", 0.0),
                            "caveats": caveats,
                        },
                    )
                )
                for rt_n in runtime_record_nodes:
                    if rt_n.evidence_id in node_ids_seen:
                        _add_edge(
                            dn.evidence_id,
                            rt_n.evidence_id,
                            "drifts_from",
                            f"DriftCheck -> RuntimeRecord: compared against baseline '{baseline_lbl}'",
                            (dn.evidence_id, rt_n.evidence_id),
                        )

    # 9. C3 Flaky-Test & Nondeterminism Intelligence (Dept D)
    if flakiness_report is not None:
        fl_d = redact_preserving_schema(_as_dict(flakiness_report), policy)
        if fl_d:
            for f_item in fl_d.get("findings") or ():
                if not isinstance(f_item, dict) or not f_item.get("flaky"):
                    continue
                ff = _norm_file(f_item.get("file"))
                nid_str = str(f_item.get("nodeid") or "")
                fl_id = _ev_id("D", {"kind": "flakiness_finding", "mode": "observed", "nodeid": nid_str})
                fl_node = _add_node(
                    EvidenceNode(
                        evidence_id=fl_id,
                        department="D",
                        epistemic_status=EpistemicStatus.DIRECTLY_OBSERVED,
                        kind="flakiness_finding",
                        title=f"Flaky test: {nid_str}",
                        summary=policy.redact_text(
                            f"{nid_str}: pass={f_item.get('pass_count')}, fail={f_item.get('fail_count')}; "
                            f"causes={', '.join(f_item.get('root_causes') or ())}"
                        ),
                        file=ff,
                        symbol=nid_str or None,
                        confidence="high",
                        payload=f_item,
                    )
                )
                if ff and ff in source_file_nodes and source_file_nodes[ff].evidence_id in node_ids_seen:
                    sf_node = source_file_nodes[ff]
                    _add_edge(
                        fl_node.evidence_id,
                        sf_node.evidence_id,
                        "flakes_in",
                        f"FlakinessFinding -> SourceFile: {nid_str} flipped in {ff}",
                        (fl_node.evidence_id, sf_node.evidence_id),
                    )

            for h_idx, hint in enumerate((fl_d.get("static_hints") or ())[:30]):
                if not isinstance(hint, dict):
                    continue
                hf = _norm_file(hint.get("file"))
                hln = hint.get("lineno")
                hsym = hint.get("symbol")
                hcat = str(hint.get("category") or "nondeterminism")
                hn_id = _ev_id(
                    "D",
                    {
                        "kind": "flakiness_finding",
                        "mode": "static",
                        "file": hf,
                        "lineno": hln,
                        "category": hcat,
                        "idx": h_idx,
                    },
                )
                hn_node = _add_node(
                    EvidenceNode(
                        evidence_id=hn_id,
                        department="D",
                        epistemic_status=EpistemicStatus.HYPOTHESIS,
                        kind="flakiness_finding",
                        title=f"Nondeterminism hint ({hcat})",
                        summary=policy.redact_text(
                            f"{hf or '?'}:{hln or '?'} {hint.get('detail', '')}"
                        ),
                        file=hf,
                        lineno=int(hln) if isinstance(hln, int) else None,
                        symbol=str(hsym) if hsym is not None else None,
                        confidence="medium",
                        uncertainty=("Static AST nondeterminism hint; runtime pass/fail flip not yet observed.",),
                        payload=hint,
                    )
                )
                if hf and hf in source_file_nodes and source_file_nodes[hf].evidence_id in node_ids_seen:
                    sf_node = source_file_nodes[hf]
                    _add_edge(
                        hn_node.evidence_id,
                        sf_node.evidence_id,
                        "flakes_in",
                        f"NondeterminismHint -> SourceFile: {hcat} at {hf}:{hln or '?'}",
                        (hn_node.evidence_id, sf_node.evidence_id),
                    )

    # 10. C4 Dependency Behaviour Intelligence (Dept A)
    if dependency_report is not None:
        dep_d = redact_preserving_schema(_as_dict(dependency_report), policy)
        if dep_d:
            for d_idx, df in enumerate(dep_d.get("findings") or ()):
                if not isinstance(df, dict):
                    continue
                pkg = str(df.get("package") or "unknown")
                rkind = str(df.get("risk_kind") or "risk")
                imp_files = [nf for x in (df.get("impacted_files") or ()) if (nf := _norm_file(str(x)))]
                imp_syms = [str(x) for x in (df.get("impacted_symbols") or ()) if x]
                is_direct_fact = rkind in (
                    "missing_dep",
                    "unused_dep",
                    "added_dep",
                    "removed_dep_still_imported",
                )
                dep_epi = EpistemicStatus.DIRECTLY_OBSERVED if is_direct_fact else EpistemicStatus.HYPOTHESIS
                dep_conf = "high" if is_direct_fact else "medium"
                dep_unc: tuple[str, ...] = (
                    ()
                    if is_direct_fact
                    else ("Dependency behavioural/version risk requires test or runtime verification.",)
                )
                dn_id = _ev_id("A", {"kind": "dependency_risk", "idx": d_idx, "package": pkg, "risk_kind": rkind})
                dn_node = _add_node(
                    EvidenceNode(
                        evidence_id=dn_id,
                        department="A",
                        epistemic_status=dep_epi,
                        kind="dependency_risk",
                        title=f"Dependency {rkind}: {pkg}",
                        summary=policy.redact_text(str(df.get("summary") or f"{pkg}: {rkind}")),
                        file=imp_files[0] if imp_files else None,
                        symbol=imp_syms[0] if imp_syms else None,
                        confidence=dep_conf,
                        uncertainty=dep_unc,
                        payload=df,
                    )
                )
                for imf in imp_files:
                    if imf in source_file_nodes and source_file_nodes[imf].evidence_id in node_ids_seen:
                        sf_node = source_file_nodes[imf]
                        _add_edge(
                            dn_node.evidence_id,
                            sf_node.evidence_id,
                            "depends_on",
                            f"DependencyRisk -> SourceFile: {pkg} ({rkind}) referenced in {imf}",
                            (dn_node.evidence_id, sf_node.evidence_id),
                        )
                for ims in imp_syms:
                    for qn, sn in source_symbol_nodes.items():
                        if sn.evidence_id not in node_ids_seen:
                            continue
                        if qn == ims or (
                            _symbols_match(qn, ims)
                            and (not imp_files or _norm_file(sn.file) in imp_files)
                        ):
                            _add_edge(
                                dn_node.evidence_id,
                                sn.evidence_id,
                                "depends_on",
                                f"DependencyRisk -> Symbol: {pkg} ({rkind}) impacts {qn}",
                                (dn_node.evidence_id, sn.evidence_id),
                            )

    # --- Detect Contradictions & Link Contradiction Edges ---
    contradictions = detect_contradictions(
        nodes,
        edges,
        runtime_comparison=runtime_comparison,
        runtime_records=runtime_records,
        semantic_verdicts=semantic_verdicts,
        mutation_results=mutation_results,
        historical_analysis=historical_analysis,
        evolution_timelines=evolution_timelines,
        refactor_items=refactor_items,
    )
    for c in contradictions:
        if len(c.evidence_ids) >= 2:
            _add_edge(
                c.evidence_ids[0],
                c.evidence_ids[1],
                "contradicts",
                c.summary,
                c.evidence_ids,
            )

    # --- Build Timeline ---
    timeline = build_timeline(
        nodes,
        source_change=source_change,
        runtime_records=runtime_records,
        historical_analysis=historical_analysis,
        evolution_timelines=evolution_timelines,
        bisect_result=bisect_result,
        contradictions=contradictions,
    )

    return EvidenceGraph(
        nodes=tuple(nodes),
        edges=tuple(edges),
        contradictions=contradictions,
        timeline=timeline,
    )
