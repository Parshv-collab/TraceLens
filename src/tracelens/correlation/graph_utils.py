"""Shared redaction, normalization, ID, and epistemic helpers for correlation."""

from __future__ import annotations

import re
from dataclasses import is_dataclass
from typing import Any

from tracelens.contracts import EpistemicStatus, VerdictStatus, _dataclass_to_dict
from tracelens.security import RedactionPolicy, sha256_json

_BASELINE_INFO_REASONS: frozenset[str] = frozenset({"line_tracing_disabled", "c_extension_frames_untraced"})
_SAFE_SCHEMA_KEYS: frozenset[str] = frozenset({"author_date", "author", "author_name"})
_SYMBOL_MAP_KEYS: frozenset[str] = frozenset(
    {
        "symbols", "class_bases", "imports", "impact_paths", "var_types",
        "type_observations", "type_observation_diffs", "domain_assumption_diffs",
        "state_transition_diffs", "file_diffs",
    }
)


def _walk_redact_dict(
    val: dict[Any, Any], depth: int, next_ids: set[int], parent_key: str | None,
    pol: RedactionPolicy, walk_fn: Any,
) -> dict[Any, Any]:
    in_symbol_map = parent_key in _SYMBOL_MAP_KEYS
    out: dict[Any, Any] = {}
    for k, v in val.items():
        clean_k = pol.redact_text(k) if isinstance(k, str) else walk_fn(k, depth + 1, next_ids)
        if not in_symbol_map and isinstance(k, str) and k not in _SAFE_SCHEMA_KEYS and pol.is_sensitive_name(k):
            out[clean_k] = pol.redacted_marker
        else:
            child_parent = None if in_symbol_map else (k if isinstance(k, str) else None)
            out[clean_k] = walk_fn(v, depth + 1, next_ids, child_parent)
    return out


def redact_preserving_schema(obj: Any, policy: RedactionPolicy | None = None, max_depth: int = 8) -> Any:
    """Scrub secrets via RedactionPolicy while preserving non-secret TraceLens metadata keys."""
    pol = policy or RedactionPolicy()

    def _walk(val: Any, depth: int, active_ids: set[int], parent_key: str | None = None) -> Any:
        if val is None or isinstance(val, (bool, int, float)):
            return val
        if isinstance(val, str):
            return pol.redact_text(val)
        if isinstance(val, bytes):
            return pol.redact_text(val.decode("utf-8", errors="replace"))
        if isinstance(val, (dict, list, tuple, set, frozenset)):
            if id(val) in active_ids:
                return "[CYCLE]"
            if depth >= max_depth:
                return "[MAX_DEPTH]"
            next_ids = active_ids | {id(val)}
            if isinstance(val, dict):
                return _walk_redact_dict(val, depth, next_ids, parent_key, pol, _walk)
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
    return _dataclass_to_dict(obj) if (is_dataclass(obj) and not isinstance(obj, type)) else {}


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


def _symbols_match(sym_a: str | None, sym_b: str | None, *, allow_method_co_name: bool = False) -> bool:
    """Compare symbol names (caller MUST ensure normalized files already match!)."""
    na, nb = _norm_symbol(sym_a), _norm_symbol(sym_b)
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
    incomplete = bool(rt.get("corrupt") or rt.get("truncated") or rt.get("timed_out") or rt.get("interrupted") or (rt.get("complete") is False) or sig_reasons)
    return incomplete, reasons


def _parse_runtime_comparison_refs(runtime_comparison: dict[str, Any]) -> list[tuple[str | None, str | None, int | None, str]]:
    """Extract (file, symbol, lineno, text) provenance pointers from runtime_comparison sections."""
    refs: list[tuple[str | None, str | None, int | None, str]] = []
    sections = runtime_comparison.get("sections", {}) or {}
    for line in sections.get("change", ()) or ():
        s = str(line)
        if m1 := re.match(r"^([^:\s]+\.py):(\d+):\s*(?:[a-z_]+:)?([A-Za-z_][A-Za-z0-9_.]*)\b", s):
            refs.append((_norm_file(m1.group(1)), m1.group(3), int(m1.group(2)), s))
        elif m_f := re.match(r"^([^:\s]+\.py):(\d+):", s):
            refs.append((_norm_file(m_f.group(1)), None, int(m_f.group(2)), s))
    for line in sections.get("evidence", ()) or ():
        s = str(line)
        if m_exc := re.search(r"\bat\s+([^:\s]+\.py):(\d+)\s+in\s+([A-Za-z_<>][A-Za-z0-9_.]*)", s):
            refs.append((_norm_file(m_exc.group(1)), m_exc.group(3), int(m_exc.group(2)), s))
    for line in sections.get("consequence", ()) or ():
        s = str(line)
        if m_var := re.search(r"(?:var|state transitions)\s+'([^:']+):([A-Za-z_<>][A-Za-z0-9_.]*)\.[^']+'", s):
            refs.append((_norm_file(m_var.group(1)), m_var.group(2), None, s))
            continue
        for m_fn in re.finditer(r"([A-Za-z0-9_./-]+\.py):([A-Za-z_<>][A-Za-z0-9_.]*)", s):
            refs.append((_norm_file(m_fn.group(1)), m_fn.group(2), None, s))
    return refs


def _normalize_verdict_item(item: Any, meta: dict[str, Any] | None = None) -> tuple[dict[str, Any], str | None, str | None, int | None, str | None]:
    """Normalize SemanticVerdict or enriched dict -> (verdict_dict, file, symbol, lineno, commit)."""
    extra = dict(meta or {})
    if isinstance(item, dict) and "verdict" in item:
        for k in ("file", "symbol", "lineno", "commit", "context"):
            if k in item and item[k] is not None:
                extra.setdefault(k, item[k])
        v_dict = _as_dict(item["verdict"])
    else:
        v_dict = _as_dict(item)
    f_path, sym, lineno, commit = _norm_file(extra.get("file")), extra.get("symbol") or extra.get("context"), extra.get("lineno"), extra.get("commit")
    return v_dict, f_path, sym, (int(lineno) if isinstance(lineno, int) else None), commit


def _epistemic_for_semantic(v_dict: dict[str, Any]) -> tuple[EpistemicStatus, str, tuple[str, ...]]:
    status, backend, witness = str(v_dict.get("status", "")), str(v_dict.get("solver_backend", "none")), v_dict.get("verified_witness")
    replay, assumptions, reason, domain_summary = v_dict.get("replay_outcome") or {}, v_dict.get("assumptions") or {}, str(v_dict.get("reason", "")), str(v_dict.get("domain_summary", ""))
    uncertainty: list[str] = []
    if assumptions.get("bounded_exhaustive"):
        uncertainty.append("Equivalence holds only over declared finite bounded domain.")
    if assumptions.get("allow_str_container"):
        uncertainty.append(f"String/container bounds: str_max_len={assumptions.get('str_max_len')}, container_max_len={assumptions.get('container_max_len')}.")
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
        conf = "high" if (backend in ("z3", "normalized_ast", "exhaustive", "cfg+z3") and not assumptions.get("bounded_exhaustive")) else "medium"
        return EpistemicStatus.SOLVER_DERIVED, conf, tuple(uncertainty)
    uncertainty.append(reason or f"Semantic status is {status}.")
    return EpistemicStatus.UNKNOWN_UNSUPPORTED, "low", tuple(uncertainty)
