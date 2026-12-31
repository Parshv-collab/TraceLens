"""Cross-boundary minimal reproducer and patch suggestion builder."""

from __future__ import annotations

import difflib
import json
from typing import Any, Sequence

from tracelens.synthesis.repro_verifier import verify_reproducer


def _extract_impacted_callers(impact_analysis: dict[str, Any], func_name: str) -> list[str]:
    """Return cross-file impacted symbols linked to `func_name`."""
    callers: list[str] = []
    for key in ("affected_symbols", "impacted_symbols", "transitive_callers"):
        items = impact_analysis.get(key) or []
        for item in items:
            if isinstance(item, str) and item not in callers:
                callers.append(item)
            elif isinstance(item, dict):
                sym = item.get("symbol") or item.get("name")
                if isinstance(sym, str) and sym not in callers:
                    callers.append(sym)
    pred = impact_analysis.get("predictive_impact") or {}
    for entry in pred.get("ranked_symbols") or []:
        if isinstance(entry, dict):
            sym = entry.get("symbol")
            if isinstance(sym, str) and sym != func_name and sym not in callers:
                callers.append(sym)
    return callers[:8]


def _extract_dep_changes(dependency_report: dict[str, Any] | None) -> list[str]:
    """Return changed or flagged dependencies from C4 dependency report."""
    if not isinstance(dependency_report, dict):
        return []
    out: list[str] = []
    for key in ("changed_dependencies", "added", "removed", "updated"):
        for item in dependency_report.get(key) or []:
            label = item.get("name") if isinstance(item, dict) else str(item)
            if label and label not in out:
                out.append(label)
    return out[:8]


def _build_repro_script(
    file_path: str,
    func_name: str,
    witness: dict[str, Any],
    replay: dict[str, Any],
) -> str:
    """Build a standalone Python minimal reproducer script for a verified witness."""
    module_name = file_path.removesuffix(".py").replace("/", ".").lstrip(".")
    if module_name.startswith("src."):
        module_name = module_name[4:]
    short_fn = func_name.split(".")[-1]
    kwargs_literal = ", ".join(f"{k}={json.dumps(v)}" for k, v in witness.items())
    old_exc, new_exc = replay.get("old_exception"), replay.get("new_exception")
    expected = replay.get("old_value_repr") or repr(old_exc)
    actual = replay.get("new_value_repr") or repr(new_exc)
    header = (
        f'"""Minimal reproducer for {file_path}::{func_name}."""\n'
        f"from {module_name} import {short_fn}\n\n"
        "def test_minimal_repro() -> None:\n"
        f"    # Verified witness: {json.dumps(witness)}\n"
        f"    # Old behaviour: {expected} | New behaviour: {actual}\n"
    )
    if old_exc and not new_exc:
        exc_cls = str(old_exc).split(":", 1)[0].strip() or "Exception"
        return (
            header
            + "    try:\n"
            + f"        result = {short_fn}({kwargs_literal})\n"
            + "    except Exception as exc:\n"
            + f"        assert type(exc).__name__ == {json.dumps(exc_cls)}\n"
            + "        return\n"
            + f"    raise AssertionError({json.dumps(f'Expected {old_exc}, but returned ') } + repr(result))\n"
        )
    if new_exc and not old_exc:
        return (
            header
            + f"    result = {short_fn}({kwargs_literal})\n"
            + f"    assert repr(result) == {json.dumps(str(expected))}, repr(result)\n"
        )
    if old_exc and new_exc:
        exc_cls = str(old_exc).split(":", 1)[0].strip() or "Exception"
        return (
            header
            + "    try:\n"
            + f"        result = {short_fn}({kwargs_literal})\n"
            + "    except Exception as exc:\n"
            + f"        assert f'{{type(exc).__name__}}: {{exc}}' == {json.dumps(str(old_exc))}, repr(exc)\n"
            + "        return\n"
            + f"    raise AssertionError({json.dumps(f'Expected {exc_cls}, got ') } + repr(result))\n"
        )
    return (
        header
        + f"    result = {short_fn}({kwargs_literal})\n"
        + f"    assert repr(result) == {json.dumps(str(expected))}, (\n"
        + f"        'Regression: expected ' + {json.dumps(str(expected))} + ', got ' + repr(result)\n"
        + "    )\n"
    )


def _build_patch_suggestion(file_path: str, expr_old: str, expr_new: str) -> str:
    """Return a unified-diff patch suggestion restoring pre-regression semantics."""
    if not expr_old or not expr_new or expr_old == expr_new:
        return ""
    diff_lines = list(
        difflib.unified_diff(
            [f"    return {expr_new}\n"],
            [f"    return {expr_old}\n"],
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm="",
        )
    )
    return "\n".join(diff_lines)


def _extract_propagated_callers(
    propagation_reports: Sequence[Any] | None,
    file_path: str,
    func_name: str,
) -> list[dict[str, Any]]:
    """Extract Stage 3 caller propagation evidence linked to a changed root symbol."""
    matched: list[dict[str, Any]] = []
    short_fn = func_name.split(":")[-1].split(".")[-1]
    for raw_rep in propagation_reports or ():
        rep = raw_rep if isinstance(raw_rep, dict) else (raw_rep.to_dict() if hasattr(raw_rep, "to_dict") else {})
        rfile = str(rep.get("root_file") or "")
        rsym = str(rep.get("root_symbol") or "")
        if rfile != file_path and not (rsym == func_name or rsym.endswith(f":{short_fn}") or rsym.endswith(f".{short_fn}")):
            continue
        for imp in rep.get("caller_impacts") or ():
            if isinstance(imp, dict) and imp.get("relationship") in ("experimentally_demonstrated_divergence", "actual_invocation"):
                matched.append({
                    "caller_symbol": imp.get("caller_symbol"), "caller_file": imp.get("caller_file"),
                    "hop_distance": imp.get("hop_distance"), "relationship": imp.get("relationship"),
                    "inversion_status": imp.get("inversion_status"),
                    "arg_mapping_summary": imp.get("arg_mapping_summary"),
                    "param_provenance": list(imp.get("param_provenance") or ()),
                    "tested_caller_input": imp.get("tested_caller_input"),
                    "expected_outcome": imp.get("expected_outcome"), "observed_outcome": imp.get("observed_outcome"),
                    "public_api_confidence": imp.get("public_api_confidence"),
                    "unaffected_scope": imp.get("unaffected_scope"),
                    "uncertainty": imp.get("uncertainty"),
                    "inversion_diagnostics": dict(imp.get("inversion_diagnostics") or {}),
                })
    return matched[:12]


def _build_single_reproducer(
    idx: int, vdict: dict[str, Any], meta: dict[str, Any], *,
    impact_analysis: dict[str, Any], propagation_reports: Sequence[Any] | None, dep_changes: list[str], origin: Any,
    allow_execution: bool = False, sandbox: Any = None, repo_root: str | None = None,
    base_rev: str | None = None, head_rev: str | None = None, source_pairs: dict[str, tuple[str, str]] | None = None,
) -> dict[str, Any] | None:
    if str(vdict.get("status", "")).upper() != "DIFFERENT":
        return None
    witness = vdict.get("verified_witness")
    if not isinstance(witness, dict) or not witness:
        return None
    file_path = str(vdict.get("file") or meta.get("file") or "module.py")
    func_name = str(vdict.get("function") or meta.get("symbol") or "target_fn")
    replay = vdict.get("replay_outcome") or {}
    callers = _extract_impacted_callers(impact_analysis, func_name)
    prop_callers = _extract_propagated_callers(propagation_reports, file_path, func_name)
    for pc in prop_callers:
        if isinstance(csym := pc.get("caller_symbol"), str) and csym not in callers:
            callers.append(csym)
    item = {
        "id": f"REPRO-{idx:04d}", "file": file_path, "function": func_name, "verified_witness": witness,
        "old_outcome": replay.get("old_value_repr") or replay.get("old_exception"),
        "new_outcome": replay.get("new_value_repr") or replay.get("new_exception"),
        "impacted_callers": callers, "propagated_callers": prop_callers, "dependency_changes": dep_changes,
        "origin_commit": origin, "repro_script": _build_repro_script(file_path, func_name, witness, replay),
        "patch_suggestion": _build_patch_suggestion(file_path, str(vdict.get("expr_old") or ""), str(vdict.get("expr_new") or "")),
    }
    old_s, new_s = (source_pairs or {}).get(file_path, (None, None))
    ver = verify_reproducer(
        item, old_source=old_s, new_source=new_s, repo_root=repo_root,
        base_rev=base_rev, head_rev=head_rev, allow_execution=allow_execution,
        sandbox=sandbox, contract_violated=vdict.get("contract_violated"),
    )
    item["verification"] = ver.to_dict()
    return item


def build_cross_boundary_reproducers(
    *,
    semantic_verdicts: list[Any] | tuple[Any, ...],
    impact_analysis: dict[str, Any],
    dependency_report: dict[str, Any] | None = None,
    history_summary: dict[str, Any] | None = None,
    propagation_reports: Sequence[Any] | None = None,
    semantic_metadata: Sequence[dict[str, Any]] | None = None,
    allow_execution: bool = False,
    sandbox: Any = None,
    repo_root: str | None = None,
    base_rev: str | None = None,
    head_rev: str | None = None,
    source_pairs: dict[str, tuple[str, str]] | None = None,
) -> tuple[dict[str, Any], ...]:
    """Synthesize minimal reproducers and patch suggestions for verified divergences."""
    reproducers: list[dict[str, Any]] = []
    bisect_items = (history_summary or {}).get("bisect_results") or []
    origin = bisect_items[0].get("first_bad_commit") if bisect_items and isinstance(bisect_items[0], dict) else None
    dep_changes = _extract_dep_changes(dependency_report)
    meta_list = list(semantic_metadata or ())
    for idx, verdict in enumerate(semantic_verdicts, start=1):
        vdict = verdict.to_dict() if hasattr(verdict, "to_dict") else dict(verdict)
        meta = meta_list[idx - 1] if (idx - 1) < len(meta_list) and isinstance(meta_list[idx - 1], dict) else {}
        item = _build_single_reproducer(
            idx, vdict, meta, impact_analysis=impact_analysis,
            propagation_reports=propagation_reports, dep_changes=dep_changes, origin=origin,
            allow_execution=allow_execution, sandbox=sandbox, repo_root=repo_root,
            base_rev=base_rev, head_rev=head_rev, source_pairs=source_pairs,
        )
        if item is not None:
            reproducers.append(item)
    return tuple(reproducers)
