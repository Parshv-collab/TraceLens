"""Snapshot-scoped runtime seed extraction, rename resolution, and dual target spec builders (Phase 3)."""

from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import replace
from typing import Any

from tracelens.contracts import DomainAssumption, SemanticVerdict
from tracelens.impact.propagation_binding import extract_callee_signature
from tracelens.impact.propagation_closure import InversionTargetSpec
from tracelens.impact.propagation_sandbox import mod_name_from_file
from tracelens.investigation.models import module_name_from_rel
from tracelens.investigation.pipeline import InvestigationContext
from tracelens.source.discovery import iter_project_python_files


def _tree_digest(tree: dict[str, str]) -> str:
    h = hashlib.sha256()
    for rel in sorted(tree):
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(tree[rel].encode("utf-8", errors="replace"))
        h.update(b"\n")
    return h.hexdigest()


def _working_tree_matches_snapshot(ctx: InvestigationContext, new_tree: dict[str, str]) -> bool:
    if not ctx.is_git or ctx.base_rev == ctx.head_rev or ctx.head_rev == "HEAD":
        return True
    try:
        _, py_files = iter_project_python_files(ctx.repo_real)
    except OSError:
        return False
    wt_tree = {}
    for rel, full in py_files:
        try:
            with open(full, "r", encoding="utf-8", errors="replace") as fh:
                wt_tree[rel.replace("\\", "/")] = fh.read()
        except OSError:
            return False
    return _tree_digest(wt_tree) == _tree_digest(new_tree)


def _eval_seed_literal(raw_repr: Any) -> tuple[bool, Any]:
    if not isinstance(raw_repr, str) or "[REDACTED]" in raw_repr:
        return False, None
    try:
        val = ast.literal_eval(raw_repr)
    except (ValueError, SyntaxError):
        return False, None
    if val is None or type(val) in (bool, int, float, str):
        return True, val
    return False, None


def _symbol_keys_for_snapshot(
    ctx: InvestigationContext, file_rel: str, func_name: str,
) -> list[str]:
    mod_n = module_name_from_rel(file_rel)
    keys = [f"{mod_n}:{func_name}"]
    if ctx.project_graph is not None:
        norm_f = file_rel.lstrip("./")
        for qn, info in ctx.project_graph.symbols.items():
            inf_f = str(getattr(info, "file", "")).replace("\\", "/").lstrip("./")
            if inf_f == norm_f and (qn.endswith(f":{func_name}") or qn.endswith(f".{func_name}")):
                if qn not in keys:
                    keys.append(qn)
    return keys


def _collect_snapshots_from_runs(ctx: InvestigationContext) -> list[dict[str, Any]]:
    expected_fp = getattr(ctx.source_change, "fingerprint", None)
    snaps: list[dict[str, Any]] = []
    for rec in ctx.runtime_records:
        if rec.corrupt or not rec.complete:
            continue
        if expected_fp and rec.fingerprint and rec.fingerprint != expected_fp:
            continue
        for snap in rec.var_snapshots:
            if isinstance(snap, dict):
                snaps.append(snap)
    if snaps:
        return snaps
    for run in ctx.all_runs:
        rt = run.get("runtime") if isinstance(run, dict) else None
        if not isinstance(rt, dict) or run.get("corrupt") or not rt.get("complete"):
            continue
        fp = rt.get("fingerprint") or run.get("fingerprint")
        if expected_fp and fp and fp != expected_fp:
            continue
        for snap in rt.get("var_snapshots") or ():
            if isinstance(snap, dict):
                snaps.append(snap)
    return snaps


def extract_snapshot_runtime_seeds(
    ctx: InvestigationContext, new_tree: dict[str, str], old_tree: dict[str, str],
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, list[str]]]:
    """Extract caller-scoped runtime seeds strictly bound to the traced snapshot without cross-caller leakage."""
    if not _working_tree_matches_snapshot(ctx, new_tree):
        return {}, {}, {}
    new_seeds: dict[str, dict[str, Any]] = {}
    conflicts: dict[str, list[str]] = {}
    for snap in _collect_snapshots_from_runs(ctx):
        frel = str(snap.get("file") or "").replace("\\", "/").lstrip("./")
        fn_name = str(snap.get("func") or "")
        vars_map = snap.get("vars")
        if not frel or not fn_name or not isinstance(vars_map, dict):
            continue
        parsed: dict[str, Any] = {}
        for vn, vr in vars_map.items():
            ok, val = _eval_seed_literal(vr)
            if ok and isinstance(vn, str):
                parsed[vn] = val
        if not parsed:
            continue
        for skey in _symbol_keys_for_snapshot(ctx, frel, fn_name):
            bucket = new_seeds.setdefault(skey, {})
            for vn, val in parsed.items():
                if vn in bucket and (bucket[vn] != val or type(bucket[vn]) is not type(val)):
                    conflicts.setdefault(skey, []).append(f"multiple_observed_values:{vn}")
                else:
                    bucket[vn] = val
    old_seeds: dict[str, dict[str, Any]] = {}
    for skey, svals in new_seeds.items():
        if ":" not in skey:
            continue
        mod_n, _, qual = skey.partition(":")
        new_f = next((k for k in new_tree if mod_name_from_file(k) == mod_n), "")
        old_f = ctx.reverse_renames.get(new_f, new_f)
        if old_f and new_f and old_tree.get(old_f) == new_tree.get(new_f):
            old_sym = f"{mod_name_from_file(old_f)}:{qual}"
            old_seeds[old_sym] = dict(svals)
    return new_seeds, old_seeds, conflicts


def _outcome_kind(replay: Any, side: str) -> str:
    if replay is None:
        return "divergence"
    exc = replay.get(f"{side}_exception") if isinstance(replay, dict) else getattr(replay, f"{side}_exception", None)
    return "exception" if exc else "return"


def build_target_specs_for_root(
    sv: SemanticVerdict, old_src: str, old_callee_qual: str, new_src: str, new_callee_qual: str,
) -> tuple[InversionTargetSpec, InversionTargetSpec, DomainAssumption]:
    """Construct independent old/new InversionTargetSpec and DomainAssumption metadata from a SemanticVerdict."""
    dom = sv.assumptions if isinstance(sv.assumptions, DomainAssumption) else DomainAssumption()
    witness = dict(sv.verified_witness) if isinstance(sv.verified_witness, dict) else {}
    old_csig = extract_callee_signature(old_src, old_callee_qual)
    new_csig = extract_callee_signature(new_src, new_callee_qual)
    base_sorts = {k: v for k, v in dom.var_types.items() if v in ("bool", "int", "str")}
    old_sorts = dict(base_sorts)
    new_sorts = dict(base_sorts)
    for k, wv in witness.items():
        if k not in old_sorts and type(wv) in (bool, int, str):
            old_sorts[k] = type(wv).__name__
        if k not in new_sorts and type(wv) in (bool, int, str):
            new_sorts[k] = type(wv).__name__
    if old_csig is not None and new_csig is not None and old_csig.digest() != new_csig.digest():
        old_con = (f"sig:{json.dumps(old_csig.digest(), default=str)}", f"norm:{sv.normalized_old or ''}")
        new_con = (f"sig:{json.dumps(new_csig.digest(), default=str)}", f"norm:{sv.normalized_new or ''}")
    else:
        old_con = (f"norm:{sv.normalized_old or ''}",) if sv.normalized_old else ()
        new_con = (f"norm:{sv.normalized_new or ''}",) if sv.normalized_new else ()
    old_t = InversionTargetSpec(witness=witness, param_sorts=old_sorts, constraints=old_con, outcome_kind=_outcome_kind(sv.replay_outcome, "old"))
    new_t = InversionTargetSpec(witness=witness, param_sorts=new_sorts, constraints=new_con, outcome_kind=_outcome_kind(sv.replay_outcome, "new"))
    return old_t, new_t, replace(dom, max_loop_iterations=max(1, min(dom.max_loop_iterations, 8)))
