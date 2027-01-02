"""Stage 5B: Read-only historical intent extraction and affected-behaviour intelligence."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any

from tracelens.contracts import ChangeIntentContract
from tracelens.history_intel.bug_discovery import (
    HistoricalCandidate,
    HistoricalDiscoveryResult,
    HistoricalSnapshotPair,
    reconstruct_commit_snapshots,
)
from tracelens.intent.evaluator import _matches_req
from tracelens.security import validate_git_ref
from tracelens.source.git_scope import is_test_file
from tracelens.source.git_snapshot import _batch_read_git_blobs, _entries_to_tree, _list_git_py_blobs
from tracelens.source.graph import ProjectGraph, build_project_graph, compute_change_impact

_VAGUE_MSG_RE = re.compile(
    r"^\s*(wip|cleanup|misc|update|updates|refactor|changes?|minor|stuff|temp|test)\s*[.!]?\s*$",
    re.IGNORECASE,
)
_DOC_INTENT_RE = re.compile(
    r"\b(fix(?:e[ds]|ing)?|bug|regress(?:ion)?|should|instead\s+of|prevent|avoid|crash|off-by-one|boundary|when\s+\w+|issue\s*#\d+|cve-\d{4}-\d+)\b",
    re.IGNORECASE,
)


class HistoricalIntentKind(str, Enum):
    """Epistemic classification of historical change intent (never validates the fix)."""

    DOCUMENTED_INTENT = "DOCUMENTED_INTENT"
    INFERRED_INTENT = "INFERRED_INTENT"
    UNKNOWN_INTENT = "UNKNOWN_INTENT"


@dataclass(frozen=True)
class HistoricalEvidenceItem:
    """Single traceable piece of historical intent evidence with exact source location."""

    intent_kind: HistoricalIntentKind
    source_type: str  # commit_message | docstring_comment | explicit_contract | test_assertion | ast_diff | followup_commit
    location: str
    summary: str
    epistemic_note: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "intent_kind": self.intent_kind.value,
            "source_type": self.source_type,
            "location": self.location,
            "summary": self.summary,
            "epistemic_note": self.epistemic_note,
        }


@dataclass(frozen=True)
class HistoricalTestSpec:
    """Characterization of a test added or modified in a historical commit."""

    file_path: str
    test_name: str
    change_kind: str  # added | modified | removed
    spec_category: str  # explicit_contract | developer_authored_expectation | regression_example | ambiguous
    assertions_summary: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "test_name": self.test_name,
            "change_kind": self.change_kind,
            "spec_category": self.spec_category,
            "assertions_summary": list(self.assertions_summary),
        }


@dataclass(frozen=True)
class HistoricalCallerImpact:
    """Affected caller or dependency relationship grounded in a specific graph revision."""

    symbol: str
    call_kind: str  # direct_caller | indirect_caller | dependency
    graph_source: str  # historical_snapshot:<sha> | current_context | unavailable
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "symbol": self.symbol,
            "call_kind": self.call_kind,
            "graph_source": self.graph_source,
            "note": self.note,
        }


@dataclass(frozen=True)
class HistoricalIntentRecord:
    """Structured Stage 5B output (read-only; never marks a historical fix validated)."""

    commit_sha: str
    parent_sha: str | None
    changed_files: tuple[str, ...]
    changed_functions: tuple[str, ...]
    intent_kind: HistoricalIntentKind
    intent_explanation: str
    problematic_behaviour: str | None
    expected_correction: str | None
    observed_source_changes: tuple[str, ...]
    supporting_evidence: tuple[HistoricalEvidenceItem, ...]
    test_specs: tuple[HistoricalTestSpec, ...]
    affected_callers: tuple[HistoricalCallerImpact, ...]
    scope: str  # local | cross_module | unknown
    followup_commits: tuple[str, ...]
    confidence: str  # high | medium | low
    history_complete: bool
    missing_objects: tuple[str, ...]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "commit_sha": self.commit_sha,
            "parent_sha": self.parent_sha,
            "changed_files": list(self.changed_files),
            "changed_functions": list(self.changed_functions),
            "intent_kind": self.intent_kind.value,
            "intent_explanation": self.intent_explanation,
            "problematic_behaviour": self.problematic_behaviour,
            "expected_correction": self.expected_correction,
            "observed_source_changes": list(self.observed_source_changes),
            "supporting_evidence": [e.to_dict() for e in self.supporting_evidence],
            "test_specs": [t.to_dict() for t in self.test_specs],
            "affected_callers": [c.to_dict() for c in self.affected_callers],
            "scope": self.scope,
            "followup_commits": list(self.followup_commits),
            "confidence": self.confidence,
            "history_complete": self.history_complete,
            "missing_objects": list(self.missing_objects),
            "limitations": list(self.limitations),
        }


def _extract_docstrings_and_comments(src: str | None) -> tuple[dict[str, str], list[str]]:
    if not src:
        return {}, []
    docs: dict[str, str] = {}
    try:
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                ds = ast.get_docstring(node)
                if ds:
                    docs[node.name] = ds.strip()
    except SyntaxError:
        pass
    comments = [ln.strip() for ln in src.splitlines() if ln.strip().startswith("#")]
    return docs, comments


def _extract_test_specs(snap: HistoricalSnapshotPair) -> list[HistoricalTestSpec]:
    specs: list[HistoricalTestSpec] = []
    target_src = snap.new_source if snap.new_source is not None else snap.old_source
    if not target_src or not is_test_file(snap.file_path):
        return specs
    change_kind = "added" if snap.status == "added" else ("removed" if snap.status == "deleted" else "modified")
    try:
        old_tree = ast.parse(snap.old_source) if snap.old_source else None
        new_tree = ast.parse(snap.new_source) if snap.new_source else None
    except SyntaxError:
        return [HistoricalTestSpec(snap.file_path, "<syntax_error>", change_kind, "ambiguous", ())]
    old_funcs = {n.name: ast.unparse(n) for n in ast.walk(old_tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test")} if old_tree else {}
    active_tree = new_tree or old_tree
    if active_tree is None:
        return specs
    for node in ast.walk(active_tree):
        if not (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test")):
            continue
        cur_dump = ast.unparse(node)
        if node.name in old_funcs and old_funcs[node.name] == cur_dump and change_kind == "modified":
            continue
        fn_kind = "added" if node.name not in old_funcs else ("removed" if new_tree is None else "modified")
        asserts: list[str] = []
        for sub in ast.walk(node):
            if isinstance(sub, ast.Assert):
                asserts.append(f"assert {ast.unparse(sub.test)}")
            elif isinstance(sub, ast.Call):
                cname = ast.unparse(sub.func).lower()
                if "raises" in cname or ".assert" in cname:
                    asserts.append(ast.unparse(sub))
        if any("raises" in a.lower() or "boundary" in node.name.lower() or "regress" in node.name.lower() for a in asserts):
            cat = "regression_example"
        elif asserts:
            cat = "developer_authored_expectation"
        else:
            cat = "ambiguous"
        specs.append(HistoricalTestSpec(snap.file_path, node.name, fn_kind, cat, tuple(asserts[:6])))
    return specs


def _summarize_ast_changes(snaps: tuple[HistoricalSnapshotPair, ...]) -> tuple[str, ...]:
    changes: list[str] = []
    for snap in snaps:
        if is_test_file(snap.file_path) or snap.status == "unsupported":
            continue
        if snap.status in ("added", "deleted", "renamed"):
            changes.append(f"{snap.file_path}: {snap.status}")
            continue
        if not snap.old_source or not snap.new_source:
            continue
        try:
            old_t, new_t = ast.parse(snap.old_source), ast.parse(snap.new_source)
        except SyntaxError:
            changes.append(f"{snap.file_path}: syntax_unparsed_diff")
            continue
        old_ops = [type(n).__name__ for n in ast.walk(old_t) if isinstance(n, ast.cmpop)]
        new_ops = [type(n).__name__ for n in ast.walk(new_t) if isinstance(n, ast.cmpop)]
        if old_ops != new_ops:
            changes.append(f"{snap.file_path}: comparison_operators {old_ops[:4]} -> {new_ops[:4]}")
        else:
            changes.append(f"{snap.file_path}: body_modified")
    return tuple(changes)


def _load_historical_graph(repo_root: str, rev_sha: str) -> tuple[ProjectGraph | None, str]:
    validate_git_ref(rev_sha)
    try:
        entries = _list_git_py_blobs(repo_root, rev_sha)
    except RuntimeError:
        return None, "unavailable"
    if not entries:
        return None, "unavailable"
    blobs = _batch_read_git_blobs(repo_root, {sha for _, sha in entries})
    files = _entries_to_tree(entries, blobs)
    if not files:
        return None, "unavailable"
    return build_project_graph(repo_root, files=files), f"historical_snapshot:{rev_sha}"


def _analyze_historical_callers(
    repo_root: str,
    candidate: HistoricalCandidate,
    *,
    allow_current_context_fallback: bool = True,
    precomputed_graph: ProjectGraph | None = None,
    precomputed_rev: str | None = None,
) -> tuple[tuple[HistoricalCallerImpact, ...], str, list[str]]:
    limitations: list[str] = []
    if candidate.status == "unsupported" or not candidate.changed_functions:
        return (), "unknown", limitations
    graph: ProjectGraph | None = None
    graph_src = "unavailable"
    target_rev = candidate.commit_sha if candidate.status != "unsupported" else candidate.selected_parent_sha
    if precomputed_graph is not None and precomputed_rev and target_rev == precomputed_rev:
        graph, graph_src = precomputed_graph, f"historical_snapshot:{target_rev}"
    elif target_rev:
        graph, graph_src = _load_historical_graph(repo_root, target_rev)
    if graph is None and allow_current_context_fallback:
        graph = build_project_graph(repo_root)
        graph_src = "current_context"
        limitations.append("Historical snapshot graph unavailable; caller impact reflects current_context only, not proven historical callers.")
    if graph is None:
        return (), "unknown", limitations

    changed_file_map = {f: set() for f in candidate.changed_files if f.endswith(".py") and not is_test_file(f)}
    impact = compute_change_impact(graph, changed_file_map, changed_symbols=candidate.changed_functions)
    direct_set = {
        sym for sym, path in impact.impact_paths.items()
        if sym not in candidate.changed_functions and len(path) <= 2
    }
    callers: list[HistoricalCallerImpact] = []
    for sym in sorted(direct_set)[:12]:
        callers.append(HistoricalCallerImpact(sym, "direct_caller", graph_src))
    for sym in impact.affected_symbols[:16]:
        if sym not in direct_set and sym not in candidate.changed_functions:
            callers.append(HistoricalCallerImpact(sym, "indirect_caller", graph_src))
    for f in candidate.changed_files:
        if f.endswith(("pyproject.toml", "requirements.txt", "setup.py", "setup.cfg")):
            callers.append(HistoricalCallerImpact(f, "dependency", graph_src, "Dependency manifest modified."))
    changed_mods = {f for f in changed_file_map}
    caller_files = {s.split(":", 1)[0] for s in impact.affected_symbols if ":" in s}
    scope = "cross_module" if (caller_files - changed_mods) else "local"
    return tuple(callers), scope, limitations


def _find_followup_commits(
    candidate: HistoricalCandidate, all_candidates: tuple[HistoricalCandidate, ...],
) -> tuple[str, ...]:
    if not candidate.changed_functions:
        return ()
    target_fns = set(candidate.changed_functions)
    followups: list[str] = []
    idx = next((i for i, c in enumerate(all_candidates) if c.commit_sha == candidate.commit_sha), -1)
    if idx <= 0:
        return ()
    # all_candidates is ordered newest-first; commits at indices < idx are subsequent commits.
    for later in all_candidates[:idx]:
        if target_fns & set(later.changed_functions):
            followups.append(later.commit_sha)
    return tuple(followups)


def analyze_historical_intent(
    discovery: HistoricalDiscoveryResult,
    candidate: HistoricalCandidate,
    *,
    intent_contract: ChangeIntentContract | None = None,
    snapshots: tuple[HistoricalSnapshotPair, ...] | None = None,
    precomputed_graph: ProjectGraph | None = None,
    precomputed_rev: str | None = None,
) -> HistoricalIntentRecord:
    """Analyze historical intent and affected behaviour read-only (no target code execution)."""
    snaps = snapshots if snapshots is not None else reconstruct_commit_snapshots(discovery.repo_root, candidate)
    evidence: list[HistoricalEvidenceItem] = []
    test_specs: list[HistoricalTestSpec] = []
    limitations = list(candidate.limitations)
    if not discovery.history_complete:
        limitations.append("Discovery history is incomplete; follow-up commits or ancestors may be missing.")

    msg_text = f"{candidate.subject}\n{candidate.body}".strip()
    has_doc_msg = bool(msg_text and not _VAGUE_MSG_RE.match(msg_text) and _DOC_INTENT_RE.search(msg_text))
    if has_doc_msg:
        evidence.append(HistoricalEvidenceItem(
            HistoricalIntentKind.DOCUMENTED_INTENT, "commit_message", f"commit:{candidate.commit_sha[:12]}",
            candidate.subject, "Commit message states claimed intent; not proof of runtime correctness.",
        ))

    for snap in snaps:
        if is_test_file(snap.file_path):
            specs = _extract_test_specs(snap)
            test_specs.extend(specs)
            for sp in specs:
                if sp.assertions_summary:
                    evidence.append(HistoricalEvidenceItem(
                        HistoricalIntentKind.INFERRED_INTENT, "test_assertion", f"{sp.file_path}::{sp.test_name}",
                        "; ".join(sp.assertions_summary[:2]), f"Test classified as {sp.spec_category} (developer expectation, not formal contract).",
                    ))
            continue
        old_docs, old_cmts = _extract_docstrings_and_comments(snap.old_source)
        new_docs, new_cmts = _extract_docstrings_and_comments(snap.new_source)
        if old_docs != new_docs or set(old_cmts) != set(new_cmts):
            evidence.append(HistoricalEvidenceItem(
                HistoricalIntentKind.DOCUMENTED_INTENT, "docstring_comment", snap.file_path,
                "Docstring or comment modified alongside code.", "Comments/docstrings reflect claimed documentation, not runtime proof.",
            ))

    if intent_contract is not None:
        for fn in candidate.changed_functions:
            fp, sym = fn.split(":", 1) if ":" in fn else (None, fn)
            for req in intent_contract.requirements:
                if _matches_req(req, fp, sym):
                    evidence.append(HistoricalEvidenceItem(
                        HistoricalIntentKind.DOCUMENTED_INTENT, "explicit_contract", f"{req.req_id}:{fn}",
                        req.description, "Matched explicit ChangeIntentContract requirement.",
                    ))

    obs_changes = _summarize_ast_changes(snaps)
    for ch in obs_changes:
        evidence.append(HistoricalEvidenceItem(
            HistoricalIntentKind.INFERRED_INTENT, "ast_diff", ch.split(":", 1)[0], ch,
            "Observed syntactic/AST change only; behavioural consequence requires Stage 5C execution.",
        ))

    followups = _find_followup_commits(candidate, discovery.candidates)
    for fu in followups:
        evidence.append(HistoricalEvidenceItem(
            HistoricalIntentKind.INFERRED_INTENT, "followup_commit", f"commit:{fu[:12]}",
            "Subsequent commit modified the same function.", "May clarify, amend, or supersede original fix.",
        ))

    callers, scope, caller_lims = _analyze_historical_callers(
        discovery.repo_root,
        candidate,
        precomputed_graph=precomputed_graph,
        precomputed_rev=precomputed_rev,
    )
    limitations.extend(caller_lims)

    doc_items = [e for e in evidence if e.intent_kind == HistoricalIntentKind.DOCUMENTED_INTENT]
    has_test_specs = any(sp.assertions_summary for sp in test_specs)
    if candidate.status == "unsupported":
        intent_kind = HistoricalIntentKind.UNKNOWN_INTENT
        explanation = "Historical candidate is unsupported (parent snapshot unavailable); intent cannot be reliably established."
        prob, corr, conf = None, None, "low"
    elif doc_items:
        intent_kind = HistoricalIntentKind.DOCUMENTED_INTENT
        explanation = f"Documented intent from {', '.join(dict.fromkeys(e.source_type for e in doc_items))}: {candidate.subject}"
        prob = f"Pre-fix behaviour flagged by commit/contract: {candidate.subject}"
        corr = "; ".join(sp.assertions_summary[0] for sp in test_specs if sp.assertions_summary)[:160] or f"Updated implementation per: {candidate.subject}"
        conf = "high" if (has_test_specs and discovery.history_complete) else "medium"
    elif has_test_specs:
        intent_kind = HistoricalIntentKind.INFERRED_INTENT
        explanation = "Commit message lacks explicit rationale; behavioural expectation inferred from modified test assertions."
        prob = None
        corr = "; ".join(sp.assertions_summary[0] for sp in test_specs if sp.assertions_summary)[:160]
        conf = "medium"
    else:
        intent_kind = HistoricalIntentKind.UNKNOWN_INTENT
        explanation = "Commit message, comments, tests, and contracts do not establish clear developer intent."
        prob, corr, conf = None, None, "low"

    return HistoricalIntentRecord(
        commit_sha=candidate.commit_sha,
        parent_sha=candidate.selected_parent_sha,
        changed_files=candidate.changed_files,
        changed_functions=candidate.changed_functions,
        intent_kind=intent_kind,
        intent_explanation=explanation,
        problematic_behaviour=prob,
        expected_correction=corr,
        observed_source_changes=obs_changes,
        supporting_evidence=tuple(evidence),
        test_specs=tuple(test_specs),
        affected_callers=callers,
        scope=scope,
        followup_commits=followups,
        confidence=conf,
        history_complete=discovery.history_complete,
        missing_objects=discovery.missing_objects,
        limitations=tuple(dict.fromkeys(limitations)),
    )
