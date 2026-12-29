"""Characterization tests for Milestone R7: Evidence Correlation Graph (`tracelens.correlation.graph`)."""

from __future__ import annotations

from tracelens.contracts import (
    AstSpan,
    DomainAssumption,
    EpistemicStatus,
    FileChangeSummary,
    MutantStatus,
    MutationResult,
    MutationSite,
    ReplayOutcome,
    SemanticVerdict,
    SourceChangeSet,
    VerdictStatus,
)
from tracelens.correlation.graph import (
    EvidenceGraph,
    _norm_file,
    _norm_symbol,
    _symbols_match,
    build_evidence_graph,
    build_timeline,
    detect_contradictions,
    redact_preserving_schema,
)
from tracelens.correlation.refactor import RefactorVerificationItem


def test_redact_preserving_schema_and_normalization_helpers() -> None:
    cyclic: dict[str, object] = {"author_date": "2026-01-01", "api_key": "secret123", "raw": b"ok"}
    cyclic["self"] = cyclic
    cyclic["symbols"] = {"pkg/a.py:token": {"kind": "function"}}
    out = redact_preserving_schema(cyclic)
    assert out["author_date"] == "2026-01-01"
    assert out["api_key"] != "secret123"
    assert out["raw"] == "ok"
    assert out["self"] == "[CYCLE]"
    assert "pkg/a.py:token" in out["symbols"]

    deep = {"a": {"b": {"c": {"d": 1}}}}
    assert redact_preserving_schema(deep, max_depth=2)["a"]["b"] == "[MAX_DEPTH]"

    assert _norm_file("./pkg\\mod.py") == "pkg/mod.py"
    assert _norm_symbol("pkg/mod.py:MyClass.run()") == "MyClass.run"
    assert _symbols_match("pkg/mod.py:MyClass.run", "run", allow_method_co_name=True) is True
    assert _symbols_match("pkg/mod.py:MyClass.run", "run", allow_method_co_name=False) is False


def test_build_evidence_graph_empty_and_full_departments() -> None:
    empty = build_evidence_graph()
    assert isinstance(empty, EvidenceGraph)
    assert empty.to_dict()["summary"]["node_count"] == 0

    sc = SourceChangeSet(
        repo_root="/tmp/repo",
        base_rev="HEAD~1",
        head_rev="HEAD",
        fingerprint="fp1234567890",
        files=(
            FileChangeSummary(
                rel_path="pkg/calc.py",
                sha256="abc123456789",
                changed_lines=(5,),
                spans=(AstSpan(file="pkg/calc.py", kind="function", name="calc", lineno=1, col_offset=0, end_lineno=10, end_col_offset=0, signature="def calc(x):"),),
            ),
        ),
    )
    verdict_diff = SemanticVerdict(
        expr_old="x > 0",
        expr_new="x >= 0",
        status=VerdictStatus.DIFFERENT,
        reason="boundary",
        assumptions=DomainAssumption(),
        verified_witness={"x": 0},
        replay_outcome=ReplayOutcome(inputs={"x": 0}, diverged=True),
        evidence_id="EV-B-diff1",
    )
    verdict_eq = SemanticVerdict(
        expr_old="x + 1",
        expr_new="1 + x",
        status=VerdictStatus.EQUIVALENT,
        reason="equiv",
        assumptions=DomainAssumption(),
        solver_backend="z3",
        evidence_id="EV-B-eq1",
    )
    mut_killed = MutationResult(
        site=MutationSite(file="pkg/calc.py", idx=0, kind="cmp", arg=0, lineno=5, end_lineno=5, orig_src=">"),
        mut_src_segment=">=",
        status=MutantStatus.KILLED,
        attributed_tests=("tests/test_calc.py::test_1",),
        semantic_verdict=verdict_eq,
        evidence_id="EV-D-k1",
    )
    mut_survived = MutationResult(
        site=MutationSite(file="pkg/calc.py", idx=1, kind="cmp", arg=1, lineno=5, end_lineno=5, orig_src=">"),
        mut_src_segment="==",
        status=MutantStatus.SURVIVED,
        attributed_tests=("tests/test_calc.py::test_1",),
        semantic_verdict=verdict_diff,
        evidence_id="EV-D-s1",
    )
    ref_item = RefactorVerificationItem(
        file="pkg/calc.py",
        function_name="calc",
        classification="EQUIVALENT_REFACTOR",
        verdict=verdict_eq,
    )

    graph = build_evidence_graph(
        source_change=sc,
        source_graph={
            "symbols": {
                "pkg.calc:calc": {"file": "pkg/calc.py", "lineno": 1, "end_lineno": 10, "kind": "function", "calls": []}
            }
        },
        impact_analysis={"directly_changed_symbols": ["pkg.calc:calc"], "affected_symbols": [], "affected_files": ["pkg/calc.py"]},
        semantic_verdicts=[verdict_diff, verdict_eq],
        semantic_metadata=[
            {"file": "pkg/calc.py", "symbol": "calc", "lineno": 5, "commit": "abc12345"},
            {"file": "pkg/calc.py", "symbol": "calc", "lineno": 5, "commit": "abc12345"},
        ],
        runtime_records=[
            {
                "run_id": "run-1",
                "entry": "pkg/calc.py",
                "exit_status": 0,
                "complete": False,
                "truncated": True,
                "functions_executed": [("pkg/calc.py", "calc")],
                "exceptions": [],
                "missing_event_reasons": ["buffer_full"],
            }
        ],
        runtime_comparison={
            "labels": ["Unchanged"],
            "sections": {"evidence": ["ok"]},
            "missing_event_reasons": {"current": ["buffer_full"]},
        },
        mutation_results=[mut_killed, mut_survived],
        historical_analysis={
            "head_metadata": {"sha": "abc12345", "author_date": "2026-01-02T00:00:00Z"},
            "expression_diffs": [
                {
                    "file": "pkg/calc.py",
                    "symbol_new": "calc",
                    "lineno_new": 5,
                    "context": "calc",
                    "classification": "behavioural_change_verified",
                    "verdict": {"status": "DIFFERENT", "verified_witness": {"x": 0}},
                }
            ],
        },
        bisect_result={"file": "pkg/calc.py", "function_name": "calc", "first_bad_commit": "abc12345", "witness_snapshot_verified": True},
        refactor_items=[ref_item],
        intent_assessments=[{"file": "pkg/calc.py", "symbol": "calc", "classification": "POTENTIAL_UNINTENDED_REGRESSION", "evidence_ids": ["EV-B-diff1"]}],
        predictive_impact={"symbol_scores": [{"file": "pkg/calc.py", "symbol": "calc", "lineno": 1, "score": 0.9, "risk_tier": "high"}]},
        drift_report={"baseline_label": "default", "runs_compared": 1, "alerts": [{"alert_id": "A1", "metric": "duration_ms", "severity": "high", "summary": "slower"}]},
        flakiness_report={
            "findings": [{"nodeid": "tests/test_calc.py::test_1", "file": "pkg/calc.py", "flaky": True, "pass_count": 1, "fail_count": 1, "root_causes": ["random"]}],
            "static_hints": [{"file": "pkg/calc.py", "lineno": 3, "symbol": "calc", "category": "time", "detail": "time.time()"}],
        },
        dependency_report={"findings": [{"package": "requests", "risk_kind": "missing_dep", "impacted_files": ["pkg/calc.py"], "impacted_symbols": ["pkg.calc:calc"]}]},
    )

    d = graph.to_dict()
    assert d["summary"]["node_count"] >= 10
    assert d["summary"]["edge_count"] >= 5
    assert set(d["summary"]["departments"]) == {"A", "B", "C", "D", "E", "F"}
    cats = {c.category for c in graph.contradictions}
    assert "semantic_vs_mutation_mismatch" in cats
    assert "refactor_vs_history_mismatch" in cats
    assert "incomplete_trace_unchanged_claim" in cats
    assert len(graph.timeline) >= 5
    assert graph.timeline[0].seq == 1


def test_detect_contradictions_semantic_vs_runtime_and_timeline_sort() -> None:
    contras = detect_contradictions(
        nodes=(),
        runtime_comparison={
            "labels": ["Unchanged"],
            "missing_event_reasons": {"current": ["truncated"]},
        },
        runtime_records=[{"run_id": "r1", "complete": False, "truncated": True, "missing_event_reasons": ["truncated"]}],
    )
    assert any(c.category == "incomplete_trace_unchanged_claim" for c in contras)

    tl = build_timeline(
        nodes=(),
        historical_analysis={
            "head_metadata": {"sha": "deadbeef", "author_date": "2026-02-01T10:00:00Z"},
            "expression_diffs": [{"file": "a.py", "context": "fn", "classification": "equivalent_refactor"}],
        },
        contradictions=contras,
    )
    assert len(tl) >= 2
    assert tl[0].department == "E"
    assert EpistemicStatus.INDEPENDENTLY_VERIFIED.value == "independently_verified"
