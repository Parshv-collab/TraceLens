"""Adversarial & behavioural tests for Stage 5B: historical intent & affected-behaviour intelligence."""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

from tracelens.contracts import ChangeIntentContract, IntentRequirement
from tracelens.history_intel.bug_discovery import discover_historical_fix_candidates
from tracelens.history_intel.intent_analyzer import HistoricalIntentKind, analyze_historical_intent


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(cwd), *args], check=True, text=True, capture_output=True).stdout.strip()


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "Tester")


def _dir_hashes(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file() and ".git" not in p.parts
    }


def test_documented_inferred_unknown_and_followup_commits(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "billing.py").write_text("def fee(x: int) -> int:\n    return x\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_billing.py").write_text("def test_base():\n    assert True\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")

    # Commit 2: vague message + no test assertions -> UNKNOWN_INTENT (must not fabricate)
    (repo / "billing.py").write_text("def fee(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "cleanup")
    c_unknown_sha = _git(repo, "rev-parse", "HEAD")

    # Commit 3: vague message + regression test assertion -> INFERRED_INTENT
    (repo / "billing.py").write_text("def fee(x: int) -> int:\n    return 0 if x < 0 else x + 1\n", encoding="utf-8")
    (repo / "tests" / "test_billing.py").write_text(
        "from billing import fee\ndef test_negative_boundary():\n    assert fee(-5) == 0\n", encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "update")
    c_inferred_sha = _git(repo, "rev-parse", "HEAD")

    # Commit 4: documented fix + docstring + follow-up to Commit 3
    (repo / "billing.py").write_text(
        'def fee(x: int) -> int:\n    """Clamp negative inputs to 0."""\n    return 0 if x <= 0 else x + 1\n',
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix: clamp zero and negative inputs instead of returning 1")
    c_doc_sha = _git(repo, "rev-parse", "HEAD")

    contract = ChangeIntentContract(
        contract_id="C-1", title="Fee contract",
        requirements=(IntentRequirement(req_id="REQ-1", description="Clamp <= 0", target_file="billing.py", target_symbol="fee"),),
    )
    before_hashes = _dir_hashes(repo)
    disc = discover_historical_fix_candidates(str(repo), head_rev="HEAD", max_commits=10)
    by_sha = {c.commit_sha: c for c in disc.candidates}

    rec_unk = analyze_historical_intent(disc, by_sha[c_unknown_sha])
    assert rec_unk.intent_kind == HistoricalIntentKind.UNKNOWN_INTENT
    assert rec_unk.problematic_behaviour is None
    assert rec_unk.expected_correction is None

    rec_inf = analyze_historical_intent(disc, by_sha[c_inferred_sha])
    assert rec_inf.intent_kind == HistoricalIntentKind.INFERRED_INTENT
    assert rec_inf.problematic_behaviour is None
    assert rec_inf.test_specs[0].spec_category == "regression_example"
    assert c_doc_sha in rec_inf.followup_commits

    rec_doc = analyze_historical_intent(disc, by_sha[c_doc_sha], intent_contract=contract)
    assert rec_doc.intent_kind == HistoricalIntentKind.DOCUMENTED_INTENT
    assert any(e.source_type == "explicit_contract" for e in rec_doc.supporting_evidence)
    assert any(e.source_type == "docstring_comment" for e in rec_doc.supporting_evidence)
    assert _dir_hashes(repo) == before_hashes


def test_historical_caller_graph_uses_snapshot_not_working_tree(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "core.py").write_text("def compute(x: int) -> int:\n    return x\n", encoding="utf-8")
    (repo / "api.py").write_text("from core import compute\ndef endpoint(x: int) -> int:\n    return compute(x)\n", encoding="utf-8")
    (repo / "cli.py").write_text("from api import endpoint\ndef main(x: int) -> int:\n    return endpoint(x)\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")

    (repo / "core.py").write_text("def compute(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix: compute off-by-one")
    fix_sha = _git(repo, "rev-parse", "HEAD")

    # Remove api.py and cli.py from working tree (uncommitted); historical graph must still see them!
    (repo / "api.py").unlink()
    (repo / "cli.py").unlink()

    disc = discover_historical_fix_candidates(str(repo), base_rev="HEAD~1", head_rev="HEAD")
    rec = analyze_historical_intent(disc, disc.candidates[0])
    assert rec.scope == "cross_module"
    caller_map = {c.symbol: c for c in rec.affected_callers}
    assert any(s.endswith("endpoint") and c.call_kind == "direct_caller" and c.graph_source == f"historical_snapshot:{fix_sha}" for s, c in caller_map.items())
    assert any(s.endswith("main") and c.call_kind == "indirect_caller" and c.graph_source == f"historical_snapshot:{fix_sha}" for s, c in caller_map.items())


def test_misleading_comment_and_incomplete_history_and_unsupported_candidate(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    # Misleading comment + ambiguous test (assert True) + host-side marker that must NEVER execute
    marker = tmp_path / "should_not_exist.txt"
    (repo / "mod.py").write_text(
        f"import pathlib\ndef fn(x: int) -> int:\n    pathlib.Path({str(marker)!r}).write_text('ran')\n    return x\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "root")

    (repo / "mod.py").write_text(
        f"import pathlib\ndef fn(x: int) -> int:\n    # harmless formatting\n    pathlib.Path({str(marker)!r}).write_text('ran')\n    return x + 1\n",
        encoding="utf-8",
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "test_mod.py").write_text("def test_noop():\n    x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "misc")

    parent_sha = _git(repo, "rev-parse", "HEAD~1")
    obj = repo / ".git" / "objects" / parent_sha[:2] / parent_sha[2:]
    obj.chmod(0o644)
    obj.unlink()

    disc = discover_historical_fix_candidates(str(repo), head_rev="HEAD", max_commits=5)
    rec = analyze_historical_intent(disc, disc.candidates[0])
    assert rec.history_complete is False
    assert parent_sha in rec.missing_objects
    assert rec.intent_kind == HistoricalIntentKind.UNKNOWN_INTENT
    assert rec.confidence == "low"
    assert not marker.exists()
