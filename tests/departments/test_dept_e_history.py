"""Comprehensive tests for Milestone M3E (Department E — Historical Intelligence)."""

from __future__ import annotations

import json
import os
import subprocess

import pytest

from tracelens.contracts import DomainAssumption, SemanticVerdict, VerdictStatus
from tracelens.history_intel import (
    BisectStep,
    HistoricalExpressionDiff,
    SemanticBisectResult,
    SymbolEvolutionStep,
    SymbolEvolutionTimeline,
    analyze_commit_diff,
    semantic_bisect,
    track_symbol_evolution,
)
from tracelens.history_intel.commits import _verify_span_in_diff


def _init_git_repo(path) -> None:
    subprocess.run(["git", "-C", str(path), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Tester"], check=True, capture_output=True)


def _git_commit(path, msg: str) -> str:
    subprocess.run(["git", "-C", str(path), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "commit", "-m", msg], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def test_commit_diff_class_methods_and_diff_verification(tmp_path):
    _init_git_repo(tmp_path)
    svc = tmp_path / "service.py"
    svc.write_text(
        "class OrderService:\n"
        "    def place_order(self, amount, vip):\n"
        "        if vip:\n"
        "            return 0\n"
        "        if amount >= 100:\n"
        "            return 10\n"
        "        return 20\n"
        "\n"
        "    def label(self, code):\n"
        "        if code == 1:\n"
        "            return 1\n"
        "        return 0\n",
        encoding="utf-8",
    )
    c1 = _git_commit(tmp_path, "v1 service")

    svc.write_text(
        "class OrderService:\n"
        "    def place_order(self, amount, vip):\n"
        "        if vip:\n"
        "            return 0\n"
        "        if amount > 100:\n"
        "            return 10\n"
        "        return 20\n"
        "\n"
        "    def label(self, code):\n"
        "        res = 0\n"
        "        if code == 1:\n"
        "            res = 1\n"
        "        return res\n",
        encoding="utf-8",
    )
    c2 = _git_commit(tmp_path, "v2 adjust place_order and refactor label")

    dom = DomainAssumption(var_types={"amount": "int", "vip": "bool", "code": "int"}, int_bounds=(0, 120))
    res = analyze_commit_diff(str(tmp_path), c1, c2, assumptions=dom)

    assert res["head_metadata"]["sha"] == c2
    assert res["head_metadata"]["subject"] == "v2 adjust place_order and refactor label"
    assert res["head_metadata"]["author_date"]
    assert res["commit_classification"] == "behavioural_change_verified"

    by_ctx = {d["context"]: d for d in res["expression_diffs"]}
    assert "OrderService.place_order()" in by_ctx
    assert "OrderService.label()" in by_ctx

    po = by_ctx["OrderService.place_order()"]
    assert po["classification"] == "behavioural_change_verified"
    assert po["diff_verified"] is True
    assert po["symbol_old"] == "OrderService.place_order"
    assert po["symbol_new"] == "OrderService.place_order"
    assert po["verdict"]["verified_witness"] == {"amount": 100, "vip": False}

    lbl = by_ctx["OrderService.label()"]
    assert lbl["classification"] == "equivalent_refactor"
    assert lbl["diff_verified"] is True

    assert len(res["regression_candidates"]) == 1
    assert res["regression_candidates"][0]["context"] == "OrderService.place_order()"
    assert res["regression_candidates"][0]["diff_verified"] is True

    # Negative check on _verify_span_in_diff: non-overlapping hunk lines must fail verification.
    assert (
        _verify_span_in_diff(
            "service.py",
            "service.py",
            (2, 7),
            (2, 7),
            "def place_order(self, amount, vip):\n    return 1",
            "def place_order(self, amount, vip):\n    return 2",
            "a\ndef place_order(self, amount, vip):\n    return 1\n" * 3,
            "a\ndef place_order(self, amount, vip):\n    return 2\n" * 3,
            {"service.py": {999}},
            {"service.py": {999}},
        )
        is False
    )


def test_commit_diff_renames_and_all_classifications(tmp_path):
    _init_git_repo(tmp_path)
    mod = tmp_path / "pricing.py"
    mod.write_text(
        "def keep_base(a):\n"
        "    if a <= 0:\n"
        "        return 0\n"
        "    return a * 2\n"
        "\n"
        "def old_discount(x):\n"
        "    if x >= 10:\n"
        "        return 1\n"
        "    return 0\n",
        encoding="utf-8",
    )
    c1 = _git_commit(tmp_path, "initial")

    # Test-only / docs-only commit
    (tmp_path / "README.md").write_text("# Docs\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_pricing.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    c2 = _git_commit(tmp_path, "add docs and tests")
    res_docs = analyze_commit_diff(str(tmp_path), c1, c2)
    assert res_docs["commit_classification"] == "test_or_docs_only"
    assert res_docs["regression_candidates"] == []

    # Symbol rename + behavioural change + git mv file rename + added function
    subprocess.run(["git", "-C", str(tmp_path), "mv", "pricing.py", "billing.py"], check=True, capture_output=True)
    (tmp_path / "billing.py").write_text(
        "def keep_base(a):\n"
        "    if a <= 0:\n"
        "        return 0\n"
        "    return a * 2\n"
        "\n"
        "def new_discount(x):\n"
        "    if x > 10:\n"
        "        return 1\n"
        "    return 0\n"
        "\n"
        "def brand_new(y):\n"
        "    return y + 1\n",
        encoding="utf-8",
    )
    c3 = _git_commit(tmp_path, "rename file and function, add brand_new")
    res_ren = analyze_commit_diff(str(tmp_path), c2, c3)
    assert res_ren["renames"] == {"pricing.py": "billing.py"}
    assert any(c["classification"] == "added_or_deleted" and c["symbol_new"] == "brand_new" for c in res_ren["classifications"])
    assert len(res_ren["regression_candidates"]) == 1
    rc = res_ren["regression_candidates"][0]
    assert rc["file"] == "billing.py"
    assert rc["symbol_old"] == "old_discount"
    assert rc["symbol_new"] == "new_discount"
    assert rc["verified_witness"] == {"x": 10}
    assert rc["diff_verified"] is True

    # Unsupported construct -> unverified_change
    (tmp_path / "billing.py").write_text(
        "def keep_base(a):\n"
        "    if a <= 0:\n"
        "        return 0\n"
        "    return a * 2\n"
        "\n"
        "def new_discount(x):\n"
        "    if x > 10:\n"
        "        return 1\n"
        "    return 0\n"
        "\n"
        "def brand_new(y):\n"
        "    items = {k: k for k in range(y)}\n"
        "    return len(items)\n",
        encoding="utf-8",
    )
    c4 = _git_commit(tmp_path, "use dict comprehension")
    res_unsup = analyze_commit_diff(str(tmp_path), c3, c4)
    assert res_unsup["commit_classification"] == "unverified_change"
    assert res_unsup["regression_candidates"] == []


def test_semantic_bisect_full_dag_ambiguous_predicate_and_witness(tmp_path):
    _init_git_repo(tmp_path)
    f = tmp_path / "rules.py"
    f.write_text(
        "class Policy:\n"
        "    def eligible(self, x):\n"
        "        return x >= 10\n",
        encoding="utf-8",
    )
    c_base = _git_commit(tmp_path, "base good")

    # Create feature branch where divergence is introduced in a branch commit, then merged --no-ff
    subprocess.run(["git", "-C", str(tmp_path), "checkout", "-b", "feat"], check=True, capture_output=True)
    f.write_text(
        "class Policy:\n"
        "    def eligible(self, x):\n"
        "        # harmless comment\n"
        "        return x >= 10\n",
        encoding="utf-8",
    )
    _git_commit(tmp_path, "feat harmless")

    f.write_text(
        "class Policy:\n"
        "    def eligible(self, x):\n"
        "        return x > 10\n",
        encoding="utf-8",
    )
    c_branch_bad = _git_commit(tmp_path, "feat introduces divergence")

    # Switch back to default branch (master or main)
    cur_main = subprocess.run(
        ["git", "-C", str(tmp_path), "for-each-ref", "--format=%(refname:short)", "refs/heads/"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.splitlines()
    main_branch = [b for b in cur_main if b != "feat"][0]
    subprocess.run(["git", "-C", str(tmp_path), "checkout", main_branch], check=True, capture_output=True)
    (tmp_path / "other.py").write_text("Z = 1\n", encoding="utf-8")
    _git_commit(tmp_path, "main unrelated")
    subprocess.run(
        ["git", "-C", str(tmp_path), "merge", "--no-ff", "feat", "-m", "merge feat"],
        check=True,
        capture_output=True,
    )
    c_merge = subprocess.run(
        ["git", "-C", str(tmp_path), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    # Default (--first-parent) only sees main branch commits + merge commit
    res_fp = semantic_bisect(str(tmp_path), c_base, c_merge, "rules.py", "Policy.eligible")
    assert res_fp.full_dag is False
    assert res_fp.first_bad_commit == c_merge
    assert res_fp.verified_witness == {"x": 10}
    assert res_fp.witness_snapshot_verified is True

    # full_dag=True traverses into branch history and isolates c_branch_bad!
    res_dag = semantic_bisect(str(tmp_path), c_base, c_merge, "rules.py", "Policy.eligible", full_dag=True)
    assert res_dag.full_dag is True
    assert res_dag.first_bad_commit == c_branch_bad
    assert res_dag.verified_witness == {"x": 10}
    assert res_dag.witness_snapshot_verified is True

    # Ambiguous commits (UNKNOWN/UNSUPPORTED) in linear history must be recorded, never treated as good.
    amb_repo = tmp_path / "amb_repo"
    amb_repo.mkdir()
    _init_git_repo(amb_repo)
    af = amb_repo / "gate.py"
    af.write_text("def allow(x):\n    return x >= 10\n", encoding="utf-8")
    a0 = _git_commit(amb_repo, "a0 good")
    af.write_text("def allow(x):\n    return x > 10\n", encoding="utf-8")
    a1 = _git_commit(amb_repo, "a1 bad")
    af.write_text("def allow(x):\n    d = {k: k for k in range(x)}\n    return len(d) > 0\n", encoding="utf-8")
    a2 = _git_commit(amb_repo, "a2 unsupported")
    af.write_text("def allow(x):\n    return x > 10\n", encoding="utf-8")
    a3 = _git_commit(amb_repo, "a3 bad")

    res_amb = semantic_bisect(str(amb_repo), a0, a3, "gate.py", "allow")
    assert a2 in res_amb.ambiguous_commits
    # Because ambiguous commits are not blindly treated as good, search still isolates a1!
    assert res_amb.first_bad_commit == a1

    # Explicit witness_inputs can resolve divergence even when static analysis is UNSUPPORTED
    res_wit = semantic_bisect(
        str(amb_repo),
        a0,
        a2,
        "gate.py",
        "allow",
        witness_inputs={"x": 10},
    )
    assert res_wit.first_bad_commit == a1
    assert res_wit.verified_witness == {"x": 10}
    assert res_wit.witness_snapshot_verified is True

    # Custom predicate returning UNKNOWN records ambiguous_commits cleanly
    def _always_unknown(old_s: str, new_s: str) -> SemanticVerdict:
        return SemanticVerdict(
            expr_old=old_s,
            expr_new=new_s,
            status=VerdictStatus.UNKNOWN,
            reason="mock unknown",
        )

    res_pred = semantic_bisect(str(amb_repo), a0, a3, "gate.py", "allow", predicate=_always_unknown)
    assert res_pred.first_bad_commit is None
    assert len(res_pred.ambiguous_commits) >= 1
    assert "ambiguous" in res_pred.reason.lower()


def test_track_symbol_evolution_multi_commit_and_renames(tmp_path):
    _init_git_repo(tmp_path)
    mod = tmp_path / "calc.py"
    mod.write_text(
        "class Pricing:\n"
        "    def tier_fee(self, amount):\n"
        "        if amount >= 100:\n"
        "            return 5\n"
        "        return 15\n",
        encoding="utf-8",
    )
    c0 = _git_commit(tmp_path, "c0 init")

    # c1: equivalent refactor
    mod.write_text(
        "class Pricing:\n"
        "    def tier_fee(self, amount):\n"
        "        fee = 15\n"
        "        if amount >= 100:\n"
        "            fee = 5\n"
        "        return fee\n",
        encoding="utf-8",
    )
    c1 = _git_commit(tmp_path, "c1 refactor tier_fee")

    # c2: rename method + behavioural change (>= -> >)
    mod.write_text(
        "class Pricing:\n"
        "    def compute_tier_fee(self, amount):\n"
        "        fee = 15\n"
        "        if amount > 100:\n"
        "            fee = 5\n"
        "        return fee\n",
        encoding="utf-8",
    )
    c2 = _git_commit(tmp_path, "c2 rename and tighten threshold")

    # c3: file rename via git mv + fix back (>=)
    subprocess.run(["git", "-C", str(tmp_path), "mv", "calc.py", "fees.py"], check=True, capture_output=True)
    (tmp_path / "fees.py").write_text(
        "class Pricing:\n"
        "    def compute_tier_fee(self, amount):\n"
        "        fee = 15\n"
        "        if amount >= 100:\n"
        "            fee = 5\n"
        "        return fee\n",
        encoding="utf-8",
    )
    c3 = _git_commit(tmp_path, "c3 move to fees.py and restore boundary")

    dom = DomainAssumption(var_types={"amount": "int"}, int_bounds=(90, 110))
    timeline = track_symbol_evolution(
        str(tmp_path),
        "calc.py",
        "Pricing.tier_fee",
        base_rev=c0,
        head_rev=c3,
        assumptions=dom,
    )
    assert isinstance(timeline, SymbolEvolutionTimeline)
    assert len(timeline.steps) == 3
    assert timeline.first_diverging_commit == c2

    s1, s2, s3 = timeline.steps
    assert isinstance(s1, SymbolEvolutionStep)
    assert s1.commit == c1
    assert s1.classification == "equivalent_refactor"
    assert s1.verified_witness is None
    assert s1.author_date

    assert s2.commit == c2
    assert s2.symbol_old == "Pricing.tier_fee"
    assert s2.symbol_new == "Pricing.compute_tier_fee"
    assert s2.classification == "behavioural_change_verified"
    assert s2.verified_witness == {"amount": 100}

    assert s3.commit == c3
    assert s3.file_old == "calc.py"
    assert s3.file_new == "fees.py"
    assert s3.symbol_new == "Pricing.compute_tier_fee"
    assert s3.classification == "behavioural_change_verified"
    assert s3.verified_witness == {"amount": 100}

    serialized = timeline.to_dict()
    assert json.loads(json.dumps(serialized)) == serialized


def test_realworld_lab_orderflow_history_readonly():
    lab = "/home/parshv-chandaria/Documents/TraceLens-RealWorld-Lab"
    if not os.path.isdir(lab):
        pytest.skip("TraceLens-RealWorld-Lab not present")

    # c3 (ddbae58) equivalent refactor
    res_c3 = analyze_commit_diff(lab, "0d5dac8", "ddbae58")
    assert res_c3["commit_classification"] == "equivalent_refactor"
    assert res_c3["regression_candidates"] == []

    # c5 (cc0e8a4) free shipping threshold change
    res_c5 = analyze_commit_diff(lab, "d4556ec", "cc0e8a4")
    assert res_c5["commit_classification"] == "behavioural_change_verified"
    assert len(res_c5["regression_candidates"]) == 1
    assert res_c5["regression_candidates"][0]["verified_witness"] == {"total_cents": 5000, "is_vip": False}

    # Bisect isolates cc0e8a4 for is_free_shipping_eligible
    bis = semantic_bisect(lab, "7d311d0", "cc0e8a4", "src/orderflow/pricing.py", "is_free_shipping_eligible")
    assert bis.first_bad_commit is not None and bis.first_bad_commit.startswith("cc0e8a4")
    assert bis.verified_witness == {"total_cents": 5000, "is_vip": False}
    assert bis.witness_snapshot_verified is True

    # Evolution timeline for bulk_bonus_points across 7d311d0..e13df8d
    evo = track_symbol_evolution(
        lab,
        "src/orderflow/pricing.py",
        "bulk_bonus_points",
        base_rev="7d311d0",
        head_rev="e13df8d",
    )
    assert evo.first_diverging_commit is not None and evo.first_diverging_commit.startswith("d4556ec")
    assert len(evo.steps) == 2
    assert all(st.classification == "behavioural_change_verified" for st in evo.steps)

    # OrderService.place_order evolution across 7d311d0..c727cc5 (read-only)
    svc_evo = track_symbol_evolution(
        lab,
        "src/orderflow/service.py",
        "OrderService.place_order",
        base_rev="7d311d0",
        head_rev="c727cc5",
    )
    assert isinstance(svc_evo, SymbolEvolutionTimeline)
    assert svc_evo.first_diverging_commit is None


def test_history_intel_security_validation(tmp_path):
    _init_git_repo(tmp_path)
    (tmp_path / "a.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    _git_commit(tmp_path, "init")

    for bad_ref in ("-bad", "--upload-pack=evil", "HEAD\x00x", "HEAD..HEAD~1", "main branch"):
        with pytest.raises(ValueError, match="Invalid git ref"):
            semantic_bisect(str(tmp_path), bad_ref, "HEAD", "a.py", "f")
        with pytest.raises(ValueError, match="Invalid git ref"):
            analyze_commit_diff(str(tmp_path), bad_ref, "HEAD")
        with pytest.raises(ValueError, match="Invalid git ref"):
            track_symbol_evolution(str(tmp_path), "a.py", "f", base_rev=bad_ref)

    for bad_path in ("../../etc/passwd", "/etc/passwd", "a\x00b.py"):
        with pytest.raises(ValueError, match="Invalid relative path"):
            semantic_bisect(str(tmp_path), "HEAD", "HEAD", bad_path, "f")
        with pytest.raises(ValueError, match="Invalid relative path"):
            track_symbol_evolution(str(tmp_path), bad_path, "f", base_rev="HEAD", head_rev="HEAD")
