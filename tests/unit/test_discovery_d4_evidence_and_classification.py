"""Phase D4 tests: non-test ExpectationEvidence, adversarial non-regressions, unittest crash separation, patch wiring."""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

import pytest

from tracelens.contracts import (
    DomainAssumption,
    InputOrigin,
    ReplayOutcome,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.history_intel.bug_discovery import discover_historical_fix_candidates
from tracelens.history_intel.fix_validator import (
    HistoricalFixVerdict,
    _materialize_tree,
    validate_historical_fix,
)
from tracelens.history_intel.intent_analyzer import analyze_historical_intent
from tracelens.history_intel.test_diff_validator import run_changed_tests_sandboxed
from tracelens.intent.contract_miner import evaluate_expectation_for_verdict
from tracelens.investigate import run_investigation
from tracelens.investigation.classification import compute_classification_summary
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy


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


def test_d4_zero_test_crash_asymmetry_vs_unresolved_pure_shift(tmp_path: Path) -> None:
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "calc.py").write_text(
        "def safe_div(a: int, b: int) -> int:\n    return 0 if b == 0 else a // b\n"
        "def score(x: int) -> int:\n    return x + 1\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v1")
    (repo / "calc.py").write_text(
        "def safe_div(a: int, b: int) -> int:\n    return a // b\n"
        "def score(x: int) -> int:\n    return x + 2\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v2")

    res = run_investigation(
        str(repo), base_rev="HEAD~1", head_rev="HEAD",
        policy=ExecutionPolicy(allow_execution=True),
    )
    cats = res.classification_summary["categories"]
    conf_syms = {e["symbol"]: e for e in cats["confirmed_regression"]}
    unres_syms = {e["symbol"]: e for e in cats["unresolved_behavioural_difference"]}
    assert "safe_div" in conf_syms
    assert conf_syms["safe_div"]["expectation_evidence"][0]["kind"] == "crash_asymmetry_with_domain"
    assert "score" in unres_syms
    assert "score" not in conf_syms
    # RootCauseGroup synthesizes entries even without Stage 3 propagation
    rcg_syms = {g["root_symbol"]: g for g in res.root_cause_groups}
    sd_key = next((k for k in rcg_syms if k == "safe_div" or k.endswith(":safe_div")), None)
    assert sd_key is not None
    assert rcg_syms[sd_key]["regression_classification"] == "confirmed_regression"
    assert any(k == "score" or k.endswith(":score") for k in rcg_syms)


def test_d4_adversarial_non_regressions_never_promote_confirmed() -> None:
    dom = DomainAssumption()
    # A. cross_type_probe:None TypeError
    v_none = SemanticVerdict(
        expr_old="a", expr_new="b", status=VerdictStatus.DIFFERENT,
        reason="Sandboxed Tier 2 differential replay diverged (statistically_inferred; cross_type_probe:None; 3x consistent).",
        assumptions=dom, verified_witness={"x": None},
        input_origin=InputOrigin.STATISTICALLY_INFERRED,
        replay_outcome=ReplayOutcome({"x": None}, "1", None, None, "TypeError: unsupported", True),
        nondeterminism={"stability": "stable_different"},
    )
    # B. Intentional ValueError validation tightening
    src_val_old = "def set_qty(n: int) -> int:\n    return n\n"
    src_val_new = "def set_qty(n: int) -> int:\n    if n < 0:\n        raise ValueError('negative')\n    return n\n"
    v_val = SemanticVerdict(
        expr_old=src_val_old, expr_new=src_val_new, status=VerdictStatus.DIFFERENT,
        reason="Sandboxed Tier 2 differential replay diverged (type_annotation; annotation_hint:int:-1; 3x consistent).",
        assumptions=dom, verified_witness={"n": -1},
        input_origin=InputOrigin.TYPE_ANNOTATION,
        replay_outcome=ReplayOutcome({"n": -1}, "-1", None, None, "ValueError: negative", True),
        nondeterminism={"stability": "stable_different"},
    )
    # C. Explicit raise KeyError or documented Raises: KeyError
    src_doc_new = 'def get_item(d: dict) -> int:\n    """Lookup k.\n\n    Raises:\n        KeyError: if missing.\n    """\n    return d["k"]\n'
    v_doc = SemanticVerdict(
        expr_old="return d.get('k', 0)", expr_new=src_doc_new, status=VerdictStatus.DIFFERENT,
        reason="Sandboxed Tier 2 differential replay diverged (type_annotation; annotation_hint:dict:{}; 3x consistent).",
        assumptions=dom, verified_witness={"d": {}},
        input_origin=InputOrigin.TYPE_ANNOTATION,
        replay_outcome=ReplayOutcome({"d": {}}, "0", None, None, "KeyError: 'k'", True),
        nondeterminism={"stability": "stable_different"},
    )
    # D. Nondeterministic crash must not be promoted
    v_nondet = SemanticVerdict(
        expr_old="a", expr_new="b", status=VerdictStatus.DIFFERENT,
        reason="Sandboxed Tier 2 differential replay diverged (type_annotation; annotation_hint:int:0; 3x).",
        assumptions=dom, verified_witness={"x": 0},
        input_origin=InputOrigin.TYPE_ANNOTATION,
        replay_outcome=ReplayOutcome({"x": 0}, "1", None, None, "ZeroDivisionError: div0", True),
        nondeterminism={"stability": "unstable_new"},
    )
    summary = compute_classification_summary(
        semantic_verdicts=[v_none, v_val, v_doc, v_nondet],
        semantic_metadata=[
            {"file": "m.py", "symbol": "f_none", "lineno": 1},
            {"file": "m.py", "symbol": "set_qty", "lineno": 1},
            {"file": "m.py", "symbol": "get_item", "lineno": 1},
            {"file": "m.py", "symbol": "f_nondet", "lineno": 1},
        ],
        mutation_results=[], runtime_records=[], runtime_comparison=None,
        line_map={}, imp_lines=set(), baseline_tests_failed=False,
        changed_tests_files=[], impact=None, project_graph=None,
        new_files={"m.py": f"{src_val_new}\n{src_doc_new}\n"},
    )
    assert summary["counts"]["confirmed_regression"] == 0


def test_d4_doctest_and_inline_assertion_evidence() -> None:
    fn_old = 'def disc(p: int) -> int:\n    """Compute.\n\n    >>> disc(100)\n    90\n    """\n    return p - 10 if p >= 100 else p\n'
    fn_new = 'def disc(p: int) -> int:\n    """Compute.\n\n    >>> disc(100)\n    90\n    """\n    return p\n'
    v_dt = SemanticVerdict(
        expr_old=fn_old, expr_new=fn_new, status=VerdictStatus.DIFFERENT,
        reason="Sandboxed Tier 2 differential replay diverged (statistically_inferred; ast_boundary:100; 3x).",
        assumptions=DomainAssumption(), verified_witness={"p": 100},
        input_origin=InputOrigin.STATISTICALLY_INFERRED,
        replay_outcome=ReplayOutcome({"p": 100}, "90", "100", None, None, True),
        nondeterminism={"stability": "stable_different"},
    )
    evs = evaluate_expectation_for_verdict(
        v_dt, {"file": "d.py", "symbol": "disc", "lineno": 1},
        old_files={"d.py": fn_old}, new_files={"d.py": fn_new},
    )
    assert any(e.kind == "docstring_example" and e.violated and e.verified for e in evs)


def test_d4_unittest_crash_fix_separation_and_patch_wiring(tmp_path: Path) -> None:
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    # 1. Unittest historical crash fix classification (never conflated with assertion_failure)
    repo = tmp_path / "urepo"
    _init_repo(repo)
    (repo / "ops.py").write_text("def avg(vals: list) -> int:\n    return sum(vals) // len(vals)\n", encoding="utf-8")
    (repo / "test_ops.py").write_text(
        "import unittest\nfrom ops import avg\n"
        "class OpsTest(unittest.TestCase):\n    def testEmpty(self):\n        self.assertEqual(avg([2, 4]), 3)\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v1")
    (repo / "ops.py").write_text("def avg(vals: list) -> int:\n    return 0 if not vals else sum(vals) // len(vals)\n", encoding="utf-8")
    (repo / "test_ops.py").write_text(
        "import unittest\nfrom ops import avg\n"
        "class OpsTest(unittest.TestCase):\n    def testEmpty(self):\n        self.assertEqual(avg([]), 0)\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix: prevent ZeroDivisionError on empty list")
    disc = discover_historical_fix_candidates(str(repo), base_rev="HEAD~1", head_rev="HEAD")
    cand = disc.candidates[0]
    intent = analyze_historical_intent(disc, cand)
    td = run_changed_tests_sandboxed(
        disc, cand, "ops.py", "avg", intent_record=intent, sandbox=sb, materialize_fn=_materialize_tree,
    )
    assert td is not None
    assert td["old_outcome"] == "unhandled_exception"
    assert td["old_assertion_failure"] is False
    assert td["old_unhandled_exception"] is True
    assert td["validated"] is False
    assert td["validated_crash_fix"] is True
    hv = validate_historical_fix(disc, cand, file_path="ops.py", func_name="avg", allow_execution=True, sandbox=sb, intent_record=intent)
    assert hv.classification == HistoricalFixVerdict.VALIDATED_HISTORICAL_FIX

    # 2. Multi-root patch verification wiring without mutating target repo
    mrepo = tmp_path / "mrepo"
    _init_repo(mrepo)
    (mrepo / "mod_a.py").write_text("def ratio(a: int, b: int) -> int:\n    return 0 if b == 0 else a // b\n", encoding="utf-8")
    (mrepo / "mod_b.py").write_text("def fmt(s: str) -> str:\n    return s.strip()\n", encoding="utf-8")
    _git(mrepo, "add", ".")
    _git(mrepo, "commit", "-m", "base")
    (mrepo / "mod_a.py").write_text("def ratio(a: int, b: int) -> int:\n    return a // b\n", encoding="utf-8")
    (mrepo / "mod_b.py").write_text("def fmt(s: str) -> str:\n    return s.upper()\n", encoding="utf-8")
    _git(mrepo, "add", ".")
    _git(mrepo, "commit", "-m", "change both")
    before = _dir_hashes(mrepo)
    res = run_investigation(
        str(mrepo), base_rev="HEAD~1", head_rev="HEAD",
        policy=ExecutionPolicy(allow_execution=True), verify_patches=True,
    )
    assert _dir_hashes(mrepo) == before
    syms = {g["root_symbol"] for g in res.root_cause_groups}
    assert len(syms) >= 2
    assert any(s == "ratio" or s.endswith(":ratio") for s in syms)
    assert any(s == "fmt" or s.endswith(":fmt") for s in syms)
    vp = res.classification_summary.get("verified_patches") or []
    assert any(p["func_name"] == "ratio" and p["patch_verified"] is True for p in vp)
    assert any(r.get("patch_verification", {}).get("patch_verified") is True for r in res.reproducers)
