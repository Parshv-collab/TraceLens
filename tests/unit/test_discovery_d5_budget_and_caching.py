"""Phase D5 tests: SnapshotArtifactCache, DiscoveryBudget enforcement, determinism, and discover CLI/API."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from tracelens import DiscoveryBudget, discover_behavioural_bugs
from tracelens.cli import main as cli_main
from tracelens.contracts import VerdictStatus
from tracelens.investigate import run_investigation
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.source.snapshot_cache import SnapshotArtifactCache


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


def test_d5_snapshot_cache_hits_and_never_serves_stale_tree(tmp_path: Path) -> None:
    cache = SnapshotArtifactCache(max_entries=4)
    tree_a = {"pkg/__init__.py": "", "pkg/core.py": "def fn(x: int) -> int:\n    return x + 1\n"}
    tree_b = {"pkg/__init__.py": "", "pkg/core.py": "def fn(x: int) -> int:\n    return x * 2\n"}
    b1 = cache.get_or_build(str(tmp_path), tree_a)
    b2 = cache.get_or_build(str(tmp_path), tree_a)
    assert b1 is b2
    assert cache.stats()["hits"] == 1
    assert cache.stats()["misses"] == 1

    b3 = cache.get_or_build(str(tmp_path), tree_b)
    assert b3.tree_sha256 != b1.tree_sha256
    assert cache.stats()["misses"] == 2


def test_d5_budget_cap_marks_deferred_unknown_never_equivalent(tmp_path: Path) -> None:
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "mods.py").write_text(
        "def f1(xs: list) -> int:\n    return len([v for v in xs])\n"
        "def f2(xs: list) -> int:\n    return sum(xs)\n"
        "def f3(xs: list) -> int:\n    return xs[0] if xs else 0\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v1")
    (repo / "mods.py").write_text(
        "def f1(xs: list) -> int:\n    return len([v for v in xs]) + 1\n"
        "def f2(xs: list) -> int:\n    return sum(xs) + 1\n"
        "def f3(xs: list) -> int:\n    return xs[0]\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v2")

    cache = SnapshotArtifactCache(max_entries=8)
    budget = DiscoveryBudget(max_callables=1, max_inputs_per_callable=16, max_callers_per_root=4)
    res = discover_behavioural_bugs(str(repo), base_rev="HEAD~1", head_rev="HEAD", budget=budget, snapshot_cache=cache)
    assert res.discovery_budget is not None
    assert res.discovery_budget["exhausted"] is True
    assert any("DiscoveryBudget exhausted" in n for n in res.discovery_budget["exhausted_notes"])
    assert any(v.status == VerdictStatus.UNKNOWN for v in res.semantic_verdicts)
    assert all(v.status != VerdictStatus.EQUIVALENT for v in res.semantic_verdicts)


def test_d5_unified_discover_cli_and_open_ended_determinism_and_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    repo = tmp_path / "app"
    pkg = repo / "src" / "shop"
    pkg.mkdir(parents=True)
    _init_repo(repo)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "rates.py").write_text("FEE = 10\ndef fee_for(price: int) -> int:\n    return price + FEE\n", encoding="utf-8")
    (pkg / "cart.py").write_text(
        "from .rates import FEE, fee_for\n"
        "class Basket:\n"
        "    def __init__(self, base: int) -> None:\n        self.base = base\n"
        "    def checkout(self, items: list) -> int:\n"
        "        return 0 if not items else fee_for(self.base + items[0])\n"
        "def make_basket() -> Basket:\n    return Basket(100)\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v1")

    (pkg / "rates.py").write_text("FEE = 20\ndef fee_for(price: int) -> int:\n    return price + FEE\n", encoding="utf-8")
    (pkg / "cart.py").write_text(
        "from .rates import FEE, fee_for\n"
        "class Basket:\n"
        "    def __init__(self, base: int) -> None:\n        self.base = base\n"
        "    def checkout(self, items: list) -> int:\n"
        "        return fee_for(self.base + items[0])\n"
        "def make_basket() -> Basket:\n    return Basket(100)\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v2")
    before = _dir_hashes(repo)

    # 1. Fail-closed static-only never bypasses ExecutionPolicy(allow_execution=False)
    res_noexec = discover_behavioural_bugs(
        str(repo), base_rev="HEAD~1", head_rev="HEAD", policy=ExecutionPolicy(allow_execution=False),
    )
    assert res_noexec.classification_summary["counts"]["confirmed_regression"] == 0
    rc_static = cli_main(["discover", str(repo), "--base", "HEAD~1", "--head", "HEAD", "--static-only", "--json"])
    assert rc_static == 0
    static_payload = json.loads(capsys.readouterr().out)
    assert static_payload["classification_summary"]["counts"]["confirmed_regression"] == 0

    # 2. Full open-ended CLI discover catches method crash + constant propagation + verifies patch + preserves repo
    rc_disc = cli_main(["discover", str(repo), "--base", "HEAD~1", "--head", "HEAD", "--json"])
    assert rc_disc == 0
    disc_payload = json.loads(capsys.readouterr().out)
    assert disc_payload["classification_summary"]["counts"]["confirmed_regression"] >= 1
    assert disc_payload["root_cause_groups"]
    assert disc_payload["discovery_budget"] is not None
    assert _dir_hashes(repo) == before

    # 3. Deterministic repeat via cache + investigate --open-ended parity
    cache = SnapshotArtifactCache(max_entries=8)
    r1 = run_investigation(str(repo), base_rev="HEAD~1", head_rev="HEAD", open_ended=True, verify_patches=True, snapshot_cache=cache)
    r2 = run_investigation(str(repo), base_rev="HEAD~1", head_rev="HEAD", open_ended=True, verify_patches=True, snapshot_cache=cache)
    assert r1.classification_summary["counts"] == r2.classification_summary["counts"]
    assert cache.stats()["hits"] >= 1
    assert _dir_hashes(repo) == before
