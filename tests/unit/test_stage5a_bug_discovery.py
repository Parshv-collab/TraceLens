"""Acceptance tests for Stage 5A: historical candidate discovery and safe snapshot reconstruction."""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

import pytest

from tracelens.history_intel.bug_discovery import (
    HistoricalCandidate,
    discover_historical_fix_candidates,
    reconstruct_commit_snapshots,
)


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


def test_independent_git_ref_validation_rejects_range_injection(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "a.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    with pytest.raises(ValueError):
        discover_historical_fix_candidates(str(repo), base_rev="HEAD~1..HEAD", head_rev="HEAD")
    with pytest.raises(ValueError):
        discover_historical_fix_candidates(str(repo), head_rev="--all")


def test_conservative_discovery_and_dirty_working_tree_snapshot_isolation(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "calc.py").write_text("def discount(p: int) -> int:\n    return p - 10 if p > 100 else p\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_calc.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    # Commit 2: no fix keyword in message, still retained conservatively
    (repo / "calc.py").write_text("def discount(p: int) -> int:\n    return p - 10 if p >= 100 else p\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "adjust boundary condition")

    # Commit 3: explicit fix keyword + test co-change
    (repo / "calc.py").write_text("def discount(p: int) -> int:\n    return p - 15 if p >= 100 else p\n", encoding="utf-8")
    (repo / "tests" / "test_calc.py").write_text("from calc import discount\ndef test_ok():\n    assert discount(100) == 85\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix: apply 15 discount at boundary")

    # Dirty working tree must NOT leak into reconstructed historical snapshots
    (repo / "calc.py").write_text("def discount(p: int) -> int:\n    return -999\n", encoding="utf-8")
    before_hashes = _dir_hashes(repo)

    res = discover_historical_fix_candidates(str(repo), head_rev="HEAD", max_commits=10)
    assert len(res.candidates) == 3

    c_fix, c_nokw, c_root = res.candidates
    assert c_fix.signal_strength == "strong"
    assert "test_file_cochange" in c_fix.candidate_signals
    assert "python_function_modified" in c_fix.candidate_signals
    assert "calc.py:discount" in c_fix.changed_functions

    assert c_nokw.status == "candidate"
    assert c_nokw.signal_strength == "weak_no_keyword"
    assert any("No explicit bug-fix keyword" in lim for lim in c_nokw.limitations)

    assert c_root.is_root is True
    assert c_root.status == "unsupported"

    snaps = reconstruct_commit_snapshots(str(repo), c_fix)
    assert len(snaps) == 2
    calc_snap = next(s for s in snaps if s.file_path == "calc.py")
    assert calc_snap.status == "loaded"
    assert "p - 10" in (calc_snap.old_source or "")
    assert "p - 15" in (calc_snap.new_source or "")
    assert "-999" not in (calc_snap.new_source or "")
    assert _dir_hashes(repo) == before_hashes


def test_merge_commit_shallow_clone_and_missing_ref(tmp_path: Path) -> None:
    repo = tmp_path / "origin_repo"
    _init_repo(repo)
    (repo / "m.py").write_text("def g(x):\n    return x\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")

    _git(repo, "checkout", "-b", "feat")
    (repo / "m.py").write_text("def g(x):\n    return x + 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix: branch change")

    _git(repo, "checkout", "main")
    (repo / "other.py").write_text("def h():\n    return 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "main change")

    _git(repo, "merge", "--no-ff", "feat", "-m", "merge fix branch")
    merge_res = discover_historical_fix_candidates(str(repo), base_rev="HEAD~1", head_rev="HEAD", max_commits=5)
    assert len(merge_res.candidates) >= 1
    mc = next(c for c in merge_res.candidates if c.is_merge)
    assert mc.is_merge is True
    assert len(mc.parent_shas) == 2
    assert mc.selected_parent_sha == mc.parent_shas[0]
    assert any("first_parent_comparison" in lim for lim in mc.limitations)

    # Shallow clone (--depth 1) cannot reconstruct parent commit
    shallow = tmp_path / "shallow_repo"
    subprocess.run(["git", "clone", "--depth", "1", f"file://{repo}", str(shallow)], check=True, capture_output=True)
    sh_res = discover_historical_fix_candidates(str(shallow), head_rev="HEAD", max_commits=5)
    assert sh_res.is_shallow is True
    assert sh_res.candidates[0].status == "unsupported"
    assert any("Shallow clone" in lim for lim in sh_res.candidates[0].limitations)

    # Missing revision
    miss = discover_historical_fix_candidates(str(repo), head_rev="nonexistent_branch_xyz")
    assert miss.candidates == ()
    assert any("could not be resolved" in lim for lim in miss.limitations)


def test_identical_revisions_unsupported_snapshots_and_path_traversal(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "m.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "root")

    # Identical revisions
    ident = discover_historical_fix_candidates(str(repo), base_rev="HEAD", head_rev="HEAD")
    assert ident.candidates == ()
    assert any("Identical base and head" in lim for lim in ident.limitations)

    # Unsupported root candidate without file_paths must still return explicit unsupported snapshot record
    root_res = discover_historical_fix_candidates(str(repo), head_rev="HEAD")
    root_cand = root_res.candidates[0]
    root_snaps = reconstruct_commit_snapshots(str(repo), root_cand)
    assert len(root_snaps) == 1
    assert root_snaps[0].status == "unsupported"
    assert "Root commit" in root_snaps[0].limitation

    # Non-shallow missing parent object (delete loose parent object from .git/objects)
    (repo / "m.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix: child")
    parent_sha = _git(repo, "rev-parse", "HEAD~1")
    obj_file = repo / ".git" / "objects" / parent_sha[:2] / parent_sha[2:]
    if obj_file.exists():
        obj_file.chmod(0o644)
        obj_file.unlink()
        missing_parent_res = discover_historical_fix_candidates(str(repo), head_rev="HEAD", max_commits=1)
        assert missing_parent_res.is_shallow is False
        assert missing_parent_res.candidates[0].status == "unsupported"
        assert "missing" in missing_parent_res.candidates[0].limitations[0].lower()

    # Path traversal and invalid candidate SHA rejected
    with pytest.raises(ValueError):
        reconstruct_commit_snapshots(str(repo), root_cand, file_paths=("../secret.py",))
    bad_cand = HistoricalCandidate(
        "HEAD..HEAD~1", (), None, False, False, "", "", "", "", (), "weak_no_keyword", (), (), (), "candidate", (),
    )
    with pytest.raises(ValueError):
        reconstruct_commit_snapshots(str(repo), bad_cand)


def test_added_deleted_renamed_missing_line_shifts_and_pure_deletions(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "mod.py").write_text(
        "def unchanged_top(x: int) -> int:\n"
        "    return x\n\n"
        "def target_fn(x: int) -> int:\n"
        "    x = x + 0\n"
        "    return x + 1\n\n"
        "def unchanged_bottom(x: int) -> int:\n"
        "    return x * 2\n",
        encoding="utf-8",
    )
    (repo / "to_delete.py").write_text("def bye():\n    return 0\n", encoding="utf-8")
    (repo / "old_name.py").write_text("def moved(x: int) -> int:\n    return x\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")

    # Line shift at top + pure deletion inside target_fn, plus added/deleted/renamed files
    (repo / "mod.py").write_text(
        "# header comment 1\n# header comment 2\n"
        "def unchanged_top(x: int) -> int:\n"
        "    return x\n\n"
        "def target_fn(x: int) -> int:\n"
        "    return x + 1\n\n"
        "def unchanged_bottom(x: int) -> int:\n"
        "    return x * 2\n",
        encoding="utf-8",
    )
    (repo / "to_delete.py").unlink()
    (repo / "added.py").write_text("def hello():\n    return 1\n", encoding="utf-8")
    (repo / "old_name.py").rename(repo / "new_name.py")
    (repo / "new_name.py").write_text("def moved(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "fix: clean target_fn, rename, add, delete")

    res = discover_historical_fix_candidates(str(repo), base_rev="HEAD~1", head_rev="HEAD")
    cand = res.candidates[0]
    assert "mod.py:target_fn" in cand.changed_functions
    assert "mod.py:unchanged_bottom" not in cand.changed_functions
    assert ("old_name.py", "new_name.py") in cand.renamed_files

    snaps = {s.file_path: s for s in reconstruct_commit_snapshots(str(repo), cand, file_paths=("mod.py", "added.py", "to_delete.py", "new_name.py", "nonexistent.py"))}
    assert snaps["mod.py"].status == "loaded"
    assert snaps["added.py"].status == "added"
    assert snaps["to_delete.py"].status == "deleted"
    assert snaps["new_name.py"].status == "renamed"
    assert snaps["new_name.py"].old_file_path == "old_name.py"
    assert "return x\n" in (snaps["new_name.py"].old_source or "")
    assert "return x + 1\n" in (snaps["new_name.py"].new_source or "")
    assert snaps["nonexistent.py"].status == "unsupported"


def test_incomplete_multi_commit_history_preserves_reachable_branches(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "base.py").write_text("def b():\n    return 0\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "root")

    _git(repo, "checkout", "-b", "branch_a")
    (repo / "a.py").write_text("def fa():\n    return 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "branch_a_missing_target")
    missing_sha = _git(repo, "rev-parse", "HEAD")

    (repo / "a.py").write_text("def fa():\n    return 2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix: branch_a_tip")
    branch_a_tip = _git(repo, "rev-parse", "HEAD")

    _git(repo, "checkout", "main")
    (repo / "b.py").write_text("def fb():\n    return 10\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix: main_reachable")
    main_commit = _git(repo, "rev-parse", "HEAD")

    _git(repo, "merge", "--no-ff", "branch_a", "-m", "merge branches")
    merge_sha = _git(repo, "rev-parse", "HEAD")

    obj_file = repo / ".git" / "objects" / missing_sha[:2] / missing_sha[2:]
    assert obj_file.exists()
    obj_file.chmod(0o644)
    obj_file.unlink()

    res = discover_historical_fix_candidates(str(repo), head_rev="HEAD", max_commits=10)
    assert res.history_complete is False
    assert missing_sha in res.missing_objects
    assert any("Incomplete Git history" in lim for lim in res.limitations)

    found_shas = {c.commit_sha: c for c in res.candidates}
    assert merge_sha in found_shas
    assert main_commit in found_shas
    assert branch_a_tip in found_shas
    assert found_shas[branch_a_tip].status == "unsupported"
    assert found_shas[main_commit].status == "candidate"
