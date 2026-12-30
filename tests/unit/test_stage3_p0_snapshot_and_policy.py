"""Stage 3.1 P0 tests: exact batched Git snapshots, ExecutionPolicy gating, and sandbox probe cache."""

from __future__ import annotations

import pathlib
import subprocess

import pytest

from tracelens.contracts import (
    CallerRelationshipKind,
    InputOrigin,
    PropagationEpistemic,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.impact.propagation import propagate_behavioural_impact
from tracelens.investigate import run_investigation
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.source.git_snapshot import load_revision_trees
from tracelens.source.graph import build_project_graph
from tracelens.source.graph_extensions import build_extended_graph_intel


def _git(repo: pathlib.Path, *args: str) -> str:
    res = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True)
    return res.stdout.strip()


def test_batched_git_snapshots_preserve_renames_deletions_dirty_tree_and_untracked(tmp_path: pathlib.Path) -> None:
    """Historical commits never read dirty working-tree files; working-tree mode tracks dirty/untracked/deletions."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@tracelens.dev")
    _git(repo, "config", "user.name", "TraceLens Test")

    (repo / "calc.py").write_text("def f(x):\n    return x >= 10\n", encoding="utf-8")
    (repo / "old_name.py").write_text("def old_fn():\n    return 1\n", encoding="utf-8")
    (repo / "deleted_later.py").write_text("VAL = 42\n", encoding="utf-8")
    (repo / "unchanged.py").write_text("CONST = 7\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c1")
    c1 = _git(repo, "rev-parse", "HEAD")

    # c2: modify calc, rename old_name -> new_name, delete deleted_later
    (repo / "calc.py").write_text("def f(x):\n    return x > 10\n", encoding="utf-8")
    (repo / "old_name.py").rename(repo / "new_name.py")
    (repo / "deleted_later.py").unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "c2")
    c2 = _git(repo, "rev-parse", "HEAD")

    # c3: modify calc further
    (repo / "calc.py").write_text("def f(x):\n    return x > 20\n", encoding="utf-8")
    _git(repo, "commit", "-am", "c3")

    # Dirty working tree + untracked file + delete unchanged.py on disk
    (repo / "calc.py").write_text("def f(x):\n    return 999\n", encoding="utf-8")
    (repo / "untracked.py").write_text("SECRET = 123\n", encoding="utf-8")
    (repo / "unchanged.py").unlink()

    # Historical c1..c2 MUST reflect exact c1 & c2 trees, ignoring c3, dirty calc.py, untracked.py, and deleted unchanged.py
    old_t, new_t = load_revision_trees(str(repo), c1, c2, is_git=True)
    assert "deleted_later.py" in old_t and "old_name.py" in old_t and "new_name.py" not in old_t
    assert "unchanged.py" in old_t and "untracked.py" not in old_t
    assert "x >= 10" in old_t["calc.py"]

    assert "deleted_later.py" not in new_t and "old_name.py" not in new_t and "new_name.py" in new_t
    assert "unchanged.py" in new_t and "untracked.py" not in new_t
    assert "x > 10" in new_t["calc.py"]

    # Live diff mode (HEAD..HEAD) loads exact c3 in old_t and live dirty/untracked/deleted state in new_t
    head_t, wt_t = load_revision_trees(str(repo), "HEAD", "HEAD", is_git=True)
    assert "x > 20" in head_t["calc.py"] and "unchanged.py" in head_t and "untracked.py" not in head_t
    assert "999" in wt_t["calc.py"] and "untracked.py" in wt_t and "unchanged.py" not in wt_t


def test_execution_policy_gating_prevents_unauthorized_sandbox_propagation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """allow_execution=False or allow_sandboxed_propagation=False must block sandboxed caller execution."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@tracelens.dev")
    _git(repo, "config", "user.name", "TraceLens Test")
    (repo / "pricing.py").write_text("def discount(p):\n    return 10 if p >= 100 else 0\n")
    (repo / "cart.py").write_text("from pricing import discount\ndef total(x):\n    return x - discount(x)\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v1")
    (repo / "pricing.py").write_text("def discount(p):\n    return 10 if p > 100 else 0\n")
    _git(repo, "commit", "-am", "v2")

    default_pol = ExecutionPolicy()
    assert default_pol.allow_execution is False
    assert default_pol.allow_sandboxed_propagation is False

    # Conflicting explicit policy + opt-in flag MUST fail fast cleanly
    with pytest.raises(ValueError, match="disallowed by ExecutionPolicy"):
        run_investigation(
            str(repo), base_rev="HEAD~1", head_rev="HEAD",
            policy=ExecutionPolicy(allow_execution=False), allow_sandboxed_propagation=True,
        )

    # Spy on OsSandbox.run_python_script to prove ZERO sandbox execution happens under restricted policies
    calls: list[str] = []
    monkeypatch.setattr(OsSandbox, "run_python_script", lambda *a, **kw: calls.append("called"))

    inv_default = run_investigation(str(repo), base_rev="HEAD~1", head_rev="HEAD")
    assert calls == []
    imp = inv_default.propagation_reports[0]["caller_impacts"][0]
    assert imp["relationship"] == CallerRelationshipKind.POSSIBLE_INVOCATION.value
    assert imp["propagation_status"] == PropagationEpistemic.UNSUPPORTED.value
    assert imp["input_origin"] == InputOrigin.UNEXECUTABLE.value

    # Direct engine call with allow_execution=False even when allow_sandboxed_propagation=True MUST stay blocked
    files = {"pricing.py": (repo / "pricing.py").read_text(), "cart.py": (repo / "cart.py").read_text()}
    graph = build_project_graph(str(repo), files=files)
    ext = build_extended_graph_intel(str(repo), graph, files=files)
    v = SemanticVerdict(expr_old="10", expr_new="0", status=VerdictStatus.DIFFERENT, reason="w", verified_witness={"p": 100})
    res_no_exec = propagate_behavioural_impact(
        str(repo), graph=graph, ext_intel=ext, semantic_verdicts=[v],
        semantic_metadata=[{"file": "pricing.py", "symbol": "discount"}],
        old_files=files, new_files=files,
        policy=ExecutionPolicy(allow_execution=False, allow_sandboxed_propagation=True),
    )
    assert calls == []
    assert res_no_exec[0].caller_impacts[0].propagation_status == PropagationEpistemic.UNSUPPORTED

    # allow_execution=True without allow_sandboxed_propagation=True ALSO stays blocked
    res_no_prop = propagate_behavioural_impact(
        str(repo), graph=graph, ext_intel=ext, semantic_verdicts=[v],
        semantic_metadata=[{"file": "pricing.py", "symbol": "discount"}],
        old_files=files, new_files=files,
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=False),
    )
    assert calls == []
    assert res_no_prop[0].caller_impacts[0].propagation_status == PropagationEpistemic.UNSUPPORTED


def test_sandbox_availability_probe_cached_for_default_instances(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two default OsSandbox instances invoke only one probe; custom missing bwrap stays False."""
    import tracelens.sandbox as sb_mod

    monkeypatch.setattr(sb_mod, "_SANDBOX_AVAIL_CACHE", {})
    probes: list[int] = []
    orig_popen = sb_mod._run_popen_with_timeout

    def _counting_popen(cmd, lim):
        probes.append(1)
        return orig_popen(cmd, lim)

    monkeypatch.setattr(sb_mod, "_run_popen_with_timeout", _counting_popen)
    s1, s2 = OsSandbox(), OsSandbox()
    v1, v2 = s1.is_available(), s2.is_available()
    assert v1 == v2
    if sb_mod._resolve_bwrap_binary(None) is not None and v1:
        assert len(probes) == 1
    assert OsSandbox(bwrap_path="/nonexistent/bwrap_missing_p0").is_available() is False
