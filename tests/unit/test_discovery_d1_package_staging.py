"""Phase D1 tests: hardened package snapshot staging, method/relative-import dispatch, and safe introspection."""

from __future__ import annotations

import os
import pathlib
import subprocess

import pytest

from tracelens.contracts import VerdictStatus
from tracelens.history_intel.commits import analyze_commit_diff
from tracelens.investigate import run_investigation
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.semantic.diff_runner import compare_callables_sandboxed
from tracelens.semantic.effect_rules import EffectKind
from tracelens.semantic.effect_scope import analyze_callable_effects
from tracelens.source.snapshot_stager import stage_package_snapshot_pair, validate_snapshot_entries


def _git(cwd: pathlib.Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True)


def test_snapshot_stager_rejects_traversal_symlinks_and_enforces_caps(tmp_path: pathlib.Path) -> None:
    outside = tmp_path / "outside_secret.py"
    outside.write_text("SECRET = 'leak'\n", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pkg").mkdir()
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "ok.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
    os.symlink(outside, repo / "pkg" / "escape.py")

    raw_tree = {
        "pkg/__init__.py": "",
        "pkg/ok.py": "def f(x):\n    return x + 1\n",
        "pkg/escape.py": "SECRET = 'leak'\n",
        "../evil.py": "x = 1\n",
        "pkg/sub/extra.py": "a = '12345'\n",
    }
    selected, truncated, reason, warnings = validate_snapshot_entries(
        raw_tree,
        source_root=str(repo),
        priority_files=["pkg/ok.py"],
        max_files=2,
        max_total_bytes=1024,
    )
    assert "pkg/ok.py" in selected
    assert "pkg/__init__.py" in selected
    assert "pkg/escape.py" not in selected
    assert "../evil.py" not in selected
    assert truncated is True
    assert "file cap reached" in reason
    assert any("symlink" in w.lower() or "rejected" in w.lower() for w in warnings)

    with stage_package_snapshot_pair(
        old_tree={"src/mylib/__init__.py": "", "src/mylib/core.py": "x = 1\n"},
        new_tree={"src/mylib/__init__.py": "", "src/mylib/core.py": "x = 2\n"},
    ) as staged:
        assert staged.old_subpaths == ("src", ".")
        assert (staged.old_dir / "src/mylib/core.py").is_file()
        assert not os.access(staged.old_dir / "src/mylib/core.py", os.W_OK)


def test_sandbox_availability_verifies_ro_and_env_containment() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    assert sb.is_available() is True

    class _FakeWeakSandbox(OsSandbox):
        def _exec_bwrap(self, **kwargs):
            from tracelens.sandbox import SandboxResult
            return SandboxResult(returncode=1, stdout="NOPE", stderr="denied")

    assert _FakeWeakSandbox().is_available() is False


def test_d1_src_layout_relative_imports_methods_and_repro_verification(tmp_path: pathlib.Path) -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    repo = tmp_path / "app_repo"
    pkg = repo / "src" / "shop"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "_tax.py").write_text("RATE = 10\ndef compute_tax(amount: int) -> int:\n    return amount // RATE\n", encoding="utf-8")
    (pkg / "service.py").write_text(
        "from ._tax import compute_tax\n\n"
        "class Pricer:\n"
        "    def total(self, amount: int) -> int:\n"
        "        return amount + compute_tax(amount)\n",
        encoding="utf-8",
    )
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "t@tracelens.local")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    (pkg / "_tax.py").write_text("RATE = 5\ndef compute_tax(amount: int) -> int:\n    return amount // RATE\n", encoding="utf-8")
    (pkg / "service.py").write_text(
        "from ._tax import compute_tax\n\n"
        "class Pricer:\n"
        "    def total(self, amount: int) -> int:\n"
        "        if amount == 20:\n"
        "            return 999\n"
        "        return amount + compute_tax(amount)\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "change pricer total for amount == 20")

    diff_res = analyze_commit_diff(str(repo), "HEAD~1", "HEAD", allow_sandbox_fallback=True)
    ed_by_sym = {ed.get("symbol_new"): ed for ed in diff_res["expression_diffs"]}
    assert "Pricer.total" in ed_by_sym
    assert ed_by_sym["Pricer.total"]["verdict"]["status"] == "DIFFERENT"
    assert ed_by_sym["Pricer.total"]["verdict"]["verified_witness"] == {"amount": 20}

    inv = run_investigation(
        str(repo), base_rev="HEAD~1", head_rev="HEAD",
        run_runtime=False, run_mutation=False,
        policy=ExecutionPolicy(allow_execution=True),
    )
    statuses = [v.status for v in inv.semantic_verdicts]
    assert VerdictStatus.DIFFERENT in statuses
    assert inv.reproducers
    assert any(r["function"] == "Pricer.total" and r["verification"]["executed"] and r["verification"]["demonstrated_difference"] for r in inv.reproducers)


def test_d1_readonly_introspection_executes_safely_in_sandbox_without_equivalent() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    src_old = (
        "import importlib.metadata\n\n"
        "class Box:\n"
        "    def __init__(self):\n"
        "        self.code = 1\n"
        "def inspect_val(x: int) -> int:\n"
        "    _ = importlib.metadata.__name__\n"
        "    b = Box()\n"
        "    return getattr(b, 'code', 0) + x\n"
    )
    src_new = src_old.replace("self.code = 1", "self.code = 2")
    prof = analyze_callable_effects(src_new, "inspect_val")
    assert not prof.has_blocking_sinks
    assert EffectKind.UNRESOLVED_DYNAMIC in {f.kind for f in prof.unresolved_dynamic}

    v_diff = compare_callables_sandboxed(src_old, src_new, func_name="inspect_val", sandbox=sb)
    assert v_diff.status == VerdictStatus.DIFFERENT

    v_same = compare_callables_sandboxed(src_old, src_old, func_name="inspect_val", sandbox=sb)
    assert v_same.status == VerdictStatus.UNKNOWN
    assert "unresolved dynamic" in v_same.reason.lower()
