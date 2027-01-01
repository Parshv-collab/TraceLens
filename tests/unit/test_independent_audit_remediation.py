"""Regression tests for independent audit findings (C-01 onward)."""

from __future__ import annotations

import subprocess
from pathlib import Path

from tracelens.investigate import run_investigation
from tracelens.security import ExecutionPolicy


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=root, check=True, capture_output=True, text=True
    ).stdout


def _init_repo(root: Path, files: dict[str, str]) -> None:
    root.mkdir(parents=True, exist_ok=True)
    _git(root, "init")
    _git(root, "config", "user.email", "audit@example.com")
    _git(root, "config", "user.name", "Audit")
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "init")


def test_c01_read_only_prevents_tier2_execution_with_allow_execution_policy(tmp_path: Path) -> None:
    _init_repo(tmp_path, {"pkg/__init__.py": "", "pkg/m.py": "def f(xs):\n    return sum(xs)\n"})
    (tmp_path / "pkg/m.py").write_text(
        "import time\ntime.sleep(1.2)\ndef f(xs):\n    return [x + 1 for x in xs]\n",
        encoding="utf-8",
    )
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "change")
    res = run_investigation(
        str(tmp_path),
        base_rev="HEAD~1",
        head_rev="HEAD",
        read_only=True,
        policy=ExecutionPolicy(allow_execution=True),
    )
    assert all(v.solver_backend != "sandbox-diff" for v in res.semantic_verdicts)
    assert any("read_only=True overrides" in lim for lim in res.limitations)


def test_c07_validate_history_alone_enables_historical_execution(tmp_path: Path) -> None:
    _init_repo(
        tmp_path,
        {
            "calc.py": "def add(a: int, b: int) -> int:\n    return a + b\n",
            "test_calc.py": "from calc import add\ndef test_add():\n    assert add(1, 2) == 3\n",
        },
    )
    (tmp_path / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a - b\n", encoding="utf-8"
    )
    (tmp_path / "test_calc.py").write_text(
        "from calc import add\ndef test_add():\n    assert add(3, 2) == 1\n", encoding="utf-8"
    )
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "fix: correct subtraction")
    res = run_investigation(
        str(tmp_path),
        base_rev="HEAD~1",
        head_rev="HEAD",
        read_only=False,
        validate_history=True,
    )
    hv = res.to_dict().get("historical_validations") or []
    assert hv
    assert "Execution disabled by policy" not in (hv[0].get("evidence_summary") or "")
