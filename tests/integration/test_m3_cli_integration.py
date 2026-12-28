"""M3 regression and integration tests for CLI exit codes, read-only default, and Stage 1 wiring (D01-D03)."""

from __future__ import annotations

import json
import pathlib
import subprocess

from tracelens.capsule.capsule import replay_capsule, verify_capsule
from tracelens.cli import main as cli_main


def _git(repo: pathlib.Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(repo: pathlib.Path) -> tuple[str, str, str]:
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.com")

    (repo / "calc.py").write_text(
        "def fee(amount: int) -> int:\n"
        "    if amount >= 10:\n"
        "        return 0\n"
        "    return 5\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c1 base")
    c1 = _git(repo, "rev-parse", "HEAD")

    # Equivalent refactor
    (repo / "calc.py").write_text(
        "def fee(amount: int) -> int:\n"
        "    if amount < 10:\n"
        "        return 5\n"
        "    return 0\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c2 equivalent refactor")
    c2 = _git(repo, "rev-parse", "HEAD")

    # Silent bug regression
    (repo / "calc.py").write_text(
        "def fee(amount: int) -> int:\n"
        "    if amount > 10:\n"
        "        return 0\n"
        "    return 5\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c3 regression")
    c3 = _git(repo, "rev-parse", "HEAD")
    return c1, c2, c3


def test_d01_verify_refactor_exit_codes(tmp_path: pathlib.Path, capsys) -> None:
    """D01: verify-refactor returns 0 on equivalent refactor, 1 on SILENT_BUG_DETECTED, 2 on bad ref."""
    repo = tmp_path / "repo"
    repo.mkdir()
    c1, c2, c3 = _init_repo(repo)

    rc_equiv = cli_main(["verify-refactor", str(repo), c1, c2, "--json"])
    out_equiv = json.loads(capsys.readouterr().out)
    assert rc_equiv == 0
    assert out_equiv[0]["classification"] == "EQUIVALENT_REFACTOR"

    rc_bug = cli_main(["verify-refactor", str(repo), c1, c3, "--json"])
    out_bug = json.loads(capsys.readouterr().out)
    assert rc_bug == 1
    assert out_bug[0]["classification"] == "SILENT_BUG_DETECTED"

    rc_err = cli_main(["verify-refactor", str(repo), "--base-invalid-flag-not-a-ref", c3])
    assert rc_err == 2


def test_d02_investigate_does_not_create_tracelens_dir_by_default(tmp_path: pathlib.Path, capsys) -> None:
    """D02: investigate must not create .tracelens/ inside target repo unless --persist is passed."""
    repo = tmp_path / "repo"
    repo.mkdir()
    c1, _, c3 = _init_repo(repo)

    rc = cli_main(["investigate", str(repo), "--base", c1, "--head", c3, "--json"])
    assert rc == 0
    _ = json.loads(capsys.readouterr().out)
    assert not (repo / ".tracelens").exists()

    rc_persist = cli_main(
        ["investigate", str(repo), "--base", c1, "--head", c3, "--persist", "--json"]
    )
    assert rc_persist == 0
    _ = json.loads(capsys.readouterr().out)
    assert (repo / ".tracelens").exists()


def test_d03_stage1_capsule_intent_and_integrity_end_to_end(tmp_path: pathlib.Path, capsys) -> None:
    """D03: investigate integrates intent evaluation, evidence integrity, and capsule export/replay."""
    repo = tmp_path / "repo"
    repo.mkdir()
    c1, _, c3 = _init_repo(repo)

    intent_file = tmp_path / "intent.json"
    intent_file.write_text(
        json.dumps(
            {
                "contract_id": "req-fee-10",
                "title": "Keep fee boundary at 10",
                "requirements": [
                    {
                        "req_id": "REQ-1",
                        "description": "Preserve fee boundary at 10",
                        "target_file": "calc.py",
                        "target_symbol": "fee",
                        "expected_change": False,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    capsule_path = tmp_path / "investigation_capsule.json"

    rc = cli_main(
        [
            "investigate",
            str(repo),
            "--base",
            c1,
            "--head",
            c3,
            "--intent",
            str(intent_file),
            "--export-capsule",
            str(capsule_path),
            "--json",
        ]
    )
    assert rc == 0
    inv = json.loads(capsys.readouterr().out)
    assert not (repo / ".tracelens").exists()
    assert capsule_path.is_file()
    assert inv["intent_assessments"]
    assert inv["correlated_report"]["summary_metrics"]["integrity_check"]["valid"] is True

    verified = verify_capsule(str(capsule_path))
    assert verified["integrity_ok"] is True
    assert verified["schema_ok"] is True
    replayed = replay_capsule(str(capsule_path), authorize_exec=False)
    assert replayed["integrity_ok"] is True
    assert replayed["all_witnesses_confirmed"] is True
