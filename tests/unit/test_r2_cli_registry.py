"""Characterization tests for all TraceLens CLI subcommands (Milestone R2)."""

from __future__ import annotations

import json
import pathlib
import subprocess

import pytest

from tracelens.cli import main as cli_main

ALL_SUBCOMMANDS = (
    "check-expr",
    "record",
    "compare",
    "history",
    "mutate",
    "synth-tests",
    "mine-domains",
    "verify-refactor",
    "bisect",
    "history-diff",
    "investigate",
    "discover",
    "export-capsule",
    "replay-capsule",
    "impact",
    "drift",
    "flakiness",
    "deps",
    "pr-analyze",
    "serve",
)


@pytest.mark.smoke
@pytest.mark.parametrize("subcmd", ALL_SUBCOMMANDS)
def test_all_subcommands_help_exits_zero(subcmd: str) -> None:
    """Every registered CLI subcommand must expose --help and exit 0."""
    with pytest.raises(SystemExit) as exc_info:
        cli_main([subcmd, "--help"])
    assert exc_info.value.code == 0


@pytest.mark.smoke
def test_unknown_subcommand_returns_2() -> None:
    assert cli_main(["no-such-command"]) == 2


def test_check_expr_text_and_json_outputs(capsys: pytest.CaptureFixture[str]) -> None:
    rc_txt = cli_main(["check-expr", "x > 0", "x >= 0"])
    assert rc_txt == 0
    out_txt = capsys.readouterr().out
    assert "Semantic Verdict : DIFFERENT" in out_txt
    assert "Verified Witness : x=0" in out_txt

    rc_json = cli_main(["check-expr", "x + 1", "1 + x", "--json"])
    assert rc_json == 0
    data = json.loads(capsys.readouterr().out)
    assert data["status"] == "EQUIVALENT"


def test_record_history_compare_and_mine_domains_cli(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text(
        "import sys\ndef inc(x: int) -> int:\n    return x + 1\nprint(inc(int(sys.argv[1])))\n",
        encoding="utf-8",
    )

    assert cli_main(["record", str(proj), "--entry", "app.py", "--", "4"]) == 0
    assert "Recorded run-0001" in capsys.readouterr().out

    assert cli_main(["record", str(proj), "--entry", "app.py", "--", "7"]) == 0
    assert "Recorded run-0002" in capsys.readouterr().out

    assert cli_main(["history", str(proj)]) == 0
    hist_out = capsys.readouterr().out
    assert "run-0001" in hist_out and "run-0002" in hist_out

    assert cli_main(["compare", str(proj), "--json"]) == 0
    cmp_data = json.loads(capsys.readouterr().out)
    assert "sections" in cmp_data

    assert cli_main(["mine-domains", str(proj), "--json"]) == 0
    mined = json.loads(capsys.readouterr().out)
    assert isinstance(mined, dict)


def test_impact_flakiness_deps_and_drift_cli(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
    (repo / "tests").mkdir()
    (repo / "mod.py").write_text("def f(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
    (repo / "tests" / "test_mod.py").write_text(
        "from mod import f\ndef test_f():\n    assert f(1) == 2\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    assert cli_main(["impact", str(repo), "--json"]) == 0
    assert "symbol_scores" in json.loads(capsys.readouterr().out)

    assert cli_main(["flakiness", str(repo), "--static-only", "--json"]) == 0
    assert "static_hints" in json.loads(capsys.readouterr().out)

    assert cli_main(["deps", str(repo), "--json"]) == 0
    assert "dependencies" in json.loads(capsys.readouterr().out)
