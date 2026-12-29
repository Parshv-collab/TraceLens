"""Characterization tests for duplicated Git and symlink/path helpers (Milestone R1)."""

from __future__ import annotations

import os
import pathlib
import subprocess

import pytest

from tracelens.capsule.capsule import _validate_output_path as capsule_validate_path
from tracelens.dependencies.analyzer import _is_git_repo as deps_is_git_repo
from tracelens.intent.loader import _validate_contract_path as intent_validate_path
from tracelens.investigate import _is_git_repo as inv_is_git_repo
from tracelens.investigate import _resolve_output_path as inv_resolve_output_path


def test_is_git_repo_characterization(tmp_path: pathlib.Path) -> None:
    """Verify _is_git_repo behavior on initialized repo, non-repo, and missing directory."""
    non_repo = tmp_path / "plain_dir"
    non_repo.mkdir()
    missing = tmp_path / "does_not_exist"

    assert inv_is_git_repo(str(non_repo)) is False
    assert deps_is_git_repo(str(non_repo)) is False
    assert inv_is_git_repo(str(missing)) is False
    assert deps_is_git_repo(str(missing)) is False

    repo = tmp_path / "git_repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
    assert inv_is_git_repo(str(repo)) is True
    assert deps_is_git_repo(str(repo)) is True


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "bad\x00path.json",
        "bad\npath.json",
        "bad\x1fpath.json",
    ],
)
def test_path_validators_reject_empty_and_control_chars(bad_path: str) -> None:
    """All three path validators must reject empty strings, NUL, and control chars."""
    with pytest.raises(ValueError):
        inv_resolve_output_path(bad_path)
    with pytest.raises(ValueError):
        intent_validate_path(bad_path)
    with pytest.raises(ValueError):
        capsule_validate_path(bad_path)


def test_path_validators_accept_normal_and_internal_symlink(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Normal relative/absolute paths and internal symlinks resolve cleanly."""
    work = tmp_path / "work"
    sub = work / "sub"
    sub.mkdir(parents=True)
    target = sub / "data.json"
    target.write_text("{}", encoding="utf-8")
    internal_link = work / "link_sub"
    internal_link.symlink_to(sub)

    monkeypatch.chdir(work)

    # Relative normal path
    assert os.path.isabs(inv_resolve_output_path("sub/data.json"))
    assert intent_validate_path("sub/data.json") == pathlib.Path("sub/data.json")
    assert capsule_validate_path("sub/data.json").is_absolute()

    # Absolute path through internal symlink
    abs_internal = str(internal_link / "data.json")
    assert inv_resolve_output_path(abs_internal) == os.path.realpath(str(target))
    assert intent_validate_path(abs_internal) == pathlib.Path(abs_internal)
    assert capsule_validate_path(abs_internal) == pathlib.Path(os.path.abspath(abs_internal))


def test_path_validators_reject_escaping_symlinks(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Symlinks escaping parent directory (direct or via ..) must raise ValueError."""
    outside = tmp_path / "outside"
    outside.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    escape_link = work / "escape"
    escape_link.symlink_to(outside)

    monkeypatch.chdir(work)

    direct_escape = str(escape_link / "out.json")
    with pytest.raises(ValueError, match="symlink"):
        inv_resolve_output_path(direct_escape)
    with pytest.raises(ValueError, match="symlink"):
        intent_validate_path(direct_escape)
    with pytest.raises(ValueError, match="symlink"):
        capsule_validate_path(direct_escape)

    # Relative escaping symlink
    with pytest.raises(ValueError):
        inv_resolve_output_path("escape/out.json")
    with pytest.raises(ValueError, match="symlink"):
        intent_validate_path("escape/out.json")
    with pytest.raises(ValueError, match="symlink"):
        capsule_validate_path("escape/out.json")
