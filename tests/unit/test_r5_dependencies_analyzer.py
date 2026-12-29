"""Characterization tests for Milestone R5: Dependency Analyzer (`tracelens.dependencies.analyzer`)."""

from __future__ import annotations

import pathlib
import subprocess

import pytest

from tracelens.dependencies.analyzer import (
    _analyze_spec,
    _is_git_repo,
    analyze_dependencies,
    normalize_package_name,
)


def _git(cwd: pathlib.Path, *args: str) -> str:
    res = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True)
    return res.stdout.strip()


def test_poetry_optional_deps_and_unused_missing_detection(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "poetry_proj"
    proj.mkdir()
    (proj / "pyproject.toml").write_text(
        "[project]\n"
        "name = 'my_app'\n"
        "dependencies = ['unused-runtime-pkg>=1.0']\n"
        "[project.optional-dependencies]\n"
        "dev = ['pytest>=7.0']\n"
        "[tool.poetry]\n"
        "name = 'my-app'\n"
        "[tool.poetry.dependencies]\n"
        "python = '^3.10'\n"
        "packaging = '^21.0'\n"
        "rich = {version = '>=13.0', optional = true}\n",
        encoding="utf-8",
    )
    (proj / "requirements-dev.txt").write_text("mypy>=1.0\n", encoding="utf-8")
    (proj / "app.py").write_text(
        "import packaging\n"
        "import requests\n"
        "import my_app\n",
        encoding="utf-8",
    )

    rep = analyze_dependencies(str(proj))
    assert "unused:unused-runtime-pkg" in rep.unused_or_missing
    assert "missing:requests" in rep.unused_or_missing
    # Optional/dev deps (pytest, rich, mypy) should NOT be flagged as unused_dep
    assert "unused:pytest" not in rep.unused_or_missing
    assert "unused:rich" not in rep.unused_or_missing
    assert "unused:mypy" not in rep.unused_or_missing
    # Self-package import should not be flagged missing
    assert "missing:my_app" not in rep.unused_or_missing


def test_malformed_manifests_and_dynamic_setup_py_degrade_gracefully(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "malformed"
    proj.mkdir()
    (proj / "pyproject.toml").write_text("not = [valid toml", encoding="utf-8")
    (proj / "setup.cfg").write_text("[broken_ini", encoding="utf-8")
    (proj / "setup.py").write_text(
        "from setuptools import setup\n"
        "reqs = open('requirements.txt').read().splitlines()\n"
        "setup(name='dyn', install_requires=reqs)\n",
        encoding="utf-8",
    )
    (proj / "requirements.txt").write_text(
        "-e git+https://example.com/repo.git#egg=custom_pkg\n"
        "wheelpkg @ https://example.com/pkg.whl\n",
        encoding="utf-8",
    )
    (proj / "broken.py").write_text("def bad(:\n", encoding="utf-8")

    rep = analyze_dependencies(str(proj))
    assert any("Failed to parse pyproject.toml" in lim for lim in rep.limitations)
    assert any("Failed to parse setup.cfg" in lim for lim in rep.limitations)
    assert any("not a static literal list" in lim for lim in rep.limitations)
    assert any("SyntaxError in broken.py" in lim for lim in rep.limitations)
    dep_names = {d.name for d in rep.dependencies}
    assert {"custom_pkg", "wheelpkg"}.issubset(dep_names)


def test_deprecated_api_ast_detection_variants(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "dep_apis"
    proj.mkdir()
    (proj / "requirements.txt").write_text("pyyaml>=6.0\n", encoding="utf-8")
    (proj / "legacy.py").write_text(
        "import imp\n"
        "import cgi\n"
        "import pkg_resources\n"
        "import asyncio\n"
        "import yaml\n"
        "from asyncio import coroutine\n\n"
        "@coroutine\n"
        "def old_coro():\n"
        "    yield 1\n\n"
        "def load_unsafe(s):\n"
        "    return yaml.load(s)\n\n"
        "def load_safe(s):\n"
        "    return yaml.load(s, Loader=yaml.SafeLoader)\n",
        encoding="utf-8",
    )

    rep = analyze_dependencies(str(proj))
    apis = {(f.package, f.risk_kind) for f in rep.findings}
    assert ("imp", "deprecated_api") in apis
    assert ("cgi", "deprecated_api") in apis
    assert ("pkg_resources", "deprecated_api") in apis
    assert ("asyncio", "deprecated_api") in apis
    assert ("pyyaml", "deprecated_api") in apis


def test_version_spec_analysis_and_git_minor_bump_diff(tmp_path: pathlib.Path) -> None:
    assert normalize_package_name("Py_YAML.Extra") == "py-yaml-extra"
    assert _analyze_spec("").is_unpinned is True
    assert _analyze_spec("~=1.4.2").upper == (1, 5, 0)
    assert _analyze_spec("^0.2.3").upper == (0, 3, 0)
    assert _analyze_spec("~1.2.3").upper == (1, 3, 0)
    assert _analyze_spec("==2.*").upper == (3, 0, 0)

    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "Tester")
    (repo / "requirements.txt").write_text("packaging>=21.0,<22.0\n", encoding="utf-8")
    (repo / "app.py").write_text("import packaging\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c1")
    c1 = _git(repo, "rev-parse", "HEAD")

    (repo / "requirements.txt").write_text("packaging>=21.3,<22.0\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c2")
    c2 = _git(repo, "rev-parse", "HEAD")

    rep = analyze_dependencies(str(repo), base_rev=c1, head_rev=c2)
    assert _is_git_repo(str(repo)) is True
    assert any(f.package == "packaging" and f.risk_kind == "minor_bump" for f in rep.findings)

    missing_rev = analyze_dependencies(str(repo), base_rev="nonexistent_ref_xyz")
    assert any("unavailable" in lim for lim in missing_rev.limitations)

    with pytest.raises(FileNotFoundError):
        analyze_dependencies(str(tmp_path / "does_not_exist"))
