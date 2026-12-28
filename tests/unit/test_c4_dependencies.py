"""Black-box unit and security tests for C4 Dependency Behaviour Intelligence."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess

import pytest

from tracelens.contracts import SCHEMA_VERSION, DependencyReport, DependencyRiskFinding, DependencySpec
from tracelens.dependencies import analyze_dependencies


def _init_git_repo(path: pathlib.Path) -> None:
    subprocess.run(["git", "-C", str(path), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Tester"], check=True, capture_output=True)


def _git_commit(path: pathlib.Path, msg: str) -> str:
    subprocess.run(["git", "-C", str(path), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "commit", "-m", msg], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def test_c4_manifest_parsing_pep503_aliases_setup_ast_only_and_deprecated_apis(tmp_path):
    proj = tmp_path / "dep_proj"
    proj.mkdir()
    sentinel = tmp_path / "setup_executed.txt"

    # pyproject.toml + requirements.txt with extras, markers, comments, continuations, -r include
    (proj / "pyproject.toml").write_text(
        "[project]\n"
        "name = 'demo'\n"
        "version = '0.1.0'\n"
        "dependencies = [\n"
        "  'z3-solver>=4.0',\n"
        "  'pytest>=7.0; python_version >= \"3.10\"',\n"
        "]\n",
        encoding="utf-8",
    )
    (proj / "extra_reqs.txt").write_text("fpdf2[test]>=2.0 # inline comment\n", encoding="utf-8")
    (proj / "requirements.txt").write_text(
        "# full-line comment\n"
        "-r extra_reqs.txt\n"
        "packaging>=20.0 ; \\\n"
        "  python_version >= '3.8'\n",
        encoding="utf-8",
    )
    (proj / "setup.cfg").write_text(
        "[options]\n"
        "install_requires =\n"
        "    hypothesis>=6.0\n",
        encoding="utf-8",
    )
    # setup.py with side effect that must NEVER execute (AST literal extraction only)
    (proj / "setup.py").write_text(
        "import pathlib\n"
        f"pathlib.Path({str(sentinel)!r}).write_text('EXEC')\n"
        "from setuptools import setup\n"
        "setup(name='demo', install_requires=['packaging>=20.0'])\n",
        encoding="utf-8",
    )

    # Project Python code importing aliased packages (z3 -> z3-solver, fpdf -> fpdf2) + deprecated APIs
    (proj / "app.py").write_text(
        "import collections\n"
        "import distutils\n"
        "import fpdf\n"
        "import z3\n"
        "from packaging.version import Version\n\n"
        "def make_pdf():\n"
        "    return fpdf.FPDF()\n\n"
        "def check_solver():\n"
        "    return z3.Int('x')\n\n"
        "def legacy_abc(obj):\n"
        "    return isinstance(obj, collections.Mapping)\n",
        encoding="utf-8",
    )

    rep = analyze_dependencies(str(proj))
    assert isinstance(rep, DependencyReport)
    assert rep.schema_version == SCHEMA_VERSION
    assert rep.offline_mode is True
    assert not sentinel.exists()

    dep_names = {d.name.lower().replace("_", "-") for d in rep.dependencies}
    assert {"z3-solver", "pytest", "fpdf2", "packaging", "hypothesis"}.issubset(dep_names)
    assert all(isinstance(d, DependencySpec) for d in rep.dependencies)

    # PEP 503 / import-vs-dist mapping: z3-solver (import z3) and fpdf2 (import fpdf) are installed & used
    z3_spec = next(d for d in rep.dependencies if d.name.lower().replace("_", "-") == "z3-solver")
    assert z3_spec.installed_version is not None
    assert not any("z3" in u.lower() for u in rep.unused_or_missing)
    assert not any("fpdf" in u.lower() for u in rep.unused_or_missing)

    # Deprecated API findings detected via AST
    assert any(
        isinstance(f, DependencyRiskFinding) and "deprecated" in f.risk_kind.lower()
        for f in rep.findings
    )

    # JSON round-trip
    d = rep.to_dict()
    assert json.loads(json.dumps(d)) == d


def test_c4_requirements_include_containment_and_cycle_safety(tmp_path):
    outside = tmp_path / "outside_reqs.txt"
    outside.write_text("evil-secret-pkg==1.0.0\n", encoding="utf-8")

    proj = tmp_path / "req_sec"
    proj.mkdir()
    (proj / "req_a.txt").write_text("-r req_b.txt\npackaging>=20.0\n", encoding="utf-8")
    (proj / "req_b.txt").write_text("-r req_a.txt\npytest>=7.0\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("-r req_a.txt\n-r ../outside_reqs.txt\n", encoding="utf-8")
    (proj / "main.py").write_text("import packaging\n", encoding="utf-8")

    # Must terminate without infinite recursion on cycle and must NEVER load outside_reqs.txt
    try:
        rep = analyze_dependencies(str(proj))
        dep_names = {d.name.lower() for d in rep.dependencies}
        assert "evil-secret-pkg" not in dep_names
        assert {"packaging", "pytest"}.issubset(dep_names)
    except ValueError:
        # Strict containment rejection on -r ../outside_reqs.txt is also acceptable
        pass


def test_c4_git_revision_diff_major_bump_removed_and_nongit_fallback(tmp_path):
    repo = tmp_path / "dep_git"
    repo.mkdir()
    _init_git_repo(repo)

    (repo / "requirements.txt").write_text(
        "packaging>=20.0,<21.0\n"
        "z3-solver>=4.0,<5.0\n"
        "fpdf2==2.7.0\n",
        encoding="utf-8",
    )
    (repo / "service.py").write_text(
        "import fpdf\n"
        "import z3\n"
        "from packaging.version import Version\n\n"
        "def parse_ver(s):\n"
        "    return Version(s)\n\n"
        "def build_doc():\n"
        "    return fpdf.FPDF()\n",
        encoding="utf-8",
    )
    c1 = _git_commit(repo, "v1 deps")

    (repo / "requirements.txt").write_text(
        "packaging>=21.0,<22.0\n"  # major bump
        "z3-solver\n"  # spec widened / unpinned
        "hypothesis>=6.0\n",  # added; fpdf2 removed while still imported!
        encoding="utf-8",
    )
    c2 = _git_commit(repo, "v2 deps changed")

    rep = analyze_dependencies(str(repo), base_rev=c1, head_rev=c2, src=".")
    risk_kinds = {(f.package.lower().replace("_", "-"), f.risk_kind) for f in rep.findings}

    assert ("packaging", "major_bump") in risk_kinds
    assert ("hypothesis", "added_dep") in risk_kinds
    assert ("fpdf2", "removed_dep_still_imported") in risk_kinds
    assert any(
        f.package.lower().replace("_", "-") == "z3-solver" and f.risk_kind in ("spec_widened", "unpinned")
        for f in rep.findings
    )

    # Impacted files/symbols cross-referenced from project graph
    pkg_finding = next(f for f in rep.findings if f.package.lower().replace("_", "-") == "packaging")
    assert "service.py" in pkg_finding.impacted_files

    # Non-git directory with base_rev must fall back cleanly with limitation instead of crashing
    nongit = tmp_path / "nongit_deps"
    nongit.mkdir()
    (nongit / "requirements.txt").write_text("packaging>=20.0\n", encoding="utf-8")
    (nongit / "a.py").write_text("import packaging\n", encoding="utf-8")
    ng_rep = analyze_dependencies(str(nongit), base_rev="HEAD~1", head_rev="HEAD")
    assert isinstance(ng_rep, DependencyReport)
    assert ng_rep.limitations
