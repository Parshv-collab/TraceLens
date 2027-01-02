"""Untouched 14-case external OSS benchmark dataset (python-tabulate, tomli, sqlparse)."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from benchmarks.stage6b.dataset import ensure_oss_repo
from benchmarks.stage6b.models import DatasetSplit, GroundTruthLabel, Stage6BCase

STAGE6D_CACHE_ROOT = Path("/tmp/stage6d_oss")


def _rev_parse(repo_dir: Path, rev: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo_dir), "rev-parse", rev], text=True).strip()


_RAW_SPECS: tuple[dict[str, Any], ...] = (
    # ---- 8 Confirmed External OSS Bug Fixes ----
    {
        "case_id": "D6-01",
        "repo_name": "python-tabulate",
        "repo_url": "https://github.com/astanin/python-tabulate.git",
        "fix_ref": "8c820afd1a",
        "title": "python-tabulate: OverflowError with huge integers in float detection",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent raises OverflowError: int too large to convert to float on [[10**400], [1.5]].",
        "target_file": "tabulate/__init__.py",
        "target_func": "_isconvertible",
        "module_name": "tabulate",
        "test_file": "test/test_regression.py",
        "is_method": False,
        "reproducer_code": "import tabulate; out = tabulate.tabulate([[10**400], [1.5]]); assert out",
    },
    {
        "case_id": "D6-02",
        "repo_name": "python-tabulate",
        "repo_url": "https://github.com/astanin/python-tabulate.git",
        "fix_ref": "be8816a940",
        "title": "python-tabulate: TypeError with bytes cells and intfmt",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent raises TypeError: unsupported format string passed to bytes.__format__.",
        "target_file": "tabulate/__init__.py",
        "target_func": "_format",
        "module_name": "tabulate",
        "test_file": "test/test_regression.py",
        "is_method": False,
        "reproducer_code": "import tabulate; out = tabulate.tabulate([[b'123']], intfmt=','); assert '123' in out",
    },
    {
        "case_id": "D6-03",
        "repo_name": "tomli",
        "repo_url": "https://github.com/hukkin/tomli.git",
        "fix_ref": "4e245a4bbb",
        "title": "tomli: loads() raises TypeError instead of AttributeError on non-str",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent crashes with AttributeError: 'NoneType' object has no attribute 'replace'.",
        "target_file": "src/tomli/_parser.py",
        "target_func": "loads",
        "module_name": "tomli._parser",
        "test_file": "tests/test_error.py",
        "is_method": False,
        "reproducer_code": (
            "import sys; sys.path.insert(0, 'src'); import tomli\n"
            "try:\n    tomli.loads(None)\n    raise AssertionError('expected TypeError')\n"
            "except TypeError as e:\n    assert 'Expected str' in str(e)\n"
        ),
    },
    {
        "case_id": "D6-04",
        "repo_name": "python-tabulate",
        "repo_url": "https://github.com/astanin/python-tabulate.git",
        "fix_ref": "6c879aff17",
        "title": "python-tabulate: escape pipes in Jira and AsciiDoc tables",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent renders unescaped '|' in Jira cells, breaking table columns.",
        "target_file": "tabulate/__init__.py",
        "target_func": "tabulate",
        "module_name": "tabulate",
        "test_file": "test/test_output.py",
        "is_method": False,
        "reproducer_code": "import tabulate; out = tabulate.tabulate([['a|b']], headers=['h'], tablefmt='jira'); assert '\\\\|' in out or '&#124;' in out",
    },
    {
        "case_id": "D6-05",
        "repo_name": "sqlparse",
        "repo_url": "https://github.com/andialbrecht/sqlparse.git",
        "fix_ref": "73c8ba3ae8",
        "title": "sqlparse: strip_comments removes all comments when input has only comments",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent leaves trailing comment '-- c2' instead of stripping all comments.",
        "target_file": "sqlparse/filters/others.py",
        "target_func": "StripCommentsFilter._process",
        "module_name": "sqlparse.filters.others",
        "test_file": "tests/test_format.py",
        "is_method": True,
        "reproducer_code": "import sqlparse; out = sqlparse.format('-- c1\\n-- c2', strip_comments=True); assert out.strip() == ''",
    },
    {
        "case_id": "D6-06",
        "repo_name": "sqlparse",
        "repo_url": "https://github.com/andialbrecht/sqlparse.git",
        "fix_ref": "5ca50a2ee9",
        "title": "sqlparse: fix splitting of BEGIN TRANSACTION statements",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent merges 'BEGIN TRANSACTION; SELECT 1; COMMIT;' into one statement.",
        "target_file": "sqlparse/engine/statement_splitter.py",
        "target_func": "StatementSplitter.process",
        "module_name": "sqlparse.engine.statement_splitter",
        "test_file": "tests/test_split.py",
        "is_method": True,
        "reproducer_code": "import sqlparse; stmts = sqlparse.split('BEGIN TRANSACTION; SELECT 1; COMMIT;'); assert len(stmts) == 3",
    },
    {
        "case_id": "D6-07",
        "repo_name": "sqlparse",
        "repo_url": "https://github.com/andialbrecht/sqlparse.git",
        "fix_ref": "bb3c50a52d",
        "title": "sqlparse: escape dollar signs in PHP output format (CVE-2026-112307)",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent fails to escape '$x' in PHP string output.",
        "target_file": "sqlparse/filters/output.py",
        "target_func": "OutputPHPFilter._process",
        "module_name": "sqlparse.filters.output",
        "test_file": "tests/test_format.py",
        "is_method": True,
        "reproducer_code": "import sqlparse; out = sqlparse.format('SELECT \"$x\"', output_format='php'); assert '\\\\$x' in out",
    },
    {
        "case_id": "D6-08",
        "repo_name": "sqlparse",
        "repo_url": "https://github.com/andialbrecht/sqlparse.git",
        "fix_ref": "f66d12c245",
        "title": "sqlparse: NameAliasMixin.get_real_name handles >2 dotted parts",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent returns 'b' instead of 'c' for 'a.b.c'.",
        "target_file": "sqlparse/sql.py",
        "target_func": "NameAliasMixin.get_real_name",
        "module_name": "sqlparse.sql",
        "test_file": "tests/test_parse.py",
        "is_method": True,
        "reproducer_code": "import sqlparse; i = sqlparse.parse('a.b.c')[0].tokens[0]; assert i.get_real_name() == 'c'",
    },
    # ---- 6 Confirmed Equivalent / Docstring / Typing / Refactor Commits ----
    {
        "case_id": "D6-09",
        "repo_name": "tomli",
        "repo_url": "https://github.com/hukkin/tomli.git",
        "fix_ref": "59ed9efb3d",
        "title": "tomli: add comment about implicit lru_cache bound",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Comment-only update in src/tomli/_re.py.",
        "target_file": "src/tomli/_re.py",
        "target_func": "match_to_datetime",
        "module_name": "tomli._re",
        "test_file": "tests/test_misc.py",
        "is_method": False,
        "reproducer_code": "import sys; sys.path.insert(0, 'src'); import tomli; assert tomli.loads('a = 1') == {'a': 1}",
    },
    {
        "case_id": "D6-10",
        "repo_name": "tomli",
        "repo_url": "https://github.com/hukkin/tomli.git",
        "fix_ref": "5646e6923d",
        "title": "tomli: type annotate as IO[bytes] instead of BinaryIO",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Static type annotation update in src/tomli/_parser.py.",
        "target_file": "src/tomli/_parser.py",
        "target_func": "load",
        "module_name": "tomli._parser",
        "test_file": "tests/test_misc.py",
        "is_method": False,
        "reproducer_code": "import sys, io; sys.path.insert(0, 'src'); import tomli; assert tomli.load(io.BytesIO(b'a = 2')) == {'a': 2}",
    },
    {
        "case_id": "D6-11",
        "repo_name": "python-tabulate",
        "repo_url": "https://github.com/astanin/python-tabulate.git",
        "fix_ref": "2a067f951f",
        "title": "python-tabulate: simplify bytes decode in colored-number path",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Equivalent decode simplification in _format().",
        "target_file": "tabulate/__init__.py",
        "target_func": "_format",
        "module_name": "tabulate",
        "test_file": "test/test_api.py",
        "is_method": False,
        "reproducer_code": "import tabulate; assert '1' in tabulate.tabulate([[1, 2]])",
    },
    {
        "case_id": "D6-12",
        "repo_name": "sqlparse",
        "repo_url": "https://github.com/andialbrecht/sqlparse.git",
        "fix_ref": "96a67e2869",
        "title": "sqlparse: code cleanup in statement_splitter",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Cleanup refactor preserving statement splitting behaviour.",
        "target_file": "sqlparse/engine/statement_splitter.py",
        "target_func": "StatementSplitter._change_splitlevel",
        "module_name": "sqlparse.engine.statement_splitter",
        "test_file": "tests/test_split.py",
        "is_method": True,
        "reproducer_code": "import sqlparse; assert len(sqlparse.split('SELECT 1; SELECT 2;')) == 2",
    },
    {
        "case_id": "D6-13",
        "repo_name": "sqlparse",
        "repo_url": "https://github.com/andialbrecht/sqlparse.git",
        "fix_ref": "ec28d0e684",
        "title": "sqlparse: refactor StatementSplitter split level logic",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Decomposed split level refactor preserving output.",
        "target_file": "sqlparse/engine/statement_splitter.py",
        "target_func": "StatementSplitter.process",
        "module_name": "sqlparse.engine.statement_splitter",
        "test_file": "tests/test_split.py",
        "is_method": True,
        "reproducer_code": "import sqlparse; assert len(sqlparse.split('SELECT 1; SELECT 2;')) == 2",
    },
    {
        "case_id": "D6-14",
        "repo_name": "tomli",
        "repo_url": "https://github.com/hukkin/tomli.git",
        "fix_ref": "eb93c1225a",
        "title": "tomli: improve tomllib compatibility and sync docs",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Docs/comment compatibility sync preserving behaviour.",
        "target_file": "src/tomli/_parser.py",
        "target_func": "loads",
        "module_name": "tomli._parser",
        "test_file": "tests/test_misc.py",
        "is_method": False,
        "reproducer_code": "import sys; sys.path.insert(0, 'src'); import tomli; assert tomli.loads('x = [1, 2]') == {'x': [1, 2]}",
    },
)


def build_stage6d_dataset(*, cache_root: Path = STAGE6D_CACHE_ROOT) -> list[Stage6BCase]:
    """Build all 14 untouched external OSS cases with resolved full parent/fix SHAs."""
    cases: list[Stage6BCase] = []
    for spec in _RAW_SPECS:
        repo_dir = ensure_oss_repo(spec["repo_name"], spec["repo_url"], cache_root=cache_root)
        fix_sha = _rev_parse(repo_dir, spec["fix_ref"])
        parent_sha = _rev_parse(repo_dir, f"{fix_sha}^")
        cases.append(
            Stage6BCase(
                case_id=spec["case_id"],
                repo_name=spec["repo_name"],
                repo_url=spec["repo_url"],
                fix_sha=fix_sha,
                parent_sha=parent_sha,
                split=DatasetSplit.HELD_OUT,
                title=spec["title"],
                ground_truth=spec["ground_truth"],
                ground_truth_evidence=spec["ground_truth_evidence"],
                target_file=spec["target_file"],
                target_func=spec["target_func"],
                module_name=spec["module_name"],
                test_file=spec.get("test_file"),
                is_method=bool(spec.get("is_method", False)),
                reproducer_code=spec["reproducer_code"],
                tags=("stage6d", "untouched", spec["repo_name"]),
            )
        )
    return cases


def verify_stage6d_ground_truth(cases: list[Stage6BCase], *, cache_root: Path = STAGE6D_CACHE_ROOT) -> dict[str, Any]:
    """Independently verify parent vs fix reproducers for all 14 Stage 6D cases."""
    py = sys.executable
    entries: list[dict[str, Any]] = []
    all_ok = True
    for c in cases:
        repo_dir = cache_root / c.repo_name
        outcomes: dict[str, dict[str, Any]] = {}
        for label, rev in (("parent", c.parent_sha), ("fix", c.fix_sha)):
            with tempfile.TemporaryDirectory(prefix=f"s6d_gt_{c.case_id}_{label}_") as td:
                subprocess.run(["git", "-C", str(repo_dir), "worktree", "add", "--detach", td, rev], check=True, capture_output=True)
                try:
                    proc = subprocess.run([py, "-c", c.reproducer_code], cwd=td, capture_output=True, text=True, timeout=20)
                    outcomes[label] = {"exit_code": proc.returncode}
                finally:
                    subprocess.run(["git", "-C", str(repo_dir), "worktree", "remove", "--force", td], check=True, capture_output=True)
        verified = (
            outcomes["parent"]["exit_code"] != 0 and outcomes["fix"]["exit_code"] == 0
            if c.is_positive_regression()
            else outcomes["parent"]["exit_code"] == 0 and outcomes["fix"]["exit_code"] == 0
        )
        if not verified:
            all_ok = False
        entries.append({"case_id": c.case_id, "verified": verified, "parent": outcomes["parent"], "fix": outcomes["fix"]})
    return {"all_verified": all_ok, "total": len(entries), "cases": entries}
