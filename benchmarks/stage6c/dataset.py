"""Fresh held-out external OSS + differential construct dataset for Stage 6C."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from benchmarks.stage6b.dataset import ensure_oss_repo
from benchmarks.stage6b.models import DatasetSplit, GroundTruthLabel, Stage6BCase

STAGE6C_CACHE_ROOT = Path(os.environ.get("TRACELENS_STAGE6C_CACHE_ROOT", "/tmp/stage6c_oss"))


def _rev_parse(repo_dir: Path, rev: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo_dir), "rev-parse", rev], text=True).strip()


def _diff_manifest_hash(
    old_files: dict[str, str], new_files: dict[str, str], test_files: dict[str, str]
) -> str:
    h = hashlib.sha256()
    for label, files in (("old", old_files), ("new", new_files), ("test", test_files)):
        for rel in sorted(files):
            h.update(label.encode())
            h.update(b"\0")
            h.update(rel.encode())
            h.update(b"\0")
            h.update(files[rel].encode())
            h.update(b"\0")
    return h.hexdigest()


def _materialize_diff_repo(
    cache_root: Path, repo_name: str, old_files: dict[str, str], new_files: dict[str, str], test_files: dict[str, str],
) -> tuple[Path, str, str]:
    repo_dir = cache_root / repo_name
    marker = repo_dir / ".tracelens_diff_manifest"
    expected = _diff_manifest_hash(old_files, new_files, test_files)
    if (repo_dir / ".git").is_dir() and marker.is_file() and marker.read_text(encoding="utf-8").strip() == expected:
        try:
            old_sha = _rev_parse(repo_dir, "HEAD~1")
            new_sha = _rev_parse(repo_dir, "HEAD")
            old_subject = subprocess.check_output(
                ["git", "-C", str(repo_dir), "log", "-1", "--format=%s", old_sha], text=True
            ).strip()
            new_subject = subprocess.check_output(
                ["git", "-C", str(repo_dir), "log", "-1", "--format=%s", new_sha], text=True
            ).strip()
            if old_sha != new_sha and old_subject == "v1: baseline" and new_subject.startswith("v2: candidate change"):
                return repo_dir, old_sha, new_sha
        except subprocess.CalledProcessError:
            pass
    # Missing, stale or tampered synthetic cache: rebuild from the pinned sources.
    if repo_dir.exists():
        shutil.rmtree(repo_dir)
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(repo_dir), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "bench@tracelens.local"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Stage6C"], check=True, capture_output=True)
    for rel, content in {**old_files, **test_files}.items():
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "v1: baseline"], check=True, capture_output=True)
    for rel, content in new_files.items():
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True, capture_output=True)
    marker.write_text(expected + "\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "--allow-empty", "-m", "v2: candidate change"], check=True, capture_output=True)
    return repo_dir, _rev_parse(repo_dir, "HEAD~1"), _rev_parse(repo_dir, "HEAD")


_OSS_SPECS: tuple[dict[str, Any], ...] = (
    {
        "case_id": "C6-01",
        "repo_name": "packaging",
        "repo_url": "https://github.com/pypa/packaging.git",
        "fix_ref": "3350c96791",
        "title": "packaging: mac_platforms skips macOS 16-25 tags",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent yields macosx_16_0_arm64 tags instead of skipping 16-25.",
        "target_file": "src/packaging/tags.py",
        "target_func": "mac_platforms",
        "module_name": "packaging.tags",
        "test_file": "tests/test_tags.py",
        "is_method": False,
        "reproducer_code": "import sys; sys.path.insert(0, 'src'); from packaging.tags import mac_platforms; tags = list(mac_platforms((16, 0), 'arm64')); assert all(not t.startswith('macosx_16_') for t in tags)",
    },
    {
        "case_id": "C6-03",
        "repo_name": "packaging",
        "repo_url": "https://github.com/pypa/packaging.git",
        "fix_ref": "7cadc83c9a",
        "title": "packaging: reject requirement identifiers ending in underscore",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent accepts invalid requirement 'foo_' instead of raising InvalidRequirement.",
        "target_file": "src/packaging/_tokenizer.py",
        "target_func": "consume",
        "module_name": "packaging._tokenizer",
        "test_file": "tests/test_requirements.py",
        "is_method": True,
        "reproducer_code": "import sys; sys.path.insert(0, 'src'); from packaging.requirements import Requirement, InvalidRequirement\ntry:\n    Requirement('foo_')\n    raise AssertionError('expected InvalidRequirement')\nexcept InvalidRequirement:\n    pass",
    },
    {
        "case_id": "C6-05",
        "repo_name": "more-itertools",
        "repo_url": "https://github.com/more-itertools/more-itertools.git",
        "fix_ref": "af341af7fd",
        "title": "more-itertools: replace() leaking padding on empty iterable",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent yields padding [99] on empty iterable instead of [].",
        "target_file": "more_itertools/more.py",
        "target_func": "replace",
        "module_name": "more_itertools.more",
        "test_file": "tests/test_more.py",
        "is_method": False,
        "reproducer_code": "import more_itertools as mit; res = list(mit.replace([], lambda x: True, [99], window_size=2)); assert res == [], f'got {res}'",
    },
    {
        "case_id": "C6-06",
        "repo_name": "packaging",
        "repo_url": "https://github.com/pypa/packaging.git",
        "fix_ref": "452aeb73d1",
        "title": "packaging: SpecifierSet.__eq__ returns NotImplemented for invalid str",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Parent raises InvalidSpecifier instead of returning NotImplemented.",
        "target_file": "src/packaging/specifiers.py",
        "target_func": "__eq__",
        "module_name": "packaging.specifiers",
        "test_file": "tests/test_specifiers.py",
        "is_method": True,
        "reproducer_code": "import sys; sys.path.insert(0, 'src'); from packaging.specifiers import SpecifierSet; assert SpecifierSet('>=1.0').__eq__('not a spec') is NotImplemented",
    },
    {
        "case_id": "C6-07",
        "repo_name": "packaging",
        "repo_url": "https://github.com/pypa/packaging.git",
        "fix_ref": "7ca67dc89c",
        "title": "packaging: make _Validator covariant (typing refactor)",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "TypeVar covariance annotation change only.",
        "target_file": "src/packaging/metadata.py",
        "target_func": "_Validator",
        "module_name": "packaging.metadata",
        "test_file": "tests/test_metadata.py",
        "is_method": False,
        "reproducer_code": "import sys; sys.path.insert(0, 'src'); from packaging.metadata import Metadata; m = Metadata.from_email('Metadata-Version: 2.1\\nName: demo\\nVersion: 1.0\\n'); assert m.name == 'demo'",
    },
    {
        "case_id": "C6-08",
        "repo_name": "packaging",
        "repo_url": "https://github.com/pypa/packaging.git",
        "fix_ref": "e159f64b08",
        "title": "packaging: markers docstring update",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Docstring-only update.",
        "target_file": "src/packaging/markers.py",
        "target_func": "Marker",
        "module_name": "packaging.markers",
        "test_file": "tests/test_markers.py",
        "is_method": False,
        "reproducer_code": "import sys; sys.path.insert(0, 'src'); from packaging.markers import Marker; assert Marker('os_name == \"posix\"').evaluate({'os_name': 'posix'})",
    },
    {
        "case_id": "C6-09",
        "repo_name": "more-itertools",
        "repo_url": "https://github.com/more-itertools/more-itertools.git",
        "fix_ref": "1f1ae93568",
        "title": "more-itertools: stagger docstring update",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Docstring-only update.",
        "target_file": "more_itertools/more.py",
        "target_func": "stagger",
        "module_name": "more_itertools.more",
        "test_file": "tests/test_more.py",
        "is_method": False,
        "reproducer_code": "import more_itertools as mit; assert len(list(mit.stagger([1, 2, 3]))) == 2",
    },
    {
        "case_id": "C6-10",
        "repo_name": "more-itertools",
        "repo_url": "https://github.com/more-itertools/more-itertools.git",
        "fix_ref": "9971bedb2d",
        "title": "more-itertools: set_partitions docstring update",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Docstring-only update.",
        "target_file": "more_itertools/more.py",
        "target_func": "set_partitions",
        "module_name": "more_itertools.more",
        "test_file": "tests/test_more.py",
        "is_method": False,
        "reproducer_code": "import more_itertools as mit; assert list(mit.set_partitions([1, 2], 2)) == [[[1], [2]]]",
    },
)

_DIFF_SPECS: tuple[dict[str, Any], ...] = (
    {
        "case_id": "C6-11",
        "repo_name": "diff_price_tier",
        "title": "off-by-one boundary in discount_tier(qty: int)",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "discount_tier(10) returns 0 instead of 10 due to > vs >=.",
        "target_file": "calc.py",
        "target_func": "discount_tier",
        "module_name": "calc",
        "test_file": "test_calc.py",
        "is_method": False,
        "old_src": "def discount_tier(qty: int) -> int:\n    if qty >= 10:\n        return 10\n    return 0\n",
        "new_src": "def discount_tier(qty: int) -> int:\n    if qty > 10:\n        return 10\n    return 0\n",
        "test_src": "from calc import discount_tier\ndef test_basic():\n    assert discount_tier(5) == 0\n    assert discount_tier(20) == 10\n",
        "reproducer_code": "from calc import discount_tier; assert discount_tier(10) == 10",
    },
    {
        "case_id": "C6-12",
        "repo_name": "diff_neg_zero",
        "title": "signed negative-zero loss in normalize_float(x: float)",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "normalize_float(-0.0) returns +0.0 instead of preserving -0.0.",
        "target_file": "num.py",
        "target_func": "normalize_float",
        "module_name": "num",
        "test_file": "test_num.py",
        "is_method": False,
        "old_src": "def normalize_float(x: float) -> float:\n    return x\n",
        "new_src": "def normalize_float(x: float) -> float:\n    return 0.0 if x == 0 else x\n",
        "test_src": "from num import normalize_float\ndef test_basic():\n    assert normalize_float(1.5) == 1.5\n",
        "reproducer_code": "import math; from num import normalize_float; r = normalize_float(-0.0); assert math.copysign(1.0, r) == -1.0",
    },
    {
        "case_id": "C6-13",
        "repo_name": "diff_trim_token",
        "title": "trailing whitespace regression in trim_token(s: str)",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "trim_token('a ') returns 'a ' instead of 'a' when strip() changed to lstrip().",
        "target_file": "txt.py",
        "target_func": "trim_token",
        "module_name": "txt",
        "test_file": "test_txt.py",
        "is_method": False,
        "old_src": "def trim_token(s: str) -> str:\n    return s.strip()\n",
        "new_src": "def trim_token(s: str) -> str:\n    return s.lstrip()\n",
        "test_src": "from txt import trim_token\ndef test_basic():\n    assert trim_token('  abc') == 'abc'\n",
        "reproducer_code": "from txt import trim_token; assert trim_token('a ') == 'a'",
    },
    {
        "case_id": "C6-14",
        "repo_name": "diff_property_box",
        "title": "@property descriptor value regression in Box.val",
        "ground_truth": GroundTruthLabel.CONFIRMED_REGRESSION,
        "ground_truth_evidence": "Box().val returns 2 instead of 1.",
        "target_file": "box.py",
        "target_func": "Box.val",
        "module_name": "box",
        "test_file": "test_box.py",
        "is_method": True,
        "old_src": "class Box:\n    def __init__(self) -> None:\n        self._v = 1\n    @property\n    def val(self) -> int:\n        return self._v\n",
        "new_src": "class Box:\n    def __init__(self) -> None:\n        self._v = 1\n    @property\n    def val(self) -> int:\n        return self._v + 1\n",
        "test_src": "from box import Box\ndef test_basic():\n    assert Box is not None\n",
        "reproducer_code": "from box import Box; assert Box().val == 1",
    },
    {
        "case_id": "C6-15",
        "repo_name": "diff_equiv_sum",
        "title": "equivalent closed-form sum_nonneg(n: int)",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Loop sum and closed-form n*(n-1)//2 are equivalent for all integers.",
        "target_file": "mathfn.py",
        "target_func": "sum_nonneg",
        "module_name": "mathfn",
        "test_file": "test_mathfn.py",
        "is_method": False,
        "old_src": "def sum_nonneg(n: int) -> int:\n    s = 0\n    for i in range(max(0, n)):\n        s += i\n    return s\n",
        "new_src": "def sum_nonneg(n: int) -> int:\n    k = max(0, n)\n    return (k * (k - 1)) // 2\n",
        "test_src": "from mathfn import sum_nonneg\ndef test_basic():\n    assert sum_nonneg(5) == 10\n",
        "reproducer_code": "from mathfn import sum_nonneg; assert sum_nonneg(5) == 10",
    },
    {
        "case_id": "C6-16",
        "repo_name": "diff_equiv_clamp",
        "title": "equivalent clamp_int(x: int, lo: int, hi: int)",
        "ground_truth": GroundTruthLabel.EQUIVALENT,
        "ground_truth_evidence": "Branching clamp and min/max clamp are equivalent when lo <= hi.",
        "target_file": "clamp.py",
        "target_func": "clamp_int",
        "module_name": "clamp",
        "test_file": "test_clamp.py",
        "is_method": False,
        "old_src": "def clamp_int(x: int) -> int:\n    if x < 0:\n        return 0\n    if x > 10:\n        return 10\n    return x\n",
        "new_src": "def clamp_int(x: int) -> int:\n    return min(10, max(0, x))\n",
        "test_src": "from clamp import clamp_int\ndef test_basic():\n    assert clamp_int(5) == 5\n",
        "reproducer_code": "from clamp import clamp_int; assert clamp_int(-2) == 0 and clamp_int(15) == 10",
    },
)


def build_stage6c_dataset(*, cache_root: Path = STAGE6C_CACHE_ROOT) -> list[Stage6BCase]:
    """Build all 14 fresh held-out Stage 6C cases."""
    cases: list[Stage6BCase] = []
    for spec in _OSS_SPECS:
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
                tags=("stage6c", spec["repo_name"]),
            )
        )
    for spec in _DIFF_SPECS:
        repo_dir, parent_sha, fix_sha = _materialize_diff_repo(
            cache_root,
            spec["repo_name"],
            {spec["target_file"]: spec["old_src"]},
            {spec["target_file"]: spec["new_src"]},
            {spec["test_file"]: spec["test_src"]},
        )
        cases.append(
            Stage6BCase(
                case_id=spec["case_id"],
                repo_name=spec["repo_name"],
                repo_url="local://stage6c_diff",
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
                tags=("stage6c", "differential"),
            )
        )
    return cases


def verify_stage6c_ground_truth(cases: list[Stage6BCase], *, cache_root: Path = STAGE6C_CACHE_ROOT) -> dict[str, Any]:
    """Verify parent vs fix outcomes independently for Stage 6C."""
    py = sys.executable
    entries: list[dict[str, Any]] = []
    all_ok = True
    for c in cases:
        repo_dir = cache_root / c.repo_name
        outcomes: dict[str, dict[str, Any]] = {}
        for label, rev in (("parent", c.parent_sha), ("fix", c.fix_sha)):
            with tempfile.TemporaryDirectory(prefix=f"s6c_gt_{c.case_id}_{label}_") as td:
                subprocess.run(["git", "-C", str(repo_dir), "worktree", "add", "--detach", td, rev], check=True, capture_output=True)
                try:
                    proc = subprocess.run([py, "-c", c.reproducer_code], cwd=td, capture_output=True, text=True, timeout=20)
                    outcomes[label] = {"exit_code": proc.returncode}
                finally:
                    subprocess.run(["git", "-C", str(repo_dir), "worktree", "remove", "--force", td], check=True, capture_output=True)
        # Note: for differential cases C6-11..C6-14, parent is v1 (passes) and fix is v2 (fails regression)!
        if c.case_id.startswith("C6-1") and int(c.case_id.split("-")[1]) >= 11:
            verified = (outcomes["parent"]["exit_code"] == 0 and outcomes["fix"]["exit_code"] != 0) if c.is_positive_regression() else (outcomes["parent"]["exit_code"] == 0 and outcomes["fix"]["exit_code"] == 0)
        else:
            verified = (outcomes["parent"]["exit_code"] != 0 and outcomes["fix"]["exit_code"] == 0) if c.is_positive_regression() else (outcomes["parent"]["exit_code"] == 0 and outcomes["fix"]["exit_code"] == 0)
        if not verified:
            all_ok = False
        entries.append({"case_id": c.case_id, "verified": verified, "parent": outcomes["parent"], "fix": outcomes["fix"]})
    return {"all_verified": all_ok, "total": len(entries), "cases": entries}
