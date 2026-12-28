"""Black-box unit, execution-policy, and security tests for C3 Flaky-Test Intelligence."""

from __future__ import annotations

import json
import pathlib

import pytest

from tracelens.contracts import SCHEMA_VERSION, FlakinessReport, FlakyTestFinding
from tracelens.flakiness import analyze_flakiness, scan_nondeterminism_hints
from tracelens.security import ExecutionPolicy


def test_c3_static_scan_detects_all_nondeterminism_categories_without_exec(tmp_path):
    proj = tmp_path / "static_flaky"
    (proj / "tests").mkdir(parents=True)
    sentinel = tmp_path / "executed.txt"

    (proj / "tests" / "test_nondet.py").write_text(
        "import asyncio\n"
        "import datetime\n"
        "import os\n"
        "import random\n"
        "import threading\n"
        "import time\n"
        "import pathlib\n\n"
        f"pathlib.Path({str(sentinel)!r}).write_text('RAN')\n\n"
        "def test_hints():\n"
        "    time.sleep(0.01)\n"
        "    r = random.randint(1, 10)\n"
        "    s = {1, 2, 3}\n"
        "    for item in s:\n"
        "        pass\n"
        "    now = datetime.datetime.now()\n"
        "    env = os.environ.get('PATH')\n"
        "    t = threading.Thread(target=lambda: None)\n"
        "    assert r >= 1 and now and env is not None and t is not None\n",
        encoding="utf-8",
    )

    hints = scan_nondeterminism_hints(str(proj), tests_dir="tests")
    categories = {h.get("category") for h in hints}
    assert {
        "timing_sleep",
        "randomness",
        "ordering_nondeterminism",
        "env_clock_fs",
        "concurrency_race",
    }.issubset(categories)
    assert not sentinel.exists()

    # analyze_flakiness with static_only=True must succeed under allow_execution=False without running tests
    rep = analyze_flakiness(
        str(proj),
        tests_dir="tests",
        runs=3,
        policy=ExecutionPolicy(allow_execution=False),
        static_only=True,
    )
    assert isinstance(rep, FlakinessReport)
    assert rep.schema_version == SCHEMA_VERSION
    assert rep.static_only is True
    assert rep.runs_executed == 0
    assert len(rep.static_hints) >= 5
    assert not sentinel.exists()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"runs": 0},
        {"runs": 21},
        {"test_filter": "-v"},
        {"test_filter": "test_a\x00"},
        {"test_filter": "test_a\n-x"},
        {"test_filter": "test_a;id"},
        {"test_filter": "test_a && id"},
        {"test_filter": "test_a | cat"},
        {"test_filter": "$(id)"},
        {"test_filter": "`id`"},
        {"tests_dir": "../outside"},
    ],
)
def test_c3_security_validation_and_policy_gate(tmp_path, kwargs):
    proj = tmp_path / "sec_flaky"
    (proj / "tests").mkdir(parents=True)
    (proj / "tests" / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")

    # ExecutionPolicy(allow_execution=False) must reject live execution
    with pytest.raises(ValueError):
        analyze_flakiness(
            str(proj),
            tests_dir="tests",
            runs=2,
            policy=ExecutionPolicy(allow_execution=False),
            static_only=False,
        )

    params = {
        "project_dir": str(proj),
        "tests_dir": "tests",
        "runs": 2,
        "policy": ExecutionPolicy(allow_execution=True),
        "static_only": False,
    }
    params.update(kwargs)
    with pytest.raises(ValueError):
        analyze_flakiness(**params)


@pytest.mark.parametrize("runner", ["pytest", "unittest"])
def test_c3_live_flaky_vs_deterministic_detection(tmp_path, runner):
    proj = tmp_path / f"live_{runner}"
    (proj / "tests").mkdir(parents=True)
    counter_file = tmp_path / f"counter_{runner}.txt"
    counter_file.write_text("0", encoding="utf-8")

    if runner == "pytest":
        (proj / "tests" / "test_suite.py").write_text(
            "import pathlib\n\n"
            f"COUNTER = pathlib.Path({str(counter_file)!r})\n\n"
            "def test_flaky_toggle():\n"
            "    n = int(COUNTER.read_text(encoding='utf-8')) + 1\n"
            "    COUNTER.write_text(str(n), encoding='utf-8')\n"
            "    assert n % 2 == 1\n\n"
            "def test_deterministic_ok():\n"
            "    assert 2 + 2 == 4\n",
            encoding="utf-8",
        )
    else:
        (proj / "tests" / "test_suite.py").write_text(
            "import pathlib\n"
            "import unittest\n\n"
            f"COUNTER = pathlib.Path({str(counter_file)!r})\n\n"
            "class SuiteTest(unittest.TestCase):\n"
            "    def test_flaky_toggle(self):\n"
            "        n = int(COUNTER.read_text(encoding='utf-8')) + 1\n"
            "        COUNTER.write_text(str(n), encoding='utf-8')\n"
            "        self.assertEqual(n % 2, 1)\n\n"
            "    def test_deterministic_ok(self):\n"
            "        self.assertEqual(2 + 2, 4)\n",
            encoding="utf-8",
        )

    rep = analyze_flakiness(
        str(proj),
        tests_dir="tests",
        runs=4,
        runner=runner,
        policy=ExecutionPolicy(allow_execution=True),
        static_only=False,
    )
    assert isinstance(rep, FlakinessReport)
    assert rep.static_only is False
    assert rep.runs_executed == 4

    flaky_matches = [f for f in rep.findings if "test_flaky_toggle" in f.nodeid]
    det_matches = [f for f in rep.findings if "test_deterministic_ok" in f.nodeid]
    assert len(flaky_matches) == 1
    assert len(det_matches) == 1

    flaky_f = flaky_matches[0]
    det_f = det_matches[0]
    assert isinstance(flaky_f, FlakyTestFinding)
    assert flaky_f.flaky is True
    assert flaky_f.pass_count == 2
    assert flaky_f.fail_count == 2
    assert flaky_f.quarantine_recommended is True

    assert det_f.flaky is False
    assert det_f.pass_count == 4
    assert det_f.fail_count == 0
    assert det_f.quarantine_recommended is False

    # Also verify test_filter isolates a single test cleanly
    filtered_rep = analyze_flakiness(
        str(proj),
        tests_dir="tests",
        runs=2,
        runner=runner,
        policy=ExecutionPolicy(allow_execution=True),
        static_only=False,
        test_filter="test_deterministic_ok",
    )
    assert any("test_deterministic_ok" in f.nodeid for f in filtered_rep.findings)
    assert not any("test_flaky_toggle" in f.nodeid for f in filtered_rep.findings)

    d = rep.to_dict()
    assert json.loads(json.dumps(d)) == d
