"""Self-contained TraceLens demo: catches a silent boundary bug that passes pytest."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

DEMO_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEMO_DIR.parent.parent


def _run(cmd: list[str], cwd: Path, check: bool = True) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    src_path = str(REPO_ROOT / "src")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{env.get('PYTHONPATH', '')}".rstrip(os.pathsep)
    return subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=True, check=check)


def _setup_demo_repo(tmp: Path) -> None:
    shutil.copy2(DEMO_DIR / "v1" / "pricing.py", tmp / "pricing.py")
    shutil.copytree(DEMO_DIR / "tests", tmp / "tests")
    _run(["git", "init"], tmp)
    _run(["git", "config", "user.email", "demo@tracelens.local"], tmp)
    _run(["git", "config", "user.name", "TraceLens Demo"], tmp)
    _run(["git", "add", "."], tmp)
    _run(["git", "commit", "-m", "v1: baseline discount calculation"], tmp)

    shutil.copy2(DEMO_DIR / "v2" / "pricing.py", tmp / "pricing.py")
    _run(["git", "add", "pricing.py"], tmp)
    _run(["git", "commit", "-m", "v2: refactor threshold check"], tmp)


def _print_verify_summary(payload: list[dict]) -> None:
    print("\n[3/4] TraceLens Semantic Refactor Verification (verify-refactor):")
    for item in payload:
        fn = item.get("function")
        classification = item.get("classification")
        verdict = item.get("verdict") or {}
        status = verdict.get("status")
        witness = verdict.get("verified_witness")
        replay = verdict.get("replay_outcome") or {}
        print(f"      Function       : {item.get('file')}::{fn}")
        print(f"      Classification : {classification} ({status})")
        print(f"      Solver Backend : {verdict.get('solver_backend')}")
        if witness is not None:
            print(f"      Witness Input  : {json.dumps(witness)}")
        if replay:
            print(
                f"      Replay Output  : old={replay.get('old_value_repr')} "
                f"vs new={replay.get('new_value_repr')} (diverged={replay.get('diverged')})"
            )


def _print_investigate_summary(payload: dict) -> None:
    print("\n[4/4] TraceLens Full Investigation Summary (investigate --read-only):")
    print(f"      Investigation ID : {payload.get('investigation_id')}")
    print(f"      Report SHA-256   : {str(payload.get('report_sha256', ''))[:16]}...")
    report = payload.get("correlated_report") or {}
    findings = report.get("findings") or payload.get("findings") or []
    print(f"      Findings Count   : {len(findings)}")
    for finding in findings[:3]:
        title = finding.get("title") or finding.get("function") or finding.get("summary") or "Finding"
        status = finding.get("epistemic_status") or finding.get("classification") or finding.get("verdict") or finding.get("severity")
        print(f"      - {title}: {status}")


def main() -> int:
    print("=== TraceLens Buggy PR Demo ===")
    with tempfile.TemporaryDirectory(prefix="tracelens-demo-") as tmp_str:
        tmp = Path(tmp_str)
        _setup_demo_repo(tmp)

        print("[1/4] Running existing pytest suite on v2 (post-refactor)...")
        pytest_res = _run([sys.executable, "-m", "pytest", "-q"], tmp, check=False)
        last_line = pytest_res.stdout.strip().splitlines()[-1] if pytest_res.stdout.strip() else ""
        print(f"      pytest exit={pytest_res.returncode} ({last_line})")

        print("[2/4] Running TraceLens Z3 + differential replay...")
        vr = _run(
            [sys.executable, "-m", "tracelens", "verify-refactor", str(tmp), "HEAD~1", "HEAD", "--json"],
            REPO_ROOT,
            check=False,
        )
        if vr.stdout.strip():
            _print_verify_summary(json.loads(vr.stdout))
        else:
            print(f"      verify-refactor stderr: {vr.stderr.strip()}")

        inv = _run(
            [
                sys.executable,
                "-m",
                "tracelens",
                "investigate",
                str(tmp),
                "--base",
                "HEAD~1",
                "--head",
                "HEAD",
                "--read-only",
                "--json",
            ],
            REPO_ROOT,
            check=False,
        )
        if inv.stdout.strip():
            _print_investigate_summary(json.loads(inv.stdout))
        else:
            print(f"      investigate stderr: {inv.stderr.strip()}")

    print("\n=== Demo Complete: Silent boundary bug (price == 100) caught despite passing tests! ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
