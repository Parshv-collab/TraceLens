#!/usr/bin/env python3
"""Build the standalone TraceLens PyInstaller engine sidecar for Tauri."""

from __future__ import annotations

import argparse
import os
import pathlib
import platform
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
BINARIES_DIR = ROOT / "desktop" / "src-tauri" / "binaries"
ENTRY_FILE = ROOT / "src" / "tracelens" / "__main__.py"


def detect_target_triple() -> str:
    machine = platform.machine().lower()
    sys_name = platform.system().lower()
    if sys_name == "linux":
        arch = "aarch64" if machine in ("aarch64", "arm64") else "x86_64"
        return f"{arch}-unknown-linux-gnu"
    if sys_name == "windows":
        arch = "aarch64" if machine in ("aarch64", "arm64") else "x86_64"
        return f"{arch}-pc-windows-msvc"
    if sys_name == "darwin":
        arch = "aarch64" if machine in ("aarch64", "arm64") else "x86_64"
        return f"{arch}-apple-darwin"
    raise RuntimeError(f"Unsupported OS/arch for sidecar build: {sys_name}/{machine}")


def build_sidecar(target_triple: str, work_dir: pathlib.Path | None = None) -> pathlib.Path:
    BINARIES_DIR.mkdir(parents=True, exist_ok=True)
    ext = ".exe" if "windows" in target_triple else ""
    out_name = f"tracelens-engine-{target_triple}"
    final_path = BINARIES_DIR / f"{out_name}{ext}"

    build_root = work_dir or (ROOT / "packaging" / "pyinstaller")
    dist_dir = build_root / "dist"
    work_path = build_root / "build"
    spec_path = build_root / "spec"
    dist_dir.mkdir(parents=True, exist_ok=True)
    work_path.mkdir(parents=True, exist_ok=True)
    spec_path.mkdir(parents=True, exist_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--name",
        out_name,
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(work_path),
        "--specpath",
        str(spec_path),
        "--paths",
        str(ROOT / "src"),
        "--collect-submodules",
        "tracelens",
        "--collect-all",
        "z3",
        "--collect-all",
        "fpdf",
        str(ENTRY_FILE),
    ]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    subprocess.run(cmd, cwd=str(ROOT), env=env, check=True)

    built = dist_dir / f"{out_name}{ext}"
    if not built.is_file():
        raise FileNotFoundError(f"Expected PyInstaller output missing: {built}")
    shutil.copy2(built, final_path)
    if ext == "":
        final_path.chmod(0o755)
    return final_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Build TraceLens Tauri engine sidecar")
    parser.add_argument("--target-triple", default=None, help="Override Rust target triple")
    args = parser.parse_args()
    triple = args.target_triple or detect_target_triple()
    out = build_sidecar(triple)
    print(f"Built sidecar: {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
