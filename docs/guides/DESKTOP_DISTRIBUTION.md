# TraceLens Desktop Distribution Guide

TraceLens Desktop is packaged as a zero-manual-dependency desktop application using **Tauri v2** + a standalone **PyInstaller** `tracelens-engine` sidecar (bundling Python, TraceLens, `z3-solver`, and `fpdf2`).

## End-User Installation & First-Run Notes

End users do **not** need Python, pip, Rust, Node.js, or `-dev` packages installed.

| Platform | Installer Formats | Application Menu / Shortcut | Uninstall | Platform Notes |
|---|---|---|---|---|
| **Linux** | `.deb` (Debian/Ubuntu), `.AppImage` | `.deb` installs `/usr/share/applications/TraceLens Desktop.desktop` and icons automatically | `sudo apt remove tracelens-desktop` (or delete `.AppImage`) | `.AppImage` requires `chmod +x` and `libfuse2` on newer Ubuntu |
| **Windows** | `.msi`, `-setup.exe` (NSIS) | Start Menu & Desktop shortcut created by installer | Windows Settings -> Apps -> Uninstall | Unsigned builds may trigger Windows SmartScreen ("More info -> Run anyway") |
| **macOS** | `.dmg` (Apple Silicon `aarch64`) | Drag `TraceLens Desktop.app` to `/Applications` | Move `TraceLens Desktop.app` to Trash | Unsigned builds require right-click -> Open or removing quarantine attribute |

## Local Build Instructions

1. Build the standalone sidecar for the host platform:
   ```bash
   .venv/bin/python scripts/packaging/build_sidecar.py
   ```
2. Build the Tauri installer (requires Linux GTK/WebKit2GTK `-dev` headers on Linux):
   ```bash
   cd desktop
   npm ci
   npx @tauri-apps/cli build -- --features tauri-native
   ```
3. On Ubuntu/Debian hosts missing native GUI headers:
   ```bash
   sudo apt-get install -y libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev patchelf libssl-dev
   ```

## Automated Cross-Platform Release Pipeline

Pushing a `v*` tag or triggering **Release TraceLens Desktop** (`.github/workflows/release-desktop.yml`) builds `.deb`, `.AppImage`, `.msi`, `-setup.exe`, and `.dmg` across `ubuntu-22.04`, `windows-latest`, and `macos-latest`, generates `SHA256SUMS.txt`, and publishes all assets to GitHub Releases.
