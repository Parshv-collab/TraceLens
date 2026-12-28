#!/usr/bin/env python3
"""Generate TraceLens Desktop icon assets (PNG, ICO, ICNS) in desktop/src-tauri/icons/."""

from __future__ import annotations

import pathlib

from PIL import Image, ImageDraw

ROOT = pathlib.Path(__file__).resolve().parents[1]
ICONS_DIR = ROOT / "desktop" / "src-tauri" / "icons"


def _render_logo(size: int) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    pad = max(1, int(size * 0.06))
    radius = max(4, int(size * 0.22))
    # Deep slate/navy rounded square background
    draw.rounded_rectangle(
        [pad, pad, size - pad - 1, size - pad - 1],
        radius=radius,
        fill=(15, 23, 42, 255),
        outline=(56, 189, 248, 255),
        width=max(1, size // 32),
    )

    # Lens ring
    cx, cy = int(size * 0.46), int(size * 0.46)
    r = int(size * 0.22)
    ring_w = max(2, size // 14)
    draw.ellipse(
        [cx - r, cy - r, cx + r, cy + r],
        outline=(56, 189, 248, 255),
        width=ring_w,
    )

    # Trace waveform inside lens
    pts = [
        (cx - int(r * 0.65), cy + int(r * 0.1)),
        (cx - int(r * 0.22), cy - int(r * 0.35)),
        (cx + int(r * 0.18), cy + int(r * 0.35)),
        (cx + int(r * 0.65), cy - int(r * 0.1)),
    ]
    draw.line(pts, fill=(34, 211, 238, 255), width=max(2, size // 22), joint="curve")

    # Magnifier handle
    hx1 = cx + int(r * 0.72)
    hy1 = cy + int(r * 0.72)
    hx2 = int(size * 0.79)
    hy2 = int(size * 0.79)
    draw.line([(hx1, hy1), (hx2, hy2)], fill=(125, 211, 252, 255), width=max(2, size // 12))
    return img


def main() -> int:
    ICONS_DIR.mkdir(parents=True, exist_ok=True)
    for px, name in (
        (32, "32x32.png"),
        (128, "128x128.png"),
        (256, "128x128@2x.png"),
        (512, "icon.png"),
    ):
        _render_logo(px).save(ICONS_DIR / name, format="PNG")

    base_256 = _render_logo(256)
    base_256.save(
        ICONS_DIR / "icon.ico",
        format="ICO",
        sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    base_512 = _render_logo(512)
    base_512.save(ICONS_DIR / "icon.icns", format="ICNS")
    print(f"Generated icons in {ICONS_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
