"""Generate crisp, deterministic multi-platform Argus Panoptes icons for Sentinel-PCC (PWA, Windows .ico, macOS .icns, Desktop)."""

from __future__ import annotations

import math
from pathlib import Path
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
PUBLIC_ICONS = ROOT / "dashboard" / "public" / "icons"
DESKTOP_RES = ROOT / "desktop" / "resources"

BG_HEX = "#0B1118"
SHIELD_BG_HEX = "#0E1724"
INNER_RING_HEX = "#283C52"
EDGE_HEX = "#3B5978"
AMBER_HEX = "#FF9900"
GREEN_HEX = "#2ECC71"

ARGUS_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512">
  <defs>
    <radialGradient id="bg-argus" cx="50%" cy="45%" r="62%">
      <stop offset="0%" stop-color="#19283B"/>
      <stop offset="100%" stop-color="#0B1118"/>
    </radialGradient>
    <linearGradient id="gold-argus" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#FFD479"/>
      <stop offset="50%" stop-color="#FF9900"/>
      <stop offset="100%" stop-color="#C86D00"/>
    </linearGradient>
    <radialGradient id="iris-glow" cx="50%" cy="50%" r="50%">
      <stop offset="0%" stop-color="#5CF2A0"/>
      <stop offset="100%" stop-color="#1EA85B"/>
    </radialGradient>
  </defs>

  <!-- App Icon Tile -->
  <rect width="512" height="512" rx="108" fill="url(#bg-argus)"/>
  <rect x="18" y="18" width="476" height="476" rx="92" fill="none" stroke="#243548" stroke-width="4"/>

  <!-- Greek Hoplite Aspis Circular Shield -->
  <circle cx="256" cy="256" r="188" fill="#0E1724" stroke="url(#gold-argus)" stroke-width="15"/>
  <circle cx="256" cy="256" r="164" fill="none" stroke="#283C52" stroke-width="3.5"/>

  <!-- Subtle Classical Shield Compass Ticks -->
  <g stroke="#FF9900" stroke-width="6" stroke-linecap="round" opacity="0.75">
    <line x1="256" y1="68" x2="256" y2="94"/>
    <line x1="256" y1="418" x2="256" y2="444"/>
    <line x1="68" y1="256" x2="94" y2="256"/>
    <line x1="418" y1="256" x2="444" y2="256"/>
  </g>

  <!-- Argus All-Seeing Orbital DAG Ring -->
  <circle cx="256" cy="256" r="136" fill="none" stroke="#2F4963" stroke-width="3" stroke-dasharray="10 10"/>

  <!-- Constellation / Dependency Edges Connecting Eyes to Central Vision -->
  <g stroke="#3B5978" stroke-width="3.5">
    <line x1="256" y1="120" x2="256" y2="176"/>
    <line x1="256" y1="392" x2="256" y2="336"/>
    <line x1="138" y1="188" x2="188" y2="218"/>
    <line x1="374" y1="188" x2="324" y2="218"/>
    <line x1="138" y1="324" x2="188" y2="294"/>
    <line x1="374" y1="324" x2="324" y2="294"/>
  </g>

  <!-- Argus Constellation Watch-Nodes -->
  <circle cx="256" cy="120" r="12" fill="#0E1724" stroke="#2ECC71" stroke-width="6"/>
  <circle cx="256" cy="392" r="12" fill="#0E1724" stroke="#FF9900" stroke-width="6"/>
  <circle cx="138" cy="188" r="10" fill="#FF9900"/>
  <circle cx="374" cy="188" r="10" fill="#FF9900"/>
  <circle cx="138" cy="324" r="10" fill="#2ECC71"/>
  <circle cx="374" cy="324" r="10" fill="#2ECC71"/>

  <!-- Stylized Geometric All-Seeing Eye -->
  <path d="M116 256 Q256 146 396 256 Q256 366 116 256 Z"
        fill="#0B131E" stroke="url(#gold-argus)" stroke-width="17" stroke-linejoin="round"/>
  <path d="M142 256 Q256 172 370 256 Q256 340 142 256 Z"
        fill="none" stroke="#263B52" stroke-width="3.5"/>

  <!-- Outer Golden Iris Ring -->
  <circle cx="256" cy="256" r="54" fill="#0E1928" stroke="url(#gold-argus)" stroke-width="11"/>

  <!-- Emerald Verification Diamond Core Pupil -->
  <polygon points="256,216 296,256 256,296 216,256"
           fill="url(#iris-glow)"/>
  <polygon points="256,236 276,256 256,276 236,256"
           fill="#0B131E"/>
  <circle cx="272" cy="240" r="6" fill="#FFFFFF" opacity="0.9"/>
</svg>
"""


def _eye_polygon(cx: float, cy: float, half_w: float, half_h: float, steps: int = 32) -> list[tuple[float, float]]:
    pts: list[tuple[float, float]] = []
    for i in range(steps + 1):
        t = i / steps
        x = cx - half_w + 2.0 * half_w * t
        y = cy - half_h * math.sin(math.pi * t)
        pts.append((x, y))
    for i in range(steps - 1, 0, -1):
        t = i / steps
        x = cx - half_w + 2.0 * half_w * t
        y = cy + half_h * math.sin(math.pi * t)
        pts.append((x, y))
    return pts


def _render_icon(size: int, *, maskable: bool = False, tray: bool = False) -> Image.Image:
    """Render Sentinel Argus Panoptes emblem at 4x supersampling for Pillow fallback."""
    scale = 4
    w = size * scale
    img = Image.new("RGBA", (w, w), BG_HEX if maskable else (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    cx = cy = w / 2.0

    if tray:
        r_outer = w * 0.42
        draw.ellipse(
            [cx - r_outer, cy - r_outer, cx + r_outer, cy + r_outer],
            fill=SHIELD_BG_HEX,
            outline=AMBER_HEX,
            width=max(4, int(w * 0.08)),
        )
        eye = _eye_polygon(cx, cy, w * 0.34, w * 0.16)
        draw.polygon(eye, fill=BG_HEX, outline=AMBER_HEX, width=max(3, int(w * 0.065)))
        d = w * 0.18
        di = w * 0.09
        draw.polygon([(cx, cy - d), (cx + d, cy), (cx, cy + d), (cx - d, cy)], fill=GREEN_HEX)
        draw.polygon([(cx, cy - di), (cx + di, cy), (cx, cy + di), (cx - di, cy)], fill=BG_HEX)
        return img.resize((size, size), Image.Resampling.LANCZOS)

    if not maskable:
        rad = int(w * 0.21)
        draw.rounded_rectangle([0, 0, w - 1, w - 1], radius=rad, fill=BG_HEX)
        m = int(w * 0.035)
        draw.rounded_rectangle(
            [m, m, w - m, w - m],
            radius=max(4, rad - m),
            outline="#243548",
            width=max(2, int(w * 0.008)),
        )

    s = 0.82 if maskable else 1.0
    r_aspis = w * 0.367 * s
    draw.ellipse(
        [cx - r_aspis, cy - r_aspis, cx + r_aspis, cy + r_aspis],
        fill=SHIELD_BG_HEX,
        outline=AMBER_HEX,
        width=max(4, int(w * 0.029 * s)),
    )
    r_inner = w * 0.32 * s
    draw.ellipse(
        [cx - r_inner, cy - r_inner, cx + r_inner, cy + r_inner],
        outline=INNER_RING_HEX,
        width=max(2, int(w * 0.007 * s)),
    )

    # Constellation watch-nodes
    nodes = [
        (0.0, -0.266, GREEN_HEX, True),
        (0.0, 0.266, AMBER_HEX, True),
        (-0.230, -0.133, AMBER_HEX, False),
        (0.230, -0.133, AMBER_HEX, False),
        (-0.230, 0.133, GREEN_HEX, False),
        (0.230, 0.133, GREEN_HEX, False),
    ]
    for dx, dy, color, hollow in nodes:
        nx, ny = cx + dx * w * s, cy + dy * w * s
        draw.line([(nx, ny), (cx + dx * 0.52 * w * s, cy + dy * 0.52 * w * s)], fill=EDGE_HEX, width=max(2, int(w * 0.007 * s)))
        nr = w * (0.023 if hollow else 0.020) * s
        if hollow:
            draw.ellipse([nx - nr, ny - nr, nx + nr, ny + nr], fill=SHIELD_BG_HEX, outline=color, width=max(2, int(w * 0.012 * s)))
        else:
            draw.ellipse([nx - nr, ny - nr, nx + nr, ny + nr], fill=color)

    # Geometric eye & emerald verification diamond
    eye = _eye_polygon(cx, cy, w * 0.273 * s, w * 0.125 * s)
    draw.polygon(eye, fill=BG_HEX, outline=AMBER_HEX, width=max(4, int(w * 0.032 * s)))
    r_iris = w * 0.105 * s
    draw.ellipse(
        [cx - r_iris, cy - r_iris, cx + r_iris, cy + r_iris],
        fill=SHIELD_BG_HEX,
        outline=AMBER_HEX,
        width=max(3, int(w * 0.021 * s)),
    )
    d = w * 0.078 * s
    di = w * 0.039 * s
    draw.polygon([(cx, cy - d), (cx + d, cy), (cx, cy + d), (cx - d, cy)], fill=GREEN_HEX)
    draw.polygon([(cx, cy - di), (cx + di, cy), (cx, cy + di), (cx - di, cy)], fill=BG_HEX)
    return img.resize((size, size), Image.Resampling.LANCZOS)


def generate_all_icons() -> list[Path]:
    PUBLIC_ICONS.mkdir(parents=True, exist_ok=True)
    DESKTOP_RES.mkdir(parents=True, exist_ok=True)

    created: list[Path] = []
    svg_path = PUBLIC_ICONS / "icon.svg"
    svg_path.write_text(ARGUS_SVG, encoding="utf-8")
    created.append(svg_path)

    img_512 = _render_icon(512, maskable=False)
    img_maskable = _render_icon(512, maskable=True)
    img_192 = _render_icon(192, maskable=False)
    img_180 = _render_icon(180, maskable=False)
    img_32 = _render_icon(32, maskable=False)
    img_tray = _render_icon(64, tray=True)

    for target, image in (
        (PUBLIC_ICONS / "icon-512.png", img_512),
        (PUBLIC_ICONS / "icon-maskable-512.png", img_maskable),
        (PUBLIC_ICONS / "icon-192.png", img_192),
        (PUBLIC_ICONS / "apple-touch-icon.png", img_180),
        (PUBLIC_ICONS / "favicon-32.png", img_32),
        (DESKTOP_RES / "icon.png", img_512),
        (DESKTOP_RES / "tray.png", img_tray),
    ):
        image.save(target, format="PNG")
        created.append(target)

    for ico_path in (PUBLIC_ICONS / "sentinel-pcc.ico", DESKTOP_RES / "icon.ico"):
        img_512.save(
            ico_path,
            format="ICO",
            sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
        )
        created.append(ico_path)

    icns_path = DESKTOP_RES / "icon.icns"
    img_512.save(icns_path, format="ICNS")
    created.append(icns_path)

    return created


if __name__ == "__main__":
    paths = generate_all_icons()
    for p in paths:
        print(f"generated {p}")
