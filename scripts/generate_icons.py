"""Generate crisp, deterministic multi-platform icons for Sentinel-PCC (PWA, Windows .ico, macOS .icns, Desktop)."""

from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
PUBLIC_ICONS = ROOT / "dashboard" / "public" / "icons"
DESKTOP_RES = ROOT / "desktop" / "resources"

BG_HEX = "#0F141A"
CARD_HEX = "#1D283A"
BORDER_HEX = "#2A3441"
AMBER_HEX = "#FF9900"
GREEN_HEX = "#2ECC71"

SHIELD_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
  <rect width="512" height="512" rx="108" fill="#0F141A"/>
  <rect x="20" y="20" width="472" height="472" rx="92" fill="#161E2D" stroke="#2A3441" stroke-width="8"/>
  <path d="M256 84L114 146v104c0 88 61 168 142 190 81-22 142-102 142-190V146L256 84z"
        fill="#0F1B2A" stroke="#FF9900" stroke-width="24" stroke-linejoin="round"/>
  <path d="M190 264l46 46 88-96"
        fill="none" stroke="#2ECC71" stroke-width="28" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""


def _render_icon(size: int, *, maskable: bool = False, tray: bool = False) -> Image.Image:
    """Render Sentinel Shield at 4x supersampling for crisp anti-aliased edges."""
    scale = 4
    w = size * scale
    img = Image.new("RGBA", (w, w), BG_HEX if maskable else (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    if tray:
        # High-contrast clean badge for OS system tray / menu bar
        pad = int(w * 0.08)
        cx = w / 2.0
        top = pad + w * 0.04
        mid_y = w * 0.50
        bot = w - pad - w * 0.02
        left = pad + w * 0.08
        right = w - pad - w * 0.08
        shield_pts = [
            (cx, top),
            (right, top + w * 0.14),
            (right, mid_y),
            (cx + w * 0.24, w * 0.75),
            (cx, bot),
            (cx - w * 0.24, w * 0.75),
            (left, mid_y),
            (left, top + w * 0.14),
        ]
        draw.polygon(shield_pts, fill="#0F1B2A", outline=AMBER_HEX, width=max(4, int(w * 0.08)))
        chk = [
            (w * 0.34, w * 0.52),
            (w * 0.45, w * 0.63),
            (w * 0.67, w * 0.40),
        ]
        draw.line(chk, fill=GREEN_HEX, width=max(5, int(w * 0.10)), joint="curve")
        return img.resize((size, size), Image.Resampling.LANCZOS)

    if not maskable:
        margin = int(w * 0.04)
        rad = int(w * 0.21)
        draw.rounded_rectangle(
            [margin, margin, w - margin, w - margin],
            radius=rad,
            fill=CARD_HEX,
            outline=BORDER_HEX,
            width=max(2, int(w * 0.02)),
        )
        inset = int(w * 0.08)
        draw.rounded_rectangle(
            [inset, inset, w - inset, w - inset],
            radius=max(4, rad - int(w * 0.04)),
            fill=BG_HEX,
        )

    # Shield geometry (centered, safe-zone aware for maskable)
    s = 0.68 if maskable else 0.80
    cx = w / 2.0
    cy = w / 2.0
    sw = w * s
    sh = w * s
    top = cy - sh * 0.44
    shoulder_y = cy - sh * 0.26
    mid_y = cy + sh * 0.04
    curve_y = cy + sh * 0.30
    bot = cy + sh * 0.46
    half_w = sw * 0.38

    shield_pts = [
        (cx, top),
        (cx + half_w, shoulder_y),
        (cx + half_w, mid_y),
        (cx + half_w * 0.64, curve_y),
        (cx, bot),
        (cx - half_w * 0.64, curve_y),
        (cx - half_w, mid_y),
        (cx - half_w, shoulder_y),
    ]
    stroke_w = max(4, int(w * 0.055 * s))
    draw.polygon(shield_pts, fill="#161E2D", outline=AMBER_HEX, width=stroke_w)

    # Checkmark inside shield
    chk_pts = [
        (cx - sw * 0.17, cy + sh * 0.02),
        (cx - sw * 0.03, cy + sh * 0.16),
        (cx + sw * 0.20, cy - sh * 0.11),
    ]
    chk_w = max(5, int(w * 0.068 * s))
    draw.line(chk_pts, fill=GREEN_HEX, width=chk_w, joint="curve")

    # Round caps at checkmark endpoints
    r = chk_w / 2.0
    for px, py in (chk_pts[0], chk_pts[2]):
        draw.ellipse([px - r, py - r, px + r, py + r], fill=GREEN_HEX)

    return img.resize((size, size), Image.Resampling.LANCZOS)


def generate_all_icons() -> list[Path]:
    PUBLIC_ICONS.mkdir(parents=True, exist_ok=True)
    DESKTOP_RES.mkdir(parents=True, exist_ok=True)

    created: list[Path] = []
    svg_path = PUBLIC_ICONS / "icon.svg"
    svg_path.write_text(SHIELD_SVG, encoding="utf-8")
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

    # Multi-resolution Windows ICO
    for ico_path in (PUBLIC_ICONS / "sentinel-pcc.ico", DESKTOP_RES / "icon.ico"):
        img_512.save(
            ico_path,
            format="ICO",
            sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
        )
        created.append(ico_path)

    # macOS ICNS bundle icon
    icns_path = DESKTOP_RES / "icon.icns"
    img_512.save(icns_path, format="ICNS")
    created.append(icns_path)

    return created


if __name__ == "__main__":
    paths = generate_all_icons()
    for p in paths:
        print(f"generated {p}")
