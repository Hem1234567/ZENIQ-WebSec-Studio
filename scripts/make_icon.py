"""Generate the ZENIQ application icon and logo assets (original artwork)."""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "resources" / "icons"
OUT.mkdir(parents=True, exist_ok=True)


def shield_points(cx: float, cy: float, w: float, h: float) -> list[tuple[float, float]]:
    return [
        (cx, cy - h * 0.52),
        (cx + w * 0.50, cy - h * 0.32),
        (cx + w * 0.46, cy + h * 0.12),
        (cx + w * 0.24, cy + h * 0.40),
        (cx, cy + h * 0.54),
        (cx - w * 0.24, cy + h * 0.40),
        (cx - w * 0.46, cy + h * 0.12),
        (cx - w * 0.50, cy - h * 0.32),
    ]


def render(size: int) -> Image.Image:
    scale = 4
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    # Rounded navy tile
    radius = int(s * 0.22)
    d.rounded_rectangle([int(s * 0.02), int(s * 0.02), int(s * 0.98), int(s * 0.98)], radius=radius, fill=(8, 13, 22, 255))
    d.rounded_rectangle(
        [int(s * 0.045), int(s * 0.045), int(s * 0.955), int(s * 0.955)],
        radius=int(radius * 0.9), outline=(34, 50, 71, 255), width=max(2, int(s * 0.012)),
    )
    # Shield with cyan gradient-like two-tone fill
    pts = shield_points(s * 0.5, s * 0.5, s * 0.56, s * 0.66)
    d.polygon(pts, fill=(17, 29, 43, 255))
    d.line(pts + [pts[0]], fill=(54, 185, 245, 255), width=max(3, int(s * 0.022)), joint="curve")
    # Inner shield accent
    inner = shield_points(s * 0.5, s * 0.505, s * 0.38, s * 0.46)
    d.polygon(inner, fill=(18, 214, 197, 46))
    # Check mark in shield
    chk = [(s * 0.36, s * 0.51), (s * 0.46, s * 0.62), (s * 0.65, s * 0.40)]
    d.line(chk, fill=(18, 214, 197, 255), width=max(4, int(s * 0.055)), joint="curve")
    for p in chk:
        r = s * 0.028
        d.ellipse([p[0] - r, p[1] - r, p[0] + r, p[1] + r], fill=(18, 214, 197, 255))
    return img.resize((size, size), Image.LANCZOS)


def main() -> None:
    master = render(512)
    master.save(OUT / "icon.png")
    master.save(OUT / "logo.png")
    sizes = [16, 24, 32, 48, 64, 128, 256]
    master.save(OUT / "icon.ico", sizes=[(x, x) for x in sizes])
    svg = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" role="img" aria-label="ZENIQ WebSec Studio">
  <rect x="10" y="10" width="492" height="492" rx="112" fill="#080D16" stroke="#223247" stroke-width="6"/>
  <polygon points="256,104 397,175 385,302 327,369 256,407 185,369 127,302 115,175" fill="#111D2B" stroke="#36B9F5" stroke-width="11" stroke-linejoin="round"/>
  <polygon points="256,150 352,197 344,288 304,335 256,360 208,335 168,288 160,197" fill="#12D6C5" fill-opacity="0.16"/>
  <polyline points="184,261 236,317 333,205" fill="none" stroke="#12D6C5" stroke-width="28" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""
    (OUT / "logo.svg").write_text(svg, encoding="utf-8")
    print("Icon assets written to", OUT)


if __name__ == "__main__":
    main()
