"""Inline SVG chart generation.

SVG is used rather than a plotting library because WeasyPrint renders it
natively into the PDF as sharp vectors, with no font or binary dependencies.
"""
from __future__ import annotations

import math

from ..models import Severity

SEVERITY_COLORS = {
    "critical": "#9B1C2E",
    "high": "#D1603D",
    "medium": "#D9A441",
    "low": "#3E7C8F",
    "info": "#6B7A8F",
}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _polar(cx: float, cy: float, r: float, angle_deg: float) -> tuple[float, float]:
    a = math.radians(angle_deg - 90)
    return cx + r * math.cos(a), cy + r * math.sin(a)


def donut(counts: dict[str, int], size: int = 220, label: str = "findings") -> str:
    total = sum(counts.values())
    cx = cy = size / 2
    r = size * 0.38
    width = size * 0.14
    inner = r - width / 2

    if total == 0:
        return (
            f'<svg viewBox="0 0 {size} {size}" xmlns="http://www.w3.org/2000/svg">'
            f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="#e6e9ee" '
            f'stroke-width="{width}"/>'
            f'<text x="{cx}" y="{cy-2}" text-anchor="middle" font-size="26" '
            f'font-family="DejaVu Sans" fill="#1b2a3a" font-weight="700">0</text>'
            f'<text x="{cx}" y="{cy+18}" text-anchor="middle" font-size="11" '
            f'font-family="DejaVu Sans" fill="#6B7A8F">{label}</text></svg>'
        )

    segments = []
    angle = 0.0
    for sev in SEVERITY_ORDER:
        n = counts.get(sev, 0)
        if n == 0:
            continue
        frac = n / total
        sweep = frac * 360
        large = 1 if sweep > 180 else 0
        x1, y1 = _polar(cx, cy, r, angle)
        x2, y2 = _polar(cx, cy, r, angle + sweep)
        segments.append(
            f'<path d="M {x1:.2f} {y1:.2f} A {r:.2f} {r:.2f} 0 {large} 1 '
            f'{x2:.2f} {y2:.2f}" fill="none" stroke="{SEVERITY_COLORS[sev]}" '
            f'stroke-width="{width}" stroke-linecap="butt"/>'
        )
        angle += sweep

    return (
        f'<svg viewBox="0 0 {size} {size}" xmlns="http://www.w3.org/2000/svg">'
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="#eef1f5" '
        f'stroke-width="{width}"/>'
        + "".join(segments)
        + f'<text x="{cx}" y="{cy-2}" text-anchor="middle" font-size="30" '
          f'font-family="DejaVu Sans" fill="#13212f" font-weight="700">{total}</text>'
        + f'<text x="{cx}" y="{cy+18}" text-anchor="middle" font-size="11" '
          f'font-family="DejaVu Sans" fill="#6B7A8F">{label}</text></svg>'
    )


def risk_ring(score: int, grade: str, size: int = 200) -> str:
    """Gauge ring filled proportional to the 0-100 risk score."""
    cx = cy = size / 2
    r = size * 0.40
    width = size * 0.11
    circ = 2 * math.pi * r
    filled = circ * (score / 100)
    # color by score band
    if score >= 80:
        color = SEVERITY_COLORS["critical"]
    elif score >= 60:
        color = SEVERITY_COLORS["high"]
    elif score >= 40:
        color = SEVERITY_COLORS["medium"]
    elif score >= 20:
        color = "#2f8f6b"
    else:
        color = "#2f8f6b"
    return (
        f'<svg viewBox="0 0 {size} {size}" xmlns="http://www.w3.org/2000/svg">'
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="rgba(255,255,255,0.14)" '
        f'stroke-width="{width}"/>'
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{color}" '
        f'stroke-width="{width}" stroke-linecap="round" '
        f'stroke-dasharray="{filled:.2f} {circ:.2f}" '
        f'transform="rotate(-90 {cx} {cy})"/>'
        f'<text x="{cx}" y="{cy-6}" text-anchor="middle" font-size="52" '
        f'font-family="DejaVu Sans" fill="#ffffff" font-weight="700">{grade}</text>'
        f'<text x="{cx}" y="{cy+22}" text-anchor="middle" font-size="15" '
        f'font-family="DejaVu Sans" fill="rgba(255,255,255,0.75)">{score}/100</text>'
        f'</svg>'
    )


def host_bars(host_counts: dict[str, dict[str, int]], width: int = 640) -> str:
    """Stacked horizontal bars of severity counts per host."""
    if not host_counts:
        return ""
    row_h = 26
    gap = 12
    label_w = 150
    bar_w = width - label_w - 60
    max_total = max(sum(c.values()) for c in host_counts.values()) or 1
    height = len(host_counts) * (row_h + gap) + 10
    rows = []
    y = 8
    for host, counts in host_counts.items():
        total = sum(counts.values())
        x = label_w
        scale = (bar_w * total / max_total) / total if total else 0
        disp = host if len(host) <= 22 else host[:20] + ".."
        rows.append(
            f'<text x="{label_w-10}" y="{y+row_h*0.68}" text-anchor="end" '
            f'font-size="12" font-family="DejaVu Sans" fill="#2b3a4a">{disp}</text>'
        )
        for sev in SEVERITY_ORDER:
            n = counts.get(sev, 0)
            if n == 0:
                continue
            seg = n * scale
            rows.append(
                f'<rect x="{x:.1f}" y="{y}" width="{seg:.1f}" height="{row_h}" '
                f'fill="{SEVERITY_COLORS[sev]}" rx="2"/>'
            )
            x += seg
        rows.append(
            f'<text x="{x+8:.1f}" y="{y+row_h*0.68}" font-size="11.5" '
            f'font-family="DejaVu Sans" fill="#6B7A8F">{total}</text>'
        )
        y += row_h + gap
    return (
        f'<svg viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg" '
        f'width="100%">' + "".join(rows) + "</svg>"
    )
