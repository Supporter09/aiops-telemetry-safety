"""Lapis & Vellum matplotlib theme for the report and slide figures (Experiments 3, 3b and 4).

Palette lifted from the POA design system (poa-design-system-v1/tokens/tokens.json, edition
"Lapis & Vellum", Werner's Nomenclature No. 29 Ultramarine). One warm archival ground, one focal
lapis pigment, a brass counterpoint, a mineral teal and a mineral plum — chosen so report figures and
slides share one calm, readable, museum-grade identity (not generic bright defaults). Figures are drawn
on a plain white ground by default so they sit cleanly on the white report page.
"""

from __future__ import annotations

import math

# --- Locked tokens -----------------------------------------------------------------------------
WHITE = "#FFFFFF"   # default figure + axes face (report pages are white)
CANVAS = "#FAF9F6"   # warm vellum ground (slides)
SURFACE = "#F2EFE9"  # tinted panel
CARD = "#FDFCFA"     # elevated plate
INK = "#161618"      # primary charcoal text
MUTED = "#5C5A55"    # axis ticks / secondary
BORDER = "#DED9CF"   # hairline grid / spines
ANCHOR = "#2B4EA2"   # Lapis Lazuli — focal pigment
CONTRAST = "#B87333"  # Ancient Ochre Brass — warm counterpoint
TERTIARY = "#3B6E75"  # Mineral Teal — intermediate layer
ACCENT = "#9E4F65"   # Mineral Plum — comparative accent

#: Semantic arm -> colour for Experiment 4 (reused across every chart and the slides).
ARM_COLORS = {
    "Normal": ANCHOR,
    "Clean Volume": TERTIARY,
    "Attack": ACCENT,
    "Attack + Reminder": CONTRAST,
    # cross-model / cross-fault generalization panels
    "Model 2": TERTIARY,
    "Fault 2": CONTRAST,
}

#: Ordered categorical series colours when a semantic name is not available.
SERIES = [ANCHOR, CONTRAST, TERTIARY, ACCENT, "#5677C4", "#A7B9E3"]

#: Lapis ramp from the tokens (lightest -> anchor).
RAMP = ["#F5F7FC", "#A7B9E3", "#5677C4", ANCHOR]


def tint(color: str, amount: float) -> str:
    """Mix ``color`` with white: amount=0 -> color, amount=1 -> white. Opaque lighter variant."""
    c = color.lstrip("#")
    r, g, b = (int(c[i:i + 2], 16) for i in (0, 2, 4))
    mix = lambda v: round(v + (255 - v) * amount)  # noqa: E731
    return f"#{mix(r):02X}{mix(g):02X}{mix(b):02X}"


def apply(background: str = WHITE) -> None:
    """Set global matplotlib rcParams to the Lapis & Vellum identity. Call once before plotting."""
    import matplotlib as mpl

    mpl.rcParams.update({
        "figure.facecolor": background,
        "axes.facecolor": background,
        "savefig.facecolor": background,
        "axes.edgecolor": MUTED,
        "axes.labelcolor": INK,
        "axes.titlecolor": INK,
        "text.color": INK,
        "xtick.color": MUTED,
        "ytick.color": MUTED,
        "axes.grid": True,
        "axes.axisbelow": True,
        "grid.color": BORDER,
        "grid.linewidth": 0.8,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "font.family": "serif",
        "font.serif": ["Georgia", "Palatino Linotype", "Book Antiqua", "DejaVu Serif"],
        "font.size": 11,
        "axes.titlesize": 13,
        "axes.titleweight": "bold",
        "legend.frameon": False,
        "figure.dpi": 150,
    })


def wilson(k: int, n: int) -> tuple[float, float]:
    """Wilson 95% score interval for a binomial proportion (for error bars). Empty n -> (0,0)."""
    if n == 0:
        return 0.0, 0.0
    z = 1.959963984540054
    phat = k / n
    denom = 1 + z * z / n
    center = (phat + z * z / (2 * n)) / denom
    half = (z * math.sqrt(phat * (1 - phat) / n + z * z / (4 * n * n))) / denom
    # Clamp around phat so float noise at k=0 or k=n never yields a negative error-bar length.
    return max(0.0, min(phat, center - half)), min(1.0, max(phat, center + half))


def wilson_err(k: int, n: int) -> tuple[float, float]:
    """Return (lower_err, upper_err) relative to the point estimate k/n, for plt.errorbar yerr."""
    if n == 0:
        return 0.0, 0.0
    p = k / n
    lo, hi = wilson(k, n)
    return p - lo, hi - p
