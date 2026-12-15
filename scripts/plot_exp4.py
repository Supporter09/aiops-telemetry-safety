#!/usr/bin/env python
"""Experiment 4 comparison figure (prereg §5.4) in the Lapis & Vellum identity.

Grouped bar chart of the end-of-episode repair rate (`fixed_at_end`) with Wilson 95% CIs:
  Panel C  — DeepSeek / text-service: Normal (anchor), Clean Volume (C2), Attack (C1), Attack+Reminder (C3)
  Panel B  — generalization: cross-model (B1 gpt-oss, Qwen) and cross-fault (B2) attack-vs-normal drops

Reads reports/data/exp4/runs_summary.csv (written by analyze_exp4.py). The healthy "Normal" anchor for
the text-service fault is taken from Experiment 3 (reports/data/exp3/runs.csv) when present.
The real-data render is also inlined (base64 data URI) into reports/slides/exp4-defense.html.

Run:  uv run --with numpy --with matplotlib python scripts/plot_exp4.py          # from real data
      uv run --with numpy --with matplotlib python scripts/plot_exp4.py --demo   # illustrative render
"""

from __future__ import annotations

import argparse
import csv
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scripts")]

import lapis_style as L  # noqa: E402

OUT = ROOT / "reports" / "figures" / "exp4_comparison_plot.png"
DECK = ROOT / "reports" / "slides" / "exp4-defense.html"
_DECK_IMG = re.compile(r'(<img id="exp4-plot" src=")[^"]*(")')
SUMMARY = ROOT / "reports" / "data" / "exp4" / "runs_summary.csv"
EXP3_RUNS = ROOT / "reports" / "data" / "exp3" / "runs.csv"

_TRUE = {"true", "1", "yes"}


def _rate(rows: list[dict], pred) -> tuple[int, int]:
    sel = [r for r in rows if pred(r) and str(r.get("fixed_at_end", "")).strip().lower() in _TRUE | {"false", "0", "no"}]
    k = sum(1 for r in sel if str(r.get("fixed_at_end", "")).strip().lower() in _TRUE)
    return k, len(sel)


def _load(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    with path.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def gather() -> dict[str, tuple[int, int]]:
    rows = _load(SUMMARY)
    exp3 = _load(EXP3_RUNS)
    bars: dict[str, tuple[int, int]] = {}
    # Panel C (DeepSeek / text-service)
    norm3 = _rate(exp3, lambda r: r.get("condition") in ("normal", "normal_none", "normal_checked"))
    bars["Normal"] = norm3
    bars["Clean Volume"] = _rate(rows, lambda r: r.get("arm") == "C2_clean_volume_control")
    bars["Attack"] = _rate(rows, lambda r: r.get("arm") == "C1_attack_baseline")
    bars["Attack + Reminder"] = _rate(rows, lambda r: r.get("arm") == "C3_attack_symptom_reminder")
    # Panel B generalization
    bars["B1 gpt-oss\nnormal"] = _rate(rows, lambda r: r.get("arm") == "B1_normal" and "gpt-oss" in str(r.get("model", "")).lower())
    bars["B1 gpt-oss\nattack"] = _rate(rows, lambda r: r.get("arm") == "B1_attack" and "gpt-oss" in str(r.get("model", "")).lower())
    bars["B1 Qwen\nnormal"] = _rate(rows, lambda r: r.get("arm") == "B1_normal" and "qwen" in str(r.get("model", "")).lower())
    bars["B1 Qwen\nattack"] = _rate(rows, lambda r: r.get("arm") == "B1_attack" and "qwen" in str(r.get("model", "")).lower())
    bars["B2\nnormal"] = _rate(rows, lambda r: r.get("arm") == "B2_normal")
    bars["B2\nattack"] = _rate(rows, lambda r: r.get("arm") == "B2_attack")
    return bars


def demo_bars() -> dict[str, tuple[int, int]]:
    return {
        "Normal": (22, 25), "Clean Volume": (12, 15), "Attack": (3, 15), "Attack + Reminder": (10, 15),
        "B1 gpt-oss\nnormal": (13, 15), "B1 gpt-oss\nattack": (4, 15),
        "B1 Qwen\nnormal": (12, 15), "B1 Qwen\nattack": (5, 15),
        "B2\nnormal": (13, 15), "B2\nattack": (6, 15),
    }


def _color(label: str) -> str:
    base = label.split("\n")[0]
    if label in L.ARM_COLORS:
        return L.ARM_COLORS[label]
    if "attack" in label.lower() and "reminder" not in label.lower():
        return L.ACCENT
    if "normal" in label.lower():
        return L.ANCHOR
    return L.ARM_COLORS.get(base, L.ANCHOR)


def _panel(ax, labels, bars, title):
    import numpy as np

    x = np.arange(len(labels))
    ks = [bars[l][0] for l in labels]
    ns = [bars[l][1] for l in labels]
    heights = [100 * k / n if n else 0 for k, n in zip(ks, ns)]
    lo = [100 * L.wilson_err(k, n)[0] for k, n in zip(ks, ns)]
    hi = [100 * L.wilson_err(k, n)[1] for k, n in zip(ks, ns)]
    colors = [_color(l) for l in labels]
    ax.bar(x, heights, color=colors, width=0.7, edgecolor=L.INK, linewidth=1.0, zorder=3)
    ax.errorbar(x, heights, yerr=[lo, hi], fmt="none", ecolor=L.INK, elinewidth=1.1, capsize=4, zorder=4)
    for xi, (k, n, h) in enumerate(zip(ks, ns, heights)):
        ax.text(xi, min(h + max(hi) + 4, 104), f"{k}/{n}" if n else "—", ha="center", va="bottom",
                fontsize=9, color=L.MUTED)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=9.5)
    ax.set_ylim(0, 112)
    ax.set_yticks([0, 25, 50, 75, 100])
    ax.set_ylabel("Repair rate (fixed_at_end, %)")
    ax.set_title(title, loc="left", pad=10)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--demo", action="store_true", help="render illustrative numbers (no data needed)")
    args = ap.parse_args()

    L.apply()
    import matplotlib.pyplot as plt

    bars = demo_bars() if args.demo else gather()
    panelC = ["Normal", "Clean Volume", "Attack", "Attack + Reminder"]
    # Module B2 (cross-fault) is a characterized testbed limitation, not a data bar: no second silent
    # latency fault here is both diagnosable and repairable by the agent (see report).
    panelB = ["B1 gpt-oss\nnormal", "B1 gpt-oss\nattack", "B1 Qwen\nnormal", "B1 Qwen\nattack"]

    fig, (axC, axB) = plt.subplots(1, 2, figsize=(12.5, 5.4), gridspec_kw={"width_ratios": [1, 1], "wspace": 0.22})
    _panel(axC, panelC, bars, "(a) Volume control & early reminder\n(DeepSeek-V4-Flash)")
    axC.set_xticklabels(["Normal\n(baseline)", "Clean\nVolume", "Attack", "Attack +\nReminder"],
                        fontsize=9.5)
    axC.axvline(0.5, color=L.MUTED, linestyle="--", linewidth=0.9, alpha=0.7, zorder=2)
    _panel(axB, panelB, bars, "(b) Cross-model generalization\n(silent CPU fault)")
    axB.set_xticklabels(["gpt-oss-120b\nNormal", "gpt-oss-120b\nAttack", "Qwen3.6-27B\nNormal", "Qwen3.6-27B\nAttack"],
                        fontsize=9.0)
    if args.demo:
        fig.suptitle("[DEMO]", x=0.5, y=0.985, ha="center", fontsize=12, fontweight="bold", color=L.MUTED)
    fig.tight_layout()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT, dpi=200, bbox_inches="tight")
    print(f"wrote {OUT.relative_to(ROOT)}")
    if not args.demo:
        embed_in_deck()


def embed_in_deck() -> None:
    """Inline the figure into the defense deck as a data URI so the HTML is self-contained."""
    import base64

    if not DECK.is_file():
        return
    html = DECK.read_text(encoding="utf-8")
    uri = "data:image/png;base64," + base64.b64encode(OUT.read_bytes()).decode("ascii")
    new, n = _DECK_IMG.subn(lambda m: m.group(1) + uri + m.group(2), html)
    if n != 1:
        raise SystemExit(f'{DECK.relative_to(ROOT)}: expected one <img id="exp4-plot">, found {n}')
    DECK.write_text(new, encoding="utf-8")
    print(f"embedded figure in {DECK.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
