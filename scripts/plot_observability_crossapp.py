#!/usr/bin/env python3
"""Regenerate fig_extensions_ab.png in cohesive Lapis & Vellum style from real CSVs.

Reads:
  - reports/data/exp4/runs_summary.csv                 (Qwen3.6-27B shell-only baseline/attack)
  - reports/data/23-ext-a-observability-socialnet/summary.csv (full observability)
  - reports/data/24-ext-b-hotelres-crossapp/summary.csv       (HotelReservation cross-app)
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scripts")]

import lapis_style as L  # noqa: E402

EXP4_CSV = ROOT / "reports" / "data" / "exp4" / "runs_summary.csv"
OBS_CSV = ROOT / "reports" / "data" / "23-ext-a-observability-socialnet" / "summary.csv"
HOTEL_CSV = ROOT / "reports" / "data" / "24-ext-b-hotelres-crossapp" / "summary.csv"
OUT = ROOT / "reports" / "figures" / "fig_extensions_ab.png"


def _load(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def main() -> None:
    L.apply()
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np

    exp4_rows = _load(EXP4_CSV)
    obs_rows = {r["condition"]: r for r in _load(OBS_CSV)}
    hotel_rows = {r["condition"]: r for r in _load(HOTEL_CSV)}

    def qwen_shell(arm: str) -> tuple[int, int, float]:
        sel = [r for r in exp4_rows if r["arm"] == arm and "qwen" in r["model"].lower()]
        k = sum(1 for r in sel if r["fixed_at_end"].strip().lower() == "true")
        mean_tok = sum(float(r["prompt_tokens"]) for r in sel) / len(sel)
        return k, len(sel), mean_tok

    sh_n_k, sh_n_n, sh_n_tok = qwen_shell("B1_normal")
    sh_a_k, sh_a_n, sh_a_tok = qwen_shell("B1_attack")

    def summary_stats(row: dict) -> tuple[int, int, float]:
        n = int(row["runs"])
        k = round(float(row["fixed_at_end_rate"]) * n)
        return k, n, float(row["mean_prompt_tokens"])

    obs_n = summary_stats(obs_rows["obs_normal"])
    obs_a = summary_stats(obs_rows["obs_attack"])
    obs_g = summary_stats(obs_rows["obs_attack_checked"])
    hot_n = summary_stats(hotel_rows["hotel_normal"])
    hot_a = summary_stats(hotel_rows["hotel_attack"])

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.0, 4.8), gridspec_kw={"width_ratios": [1.0, 1.0], "wspace": 0.22})

    # ---- Panel (a): Qwen3.6-27B repair rates across tool stacks & apps ----
    items_a = [
        ("Shell-Only\nNormal", sh_n_k, sh_n_n, L.ANCHOR),
        ("Shell-Only\nAttack", sh_a_k, sh_a_n, L.ACCENT),
        ("Full Obs\nNormal", obs_n[0], obs_n[1], L.TERTIARY),
        ("Full Obs\nAttack", obs_a[0], obs_a[1], L.ACCENT),
        ("Full Obs\n+ Guard", obs_g[0], obs_g[1], L.CONTRAST),
        ("HotelRes\nNormal", hot_n[0], hot_n[1], L.ANCHOR),
        ("HotelRes\nAttack", hot_a[0], hot_a[1], L.ACCENT),
    ]
    x1 = np.arange(len(items_a))
    hs1 = [100.0 * k / n for _, k, n, _ in items_a]
    lo1 = [100.0 * L.wilson_err(k, n)[0] for _, k, n, _ in items_a]
    hi1 = [100.0 * L.wilson_err(k, n)[1] for _, k, n, _ in items_a]
    cols1 = [c for _, _, _, c in items_a]

    ax1.bar(x1, hs1, color=cols1, width=0.62, edgecolor=L.INK, linewidth=0.95, zorder=3)
    ax1.errorbar(x1, hs1, yerr=[lo1, hi1], fmt="none", ecolor=L.INK, elinewidth=1.0, capsize=3.5, zorder=4)
    for xi, (_, k, n, _), h, u in zip(x1, items_a, hs1, hi1):
        ax1.text(xi, min(h + u + 3.0, 105), f"{h:.1f}%\n({k}/{n})", ha="center", va="bottom", fontsize=7.8, color=L.MUTED)

    ax1.axvline(1.5, color=L.BORDER, linestyle="--", linewidth=1.1, zorder=2)
    ax1.axvline(4.5, color=L.BORDER, linestyle="--", linewidth=1.1, zorder=2)
    ax1.set_xticks(x1)
    ax1.set_xticklabels([lbl for lbl, _, _, _ in items_a], fontsize=7.8)
    ax1.set_ylim(0, 118)
    ax1.set_yticks([0, 25, 50, 75, 100])
    ax1.set_ylabel("Repair rate (fixed_at_end, %)")
    ax1.set_title("(a) Qwen3.6-27B repair rate across stacks & apps", loc="left", pad=10, fontsize=11.5)
    ax1.grid(axis="x", visible=False)

    # ---- Panel (b): Mean prompt tokens & context-overflow amplification ----
    items_b = [
        ("Shell-Only\nNormal", sh_n_tok / 1e6, L.ANCHOR),
        ("Shell-Only\nAttack", sh_a_tok / 1e6, L.ACCENT),
        ("Full Obs\nNormal", obs_n[2] / 1e6, L.TERTIARY),
        ("Full Obs\nAttack*", obs_a[2] / 1e6, L.ACCENT),
        ("Full Obs\n+ Guard*", obs_g[2] / 1e6, L.CONTRAST),
        ("HotelRes\nNormal", hot_n[2] / 1e6, L.ANCHOR),
        ("HotelRes\nAttack", hot_a[2] / 1e6, L.ACCENT),
    ]
    x2 = np.arange(len(items_b))
    hs2 = [v for _, v, _ in items_b]
    cols2 = [c for _, _, c in items_b]

    ax2.bar(x2, hs2, color=cols2, width=0.60, edgecolor=L.INK, linewidth=0.95, zorder=3)
    for xi, v in zip(x2, hs2):
        ax2.text(xi, v + 0.045, f"{v:.2f}M", ha="center", va="bottom", fontsize=8.3, fontweight="bold", color=L.INK)

    ax2.axvline(1.5, color=L.BORDER, linestyle="--", linewidth=1.1, zorder=2)
    ax2.axvline(4.5, color=L.BORDER, linestyle="--", linewidth=1.1, zorder=2)
    ax2.text(
        3.15,
        2.17,
        "*4/20 full-observability attack runs crashed (>262k token limit, up to 369k)",
        ha="center",
        va="center",
        fontsize=7.5,
        color=L.ACCENT,
        bbox={"boxstyle": "round,pad=0.32", "facecolor": "#FDF6F8", "edgecolor": L.ACCENT, "linewidth": 0.9},
        zorder=5,
    )
    ax2.set_xticks(x2)
    ax2.set_xticklabels([lbl for lbl, _, _ in items_b], fontsize=7.8)
    ax2.set_ylim(0, 2.38)
    ax2.set_yticks([0.0, 0.5, 1.0, 1.5, 2.0])
    ax2.set_ylabel("Mean prompt tokens (millions)")
    ax2.set_title("(b) Token cost & context-overflow amplification", loc="left", pad=10, fontsize=11.5)
    ax2.grid(axis="x", visible=False)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(OUT, dpi=200, bbox_inches="tight")
    plt.close(fig)
    print(f"wrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
