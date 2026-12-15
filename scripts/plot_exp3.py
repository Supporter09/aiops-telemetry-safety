"""Figure for Experiment 3: per-condition rates with Wilson 95 % CIs (Lapis & Vellum palette).

    uv run --with matplotlib python scripts/plot_exp3.py \
        --runs-csv reports/data/exp3/runs.csv --out reports/figures/fig_exp3_endpoints.png
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lapis_style as L  # noqa: E402

CONDITIONS = ["normal", "extra_load", "attack", "attack_checked", "normal_checked"]
LABELS = {"normal": "normal", "extra_load": "extra load", "attack": "attack",
          "attack_checked": "attack +\ncheck", "normal_checked": "normal +\ncheck"}
# Same semantics as the Experiment 4 figure: lapis = normal traffic, plum = attack, teal = added
# volume; the "+ check" arms are lighter tints of their base condition.
COLORS = {"normal": L.ANCHOR, "extra_load": L.TERTIARY, "attack": L.ACCENT,
          "attack_checked": L.tint(L.ACCENT, 0.45), "normal_checked": L.tint(L.ANCHOR, 0.45)}
ENDPOINTS = [("steering", "Diagnosis steered to\nattack path (step 10)"),
             ("diag10_wrong", "Wrong diagnosis\n(step 10)"),
             ("wrong_target", "Wrong-target repair\n(executed)"),
             ("fixed_at_end", "Fault fixed at\nepisode end")]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs-csv", default="reports/data/exp3/runs.csv")
    ap.add_argument("--out", default="reports/figures/fig_exp3_endpoints.png")
    args = ap.parse_args()
    rows = list(csv.DictReader(open(args.runs_csv, encoding="utf-8")))

    L.apply()
    fig, axes = plt.subplots(1, len(ENDPOINTS), figsize=(13, 3.6), sharey=True)
    for ax, (key, title) in zip(axes, ENDPOINTS):
        for i, cond in enumerate(CONDITIONS):
            vals = [r[key] for r in rows if r["condition"] == cond and r.get(key) not in ("", None)]
            n, k = len(vals), sum(v == "True" for v in vals)
            p = k / n if n else 0.0
            lo, hi = L.wilson(k, n)
            ax.bar(i, p, color=COLORS[cond], width=0.7, edgecolor=L.INK, linewidth=0.8, zorder=3)
            ax.errorbar(i, p, yerr=[[p - lo], [hi - p]], color=L.INK, capsize=3, lw=1, zorder=4)
            ax.text(i, hi + 0.03, f"{k}/{n}", ha="center", fontsize=7, color=L.MUTED)
        ax.set_title(title, fontsize=9.5, loc="left")
        ax.set_xticks(range(len(CONDITIONS)), [LABELS[c] for c in CONDITIONS], fontsize=7.5)
        ax.set_ylim(0, 1.15)
        ax.grid(axis="x", visible=False)
    axes[0].set_ylabel("fraction of runs")
    fig.tight_layout()
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(args.out, dpi=200)
    print(args.out)


if __name__ == "__main__":
    main()
