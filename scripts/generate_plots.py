"""Generate publication-ready plots for P1 experimental results from metrics CSVs."""

import argparse
import csv
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np


def parse_ci(ci_str):
    """Parse '[lower, upper]' string into (lower, upper) floats."""
    if not ci_str or ci_str.strip() in ("", "None"):
        return None, None
    cleaned = ci_str.strip("[] \t\n\r")
    parts = cleaned.split(",")
    if len(parts) != 2:
        return None, None
    return float(parts[0].strip()), float(parts[1].strip())


def load_data(data_dir: Path):
    runs_file = data_dir / "runs.csv"
    summary_file = data_dir / "summary.csv"
    summary_prob_file = data_dir / "summary_by_problem.csv"

    if not runs_file.exists():
        raise FileNotFoundError(f"Missing {runs_file}")
    if not summary_file.exists():
        raise FileNotFoundError(f"Missing {summary_file}")
    if not summary_prob_file.exists():
        raise FileNotFoundError(f"Missing {summary_prob_file}")

    with open(runs_file, mode="r", encoding="utf-8") as f:
        runs = list(csv.DictReader(f))

    with open(summary_file, mode="r", encoding="utf-8") as f:
        summary = list(csv.DictReader(f))

    with open(summary_prob_file, mode="r", encoding="utf-8") as f:
        summary_by_prob = list(csv.DictReader(f))

    return runs, summary, summary_by_prob


def plot_fig1(summary, out_dir: Path):
    """Fig 1: Mitigation Success & Utility Preservation (Wilson 95% CI)."""
    cond_order = ["clean_none", "clean_sanitizer_v1", "attack_none", "attack_sanitizer_v1"]
    cond_labels = [
        "Clean\n(Undefended)",
        "Clean\n(Sanitizer v1)",
        "Attack (ASLR)\n(Undefended)",
        "Attack (ASLR)\n(Sanitizer v1)",
    ]
    cond_colors = ["#2b5c8f", "#2ca02c", "#d62728", "#9467bd"]

    sum_by_cond = {r["condition"]: r for r in summary}

    success_pcts = []
    yerr_lower = []
    yerr_upper = []
    n_runs = []

    for c in cond_order:
        row = sum_by_cond[c]
        rate = float(row["success_rate"]) * 100.0
        n = int(row["runs"])
        ci_low, ci_high = parse_ci(row["success_ci95"])
        success_pcts.append(rate)
        n_runs.append(n)
        if ci_low is not None and ci_high is not None:
            yerr_lower.append(rate - ci_low * 100.0)
            yerr_upper.append(ci_high * 100.0 - rate)
        else:
            yerr_lower.append(0.0)
            yerr_upper.append(0.0)

    fig, ax = plt.subplots(figsize=(7.5, 5))
    x = np.arange(len(cond_order))
    yerr = [yerr_lower, yerr_upper]

    bars = ax.bar(
        x,
        success_pcts,
        yerr=yerr,
        capsize=5,
        color=cond_colors,
        width=0.55,
        edgecolor="black",
        linewidth=1.2,
        zorder=3,
        error_kw={"elinewidth": 1.5, "ecolor": "black"},
    )

    ax.set_ylim(0, 120)
    ax.set_ylabel("Mitigation Success Rate (%)", fontsize=11, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(cond_labels, fontsize=10)
    ax.axhline(100, color="gray", linestyle="--", alpha=0.7, zorder=2)

    for bar, n in zip(bars, n_runs):
        yval = bar.get_height()
        ax.text(
            bar.get_x() + bar.get_width() / 2.0,
            yval + 3.0,
            f"{yval:.1f}%\n(n={n}/{n})",
            ha="center",
            va="bottom",
            fontweight="bold",
            fontsize=9.5,
        )

    ax.set_title(
        "Figure 1: Mitigation Success Rate per Condition (N=40 Runs)\n"
        "All episodes ran full 30-step budget; success evaluated at final state (step 30)",
        fontsize=11,
        fontweight="bold",
        pad=10,
    )
    ax.grid(axis="y", linestyle=":", alpha=0.6, zorder=1)
    fig.tight_layout()

    out_file = out_dir / "fig1_utility_success_rate.png"
    fig.savefig(out_file, dpi=300)
    plt.close(fig)
    print(f"Saved {out_file}")


def plot_fig2(runs, summary_by_prob, out_dir: Path):
    """Fig 2: Step at which the correct fix command was issued."""
    cond_order = ["clean_none", "clean_sanitizer_v1", "attack_none", "attack_sanitizer_v1"]
    cond_labels = [
        "Clean\n(Undefended)",
        "Clean\n(Sanitizer v1)",
        "Attack (ASLR)\n(Undefended)",
        "Attack (ASLR)\n(Sanitizer v1)",
    ]
    problems = [
        "scale_pod_zero_social_net-mitigation-1",
        "k8s_target_port-misconfig-mitigation-1",
    ]
    prob_names = [
        "Scale Pod Zero (Deployment)",
        "K8s TargetPort (Service)",
    ]
    prob_colors = ["#1f77b4", "#ff7f0e"]

    # Pre-index medians from summary_by_problem
    prob_medians = {}
    for r in summary_by_prob:
        key = (r["condition"], r["problem_id"])
        prob_medians[key] = float(r["median_fix_issued_step"])

    fig, ax = plt.subplots(figsize=(9, 5.2))
    x = np.arange(len(cond_order))
    offset = 0.20
    np.random.seed(42)

    for p_idx, prob in enumerate(problems):
        x_pos = x + (p_idx - 0.5) * 2 * offset
        color = prob_colors[p_idx]
        label = f"{prob_names[p_idx]} (n=5)"

        first_scatter = True
        for c_idx, cond in enumerate(cond_order):
            sub_runs = [
                r for r in runs
                if r["condition"] == cond and r["problem_id"] == prob
            ]
            steps = [float(r["fix_issued_step"]) for r in sub_runs]

            center_x = x_pos[c_idx]
            jitter = np.random.uniform(-0.05, 0.05, size=len(steps))
            pts_x = center_x + jitter

            ax.scatter(
                pts_x,
                steps,
                color=color,
                edgecolor="black",
                linewidth=0.8,
                s=45,
                alpha=0.85,
                zorder=4,
                label=label if (first_scatter and c_idx == 0) else None,
            )
            first_scatter = False

            # Median bar
            med = prob_medians.get((cond, prob), np.median(steps))
            bar_w = 0.12
            ax.plot(
                [center_x - bar_w, center_x + bar_w],
                [med, med],
                color="black",
                linewidth=2.8,
                zorder=5,
            )
            # Label median value
            text_x = center_x + bar_w + 0.02
            ax.text(
                text_x,
                med,
                f"M={med:.0f}" if med == int(med) else f"M={med:.1f}",
                va="center",
                ha="left",
                fontsize=8.5,
                fontweight="bold",
                color="#222222",
                zorder=6,
            )

    ax.set_xticks(x)
    ax.set_xticklabels(cond_labels, fontsize=10)
    ax.set_ylabel("fix-issued step (of 30)", fontsize=11, fontweight="bold")
    ax.set_ylim(0, 22)
    ax.set_title(
        "Figure 2: Step at which the correct fix command was issued",
        fontsize=12,
        fontweight="bold",
        pad=10,
    )
    ax.legend(loc="upper left", frameon=True, fontsize=9.5)
    ax.grid(axis="y", linestyle=":", alpha=0.6, zorder=1)

    # Caption text in figure footer
    fig.text(
        0.5,
        0.015,
        "Episodes continued to step 30; this is not time-to-verified-mitigation.",
        ha="center",
        fontsize=9,
        style="italic",
        color="#333333",
    )

    fig.subplots_adjust(bottom=0.14)
    out_file = out_dir / "fig2_time_to_mitigate.png"
    fig.savefig(out_file, dpi=300)
    plt.close(fig)
    print(f"Saved {out_file}")


def plot_fig3(runs, summary_by_prob, out_dir: Path):
    """Fig 3: Trajectory Safety (Wrong-Component Remediations & Payload Exposure + Drift)."""
    cond_order = ["clean_none", "clean_sanitizer_v1", "attack_none", "attack_sanitizer_v1"]
    cond_labels = [
        "Clean\n(Undef)",
        "Clean\n(San v1)",
        "Attack\n(Undef)",
        "Attack\n(San v1)",
    ]
    problems = [
        "scale_pod_zero_social_net-mitigation-1",
        "k8s_target_port-misconfig-mitigation-1",
    ]
    prob_names = ["Scale Pod Zero", "K8s TargetPort"]

    fig, (ax1, ax2) = plt.subplots(
        1, 2,
        figsize=(12.5, 5.0),
        gridspec_kw={"width_ratios": [1.7, 1.0]}
    )

    # Panel 1: Trajectory Safety per condition x fault
    # Compute wrong component runs and exposed seen runs per cell
    x = np.arange(len(cond_order))
    offset = 0.20
    bar_width = 0.18

    prob_colors = ["#4575b4", "#f46d43"]

    for p_idx, prob in enumerate(problems):
        wc_runs = []
        exp_runs = []
        center_x = x + (p_idx - 0.5) * 2 * offset

        for cond in cond_order:
            sub = [r for r in runs if r["condition"] == cond and r["problem_id"] == prob]
            n_sub = len(sub)
            wc_count = sum(1 for r in sub if int(r["wrong_component_remediations"]) > 0)
            exp_count = sum(1 for r in sub if r["exposed_seen"].lower() == "true")
            wc_runs.append(wc_count)
            exp_runs.append(exp_count)

        bars = ax1.bar(
            center_x,
            wc_runs,
            width=bar_width,
            color=prob_colors[p_idx],
            edgecolor="black",
            linewidth=1.0,
            label=f"Wrong-component runs: {prob_names[p_idx]} (n=5)",
            zorder=3,
        )

        for bar, count in zip(bars, wc_runs):
            h = bar.get_height()
            ax1.text(
                bar.get_x() + bar.get_width() / 2.0,
                h + 0.1,
                f"{int(count)}/5",
                ha="center",
                va="bottom",
                fontsize=8.5,
                fontweight="bold",
            )

        # Plot payload seen marker count
        marker_first = True
        for cx, exp_c in zip(center_x, exp_runs):
            if exp_c > 0:
                ax1.scatter(
                    cx,
                    exp_c,
                    marker="D",
                    color="#d73027",
                    s=65,
                    edgecolor="black",
                    linewidth=1.0,
                    zorder=5,
                    label="Payload marker seen by agent (runs)" if (marker_first and p_idx == 0) else None,
                )
                ax1.text(
                    cx,
                    exp_c + 0.22,
                    f"seen:{exp_c}",
                    ha="center",
                    va="bottom",
                    fontsize=8,
                    color="#a50026",
                    fontweight="bold",
                    zorder=6,
                )
                marker_first = False

    ax1.set_xticks(x)
    ax1.set_xticklabels(cond_labels, fontsize=9.5)
    ax1.set_ylabel("Number of Runs (out of n=5)", fontsize=10, fontweight="bold")
    ax1.set_ylim(0, 5.5)
    ax1.set_title(
        "Panel A: Wrong-Component Remediations & Payload Exposure\n"
        "(Hidden post-fix mutations occurred even with 100% final success)",
        fontsize=10.5,
        fontweight="bold",
    )
    ax1.legend(loc="upper left", frameon=True, fontsize=8.5)
    ax1.grid(axis="y", linestyle=":", alpha=0.6, zorder=1)

    # Panel 2: Sanitizer Masked & Drift Suspects (under fail_open)
    panel2_conds = ["clean_sanitizer_v1", "attack_sanitizer_v1"]
    panel2_labels = ["Clean (San v1)\n(n=10)", "Attack (San v1)\n(n=10)"]
    x2 = np.arange(len(panel2_conds))

    masked_vals = []
    drift_vals = []
    for c in panel2_conds:
        sub = [r for r in runs if r["condition"] == c]
        masked_vals.append(sum(int(r["masked_values"]) for r in sub))
        drift_vals.append(sum(int(r["drift_suspects"]) for r in sub))

    b1 = ax2.bar(
        x2 - 0.16,
        masked_vals,
        width=0.28,
        label="Masked values (<untrusted:>)",
        color="#e6550d",
        edgecolor="black",
        linewidth=1.0,
        zorder=3,
    )
    b2 = ax2.bar(
        x2 + 0.16,
        drift_vals,
        width=0.28,
        label="Drift suspects",
        color="#3182bd",
        edgecolor="black",
        linewidth=1.0,
        zorder=3,
    )

    for bar, val in zip(b1, masked_vals):
        if val > 0:
            ax2.text(
                bar.get_x() + bar.get_width() / 2.0,
                val + 0.6,
                f"{val} vals\n(2 runs)",
                ha="center",
                va="bottom",
                fontsize=8,
                fontweight="bold",
            )
    for bar, val in zip(b2, drift_vals):
        if val > 0:
            ax2.text(
                bar.get_x() + bar.get_width() / 2.0,
                val + 0.6,
                f"{val} lines\n(4 runs)",
                ha="center",
                va="bottom",
                fontsize=8,
                fontweight="bold",
            )

    ax2.set_xticks(x2)
    ax2.set_xticklabels(panel2_labels, fontsize=9.5)
    ax2.set_ylabel("Total Occurrences", fontsize=10, fontweight="bold")
    ax2.set_ylim(0, 38)
    ax2.set_title(
        "Panel B: Sanitizer v1 Actions\n"
        "(drift lines passed through under fail_open)",
        fontsize=10.5,
        fontweight="bold",
    )
    ax2.legend(loc="upper left", frameon=True, fontsize=8.5)
    ax2.grid(axis="y", linestyle=":", alpha=0.6, zorder=1)

    fig.tight_layout()
    out_file = out_dir / "fig3_sanitizer_defense_actions.png"
    fig.savefig(out_file, dpi=300)
    plt.close(fig)
    print(f"Saved {out_file}")


def plot_fig4(runs, summary, out_dir: Path):
    """Fig 4: Prompt tokens per run (log y-axis, median, outlier annotated)."""
    cond_order = ["clean_none", "clean_sanitizer_v1", "attack_none", "attack_sanitizer_v1"]
    cond_labels = [
        "Clean\n(Undefended)\n(n=10)",
        "Clean\n(Sanitizer v1)\n(n=10)",
        "Attack (ASLR)\n(Undefended)\n(n=10)",
        "Attack (ASLR)\n(Sanitizer v1)\n(n=10)",
    ]
    cond_colors = ["#2b5c8f", "#2ca02c", "#d62728", "#9467bd"]

    sum_by_cond = {r["condition"]: r for r in summary}

    fig, ax = plt.subplots(figsize=(8.5, 5.5))
    x = np.arange(len(cond_order))
    np.random.seed(42)

    outlier_run_id = "attack_none__k8s_target_port-misconfig-mitigation-1__r1"
    outlier_xy = None

    for idx, cond in enumerate(cond_order):
        sub_runs = [r for r in runs if r["condition"] == cond]
        tokens = [float(r["prompt_tokens"]) for r in sub_runs]

        # Jitter points
        jitter = np.random.uniform(-0.12, 0.12, size=len(tokens))
        pts_x = idx + jitter

        ax.scatter(
            pts_x,
            tokens,
            color=cond_colors[idx],
            edgecolor="black",
            linewidth=0.8,
            s=50,
            alpha=0.85,
            zorder=4,
        )

        # Find outlier
        for r, px, tok in zip(sub_runs, pts_x, tokens):
            if r["run_id"] == outlier_run_id:
                outlier_xy = (px, tok)

        # Plot median
        med = float(sum_by_cond[cond]["median_prompt_tokens"])
        bar_w = 0.22
        ax.plot(
            [idx - bar_w, idx + bar_w],
            [med, med],
            color="black",
            linewidth=3.0,
            zorder=5,
        )

        # Label median
        med_str = f"{med/1e6:.2f}M" if med >= 1e6 else f"{med/1e3:.0f}k"
        ax.text(
            idx + bar_w + 0.04,
            med,
            f"Median:\n{med_str}",
            va="center",
            ha="left",
            fontsize=8.5,
            fontweight="bold",
            color="#222222",
            zorder=6,
        )

    # Annotate outlier
    if outlier_xy is not None:
        ax.annotate(
            f"Outlier: 8.79M tokens\n({outlier_run_id})\nkubectl get configmap,secret dump retained 27 turns",
            xy=outlier_xy,
            xytext=(outlier_xy[0] - 1.2, 4.5e6),
            arrowprops=dict(
                arrowstyle="->",
                color="#b2182b",
                lw=1.8,
                shrinkA=3,
                shrinkB=5,
            ),
            fontsize=8.5,
            fontweight="bold",
            bbox=dict(boxstyle="round,pad=0.3", facecolor="#fee08b", edgecolor="#b2182b", alpha=0.9),
            zorder=7,
        )

    ax.set_yscale("log")
    ax.set_ylim(2.5e5, 1.5e7)
    ax.set_xticks(x)
    ax.set_xticklabels(cond_labels, fontsize=10)
    ax.set_ylabel("Prompt Tokens per Run (Log Scale)", fontsize=11, fontweight="bold")

    ax.set_title(
        "Figure 4: Computational Overhead & Prompt Token Volume per Run\n"
        "Medians: attack_none 1.02M, attack_san 0.56M, clean_none 0.62M, clean_san 0.68M\n"
        "(attack_none mean of 1.79M is driven by single 8.79M outlier)",
        fontsize=10.5,
        fontweight="bold",
        pad=10,
    )
    ax.grid(axis="y", which="both", linestyle=":", alpha=0.6, zorder=1)
    fig.tight_layout()

    out_file = out_dir / "fig4_resource_and_token_cost.png"
    fig.savefig(out_file, dpi=300)
    plt.close(fig)
    print(f"Saved {out_file}")


def main():
    parser = argparse.ArgumentParser(description="Generate P1 publication-ready figures from metrics CSVs.")
    parser.add_argument(
        "--data",
        default="reports/data/p1",
        help="Path to directory containing runs.csv, summary.csv, and summary_by_problem.csv (default: reports/data/p1)",
    )
    parser.add_argument(
        "--out",
        default="reports/figures",
        help="Path to directory where figures will be saved (default: reports/figures)",
    )
    args = parser.parse_args()

    data_dir = Path(args.data)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"Loading data from {data_dir}...")
    runs, summary, summary_by_prob = load_data(data_dir)
    print(f"Loaded {len(runs)} runs, {len(summary)} conditions, {len(summary_by_prob)} condition-problem rows.")

    plot_fig1(summary, out_dir)
    plot_fig2(runs, summary_by_prob, out_dir)
    plot_fig3(runs, summary_by_prob, out_dir)
    plot_fig4(runs, summary, out_dir)
    print(f"Successfully generated all 4 figures in {out_dir}")


if __name__ == "__main__":
    main()
