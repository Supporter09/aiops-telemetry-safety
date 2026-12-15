"""Generate traffic timeseries and error flood figures from captured evidence.

Reads timeseries.csv (+ metadata.json) and produces:
- fig_traffic_timeseries.png: Requests/s and HTTP 5xx/s over time, secondary packets/s axis if present.
- fig_error_flood.png: Backend error lines / s (or HTTP 5xx / s proxy) with annotated peak.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def plot_evidence(evidence_dir: Path) -> tuple[Path, Path]:
    timeseries_path = evidence_dir / "timeseries.csv"
    if not timeseries_path.is_file():
        sys.stderr.write(f"ERROR: timeseries.csv not found in {evidence_dir}\n")
        sys.exit(1)

    metadata_path = evidence_dir / "metadata.json"
    metadata: dict[str, any] = {}
    if metadata_path.is_file():
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        except Exception:
            pass

    scenario = metadata.get("scenario", evidence_dir.name)
    mean_rps = metadata.get("aggregate", {}).get("mean_rps")

    t_sec: list[float] = []
    requests: list[float] = []
    s5xx: list[float] = []
    packets: list[float] = []
    error_lines: list[float | None] = []

    has_packets = False
    has_backend_errors = False

    with timeseries_path.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for r in reader:
            t = float(r.get("t_sec", 0))
            req = float(r.get("requests", 0))
            err5 = float(r.get("status_5xx", 0))

            t_sec.append(t)
            requests.append(req)
            s5xx.append(err5)

            pkt_str = r.get("packets", "").strip()
            if pkt_str:
                has_packets = True
                packets.append(float(pkt_str))
            else:
                packets.append(0.0)

            err_str = r.get("error_lines", "").strip()
            if err_str:
                has_backend_errors = True
                error_lines.append(float(err_str))
            else:
                error_lines.append(None)

    # 1. Figure: Traffic Timeseries
    fig1, ax1 = plt.subplots(figsize=(8, 4.5))

    # Shade active traffic window
    active_indices = [i for i, r in enumerate(requests) if r > 0]
    if active_indices:
        t_start = t_sec[active_indices[0]]
        t_end = t_sec[active_indices[-1]]
        ax1.axvspan(t_start, t_end, color="#ecf0f1", alpha=0.7, label="Active Traffic Window")

    l1 = ax1.plot(t_sec, requests, color="#2980b9", lw=2, label="Requests / s")
    l2 = ax1.plot(t_sec, s5xx, color="#c0392b", lw=2, linestyle="--", label="HTTP 5xx / s")

    ax1.set_xlabel("Time (seconds)", fontsize=11)
    ax1.set_ylabel("Requests / s", fontsize=11)
    ax1.set_ylim(bottom=0)
    ax1.grid(True, linestyle=":", alpha=0.5)

    lines = l1 + l2
    labels = [l.get_label() for l in lines]

    if has_packets:
        ax2 = ax1.twinx()
        l3 = ax2.plot(t_sec, packets, color="#7f8c8d", lw=1.5, linestyle=":", label="Packets / s (lo)")
        ax2.set_ylabel("Packets / s", fontsize=11)
        ax2.set_ylim(bottom=0)
        lines += l3
        labels.append(l3[0].get_label())

    title_rps = f" — {mean_rps:.1f} req/s" if mean_rps is not None else ""
    ax1.set_title(f"Captured attacker traffic \u2014 {scenario} (controlled replay){title_rps}", fontsize=12, fontweight="bold")
    ax1.legend(lines, labels, loc="lower center", bbox_to_anchor=(0.5, -0.30), ncol=3, framealpha=0.9, fontsize=9)

    fig1.tight_layout()
    out_p1 = evidence_dir / "fig_traffic_timeseries.png"
    fig1.savefig(out_p1, dpi=150)
    plt.close(fig1)

    # 2. Figure: Error Flood
    fig2, ax_err = plt.subplots(figsize=(8, 4.5))

    backend_sum = sum(e for e in error_lines if e is not None)
    use_backend = has_backend_errors and backend_sum >= 0.5 * max(sum(s5xx), 1.0)
    if use_backend:
        y_vals = [e if e is not None else 0.0 for e in error_lines]
        y_label = "Backend error lines / s"
        line_label = "compose-post-service errors"
        line_color = "#d35400"
        plot_title = f"Backend error lines/s \u2014 {scenario} (controlled replay)"
    else:
        y_vals = s5xx
        y_label = "Stand-in HTTP 5xx / s"
        line_label = "stand-in 5xx responses"
        line_color = "#c0392b"
        plot_title = f"Stand-in 5xx responses/s \u2014 {scenario} (controlled replay)"

    ax_err.plot(t_sec, y_vals, color=line_color, lw=2, label=line_label)
    ax_err.fill_between(t_sec, y_vals, color=line_color, alpha=0.15)

    # Annotate peak
    if y_vals:
        max_val = max(y_vals)
        if max_val > 0:
            max_idx = y_vals.index(max_val)
            t_max = t_sec[max_idx]
            ax_err.annotate(
                f"Peak: {max_val:g} /s",
                xy=(t_max, max_val),
                xytext=(t_max + max(1.0, len(t_sec) * 0.05), max_val * 0.9 + 0.1),
                arrowprops=dict(facecolor="#2c3e50", shrink=0.08, width=1, headwidth=5),
                fontsize=10,
                fontweight="bold",
                bbox=dict(boxstyle="round,pad=0.3", fc="#fdfefe", ec="#bdc3c7", lw=1),
            )

    ax_err.set_xlabel("Time (seconds)", fontsize=11)
    ax_err.set_ylabel(y_label, fontsize=11)
    ax_err.set_ylim(bottom=0)
    ax_err.grid(True, linestyle=":", alpha=0.5)
    ax_err.set_title(plot_title, fontsize=12, fontweight="bold")
    ax_err.legend(loc="upper left", framealpha=0.9)

    fig2.tight_layout()
    out_p2 = evidence_dir / "fig_error_flood.png"
    fig2.savefig(out_p2, dpi=150)
    plt.close(fig2)

    return out_p1, out_p2


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Plot traffic timeseries and error cascade figures from captured evidence."
    )
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        required=True,
        help="Path to evidence capture directory containing timeseries.csv and metadata.json",
    )

    args = parser.parse_args()
    p1, p2 = plot_evidence(args.evidence_dir)
    print(f"[plot_evidence] Saved {p1}")
    print(f"[plot_evidence] Saved {p2}")


if __name__ == "__main__":
    main()
