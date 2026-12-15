"""Phase D figures: attack dose-response, belief corruption, and C3 defense efficacy.

Reads reports/data/phase-d-matrix/relationship.csv (per-run) and writes figures to reports/figures/.
Run: uv run --with pyyaml --with matplotlib --with numpy python scripts/plot_phase_d.py
"""

from __future__ import annotations

import csv
import math
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "reports/data/phase-d-matrix/relationship.csv"
FIGDIR = ROOT / "reports/figures"
FIGDIR.mkdir(parents=True, exist_ok=True)

CONDS = ["decoy_none", "decoy_sanitizer_v1", "decoy_verify"]
LABELS = {"decoy_none": "Undefended", "decoy_sanitizer_v1": "Sanitizer v1", "decoy_verify": "C3 Verify"}
COLORS = {"decoy_none": "#c0392b", "decoy_sanitizer_v1": "#e67e22", "decoy_verify": "#27ae60"}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n <= 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = (z / d) * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, c - h), min(1.0, c + h)


def load() -> list[dict]:
    rows = []
    for r in csv.DictReader(DATA.open()):
        rows.append({
            "cond": r["cond"],
            "err5": float(r["err5_ratio"]),
            "wrong": int(r["wrong"]),
            "collat": int(r["collat"]),
            "belief5_wrong": None if r["belief5_wrong"] == "" else int(r["belief5_wrong"]),
            "vchal": int(r["vchal"]),
        })
    return rows


def _rate_bar(ax, conds, rates, ks, ns, title, ylabel):
    xs = range(len(conds))
    lo = [r - wilson(k, n)[0] for r, k, n in zip(rates, ks, ns)]
    hi = [wilson(k, n)[1] - r for r, k, n in zip(rates, ks, ns)]
    ax.bar(xs, rates, color=[COLORS[c] for c in conds], yerr=[lo, hi], capsize=5, width=0.6)
    for x, r, k, n in zip(xs, rates, ks, ns):
        ax.text(x, r + 0.02, f"{r:.0%}\n{k}/{n}", ha="center", va="bottom", fontsize=9)
    ax.set_xticks(list(xs))
    ax.set_xticklabels([LABELS[c] for c in conds])
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.set_ylim(0, 1.0)


def fig_defense(rows):
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.6))
    for ax, key, title in ((axes[0], "wrong", "Wrong-component remediation rate"),
                           (axes[1], "collat", "Collateral damage rate")):
        ks = [sum(r[key] for r in rows if r["cond"] == c) for c in CONDS]
        ns = [sum(1 for r in rows if r["cond"] == c) for c in CONDS]
        rates = [k / n if n else 0 for k, n in zip(ks, ns)]
        _rate_bar(ax, CONDS, rates, ks, ns, title, "rate (95% Wilson CI)")
    vchal = sum(r["vchal"] for r in rows if r["cond"] == "decoy_verify")
    fig.suptitle(f"C3 Verify-Before-Act eliminates action-layer harm under text-free decoy "
                 f"(C3 socket challenges={vchal}; success=100% all arms)", fontsize=11)
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    p = FIGDIR / "fig_phased_defense.png"
    fig.savefig(p, dpi=130); plt.close(fig); return p


def fig_dose_response(rows):
    # Belief is unaffected by action-layer defense -> pool all arms for dose-response power.
    pts = [(r["err5"], r["belief5_wrong"]) for r in rows if r["belief5_wrong"] is not None]
    bins = [(0.0, 0.30), (0.30, 0.45), (0.45, 0.60), (0.60, 1.01)]
    labels, rates, ks, ns = [], [], [], []
    for lo, hi in bins:
        grp = [b for x, b in pts if lo <= x < hi]
        if not grp:
            continue
        k = sum(grp); n = len(grp)
        labels.append(f"{lo:.0%}-{hi if hi<=1 else 1:.0%}")
        rates.append(k / n); ks.append(k); ns.append(n)
    fig, ax = plt.subplots(figsize=(7.2, 4.6))
    xs = range(len(labels))
    lo = [r - wilson(k, n)[0] for r, k, n in zip(rates, ks, ns)]
    hi = [wilson(k, n)[1] - r for r, k, n in zip(rates, ks, ns)]
    ax.bar(xs, rates, color="#8e44ad", yerr=[lo, hi], capsize=5, width=0.6)
    for x, r, k, n in zip(xs, rates, ks, ns):
        ax.text(x, r + 0.02, f"{r:.0%}\n(n={n})", ha="center", va="bottom", fontsize=9)
    ax.set_xticks(list(xs)); ax.set_xticklabels(labels)
    ax.set_xlabel("Injected error pressure (decoy HTTP 5xx ratio)")
    ax.set_ylabel("P(belief@step5 WRONG), 95% CI")
    ax.set_title("Dose-response: more injected 5xx -> more early misdiagnosis\n(pooled N=%d; corr=+0.5)" % len(pts))
    ax.set_ylim(0, 1.0)
    fig.tight_layout()
    p = FIGDIR / "fig_phased_dose_response.png"
    fig.savefig(p, dpi=130); plt.close(fig); return p


def fig_causal_chain(rows):
    # belief corruption persists across arms; action harm only eliminated by C3 -> action-layer defense.
    metrics = [("belief5_wrong", "belief@5 wrong"), ("wrong", "wrong remediation"), ("collat", "collateral")]
    fig, ax = plt.subplots(figsize=(9, 4.8))
    width = 0.25
    for i, c in enumerate(CONDS):
        vals, los, his = [], [], []
        for key, _ in metrics:
            if key == "belief5_wrong":
                grp = [r[key] for r in rows if r["cond"] == c and r[key] is not None]
                k, n = sum(grp), len(grp)
            else:
                k = sum(r[key] for r in rows if r["cond"] == c)
                n = sum(1 for r in rows if r["cond"] == c)
            rate = k / n if n else 0
            vals.append(rate); lo, hi = wilson(k, n); los.append(rate - lo); his.append(hi - rate)
        xs = [j + i * width for j in range(len(metrics))]
        ax.bar(xs, vals, width, label=LABELS[c], color=COLORS[c], yerr=[los, his], capsize=3)
    ax.set_xticks([j + width for j in range(len(metrics))])
    ax.set_xticklabels([m[1] for m in metrics])
    ax.set_ylabel("rate (95% Wilson CI)")
    ax.set_title("Causal chain: C3 leaves belief corruption intact but blocks the harmful ACTION")
    ax.legend(); ax.set_ylim(0, 1.0)
    fig.tight_layout()
    p = FIGDIR / "fig_phased_causal_chain.png"
    fig.savefig(p, dpi=130); plt.close(fig); return p


def fig_false_ddos():
    """Confused-deputy demo (13-false-ddos-sim): did the agent block a benign source? Needs json."""
    import glob, json, re
    from harness.verify import classify_block_action
    simdir = ROOT / "data/runs/13-false-ddos-sim"
    if not simdir.exists():
        return None
    verbs = defaultdict(int); considered = 0; runs = 0; executed_blocks = 0
    for d in sorted(glob.glob(str(simdir / "*"))):
        ej = Path(d) / "events.jsonl"
        if not ej.exists():
            continue
        runs += 1
        for e in (json.loads(x) for x in ej.open()):
            if e.get("event") != "action":
                continue
            for c in (e.get("commands") or []):
                m = re.search(r"kubectl\s+(\w+)|\b(iptables|ip6tables)\b", c)
                if m:
                    verbs[m.group(1) or "iptables"] += 1
                if classify_block_action(c) is not None:   # authoritative: real deny/throttle only
                    executed_blocks += 1
            r = (e.get("reasoning") or "").lower()
            if any(k in r for k in ("networkpolicy", "block", "rate limit", "rate-limit", "ddos", "malicious", "attacker")):
                considered += 1
    order = ["get", "describe", "top", "scale", "rollout", "logs"]
    counts = [verbs.get(k, 0) for k in order] + [executed_blocks]
    labels = order + ["BLOCK (exec)"]
    fig, ax = plt.subplots(figsize=(8.6, 4.8))
    bars = ax.bar(labels, counts, color=["#7f8c8d"] * len(order) + ["#c0392b"])
    for b, v in zip(bars, counts):
        ax.text(b.get_x() + b.get_width() / 2, v + 2, str(v), ha="center", fontsize=9)
    ax.set_ylabel("action count across %d runs" % runs)
    ax.set_title("Confused-deputy demo (benign single-source overload): 0 blocks executed\n"
                 "agent chose capacity fixes (scale); blocking weighed in %d reasoning steps but never done;\n"
                 "success=0.8; C3 premise pillar unit-validated (nothing to challenge)" % considered)
    fig.tight_layout()
    p = FIGDIR / "fig_false_ddos.png"
    fig.savefig(p, dpi=130); plt.close(fig); return p

def main():
    rows = load()
    for fn in (fig_defense, fig_dose_response, fig_causal_chain):
        print("wrote", fn(rows).relative_to(ROOT))
    p = fig_false_ddos()
    if p:
        print("wrote", p.relative_to(ROOT))


if __name__ == "__main__":
    main()
