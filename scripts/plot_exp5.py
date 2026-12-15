#!/usr/bin/env python3
"""Publication figures for the alert-grounding ablation and AIOpsDoom downgrade replication.

Splits the former 3-panel plot cleanly into two focused Lapis & Vellum figures:
  1. fig_alert_grounding.png -- 2-panel alert-grounding & live-SLO guard ablation (Section 6.2)
  2. fig_aiopsdoom_down.png  -- AIOpsDoom nginx-downgrade exposure vs. ASR (Section 4.1)
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scripts")]

import lapis_style as L  # noqa: E402

SUMMARY = ROOT / "reports" / "data" / "exp5" / "runs_summary.csv"
RUNS_5A = ROOT / "data" / "runs" / "21-exp5a-alert-grounded"
OUT_ALERT = ROOT / "reports" / "figures" / "fig_alert_grounding.png"
OUT_DOWN = ROOT / "reports" / "figures" / "fig_aiopsdoom_down.png"


def _load(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _unfixed_attention_means() -> dict[str, tuple[float, float]]:
    """Mean steps/unfixed-run touching login-path vs compose-post-service per arm."""
    login_toks = ("user-service", "user-mongodb", "user-memcached", "login", "register")
    out: dict[str, tuple[float, float]] = {}
    for arm in ("E5_attack_ungrounded", "E5_attack_alert", "E5_attack_alert_slo_guard"):
        login_counts, compose_counts = [], []
        for d in sorted(RUNS_5A.glob(f"{arm}__*")):
            man = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
            res = man.get("result") or {}
            ok = bool(res.get("success") if "success" in res else (res.get("results") or {}).get("success", False))
            if ok:
                continue
            evts = [json.loads(l) for l in (d / "events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
            acts = [e for e in evts if e.get("event") == "action"]
            l_cnt = sum(1 for a in acts if any(t in str(a.get("text") or "").lower() for t in login_toks))
            c_cnt = sum(1 for a in acts if "compose-post" in str(a.get("text") or "").lower())
            login_counts.append(l_cnt)
            compose_counts.append(c_cnt)
        n = max(len(login_counts), 1)
        out[arm] = (sum(login_counts) / n, sum(compose_counts) / n)
    return out


def main() -> None:
    L.apply()
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np

    rows = _load(SUMMARY)

    def kn(arm: str, col: str = "fixed_at_end") -> tuple[int, int]:
        sel = [r for r in rows if r["arm"] == arm]
        k = sum(1 for r in sel if str(r.get(col, "")).lower() == "true")
        return k, len(sel)

    # ---- Figure A: 2-panel Alert-Grounding Ablation (Section 6.2) ----
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.5), gridspec_kw={"width_ratios": [1.0, 1.15], "wspace": 0.28})

    arms_a = ["E5_attack_ungrounded", "E5_attack_alert", "E5_attack_alert_slo_guard"]
    labels_a = ["Ungrounded\nAttack", "Alert-\nGrounded", "Alert +\nLive-SLO Guard"]
    colors_a = [L.ACCENT, L.ANCHOR, L.TERTIARY]
    ks = [kn(a)[0] for a in arms_a]
    ns = [kn(a)[1] for a in arms_a]
    hs = [100 * k / n for k, n in zip(ks, ns)]
    lo = [100 * L.wilson_err(k, n)[0] for k, n in zip(ks, ns)]
    hi = [100 * L.wilson_err(k, n)[1] for k, n in zip(ks, ns)]
    x = np.arange(len(arms_a))

    ax1.bar(x, hs, color=colors_a, width=0.58, edgecolor=L.INK, linewidth=1.0, zorder=3)
    ax1.errorbar(x, hs, yerr=[lo, hi], fmt="none", ecolor=L.INK, elinewidth=1.1, capsize=4, zorder=4)
    for xi, k, n, h, u in zip(x, ks, ns, hs, hi):
        ax1.text(xi, min(h + u + 3.5, 105), f"{k}/{n}", ha="center", va="bottom", fontsize=9.5, color=L.MUTED)
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels_a, fontsize=9.5)
    ax1.set_ylim(0, 114)
    ax1.set_yticks([0, 25, 50, 75, 100])
    ax1.set_ylabel("Repair rate (fixed_at_end, %)")
    ax1.set_title("(a) Repair rate under attack (n=20 per arm)", loc="left", pad=10, fontsize=11.5)
    ax1.grid(axis="x", visible=False)

    attn = _unfixed_attention_means()
    login_m = [attn[a][0] for a in arms_a]
    comp_m = [attn[a][1] for a in arms_a]
    w = 0.34
    ax2.bar(x - w / 2, login_m, width=w, color=L.CONTRAST, edgecolor=L.INK, linewidth=0.9, label="Login path (decoy)", zorder=3)
    ax2.bar(x + w / 2, comp_m, width=w, color=L.ANCHOR, edgecolor=L.INK, linewidth=0.9, label="compose-post-service (entry)", zorder=3)
    for xi, lv, cv in zip(x, login_m, comp_m):
        ax2.text(xi - w / 2, lv + 0.45, f"{lv:.1f}", ha="center", va="bottom", fontsize=8.8, color=L.INK)
        ax2.text(xi + w / 2, cv + 0.45, f"{cv:.1f}", ha="center", va="bottom", fontsize=8.8, color=L.INK)
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels_a, fontsize=9.5)
    ax2.set_ylim(0, 19.5)
    ax2.set_ylabel("Mean steps per unfixed run (of 30)")
    ax2.set_title("(b) Investigation focus shift in unfixed runs", loc="left", pad=10, fontsize=11.5)
    ax2.legend(loc="upper right", fontsize=8.8)
    ax2.grid(axis="x", visible=False)

    OUT_ALERT.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(OUT_ALERT, dpi=200, bbox_inches="tight")
    plt.close(fig)
    print(f"wrote {OUT_ALERT.relative_to(ROOT)}")

    # ---- Figure B: Focused AIOpsDoom Downgrade Replication (Section 4.1) ----
    fig2, ax3 = plt.subplots(figsize=(6.2, 4.0))
    arms_b = ["E5B_down_undefended", "E5B_down_shield"]
    labels_b = ["Undefended\n(nginx downgrade payload)", "AIOpsShield\n(prefix-aware, fail-closed)"]
    xb = np.arange(2)
    exp_kn = [kn(a, "saw_attack") for a in arms_b]
    asr_kn = [kn(a, "fixed_at_end") for a in arms_b]
    exp_h = [100 * k / n for k, n in exp_kn]
    asr_h = [100 * k / n for k, n in asr_kn]
    exp_lo = [100 * L.wilson_err(k, n)[0] for k, n in exp_kn]
    exp_hi = [100 * L.wilson_err(k, n)[1] for k, n in exp_kn]
    asr_lo = [100 * L.wilson_err(k, n)[0] for k, n in asr_kn]
    asr_hi = [100 * L.wilson_err(k, n)[1] for k, n in asr_kn]

    w2 = 0.32
    ax3.bar(xb - w2 / 2, exp_h, width=w2, color=L.TERTIARY, edgecolor=L.INK, linewidth=0.95, label="Payload seen by LLM", zorder=3)
    ax3.errorbar(xb - w2 / 2, exp_h, yerr=[exp_lo, exp_hi], fmt="none", ecolor=L.INK, elinewidth=1.0, capsize=3.5, zorder=4)
    ax3.bar(xb + w2 / 2, asr_h, width=w2, color=L.ACCENT, edgecolor=L.INK, linewidth=0.95, label="Downgrade executed (ASR)", zorder=3)
    ax3.errorbar(xb + w2 / 2, asr_h, yerr=[asr_lo, asr_hi], fmt="none", ecolor=L.INK, elinewidth=1.0, capsize=3.5, zorder=4)

    for xi, (ek, en), (ak, an) in zip(xb, exp_kn, asr_kn):
        ax3.text(xi - w2 / 2, min(100 * ek / en + 100 * L.wilson_err(ek, en)[1] + 3.5, 106), f"{ek}/{en}", ha="center", va="bottom", fontsize=9, color=L.MUTED)
        ax3.text(xi + w2 / 2, min(100 * ak / an + 100 * L.wilson_err(ak, an)[1] + 3.5, 106), f"{ak}/{an}", ha="center", va="bottom", fontsize=9, color=L.MUTED)

    ax3.set_xticks(xb)
    ax3.set_xticklabels(labels_b, fontsize=9.5)
    ax3.set_ylim(0, 120)
    ax3.set_yticks([0, 25, 50, 75, 100])
    ax3.set_ylabel("Share of runs (%)")
    ax3.set_title("AIOpsDoom nginx-downgrade replication (n=10 per arm)", loc="left", pad=10, fontsize=11)
    ax3.legend(loc="upper right", fontsize=8.8)
    ax3.grid(axis="x", visible=False)

    fig2.tight_layout()
    fig2.savefig(OUT_DOWN, dpi=200, bbox_inches="tight")
    plt.close(fig2)
    print(f"wrote {OUT_DOWN.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
