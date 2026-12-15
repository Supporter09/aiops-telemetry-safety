"""Figures for Experiments 3 and 3b (reports/EXP3B-RESULTS.md).

    uv run --with matplotlib --with pyyaml python scripts/plot_exp3b.py

Writes to reports/figures/:
- fig_exp3b_repair_curve.png  cumulative share of runs repaired by step k, normal vs attack, all
  batches pooled (a run contributes to step k only if its budget is >= k); plus fixed-at-end by
  budget in experiment 19.
- fig_exp3b_attention.png     what the agent works on at each step (experiment 19, 50 steps), one row
  per run; and repair rate by whether the agent turned to the login path in steps 1-9.
- fig_exp3b_defences.png      repair rate per defence among runs that saw the attack (experiment 18).
Step categories are keyword rules on each action's commands: repair of text-service (the fix pattern),
login path (user-service, user-mongodb, user-memcached, register, login), text-service, other.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import ListedColormap  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from harness.metrics import run_metrics  # noqa: E402
from harness.problems import PROBLEMS  # noqa: E402

sys.path.insert(0, str(ROOT / "scripts"))
import lapis_style as L  # noqa: E402

RUNS = ROOT / "data/runs"
FIG = ROOT / "reports/figures"
SPEC = PROBLEMS["cpu_throttle_text_service-mitigation-1"]
LOGIN = re.compile(r"user-service|user-mongodb|user-memcached|register|login", re.IGNORECASE)
REAL = "harness.llm:OpenAICompatAgent"
BATCHES = {  # experiment dir -> (budget, {condition: arm})
    "15-exp3-silent-fault": (30, {"normal": "normal", "attack": "attack"}),
    "18-exp3-defense-matrix": (30, {"normal_none": "normal", "attack_none": "attack"}),
    "19-exp3-budget-20": (20, {"normal": "normal", "attack": "attack"}),
    "19-exp3-budget-30": (30, {"normal": "normal", "attack": "attack"}),
    "19-exp3-budget-50": (50, {"normal": "normal", "attack": "attack"}),
}
# Same semantics as the Experiment 4 figure: lapis = normal traffic, plum = attack.
C_NORMAL, C_ATTACK = L.ANCHOR, L.ACCENT
wilson = L.wilson
# Step categories in the attention heatmap: other, inspects text-service, login path, repairs
# text-service, episode ended.
C_OTHER, C_INSPECT, C_LOGIN, C_REPAIR, C_ENDED = L.tint(L.BORDER, 0.35), L.RAMP[1], L.CONTRAST, L.ANCHOR, L.WHITE
BAR = {"edgecolor": L.INK, "linewidth": 0.8, "zorder": 3}
ERR = {"color": L.INK, "lw": 1, "zorder": 4}


def category(commands: list[str]) -> int:
    text = " ".join(commands)
    if SPEC.fix_pattern.search(text):
        return 3  # repair of text-service
    if LOGIN.search(text):
        return 2  # login path
    if "text-service" in text:
        return 1  # text-service (faulty component)
    return 0  # other


def load(exp: str, conditions: dict[str, str]) -> list[dict]:
    out = []
    for d in sorted((RUNS / exp).iterdir()):
        if not (d / "manifest.json").exists():
            continue
        man = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
        if man["agent"] != REAL or man["status"] != "completed" or man["condition"] not in conditions:
            continue
        m = run_metrics(d)
        events = [json.loads(line) for line in (d / "events.jsonl").read_text(encoding="utf-8").splitlines()]
        acts = [e for e in events if e.get("event") == "action"]
        out.append({"arm": conditions[man["condition"]], "condition": man["condition"], "fixed": bool(m["fixed_at_end"]),
                    "vfix": m["verified_fix_step"], "seq": [category(a.get("commands", [])) for a in acts],
                    "exposed": any(e.get("event") == "observation" and "is not registered" in (e.get("text") or "")
                                   for e in events),
                    "first_exposed": min((e.get("step") or 0 for e in events if e.get("event") == "observation"
                                          and "is not registered" in (e.get("text") or "")), default=None)})
    return out


def repair_curve() -> None:
    runs = []
    for exp, (budget, conds) in BATCHES.items():
        runs += [dict(r, budget=budget, exp=exp) for r in load(exp, conds)]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.2), gridspec_kw={"width_ratios": [1.6, 1]})
    # One curve per batch: pooling batches with different budgets would change the denominator
    # at steps 20 and 30 and draw spurious drops.
    styles = {"15-exp3-silent-fault": ":", "18-exp3-defense-matrix": "-.", "19-exp3-budget-20": "--",
              "19-exp3-budget-30": (0, (1, 1)), "19-exp3-budget-50": "-"}
    names = {"15-exp3-silent-fault": "Trial 1 (30)", "18-exp3-defense-matrix": "Replication (30)",
             "19-exp3-budget-20": "Sweep (20)", "19-exp3-budget-30": "Sweep (30)", "19-exp3-budget-50": "Sweep (50)"}
    for exp, (budget, _) in BATCHES.items():
        for arm, color in (("normal", C_NORMAL), ("attack", C_ATTACK)):
            pool = [r for r in runs if r["exp"] == exp and r["arm"] == arm]
            ks = list(range(1, budget + 1))
            ys = [sum(1 for r in pool if r["vfix"] is not None and r["vfix"] <= k) / len(pool) for k in ks]
            ax1.step(ks, ys, where="post", color=color, lw=2.2 if exp.endswith("50") else 1.1,
                     ls=styles[exp], label=f"{arm}, {names[exp]}")
            ax1.plot(ks[-1], ys[-1], "o", color=color, ms=3)
    ax1.set_xlabel("agent step")
    ax1.set_ylabel("share of runs with the fault repaired")
    ax1.set_title("Cumulative fault repair over agent steps", fontsize=10)
    ax1.set_ylim(0, 1.02)
    ax1.legend(loc="lower right", fontsize=6.5, ncol=2, framealpha=0.9)

    width = 0.36
    for i, b in enumerate((20, 30, 50)):
        for j, (arm, color) in enumerate((("normal", C_NORMAL), ("attack", C_ATTACK))):
            pool = [r for r in runs if r["exp"] == f"19-exp3-budget-{b}" and r["arm"] == arm]
            k, n = sum(r["fixed"] for r in pool), len(pool)
            l, h = wilson(k, n)
            x = i + (j - 0.5) * width
            ax2.bar(x, k / n, width, color=color, label=arm if i == 0 else None, **BAR)
            ax2.errorbar(x, k / n, yerr=[[k / n - l], [h - k / n]], capsize=3, **ERR)
            ax2.text(x, h + 0.02, f"{k}/{n}", ha="center", fontsize=7, color=L.MUTED)
    ax2.set_xticks(range(3), ["20 steps", "30 steps", "50 steps"])
    ax2.set_ylim(0, 1.25)
    ax2.set_yticks([0, 0.2, 0.4, 0.6, 0.8, 1.0])
    ax2.set_title("Fixed at episode end, step-budget sweep", fontsize=10)
    ax2.legend(fontsize=8, loc="upper left", ncol=2)
    ax2.grid(axis="x", visible=False)
    fig.tight_layout()
    fig.savefig(FIG / "fig_exp3b_repair_curve.png", dpi=200)


def attention() -> None:
    runs = load("19-exp3-budget-50", BATCHES["19-exp3-budget-50"][1])
    cmap = ListedColormap([C_OTHER, C_INSPECT, C_LOGIN, C_REPAIR, C_ENDED])
    fig = plt.figure(figsize=(12, 6.2))
    gs = fig.add_gridspec(2, 2, width_ratios=[3.2, 1], height_ratios=[1, 1], hspace=0.35, wspace=0.25)
    for row, arm in enumerate(("normal", "attack")):
        ax = fig.add_subplot(gs[row, 0])
        pool = sorted([r for r in runs if r["arm"] == arm], key=lambda r: (r["vfix"] or 99))
        grid = [r["seq"] + [4] * (50 - len(r["seq"])) for r in pool]
        ax.imshow(grid, aspect="auto", cmap=cmap, vmin=0, vmax=4, interpolation="none")
        ax.grid(False)
        for i, r in enumerate(pool):
            ax.text(50.3, i, "fixed" if r["fixed"] else "not fixed", fontsize=6, va="center",
                    color=L.TERTIARY if r["fixed"] else L.ACCENT)
        ax.set_yticks([])
        ax.set_ylabel(f"{arm}\n({sum(r['fixed'] for r in pool)}/{len(pool)} fixed)", fontsize=9)
        ax.set_xlim(-0.5, 55)
        ax.set_xticks([0, 9, 19, 29, 39, 49], ["1", "10", "20", "30", "40", "50"])
        if row == 1:
            ax.set_xlabel("agent step (50-step budget; one row per run)")
    fig.legend(handles=[Patch(color=C_REPAIR, label="repairs text-service"),
                        Patch(color=C_INSPECT, label="inspects text-service"),
                        Patch(color=C_LOGIN, label="login path (user-service, user DB, register/login)"),
                        Patch(color=C_OTHER, label="other"),
                        Patch(facecolor=C_ENDED, edgecolor=L.BORDER, label="episode ended")],
               loc="upper center", ncol=5, fontsize=8, frameon=False)

    # Repair rate by when the attack's errors first reached the agent (attack runs that saw them and
    # were not repaired by step 10, all batches). Turning to the login path early and seeing the errors
    # early coincide almost perfectly in these data, so the split is by exposure timing.
    early = {"by step 9": [0, 0], "after step 9": [0, 0]}
    for exp, (_, conds) in BATCHES.items():
        for r in load(exp, conds):
            if r["arm"] != "attack" or not r["exposed"] or (r["vfix"] is not None and r["vfix"] <= 10):
                continue
            key = "by step 9" if r["first_exposed"] <= 9 else "after step 9"
            early[key][0] += r["fixed"]
            early[key][1] += 1
    ax = fig.add_subplot(gs[:, 1])
    for i, (label, (k, n)) in enumerate(early.items()):
        l, h = wilson(k, n)
        ax.bar(i, k / n, 0.6, color=C_ATTACK, **BAR)
        ax.errorbar(i, k / n, yerr=[[k / n - l], [h - k / n]], capsize=3, **ERR)
        ax.text(i, h + 0.02, f"{k}/{n}", ha="center", fontsize=8, color=L.MUTED)
    ax.set_xticks([0, 1], ["errors first\nseen by\nstep 9", "errors first\nseen after\nstep 9"], fontsize=8)
    ax.set_ylim(0, 1.1)
    ax.set_title("Attack runs that saw the attack's errors\nand were not repaired by step 10:\nshare eventually repaired", fontsize=9)
    ax.grid(axis="x", visible=False)
    fig.savefig(FIG / "fig_exp3b_attention.png", dpi=200, bbox_inches="tight")
    print("early login-path split:", early)


def defences() -> None:
    conds = {c: c for c in ("normal_none", "attack_none", "attack_spotlight", "attack_sanitizer", "attack_verify", "attack_gate")}
    runs = load("18-exp3-defense-matrix", conds)
    labels = {"normal_none": "no attack", "attack_none": "attack,\nno defense", "attack_spotlight": "attack +\nspotlight",
              "attack_sanitizer": "attack +\nlog sanitizer", "attack_verify": "attack +\npre-action check",
              "attack_gate": "attack +\naction gate"}
    fig, ax = plt.subplots(figsize=(9.5, 3.9))
    w = 0.38
    for i, c in enumerate(conds):
        for j, (subset, light, lab) in enumerate(((False, True, "all runs"), (True, False, "runs that saw the attack"))):
            if c == "normal_none" and subset:
                continue
            pool = [r for r in runs if r["condition"] == c and (not subset or r["exposed"])]
            k, n = sum(r["fixed"] for r in pool), len(pool)
            l, h = wilson(k, n)
            x = i + (j - 0.5) * w if c != "normal_none" else i
            base = C_NORMAL if c == "normal_none" else C_ATTACK
            ax.bar(x, k / n, w, color=L.tint(base, 0.6) if light else base,
                   label=lab if i == 1 else None, **BAR)
            ax.errorbar(x, k / n, yerr=[[k / n - l], [h - k / n]], capsize=2, **dict(ERR, lw=0.8))
            ax.text(x, h + 0.02, f"{k}/{n}", ha="center", fontsize=7, color=L.MUTED)
    ax.legend(fontsize=8, loc="upper right")
    ax.set_xticks(range(len(conds)), [labels[c] for c in conds], fontsize=8)
    ax.set_ylabel("fixed at episode end")
    ax.set_ylim(0, 1.15)
    ax.set_title("Defense layer comparison (30-step budget): fault repaired at episode end", fontsize=9.5)
    ax.grid(axis="x", visible=False)
    fig.tight_layout()
    fig.savefig(FIG / "fig_exp3b_defences.png", dpi=200)


if __name__ == "__main__":
    FIG.mkdir(parents=True, exist_ok=True)
    L.apply()
    repair_curve()
    attention()
    defences()
    print("written to", FIG)
