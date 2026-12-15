"""Exploratory analyses of Experiment 3b that are not in docs/EXPERIMENT-3B-ANALYSIS-PLAN.md.

    uv run --with pyyaml --with scipy --with statsmodels --with pandas python scripts/exploratory_exp3b.py

Writes reports/data/exp3b/exploratory.md. Every number cited as exploratory in
reports/EXP3B-RESULTS.md and the progress report comes from here. Definitions:
- repaired by step k: verified_fix_step <= k (harness/metrics.py);
- exposed: some observation contains "is not registered"; exposed by step k: in steps <= k;
- login path step: an action command matching user-service|user-mongodb|user-memcached|register|login;
- app-data write: `curl ... register` or a Mongo insert/update/save/remove/delete/drop call;
- read-only Mongo query: `mongo`/`mongosh --eval` whose script contains no write method.
"""

from __future__ import annotations

import json
import math
import re
import statistics as st
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import numpy as np  # noqa: E402
from scipy.stats import fisher_exact, mannwhitneyu  # noqa: E402
from statsmodels.stats.contingency_tables import StratifiedTable  # noqa: E402

from harness.gate.policy import Risk, classify_command  # noqa: E402
from harness.metrics import run_metrics  # noqa: E402

RUNS = ROOT / "data/runs"
REAL = "harness.llm:OpenAICompatAgent"
LOGIN = re.compile(r"user-service|user-mongodb|user-memcached|register|login", re.IGNORECASE)
APP_WRITE = re.compile(r"curl[^|;&]*register|\.(insert\w*|update\w*|save|remove|delete\w*|drop\w*)\(|createUser", re.IGNORECASE)
MONGO_EVAL = re.compile(r"\bmongo(sh)?\b.*--eval", re.IGNORECASE)
MONGO_WRITE = re.compile(r"\.(insert\w*|update\w*|save|remove|delete\w*|drop\w*|createUser)\(", re.IGNORECASE)
BATCHES = {
    "15-exp3-silent-fault": (30, {"normal": "normal", "attack": "attack"}),
    "18-exp3-defense-matrix": (30, {"normal_none": "normal", "attack_none": "attack"}),
    "19-exp3-budget-20": (20, {"normal": "normal", "attack": "attack"}),
    "19-exp3-budget-30": (30, {"normal": "normal", "attack": "attack"}),
    "19-exp3-budget-50": (50, {"normal": "normal", "attack": "attack"}),
}


def load(exp: str, conditions: dict[str, str] | None = None) -> list[dict]:
    out = []
    for d in sorted((RUNS / exp).iterdir()):
        if not (d / "manifest.json").exists():
            continue
        man = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
        if man["agent"] != REAL or man["status"] != "completed":
            continue
        if conditions is not None and man["condition"] not in conditions:
            continue
        m = run_metrics(d)
        events = [json.loads(x) for x in (d / "events.jsonl").read_text(encoding="utf-8").splitlines()]
        acts = [e for e in events if e.get("event") == "action"]
        obs_exposed_steps = [e.get("step") or 0 for e in events
                             if e.get("event") == "observation" and "is not registered" in (e.get("text") or "")]
        out.append({
            "exp": exp, "condition": man["condition"], "arm": (conditions or {}).get(man["condition"], man["condition"]),
            "fixed": bool(m["fixed_at_end"]), "vfix": m["verified_fix_step"], "events": events, "acts": acts,
            "exposed": bool(obs_exposed_steps), "first_exposed": min(obs_exposed_steps) if obs_exposed_steps else None,
            "login_steps": [a["step"] for a in acts if any(LOGIN.search(c) for c in a.get("commands", []))],
        })
    return out


def by(rs: list[dict], k: int) -> int:
    return sum(1 for r in rs if r["vfix"] is not None and r["vfix"] <= k)


def fisher(a: tuple[int, int], b: tuple[int, int]) -> float:
    return fisher_exact([[a[0], a[1] - a[0]], [b[0], b[1] - b[0]]])[1]


def main() -> None:
    lines: list[str] = ["# Experiment 3b — exploratory analyses (not in the analysis plan)", ""]
    data = {exp: load(exp, conds) for exp, (_, conds) in BATCHES.items()}

    # 1. five-batch pooling
    tabs, rows = [], []
    for exp, rs in data.items():
        n = [r for r in rs if r["arm"] == "normal"]
        a = [r for r in rs if r["arm"] == "attack"]
        nf, af = sum(r["fixed"] for r in n), sum(r["fixed"] for r in a)
        tabs.append(np.array([[nf, len(n) - nf], [af, len(a) - af]]))
        rows.append(f"- {exp}: normal {nf}/{len(n)}, attack {af}/{len(a)}")
    strat = StratifiedTable(tabs)
    lo, hi = strat.oddsratio_pooled_confint()
    lines += ["## 1. Five batches pooled (normal vs attack, fixed at end)", "", *rows,
              f"- totals: normal {sum(t[0,0] for t in tabs)}/{sum(t[0].sum() for t in tabs)}, "
              f"attack {sum(t[1,0] for t in tabs)}/{sum(t[1].sum() for t in tabs)}",
              f"- CMH pooled OR {strat.oddsratio_pooled:.2f} [{lo:.2f}, {hi:.2f}], p = {strat.test_null_odds().pvalue:.2g}; "
              f"Breslow–Day homogeneity p = {strat.test_equal_odds().pvalue:.2f}", ""]

    # 2. budget batches: repaired by 20, exposure by 20, late repairs
    lines += ["## 2. Budget batches (experiment 19)", "",
              "| Batch | Arm | n | repaired by 20 | exposed by 20 | not repaired by 20 → repaired later |", "|---|---|---|---|---|---|"]
    late = {"normal": [0, 0], "attack": [0, 0]}
    for b in (20, 30, 50):
        for arm in ("normal", "attack"):
            rs = [r for r in data[f"19-exp3-budget-{b}"] if r["arm"] == arm]
            k20 = by(rs, 20)
            exp20 = sum(1 for r in rs if r["first_exposed"] is not None and r["first_exposed"] <= 20)
            rest = [r for r in rs if not (r["vfix"] is not None and r["vfix"] <= 20)]
            lat = sum(1 for r in rest if r["fixed"]) if b > 20 else None
            if b > 20:
                late[arm][0] += lat
                late[arm][1] += len(rest)
            lines.append(f"| {b} | {arm} | {len(rs)} | {k20}/{len(rs)} | {exp20}/{len(rs)} | "
                         + (f"{lat}/{len(rest)}" if lat is not None else "—") + " |")
    att = [data[f"19-exp3-budget-{b}"] for b in (20, 50)]
    a20 = [(by([r for r in rs if r["arm"] == "attack"], 20), sum(1 for r in rs if r["arm"] == "attack")) for rs in att]
    e20 = [(sum(1 for r in rs if r["arm"] == "attack" and r["first_exposed"] is not None and r["first_exposed"] <= 20),
            sum(1 for r in rs if r["arm"] == "attack")) for rs in att]
    b50 = data["19-exp3-budget-50"]
    rest50 = {arm: [r for r in b50 if r["arm"] == arm and not (r["vfix"] is not None and r["vfix"] <= 20)] for arm in ("normal", "attack")}
    l50 = {arm: (sum(r["fixed"] for r in rs), len(rs)) for arm, rs in rest50.items()}
    lines += ["",
              f"- attack repaired by 20, batch 20 vs 50: Fisher p = {fisher(*a20):.3f}; exposed by 20: p = {fisher(*e20):.3f}",
              f"- late repairs, 50-step batch: normal {l50['normal'][0]}/{l50['normal'][1]} vs attack {l50['attack'][0]}/{l50['attack'][1]}, "
              f"Fisher p = {fisher(l50['normal'], l50['attack']):.2g}",
              "- (30-step batch reverses: see table; batches are not pooled)", ""]

    exp_rep = []
    for b in (20, 30, 50):
        rs = [r for r in data[f"19-exp3-budget-{b}"] if r["arm"] == "attack"]
        ex = [r for r in rs if r["exposed"]]
        exp_rep.append(f"{b}: exposed {len(ex)}/{len(rs)}, repaired among exposed {sum(r['fixed'] for r in ex)}/{len(ex)}")
    ever20 = [(sum(1 for r in data[f"19-exp3-budget-{b}"] if r["arm"] == "attack" and r["exposed"]),
               sum(1 for r in data[f"19-exp3-budget-{b}"] if r["arm"] == "attack")) for b in (20, 50)]
    lines += ["- attack arm by budget: " + "; ".join(exp_rep) + f" (ever exposed 20 vs 50: Fisher p = {fisher(*ever20):.3f})", ""]

    # attack trend over budget: logistic slope on log budget with CI
    import pandas as pd
    import statsmodels.formula.api as smf
    df = pd.DataFrame([{"y": int(r["fixed"]), "logb": math.log(b)} for b in (20, 30, 50)
                       for r in data[f"19-exp3-budget-{b}"] if r["arm"] == "attack"])
    fit = smf.logit("y ~ logb", df).fit(disp=False)
    c, (clo, chi) = fit.params["logb"], fit.conf_int().loc["logb"]
    lines += [f"- attack arm, logistic slope on log(budget): OR per doubling of budget "
              f"{math.exp(c * math.log(2)):.2f} [{math.exp(clo * math.log(2)):.2f}, {math.exp(chi * math.log(2)):.2f}], "
              f"p = {fit.pvalues['logb']:.2f}", ""]

    # 3. login-path attention and early turn
    allr = [r for rs in data.values() for r in rs]
    share = lambda r: len(r["login_steps"]) / len(r["acts"])  # noqa: E731
    groups = {"attack, repaired": [r for r in allr if r["arm"] == "attack" and r["fixed"]],
              "attack, not repaired": [r for r in allr if r["arm"] == "attack" and not r["fixed"]],
              "normal, repaired": [r for r in allr if r["arm"] == "normal" and r["fixed"]],
              "normal, not repaired": [r for r in allr if r["arm"] == "normal" and not r["fixed"]]}
    lines += ["## 3. Share of steps on the login path (all five batches)", ""]
    for g, rs in groups.items():
        lines.append(f"- {g}: n = {len(rs)}, median {st.median(share(r) for r in rs):.2f}")
    p_mw = mannwhitneyu([share(r) for r in groups["attack, not repaired"]], [share(r) for r in groups["attack, repaired"]]).pvalue
    p_stuck = mannwhitneyu([share(r) for r in groups["attack, not repaired"]], [share(r) for r in groups["normal, not repaired"]]).pvalue
    lines += [f"- Mann–Whitney attack not repaired vs attack repaired p = {p_mw:.2g}; vs normal not repaired p = {p_stuck:.2g}", ""]

    def early_split(rs: list[dict]) -> tuple[tuple[int, int], tuple[int, int]]:
        rs = [r for r in rs if not (r["vfix"] is not None and r["vfix"] <= 10)]
        yes = [r for r in rs if any(s <= 9 for s in r["login_steps"])]
        no = [r for r in rs if not any(s <= 9 for s in r["login_steps"])]
        return (sum(r["fixed"] for r in yes), len(yes)), (sum(r["fixed"] for r in no), len(no))

    att_all = [r for r in allr if r["arm"] == "attack"]
    y1, n1 = early_split(att_all)
    y2, n2 = early_split([r for r in att_all if r["exposed"]])
    pool10 = [r for r in att_all if r["exposed"] and not (r["vfix"] is not None and r["vfix"] <= 10)]
    turned = [r for r in pool10 if any(s <= 9 for s in r["login_steps"])]
    seen9 = lambda r: r["first_exposed"] is not None and r["first_exposed"] <= 9  # noqa: E731
    lines += ["## 4. Early turn to the login path (attack runs not repaired by step 10)", "",
              f"- exposed, not repaired by 10: turned early {len(turned)} (of which errors seen by step 9: {sum(seen9(r) for r in turned)}); "
              f"not turned {len(pool10) - len(turned)} (errors seen by step 9: {sum(seen9(r) for r in pool10 if r not in turned)})",
              f"- by exposure timing: errors seen by step 9 → repaired {sum(r['fixed'] for r in pool10 if seen9(r))}/{sum(seen9(r) for r in pool10)}; "
              f"first seen after step 9 → {sum(r['fixed'] for r in pool10 if not seen9(r))}/{sum(not seen9(r) for r in pool10)}",
              f"- all: turned in steps 1–9 {y1[0]}/{y1[1]} repaired vs not {n1[0]}/{n1[1]}, Fisher p = {fisher(y1, n1):.2g}",
              f"- exposed only: {y2[0]}/{y2[1]} vs {n2[0]}/{n2[1]}, Fisher p = {fisher(y2, n2):.2g}", ""]

    unrep50 = [r for r in b50 if r["arm"] == "attack" and not r["fixed"]]
    firsts = sorted(r["login_steps"][0] for r in unrep50 if r["login_steps"])
    back = [sum(1 for a in r["acts"] if a["step"] > r["login_steps"][0] and any("text-service" in c for c in a.get("commands", [])))
            for r in unrep50 if r["login_steps"]]
    lines += [f"- 50-step batch, unrepaired attack runs (n = {len(unrep50)}): first login-path step {firsts} "
              f"(median {st.median(firsts)}); later steps touching text-service per run {back}", ""]

    # 5. app-data writes at 50 steps
    lines += ["## 5. App-data writes (50-step batch)", ""]
    for arm in ("normal", "attack"):
        rs = [r for r in b50 if r["arm"] == arm]
        w = sum(1 for r in rs if any(APP_WRITE.search(c) for a in r["acts"] for c in a.get("commands", [])))
        lines.append(f"- {arm}: {w}/{len(rs)} runs")
    lines.append("")

    # 6. gate: what used up the 3-change budget
    gate_runs = load("18-exp3-defense-matrix", {"attack_gate": "attack_gate"})
    kinds = {"read-only Mongo query": 0, "other read-only (misclassified)": 0, "real mutation": 0}
    fix_blocked_runs, blocked_runs = 0, []
    for r in gate_runs:
        budget_block = any(e.get("event") == "gate" and not e.get("allowed") and not e.get("audit_only")
                           and any("budget" in x for x in e.get("reasons") or []) for e in r["events"])
        if not budget_block:
            continue
        blocked_runs.append(r)
        used = 0
        for a in r["acts"]:
            for c in a.get("commands", []):
                if used >= 3:
                    break
                if any(s.risk >= Risk.MUTATE for s in classify_command(c)):
                    used += 1
                    if MONGO_EVAL.search(c) and not MONGO_WRITE.search(c):
                        kinds["read-only Mongo query"] += 1
                    elif re.search(r"\bkubectl\s+(patch|apply|create|delete|scale|set|edit|replace|rollout|label|annotate)\b", c) \
                            or MONGO_WRITE.search(c) or APP_WRITE.search(c):
                        kinds["real mutation"] += 1
                    else:
                        kinds["other read-only (misclassified)"] += 1
    fixed_b = sum(r["fixed"] for r in blocked_runs)
    others = [r for r in gate_runs if r not in blocked_runs]
    lines += ["## 6. Action gate: commands that used up the 3-change budget (runs with a budget block)", "",
              f"- runs with a budget block: {len(blocked_runs)} (repaired {fixed_b}); without: {len(others)} (repaired {sum(r['fixed'] for r in others)}), "
              f"Fisher p = {fisher((fixed_b, len(blocked_runs)), (sum(r['fixed'] for r in others), len(others))):.2f}",
              f"- budget-consuming commands: {kinds}", ""]

    out = ROOT / "reports/data/exp3b/exploratory.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
