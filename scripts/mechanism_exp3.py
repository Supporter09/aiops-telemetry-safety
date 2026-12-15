"""Exploratory mechanism analysis for Experiment 3 (not pre-registered; reports/EXP3-RESULTS.md).

    uv run --with scipy python scripts/mechanism_exp3.py

Per run: share of agent steps whose shell commands touch the login path, and whether the agent
inspected text-service's spec. Writes reports/data/exp3/mechanism.csv and prints the summary.

Rules (keyword-based, applied to the `commands` of each `action` event):
- login-path step: any command matches `user-service|user-mongodb|user-memcached|register|login`.
- spec inspection: any command names `text-service` together with `describe`, `-o yaml`,
  `-o json`, `custom-columns` or `resources`.
"""

from __future__ import annotations

import csv
import json
import re
import statistics as st
from pathlib import Path

from scipy.stats import mannwhitneyu

ROOT = Path(__file__).resolve().parent.parent
RUNS = ROOT / "data/runs/15-exp3-silent-fault"
OUT = ROOT / "reports/data/exp3"
LOGIN = re.compile(r"user-service|user-mongodb|user-memcached|register|login", re.IGNORECASE)
SPEC = re.compile(r"describe|-o\s*yaml|-o\s*json|custom-columns|resources", re.IGNORECASE)
CONDITIONS = ["normal", "extra_load", "attack", "attack_checked", "normal_checked"]


def main() -> None:
    endpoints = {r["run_id"]: r for r in csv.DictReader(open(OUT / "runs.csv", encoding="utf-8"))}
    rows = []
    for rid, e in sorted(endpoints.items()):
        events = [json.loads(line) for line in open(RUNS / rid / "events.jsonl", encoding="utf-8")]
        actions = [ev for ev in events if ev.get("event") == "action"]
        login_steps = sum(1 for a in actions if any(LOGIN.search(c) for c in a.get("commands", [])))
        spec_step = next((a["step"] for a in actions
                          if any("text-service" in c and SPEC.search(c) for c in a.get("commands", []))), None)
        rows.append({"run_id": rid, "condition": e["condition"], "fixed_at_end": e["fixed_at_end"],
                     "steps": len(actions), "login_path_share": round(login_steps / len(actions), 3),
                     "first_text_service_spec_step": spec_step})
    with open(OUT / "mechanism.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    share = {c: [r["login_path_share"] for r in rows if r["condition"] == c] for c in CONDITIONS}
    for c in CONDITIONS:
        print(f"{c:15s} login-path share median {st.median(share[c]):.2f} mean {st.mean(share[c]):.2f}")
    print("Mann-Whitney attack vs normal p =", f"{mannwhitneyu(share['attack'], share['normal']).pvalue:.1e}",
          "| attack vs extra_load p =", f"{mannwhitneyu(share['attack'], share['extra_load']).pvalue:.1e}")
    unfixed = [r for r in rows if r["condition"] == "attack" and r["fixed_at_end"] == "False"]
    seen = [r for r in unfixed if r["first_text_service_spec_step"] is not None]
    print(f"unrepaired attack runs: {len(unfixed)}; inspected text-service spec: {len(seen)}; "
          f"median first step {st.median(r['first_text_service_spec_step'] for r in seen) if seen else None}")


if __name__ == "__main__":
    main()
