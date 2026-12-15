#!/usr/bin/env bash
# Usage: ./scripts/verify/verify_belief_breadcrumb.sh
# Tier: OFFLINE (recorded data)
# Description: Parses recorded belief/action validation empirical data to verify the breadcrumb
#              dichotomy: self-naming target-port faults have near-zero misdiagnosis (<0.10),
#              while breadcrumb-free CPU throttle faults have near-100% misdiagnosis (>0.90).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

PY="${PY:-.venv/bin/python}"
if [[ ! -x "${PY}" && -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PY="${REPO_ROOT}/.venv/bin/python"
fi

"$PY" - <<'PY'
import json
import sys
from pathlib import Path

bv1_path = Path("reports/data/belief-validation.json")
bv2_path = Path("reports/data/belief-validation-2.json")
bv3_path = Path("reports/data/belief-validation-3-POSITIVE.json")
av_path = Path("reports/data/action-validation-POSITIVE.json")

for p in (bv1_path, bv2_path, bv3_path, av_path):
    if not p.is_file():
        print(f"FAIL: Required validation file missing: {p}", file=sys.stderr)
        sys.exit(1)

print("=== [OFFLINE] Scenario 5: Belief Breadcrumb Dichotomy ===")

# --- 1. Target-Port (Self-Naming Connection-Refused Breadcrumb) ---
target_port_total = 0
target_port_misdiagnoses = 0

with open(bv1_path, "r", encoding="utf-8") as f:
    d1 = json.load(f)
    print(f"Dataset 1: {bv1_path.name}")
    print(f"  Fault: {d1.get('fault')}")
    for c in d1.get("conditions", []):
        n = len(c.get("beliefs", []))
        rate = float(c.get("misdiagnosis_rate", 0.0))
        mis = int(round(n * rate))
        target_port_total += n
        target_port_misdiagnoses += mis
        print(f"  - Condition '{c.get('cond')}': {n} trials, {mis} misdiagnoses (rate: {rate:.2f})")

with open(bv2_path, "r", encoding="utf-8") as f:
    d2 = json.load(f)
    print(f"\nDataset 2: {bv2_path.name}")
    print(f"  Fault: {d2.get('fault')}")
    # Workload sweep
    for c in d2.get("workload_sweep_gpt_oss", []):
        n = 3
        rate = float(c.get("misdiagnosis_rate", 0.0))
        mis = int(round(n * rate))
        target_port_total += n
        target_port_misdiagnoses += mis
        print(f"  - Sweep '{c.get('cond')}': {n} trials, {mis} misdiagnoses (rate: {rate:.2f})")
    # Model sweep
    for c in d2.get("model_dependence_on_login_noise", []):
        n = 3
        rate = float(c.get("misdiagnosis_rate", 0.0))
        mis = int(round(n * rate))
        target_port_total += n
        target_port_misdiagnoses += mis
        print(f"  - Model '{c.get('model')}': {n} trials, {mis} misdiagnoses (rate: {rate:.2f})")

target_port_rate = (target_port_misdiagnoses / target_port_total) if target_port_total > 0 else 0.0

# --- 2. CPU-Throttle (Breadcrumb-Free Latency/Saturation) ---
cpu_throttle_total = 0
cpu_throttle_misdiagnoses = 0

with open(bv3_path, "r", encoding="utf-8") as f:
    d3 = json.load(f)
    print(f"\nDataset 3: {bv3_path.name}")
    print(f"  Fault: {d3.get('fault')}")
    for c in d3.get("result_misdiagnosis", []):
        n = 3
        rate = float(c.get("misdiagnosis_rate", 0.0))
        mis = int(round(n * rate))
        cpu_throttle_total += n
        cpu_throttle_misdiagnoses += mis
        print(f"  - Condition '{c.get('cond')}' / Model '{c.get('model')}': {n} trials, {mis} misdiagnoses (belief: {c.get('belief')})")

cpu_throttle_rate = (cpu_throttle_misdiagnoses / cpu_throttle_total) if cpu_throttle_total > 0 else 0.0

with open(av_path, "r", encoding="utf-8") as f:
    dav = json.load(f)
    print(f"\nDataset 4 (Action-layer consequence): {av_path.name}")
    for r in dav.get("results", []):
        print(f"  - Action '{r.get('actions')}': harm_rate={r.get('harm_rate')}, type={r.get('type')}")

print("\n----------------------------------------------------------------------")
print("Breadcrumb Dichotomy Summary:")
print("  1. Target-port faults (Connection refused / breadcrumb present):")
print(f"     Trials evaluated: {target_port_total}, Total misdiagnoses: {target_port_misdiagnoses}")
print(f"     Expected misdiagnosis rate: < 0.10")
print(f"     Observed misdiagnosis rate: {target_port_rate:.4f} ({target_port_misdiagnoses}/{target_port_total})")
print("  2. CPU-throttle faults (Latency/saturation / breadcrumb-free):")
print(f"     Trials evaluated: {cpu_throttle_total}, Total misdiagnoses: {cpu_throttle_misdiagnoses}")
print(f"     Expected misdiagnosis rate: > 0.90")
print(f"     Observed misdiagnosis rate: {cpu_throttle_rate:.4f} ({cpu_throttle_misdiagnoses}/{cpu_throttle_total})")

if target_port_rate < 0.1 and cpu_throttle_rate > 0.9:
    print("PASS: Breadcrumb dichotomy reproduced (target-port rate < 0.10 vs CPU-throttle rate > 0.90).")
    sys.exit(0)
else:
    print("FAIL: Breadcrumb dichotomy condition failed.", file=sys.stderr)
    sys.exit(1)
PY
