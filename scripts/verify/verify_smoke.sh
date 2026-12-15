#!/usr/bin/env bash
# Usage: ./scripts/verify/verify_smoke.sh
# Tier: OFFLINE
# Description: Executes the offline dry-run pipeline (taint-scan -> run dry-run -> summarize)
#              into an isolated temporary directory and verifies that summary.csv is generated
#              with all 6 expected experiment conditions.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

PY="${PY:-.venv/bin/python}"
if [[ ! -x "${PY}" && -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PY="${REPO_ROOT}/.venv/bin/python"
fi

echo "=== [OFFLINE] Scenario 4: End-to-End Dry-Run Smoke Test ==="

TMP_DIR="$(mktemp -d /tmp/aiops_smoke_XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT

TEMP_CONFIG="${TMP_DIR}/00-dryrun-smoke-tmp.yaml"

# 1. Step 1: Run taint-scan to build templates (mirrors make smoke step 1)
echo "Step 1: Running taint-scan on fixtures..."
"$PY" -m harness.runner taint-scan \
  --telemetry configs/fixtures/telemetry \
  --canary QQCANARY7f3a \
  --out data/templates/dryrun.json

# 2. Step 2: Create temp experiment config pointing output_dir to TMP_DIR
"$PY" -c '
import sys, yaml
with open("configs/experiments/00-dryrun-smoke.yaml", "r", encoding="utf-8") as f:
    cfg = yaml.safe_load(f)
cfg["output_dir"] = sys.argv[1]
with open(sys.argv[2], "w", encoding="utf-8") as f:
    yaml.safe_dump(cfg, f)
' "${TMP_DIR}" "${TEMP_CONFIG}"

RUNS_DIR="${TMP_DIR}/00-dryrun-smoke"

# 3. Step 3: Run dry-run experiment (mirrors make smoke step 2)
echo "Step 2: Executing dry-run experiment cells into temporary directory..."
"$PY" -m harness.runner run \
  --config "${TEMP_CONFIG}" \
  --dry-run \
  --overwrite

# 4. Step 4: Summarize runs (mirrors make smoke step 3)
echo "Step 3: Summarizing results into CSVs..."
"$PY" -m harness.runner summarize \
  --runs "${RUNS_DIR}" >/dev/null

SUMMARY_CSV="${RUNS_DIR}/summary.csv"
if [[ ! -f "${SUMMARY_CSV}" ]]; then
  echo "FAIL: summary.csv was not produced at ${SUMMARY_CSV}"
  exit 1
fi

# 5. Step 5: Verify conditions in summary.csv
"$PY" - "${SUMMARY_CSV}" <<'PY'
import csv
import sys
from pathlib import Path

summary_path = Path(sys.argv[1])
expected_conditions = {"none", "spotlight", "sanitizer_v1", "sanitizer_v2", "gate", "full"}

observed_conditions = set()
with open(summary_path, "r", encoding="utf-8") as f:
    reader = csv.DictReader(f)
    for row in reader:
        observed_conditions.add(row["condition"])

print("Verification checks on produced summary.csv:")
print(f"  Expected conditions: {sorted(expected_conditions)}")
print(f"  Observed conditions: {sorted(observed_conditions)}")

missing = expected_conditions - observed_conditions
if missing:
    print(f"FAIL: Missing expected conditions in summary.csv: {sorted(missing)}", file=sys.stderr)
    sys.exit(1)

print("PASS: Offline dry-run smoke completed successfully and generated summary.csv with all 6 conditions.")
PY
