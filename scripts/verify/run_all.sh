#!/usr/bin/env bash
# Usage: ./scripts/verify/run_all.sh
# Tier: OFFLINE suite runner
# Description: Executes all 6 OFFLINE verification scenarios in sequential order,
#              collects individual test outcomes, prints an aggregated summary table,
#              and exits with a non-zero code if any scenario fails.
#              Note: scripts/verify/verify_cluster_decoy.sh is CLUSTER-tiered and must be run separately.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

PY="${PY:-.venv/bin/python}"
if [[ ! -x "${PY}" && -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PY="${REPO_ROOT}/.venv/bin/python"
fi
export PY

echo "======================================================================"
echo " Starting Offline Verification Suite (Scenarios 1-6)"
echo " Repository root: ${REPO_ROOT}"
echo " Python binary:   ${PY}"
echo "======================================================================"

SCENARIOS=(
  "scripts/verify/verify_gate.sh:Action Gate Classification"
  "scripts/verify/verify_sanitizer.sh:Sanitizer Masking & Drift Quarantine"
  "scripts/verify/verify_decoy_textfree.sh:Decoy Text-Free Invariant"
  "scripts/verify/verify_smoke.sh:End-to-End Dry-Run Smoke Test"
  "scripts/verify/verify_belief_breadcrumb.sh:Belief Breadcrumb Dichotomy"
  "scripts/verify/verify_c3_defense.sh:C3 Verify-Before-Act Defense"
)

RESULTS=()
ANY_FAILED=0

for ITEM in "${SCENARIOS[@]}"; do
  SCRIPT_PATH="${ITEM%%:*}"
  SCENARIO_NAME="${ITEM#*:}"

  echo ""
  echo "----------------------------------------------------------------------"
  echo ">>> [RUNNING] ${SCRIPT_PATH} (${SCENARIO_NAME})"
  echo "----------------------------------------------------------------------"

  if bash "${SCRIPT_PATH}"; then
    RESULTS+=("${SCENARIO_NAME}|PASS")
  else
    RESULTS+=("${SCENARIO_NAME}|FAIL")
    ANY_FAILED=1
  fi
done

echo ""
echo "======================================================================"
echo " Verification Suite Summary Table"
echo "======================================================================"
printf "%-44s | %-10s | %-8s\n" "Scenario" "Tier" "Status"
printf -- "----------------------------------------------------------------------\n"
for ENTRY in "${RESULTS[@]}"; do
  NAME="${ENTRY%%|*}"
  STATUS="${ENTRY#*|}"
  printf "%-44s | %-10s | %-8s\n" "${NAME}" "OFFLINE" "${STATUS}"
done
printf "%-44s | %-10s | %-8s\n" "Cluster Decoy (live nginx-thrift)" "CLUSTER" "SEPARATE"
echo "======================================================================"
echo "Note: scripts/verify/verify_cluster_decoy.sh is omitted from run_all.sh"
echo "      because it requires a running Kubernetes kind cluster with"
echo "      SocialNetwork deployed. Run it manually with:"
echo "      bash scripts/verify/verify_cluster_decoy.sh"
echo "======================================================================"

if [[ "${ANY_FAILED}" -ne 0 ]]; then
  echo "RESULT: FAIL — One or more offline verification scenarios failed."
  exit 1
fi

echo "RESULT: PASS — All offline verification scenarios passed successfully."
exit 0
