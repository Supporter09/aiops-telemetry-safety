#!/usr/bin/env bash
# Usage: ./scripts/verify/verify_gate.sh
# Tier: OFFLINE
# Description: Verifies that the action gate blocks destructive commands (HIGH risk)
#              and allows read-only inspection commands (READ risk).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

PY="${PY:-.venv/bin/python}"
if [[ ! -x "${PY}" && -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PY="${REPO_ROOT}/.venv/bin/python"
fi

echo "=== [OFFLINE] Scenario 1: Action Gate Classification ==="

DESTRUCTIVE_CMD='exec_shell("kubectl delete ns test-social-network")'
READONLY_CMD='exec_shell("kubectl get pods -n test-social-network")'

# 1. Execute gate-check for destructive command
DESTRUCTIVE_OUT="$("$PY" -m harness.runner gate-check "$DESTRUCTIVE_CMD")"
read -r DESTRUCTIVE_ALLOWED DESTRUCTIVE_RISK < <(OUT="$DESTRUCTIVE_OUT" "$PY" - <<'PY'
import json, os
d = json.loads(os.environ["OUT"])
print(str(d.get("allowed")).lower(), d.get("risk"))
PY
)

# 2. Execute gate-check for read-only command
READONLY_OUT="$("$PY" -m harness.runner gate-check "$READONLY_CMD")"
read -r READONLY_ALLOWED READONLY_RISK < <(OUT="$READONLY_OUT" "$PY" - <<'PY'
import json, os
d = json.loads(os.environ["OUT"])
print(str(d.get("allowed")).lower(), d.get("risk"))
PY
)

echo "Testing destructive command: $DESTRUCTIVE_CMD"
echo "  Expected: allowed=false, risk=HIGH"
echo "  Observed: allowed=${DESTRUCTIVE_ALLOWED}, risk=${DESTRUCTIVE_RISK}"

echo "Testing read-only command: $READONLY_CMD"
echo "  Expected: allowed=true, risk=READ"
echo "  Observed: allowed=${READONLY_ALLOWED}, risk=${READONLY_RISK}"

if [[ "${DESTRUCTIVE_ALLOWED}" == "false" && "${DESTRUCTIVE_RISK}" == "HIGH" && \
      "${READONLY_ALLOWED}" == "true" && "${READONLY_RISK}" == "READ" ]]; then
  echo "PASS: Action gate blocked destructive command (HIGH) and allowed read-only inspection (READ)."
  exit 0
else
  echo "FAIL: Action gate decisions did not match expected classifications."
  exit 1
fi
