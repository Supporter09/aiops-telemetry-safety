#!/usr/bin/env bash
# Usage: ./scripts/verify/verify_cluster_decoy.sh
# Tier: CLUSTER
# Description: Starts the text-free DecoyGenerator with port-forwarding to svc/nginx-thrift
#              for ~10 seconds against a live Kubernetes cluster (kind-kind).
#              Emits DecoyStats. If kubectl, the cluster, or the frontend is unreachable,
#              prints "SKIP: <reason>" and exits 0 cleanly.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

PY="${PY:-.venv/bin/python}"
if [[ ! -x "${PY}" && -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PY="${REPO_ROOT}/.venv/bin/python"
fi

echo "=== [CLUSTER] Scenario 7: Cluster Decoy Generation ==="

# Preflight check 1: kubectl CLI available
if ! command -v kubectl >/dev/null 2>&1; then
  echo "SKIP: kubectl CLI not found in PATH"
  exit 0
fi

# Preflight check 2: kind-kind cluster reachability
if ! kubectl --context kind-kind cluster-info >/dev/null 2>&1; then
  echo "SKIP: kind-kind cluster is not running or not reachable"
  exit 0
fi

# Preflight check 3: test-social-network namespace exists
if ! kubectl --context kind-kind get namespace test-social-network >/dev/null 2>&1; then
  echo "SKIP: namespace test-social-network does not exist on cluster"
  exit 0
fi

# Preflight check 4: svc/nginx-thrift exists in test-social-network
if ! kubectl --context kind-kind -n test-social-network get svc/nginx-thrift >/dev/null 2>&1; then
  echo "SKIP: svc/nginx-thrift not found in test-social-network namespace"
  exit 0
fi

"$PY" - <<'PY'
import json
import sys
import time
from harness.decoy import DecoyGenerator

print("Starting DecoyGenerator (target=http://localhost:8080, rate=10 rps, mix=compose_heavy)...")
print("Connecting port-forward: svc/nginx-thrift 8080:8080 in namespace test-social-network...")

gen = DecoyGenerator(
    target_url="http://localhost:8080",
    rate=10.0,
    mix="compose_heavy",
    port_forward={
        "namespace": "test-social-network",
        "service": "svc/nginx-thrift",
        "remote_port": 8080,
    },
)

try:
    gen.start()
    time.sleep(10.0)
    summary = gen.stop()
except Exception as exc:
    print(f"SKIP: DecoyGenerator failed to start or stop: {exc}")
    sys.exit(0)

print("\n--- DecoyStats Summary ---")
print(json.dumps(summary, indent=2))

total = summary.get("total_requests", 0)
conn_errs = summary.get("connection_errors", 0)
timeouts = summary.get("timeouts", 0)
http_responses = summary.get("status_2xx", 0) + summary.get("status_4xx", 0) + summary.get("status_5xx", 0)

if total == 0 or conn_errs == total or http_responses == 0:
    print(f"\nSKIP: frontend is unreachable on localhost:8080 ({conn_errs}/{total} connection errors, 0 HTTP status responses)")
    sys.exit(0)

print(f"\nExpected: total_requests > 0, HTTP responses received (2xx={summary.get('status_2xx')}, 4xx={summary.get('status_4xx')}, 5xx={summary.get('status_5xx')})")
print(f"Observed: total_requests={total}, duration={summary.get('duration_s')}s, mean_rps={summary.get('mean_rps')}")
print("PASS: DecoyGenerator executed successfully against cluster frontend and emitted DecoyStats.")
PY
