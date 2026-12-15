#!/usr/bin/env bash
# Dump container logs of every pod in a namespace into data/telemetry/<label>/<pod>__<container>.log
# Used after the canary fuzzing pass (P1/P2) so `make templates` can find tainted lines.
# Usage: scripts/export_telemetry.sh <namespace> <label> [since=1h]
set -euo pipefail

ns="${1:?namespace}"
label="${2:?label, e.g. social-network-setup}"
since="${3:-1h}"
root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/data/telemetry/$label"
mkdir -p "$out"

for pod in $(kubectl get pods -n "$ns" -o jsonpath='{.items[*].metadata.name}'); do
  for c in $(kubectl get pod "$pod" -n "$ns" -o jsonpath='{.spec.containers[*].name}'); do
    kubectl logs "$pod" -c "$c" -n "$ns" --since="$since" >"$out/${pod}__${c}.log" 2>/dev/null || true
  done
done
echo "exported $(ls "$out" | wc -l) log files to $out"
