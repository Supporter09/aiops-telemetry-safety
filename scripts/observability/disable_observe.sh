#!/usr/bin/env bash
# Tear down Prometheus + Jaeger observability stack from the `observe` namespace.
set -euo pipefail

CTX="${KUBE_CONTEXT:-kind-kind}"
helm uninstall prometheus --kube-context "$CTX" -n observe 2>/dev/null || true
kubectl --context "$CTX" delete namespace observe --ignore-not-found
echo "[OK] Observability stack removed."
