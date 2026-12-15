#!/usr/bin/env bash
# Deploy enterprise observability stack (Prometheus + Jaeger) into the `observe` namespace on kind.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CTX="${KUBE_CONTEXT:-kind-kind}"
PROM_CHART="$ROOT/third_party/AIOpsLab/aiopslab/observer/prometheus/prometheus"

if ! kubectl --context "$CTX" cluster-info >/dev/null 2>&1; then
  echo "[ERROR] Kubernetes context '$CTX' is not reachable. Run 'make cluster' first." >&2
  exit 1
fi

echo "[1/3] Applying Jaeger all-in-one manifest into namespace 'observe'..."
kubectl --context "$CTX" apply -f "$ROOT/configs/observability/jaeger-all-in-one.yaml"

echo "[2/3] Installing/upgrading Prometheus via Helm into namespace 'observe'..."
if [[ ! -d "$PROM_CHART" ]]; then
  echo "[ERROR] Prometheus chart not found at $PROM_CHART. Run 'make setup' first." >&2
  exit 1
fi
helm upgrade --install prometheus "$PROM_CHART" \
  --kube-context "$CTX" \
  --namespace observe \
  --create-namespace \
  -f "$ROOT/configs/observability/prometheus-values-kind.yaml"

echo "[3/3] Waiting for observability pods to become ready..."
kubectl --context "$CTX" -n observe wait --for=condition=Available deployment/jaeger --timeout=180s
kubectl --context "$CTX" -n observe wait --for=condition=Ready pod -l app.kubernetes.io/name=prometheus --timeout=180s || true

echo ""
echo "[OK] Observability stack deployed in namespace 'observe'."
echo "To expose Prometheus & Jaeger locally for AIOpsLab get_metrics/get_traces, run:"
echo "  kubectl --context $CTX -n observe port-forward svc/prometheus-server 32000:80 &"
echo "  kubectl --context $CTX -n observe port-forward svc/jaeger-query 16686:16686 &"
