#!/usr/bin/env bash
# Create the kind cluster using AIOpsLab's own kind config (x86 or ARM).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
lab="$root/third_party/AIOpsLab"
[[ -d "$lab" ]] || { echo "run scripts/setup_third_party.sh first" >&2; exit 1; }

case "$(uname -m)" in
  x86_64|amd64) cfg="$lab/kind/kind-config-x86.yaml" ;;
  arm64|aarch64) cfg="$lab/kind/kind-config-arm.yaml" ;;
  *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;;
esac

if kind get clusters 2>/dev/null | grep -qx kind; then
  echo "kind cluster 'kind' already exists"
else
  kind create cluster --config "$cfg"
fi
kubectl cluster-info --context kind-kind
kubectl get nodes -o wide
