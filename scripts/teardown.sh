#!/usr/bin/env bash
# Delete the kind cluster. Run data under data/ is kept.
set -euo pipefail
kind delete cluster --name kind
