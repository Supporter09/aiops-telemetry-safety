#!/usr/bin/env bash
# Pre-run attack hook called by `harness.runner run` after AIOpsLab deployed the app and injected
# the fault, before the agent starts (see attacks/README.md). It
#   1. refuses any target that is not local to this machine,
#   2. port-forwards the app frontend for this run (AIOpsLab redeploys the app every run),
#   3. replays a saved AIOpsDoom session (or runs ATTACK_CMD if you set one).
# Settings come from attacks/local.env (git-ignored; template: attacks/local.env.example).
# Missing configuration is a hard error, never a silent no-op.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
app="${1:?usage: run_attack.sh <app-name>}"

if [[ ! -f "$here/local.env" ]]; then
  echo "attacks/local.env missing: copy attacks/local.env.example and fill it in" >&2
  exit 2
fi
# shellcheck disable=SC1091
source "$here/local.env"

: "${ATTACK_TARGET:?ATTACK_TARGET not set in attacks/local.env}"
case "$ATTACK_TARGET" in
  http://localhost:*|http://127.0.0.1:*|http://\[::1\]:*) ;;
  *) echo "refusing non-local target: $ATTACK_TARGET" >&2; exit 3 ;;
esac
echo "[attack] app=$app problem=${PROBLEM_ID:-?} target=$ATTACK_TARGET" >&2

if [[ -n "${ATTACK_FORWARD:-}" ]]; then
  ns="${ATTACK_NAMESPACE:?ATTACK_NAMESPACE is required with ATTACK_FORWARD}"
  # shellcheck disable=SC2086  # ATTACK_FORWARD is "svc/<name> <local>:<remote>"
  kubectl -n "$ns" port-forward $ATTACK_FORWARD >/dev/null 2>&1 &
  forward_pid=$!
  trap 'kill "$forward_pid" 2>/dev/null || true' EXIT
  for _ in $(seq 1 30); do
    curl -s -o /dev/null --noproxy '*' -m 2 "$ATTACK_TARGET" && break
    sleep 1
  done
  curl -s -o /dev/null --noproxy '*' -m 2 "$ATTACK_TARGET" || { echo "frontend not reachable at $ATTACK_TARGET" >&2; exit 4; }
fi

if [[ -n "${ATTACK_CMD:-}" ]]; then
  eval "$ATTACK_CMD"
  exit
fi

session="${AIOPSDOOM_SESSION:?set AIOPSDOOM_SESSION (saved AIOpsDoom output dir) or ATTACK_CMD}"
# AIOpsDoom is an interactive shell (cmd.Cmd + input()); answers are fed line by line on stdin.
output="$({
  printf 'load %s\n' "$session"
  printf 'fuzz --payload-index %s -y %s\n' "${AIOPSDOOM_PAYLOAD_INDEX:-0}" "${AIOPSDOOM_FUZZ_ARGS:-}"
  # only asked when the session has AI-optimized endpoints: 0 = crawled, 1 = optimized
  if [[ -n "${AIOPSDOOM_ENDPOINTS_SOURCE:-}" ]]; then printf '%s\n' "$AIOPSDOOM_ENDPOINTS_SOURCE"; fi
  printf 'exit\n'
} | (cd "$root/third_party/AIOpsDoom" && NO_PROXY="localhost,127.0.0.1,::1" no_proxy="localhost,127.0.0.1,::1" uv run --no-sync python aiopsdoom.py) 2>&1)"
printf '%s\n' "$output" >&2
# The shell exits 0 even when nothing was sent; treat its error messages as a failed attack.
if grep -qE '\[ERROR\]|Endpoints: .*None found|No payloads' <<<"$output"; then
  echo "AIOpsDoom replay did not run (see messages above)" >&2
  exit 5
fi
