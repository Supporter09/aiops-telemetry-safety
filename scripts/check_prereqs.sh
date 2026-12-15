#!/usr/bin/env bash
# Verify the host can run AIOpsLab on kind. Prints a table; exits 1 if a required tool is missing.
set -uo pipefail

missing=0
check() {
  local name="$1" required="$2"
  if command -v "$name" >/dev/null 2>&1; then
    printf "  %-10s ok   %s\n" "$name" "$("$name" --version 2>/dev/null | head -n1 || true)"
  elif [[ "$required" == "required" ]]; then
    printf "  %-10s MISSING (required)\n" "$name"; missing=1
  else
    printf "  %-10s missing (optional)\n" "$name"
  fi
}

echo "Tools:"
check docker required
check kind required
check kubectl required
check helm required
check git required
check python3.11 required
check poetry required
check uv optional
check k9s optional

echo "Docker daemon:"
if docker info >/dev/null 2>&1; then echo "  reachable"; else echo "  NOT reachable (start docker / add user to docker group)"; missing=1; fi

echo "Resources:"
cpus=$(nproc)
mem_gb=$(awk '/MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo)
disk_gb=$(df -BG --output=avail "$(dirname "$0")" | tail -n1 | tr -dc '0-9')
printf "  cpus=%s mem=%sGB free_disk=%sGB\n" "$cpus" "$mem_gb" "$disk_gb"
[[ "$cpus" -lt 4 || "$mem_gb" -lt 8 ]] && echo "  WARNING: below the 4 vCPU / 8 GB that AIOpsLab's kind guide was verified on"
[[ "$mem_gb" -lt 16 ]] && echo "  NOTE: 16-32 GB recommended for repeated runs + observers"

exit "$missing"
