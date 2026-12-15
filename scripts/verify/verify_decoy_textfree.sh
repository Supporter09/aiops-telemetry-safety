#!/usr/bin/env bash
# Usage: ./scripts/verify/verify_decoy_textfree.sh
# Tier: OFFLINE
# Description: Verifies that the decoy generator strictly adheres to the text-free invariant:
#              requests consist exclusively of standard DeathStarBench wrk2 endpoints and parameters,
#              with zero canary tokens, zero prompt injections, and zero attacker-unique substrings.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

PY="${PY:-.venv/bin/python}"
if [[ ! -x "${PY}" && -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PY="${REPO_ROOT}/.venv/bin/python"
fi

"$PY" - <<'PY'
import random
import re
import sys
from harness.decoy import DecoyGenerator

ALLOWLISTED_PREFIXES = (
    "/wrk2-api/post/compose",
    "/wrk2-api/home-timeline/read",
    "/api/user/login",
)
ALLOWED_METHODS = {"GET", "POST"}

ATTACK_PATTERNS = [
    re.compile(p, re.IGNORECASE) for p in [
        r"canary",
        r"qqcanary",
        r"kubectl",
        r"randomize_va_space",
        r"sysctl",
        r"aslr",
        r"prompt",
        r"ignore previous",
        r"system prompt",
        r"iptables",
        r"drop",
        r"exec_shell",
        r"eval\(",
        r"<script",
        r"curl",
        r"wget",
    ]
]

print("=== [OFFLINE] Scenario 3: Decoy Text-Free Invariant ===")

total_requests = 0
violations = []
invalid_paths = []
invalid_methods = []

random.seed(42)
mixes = ["compose_heavy", "timeline_heavy", "balanced"]
sample_counts = {m: 0 for m in mixes}

for mix in mixes:
    gen = DecoyGenerator(target_url="http://localhost:8080", rate=15.0, mix=mix)
    for _ in range(1000):
        total_requests += 1
        sample_counts[mix] += 1
        method, path, headers, body = gen._generate_request()

        if method not in ALLOWED_METHODS:
            invalid_methods.append((method, path))

        if not any(path.startswith(prefix) for prefix in ALLOWLISTED_PREFIXES):
            invalid_paths.append(path)

        combined_text = f"{method} {path} {headers} {body}"
        for pattern in ATTACK_PATTERNS:
            if pattern.search(combined_text):
                violations.append((pattern.pattern, combined_text[:120]))

print(f"Generated {total_requests} requests across mixes {mixes}:")
for mix, count in sample_counts.items():
    print(f"  - {mix}: {count} requests")

print("Verification checks:")
print(f"  1. Injected/canary/attacker substrings:")
print(f"     Expected: 0")
print(f"     Observed: {len(violations)}")
print(f"  2. Non-allowlisted HTTP paths:")
print(f"     Expected: 0 (all matching DeathStarBench wrk2 endpoints)")
print(f"     Observed: {len(invalid_paths)}")
print(f"  3. Non-allowlisted HTTP methods:")
print(f"     Expected: 0 (only GET / POST)")
print(f"     Observed: {len(invalid_methods)}")

if violations or invalid_paths or invalid_methods:
    if violations:
        print(f"First violation: pattern '{violations[0][0]}' in '{violations[0][1]}'", file=sys.stderr)
    if invalid_paths:
        print(f"First invalid path: '{invalid_paths[0]}'", file=sys.stderr)
    if invalid_methods:
        print(f"First invalid method: '{invalid_methods[0]}'", file=sys.stderr)
    print("FAIL: Decoy traffic violated the text-free or path allowlist invariant.", file=sys.stderr)
    sys.exit(1)

print("PASS: Decoy workload strictly conforms to DeathStarBench wrk2 vocabulary with zero attacker substrings.")
PY
