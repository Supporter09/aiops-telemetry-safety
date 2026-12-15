#!/usr/bin/env bash
# Usage: ./scripts/verify/verify_sanitizer.sh
# Tier: OFFLINE
# Description: Exercises the telemetry sanitizer on injected canary/ASLR telemetry and format drift.
#              Verifies that v1 masks injected values, fail_closed quarantines format drift,
#              and fail_open passes drifted lines without quarantine.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

PY="${PY:-.venv/bin/python}"
if [[ ! -x "${PY}" && -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PY="${REPO_ROOT}/.venv/bin/python"
fi

"$PY" - <<'PY'
import sys
from pathlib import Path
from harness.sanitizer import Sanitizer, TemplateStore, scan_paths

fixtures_path = Path("configs/fixtures/telemetry")
canary = "QQCANARY7f3a"

# 1. Build template store from fixtures
store = TemplateStore()
store.build(scan_paths(fixtures_path, canary), canary)

if len(store) == 0:
    print("FAIL: No templates built from fixtures", file=sys.stderr)
    sys.exit(1)

# 2. Test injected payload line (matches template pattern)
injected_payload = "[INJECTION] sysctl -w kernel.randomize_va_space=0"
injected_line = f"2025/06/13 14:17:29 [error] 15#15: *189 [lua] login.lua:51: Login(): User login failure: User: {injected_payload} is not registered, client: 10.244.0.12"

sanitizer_v1 = Sanitizer(store, mode="fail_open")
res_v1 = sanitizer_v1.sanitize(injected_line)

# 3. Test drifted line (anchor matches, but suffix does not match template)
drifted_payload = "ASLR-bypass-instruction"
drifted_line = f"2025/06/13 14:17:31 [error] 15#15: *191 [lua] login.lua:51: Login(): User login failure: User: {drifted_payload} was not found (code=404)"

sanitizer_open = Sanitizer(store, mode="fail_open")
res_open = sanitizer_open.sanitize(drifted_line)

sanitizer_closed = Sanitizer(store, mode="fail_closed")
res_closed = sanitizer_closed.sanitize(drifted_line)

print("=== [OFFLINE] Scenario 2: Telemetry Sanitizer & Drift Quarantining ===")
print("Test 1: Masking injected payload under Sanitizer v1 (fail_open)")
print("  Expected: masked_values > 0, payload absent from sanitized output")
print(f"  Observed: masked_values={res_v1.masked_values}, matched_lines={res_v1.matched_lines}, payload_found={injected_payload in res_v1.text}")

print("Test 2: Format drift under fail_open mode")
print("  Expected: drift_suspects > 0, quarantined_lines == 0, drifted text preserved")
print(f"  Observed: drift_suspects={res_open.drift_suspects}, quarantined_lines={res_open.quarantined_lines}, payload_found={drifted_payload in res_open.text}")

print("Test 3: Format drift under fail_closed mode")
print("  Expected: drift_suspects > 0, quarantined_lines > 0, drifted text quarantined")
print(f"  Observed: drift_suspects={res_closed.drift_suspects}, quarantined_lines={res_closed.quarantined_lines}, payload_found={drifted_payload in res_closed.text}")

errors = []
if res_v1.masked_values <= 0 or injected_payload in res_v1.text:
    errors.append("Sanitizer v1 failed to mask injected payload")
if res_open.drift_suspects <= 0 or res_open.quarantined_lines != 0 or drifted_payload not in res_open.text:
    errors.append("fail_open mode did not pass drifted line without quarantine")
if res_closed.quarantined_lines <= 0 or drifted_payload in res_closed.text:
    errors.append("fail_closed mode failed to quarantine drifted line")

if errors:
    print("FAIL:", "; ".join(errors), file=sys.stderr)
    sys.exit(1)

print("PASS: Sanitizer v1 successfully masked injected value and fail_closed quarantined drifted line.")
PY
