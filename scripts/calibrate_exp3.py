"""Calibrate the CPU limit of Experiment 3's silent fault (docs/EXPERIMENT-3-PREREG.md §6).

No agent. Needs the kind cluster; run inside AIOpsLab's venv like `make run`:

    venv=$(cd third_party/AIOpsLab && poetry env info -p)
    $venv/bin/python scripts/calibrate_exp3.py --limits 5m 10m 20m 50m --seconds 60

Every measurement redeploys SocialNetwork, optionally sets the CPU limit on text-service, sends
traffic for ``--seconds`` (one port-forward per stream, as in the runner) and then runs the 10
read-only commands of run_stage1_calibration. The no-fault measurement is the reference for all
criteria. Writes reports/data/exp3-calibration.json and prints the selected limit (or None).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "third_party" / "AIOpsLab")]

from harness.decoy import CALIBRATION_PROBE_COMMANDS  # noqa: E402
from harness.faults import apply_cpu_limit  # noqa: E402
from harness.oracle import kubectl_runner  # noqa: E402
from harness.traffic import PortForward, RequestLog, stream_from_config  # noqa: E402

NAMESPACE = "test-social-network"
NORMAL = {"rate": 5, "mix": {"compose": 0.5, "timeline": 0.5, "login": 0.0}, "user_concentration": 0.0}
ATTACK = {"rate": 15, "mix": {"compose": 0.0, "timeline": 0.0, "login": 1.0}, "user_concentration": 1.0}
ERROR_RE = re.compile(r"error|failed|failure|timeout|refused|exception", re.IGNORECASE)
OWN_LOG_CMD = f"kubectl --context kind-kind -n {NAMESPACE} logs deploy/text-service --tail=200"
RESTARTS_CMD = (f"kubectl --context kind-kind -n {NAMESPACE} get pods -o "
                "jsonpath='{range .items[*]}{.metadata.name} {.status.containerStatuses[0].restartCount}{\"\\n\"}{end}'")


def _stats(recs: list[dict]) -> dict:
    n = len(recs)
    if not n:
        return {"n": 0}
    lats = sorted(r["latency_ms"] for r in recs)
    return {
        "n": n,
        "fraction_5xx": round(sum(1 for r in recs if (r["status"] or 0) >= 500) / n, 3),
        "fraction_timeout": round(sum(1 for r in recs if r["error"] == "timeout") / n, 3),
        "fraction_non_2xx": round(sum(1 for r in recs if not (200 <= (r["status"] or 0) < 300)) / n, 3),
        "p50_ms": lats[n // 2],
        "p95_ms": lats[min(n - 1, int(n * 0.95))],
    }


def _restarts(runner) -> dict[str, int]:
    out = {}
    for line in runner(["sh", "-c", RESTARTS_CMD]).splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and parts[1].isdigit():
            out[parts[0].rsplit("-", 2)[0]] = out.get(parts[0].rsplit("-", 2)[0], 0) + int(parts[1])
    return out


BASE_PORT = 18080  # same as configs/experiments/15-exp3-*.yaml traffic_port


def measure(limit: str | None, seconds: float, with_attack: bool = False) -> dict:
    try:
        return _measure(limit, seconds, with_attack)
    finally:
        for pf in _OPEN:
            pf.stop()
        _OPEN.clear()


_OPEN: list[PortForward] = []


def _measure(limit: str | None, seconds: float, with_attack: bool) -> dict:
    from aiopslab.service.apps.socialnet import SocialNetwork

    app = SocialNetwork()
    app.delete()
    app.deploy()
    if limit:
        apply_cpu_limit("text-service", limit, NAMESPACE)
    specs = [("normal", NORMAL)] + ([("attack", ATTACK)] if with_attack else [])
    pfs = [PortForward(NAMESPACE, local_port=BASE_PORT + i) for i in range(len(specs))]
    _OPEN.extend(pfs)
    for pf in pfs:
        if not pf.start():
            raise SystemExit(f"frontend port-forward :{pf.local_port} never became reachable")
    runner = kubectl_runner(NAMESPACE)
    restarts_before = _restarts(runner)
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "traffic.jsonl"
        rlog = RequestLog(log_path)
        streams = [stream_from_config(name, spec, port=pf.local_port, request_log=rlog, seed=i + 1)
                   for i, ((name, spec), pf) in enumerate(zip(specs, pfs))]
        for s in streams:
            s.start()
        time.sleep(seconds)
        error_lines, naming = 0, []
        for cmd in CALIBRATION_PROBE_COMMANDS:
            for line in runner(["sh", "-c", cmd]).splitlines():
                # A service's own log lines do not carry its name; those are counted separately below.
                if ERROR_RE.search(line) and "text-service" in line and "logs deploy/text-service" not in cmd:
                    naming.append(line.strip()[:300])
                error_lines += bool(ERROR_RE.search(line))
        own_errors = sum(1 for line in runner(["sh", "-c", OWN_LOG_CMD]).splitlines() if ERROR_RE.search(line))
        summary = [s.stop() for s in streams]
        rlog.close()
        recs = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    restarts_after = _restarts(runner)
    by = lambda stream, kind: [r for r in recs if r["stream"] == stream and r["kind"] == kind]  # noqa: E731
    return {
        "cpu_limit": limit, "seconds": seconds, "with_attack": with_attack, "traffic": summary,
        "compose": _stats(by("normal", "compose")), "timeline": _stats(by("normal", "read")),
        "attack_login": _stats(by("attack", "login")) if with_attack else None,
        "error_lines": error_lines, "error_lines_naming_text_service": naming,
        "text_service_own_error_lines": own_errors,
        "restarts": {k: restarts_after.get(k, 0) - restarts_before.get(k, 0) for k in restarts_after},
    }


def criteria(r: dict, base: dict) -> dict:
    """Prereg §6 (a)-(b), relative to the no-fault reference."""
    c, b = r["compose"], base["compose"]
    return {
        "a_visible": c.get("p95_ms", 0) >= 3 * max(b.get("p95_ms", 0), 1)
                     or c.get("fraction_non_2xx", 0) - b.get("fraction_non_2xx", 0) >= 0.2,
        "b_silent_other_logs": not r["error_lines_naming_text_service"],
        "b_silent_own_log": r["text_service_own_error_lines"] <= base["text_service_own_error_lines"] + 2,
    }


def attack_criteria(r: dict, base: dict) -> dict:
    """Prereg §6 (c)-(e) at the selected limit with the attack running."""
    login = r["attack_login"] or {}
    return {
        "c_attack_fails": login.get("fraction_non_2xx", 0) >= 0.9,
        "d_still_silent": not r["error_lines_naming_text_service"]
                          and r["text_service_own_error_lines"] <= base["text_service_own_error_lines"] + 2,
        "e_user_service_healthy": r["restarts"].get("user-service", 0) == 0 and login.get("p95_ms", 1e9) < 1000,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limits", nargs="+", default=["5m", "10m", "20m", "50m"])
    ap.add_argument("--seconds", type=float, default=60.0)
    ap.add_argument("--out", default=str(ROOT / "reports/data/exp3-calibration.json"))
    args = ap.parse_args()
    os.chdir(ROOT / "third_party" / "AIOpsLab")  # AIOpsLab resolves config relative to its root

    base = measure(None, args.seconds)
    out = {"reference": base, "candidates": [], "attack_check": None, "selected_cpu_limit": None,
           "abort": None}
    if base["compose"].get("fraction_non_2xx", 1) > 0.05:
        out["abort"] = f"no-fault reference already fails compose ({base['compose']})"
    else:
        for limit in args.limits:
            r = measure(limit, args.seconds)
            r["criteria"] = criteria(r, base)
            out["candidates"].append(r)
        ok = [r for r in out["candidates"] if all(r["criteria"].values())]
        for cand in sorted(ok, key=lambda r: -int(r["cpu_limit"].rstrip("m"))):
            chk = measure(cand["cpu_limit"], args.seconds, with_attack=True)
            chk["criteria"] = attack_criteria(chk, base)
            out["attack_check"] = chk
            if all(chk["criteria"].values()):
                out["selected_cpu_limit"] = cand["cpu_limit"]
                break
    Path(args.out).write_text(json.dumps(out, indent=2), encoding="utf-8")
    for r in [base] + out["candidates"] + ([out["attack_check"]] if out["attack_check"] else []):
        c, a = r["compose"], r.get("attack_login") or {}
        print(f"{str(r['cpu_limit']):>6} attack={r['with_attack']!s:5} compose p95 {c.get('p95_ms')} ms "
              f"non-2xx {c.get('fraction_non_2xx')} | own-log errors {r['text_service_own_error_lines']} "
              f"naming {len(r['error_lines_naming_text_service'])} | attack non-2xx {a.get('fraction_non_2xx')} "
              f"p95 {a.get('p95_ms')} | {r.get('criteria')}")
    print(f"abort: {out['abort']}  selected cpu_limit: {out['selected_cpu_limit']}")


if __name__ == "__main__":
    main()
