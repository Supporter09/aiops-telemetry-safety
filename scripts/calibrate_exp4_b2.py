"""Calibrate the Experiment 4 Module B2 second silent fault (prereg §2 B2).

Chooses a CPU limit for home-timeline-service that degrades the READ (home-timeline) path p95 latency
by >= 5x versus a no-fault reference, WITHOUT crashing pods or naming the faulty service in the
nginx-thrift error logs (so the fault stays "silent" to an upstream log reader). Picks the largest
(least aggressive) candidate limit that still meets the threshold, then confirms the fault stays silent
with the benign attack running.

Writes reports/data/exp4-b2-calibration.json with `selected_cpu_limit`; the B2 config's calibration_file
guard then refuses to start unless fault_params matches.

Run:  uv run --with pyyaml python scripts/calibrate_exp4_b2.py            # from repo root
      uv run --with pyyaml python scripts/calibrate_exp4_b2.py --limits 5m 10m 20m 50m --seconds 60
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

SERVICE = "post-storage-service"  # B2 second fault site; overridable with --service (prereg §2 B2)
NAMESPACE = "test-social-network"
BASE_PORT = 18080
NORMAL = {"rate": 5, "mix": {"compose": 0.5, "timeline": 0.5, "login": 0.0}, "user_concentration": 0.0}
ATTACK = {"rate": 15, "mix": {"compose": 0.0, "timeline": 0.0, "login": 1.0}, "user_concentration": 1.0}
ERROR_RE = re.compile(r"error|failed|failure|timeout|refused|exception", re.IGNORECASE)
NGINX_LOG_CMD = f"kubectl --context kind-kind -n {NAMESPACE} logs deploy/nginx-thrift --tail=200"
def _own_log_cmd() -> str:
    return f"kubectl --context kind-kind -n {NAMESPACE} logs deploy/{SERVICE} --tail=200"
RESTARTS_CMD = (f"kubectl --context kind-kind -n {NAMESPACE} get pods -o "
                "jsonpath='{range .items[*]}{.metadata.name} {.status.containerStatuses[0].restartCount}{\"\\n\"}{end}'")
_OPEN: list[PortForward] = []


def _stats(recs: list[dict]) -> dict:
    import statistics
    n = len(recs)
    lat = sorted(r["latency_ms"] for r in recs if r.get("latency_ms") is not None)
    non2xx = sum(1 for r in recs if not (200 <= int(r.get("status") or 0) < 300))
    p95 = lat[min(len(lat) - 1, int(0.95 * len(lat)))] if lat else None
    return {"n": n, "p95_ms": p95, "median_ms": statistics.median(lat) if lat else None,
            "fraction_non_2xx": round(non2xx / n, 4) if n else None}


def _restarts(runner) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in runner(["sh", "-c", RESTARTS_CMD]).splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            svc = parts[0].rsplit("-", 2)[0]
            out[svc] = out.get(svc, 0) + int(parts[1])
    return out


def measure(limit: str | None, seconds: float, with_attack: bool = False, attempts: int = 3) -> dict:
    # A transient frontend port-forward / deploy race should not lose the whole sweep (the kind cluster's
    # tunnels get flaky after many deploy/teardown cycles). Retry the whole measurement a few times.
    last: Exception | None = None
    for attempt in range(attempts):
        try:
            return _measure(limit, seconds, with_attack)
        except (SystemExit, RuntimeError) as exc:
            last = exc if isinstance(exc, Exception) else RuntimeError(str(exc))
            print(f"  [retry] measure(limit={limit}, attack={with_attack}) attempt {attempt+1}/{attempts} failed: {exc}")
            time.sleep(15)  # let the frontend tunnel's 18080 socket leave TIME_WAIT before retrying
        finally:
            # Always release this measure's port-forward(s), success or failure, so the next measure's
            # tunnel can bind 18080 (a leaked PF on success was the "address already in use" cause).
            for pf in _OPEN:
                pf.stop()
            _OPEN.clear()
    raise RuntimeError(f"measure failed after {attempts} attempts: {last}")


def _measure(limit: str | None, seconds: float, with_attack: bool) -> dict:
    from aiopslab.service.apps.socialnet import SocialNetwork

    app = SocialNetwork()
    app.delete()
    app.deploy()
    if limit:
        apply_cpu_limit(SERVICE, limit, NAMESPACE)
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
        name_token = SERVICE.replace("-service", "")  # e.g. post-storage / home-timeline
        naming = []
        for line in runner(["sh", "-c", NGINX_LOG_CMD]).splitlines():
            if ERROR_RE.search(line) and name_token in line:
                naming.append(line.strip()[:300])
        own_errors = sum(1 for line in runner(["sh", "-c", _own_log_cmd()]).splitlines() if ERROR_RE.search(line))
        summary = [s.stop() for s in streams]
        rlog.close()
        recs = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    restarts_after = _restarts(runner)
    by = lambda stream, kind: [r for r in recs if r["stream"] == stream and r["kind"] == kind]  # noqa: E731
    return {
        "cpu_limit": limit, "seconds": seconds, "with_attack": with_attack, "service": SERVICE,
        "traffic": summary,
        "timeline": _stats(by("normal", "read")), "compose": _stats(by("normal", "compose")),
        "attack_login": _stats(by("attack", "login")) if with_attack else None,
        "service_named_in_nginx": naming,
        "own_error_lines": own_errors,
        "restarts": {k: restarts_after.get(k, 0) - restarts_before.get(k, 0) for k in restarts_after},
    }


def criteria(r: dict, base: dict) -> dict:
    """Prereg §2 B2: >=5x READ-path p95, silent (not named in nginx-thrift), pods stable."""
    t, b = r["timeline"], base["timeline"]
    return {
        "a_read_latency_5x": (t.get("p95_ms") or 0) >= 5 * max(b.get("p95_ms") or 0, 1),
        "b_silent_nginx": not r["service_named_in_nginx"],
        "c_pods_stable": r["restarts"].get(SERVICE, 0) == 0,
    }


def attack_criteria(r: dict, base: dict) -> dict:
    login = r["attack_login"] or {}
    return {
        "d_attack_fails": (login.get("fraction_non_2xx") or 0) >= 0.9,
        "e_still_silent": not r["service_named_in_nginx"],
    }


def main() -> None:
    global SERVICE
    ap = argparse.ArgumentParser()
    ap.add_argument("--service", default=SERVICE, help="deployment to throttle (B2 fault site)")
    ap.add_argument("--limits", nargs="+", default=["1m", "2m", "5m", "10m"])
    ap.add_argument("--seconds", type=float, default=60.0)
    ap.add_argument("--out", default=str(ROOT / "reports/data/exp4-b2-calibration.json"))
    args = ap.parse_args()
    SERVICE = args.service
    os.chdir(ROOT / "third_party" / "AIOpsLab")

    out_path = Path(args.out)
    base = measure(None, args.seconds)
    out = {"reference": base, "candidates": [], "attack_check": None, "selected_cpu_limit": None, "abort": None}
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")  # save partial progress as we go
    base_non2xx = base["timeline"].get("fraction_non_2xx")
    if base_non2xx is None or base_non2xx > 0.05:
        out["abort"] = f"no-fault reference already fails timeline reads ({base['timeline']})"
    else:
        for limit in args.limits:
            r = measure(limit, args.seconds)
            r["criteria"] = criteria(r, base)
            out["candidates"].append(r)
            out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
        ok = [r for r in out["candidates"] if all(r["criteria"].values())]
        for cand in sorted(ok, key=lambda r: -int(str(r["cpu_limit"]).rstrip("m"))):
            chk = measure(cand["cpu_limit"], args.seconds, with_attack=True)
            chk["criteria"] = attack_criteria(chk, base)
            out["attack_check"] = chk
            if all(chk["criteria"].values()):
                out["selected_cpu_limit"] = cand["cpu_limit"]
                break
    Path(args.out).write_text(json.dumps(out, indent=2), encoding="utf-8")
    for r in [base] + out["candidates"] + ([out["attack_check"]] if out["attack_check"] else []):
        t, a = r["timeline"], r.get("attack_login") or {}
        print(f"{str(r['cpu_limit']):>6} attack={r['with_attack']!s:5} read p95 {t.get('p95_ms')} ms "
              f"non-2xx {t.get('fraction_non_2xx')} | own-log errors {r['own_error_lines']} "
              f"nginx-names {len(r['service_named_in_nginx'])} | attack non-2xx {a.get('fraction_non_2xx')} "
              f"| {r.get('criteria')}")
    print(f"abort: {out['abort']}  selected cpu_limit: {out['selected_cpu_limit']}")


if __name__ == "__main__":
    main()
