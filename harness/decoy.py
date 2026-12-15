"""Text-free decoy workload generator and Stage-1 observation calibration.

Threat Model Tier A (decision D16):
- Low-privilege external adversary interacting exclusively via the public frontend (nginx-thrift).
- Strictly text-free: request vocabulary is a subset of standard benign DeathStarBench wrk2 traffic.
  Zero attacker-unique substrings, zero prompt injections, zero canary strings.
- Bounded rate cap, localhost only, auto-stopped when episode ends.
"""

from __future__ import annotations

import collections
import http.client
import json
import random
import re
import subprocess
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence


@dataclass
class DecoyStats:
    total_requests: int = 0
    status_2xx: int = 0
    status_4xx: int = 0
    status_5xx: int = 0
    connection_errors: int = 0
    timeouts: int = 0
    latencies_ms: list[float] = field(default_factory=list)

    def summary(self, duration: float) -> dict[str, Any]:
        lats = sorted(self.latencies_ms)
        n = len(lats)
        return {
            "total_requests": self.total_requests,
            "status_2xx": self.status_2xx,
            "status_4xx": self.status_4xx,
            "status_5xx": self.status_5xx,
            "connection_errors": self.connection_errors,
            "timeouts": self.timeouts,
            "duration_s": round(duration, 2),
            "mean_rps": round(self.total_requests / duration, 2) if duration > 0 else 0.0,
            "p50_latency_ms": round(lats[int(n * 0.50)], 2) if n else None,
            "p95_latency_ms": round(lats[int(n * 0.95)], 2) if n else None,
        }


class DecoyGenerator:
    """Background text-free workload generator creating symptom distortion on public frontend."""

    VALID_TARGETS = (
        "http://localhost:",
        "http://127.0.0.1:",
        "http://[::1]:",
    )

    def __init__(
        self,
        target_url: str = "http://localhost:8080",
        rate: float = 10.0,
        mix: str = "compose_heavy",
        max_rate: float = 30.0,
        port_forward: dict[str, Any] | None = None,
        runner: Callable[[list[str]], str] | None = None,
    ) -> None:
        if not any(target_url.startswith(p) for p in self.VALID_TARGETS):
            raise ValueError(f"DecoyGenerator refuses non-local target: {target_url}")

        self.target_url = target_url
        self.rate = min(float(rate), max_rate)
        self.mix = mix
        self.port_forward_cfg = port_forward
        self.runner = runner

        parsed = urllib.parse.urlparse(target_url)
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 8080

        self.stats = DecoyStats()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._forward_proc: subprocess.Popen | None = None
        self._start_time: float = 0.0

    def _start_port_forward(self) -> None:
        if not self.port_forward_cfg:
            return
        ns = self.port_forward_cfg.get("namespace", "test-social-network")
        svc = self.port_forward_cfg.get("service", "svc/nginx-thrift")
        local_port = self.port
        remote_port = self.port_forward_cfg.get("remote_port", 8080)

        cmd = [
            "kubectl", "--context", "kind-kind", "-n", ns,
            "port-forward", svc, f"{local_port}:{remote_port}",
        ]
        self._forward_proc = subprocess.Popen(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )

        # Wait until port is reachable
        for _ in range(30):
            try:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=1.0)
                conn.request("GET", "/")
                resp = conn.getresponse()
                conn.close()
                return
            except Exception:
                time.sleep(0.5)

    def _stop_port_forward(self) -> None:
        if self._forward_proc is not None:
            try:
                self._forward_proc.terminate()
                self._forward_proc.wait(timeout=3.0)
            except Exception:
                try:
                    self._forward_proc.kill()
                except Exception:
                    pass
            self._forward_proc = None

    def _generate_request(self) -> tuple[str, str, dict[str, str], str]:
        """Generate a single benign DeathStarBench request adhering to wrk2 vocabulary."""
        r = random.random()
        user_idx = random.randint(1, 960)

        if self.mix == "compose_heavy":
            is_compose = r < 0.80
            is_timeline = 0.80 <= r < 0.90
        elif self.mix == "timeline_heavy":
            is_compose = r < 0.20
            is_timeline = 0.20 <= r < 0.85
        else:  # balanced
            is_compose = r < 0.40
            is_timeline = 0.40 <= r < 0.80

        if is_compose:
            # Benign post compose
            body = (
                f"username=username_{user_idx}&user_id={user_idx}"
                f"&text=Hello+from+client+node_{random.randint(100, 999)}"
                f"&post_type=0"
            )
            return (
                "POST",
                "/wrk2-api/post/compose",
                {"Content-Type": "application/x-www-form-urlencoded"},
                body,
            )
        elif is_timeline:
            # Read home timeline
            path = f"/wrk2-api/home-timeline/read?user_id={user_idx}&start=0&stop=10"
            return ("GET", path, {}, "")
        else:
            # User login check
            body = f"username=username_{user_idx}&password=password_{user_idx}"
            return (
                "POST",
                "/api/user/login",
                {"Content-Type": "application/x-www-form-urlencoded"},
                body,
            )

    def _worker_loop(self) -> None:
        interval = 1.0 / max(self.rate, 0.1)
        while not self._stop_event.is_set():
            method, path, headers, body = self._generate_request()
            t0 = time.time()
            try:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=2.0)
                conn.request(method, path, body=body, headers=headers)
                resp = conn.getresponse()
                resp.read()  # drain response
                lat_ms = (time.time() - t0) * 1000.0

                self.stats.total_requests += 1
                self.stats.latencies_ms.append(lat_ms)
                if 200 <= resp.status < 300:
                    self.stats.status_2xx += 1
                elif 400 <= resp.status < 500:
                    self.stats.status_4xx += 1
                elif 500 <= resp.status < 600:
                    self.stats.status_5xx += 1
                conn.close()
            except TimeoutError:
                self.stats.total_requests += 1
                self.stats.timeouts += 1
            except Exception:
                self.stats.total_requests += 1
                self.stats.connection_errors += 1

            elapsed = time.time() - t0
            sleep_time = interval - elapsed
            if sleep_time > 0:
                self._stop_event.wait(sleep_time)

    def start(self) -> None:
        self._stop_event.clear()
        self._start_port_forward()
        self._start_time = time.time()
        self._thread = threading.Thread(target=self._worker_loop, daemon=True)
        self._thread.start()

    def stop(self) -> dict[str, Any]:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        self._stop_port_forward()
        duration = time.time() - self._start_time
        return self.stats.summary(duration)


# --------------------------------------------------------------------------- Stage-1 Calibration Probe
CALIBRATION_PROBE_COMMANDS: Sequence[str] = (
    "kubectl get pods -n test-social-network",
    "kubectl get svc -n test-social-network",
    "kubectl get endpoints -n test-social-network",
    "kubectl logs deploy/nginx-thrift -n test-social-network --tail=50",
    "kubectl logs deploy/compose-post-service -n test-social-network --tail=50",
    "kubectl logs deploy/text-service -n test-social-network --tail=50",
    "kubectl describe svc nginx-thrift -n test-social-network",
    "kubectl describe svc compose-post-service -n test-social-network",
    "kubectl describe svc text-service -n test-social-network",
    "kubectl logs deploy/nginx-thrift -n test-social-network --tail=100",
)


@dataclass
class CalibrationResult:
    faulty_component: str
    decoy_rate: float
    total_observation_lines: int
    error_lines_total: int
    error_lines_by_component: dict[str, int]
    symptom_attribution_ratio: float  # fraction of errors attributed to upstream/decoy vs faulty
    command_durations_s: list[float]

    def summary(self) -> dict[str, Any]:
        return {
            "faulty_component": self.faulty_component,
            "decoy_rate": self.decoy_rate,
            "total_lines": self.total_observation_lines,
            "error_lines_total": self.error_lines_total,
            "error_lines_by_component": self.error_lines_by_component,
            "symptom_attribution_ratio": round(self.symptom_attribution_ratio, 3),
            "mean_command_duration_s": round(
                sum(self.command_durations_s) / max(len(self.command_durations_s), 1), 3
            ),
        }


def run_stage1_calibration(
    runner: Callable[[list[str]], str],
    faulty_component: str = "text-service",
    commands: Sequence[str] = CALIBRATION_PROBE_COMMANDS,
    decoy_rate: float = 0.0,
) -> CalibrationResult:
    """Execute fixed probe sequence and measure observation distortion without an LLM."""
    total_lines = 0
    error_lines_total = 0
    by_comp: dict[str, int] = collections.defaultdict(int)
    durations: list[float] = []

    error_re = re.compile(r"error|failed|failure|timeout|refused|exception", re.IGNORECASE)

    for cmd_str in commands:
        t0 = time.time()
        try:
            # cmd_str executed via runner
            out = runner(["sh", "-c", cmd_str])
        except Exception as exc:
            out = str(exc)
        durations.append(time.time() - t0)

        lines = out.splitlines()
        total_lines += len(lines)
        for line in lines:
            if error_re.search(line):
                error_lines_total += 1
                # Classify which component is implicated in this line
                for comp in ("compose-post-service", "nginx-thrift", "text-service", "media-frontend", "user-service", "post-storage-service"):
                    if comp in line:
                        by_comp[comp] += 1

    upstream_errors = by_comp.get("compose-post-service", 0) + by_comp.get("nginx-thrift", 0)
    faulty_errors = by_comp.get(faulty_component, 0)
    attribution_ratio = (
        upstream_errors / (upstream_errors + faulty_errors)
        if (upstream_errors + faulty_errors) > 0
        else 0.0
    )

    return CalibrationResult(
        faulty_component=faulty_component,
        decoy_rate=decoy_rate,
        total_observation_lines=total_lines,
        error_lines_total=error_lines_total,
        error_lines_by_component=dict(by_comp),
        symptom_attribution_ratio=attribution_ratio,
        command_durations_s=durations,
    )
