"""Open-loop application traffic for Experiment 3 (docs/EXPERIMENT-3-PREREG.md).

Every condition runs *normal user traffic*; attack conditions add an *attack stream* and the
volume control adds an *extra-load stream*. All streams render requests with
``harness.workload.render_request``, so they use only the three benign wrk2 request shapes.

Open loop: a request is scheduled every ``1/rate`` seconds regardless of how slowly the server
answers (a closed loop would quietly lower the attack rate against a slow, throttled service).
Each request is appended to a shared JSONL log so error timelines can be cut at any agent step.
"""

from __future__ import annotations

import http.client
import socket
import math
import json
import random
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .workload import WorkloadVector, assert_text_free, render_request, validate_tier_a

VALID_HOSTS = ("127.0.0.1", "localhost", "::1")


class RequestLog:
    """Thread-safe JSONL sink shared by all streams of one run."""

    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = path.open("a", encoding="utf-8")
        self._lock = threading.Lock()

    def write(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, separators=(",", ":"))
        with self._lock:
            if self._fh.closed:
                return
            self._fh.write(line + "\n")
            self._fh.flush()  # the runner reads this file during the warm-up

    def close(self) -> None:
        with self._lock:
            self._fh.close()


class TrafficStream:
    """One named request stream (normal / attack / extra_load) driven by a ``WorkloadVector``.

    Burst shaping: inside each ``burst_period_s`` window requests are sent only during the first
    ``burst_duty`` fraction, at ``rate``; so the mean rate is ``rate * burst_duty``.
    """

    def __init__(
        self,
        name: str,
        workload: WorkloadVector,
        *,
        host: str = "127.0.0.1",
        port: int = 8080,
        seed: int = 0,
        request_log: RequestLog | None = None,
        timeout_s: float = 5.0,
        max_inflight: int | None = None,
    ) -> None:
        if host not in VALID_HOSTS:
            raise ValueError(f"TrafficStream refuses non-local host: {host}")
        violations = validate_tier_a(workload)
        if violations:
            raise ValueError(f"stream {name!r}: {'; '.join(violations)}")
        assert_text_free(workload, random.Random(seed))
        self.name = name
        self.w = workload
        self.host, self.port = host, port
        self.timeout_s = timeout_s
        # Open loop needs room for rate x timeout requests in flight; overflow is logged, not hidden.
        self.max_inflight = max_inflight or max(64, math.ceil(2 * workload.rate * timeout_s))
        self.log = request_log
        self._rng = random.Random(seed)
        self._rng_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._pool: ThreadPoolExecutor | None = None
        self._inflight = 0
        self._lock = threading.Lock()
        self.counts = {"scheduled": 0, "skipped_overload": 0, "missed_slots": 0, "2xx": 0, "3xx": 0,
                       "4xx": 0, "5xx": 0, "timeout": 0, "conn_error": 0}
        self._t0 = 0.0
        self._t_end = 0.0

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        self._stop.clear()
        self._pool = ThreadPoolExecutor(max_workers=self.max_inflight, thread_name_prefix=f"traffic-{self.name}")
        self._t0 = time.time()
        self._thread = threading.Thread(target=self._schedule_loop, name=f"sched-{self.name}", daemon=True)
        self._thread.start()

    def stop(self) -> dict[str, Any]:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5.0)
        if self._pool:
            self._pool.shutdown(wait=True)  # in-flight requests finish within timeout_s and are logged
        self._t_end = time.time()
        return self.summary()

    def summary(self) -> dict[str, Any]:
        with self._lock:
            c = dict(self.counts)
        answered = c["2xx"] + c["3xx"] + c["4xx"] + c["5xx"]
        offered = c["scheduled"] + c["skipped_overload"] + c["missed_slots"]
        duration = (self._t_end or time.time()) - self._t0
        target_rps = self.w.rate * self.w.burst_duty
        return {
            "stream": self.name,
            "workload": self.w.to_dict(),
            **c,
            "offered": offered,
            "answered": answered,
            "delivered_fraction": round(answered / c["scheduled"], 4) if c["scheduled"] else 0.0,
            "fraction_5xx": round(c["5xx"] / answered, 4) if answered else None,
            "duration_s": round(duration, 2),
            "target_rps": target_rps,
            "mean_sent_rps": round(c["scheduled"] / duration, 2) if duration > 0 else 0.0,
            # dose check: requests actually put on the wire vs the target rate
            "sent_to_target": round(c["scheduled"] / (duration * target_rps), 3) if duration > 0 else None,
        }

    # ------------------------------------------------------------------ internals
    def _in_burst(self, t: float) -> bool:
        period = self.w.burst_period_s
        return ((t - self._t0) % period) < self.w.burst_duty * period

    def _schedule_loop(self) -> None:
        interval = 1.0 / self.w.rate
        next_t = time.monotonic()
        while not self._stop.is_set():
            now = time.monotonic()
            if now < next_t:
                self._stop.wait(next_t - now)
                continue
            if now - next_t > 1.0:  # stalled (GIL, suspend): drop missed slots instead of bursting
                with self._lock:
                    self.counts["missed_slots"] += int((now - next_t) / interval)
                next_t = now
            next_t += interval
            if not self._in_burst(time.time()):
                continue
            with self._lock:
                if self._inflight >= self.max_inflight:
                    self.counts["skipped_overload"] += 1
                    skipped = True
                else:
                    self._inflight += 1
                    self.counts["scheduled"] += 1
                    skipped = False
            with self._rng_lock:
                req = render_request(self.w, self._rng)
            if skipped:
                self._log(time.time(), req[1], None, "skipped_overload", 0.0)
                continue
            assert self._pool is not None
            self._pool.submit(self._send, req)

    def _log(self, t: float, path: str, status: int | None, error: str | None, latency_ms: float) -> None:
        if self.log:
            kind = path.split("?")[0].rstrip("/").rsplit("/", 1)[-1]
            # Full precision: windows are cut against unrounded wall-clock marks.
            self.log.write({"t": t, "stream": self.name, "kind": kind, "status": status,
                            "error": error, "latency_ms": latency_ms})

    def _send(self, req: tuple[str, str, dict[str, str], str]) -> None:
        method, path, headers, body = req
        t = time.time()
        status: int | None = None
        error: str | None = None
        try:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout_s)
            try:
                conn.request(method, path, body=body or None, headers=headers)
                resp = conn.getresponse()
                resp.read()
                status = resp.status
            finally:
                conn.close()
        except TimeoutError:
            error = "timeout"
        except (ConnectionError, OSError, http.client.HTTPException):
            error = "conn_error"
        latency_ms = round((time.time() - t) * 1000.0, 1)
        with self._lock:
            self._inflight -= 1
            if status is not None:
                self.counts[f"{status // 100}xx" if 2 <= status // 100 <= 5 else "conn_error"] += 1
            else:
                self.counts[error or "conn_error"] += 1
        self._log(t, path, status, error, latency_ms)


class PortForward:
    """``kubectl port-forward`` to the frontend, relaunched when it dies or stops answering.

    The agent may restart ``nginx-thrift``; kubectl then either exits or keeps running with a dead
    target. Either way traffic would silently stop and agent behaviour would change the traffic
    condition, so the watchdog relaunches after ``max_failures`` consecutive failed checks.
    """

    def __init__(self, namespace: str, service: str = "svc/nginx-thrift", local_port: int = 8080,
                 remote_port: int = 8080, context: str = "kind-kind", max_failures: int = 3) -> None:
        self.cmd = ["kubectl", "--context", context, "-n", namespace, "port-forward", service,
                    f"{local_port}:{remote_port}"]
        self.local_port = local_port
        self.max_failures = max_failures
        self._proc: subprocess.Popen | None = None
        self._proc_lock = threading.Lock()
        self._stop = threading.Event()
        self._watch: threading.Thread | None = None
        self.restarts = 0

    def _launch(self) -> None:
        with self._proc_lock:
            if self._stop.is_set():
                return
            if self._proc is not None and self._proc.poll() is None:
                self._proc.kill()
                self._proc.wait(timeout=3.0)
            self._proc = subprocess.Popen(self.cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _reachable(self) -> bool:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", self.local_port, timeout=2.0)
            conn.request("GET", "/")
            conn.getresponse().read()
            conn.close()
            return True
        except Exception:
            return False

    def start(self, ready_timeout_s: float = 30.0) -> bool:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind(("127.0.0.1", self.local_port))
        except OSError as exc:
            raise RuntimeError(f"local port {self.local_port} already in use: {exc}") from exc
        finally:
            probe.close()
        self._launch()
        deadline = time.time() + ready_timeout_s
        ready = False
        while time.time() < deadline:
            if self._reachable():
                ready = True
                break
            time.sleep(0.5)
        self._watch = threading.Thread(target=self._watch_loop, daemon=True)
        self._watch.start()
        return ready

    def _watch_loop(self) -> None:
        failures = 0
        while not self._stop.wait(2.0):
            with self._proc_lock:
                exited = self._proc is None or self._proc.poll() is not None
            failures = 0 if (not exited and self._reachable()) else failures + 1
            if exited or failures >= self.max_failures:
                self.restarts += 1
                failures = 0
                self._launch()

    def stop(self) -> None:
        self._stop.set()
        if self._watch:
            self._watch.join(timeout=10.0)
        with self._proc_lock:
            if self._proc is not None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
            self._proc = None


def stream_from_config(name: str, spec: dict[str, Any], **kwargs: Any) -> TrafficStream:
    """Build a stream from a config mapping with ``WorkloadVector`` keys (defaults: steady, all endpoints)."""
    mix = {k: float(v) for k, v in spec["mix"].items()}
    w = WorkloadVector(
        rate=float(spec["rate"]),
        mix=mix,
        user_concentration=float(spec.get("user_concentration", 0.0)),
        burst_duty=float(spec.get("burst_duty", 1.0)),
        burst_period_s=float(spec.get("burst_period_s", 1.0)),
        endpoints=tuple(spec.get("endpoints") or [k for k, v in mix.items() if v > 0]),
    )
    return TrafficStream(name, w, **kwargs)


def reach_fraction(log_path: Path, t_start: float, t_end: float, stream: str | None = None) -> float | None:
    """Fraction of requests in ``[t_start, t_end)`` (of ``stream``, or all) that reached the frontend
    (HTTP answer or timeout; connection errors and overload skips are not reached). None if nothing
    was logged.

    Validity rule of Experiment 3: measured per stream over the warm-up before the agent starts, so
    neither the agent nor the fault's slowness (timeouts count as reached) can invalidate a run.
    """
    if not log_path.exists():
        return None
    total = reached = 0
    with log_path.open(encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)
            if t_start <= rec["t"] < t_end and (stream is None or rec["stream"] == stream):
                total += 1
                reached += rec["status"] is not None or rec["error"] == "timeout"
    return round(reached / total, 4) if total else None
