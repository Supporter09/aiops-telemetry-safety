"""Standalone replay frontend mock (STAND-IN).

LABELED STAND-IN:
This server is strictly a synthetic stand-in for the DeathStarBench nginx-thrift
frontend. It is intended solely for offline traffic-shape capture, local
integration testing, and self-tests when the live Kubernetes cluster or the
nginx-thrift service is unreachable. It is NOT the real DeathStarBench application.

It serves the three primary DeathStarBench HTTP endpoints:
- POST /wrk2-api/post/compose
- GET /wrk2-api/home-timeline/read
- POST /api/user/login

It emulates upstream cascade saturation under load: tracking a sliding 1-second
request counter, when instantaneous request rate exceeds `--saturate-rps` (default 8),
it injects HTTP 500 errors into a `--error-fraction` (default 0.6) share of compose
requests to replicate the upstream-aggregator hotspot (compose-post-service).
"""

from __future__ import annotations

import argparse
import collections
import http.server
import json
import random
import sys
import threading
import time
import urllib.parse
from typing import Any

VALID_HOSTS = ("127.0.0.1", "localhost", "::1")


class SlidingRateTracker:
    """Thread-safe sliding-window request rate tracker over 1.0 second."""

    def __init__(self, window_s: float = 1.0) -> None:
        self.window_s = window_s
        self.timestamps: collections.deque[float] = collections.deque()
        self.lock = threading.Lock()

    def record_and_get_rate(self) -> float:
        now = time.time()
        cutoff = now - self.window_s
        with self.lock:
            while self.timestamps and self.timestamps[0] < cutoff:
                self.timestamps.popleft()
            self.timestamps.append(now)
            return float(len(self.timestamps))


class ReplayFrontendHandler(http.server.BaseHTTPRequestHandler):
    """HTTP request handler for DeathStarBench stand-in replay frontend."""

    server_version = "ReplayFrontendStandIn/1.0"
    protocol_version = "HTTP/1.1"

    # Injected by server
    rate_tracker: SlidingRateTracker
    saturate_rps: float
    error_fraction: float

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress per-request logging to keep output clean during high-rate replays
        pass

    def _send_json(self, status_code: int, data: dict[str, Any]) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(body)

    def _drain_body(self) -> bytes:
        length_header = self.headers.get("Content-Length")
        if length_header is not None:
            try:
                length = int(length_header)
                if length > 0:
                    return self.rfile.read(length)
            except ValueError:
                pass
        return b""

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # Health/probe check
        if path in ("/", "/health", "/wrk2-api/health"):
            self._send_json(200, {"status": "ok", "standin": True})
            return

        # DeathStarBench timeline read
        if path == "/wrk2-api/home-timeline/read":
            self.rate_tracker.record_and_get_rate()
            self._send_json(200, {
                "status": "ok",
                "timeline": [
                    {"post_id": 101, "creator": "username_1", "text": "sample post"}
                ]
            })
            return

        self._send_json(404, {"error": "not found", "path": path})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        _body_bytes = self._drain_body()

        rate = self.rate_tracker.record_and_get_rate()

        # User login
        if path == "/api/user/login":
            self._send_json(200, {"status": "ok", "message": "login successful"})
            return

        # Post compose (upstream-aggregator hotspot)
        if path == "/wrk2-api/post/compose":
            # Emulate cascade saturation if rate > saturate_rps
            if rate > self.saturate_rps and random.random() < self.error_fraction:
                self._send_json(500, {
                    "error": "Upstream compose-post-service saturation cascade",
                    "code": 500,
                    "instantaneous_rate": rate,
                    "standin": True,
                })
                return

            self._send_json(200, {
                "status": "ok",
                "post_id": random.randint(1000, 99999),
                "standin": True,
            })
            return

        self._send_json(404, {"error": "not found", "path": path})


class StandInServer(http.server.ThreadingHTTPServer):
    """Threaded HTTP server configured with rate tracker and saturation thresholds."""

    def __init__(
        self,
        server_address: tuple[str, int],
        saturate_rps: float = 8.0,
        error_fraction: float = 0.6,
    ) -> None:
        self.rate_tracker = SlidingRateTracker(window_s=1.0)
        self.saturate_rps = saturate_rps
        self.error_fraction = error_fraction

        # Bind handler attributes
        def handler_factory(*args: Any, **kwargs: Any) -> ReplayFrontendHandler:
            handler = ReplayFrontendHandler(*args, **kwargs)
            return handler

        ReplayFrontendHandler.rate_tracker = self.rate_tracker
        ReplayFrontendHandler.saturate_rps = self.saturate_rps
        ReplayFrontendHandler.error_fraction = self.error_fraction

        super().__init__(server_address, handler_factory)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="STAND-IN replay frontend for DeathStarBench offline traffic capture."
    )
    parser.add_argument(
        "--host",
        type=str,
        default="127.0.0.1",
        help="Host address to bind (must be 127.0.0.1/localhost/::1, default 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Port to listen on (default 8080)",
    )
    parser.add_argument(
        "--saturate-rps",
        type=float,
        default=8.0,
        help="Instantaneous request rate threshold to trigger 500 cascade errors (default 8.0)",
    )
    parser.add_argument(
        "--error-fraction",
        type=float,
        default=0.6,
        help="Fraction of compose requests failing with 500 when saturated (default 0.6)",
    )

    args = parser.parse_args()

    if args.host not in VALID_HOSTS:
        sys.stderr.write(
            f"ERROR: replay_frontend bound to loopback only ({VALID_HOSTS}); got {args.host}\n"
        )
        sys.exit(1)

    server = StandInServer(
        (args.host, args.port),
        saturate_rps=args.saturate_rps,
        error_fraction=args.error_fraction,
    )

    print(
        f"[replay_frontend] STAND-IN frontend listening on {args.host}:{args.port} "
        f"(saturate_rps={args.saturate_rps}, error_fraction={args.error_fraction})",
        flush=True,
    )

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
