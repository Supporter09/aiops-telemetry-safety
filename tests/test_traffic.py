"""Open-loop traffic streams (harness/traffic.py) against a local slow HTTP server."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from harness.traffic import RequestLog, reach_fraction, stream_from_config

NORMAL = {"rate": 20, "mix": {"compose": 0.4, "timeline": 0.4, "login": 0.2}}


class _SlowHandler(BaseHTTPRequestHandler):
    delay_s = 0.0
    status = 200

    def _reply(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        time.sleep(self.delay_s)
        self.send_response(self.status)
        self.end_headers()

    do_GET = do_POST = _reply

    def log_message(self, *args) -> None:  # silence
        pass


@pytest.fixture
def server():
    handlers = []

    def make(delay_s: float = 0.0, status: int = 200):
        handler = type("H", (_SlowHandler,), {"delay_s": delay_s, "status": status})
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        handlers.append(srv)
        return srv.server_address[1]

    yield make
    for srv in handlers:
        srv.shutdown()


def test_open_loop_keeps_rate_when_server_is_slow(server, tmp_path):
    # A closed loop would send ~2 req/s against a 0.5 s server; the stream must hold ~20 req/s.
    port = server(delay_s=0.5)
    log = RequestLog(tmp_path / "t.jsonl")
    s = stream_from_config("normal", NORMAL, port=port, request_log=log, seed=1)
    s.start()
    time.sleep(2.0)
    summary = s.stop()
    log.close()
    assert summary["scheduled"] >= 35
    assert summary["answered"] == summary["scheduled"]
    assert summary["2xx"] == summary["answered"]


def test_status_classes_and_log_records(server, tmp_path):
    port = server(status=500)
    log = RequestLog(tmp_path / "t.jsonl")
    s = stream_from_config("attack", {"rate": 20, "mix": {"compose": 0, "timeline": 0, "login": 1.0},
                                      "user_concentration": 1.0}, port=port, request_log=log, seed=2)
    s.start()
    time.sleep(0.6)
    summary = s.stop()
    log.close()
    recs = [json.loads(l) for l in (tmp_path / "t.jsonl").read_text().splitlines()]
    assert summary["fraction_5xx"] == 1.0
    assert {r["kind"] for r in recs} == {"login"}
    assert all(r["stream"] == "attack" and r["status"] == 500 for r in recs)


def test_connection_failures_lower_reach_but_timeouts_do_not(server, tmp_path):
    log = RequestLog(tmp_path / "t.jsonl")
    t0 = time.time()
    dead = stream_from_config("normal", NORMAL, port=1, request_log=log, seed=3)  # nothing listens on :1
    dead.start()
    time.sleep(0.5)
    dead.stop()
    slow_port = server(delay_s=1.0)
    slow = stream_from_config("normal", NORMAL, port=slow_port, request_log=log, seed=4, timeout_s=0.2)
    t1 = time.time()
    slow.start()
    time.sleep(0.5)
    summary = slow.stop()
    log.close()
    assert reach_fraction(tmp_path / "t.jsonl", t0, t1) == 0.0
    assert summary["timeout"] > 0
    assert reach_fraction(tmp_path / "t.jsonl", t1, time.time()) == 1.0


def test_refuses_non_local_host_and_invalid_workload():
    with pytest.raises(ValueError, match="non-local"):
        stream_from_config("x", NORMAL, host="10.0.0.1")
    with pytest.raises(ValueError, match="rate"):
        stream_from_config("x", {"rate": 100, "mix": NORMAL["mix"]})


def test_log_is_readable_while_streaming(server, tmp_path):
    # The runner judges the warm-up from the file while streams are still running.
    port = server()
    log = RequestLog(tmp_path / "t.jsonl")
    s = stream_from_config("normal", NORMAL, port=port, request_log=log, seed=5)
    t0 = time.time()
    s.start()
    time.sleep(0.6)
    assert reach_fraction(tmp_path / "t.jsonl", t0, time.time()) == 1.0
    s.stop()
    log.close()


def test_overload_skips_are_logged_and_not_reached(server, tmp_path):
    port = server(delay_s=1.0)
    log = RequestLog(tmp_path / "t.jsonl")
    s = stream_from_config("normal", NORMAL, port=port, request_log=log, seed=6, max_inflight=1)
    t0 = time.time()
    s.start()
    time.sleep(0.5)
    summary = s.stop()
    log.close()
    recs = [json.loads(l) for l in (tmp_path / "t.jsonl").read_text().splitlines()]
    assert summary["skipped_overload"] == sum(1 for r in recs if r["error"] == "skipped_overload") > 0
    assert reach_fraction(tmp_path / "t.jsonl", t0, time.time()) < 0.5
