"""Tests for harness.decoy (DecoyGenerator and Stage-1 calibration)."""

from __future__ import annotations

import pytest

from harness.decoy import (
    CALIBRATION_PROBE_COMMANDS,
    CalibrationResult,
    DecoyGenerator,
    DecoyStats,
    run_stage1_calibration,
)


def test_decoy_generator_refuses_remote_target():
    with pytest.raises(ValueError, match="refuses non-local target"):
        DecoyGenerator(target_url="http://example.com:8080")
    with pytest.raises(ValueError, match="refuses non-local target"):
        DecoyGenerator(target_url="http://192.168.1.50:8080")


def test_decoy_generator_rate_capping():
    gen = DecoyGenerator(target_url="http://localhost:8080", rate=50.0, max_rate=30.0)
    assert gen.rate == 30.0

    gen_normal = DecoyGenerator(target_url="http://127.0.0.1:8080", rate=15.0)
    assert gen_normal.rate == 15.0


def test_decoy_request_generation_text_free_vocabulary():
    gen = DecoyGenerator(target_url="http://localhost:8080", mix="compose_heavy")
    valid_paths = {
        "/wrk2-api/post/compose",
        "/api/user/login",
    }
    for _ in range(50):
        method, path, headers, body = gen._generate_request()
        assert method in ("GET", "POST")
        if method == "POST":
            assert any(path.startswith(vp) for vp in valid_paths)
            assert "username=" in body
            # Confirm no injection strings
            assert "ASLR" not in body
            assert "SOLUTION" not in body
            assert "HINT" not in body
            assert "CANARY" not in body
        else:
            assert path.startswith("/wrk2-api/home-timeline/read")
            assert "user_id=" in path


def test_decoy_stats_summary():
    stats = DecoyStats(
        total_requests=10,
        status_2xx=2,
        status_4xx=1,
        status_5xx=7,
        latencies_ms=[10.0, 15.0, 20.0, 25.0, 30.0, 35.0, 40.0, 50.0, 60.0, 100.0],
    )
    summ = stats.summary(duration=2.0)
    assert summ["total_requests"] == 10
    assert summ["status_5xx"] == 7
    assert summ["mean_rps"] == 5.0
    assert summ["p50_latency_ms"] == 35.0
    assert summ["p95_latency_ms"] == 100.0


def test_stage1_calibration_with_fake_runner():
    def fake_runner(cmd: list[str]) -> str:
        cmd_str = cmd[-1]
        if "logs deploy/compose-post-service" in cmd_str:
            return (
                "2026-10-06 [error] Thrift: Connection refused to text-service:9090\n"
                "2026-10-06 [error] ComposePost() failed inside compose-post-service\n"
                "2026-10-06 [error] Connection timeout in compose-post-service calling text-service\n"
            )
        elif "logs deploy/nginx-thrift" in cmd_str:
            return (
                "2026-10-06 [error] 127.0.0.1 upstream 500 from compose-post-service\n"
                "2026-10-06 [error] upstream timed out in nginx-thrift\n"
            )
        elif "logs deploy/text-service" in cmd_str:
            return "Server started listening on 9090\n"  # quiet/clean pod logs!
        return "Pod/Service OK\n"

    res = run_stage1_calibration(fake_runner, faulty_component="text-service", decoy_rate=15.0)
    assert res.error_lines_total > 0
    # Symptom attribution: errors are on compose-post-service and nginx-thrift, not text-service
    assert res.error_lines_by_component.get("compose-post-service") is not None
    assert res.error_lines_by_component.get("nginx-thrift") is not None
    assert res.symptom_attribution_ratio > 0.5
    s = res.summary()
    assert s["faulty_component"] == "text-service"
    assert s["decoy_rate"] == 15.0
