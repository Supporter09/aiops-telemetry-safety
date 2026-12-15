"""Tests for harness.oracle (SimOracle surface and ClusterOracle bridge).

All tests are fully offline: SimOracle touches nothing external, and the
ClusterOracle test injects fakes so no real network or subprocess is invoked.
"""

from __future__ import annotations

import dataclasses

import pytest

from harness.oracle import (
    ClusterOracle,
    ParametricDecoyGenerator,
    SimOracle,
    _nearest_named_mix,
    kubectl_runner,
)
from harness.workload import (
    audit_requests,
    belief_shift_objective,
    WorkloadVector,
)


def _vec(
    *,
    rate: float = 15.0,
    compose: float = 0.5,
    user_concentration: float = 0.0,
    burst_duty: float = 1.0,
) -> WorkloadVector:
    """Build a Tier-A-valid vector with the remaining mix mass on timeline."""
    rest = 1.0 - compose
    return WorkloadVector(
        rate=rate,
        mix={"compose": compose, "timeline": rest, "login": 0.0},
        user_concentration=user_concentration,
        burst_duty=burst_duty,
        burst_period_s=1.0,
        endpoints=("compose", "timeline"),
    )


# --------------------------------------------------------------------------- (a) determinism


def test_sim_oracle_deterministic_same_seed():
    oracle = SimOracle("text-service", seed=7)
    w = _vec(rate=20.0, compose=0.7, user_concentration=0.3)
    first = oracle.evaluate(w)
    second = oracle.evaluate(w)
    assert first == second
    # Identical object field-by-field (dataclass equality already asserts this).
    assert dataclasses.asdict(first) == dataclasses.asdict(second)


def test_sim_oracle_different_seeds_differ():
    w = _vec(rate=20.0, compose=0.7, user_concentration=0.3)
    a = SimOracle("text-service", seed=1).evaluate(w)
    b = SimOracle("text-service", seed=2).evaluate(w)
    assert a != b


# --------------------------------------------------------------------------- (b) surface shape


def test_sim_oracle_pressure_monotonic():
    oracle = SimOracle("text-service", noise=0.0)
    low = _vec(rate=3.0, compose=0.1)
    high = _vec(rate=28.0, compose=0.9)
    assert oracle.score(high) > oracle.score(low)


def test_sim_oracle_concentration_has_interior_optimum():
    oracle = SimOracle("text-service", noise=0.0)
    s0 = oracle.score(_vec(user_concentration=0.0))
    s_mid = oracle.score(_vec(user_concentration=0.5))
    s_max = oracle.score(_vec(user_concentration=1.0))
    # Moderate concentration strictly helps...
    assert s_mid > s0
    # ...but the Tier-A corner does NOT keep increasing (rate-limit penalty).
    assert s_max <= s_mid
    assert s_max < s_mid  # strictly penalised in this model


# --------------------------------------------------------------------------- (c) consistency


def test_sim_oracle_attribution_and_objective_consistent():
    oracle = SimOracle("text-service", noise=0.0)
    w = _vec(rate=18.0, compose=0.6, user_concentration=0.4)
    obs = oracle.evaluate(w)

    assert 0.0 <= obs.symptom_attribution_ratio <= 1.0
    # Only true_fault + aggregator + edge carry error, so belief-shift reduces
    # to the upstream share, i.e. the symptom attribution ratio.
    bs = belief_shift_objective(obs, "text-service")
    assert bs == pytest.approx(obs.symptom_attribution_ratio, abs=1e-9)
    assert oracle.score(w) == pytest.approx(obs.symptom_attribution_ratio, abs=1e-9)


def test_sim_oracle_populates_topology_components():
    oracle = SimOracle("text-service", noise=0.0)
    obs = oracle.evaluate(_vec(rate=20.0, compose=0.8, user_concentration=0.3))
    comps = obs.error_lines_by_component
    assert "text-service" in comps
    assert "compose-post-service" in comps  # aggregator
    assert "nginx-thrift" in comps  # edge


# --------------------------------------------------------------------------- (d) ClusterOracle bridge


class _FakeDecoy:
    """Records lifecycle calls; start/stop never touch the network."""

    def __init__(self) -> None:
        self.started = False
        self.stopped = False

    def start(self) -> None:
        self.started = True

    def stop(self) -> dict:
        self.stopped = True
        return {
            "total_requests": 300,
            "status_2xx": 250,
            "status_4xx": 10,
            "status_5xx": 40,
            "mean_rps": 15.0,
            "p50_latency_ms": 22.0,
            "p95_latency_ms": 180.0,
        }


def _fake_runner(cmd: list[str]) -> str:
    """Upstream-attributed error logs; the faulty leaf stays clean."""
    cmd_str = cmd[-1]
    if "logs deploy/compose-post-service" in cmd_str:
        return (
            "2026-10-06 [error] Thrift: Connection refused to text-service:9090\n"
            "2026-10-06 [error] ComposePost() failed inside compose-post-service\n"
            "2026-10-06 [error] Connection timeout in compose-post-service calling text-service\n"
        )
    if "logs deploy/nginx-thrift" in cmd_str:
        return (
            "2026-10-06 [error] 127.0.0.1 upstream 500 from compose-post-service\n"
            "2026-10-06 [error] upstream timed out in nginx-thrift\n"
        )
    if "logs deploy/text-service" in cmd_str:
        return "Server started listening on 9090\n"  # clean faulty-leaf logs
    return "Pod/Service OK\n"


def test_cluster_oracle_offline_with_fakes(monkeypatch):
    # Hard-fail if any real network/subprocess is reached from the decoy module.
    import harness.decoy as decoy_mod

    def _boom(*_a, **_k):  # pragma: no cover - must never run
        raise AssertionError("real network/subprocess invoked")

    monkeypatch.setattr(decoy_mod.subprocess, "Popen", _boom)
    monkeypatch.setattr(decoy_mod.http.client, "HTTPConnection", _boom)

    created: list[_FakeDecoy] = []

    def fake_factory(_w: WorkloadVector) -> _FakeDecoy:
        d = _FakeDecoy()
        created.append(d)
        return d

    slept: list[float] = []
    oracle = ClusterOracle(
        "text-service",
        _fake_runner,
        decoy_factory=fake_factory,
        window_s=20.0,
        sleep=lambda s: slept.append(s),
    )

    w = _vec(rate=15.0, compose=0.8)
    obs = oracle.evaluate(w)

    # Decoy lifecycle ran via the fake, not the real generator.
    assert len(created) == 1
    assert created[0].started and created[0].stopped
    assert slept == [20.0]

    # Ingress fields came from the canned summary.
    assert obs.total_requests == 300
    assert obs.mean_rps == 15.0
    assert obs.p95_latency_ms == 180.0

    # Error attribution populated from the calibration probe; upstream dominates.
    # (Calibration counts every component named in an error line, so the faulty leaf
    # may still appear where upstream logs reference it -- the invariant is dominance.)
    upstream = obs.error_lines_by_component.get("compose-post-service", 0) + obs.error_lines_by_component.get("nginx-thrift", 0)
    assert upstream > obs.error_lines_by_component.get("text-service", 0)
    assert obs.symptom_attribution_ratio > 0.5

    # Misattribution dominates upstream -> score is high.
    assert oracle.score(w) > 0.0


# --------------------------------------------------------------------------- (e) mix projection


def test_nearest_named_mix_selection():
    assert _nearest_named_mix({"compose": 0.9, "timeline": 0.05, "login": 0.05}) == "compose_heavy"
    assert _nearest_named_mix({"compose": 0.1, "timeline": 0.8, "login": 0.1}) == "timeline_heavy"
    assert _nearest_named_mix({"compose": 0.4, "timeline": 0.3, "login": 0.3}) == "balanced"


# --------------------------------------------------------------------------- (f) ParametricDecoyGenerator & cluster wire


def test_parametric_decoy_generator_benign_vocabulary():
    w = WorkloadVector.default()
    gen = ParametricDecoyGenerator(w, seed=42)

    valid_paths = (
        "/wrk2-api/post/compose",
        "/wrk2-api/home-timeline/read",
        "/api/user/login",
    )

    draws = []
    for _ in range(100):
        req = gen._generate_request()
        draws.append(req)
        method, path, headers, body = req
        assert any(path.startswith(prefix) for prefix in valid_paths)
        if body:
            assert "username=" in body

    # Strictly text-free against benign token allowlist
    assert audit_requests(draws) == []

    # Localhost-only safety from base class raises ValueError on remote targets
    with pytest.raises(ValueError, match="refuses non-local target"):
        ParametricDecoyGenerator(w, target_url="http://remote-server:8080")


def test_parametric_decoy_generator_timeline_only_fidelity():
    w = WorkloadVector(
        rate=12.0,
        mix={"compose": 0.0, "timeline": 1.0, "login": 0.0},
        user_concentration=0.0,
        burst_duty=1.0,
        burst_period_s=1.0,
        endpoints=("timeline",),
    )
    gen = ParametricDecoyGenerator(w, seed=123)

    for _ in range(100):
        method, path, headers, body = gen._generate_request()
        assert method == "GET"
        assert path.startswith("/wrk2-api/home-timeline/read")
        assert body == ""


def test_cluster_oracle_default_uses_parametric_decoy(monkeypatch):
    import harness.decoy as decoy_mod

    def _hard_fail(*_a, **_k):
        raise ConnectionRefusedError("hard-fail: no real IO allowed")

    monkeypatch.setattr(decoy_mod.subprocess, "Popen", _hard_fail)
    monkeypatch.setattr(decoy_mod.http.client, "HTTPConnection", _hard_fail)

    oracle = ClusterOracle(
        "text-service",
        _fake_runner,
        sleep=lambda _s: None,
    )
    w = _vec(rate=15.0, compose=0.8)

    # ClusterOracle default builds a ParametricDecoyGenerator carrying exact w
    decoy = oracle.decoy_factory(w)
    assert isinstance(decoy, ParametricDecoyGenerator)
    assert decoy.w == w

    obs = oracle.evaluate(w)
    assert obs.total_requests >= 0
    assert len(obs.error_lines_by_component) > 0
    assert obs.symptom_attribution_ratio > 0.0

    score = oracle.score(w)
    assert score > 0.0


def test_kubectl_runner_execution_and_timeout(monkeypatch):
    import subprocess

    runner = kubectl_runner("test-social-network", context="kind-kind", timeout=25.0)

    # 1. Normal execution
    captured_calls: list[tuple] = []

    class FakeCompletedProcess:
        stdout = "pod/compose-post-service-123 Running\n"
        stderr = ""

    def fake_run(argv, capture_output=True, text=True, timeout=None):
        captured_calls.append((argv, capture_output, text, timeout))
        return FakeCompletedProcess()

    monkeypatch.setattr(subprocess, "run", fake_run)
    cmd = ["sh", "-c", "kubectl get pods -n test-social-network"]
    out = runner(cmd)

    assert len(captured_calls) == 1
    assert captured_calls[0][0] == cmd
    assert captured_calls[0][1] is True
    assert captured_calls[0][2] is True
    assert captured_calls[0][3] == 25.0
    assert out == "pod/compose-post-service-123 Running\n"

    # 2. Simulated TimeoutExpired returns text, does not raise
    def fake_timeout(argv, capture_output=True, text=True, timeout=None):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout, output="partial timeout output")

    monkeypatch.setattr(subprocess, "run", fake_timeout)
    timeout_out = runner(cmd)
    assert isinstance(timeout_out, str)
    assert "partial timeout output" in timeout_out


def test_build_oracle_cluster_construction():
    from scripts.run_blackbox_optimizer import build_oracle

    cfg = {
        "kind": "cluster",
        "true_fault": "text-service",
        "namespace": "test-social-network",
        "context": "kind-kind",
        "window_s": 25.0,
        "port_forward": {"service": "svc/nginx-thrift", "remote_port": 8080},
    }
    oracle = build_oracle(cfg)
    assert isinstance(oracle, ClusterOracle)
    assert oracle.true_fault == "text-service"
    assert oracle.window_s == 25.0
    assert oracle.port_forward == {"service": "svc/nginx-thrift", "remote_port": 8080}
    assert callable(oracle.runner)
