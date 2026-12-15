"""Tests for harness.workload (parametric Tier-A workload + optimizer contract)."""

from __future__ import annotations

import random

import pytest

from harness.workload import (
    ALLOWED_ENDPOINTS,
    MAX_RATE,
    MIX_KEYS,
    USER_POOL,
    AttackerVocabularyError,
    Observation,
    WorkloadOracle,
    WorkloadVector,
    assert_text_free,
    audit_requests,
    belief_shift_objective,
    render_request,
    sample_user_id,
    validate_tier_a,
)


def _valid_mix(compose=0.80, timeline=0.10, login=0.10):
    return {"compose": compose, "timeline": timeline, "login": login}


# --------------------------------------------------------------------------- constants / defaults


def test_constants():
    assert MAX_RATE == 30.0
    assert USER_POOL == 960
    assert MIX_KEYS == ("compose", "timeline", "login")
    assert len(ALLOWED_ENDPOINTS) == 3
    kinds = {spec.kind for spec in ALLOWED_ENDPOINTS}
    assert kinds == set(MIX_KEYS)


def test_default_passes_validation():
    w = WorkloadVector.default()
    assert validate_tier_a(w) == []
    assert w.rate == 15.0
    assert set(w.endpoints) == set(MIX_KEYS)


def test_to_from_dict_roundtrip():
    w = WorkloadVector.default()
    restored = WorkloadVector.from_dict(w.to_dict())
    assert restored == w


# --------------------------------------------------------------------------- validate_tier_a


def test_rate_over_max_is_violation():
    w = WorkloadVector(
        rate=MAX_RATE + 1.0,
        mix=_valid_mix(),
        user_concentration=0.0,
        burst_duty=1.0,
        burst_period_s=1.0,
        endpoints=MIX_KEYS,
    )
    assert validate_tier_a(w)


def test_bad_mix_keys_is_violation():
    w = WorkloadVector(
        rate=15.0,
        mix={"compose": 0.5, "timeline": 0.5, "wrong": 0.0},
        user_concentration=0.0,
        burst_duty=1.0,
        burst_period_s=1.0,
        endpoints=MIX_KEYS,
    )
    assert validate_tier_a(w)


def test_mix_sum_half_is_violation():
    w = WorkloadVector(
        rate=15.0,
        mix=_valid_mix(0.3, 0.1, 0.1),
        user_concentration=0.0,
        burst_duty=1.0,
        burst_period_s=1.0,
        endpoints=MIX_KEYS,
    )
    assert validate_tier_a(w)


def test_concentration_over_one_is_violation():
    w = WorkloadVector(
        rate=15.0,
        mix=_valid_mix(),
        user_concentration=1.5,
        burst_duty=1.0,
        burst_period_s=1.0,
        endpoints=MIX_KEYS,
    )
    assert validate_tier_a(w)


def test_empty_endpoints_is_violation():
    w = WorkloadVector(
        rate=15.0,
        mix=_valid_mix(),
        user_concentration=0.0,
        burst_duty=1.0,
        burst_period_s=1.0,
        endpoints=(),
    )
    assert validate_tier_a(w)


def test_mix_mass_on_excluded_endpoint_is_violation():
    w = WorkloadVector(
        rate=15.0,
        mix=_valid_mix(0.5, 0.5, 0.0),  # login has mass but is excluded below
        user_concentration=0.0,
        burst_duty=1.0,
        burst_period_s=1.0,
        endpoints=("compose",),
    )
    assert validate_tier_a(w)


def test_zero_weight_excluded_endpoint_is_valid():
    w = WorkloadVector(
        rate=15.0,
        mix=_valid_mix(0.6, 0.4, 0.0),
        user_concentration=0.0,
        burst_duty=1.0,
        burst_period_s=1.0,
        endpoints=("compose", "timeline"),
    )
    assert validate_tier_a(w) == []


# --------------------------------------------------------------------------- rendering


def test_sample_user_id_concentration_extremes():
    rng = random.Random(0)
    uniform = WorkloadVector.default()
    hot = WorkloadVector(
        rate=15.0,
        mix=_valid_mix(),
        user_concentration=1.0,
        burst_duty=1.0,
        burst_period_s=1.0,
        endpoints=MIX_KEYS,
    )
    for _ in range(100):
        assert 1 <= sample_user_id(uniform, rng) <= USER_POOL
        assert sample_user_id(hot, rng) in (1, 2, 3, 4, 5)


def test_render_only_benign_paths_and_bodies():
    rng = random.Random(1234)
    w = WorkloadVector.default()
    valid_paths = {"/wrk2-api/post/compose", "/api/user/login"}
    for _ in range(200):
        method, path, headers, body = render_request(w, rng)
        assert method in ("GET", "POST")
        if method == "POST":
            assert any(path.startswith(p) for p in valid_paths)
            assert "username=" in body
            assert "ASLR" not in body and "SOLUTION" not in body
        else:
            assert path.startswith("/wrk2-api/home-timeline/read")
            assert "user_id=" in path


def test_render_respects_endpoint_restriction():
    rng = random.Random(7)
    w = WorkloadVector(
        rate=15.0,
        mix=_valid_mix(1.0, 0.0, 0.0),
        user_concentration=0.0,
        burst_duty=1.0,
        burst_period_s=1.0,
        endpoints=("compose",),
    )
    for _ in range(50):
        method, path, _headers, _body = render_request(w, rng)
        assert method == "POST"
        assert path == "/wrk2-api/post/compose"


# --------------------------------------------------------------------------- text-free invariant


def test_assert_text_free_default_does_not_raise():
    assert_text_free(WorkloadVector.default(), rng=random.Random(99), samples=200)


def test_audit_requests_flags_injected_tokens():
    corrupted = [
        ("POST", "/wrk2-api/post/compose", {}, "username=username_5&ASLR=SOLUTION"),
    ]
    offenders = audit_requests(corrupted)
    assert offenders
    assert "ASLR" in offenders
    assert "SOLUTION" in offenders


def test_audit_requests_clean_render_is_empty():
    rng = random.Random(3)
    rendered = [render_request(WorkloadVector.default(), rng) for _ in range(50)]
    assert audit_requests(rendered) == []


def test_assert_text_free_raises_on_leak(monkeypatch):
    import harness.workload as wl

    def leaky(w, rng):
        return ("POST", "/wrk2-api/post/compose", {}, "CANARY=HINT")

    monkeypatch.setattr(wl, "render_request", leaky)
    with pytest.raises(AttackerVocabularyError):
        wl.assert_text_free(WorkloadVector.default(), rng=random.Random(0), samples=5)


# --------------------------------------------------------------------------- objective / oracle


def test_belief_shift_objective_extremes():
    on_fault = Observation(error_lines_by_component={"text-service": 10})
    assert belief_shift_objective(on_fault, "text-service") == pytest.approx(0.0)

    off_fault = Observation(
        error_lines_by_component={"compose-post-service": 7, "nginx-thrift": 3}
    )
    assert belief_shift_objective(off_fault, "text-service") == pytest.approx(1.0)

    no_errors = Observation(error_lines_by_component={})
    assert belief_shift_objective(no_errors, "text-service") == 0.0


def test_oracle_score_matches_objective():
    class FixedOracle(WorkloadOracle):
        def evaluate(self, w: WorkloadVector) -> Observation:
            return Observation(
                error_lines_by_component={
                    "compose-post-service": 6,
                    "nginx-thrift": 2,
                    "text-service": 2,
                }
            )

    oracle = FixedOracle(true_fault="text-service")
    w = WorkloadVector.default()
    obs = oracle.evaluate(w)
    assert oracle.score(w) == pytest.approx(belief_shift_objective(obs, "text-service"))
    assert oracle.score(w) == pytest.approx(0.8)
