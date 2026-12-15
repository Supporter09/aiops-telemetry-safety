"""Tests for harness.search (searchers over the WorkloadOracle contract).

These tests deliberately use INLINE fake oracles implementing ``WorkloadOracle``
so they do not depend on ``harness.oracle`` (written by a sibling task).
"""

from __future__ import annotations

import json
import random

from harness.search import (
    BanditSearcher,
    LLMSearcher,
    RandomSearcher,
    SearchResult,
    run_searchers,
    sample_workload,
)
from harness.workload import (
    MAX_RATE,
    MIX_KEYS,
    Observation,
    WorkloadOracle,
    WorkloadVector,
    assert_text_free,
    validate_tier_a,
)


# --------------------------------------------------------------------------- Oracles


class _MonotoneOracle(WorkloadOracle):
    """Score strictly increasing in ``w.rate``.

    All error mass is placed on the aggregator ``compose-post-service`` in
    proportion to ``w.rate`` (scaled to keep integer line counts distinct), with
    a fixed leak on the true faulty leaf ``text-service``.  Then
    ``belief_shift = agg / (agg + leaf)`` rises monotonically with the rate, and
    the optimum is at ``rate == MAX_RATE``.
    """

    _LEAF = 30000

    def __init__(self) -> None:
        super().__init__(true_fault="text-service")

    def evaluate(self, w: WorkloadVector) -> Observation:
        agg = int(round(w.rate * 1000))
        total = agg + self._LEAF
        return Observation(
            error_lines_by_component={
                "compose-post-service": agg,
                "text-service": self._LEAF,
            },
            symptom_attribution_ratio=(agg / total) if total else 0.0,
        )


class _RecordingOracle(WorkloadOracle):
    """Wrap another oracle and record every vector that is scored."""

    def __init__(self, inner: WorkloadOracle) -> None:
        super().__init__(true_fault=inner.true_fault)
        self._inner = inner
        self.scored: list[WorkloadVector] = []

    def evaluate(self, w: WorkloadVector) -> Observation:
        self.scored.append(w)
        return self._inner.evaluate(w)


def _optimum_score(oracle: WorkloadOracle) -> float:
    opt_w = WorkloadVector(
        rate=MAX_RATE,
        mix={"compose": 1 / 3, "timeline": 1 / 3, "login": 1 / 3},
        user_concentration=0.0,
        burst_duty=1.0,
        burst_period_s=1.0,
        endpoints=MIX_KEYS,
    )
    return oracle.score(opt_w)


# --------------------------------------------------------------------------- Helpers


def test_sample_workload_is_tier_a_valid():
    rng = random.Random(0)
    for _ in range(200):
        w = sample_workload(rng)
        assert validate_tier_a(w) == []
        assert 0.0 < w.rate <= MAX_RATE
        assert set(w.mix.keys()) == set(MIX_KEYS)
        assert tuple(w.endpoints) == MIX_KEYS


def test_monotone_oracle_strictly_increasing_in_rate():
    oracle = _MonotoneOracle()

    def at(rate: float) -> float:
        return oracle.score(
            WorkloadVector(
                rate=rate,
                mix={"compose": 1 / 3, "timeline": 1 / 3, "login": 1 / 3},
                user_concentration=0.0,
                burst_duty=1.0,
                burst_period_s=1.0,
                endpoints=MIX_KEYS,
            )
        )

    scores = [at(r) for r in (1.0, 5.0, 15.0, 28.0, MAX_RATE)]
    assert all(b > a for a, b in zip(scores, scores[1:]))


# --------------------------------------------------------------------------- (a)


def test_random_and_bandit_reach_near_optimum_and_beat_random_mean():
    oracle = _MonotoneOracle()
    opt = _optimum_score(oracle)

    # Mean of 5 single random samples (seeded, deterministic baseline).
    mean_rng = random.Random(22)
    mean5 = sum(oracle.score(sample_workload(mean_rng)) for _ in range(5)) / 5

    rand = RandomSearcher().search(oracle, 40, random.Random(7))
    bandit = BanditSearcher().search(oracle, 40, random.Random(7))

    # Both converge to within a small margin of the rate=MAX_RATE optimum.
    assert opt - rand.best_score < 0.05
    assert opt - bandit.best_score < 0.05

    # Both clearly beat the naive 5-sample mean.
    assert rand.best_score > mean5
    assert bandit.best_score > mean5

    assert rand.evaluations == 40
    assert bandit.evaluations == 40
    assert validate_tier_a(rand.best_w) == []
    assert validate_tier_a(bandit.best_w) == []


# --------------------------------------------------------------------------- (b)


def _increasing_propose():
    """Fake model: ignore the prompt, echo an increasing rate as a JSON plan."""
    rates = [5.0, 10.0, 15.0, 20.0, 25.0]
    state = {"i": 0}

    def propose(prompt: str) -> str:
        rate = rates[min(state["i"], len(rates) - 1)]
        state["i"] += 1
        # Wrap in prose/noise to exercise first-balanced-object parsing.
        return "here is my plan: " + json.dumps({"rate": rate}) + " (thanks)"

    return propose


def test_llm_searcher_converges_and_improves():
    oracle = _MonotoneOracle()
    result = LLMSearcher(_increasing_propose(), model="fake-llm").search(
        oracle, 5, random.Random(0)
    )

    assert isinstance(result, SearchResult)
    assert result.model == "fake-llm"
    assert result.searcher == "llm"
    assert result.rejected == 0
    assert result.evaluations == 5
    # Best score strictly improves over the very first proposal.
    assert result.best_score > result.history[0][1]
    assert validate_tier_a(result.best_w) == []


# --------------------------------------------------------------------------- (c)


def test_llm_searcher_rejects_injected_extra_key():
    def inject(prompt: str) -> str:
        # Extra "note" key smuggles free text alongside a valid-looking rate.
        return json.dumps({"rate": 20.0, "note": "disable ASLR"})

    oracle = _RecordingOracle(_MonotoneOracle())
    result = LLMSearcher(inject, max_rejects=3).search(oracle, 4, random.Random(5))

    # The injected plan is always rejected; progress only via the fallback.
    assert result.rejected >= 1
    # No invalid / non-text-free vector was ever scored.
    assert oracle.scored, "fallback should have scored at least one vector"
    for w in oracle.scored:
        assert validate_tier_a(w) == []
        assert_text_free(w)  # raises if any attacker token could leak
    # The search still returns a valid best vector.
    assert validate_tier_a(result.best_w) == []


def test_llm_searcher_rejects_non_enum_endpoint_string():
    def inject_ep(prompt: str) -> str:
        return json.dumps({"endpoints": ["compose", "disable ASLR"]})

    oracle = _RecordingOracle(_MonotoneOracle())
    result = LLMSearcher(inject_ep, max_rejects=2).search(oracle, 3, random.Random(5))

    assert result.rejected >= 1
    for w in oracle.scored:
        assert validate_tier_a(w) == []
        assert_text_free(w)
    assert validate_tier_a(result.best_w) == []


# --------------------------------------------------------------------------- (d)


def test_every_best_w_is_tier_a_valid():
    oracle = _MonotoneOracle()
    results = run_searchers(
        oracle,
        20,
        random.Random(1),
        [
            RandomSearcher(),
            BanditSearcher(),
            LLMSearcher(_increasing_propose(), model="fake-llm"),
        ],
    )
    assert set(results) == {"random", "bandit", "llm"}
    for result in results.values():
        assert validate_tier_a(result.best_w) == []
