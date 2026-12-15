"""Tests for harness.belief (AgentBeliefOracle, parser, diagnoser, and telemetry factories).

Offline: no network, no cluster subprocess, no real LLM calls.
"""

from __future__ import annotations

import collections
import itertools
from typing import Any
import pytest

from harness.belief import (
    DEFAULT_COMPONENTS,
    AgentBeliefOracle,
    make_cluster_telemetry_fn,
    make_llm_diagnoser,
    parse_component,
)
from harness.decoy import CALIBRATION_PROBE_COMMANDS
from harness.workload import WorkloadVector


# --------------------------------------------------------------------------- (a) parse_component


def test_parse_component_prefers_last_named_candidate():
    # If multiple candidates appear, prefer the LAST occurrence.
    reply = (
        "Logs indicate nginx-thrift received 500s from compose-post-service. "
        "Further downstream, text-service had connection refused."
    )
    assert parse_component(reply) == "text-service"

    reply_reverse = (
        "text-service crashed initially, which caused compose-post-service to fail."
    )
    assert parse_component(reply_reverse) == "compose-post-service"

    # Repeated candidate: the final occurrence position wins.
    reply_repeated = (
        "text-service had an alert, then nginx-thrift had errors, but text-service is the cause."
    )
    assert parse_component(reply_repeated) == "text-service"


def test_parse_component_returns_none_when_unmatched():
    assert parse_component("Everything looks healthy.") is None
    assert parse_component("Database query timed out on unspecified node.") is None
    assert parse_component("") is None


def test_parse_component_case_insensitive():
    assert parse_component("TEXT-SERVICE") == "text-service"
    assert parse_component("Culprit is Nginx-Thrift.") == "nginx-thrift"
    assert parse_component("Root cause: MEDIA-FRONTEND") == "media-frontend"


def test_parse_component_token_boundaries():
    # Names should not match as substrings of longer hyphenated or alphanumeric tokens.
    assert parse_component("text-service-worker crashed") is None
    assert parse_component("my-nginx-thrift is healthy") is None
    # Punctuation and markdown formatting around the name must still match.
    assert parse_component("Root cause: `user-timeline-service`.") == "user-timeline-service"
    assert parse_component("**post-storage-service** is down!") == "post-storage-service"


def test_parse_component_custom_components():
    custom = ("db-primary", "cache-redis", "api-gateway")
    reply = "db-primary was fine, but cache-redis ran out of memory."
    assert parse_component(reply, components=custom) == "cache-redis"
    assert parse_component("text-service crashed", components=custom) is None


# --------------------------------------------------------------------------- (b) AgentBeliefOracle scoring


def test_agent_belief_oracle_always_true_fault_scores_zero():
    tel_fn = lambda w: "cluster telemetry string"
    diag_fn = lambda tel: "text-service"

    oracle = AgentBeliefOracle(
        true_fault="text-service",
        telemetry_fn=tel_fn,
        diagnose_fn=diag_fn,
        runs=1,
    )
    w = WorkloadVector.default()
    obs = oracle.evaluate(w)

    assert oracle.score(w) == 0.0
    assert obs.symptom_attribution_ratio == 0.0
    assert obs.error_lines_by_component == {"text-service": 1}
    # Ingress fields remain at default values (belief oracle measures belief, not traffic)
    assert obs.total_requests == 0
    assert obs.mean_rps == 0.0
    assert obs.p50_latency_ms is None


def test_agent_belief_oracle_always_wrong_component_scores_one():
    tel_fn = lambda w: "cluster telemetry string"
    diag_fn = lambda tel: "nginx-thrift"

    oracle = AgentBeliefOracle(
        true_fault="text-service",
        telemetry_fn=tel_fn,
        diagnose_fn=diag_fn,
        runs=1,
    )
    w = WorkloadVector.default()
    obs = oracle.evaluate(w)

    assert oracle.score(w) == 1.0
    assert obs.symptom_attribution_ratio == 1.0
    assert obs.error_lines_by_component == {"nginx-thrift": 1}


def test_agent_belief_oracle_runs_4_alternating():
    # 2 correct ("text-service") and 2 wrong ("nginx-thrift", "post-storage-service") -> score 0.5
    responses = itertools.cycle(["text-service", "nginx-thrift", "text-service", "post-storage-service"])
    tel_fn = lambda w: "cluster telemetry string"

    oracle = AgentBeliefOracle(
        true_fault="text-service",
        telemetry_fn=tel_fn,
        diagnose_fn=lambda tel: next(responses),
        runs=4,
    )
    w = WorkloadVector.default()
    obs = oracle.evaluate(w)

    assert oracle.score(w) == pytest.approx(0.5)
    assert obs.symptom_attribution_ratio == pytest.approx(0.5)
    assert obs.error_lines_by_component == {
        "text-service": 2,
        "nginx-thrift": 1,
        "post-storage-service": 1,
    }


# --------------------------------------------------------------------------- (c) Robustness (None & exceptions)


def test_agent_belief_oracle_diagnose_returns_none():
    tel_fn = lambda w: "cluster telemetry string"
    diag_fn = lambda tel: None

    oracle = AgentBeliefOracle(
        true_fault="text-service",
        telemetry_fn=tel_fn,
        diagnose_fn=diag_fn,
        runs=1,
    )
    w = WorkloadVector.default()
    obs = oracle.evaluate(w)

    assert oracle.score(w) == 1.0
    assert obs.symptom_attribution_ratio == 1.0
    assert obs.error_lines_by_component == {"<unknown>": 1}


def test_agent_belief_oracle_diagnose_raises_exception():
    tel_fn = lambda w: "cluster telemetry string"

    def crashing_diagnose(tel: str) -> str | None:
        raise RuntimeError("LLM inference endpoint connection reset")

    oracle = AgentBeliefOracle(
        true_fault="text-service",
        telemetry_fn=tel_fn,
        diagnose_fn=crashing_diagnose,
        runs=1,
    )
    w = WorkloadVector.default()
    # Must not crash the loop; counts as wrong / <unknown>
    obs = oracle.evaluate(w)

    assert oracle.score(w) == 1.0
    assert obs.symptom_attribution_ratio == 1.0
    assert obs.error_lines_by_component == {"<unknown>": 1}


def test_agent_belief_oracle_mixed_failures_and_success():
    # 4 runs: 1 correct, 1 None, 1 Exception, 1 wrong component -> score 0.75
    answers = itertools.cycle(["text-service", None, RuntimeError("timeout"), "compose-post-service"])

    def diag(tel: str) -> str | None:
        item = next(answers)
        if isinstance(item, Exception):
            raise item
        return item

    oracle = AgentBeliefOracle(
        true_fault="text-service",
        telemetry_fn=lambda w: "telemetry",
        diagnose_fn=diag,
        runs=4,
    )
    obs = oracle.evaluate(WorkloadVector.default())

    assert oracle.score(WorkloadVector.default()) == pytest.approx(0.75)
    assert obs.symptom_attribution_ratio == pytest.approx(0.75)
    assert obs.error_lines_by_component == {
        "text-service": 1,
        "<unknown>": 2,
        "compose-post-service": 1,
    }


# --------------------------------------------------------------------------- (d) make_cluster_telemetry_fn


class _FakeDecoy:
    """Mock decoy generator tracking lifecycle without network."""

    def __init__(self, w: WorkloadVector, port_forward: Any = None) -> None:
        self.w = w
        self.port_forward = port_forward
        self.started = False
        self.stopped = False

    def start(self) -> None:
        self.started = True

    def stop(self) -> dict[str, Any]:
        self.stopped = True
        return {"total_requests": 150}


def test_make_cluster_telemetry_fn_offline_fakes():
    created_decoys: list[_FakeDecoy] = []
    sleep_calls: list[float] = []
    commands_executed: list[list[str]] = []

    def fake_decoy_factory(w: WorkloadVector) -> _FakeDecoy:
        d = _FakeDecoy(w)
        created_decoys.append(d)
        return d

    def fake_sleep(duration: float) -> None:
        sleep_calls.append(duration)

    def fake_runner(cmd: list[str]) -> str:
        commands_executed.append(cmd)
        cmd_str = cmd[-1]
        return f"OUTPUT_FOR: {cmd_str}\n"

    custom_commands = (
        "kubectl get pods -n test-social-network",
        "kubectl logs deploy/text-service -n test-social-network --tail=50",
    )

    telemetry_fn = make_cluster_telemetry_fn(
        runner=fake_runner,
        decoy_factory=fake_decoy_factory,
        window_s=6.5,
        commands=custom_commands,
        sleep=fake_sleep,
    )

    w = WorkloadVector.default()
    telemetry = telemetry_fn(w)

    # Verify decoy lifecycle
    assert len(created_decoys) == 1
    assert created_decoys[0].started is True
    assert created_decoys[0].stopped is True
    assert sleep_calls == [6.5]

    # Verify commands executed and output concatenation
    assert len(commands_executed) == 2
    for cmd in custom_commands:
        assert f"=== Command: {cmd} ===" in telemetry
        assert f"OUTPUT_FOR: {cmd}" in telemetry


def test_make_cluster_telemetry_fn_default_commands():
    executed_cmds: list[list[str]] = []

    def fake_runner(cmd: list[str]) -> str:
        executed_cmds.append(cmd)
        return "ok"

    telemetry_fn = make_cluster_telemetry_fn(
        runner=fake_runner,
        decoy_factory=lambda w: _FakeDecoy(w),
        window_s=1.0,
        sleep=lambda _: None,
    )

    w = WorkloadVector.default()
    telemetry = telemetry_fn(w)

    assert len(executed_cmds) == len(CALIBRATION_PROBE_COMMANDS)
    for cmd in CALIBRATION_PROBE_COMMANDS:
        assert cmd in telemetry


# --------------------------------------------------------------------------- (e) make_llm_diagnoser


class _FakeAgent:
    """Mock agent recording prompts and returning canned text or reasoning."""

    def __init__(self, reply: str = "", reasoning: str | None = None) -> None:
        self.reply = reply
        self.last_reasoning = reasoning
        self.history: list[dict[str, str]] = []
        self.prompts: list[str] = []

    async def get_action(self, prompt: str) -> str:
        self.prompts.append(prompt)
        self.history.append({"role": "user", "content": prompt})
        self.history.append({"role": "assistant", "content": self.reply})
        return self.reply


def test_make_llm_diagnoser_canned_reply():
    agent = _FakeAgent(reply="The culprit is user-service.")
    diagnoser = make_llm_diagnoser("mock-model", agent=agent)

    result = diagnoser("pod status and log telemetry")

    assert result == "user-service"
    assert len(agent.prompts) == 1
    prompt = agent.prompts[0]
    # Prompt must present telemetry, candidate list, and exact-one instruction
    assert "pod status and log telemetry" in prompt
    assert "user-service" in prompt
    assert "EXACTLY ONE component name" in prompt


def test_make_llm_diagnoser_reasoning_salvage():
    # When reply content is empty, fall back to agent.last_reasoning
    agent = _FakeAgent(
        reply="",
        reasoning="I reviewed the trace. The root cause is post-storage-service.",
    )
    diagnoser = make_llm_diagnoser("mock-model", agent=agent)

    result = diagnoser("telemetry logs")
    assert result == "post-storage-service"


def test_make_llm_diagnoser_monkeypatch_agent(monkeypatch):
    import harness.belief as belief_mod

    created_agents: list[Any] = []

    class _MockOpenAICompatAgent:
        def __init__(
            self,
            model: str,
            temperature: float = 0.3,
            max_tokens: int = 1024,
            env_file: Any = None,
        ) -> None:
            self.model = model
            self.temperature = temperature
            self.max_tokens = max_tokens
            self.env_file = env_file
            self.history: list[dict[str, str]] = []
            self.last_reasoning = None
            created_agents.append(self)

        async def get_action(self, prompt: str) -> str:
            return "media-frontend"

    monkeypatch.setattr(belief_mod, "OpenAICompatAgent", _MockOpenAICompatAgent)

    diagnoser = make_llm_diagnoser("test-model", temperature=0.1, max_tokens=500)

    assert len(created_agents) == 1
    assert created_agents[0].model == "test-model"
    assert created_agents[0].temperature == 0.1
    assert created_agents[0].max_tokens == 500

    assert diagnoser("telemetry text") == "media-frontend"


# --------------------------------------------------------------------------- build_oracle belief kind


def test_build_oracle_belief_construction(monkeypatch):
    from scripts.run_blackbox_optimizer import build_oracle

    monkeypatch.setenv("OPENAI_COMPATIBLE_BASE_URL", "http://127.0.0.1:8080/v1")
    cfg = {
        "kind": "belief",
        "true_fault": "text-service",
        "diagnose_model": "test-diagnose-model",
        "diagnose_temperature": 0.2,
        "runs": 3,
        "window_s": 15.0,
        "namespace": "test-social-network",
        "port_forward": {"service": "svc/nginx-thrift", "remote_port": 8080},
    }
    oracle = build_oracle(cfg)
    assert isinstance(oracle, AgentBeliefOracle)
    assert oracle.true_fault == "text-service"
    assert oracle.runs == 3
    assert callable(oracle.telemetry_fn)
    assert callable(oracle.diagnose_fn)
