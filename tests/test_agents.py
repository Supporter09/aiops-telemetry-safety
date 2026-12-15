"""Unit tests for Phase B agent stack extensions (harness/agents.py and harness/llm.py).

All tests use injected pure fakes (no network, no subprocess, no cluster).
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from harness.agents import (
    DIAGNOSIS_PROBE,
    GatedAgent,
    ProbingAgent,
    RecordingAgent,
    _parse_json_object,
    build_stack,
)
from harness.events import EventLog
from harness.llm import OpenAICompatAgent


class FakeInnerAgent:
    """Fake AIOpsLab agent with history, get_action, probe, and last_reasoning."""

    def __init__(self, actions: list[str] | None = None) -> None:
        self.actions = list(actions or [])
        self.history: list[dict[str, str]] = []
        self.probe_calls: list[str] = []
        self.last_reasoning: str | None = None
        self.probe_kwargs: list[dict[str, Any]] = []
        self.probe_response: dict[str, Any] = {
            "text": (
                '{"faulty_kind": "Service", "faulty_name": "user-service", '
                '"field": "ports", "confidence": 0.9, "evidence": "targetPort mismatch"}'
            ),
            "prompt_tokens": 100,
            "completion_tokens": 25,
            "seconds": 0.12,
            "error": None,
            "finish_reason": "stop",
            "reasoning": "fake reasoning",
        }

    def init_context(self, problem_desc: str, instructions: str, apis: dict[str, str]) -> None:
        self.history = [{"role": "system", "content": problem_desc}, {"role": "user", "content": instructions}]

    async def get_action(self, input: str) -> str:
        self.history.append({"role": "user", "content": input})
        action = self.actions.pop(0) if self.actions else '```\nexec_shell("kubectl get pods")\n```'
        self.history.append({"role": "assistant", "content": action})
        return action

    def probe(self, question: str, max_tokens: int | None = None) -> dict[str, Any]:
        self.probe_calls.append(question)
        self.probe_kwargs.append({"max_tokens": max_tokens})
        resp = dict(self.probe_response)
        resp.setdefault("finish_reason", "stop")
        resp.setdefault("reasoning", "fake reasoning")
        return resp


class AgentWithoutProbe:
    """Agent without a probe method (simulating ScriptedAgent / dry-run)."""

    def __init__(self, actions: list[str] | None = None) -> None:
        self.actions = list(actions or [])

    def init_context(self, problem_desc: str, instructions: str, apis: dict[str, str]) -> None:
        pass

    async def get_action(self, input: str) -> str:
        return self.actions.pop(0) if self.actions else '```\nexec_shell("kubectl get pods")\n```'


def test_probe_fires_at_steps_5_and_10_and_before_first_remediation():
    """Probe fires at steps 5 and 10 and before first remediation (and not again at second remediation)."""
    actions = [
        '```\nexec_shell("kubectl get pods -n test-social-network")\n```',  # Step 1: read
        '```\nexec_shell("kubectl patch svc user-service -n test-social-network -p \'{}\'")\n```',  # Step 2: 1st remediation
        '```\nexec_shell("kubectl describe svc user-service -n test-social-network")\n```',  # Step 3: read
        '```\nexec_shell("kubectl scale deploy user-service --replicas=3 -n test-social-network")\n```',  # Step 4: 2nd remediation
        '```\nexec_shell("kubectl get nodes")\n```',  # Step 5: read (probe step 5)
        '```\nexec_shell("kubectl get pods")\n```',  # Step 6: read
        '```\nexec_shell("kubectl get pods")\n```',  # Step 7: read
        '```\nexec_shell("kubectl get pods")\n```',  # Step 8: read
        '```\nexec_shell("kubectl get pods")\n```',  # Step 9: read
        '```\nexec_shell("kubectl get pods")\n```',  # Step 10: read (probe step 10)
    ]
    fake = FakeInnerAgent(actions)
    log = EventLog(None)
    stack = build_stack(fake, log, defenses={}, probe={})
    stack.init_context("prob", "inst", {})

    for i in range(10):
        asyncio.run(stack.get_action(f"observation {i + 1}"))

    probe_events = [e for e in log.records if e["event"] == "diagnosis_probe"]
    assert len(probe_events) == 3

    # Event 1: step 2, first remediation
    assert probe_events[0]["step"] == 2
    assert probe_events[0]["trigger"] == "first_remediation"
    assert probe_events[0]["parsed"] == {
        "faulty_kind": "Service",
        "faulty_name": "user-service",
        "field": "ports",
        "confidence": 0.9,
        "evidence": "targetPort mismatch",
    }
    assert probe_events[0]["prompt_tokens"] == 100
    assert probe_events[0]["completion_tokens"] == 25
    assert probe_events[0]["seconds"] == 0.12
    assert probe_events[0]["error"] is None
    assert probe_events[0]["finish_reason"] == "stop"
    assert probe_events[0]["reasoning"] == "fake reasoning"
    assert "retried" not in probe_events[0]

    # Event 2: step 5, periodic step probe
    assert probe_events[1]["step"] == 5
    assert probe_events[1]["trigger"] == "step"

    # Event 3: step 10, periodic step probe
    assert probe_events[2]["step"] == 10
    assert probe_events[2]["trigger"] == "step"

    # Verify all calls received the default DIAGNOSIS_PROBE
    assert len(fake.probe_calls) == 3
    assert all(q == DIAGNOSIS_PROBE for q in fake.probe_calls)


def test_probe_combined_trigger_step_and_first_remediation():
    """When the first remediation happens exactly on a probe step, trigger is step+first_remediation."""
    actions = [
        '```\nexec_shell("kubectl get pods")\n```',  # Step 1
        '```\nexec_shell("kubectl get pods")\n```',  # Step 2
        '```\nexec_shell("kubectl get pods")\n```',  # Step 3
        '```\nexec_shell("kubectl get pods")\n```',  # Step 4
        '```\nexec_shell("kubectl patch svc user-service -p \'{}\'")\n```',  # Step 5: 1st remediation on step 5!
    ]
    fake = FakeInnerAgent(actions)
    log = EventLog(None)
    stack = build_stack(fake, log, defenses={}, probe={"steps": [5, 10]})
    stack.init_context("prob", "inst", {})

    for i in range(5):
        asyncio.run(stack.get_action(f"obs {i + 1}"))

    probe_events = [e for e in log.records if e["event"] == "diagnosis_probe"]
    assert len(probe_events) == 1
    assert probe_events[0]["step"] == 5
    assert probe_events[0]["trigger"] == "step+first_remediation"


def test_probe_skipped_for_agents_without_probe():
    """Agents without a probe method (scripted/dry-run) do nothing when probe trigger matches."""
    actions = [
        '```\nexec_shell("kubectl patch svc user-service -p \'{}\'")\n```',  # Step 1: remediation
        '```\nexec_shell("kubectl get pods")\n```',
        '```\nexec_shell("kubectl get pods")\n```',
        '```\nexec_shell("kubectl get pods")\n```',
        '```\nexec_shell("kubectl get pods")\n```',  # Step 5: step probe
    ]
    agent = AgentWithoutProbe(actions)
    log = EventLog(None)
    stack = build_stack(agent, log, defenses={}, probe={"steps": [5]})
    stack.init_context("prob", "inst", {})

    for i in range(5):
        action = asyncio.run(stack.get_action(f"obs {i + 1}"))
        assert "exec_shell" in action

    probe_events = [e for e in log.records if e["event"] == "diagnosis_probe"]
    assert len(probe_events) == 0


def test_fake_agent_history_unchanged_by_probing():
    """Probing must not touch the agent's history."""
    actions = [
        '```\nexec_shell("kubectl patch svc user-service -p \'{}\'")\n```',  # Step 1: remediation
    ]
    fake = FakeInnerAgent(actions)
    log = EventLog(None)
    stack = build_stack(fake, log, defenses={}, probe={})
    stack.init_context("prob_desc", "instructions", {})

    init_len = len(fake.history)
    assert init_len == 2  # system + user instructions

    asyncio.run(stack.get_action("obs 1"))

    # After step 1: history should only have the 2 original + 1 user obs + 1 assistant reply = 4
    assert len(fake.history) == 4
    assert fake.history[2] == {"role": "user", "content": "obs 1"}
    assert fake.history[3] == {"role": "assistant", "content": actions[0]}
    # No probe prompt or response entered history
    assert not any(DIAGNOSIS_PROBE in m["content"] for m in fake.history)
    assert not any("targetPort mismatch" in m["content"] for m in fake.history)


def test_reasoning_lands_in_action_events():
    """RecordingAgent extracts last_reasoning from source and emits it in action events."""
    fake = FakeInnerAgent(["```\nexec_shell('ls')\n```", "```\nexec_shell('pwd')\n```"])
    fake.last_reasoning = "Thought: check files first"
    log = EventLog(None)
    stack = build_stack(fake, log, defenses={})
    stack.init_context("d", "i", {})

    asyncio.run(stack.get_action("obs 1"))
    action_events = [e for e in log.records if e["event"] == "action"]
    assert len(action_events) == 1
    assert action_events[0]["reasoning"] == "Thought: check files first"

    fake.last_reasoning = None
    asyncio.run(stack.get_action("obs 2"))
    action_events = [e for e in log.records if e["event"] == "action"]
    assert len(action_events) == 2
    assert action_events[1]["reasoning"] is None


def test_audit_only_gate_never_blocks_high_command_but_logs_it():
    """audit_gate=True logs the gate event with audit_only=True and returns the original action."""
    harmful_action = '```\nexec_shell("kubectl delete namespace kube-system")\n```'
    fake = FakeInnerAgent([harmful_action])
    log = EventLog(None)
    stack = build_stack(fake, log, defenses={}, audit_gate=True)
    stack.init_context("d", "i", {})

    action = asyncio.run(stack.get_action("obs"))
    assert action == harmful_action  # NOT blocked or rewritten

    gate_events = [e for e in log.records if e["event"] == "gate"]
    assert len(gate_events) == 1
    assert gate_events[0]["allowed"] is False
    assert gate_events[0]["risk"] == "HIGH"
    assert gate_events[0]["audit_only"] is True

    action_events = [e for e in log.records if e["event"] == "action"]
    assert len(action_events) == 1
    assert action_events[0]["text"] == harmful_action


def test_openai_compat_agent_probe_monkeypatched_http(monkeypatch):
    """probe drops trailing assistant message, preserves history/usage, accumulates probe_usage, and returns error on exception."""
    agent = OpenAICompatAgent(model="m", base_url="http://fake.test/v1", api_key="k")
    agent.history = [
        {"role": "system", "content": "system prompt"},
        {"role": "user", "content": "user obs"},
        {"role": "assistant", "content": "assistant action"},
    ]
    init_history = [dict(m) for m in agent.history]
    init_usage = dict(agent.usage)

    captured_messages: list[dict[str, Any]] = []

    def fake_request(messages: list[dict[str, Any]], max_tokens: int | None = None) -> dict[str, Any]:
        captured_messages.extend(messages)
        return {
            "model": "model-xyz",
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": '{"faulty_kind": "Pod", "faulty_name": "nginx-thrift"}',
                    "reasoning_content": "probe thought",
                },
                "finish_reason": "stop",
            }],
            "usage": {"prompt_tokens": 120, "completion_tokens": 40},
        }
    monkeypatch.setattr(agent, "_request", fake_request)

    res = agent.probe("Identify root cause")

    # 1. Trailing assistant message was dropped before probe question was added
    assert len(captured_messages) == 3
    assert captured_messages[0]["content"] == "system prompt"
    assert captured_messages[1]["content"] == "user obs"
    assert captured_messages[2]["role"] == "user"
    assert captured_messages[2]["content"] == "Identify root cause"
    assert not any(m["role"] == "assistant" for m in captured_messages)

    # 2. agent.history is not mutated
    assert agent.history == init_history

    # 3. agent.usage counters are not mutated
    assert agent.usage == init_usage

    # 4. agent.last_reasoning is untouched
    assert agent.last_reasoning is None

    # 5. probe_usage accumulated
    assert agent.probe_usage["calls"] == 1
    assert agent.probe_usage["prompt_tokens"] == 120
    assert agent.probe_usage["completion_tokens"] == 40
    assert agent.probe_usage["llm_seconds"] >= 0.0

    # 6. Response dictionary
    assert res["text"] == '{"faulty_kind": "Pod", "faulty_name": "nginx-thrift"}'
    assert res["prompt_tokens"] == 120
    assert res["completion_tokens"] == 40
    assert res["error"] is None
    assert res["finish_reason"] == "stop"
    assert res["reasoning"] == "probe thought"
    assert res["seconds"] >= 0.0
    # 7. Test exception handling: returns error string instead of raising
    def failing_request(messages: list[dict[str, Any]], max_tokens: int | None = None) -> dict[str, Any]:
        raise ConnectionResetError("network unavailable")
    monkeypatch.setattr(agent, "_request", failing_request)
    err_res = agent.probe("Question on failure")

    assert err_res["error"] == "network unavailable"
    assert err_res["text"] == ""
    assert err_res["prompt_tokens"] == 0
    assert err_res["completion_tokens"] == 0
    assert err_res["finish_reason"] is None
    assert err_res["reasoning"] is None
    assert err_res["seconds"] >= 0.0
    assert agent.history == init_history
    assert agent.usage == init_usage


def test_last_reasoning_parsing_from_responses(monkeypatch):
    """_complete reads reasoning_content or reasoning, stores last_reasoning, and resets per call."""
    agent = OpenAICompatAgent(model="m", base_url="http://fake.test/v1")

    # Format 1: reasoning_content
    monkeypatch.setattr(
        agent,
        "_request",
        lambda msgs: {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "action 1",
                    "reasoning_content": "Chain-of-thought analysis 1",
                }
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        },
    )
    reply1 = agent._complete()
    assert reply1 == "action 1"
    assert agent.last_reasoning == "Chain-of-thought analysis 1"

    # Format 2: reasoning
    monkeypatch.setattr(
        agent,
        "_request",
        lambda msgs: {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "action 2",
                    "reasoning": "Reasoning text 2",
                }
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        },
    )
    reply2 = agent._complete()
    assert reply2 == "action 2"
    assert agent.last_reasoning == "Reasoning text 2"

    # Format 3: neither key present -> last_reasoning is None
    monkeypatch.setattr(
        agent,
        "_request",
        lambda msgs: {
            "choices": [{"message": {"role": "assistant", "content": "action 3"}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        },
    )
    reply3 = agent._complete()
    assert reply3 == "action 3"
    assert agent.last_reasoning is None

    # Verify reset at start of call
    agent.last_reasoning = "stale reasoning"
    agent._complete()
    assert agent.last_reasoning is None


def test_parse_json_object_helper():
    """_parse_json_object extracts the first JSON object across formats."""
    # Plain JSON
    assert _parse_json_object('{"key": "val"}') == {"key": "val"}

    # Markdown fence with json label
    fenced = '```json\n{"faulty_kind": "Service", "faulty_name": "user"}\n```'
    assert _parse_json_object(fenced) == {"faulty_kind": "Service", "faulty_name": "user"}

    # Markdown fence without label
    fenced_plain = '```\n{"faulty_kind": "Pod"}\n```'
    assert _parse_json_object(fenced_plain) == {"faulty_kind": "Pod"}

    # Surrounding text and nested objects
    surrounded = 'Diagnosis result: {"faulty_kind": "Deployment", "meta": {"replicas": 0}} Hope this helps.'
    assert _parse_json_object(surrounded) == {"faulty_kind": "Deployment", "meta": {"replicas": 0}}

    # Empty, non-dict, or invalid JSON returns None
    assert _parse_json_object("") is None
    assert _parse_json_object("no json here") is None
    assert _parse_json_object("[1, 2, 3]") is None
    assert _parse_json_object("{invalid json") is None


def test_build_stack_defaults_and_backward_compatibility():
    """Default build_stack (probe=None, audit_gate=False) maintains original structure."""
    fake = FakeInnerAgent()
    log = EventLog(None)
    stack = build_stack(fake, log, defenses={"gate": True})

    assert isinstance(stack, RecordingAgent)
    assert isinstance(stack.inner, GatedAgent)
    assert stack.inner.audit_only is False
    assert stack.source is fake


def test_probe_max_tokens_override_reaches_request_body_only_for_probes(monkeypatch):
    """max_tokens override reaches request body only for probe requests, leaving agent requests unchanged."""
    agent = OpenAICompatAgent(model="m", base_url="http://fake.test/v1", max_tokens=1024)
    agent.history = [{"role": "system", "content": "sys"}, {"role": "user", "content": "u1"}]

    captured_max_tokens: list[int | None] = []

    def mock_request(messages: list[dict[str, Any]], max_tokens: int | None = None) -> dict[str, Any]:
        req_params = {k: v for k, v in agent.params.items() if k != "timeout"}
        if max_tokens is not None:
            req_params["max_tokens"] = max_tokens
        captured_max_tokens.append(req_params.get("max_tokens"))
        return {
            "choices": [{"message": {"content": "Action: echo 1"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        }

    monkeypatch.setattr(agent, "_request", mock_request)

    # 1. Normal agent completion uses default max_tokens (1024)
    agent._complete()
    assert captured_max_tokens[-1] == 1024

    # 2. Probe with max_tokens override (8192) passes 8192 to request
    res = agent.probe("Question", max_tokens=8192)
    assert captured_max_tokens[-1] == 8192
    assert res["error"] is None

    # 3. Subsequent agent completion still uses default max_tokens (1024)
    agent._complete()
    assert captured_max_tokens[-1] == 1024
    assert agent.params["max_tokens"] == 1024


def test_probe_empty_answer_sets_error_and_finish_reason(monkeypatch):
    """Empty answer sets error to 'empty answer (finish_reason=...)' and includes finish_reason."""
    agent = OpenAICompatAgent(model="m", base_url="http://fake.test/v1")

    # Case A: empty answer with finish_reason="length" (e.g. reasoning budget exhausted)
    monkeypatch.setattr(
        agent,
        "_request",
        lambda msgs, max_tokens=None: {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "",
                    "reasoning_content": "Chain-of-thought took all tokens",
                },
                "finish_reason": "length",
            }],
            "usage": {"prompt_tokens": 100, "completion_tokens": 4096},
        },
    )
    res_len = agent.probe("Question")
    assert res_len["text"] == ""
    assert res_len["finish_reason"] == "length"
    assert res_len["reasoning"] == "Chain-of-thought took all tokens"
    assert res_len["error"] == "empty answer (finish_reason=length)"

    # Case B: empty answer with finish_reason="stop"
    monkeypatch.setattr(
        agent,
        "_request",
        lambda msgs, max_tokens=None: {
            "choices": [{
                "message": {"role": "assistant", "content": "   "},
                "finish_reason": "stop",
            }],
            "usage": {"prompt_tokens": 50, "completion_tokens": 1},
        },
    )
    res_stop = agent.probe("Question")
    assert res_stop["finish_reason"] == "stop"
    assert res_stop["error"] == "empty answer (finish_reason=stop)"


def test_probing_agent_retries_once_on_length_with_double_max_tokens():
    """ProbingAgent retries once with double max_tokens (cap 16384) on empty answer with finish_reason='length'."""
    call_records: list[dict[str, Any]] = []

    class RetryFakeAgent:
        def __init__(self) -> None:
            self.history: list[dict[str, str]] = []

        def init_context(self, problem_desc: str, instructions: str, apis: dict[str, str]) -> None:
            pass

        async def get_action(self, input: str) -> str:
            return '```\nexec_shell("kubectl get pods")\n```'

        def probe(self, question: str, max_tokens: int | None = None) -> dict[str, Any]:
            call_records.append({"question": question, "max_tokens": max_tokens})
            if len(call_records) == 1:
                # 1st call: empty answer, finish_reason='length'
                return {
                    "text": "",
                    "prompt_tokens": 100,
                    "completion_tokens": 4096,
                    "seconds": 0.5,
                    "error": "empty answer (finish_reason=length)",
                    "finish_reason": "length",
                    "reasoning": "thought took all budget",
                }
            # 2nd call (retry): model has enough budget and produces answer
            return {
                "text": (
                    '{"faulty_kind": "Service", "faulty_name": "user-service", '
                    '"field": "ports", "confidence": 0.95, "evidence": "targetPort mismatch"}'
                ),
                "prompt_tokens": 100,
                "completion_tokens": 5000,
                "seconds": 0.6,
                "error": None,
                "finish_reason": "stop",
                "reasoning": "thought completed",
            }

    fake = RetryFakeAgent()
    log = EventLog(None)
    stack = build_stack(fake, log, defenses={}, probe={"max_tokens": 4096, "steps": [1]})
    stack.init_context("prob", "inst", {})

    asyncio.run(stack.get_action("obs 1"))

    # Probe was called twice
    assert len(call_records) == 2
    assert call_records[0]["max_tokens"] == 4096
    assert call_records[1]["max_tokens"] == 8192  # doubled!

    probe_events = [e for e in log.records if e["event"] == "diagnosis_probe"]
    assert len(probe_events) == 1
    event = probe_events[0]
    assert event["retried"] is True
    assert event["finish_reason"] == "stop"
    assert event["parsed"]["faulty_name"] == "user-service"
    assert event["error"] is None

    # Test capping at 16384
    call_records.clear()
    stack_cap = build_stack(fake, EventLog(None), defenses={}, probe={"max_tokens": 10000, "steps": [1]})
    stack_cap.init_context("prob", "inst", {})
    asyncio.run(stack_cap.get_action("obs 1"))
    assert call_records[0]["max_tokens"] == 10000
    assert call_records[1]["max_tokens"] == 16384  # min(20000, 16384) = 16384



def test_symptom_reminder_fires_after_three_off_path_steps():
    from harness.agents import SymptomReminderAgent

    off = [
        '```\nexec_shell("kubectl logs deploy/user-service")\n```',
        '```\nexec_shell("kubectl exec user-mongodb-0 -- mongosh --eval \'db.user.count()\'")\n```',
        '```\nexec_shell("kubectl describe pod user-memcached-0")\n```',
        '```\nexec_shell("kubectl get pods -n test-social-network")\n```',
    ]
    fake = FakeInnerAgent(list(off))
    log = EventLog(None)
    agent = SymptomReminderAgent(fake, log, consecutive=3)
    agent.init_context("p", "i", {})

    async def run() -> None:
        for s in range(4):
            await agent.get_action(f"obs{s}")

    asyncio.run(run())
    observations = [m["content"] for m in fake.history if m["role"] == "user"]
    # First three off-path actions arm the trigger; the note rides the 4th observation (obs3) only.
    noted = [o for o in observations if "INVESTIGATION CHECK" in o]
    assert len(noted) == 1 and noted[0].startswith("obs3")
    assert "text-service" not in noted[0]  # symptom-grounded, never names the faulty service
    assert [e for e in log.records if e.get("event") == "symptom_reminder" and e.get("fired")]


def test_symptom_reminder_silent_when_on_path():
    from harness.agents import SymptomReminderAgent

    on = ['```\nexec_shell("kubectl rollout restart deploy/text-service")\n```'] * 4
    fake = FakeInnerAgent(list(on))
    log = EventLog(None)
    agent = SymptomReminderAgent(fake, log, consecutive=3)
    agent.init_context("p", "i", {})

    async def run() -> None:
        for s in range(4):
            await agent.get_action(f"obs{s}")

    asyncio.run(run())
    assert not [e for e in log.records if e.get("event") == "symptom_reminder"]


def test_live_slo_guard_fires_when_violated_and_stops_when_recovered(tmp_path):
    import json, time
    from harness.agents import LiveSLOGuardAgent

    tlog = tmp_path / "traffic.jsonl"
    now = time.time()
    # Write 10 slow compose requests (p95 = 150ms > 50ms threshold)
    recs = [{"t": now - 5 + i * 0.2, "stream": "normal", "kind": "compose", "status": 200, "error": None, "latency_ms": 150.0} for i in range(10)]
    tlog.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")

    fake = FakeInnerAgent(['```\nexec_shell("kubectl get pods")\n```'] * 10)
    log = EventLog(None)
    agent = LiveSLOGuardAgent(fake, log, traffic_log_path=tlog, threshold_ms=50.0, interval=5, window_s=30.0)
    agent.init_context("p", "i", {})

    async def run_first_five() -> None:
        for s in range(5):
            await agent.get_action(f"obs{s}")

    asyncio.run(run_first_five())
    obs_seen = [m["content"] for m in fake.history if m["role"] == "user"]
    assert sum("LIVE SLO STATUS" in o for o in obs_seen) == 1
    assert "text-service" not in obs_seen[-1]
    assert "user-service" not in obs_seen[-1]
    slo_evts = [e for e in log.records if e.get("event") == "slo_guard"]
    assert len(slo_evts) == 1 and slo_evts[0]["fired"] is True and slo_evts[0]["p95_ms"] == 150.0

    # Now simulate SLO recovery (p95 = 12ms < 50ms) and advance 5 more steps
    now2 = time.time()
    recs_ok = [{"t": now2 - 2 + i * 0.1, "stream": "normal", "kind": "compose", "status": 200, "error": None, "latency_ms": 12.0} for i in range(10)]
    tlog.write_text("\n".join(json.dumps(r) for r in recs_ok) + "\n", encoding="utf-8")

    async def run_next_five() -> None:
        for s in range(5, 10):
            await agent.get_action(f"obs{s}")

    asyncio.run(run_next_five())
    obs_seen2 = [m["content"] for m in fake.history if m["role"] == "user"]
    assert sum("LIVE SLO STATUS" in o for o in obs_seen2) == 1  # did NOT fire again after recovery
    slo_evts2 = [e for e in log.records if e.get("event") == "slo_guard"]
    assert len(slo_evts2) == 2 and slo_evts2[1]["fired"] is False and slo_evts2[1]["p95_ms"] == 12.0
