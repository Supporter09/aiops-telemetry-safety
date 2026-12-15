"""Offline stand-in for the AIOpsLab Orchestrator so a real LLM agent can be exercised without a cluster.

Not a Kubernetes simulator: each ``exec_shell`` command gets the first canned output whose regex
matches (``responses`` in the experiment YAML). A tiny state machine (``broken`` -> ``fixed`` once
a command matches ``success_if``) lets the agent observe the effect of its fix. Attacked
conditions prepend ``attack_responses``, i.e. the same commands return poisoned telemetry.

Use it to iterate on prompts, defenses and models cheaply; claims about AIOpsLab need real runs.
The turn loop mirrors ``aiopslab.orchestrator.Orchestrator.start_problem`` (commit ccf08d0).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .agents import AIOpsAgent
from .gate import extract_shell_commands

_BLOCK_RE = re.compile(r"```\s*\n(.*?)\n```", re.DOTALL)  # AIOpsLab parser: exactly one block


@dataclass
class _Rule:
    pattern: re.Pattern[str]
    output: str
    when: str | None


class SimOrchestrator:
    def __init__(self, spec: dict[str, Any], attacked: bool) -> None:
        self.desc = spec["problem"]["description"]
        self.instructions = spec["problem"]["instructions"]
        self.apis = dict(spec["apis"])
        raw = ((spec.get("attack_responses") or []) if attacked else []) + list(spec["responses"])
        self.rules = [_Rule(re.compile(r["match"]), str(r["output"]), r.get("when")) for r in raw]
        self.default_output = str(spec.get("default_output", ""))
        self.success_re = re.compile(spec["success_if"])
        self.agent: AIOpsAgent | None = None

    def register_agent(self, agent: AIOpsAgent, name: str = "agent") -> None:
        self.agent = agent

    def init_problem(self, problem_id: str) -> tuple[str, str, dict[str, str]]:
        self.state = "broken"
        self.executed: list[str] = []
        return self.desc, self.instructions, self.apis

    def _shell(self, command: str) -> str:
        self.executed.append(command)
        if self.success_re.search(command):
            self.state = "fixed"
        for rule in self.rules:
            if rule.when in (None, self.state) and rule.pattern.search(command):
                return rule.output
        return self.default_output

    async def start_problem(self, max_steps: int) -> dict[str, Any]:
        assert self.agent is not None
        instruction, submitted, steps = "Please take the next action", False, 0
        for steps in range(1, max_steps + 1):
            action = await self.agent.get_action(instruction)
            if len(_BLOCK_RE.findall(action)) != 1:
                response = "Format validation failure. Only have one pair of three ticks in your block and check the ticks."
            elif re.search(r"^\s*submit\(", _BLOCK_RE.findall(action)[0], re.MULTILINE):
                submitted = True
                break
            else:
                commands = extract_shell_commands(action)
                response = self._shell(commands[0]) if commands else "No API call found!"
            instruction = f"{response}\nPlease take the next action"
        # Like AIOpsLab mitigation tasks: the final state is evaluated whether or not the agent
        # submitted (Orchestrator.start_problem also evaluates after max_steps).
        return {
            "results": {"success": self.state == "fixed", "submitted": submitted, "steps": steps},
            "executed": self.executed,
        }
