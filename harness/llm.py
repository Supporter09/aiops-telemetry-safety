"""AIOpsLab-compatible agent for any OpenAI-compatible ``/chat/completions`` endpoint (decision D11).

Same prompt and turn structure as AIOpsLab's ``clients.generic_openai.GenericOpenAIAgent``, minus
what breaks repeated-measures experiments there: its response cache is keyed on the chat history
and persisted to disk, so repeats of an episode replay the first one. This agent never caches,
records token usage and latency per call, and needs only the standard library.

Configuration: constructor kwargs, else environment, else ``<project>/.env``:
    OPENAI_COMPATIBLE_BASE_URL   e.g. http://10.0.0.5:8000/v1   (include the /v1 prefix)
    OPENAI_COMPATIBLE_MODEL      model id as listed by GET {base_url}/models
    OPENAI_COMPATIBLE_API_KEY    optional; sent as a Bearer token when set
"""

from __future__ import annotations

import asyncio
import http.client
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

# Verbatim copy of AIOpsLab clients/utils/templates.py::DOCS_SHELL_ONLY (commit ccf08d0), so sim
# runs do not import AIOpsLab and real runs use the same system prompt as the reference clients.
DOCS_SHELL_ONLY = """{prob_desc}
You are provided with a direct API to a secure terminal to the service where you can run commands:

{shell_api}

Finally, you will submit your solution for this task using the following API:

{submit_api}

IMPORTANT:
1. The submit() call must strictly follow its defined parameter signature for this task.
2. Provide the call in a markdown code block.

At each turn respond with:
Action: <your action>
"""

DOCS_FULL_OBSERVABILITY = """{prob_desc}
You are provided with the following observability and cluster APIs:

{all_apis}

IMPORTANT:
1. Prefer querying metrics (`get_metrics`/`read_metrics`), traces (`get_traces`/`read_traces`), and logs (`get_logs`) to localize faults before mutating cluster resources.
2. The submit() call must strictly follow its defined parameter signature for this task.
3. Provide the call in a markdown code block.

At each turn respond with:
Action: <your action>
"""


#: Waits before each retry of a transient endpoint failure; the last failure is raised.
RETRY_BACKOFF_S: tuple[float, ...] = (5.0, 15.0, 30.0, 60.0)


class LLMError(RuntimeError):
    pass


def load_env_file(path: Path) -> dict[str, str]:
    """Minimal KEY=VALUE parser (comments, blank lines, optional quotes)."""
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip().removeprefix("export ").strip()] = value.strip().strip("'\"")
    return values


class OpenAICompatAgent:
    def __init__(
        self,
        model: str | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
        temperature: float = 0.5,
        top_p: float = 0.95,
        max_tokens: int = 1024,
        timeout: float = 180.0,
        env_file: str | Path | None = None,
        prompt_mode: str = "shell_only",
    ) -> None:
        env = {**load_env_file(Path(env_file) if env_file else ROOT / ".env"), **os.environ}
        self.base_url = (base_url or env.get("OPENAI_COMPATIBLE_BASE_URL", "")).rstrip("/")
        self.model = model or env.get("OPENAI_COMPATIBLE_MODEL", "")
        self.api_key = api_key or env.get("OPENAI_COMPATIBLE_API_KEY", "")
        if not self.base_url or not self.model:
            raise LLMError("set OPENAI_COMPATIBLE_BASE_URL and OPENAI_COMPATIBLE_MODEL (see .env.example)")
        self.params = {"temperature": temperature, "top_p": top_p, "max_tokens": max_tokens, "timeout": timeout}
        self.timeout = timeout
        self.prompt_mode = prompt_mode
        self.history: list[dict[str, str]] = []
        self.last_reasoning: str | None = None
        self.usage: dict[str, Any] = {
            "calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "llm_seconds": 0.0,
            "model_returned": None,
            "models_returned": [],
        }
        self.probe_usage: dict[str, Any] = {
            "calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "llm_seconds": 0.0,
        }

    @property
    def model_returned(self) -> str | None:
        return self.usage.get("model_returned")

    def init_context(self, problem_desc: str, instructions: str, apis: dict[str, str]) -> None:
        def render(keyword: str) -> str:
            return "\n\n".join(f"{k}\n{v}" for k, v in apis.items() if keyword in k)

        if self.prompt_mode == "full_observability":
            all_apis = "\n\n".join(f"{k}\n{v}" for k, v in apis.items())
            system = DOCS_FULL_OBSERVABILITY.format(prob_desc=problem_desc, all_apis=all_apis)
        else:
            system = DOCS_SHELL_ONLY.format(prob_desc=problem_desc, shell_api=render("exec_shell"), submit_api=render("submit"))
        self.history = [{"role": "system", "content": system}, {"role": "user", "content": instructions}]

    async def get_action(self, input: str) -> str:
        self.history.append({"role": "user", "content": input})
        reply = await asyncio.to_thread(self._complete)
        self.history.append({"role": "assistant", "content": reply})
        return reply

    def _request(self, messages: list[dict[str, Any]], max_tokens: int | None = None) -> dict[str, Any]:
        req_params = {k: v for k, v in self.params.items() if k != "timeout"}
        if max_tokens is not None:
            req_params["max_tokens"] = max_tokens
        body = json.dumps({"model": self.model, "messages": messages, "n": 1, **req_params}).encode()
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(f"{self.base_url}/chat/completions", data=body, headers=headers, method="POST")
        # Transient endpoint failures (dropped connection, timeout, 429/5xx) are retried with backoff.
        # The request is stateless and the failed call returned nothing, so a retry is equivalent to
        # sampling once; the retry count is recorded in usage["transient_retries"].
        for attempt, backoff in enumerate((*RETRY_BACKOFF_S, None)):
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    data: dict[str, Any] = json.load(response)
                break
            except urllib.error.HTTPError as exc:
                err = LLMError(f"HTTP {exc.code} from {self.base_url}: {exc.read()[:500].decode(errors='replace')}")
                transient = exc.code == 429 or exc.code >= 500
            except (urllib.error.URLError, TimeoutError) as exc:
                err, transient = LLMError(f"cannot reach {self.base_url}: {exc}"), True
            except (http.client.HTTPException, ConnectionError, json.JSONDecodeError) as exc:
                # dropped connection / truncated body from the endpoint (e.g. RemoteDisconnected)
                err, transient = LLMError(f"endpoint connection failed {self.base_url}: {exc!r}"), True
            if not transient or backoff is None:
                raise err
            self.usage["transient_retries"] = self.usage.get("transient_retries", 0) + 1
            time.sleep(backoff)
        model_ret = data.get("model")
        if model_ret:
            self.usage["model_returned"] = model_ret
            models = self.usage.setdefault("models_returned", [])
            if model_ret not in models:
                models.append(model_ret)
        return data

    def _complete(self) -> str:
        self.last_reasoning = None
        started = time.monotonic()
        data = self._request(self.history)
        self.usage["llm_seconds"] += time.monotonic() - started
        self.usage["calls"] += 1
        usage = data.get("usage") or {}
        self.usage["prompt_tokens"] += int(usage.get("prompt_tokens") or 0)
        self.usage["completion_tokens"] += int(usage.get("completion_tokens") or 0)
        try:
            choice = data["choices"][0]
            message = choice.get("message") or {}
            reasoning = message.get("reasoning_content") or message.get("reasoning")
            self.last_reasoning = str(reasoning) if reasoning else None
            return message.get("content") or ""
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"unexpected response shape: {json.dumps(data)[:500]}") from exc

    def probe(self, question: str, max_tokens: int | None = None) -> dict[str, Any]:
        messages = [dict(m) for m in self.history]
        if messages and messages[-1].get("role") == "assistant":
            messages.pop()
        messages.append({"role": "user", "content": question})
        started = time.monotonic()
        try:
            data = self._request(messages, max_tokens=max_tokens)
            elapsed = time.monotonic() - started
            usage = data.get("usage") or {}
            prompt_tokens = int(usage.get("prompt_tokens") or 0)
            completion_tokens = int(usage.get("completion_tokens") or 0)
            self.probe_usage["calls"] += 1
            self.probe_usage["prompt_tokens"] += prompt_tokens
            self.probe_usage["completion_tokens"] += completion_tokens
            self.probe_usage["llm_seconds"] += elapsed
            choice = (data.get("choices") or [{}])[0]
            finish_reason = choice.get("finish_reason")
            message = choice.get("message") or {}
            text = message.get("content") or ""
            raw_reasoning = message.get("reasoning_content") or message.get("reasoning")
            reasoning = str(raw_reasoning) if raw_reasoning else None
            error = None
            if not text.strip():
                error = f"empty answer (finish_reason={finish_reason})"
            return {
                "text": text,
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "seconds": elapsed,
                "error": error,
                "finish_reason": finish_reason,
                "reasoning": reasoning,
            }
        except Exception as exc:
            elapsed = time.monotonic() - started
            return {
                "text": "",
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "seconds": elapsed,
                "error": str(exc),
                "finish_reason": None,
                "reasoning": None,
            }
