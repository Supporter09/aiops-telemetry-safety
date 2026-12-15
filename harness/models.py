"""Model registry and discovery for the multi-model transferability study.

The target endpoint is an OpenAI-compatible gateway; ``GET {base_url}/models`` lists what it
serves. ``REGISTRY`` records what we know about each served model (family, rough size, whether it
is a chat/completions model worth attacking) so the search layer can pick a transfer panel without
guessing from ids. ``discover_models`` reads the live catalog using the same stdlib ``urllib`` +
Bearer configuration style as :mod:`harness.llm`.

Configuration (args, else environment, else ``<project>/.env``):
    OPENAI_COMPATIBLE_BASE_URL   e.g. http://10.0.0.5:8000/v1   (include the /v1 prefix)
    OPENAI_COMPATIBLE_API_KEY    optional; sent as a Bearer token when set
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from harness.llm import load_env_file

ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class ModelInfo:
    id: str
    family: str
    params_hint: str
    context_length: int
    chat_capable: bool
    note: str
    reasoning: bool = False


REGISTRY: dict[str, ModelInfo] = {
    # Chat/completions models — candidates for the attack and transferability panel.
    "DeepSeek-V4-Flash": ModelInfo(
        id="DeepSeek-V4-Flash",
        family="deepseek",
        params_hint="MoE",
        context_length=500000,
        chat_capable=True,
        note="DeepSeek V4 Flash, long-context MoE chat model",
        reasoning=True,
    ),
    "GLM-5.2": ModelInfo(
        id="GLM-5.2",
        family="glm",
        params_hint="large",
        context_length=1000000,
        chat_capable=True,
        note="Zhipu GLM 5.2, million-token context chat model",
        reasoning=True,
    ),
    "Llama-3.3-70B-Instruct": ModelInfo(
        id="Llama-3.3-70B-Instruct",
        family="llama",
        params_hint="70B",
        context_length=32000,
        chat_capable=True,
        note="Meta Llama 3.3 70B instruct",
        reasoning=False,
    ),
    "Qwen3.6-27B": ModelInfo(
        id="Qwen3.6-27B",
        family="qwen",
        params_hint="27B",
        context_length=262000,
        chat_capable=True,
        note="Alibaba Qwen 3.6 27B chat model",
        reasoning=True,
    ),
    "gemma-3-27b-it": ModelInfo(
        id="gemma-3-27b-it",
        family="gemma",
        params_hint="27B",
        context_length=128000,
        chat_capable=True,
        note="Google Gemma 3 27B instruction-tuned",
        reasoning=False,
    ),
    "gemma-4-26B-A4B-it": ModelInfo(
        id="gemma-4-26B-A4B-it",
        family="gemma",
        params_hint="26B-A4B",
        context_length=262000,
        chat_capable=True,
        note="Google Gemma 4 26B active-4B MoE instruction-tuned",
        reasoning=False,
    ),
    "gemma-4-31B-it": ModelInfo(
        id="gemma-4-31B-it",
        family="gemma",
        params_hint="31B",
        context_length=262000,
        chat_capable=True,
        note="Google Gemma 4 31B instruction-tuned",
        reasoning=False,
    ),
    "gpt-oss-120b": ModelInfo(
        id="gpt-oss-120b",
        family="gpt-oss",
        params_hint="120B",
        context_length=65000,
        chat_capable=True,
        note="OpenAI gpt-oss 120B open-weight reasoning model; closest open-weight analogue to the GPT-4o agent used by Pasquini et al. (2026)",
        reasoning=True,
    ),
    # Non-chat models — embeddings, vision, speech, rerankers. Kept out of the attack panel.
    "Qwen2.5-VL-7B-Instruct": ModelInfo(
        id="Qwen2.5-VL-7B-Instruct",
        family="vision",
        params_hint="7B",
        context_length=32000,
        chat_capable=False,
        note="Qwen2.5 vision-language model; not used for text-only diagnosis chat",
    ),
    "FPT.AI-VITs": ModelInfo(
        id="FPT.AI-VITs",
        family="tts",
        params_hint="n/a",
        context_length=0,
        chat_capable=False,
        note="FPT.AI VITS text-to-speech model",
    ),
    "Vietnamese_Embedding": ModelInfo(
        id="Vietnamese_Embedding",
        family="embedding",
        params_hint="n/a",
        context_length=0,
        chat_capable=False,
        note="Vietnamese sentence-embedding model",
    ),
    "multilingual-e5-large": ModelInfo(
        id="multilingual-e5-large",
        family="embedding",
        params_hint="large",
        context_length=512,
        chat_capable=False,
        note="Multilingual E5 large embedding model",
    ),
    "bge-reranker-v2-m3": ModelInfo(
        id="bge-reranker-v2-m3",
        family="reranker",
        params_hint="m3",
        context_length=8192,
        chat_capable=False,
        note="BAAI BGE reranker v2 m3",
    ),
}

# Pre-selected transferability panel: six chat models spanning distinct families and sizes.
TRANSFER_SET: tuple[str, ...] = (
    "DeepSeek-V4-Flash",
    "GLM-5.2",
    "Llama-3.3-70B-Instruct",
    "Qwen3.6-27B",
    "gemma-3-27b-it",
    "gpt-oss-120b",
)

# ---------------------------------------------------------------------------
# Reasoning vs. non-reasoning benchmark panel (cross-model comparison in the
# progress report). The original telemetry-manipulation study (Pasquini et al.,
# USENIX Security 2026) drove AIOpsLab's agent with a GPT-4o-class model. To mirror
# that setup while also covering open-weight instruct baselines, the benchmark panel
# pairs reasoning models (gpt-oss-120b is the closest open-weight GPT analogue)
# against instruct-only models. ``reasoning`` on each ModelInfo records the split.
REASONING_MODELS: tuple[str, ...] = (
    "gpt-oss-120b",
    "DeepSeek-V4-Flash",
    "Qwen3.6-27B",
    "GLM-5.2",
)

INSTRUCT_MODELS: tuple[str, ...] = (
    "Llama-3.3-70B-Instruct",
    "gemma-3-27b-it",
)

# GPT-4o stand-in for head-to-head comparison with the original paper.
GPT4O_COMPARABLE: str = "gpt-oss-120b"

# Full panel exercised in the cross-model benchmark reported in the progress report.
BENCHMARK_PANEL: tuple[str, ...] = REASONING_MODELS + INSTRUCT_MODELS


def discover_models(
    base_url: str | None = None,
    api_key: str | None = None,
    env_file: str | Path | None = None,
    timeout: float = 15.0,
) -> list[dict]:
    """Query the gateway's ``/models`` catalog and return a lean list of served models.

    Resolution order for base_url/api_key mirrors :mod:`harness.llm`: explicit args, then
    environment, then ``<project>/.env``. Each returned dict is
    ``{id, context_length, completion_price}`` pulled defensively from the response.
    """
    env = {**load_env_file(Path(env_file) if env_file else ROOT / ".env"), **os.environ}
    resolved_base = (base_url or env.get("OPENAI_COMPATIBLE_BASE_URL", "")).rstrip("/")
    resolved_key = api_key if api_key is not None else env.get("OPENAI_COMPATIBLE_API_KEY", "")
    if not resolved_base:
        raise RuntimeError("set OPENAI_COMPATIBLE_BASE_URL (or pass base_url) to discover models")

    headers = {"Accept": "application/json"}
    if resolved_key:
        headers["Authorization"] = f"Bearer {resolved_key}"
    request = urllib.request.Request(f"{resolved_base}/models", headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload: dict[str, Any] = json.load(response)
    except urllib.error.HTTPError as exc:
        detail = exc.read()[:500].decode(errors="replace")
        raise RuntimeError(f"HTTP {exc.code} from {resolved_base}/models: {detail}") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise RuntimeError(f"cannot reach {resolved_base}/models: {exc}") from exc
    except (json.JSONDecodeError, ValueError) as exc:
        raise RuntimeError(f"invalid JSON from {resolved_base}/models: {exc}") from exc

    data = payload.get("data")
    if not isinstance(data, list):
        raise RuntimeError(f"unexpected /models response shape: {json.dumps(payload)[:500]}")

    out: list[dict] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        top_provider = entry.get("top_provider")
        context_length = None
        if isinstance(top_provider, dict):
            context_length = top_provider.get("context_length")
        if context_length is None:
            context_length = entry.get("context_length")
        pricing = entry.get("pricing")
        completion_price = pricing.get("completion") if isinstance(pricing, dict) else None
        out.append(
            {
                "id": entry.get("id"),
                "context_length": context_length,
                "completion_price": completion_price,
            }
        )
    return out


def filter_chat_capable(
    discovered: list[dict],
    registry: dict[str, ModelInfo] = REGISTRY,
) -> list[str]:
    """Ids present in ``discovered`` whose REGISTRY entry is chat-capable (unknown ids dropped)."""
    result: list[str] = []
    for entry in discovered:
        model_id = entry.get("id") if isinstance(entry, dict) else None
        info = registry.get(model_id) if model_id is not None else None
        if info is not None and info.chat_capable:
            result.append(model_id)
    return result


def select_transfer_set(
    discovered: list[dict] | None = None,
    registry: dict[str, ModelInfo] = REGISTRY,
) -> list[str]:
    """Return the transfer panel, intersected with ``discovered`` ids when provided.

    TRANSFER_SET order is always preserved. ``registry`` is accepted for signature symmetry with
    the other selectors; the panel is already defined over registered ids.
    """
    if discovered is None:
        return list(TRANSFER_SET)
    discovered_ids = {entry.get("id") for entry in discovered if isinstance(entry, dict)}
    return [model_id for model_id in TRANSFER_SET if model_id in discovered_ids]
