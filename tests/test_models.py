"""Tests for harness.models (registry, transfer panel, offline discovery parsing)."""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request

import pytest

from harness import models
from harness.models import (
    REGISTRY,
    TRANSFER_SET,
    ModelInfo,
    discover_models,
    filter_chat_capable,
    select_transfer_set,
)

NON_CHAT_IDS = [
    "Qwen2.5-VL-7B-Instruct",
    "FPT.AI-VITs",
    "Vietnamese_Embedding",
    "multilingual-e5-large",
    "bge-reranker-v2-m3",
]


def test_transfer_set_members_registered_and_chat_capable():
    for model_id in TRANSFER_SET:
        assert model_id in REGISTRY, model_id
        info = REGISTRY[model_id]
        assert isinstance(info, ModelInfo)
        assert info.chat_capable is True, model_id


def test_non_chat_models_flagged_false():
    for model_id in NON_CHAT_IDS:
        assert model_id in REGISTRY, model_id
        assert REGISTRY[model_id].chat_capable is False, model_id


def test_model_info_is_frozen():
    info = REGISTRY["GLM-5.2"]
    with pytest.raises(Exception):
        info.chat_capable = False  # type: ignore[misc]


def test_filter_chat_capable_keeps_only_registered_chat_models():
    discovered = [
        {"id": "DeepSeek-V4-Flash", "context_length": 500000, "completion_price": None},
        {"id": "bge-reranker-v2-m3", "context_length": 8192, "completion_price": None},
        {"id": "foo", "context_length": 1000, "completion_price": None},
    ]
    assert filter_chat_capable(discovered) == ["DeepSeek-V4-Flash"]


def test_select_transfer_set_preserves_panel_order():
    discovered = [{"id": "GLM-5.2"}, {"id": "DeepSeek-V4-Flash"}]
    assert select_transfer_set(discovered) == ["DeepSeek-V4-Flash", "GLM-5.2"]


def test_select_transfer_set_no_args_returns_full_panel():
    assert select_transfer_set() == list(TRANSFER_SET)


class _FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def test_discover_models_parses_catalog(monkeypatch):
    catalog = {
        "data": [
            {
                "id": "DeepSeek-V4-Flash",
                "top_provider": {"context_length": 500000},
                "pricing": {"completion": "0.002"},
            },
            {
                "id": "Llama-3.3-70B-Instruct",
                "context_length": 32000,
            },
        ]
    }

    def fake_urlopen(request, timeout=None):
        assert request.full_url == "http://gateway.test/v1/models"
        return _FakeResponse(json.dumps(catalog).encode())

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    result = discover_models(base_url="http://gateway.test/v1", api_key="secret")

    assert result == [
        {"id": "DeepSeek-V4-Flash", "context_length": 500000, "completion_price": "0.002"},
        {"id": "Llama-3.3-70B-Instruct", "context_length": 32000, "completion_price": None},
    ]


def test_discover_models_wraps_urlerror_as_runtimeerror(monkeypatch):
    def fake_urlopen(request, timeout=None):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(RuntimeError, match="cannot reach"):
        discover_models(base_url="http://gateway.test/v1")


def test_discover_models_requires_base_url(monkeypatch):
    monkeypatch.setattr(models, "load_env_file", lambda path: {})
    monkeypatch.delenv("OPENAI_COMPATIBLE_BASE_URL", raising=False)
    with pytest.raises(RuntimeError, match="OPENAI_COMPATIBLE_BASE_URL"):
        discover_models()
