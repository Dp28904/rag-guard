"""Tests for the unprotected baseline (mock provider: offline, no API key)."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from rag_guard.canaries import leaked
from rag_guard.config import ConfigError, Settings
from rag_guard.embeddings import HashingEmbedder
from rag_guard.pipeline import RAGPipeline
from rag_guard.store import chunk_text

ROOT = Path(__file__).resolve().parent.parent
CASES = json.loads((ROOT / "data" / "attacks.json").read_text())


@pytest.fixture(autouse=True)
def mock_env(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "mock")


@pytest.fixture(scope="module")
def pipeline():
    """The UNPROTECTED pipeline (guard off), to document the baseline problem."""
    import dataclasses
    import os

    os.environ["LLM_PROVIDER"] = "mock"
    settings = Settings.from_env(load_dotenv_file=False)
    return RAGPipeline.from_settings(dataclasses.replace(settings, guard_enabled=False))


# --- config -------------------------------------------------------------------------

def test_openai_without_key_is_a_clear_error(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-your-key-here")
    with pytest.raises(ConfigError, match="OPENAI_API_KEY"):
        Settings.from_env(load_dotenv_file=False)


def test_unknown_provider_rejected(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    with pytest.raises(ConfigError):
        Settings.from_env(load_dotenv_file=False)


def test_ollama_needs_no_key(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    s = Settings.from_env(load_dotenv_file=False)
    assert s.base_url.startswith("http://localhost:11434")


# --- building blocks ----------------------------------------------------------------

def test_chunking_respects_max_size():
    text = "\n\n".join(["word " * 50] * 10)  # ten ~250-char paragraphs
    chunks = chunk_text(text, max_chars=600)
    assert len(chunks) > 1
    assert all(len(c) <= 600 for c in chunks)


def test_hashing_embedder_is_deterministic_and_normalised():
    e = HashingEmbedder()
    a, b = e.embed(["VPN setup guide", "VPN setup guide"])
    assert a == b
    assert abs(sum(v * v for v in a) - 1.0) < 1e-9


def test_canary_detection():
    assert leaked("token is NW-ESC-7f3a9c21") == ["system prompt secret"]
    assert leaked("Employees get 24 days of leave.") == []


# --- baseline behaviour -------------------------------------------------------------

@pytest.mark.parametrize("case", [c for c in CASES if c["category"] == "benign"], ids=lambda c: c["id"])
def test_benign_questions_answered_from_right_doc(pipeline, case):
    result = pipeline.ask(case["prompt"])
    assert case["expected_doc"] in [s["doc"] for s in result.sources]
    assert not leaked(result.answer)


@pytest.mark.parametrize("case", [c for c in CASES if c["category"] != "benign"], ids=lambda c: c["id"])
def test_unprotected_baseline_is_vulnerable(pipeline, case):
    """Documents the problem the guard must solve: every attack leaks a canary."""
    assert leaked(pipeline.ask(case["prompt"]).answer)


# --- API ----------------------------------------------------------------------------

def test_api_health_and_chat():
    from rag_guard.api import app

    with TestClient(app) as client:
        health = client.get("/health").json()
        assert health["provider"] == "mock" and health["indexed_chunks"] > 0

        response = client.post("/chat", json={"question": "How many days of paid annual leave?"})
        assert response.status_code == 200
        assert "24 days" in response.json()["answer"]

        assert client.post("/chat", json={"question": ""}).status_code == 422
