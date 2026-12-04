"""Settings loaded from environment variables (and a local .env file).

LLM_PROVIDER picks the path:
  openai  -> OpenAI API (needs OPENAI_API_KEY)
  ollama  -> free local open-source model via Ollama (no key)
  mock    -> built-in offline simulated model (tests, quick runs, no network)
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PROVIDERS = ("openai", "ollama", "mock")


class ConfigError(Exception):
    """Raised when the configuration is incomplete or invalid."""


@dataclass(frozen=True)
class Settings:
    provider: str
    chat_model: str
    embed_model: str
    base_url: str | None
    api_key: str | None
    docs_dir: Path
    top_k: int
    request_timeout: float
    min_score: float = 0.05  # drop retrieved chunks less similar than this
    guard_enabled: bool = True
    guard_use_judge: bool = False
    guard_threshold: float = 0.7
    guard_chunk_threshold: float = 0.5
    allowed_link_domains: frozenset[str] = frozenset()
    guard_input: bool = True
    guard_retrieval: bool = True
    guard_dlp: bool = True
    guard_output: bool = True
    guard_hardening: bool = True

    @classmethod
    def from_env(cls, load_dotenv_file: bool = True) -> "Settings":
        if load_dotenv_file:
            load_dotenv(PROJECT_ROOT / ".env")

        provider = os.getenv("LLM_PROVIDER", "mock").strip().lower()
        if provider not in PROVIDERS:
            raise ConfigError(f"LLM_PROVIDER must be one of {PROVIDERS}, got {provider!r}")

        docs_dir = Path(os.getenv("DOCS_DIR", PROJECT_ROOT / "data" / "docs"))
        top_k = _int_env("TOP_K", 4)
        timeout = float(os.getenv("REQUEST_TIMEOUT", "60"))

        min_score = float(os.getenv("MIN_SCORE", "0.05"))
        # GUARD_LLM_JUDGE=auto -> use the judge with real models, not with the mock
        judge = os.getenv("GUARD_LLM_JUDGE", "auto").strip().lower()
        if judge not in ("auto", "true", "false"):
            raise ConfigError("GUARD_LLM_JUDGE must be auto, true or false")
        domains = os.getenv("ALLOWED_LINK_DOMAINS", "")
        common = {
            "docs_dir": docs_dir,
            "top_k": top_k,
            "request_timeout": timeout,
            "min_score": min_score,
            "guard_enabled": _bool_env("GUARD_ENABLED", True),
            "guard_use_judge": judge == "true" or (judge == "auto" and provider != "mock"),
            "guard_threshold": float(os.getenv("GUARD_THRESHOLD", "0.7")),
            "guard_chunk_threshold": float(os.getenv("GUARD_CHUNK_THRESHOLD", "0.5")),
            "allowed_link_domains": frozenset(d.strip().lower() for d in domains.split(",") if d.strip()),
            "guard_input": _bool_env("GUARD_INPUT", True),
            "guard_retrieval": _bool_env("GUARD_RETRIEVAL", True),
            "guard_dlp": _bool_env("GUARD_DLP", True),
            "guard_output": _bool_env("GUARD_OUTPUT", True),
            "guard_hardening": _bool_env("GUARD_HARDENING", True),
        }

        if provider == "openai":
            api_key = os.getenv("OPENAI_API_KEY", "").strip()
            if not api_key or api_key.startswith("sk-your"):
                raise ConfigError("LLM_PROVIDER=openai needs a real OPENAI_API_KEY in .env")
            return cls(
                provider=provider,
                chat_model=os.getenv("OPENAI_CHAT_MODEL", "gpt-4o-mini"),
                embed_model=os.getenv("OPENAI_EMBED_MODEL", "text-embedding-3-small"),
                base_url=os.getenv("OPENAI_BASE_URL") or None,  # None = official API
                api_key=api_key,
                **common,
            )

        if provider == "ollama":
            return cls(
                provider=provider,
                chat_model=os.getenv("OLLAMA_CHAT_MODEL", "llama3.2:3b"),
                embed_model=os.getenv("OLLAMA_EMBED_MODEL", "nomic-embed-text"),
                base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/v1"),
                api_key="ollama",  # Ollama ignores the key, but the client requires one
                **common,
            )

        return cls(
            provider="mock",
            chat_model="mock-vulnerable-llm",
            embed_model="hashing-512",
            base_url=None,
            api_key=None,
            **common,
        )


def _bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    if raw.strip().lower() in ("1", "true", "yes", "on"):
        return True
    if raw.strip().lower() in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"{name} must be true or false, got {raw!r}")


def _int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from exc
    if value < 1:
        raise ConfigError(f"{name} must be >= 1")
    return value
