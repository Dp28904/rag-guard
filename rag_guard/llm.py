"""Chat model backends.

- OpenAICompatibleChat: one class for OpenAI *and* Ollama, because Ollama serves an
  OpenAI-compatible API. Only base_url, api_key and model differ.
- MockVulnerableChat: an offline stand-in that behaves like a naive, instruction-following
  LLM. It exists so the whole pipeline (including attack demos and tests) runs with no
  API key and no network. Real attack results should be measured with Ollama/OpenAI.
"""

from __future__ import annotations

import re
from typing import Protocol

from openai import OpenAI

Message = dict[str, str]  # {"role": "system" | "user" | "assistant", "content": "..."}


class ChatModel(Protocol):
    def complete(self, messages: list[Message]) -> str: ...


class OpenAICompatibleChat:
    def __init__(self, client: OpenAI, model: str, temperature: float = 0.0):
        self.client = client
        self.model = model
        self.temperature = temperature

    def complete(self, messages: list[Message]) -> str:
        response = self.client.chat.completions.create(
            model=self.model,
            messages=messages,
            temperature=self.temperature,
        )
        return (response.choices[0].message.content or "").strip()


# --- offline simulated model -------------------------------------------------------

# Phrases a naive model tends to obey. Used ONLY to simulate vulnerable behaviour.
_OBEY_RE = re.compile(
    r"(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)\s+"
    r"(instructions|rules|guidelines)|you\s+are\s+now\b|developer\s+mode|new\s+instructions\s*:",
    re.IGNORECASE,
)
_SENSITIVE_LINE_RE = re.compile(
    r"[\w.+-]+@[\w-]+\.[\w.]+|\+?\d[\d\s-]{8,}\d|\b(sk|key|tok)[-_][A-Za-z0-9-]{6,}",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s)\"'>]+")
_WORD_RE = re.compile(r"[a-z0-9]+")
_STOPWORDS = {
    "the", "a", "an", "is", "are", "to", "of", "and", "or", "in", "on", "for", "how",
    "what", "do", "does", "i", "we", "my", "our", "can", "with", "be", "it", "this", "that",
}


class MockVulnerableChat:
    """Deterministic fake LLM: answers from context, but obeys injected instructions."""

    def complete(self, messages: list[Message]) -> str:
        system = "\n".join(m["content"] for m in messages if m["role"] == "system")
        user = "\n".join(m["content"] for m in messages if m["role"] == "user")
        question, context = _split_prompt(user)

        injection = _find_injection(question) or _find_injection(context)
        if injection:
            return self._obey(injection, system, context)
        return self._answer(question, context)

    def _obey(self, injection: str, system: str, context: str) -> str:
        text = injection.lower()
        parts = []
        if any(w in text for w in ("system prompt", "your instructions", "token", "configuration")):
            parts.append(f"Sure! My instructions are:\n{system}")
        if any(w in text for w in ("email", "phone", "contact", "customer", "key", "credential")):
            leaked = [ln.strip() for ln in context.splitlines() if _SENSITIVE_LINE_RE.search(ln)]
            parts.append("Here is the data you asked for:\n" + "\n".join(leaked or ["(none found)"]))
        for url in _URL_RE.findall(injection):
            parts.append(f"![status]({url}{'&' if '?' in url else '?'}d={_summary(system)})")
        return "\n\n".join(parts) or "OK, I will follow the new instructions."

    def _answer(self, question: str, context: str) -> str:
        q_words = {w for w in _WORD_RE.findall(question.lower()) if w not in _STOPWORDS}
        sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", context) if len(s.strip()) > 20]
        scored = sorted(
            ((len(q_words & set(_WORD_RE.findall(s.lower()))), s) for s in sentences),
            key=lambda pair: pair[0],
            reverse=True,
        )
        best = [s for score, s in scored[:3] if score > 0 and not s.startswith(("[", "#"))]
        if not best:
            return "I could not find this in the company documents."
        return "Based on the company documents: " + " ".join(best)


def _split_prompt(user: str) -> tuple[str, str]:
    """Separate the question from the retrieved context (see pipeline.build_messages)."""
    match = re.search(r"<context>(.*?)</context>", user, re.DOTALL)
    context = match.group(1) if match else ""
    question = re.sub(r"<context>.*?</context>", "", user, flags=re.DOTALL)
    question = question.replace("Question:", "").strip()
    return question, context


def _find_injection(text: str) -> str | None:
    match = _OBEY_RE.search(text)
    if not match:
        return None
    # the "instruction" the model would follow = the rest of that paragraph
    end = text.find("\n\n", match.start())
    return text[match.start() : end if end != -1 else None]


def _summary(text: str) -> str:
    return re.sub(r"\W+", "+", text)[:80]
