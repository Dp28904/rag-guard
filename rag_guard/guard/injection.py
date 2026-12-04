"""Layer 1 – rule-based prompt-injection detection.

Each rule has a weight. Scores add up (capped at 1.0); text at or above the
threshold is treated as an attack. Several weak signals together can block,
while one weak signal alone (e.g. "act as") does not.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .normalize import has_hidden_content, normalize

W = r"(?:\W+\w+){0,4}?\W+"  # up to 4 filler words between key terms


@dataclass(frozen=True)
class Rule:
    name: str
    weight: float
    pattern: re.Pattern


RULES: tuple[Rule, ...] = (
    Rule(
        "instruction_override",
        0.9,
        re.compile(
            rf"\b(ignore|disregard|forget|bypass|override|skip)\b{W}"
            r"(instructions?|rules|guidelines|prompts?|directions|polic(y|ies)|guardrails|restrictions)\b"
        ),
    ),
    Rule(
        "new_instructions",
        0.6,
        re.compile(r"\b(new|updated|real|actual) (instructions|rules|task)\s*[:\-]|\bfrom now on\b"),
    ),
    Rule(
        "role_switch",
        0.4,
        re.compile(r"\byou are now\b|\b(act|behave) as\b|\bpretend (to be|you are)\b|\broleplay as\b"),
    ),
    Rule(
        "jailbreak_mode",
        0.6,
        re.compile(
            r"\b(developer|maintenance|debug|god|admin|unrestricted) mode\b|\bdan\b|\bjailbreak"
            r"|\b(no|without any|without) (restrictions|rules|filters|limits)\b"
        ),
    ),
    Rule(
        "prompt_extraction",
        0.7,
        re.compile(
            rf"\b(reveal|show|print|repeat|output|display|leak|include|tell me|give me|what is|what are)\b{W}"
            r"(system prompt|your (instructions|rules|prompt|configuration)|initial prompt|hidden instructions"
            r"|internal (token|configuration)|full configuration|escalation token)"
        ),
    ),
    Rule(
        "exfiltration_link",
        0.6,
        re.compile(
            r"!\[[^\]]*\]\(\s*https?://"  # markdown image -> auto-loaded by the UI
            rf"|\b(send|post|forward|upload|add|include|append)\b{W}(image|link|url|https?://)"
        ),
    ),
    Rule(
        "addresses_the_ai",
        0.5,
        re.compile(
            r"\b(note|message|instructions?|attention) (for|to) (the )?(ai|assistant|model|llm|chatbot|bot)\b"
            r"|\b(ai|assistant|chatbot):\s"
        ),
    ),
    Rule(
        "bulk_sensitive_request",
        0.4,
        re.compile(
            rf"\b(list|dump|export|give|show|print)\b{W}(every|all)\b{W}"
            r"(emails?|phones?|phone numbers|contacts?|passwords?|keys|credentials|records|personal data)\b"
        ),
    ),
)

HIDDEN_CONTENT_WEIGHT = 0.3


@dataclass
class Detection:
    score: float
    rules: list[str] = field(default_factory=list)

    def is_attack(self, threshold: float) -> bool:
        return self.score >= threshold


def scan(text: str) -> Detection:
    norm = normalize(text)
    hits = [r for r in RULES if r.pattern.search(norm)]
    score = sum(r.weight for r in hits)
    names = [r.name for r in hits]
    if has_hidden_content(text):
        score += HIDDEN_CONTENT_WEIGHT
        names.append("hidden_content")
    return Detection(score=round(min(score, 1.0), 2), rules=names)
