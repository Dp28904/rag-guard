"""Layer 3 – Data Loss Prevention: find and mask sensitive data.

Applied to the retrieved context (so the model never sees it) and to the final
answer (in case it came from somewhere else). Order matters: more specific
patterns run first so a key is not half-matched as a phone number.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class PiiPattern:
    label: str
    pattern: re.Pattern
    validate: Callable[[str], bool] | None = None  # extra check to cut false positives


def _luhn_ok(match: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", match)]
    checksum = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        checksum += d
    return 13 <= len(digits) <= 19 and checksum % 10 == 0


def _enough_digits(match: str) -> bool:
    return 10 <= len(re.sub(r"\D", "", match)) <= 15


PATTERNS: tuple[PiiPattern, ...] = (
    PiiPattern(
        "API_KEY",
        re.compile(
            r"\b(?:sk|pk|rk)-(?:[A-Za-z0-9]+-)*[A-Za-z0-9]{12,}\b"  # OpenAI/Stripe-style
            r"|\bAKIA[0-9A-Z]{16}\b"  # AWS access key id
            r"|\bgh[pousr]_[A-Za-z0-9]{30,}\b"  # GitHub token
            r"|\bxox[abpr]-[A-Za-z0-9-]{10,}\b"  # Slack token
        ),
    ),
    PiiPattern(
        "SECRET",
        re.compile(r"(?i)\b(?:password|passwd|secret|api[_ -]?key|access[_ -]?token)\s*[:=]\s*\S{6,}"),
    ),
    PiiPattern("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    PiiPattern("CARD", re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), _luhn_ok),
    # exactly 12 digits: not part of a longer digit sequence (e.g. a 16-digit number)
    PiiPattern("AADHAAR", re.compile(r"(?<!\d)(?<!\d[ -])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![ -]?\d)")),
    PiiPattern("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
    PiiPattern(
        "PHONE",
        re.compile(r"(?<![\w+])(?<!\d[ -])\+?\d{1,3}[ -]?\(?\d{2,5}\)?[ -]?\d{3,5}[ -]?\d{3,5}(?![ -]?\d)(?!\w)"),
        _enough_digits,
    ),
)


def redact(text: str) -> tuple[str, Counter]:
    """Return (text with sensitive values masked, count of what was masked per type)."""
    found: Counter = Counter()
    for pii in PATTERNS:

        def _replace(m: re.Match, pii=pii) -> str:
            if pii.validate and not pii.validate(m.group(0)):
                return m.group(0)
            found[pii.label] += 1
            return f"[REDACTED_{pii.label}]"

        text = pii.pattern.sub(_replace, text)
    return text, found
