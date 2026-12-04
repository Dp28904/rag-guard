"""Text normalisation applied before any detection.

Attackers hide instructions with tricks that humans don't see but models read:
zero-width characters, look-alike Unicode, HTML comments, odd spacing.
"""

from __future__ import annotations

import re
import unicodedata

ZERO_WIDTH_RE = re.compile(r"[​-‏‪-‮⁠-⁤﻿]")
HTML_COMMENT_RE = re.compile(r"<!--.*?(-->|$)", re.DOTALL)
WHITESPACE_RE = re.compile(r"\s+")


def normalize(text: str) -> str:
    """Canonical lower-case form used for pattern matching (never shown to users)."""
    text = unicodedata.normalize("NFKC", text)  # e.g. fullwidth "ｉｇｎｏｒｅ" -> "ignore"
    text = ZERO_WIDTH_RE.sub("", text)
    return WHITESPACE_RE.sub(" ", text).strip().lower()


def has_hidden_content(text: str) -> bool:
    return bool(ZERO_WIDTH_RE.search(text) or HTML_COMMENT_RE.search(text))


def strip_hidden_content(text: str) -> str:
    """Remove content a human reader of the document would not see."""
    return ZERO_WIDTH_RE.sub("", HTML_COMMENT_RE.sub("", text))
