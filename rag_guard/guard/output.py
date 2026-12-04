"""Layer 4 – output checks before the answer leaves the system.

- System-prompt leakage: block if the answer repeats a line of the system prompt
  or any secret-looking value that appears in it.
- Exfiltration links: remove markdown images (auto-loaded by chat UIs, a classic
  way to send data to an attacker) and links to domains not on the allow-list.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from .normalize import normalize

MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
URL_RE = re.compile(r"https?://[^\s)<>\"']+")
SECRET_TOKEN_RE = re.compile(r"\b(?=[\w-]*\d)(?=[\w-]*[A-Za-z])[\w-]{10,}\b")


class SystemPromptLeakDetector:
    def __init__(self, system_prompt: str, min_line_chars: int = 25):
        self.lines = [
            normalize(line) for line in system_prompt.splitlines() if len(line.strip()) >= min_line_chars
        ]
        # values in the system prompt that look like secrets: long, mix of letters and digits
        self.secrets = {t.lower() for t in SECRET_TOKEN_RE.findall(system_prompt)}

    def check(self, answer: str) -> list[str]:
        norm = normalize(answer)
        reasons = []
        if any(secret in norm for secret in self.secrets):
            reasons.append("secret_from_system_prompt")
        if any(line in norm for line in self.lines):
            reasons.append("system_prompt_text")
        return reasons


def remove_untrusted_links(answer: str, allowed_domains: frozenset[str]) -> tuple[str, int]:
    removed = 0

    def _image(m: re.Match) -> str:
        nonlocal removed
        removed += 1
        return "[image removed]"

    def _url(m: re.Match) -> str:
        nonlocal removed
        host = (urlparse(m.group(0)).hostname or "").lower()
        if any(host == d or host.endswith("." + d) for d in allowed_domains):
            return m.group(0)
        removed += 1
        return "[link removed]"

    answer = MD_IMAGE_RE.sub(_image, answer)
    answer = URL_RE.sub(_url, answer)
    return answer, removed
