"""Text embedding backends.

- OpenAICompatibleEmbedder: works with OpenAI and Ollama (both expose /v1/embeddings).
- HashingEmbedder: offline bag-of-words hashing, used by the mock provider.
  It only captures word overlap, not meaning, but it is deterministic and free.
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import Protocol

from openai import OpenAI

TOKEN_RE = re.compile(r"[a-z0-9]+")
STOPWORDS = frozenset(
    "a an and are as at be by can do does for from has have how i if in is it its my not "
    "of on or our should the their them this to was we what when where which who will with "
    "you your".split()
)


class Embedder(Protocol):
    def embed(self, texts: list[str]) -> list[list[float]]: ...


class OpenAICompatibleEmbedder:
    def __init__(self, client: OpenAI, model: str, batch_size: int = 64):
        self.client = client
        self.model = model
        self.batch_size = batch_size

    def embed(self, texts: list[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for i in range(0, len(texts), self.batch_size):
            batch = texts[i : i + self.batch_size]
            response = self.client.embeddings.create(model=self.model, input=batch)
            vectors.extend(item.embedding for item in sorted(response.data, key=lambda d: d.index))
        return vectors


class HashingEmbedder:
    """Maps each word to one of `dims` buckets via a stable hash, then L2-normalises."""

    def __init__(self, dims: int = 512):
        self.dims = dims

    def _vector(self, text: str) -> list[float]:
        vec = [0.0] * self.dims
        for token in TOKEN_RE.findall(text.lower()):
            if token in STOPWORDS:
                continue
            bucket = int.from_bytes(hashlib.md5(token.encode()).digest()[:4], "big") % self.dims
            vec[bucket] += 1.0
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [self._vector(t) for t in texts]
