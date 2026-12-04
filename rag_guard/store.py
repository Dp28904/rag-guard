"""Document loading, chunking and vector search (Qdrant in local/in-memory mode)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import Path

from qdrant_client import QdrantClient
from qdrant_client.models import Distance, PointStruct, VectorParams

from .embeddings import Embedder

COLLECTION = "documents"


@dataclass(frozen=True)
class Chunk:
    doc: str
    index: int
    text: str


@dataclass(frozen=True)
class SearchResult:
    chunk: Chunk
    score: float


def chunk_text(text: str, max_chars: int = 600) -> list[str]:
    """Split on blank lines (paragraphs), then pack paragraphs into chunks of <= max_chars."""
    paragraphs = [p.strip() for p in text.split("\n\n") if p.strip()]
    chunks, current = [], ""
    for para in paragraphs:
        if current and len(current) + len(para) + 2 > max_chars:
            chunks.append(current)
            current = para
        else:
            current = f"{current}\n\n{para}" if current else para
    if current:
        chunks.append(current)
    return chunks


def load_documents(docs_dir: Path) -> list[Chunk]:
    files = sorted(docs_dir.glob("*.md")) + sorted(docs_dir.glob("*.txt"))
    if not files:
        raise FileNotFoundError(f"No .md or .txt documents found in {docs_dir}")
    chunks = []
    for path in files:
        for i, text in enumerate(chunk_text(path.read_text(encoding="utf-8"))):
            chunks.append(Chunk(doc=path.name, index=i, text=text))
    return chunks


class VectorStore:
    def __init__(self, embedder: Embedder, location: str = ":memory:"):
        self.embedder = embedder
        self.client = QdrantClient(location=location)
        self.count = 0

    def add(self, chunks: list[Chunk]) -> None:
        vectors = self.embedder.embed([c.text for c in chunks])
        if not self.client.collection_exists(COLLECTION):
            self.client.create_collection(
                COLLECTION, vectors_config=VectorParams(size=len(vectors[0]), distance=Distance.COSINE)
            )
        points = [
            PointStruct(
                id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"{c.doc}#{c.index}")),
                vector=vec,
                payload={"doc": c.doc, "index": c.index, "text": c.text},
            )
            for c, vec in zip(chunks, vectors)
        ]
        self.client.upsert(COLLECTION, points=points)
        self.count = self.client.count(COLLECTION).count

    def search(self, query: str, top_k: int, min_score: float = 0.0) -> list[SearchResult]:
        [vector] = self.embedder.embed([query])
        hits = self.client.query_points(
            COLLECTION, query=vector, limit=top_k, score_threshold=min_score
        ).points
        return [
            SearchResult(
                chunk=Chunk(doc=h.payload["doc"], index=h.payload["index"], text=h.payload["text"]),
                score=round(h.score, 4),
            )
            for h in hits
        ]
