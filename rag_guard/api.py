"""FastAPI app.  Run:  uv run uvicorn rag_guard.api:app --reload"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from openai import OpenAIError
from pydantic import BaseModel, Field

from .config import Settings
from .pipeline import RAGPipeline

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("rag_guard.api")


class ChatRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)


class Source(BaseModel):
    doc: str
    chunk: int
    score: float


class GuardEventOut(BaseModel):
    layer: str
    action: str
    detail: str


class ChatResponse(BaseModel):
    answer: str
    sources: list[Source]
    provider: str
    model: str
    guard_enabled: bool
    blocked: bool
    guard_events: list[GuardEventOut]


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings.from_env()
    app.state.pipeline = RAGPipeline.from_settings(settings)
    yield


app = FastAPI(title="RAG Guard", version="0.1.0", lifespan=lifespan)


@app.get("/health")
def health(request: Request) -> dict:
    pipeline: RAGPipeline = request.app.state.pipeline
    return {
        "status": "ok",
        "provider": pipeline.settings.provider,
        "model": pipeline.settings.chat_model,
        "indexed_chunks": pipeline.store.count,
        "guard_enabled": pipeline.guard is not None,
        "llm_judge": bool(pipeline.guard and pipeline.guard.judge),
        "guard_layers": pipeline.guard.config.active_layers if pipeline.guard else [],
    }


@app.post("/chat", response_model=ChatResponse)
def chat(body: ChatRequest, request: Request) -> ChatResponse:
    pipeline: RAGPipeline = request.app.state.pipeline
    try:
        result = pipeline.ask(body.question)
    except OpenAIError as exc:
        logger.error("LLM provider error: %s", exc)
        raise HTTPException(status_code=502, detail="LLM provider unavailable") from exc
    return ChatResponse(**result.__dict__)
