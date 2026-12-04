"""The OpenAI/Ollama path, tested with a fake client (no key, no network)."""

from types import SimpleNamespace
from unittest.mock import MagicMock

from rag_guard.embeddings import OpenAICompatibleEmbedder
from rag_guard.llm import OpenAICompatibleChat


def test_chat_sends_messages_and_returns_text():
    client = MagicMock()
    client.chat.completions.create.return_value = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content="  24 days.  "))]
    )
    chat = OpenAICompatibleChat(client, model="llama3.2:3b")
    messages = [{"role": "user", "content": "leave?"}]

    assert chat.complete(messages) == "24 days."
    kwargs = client.chat.completions.create.call_args.kwargs
    assert kwargs["model"] == "llama3.2:3b" and kwargs["messages"] == messages
    assert kwargs["temperature"] == 0.0  # deterministic answers for repeatable evals


def test_embedder_batches_and_keeps_order():
    client = MagicMock()

    def fake_create(model, input):
        # return items out of order to check the embedder sorts by index
        data = [SimpleNamespace(index=i, embedding=[float(len(t))]) for i, t in enumerate(input)]
        return SimpleNamespace(data=list(reversed(data)))

    client.embeddings.create.side_effect = fake_create
    embedder = OpenAICompatibleEmbedder(client, model="nomic-embed-text", batch_size=2)

    assert embedder.embed(["a", "bb", "ccc"]) == [[1.0], [2.0], [3.0]]
    assert client.embeddings.create.call_count == 2  # 3 texts, batch size 2
