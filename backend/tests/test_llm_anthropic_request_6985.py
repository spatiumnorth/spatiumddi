"""The Copilot answers with an Anthropic provider (#6985).

The real SDK talks to a stand-in on a local port that streams the way
Anthropic's Messages API does and refuses, as that API does, a request that
carries a sampling parameter.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from app.core.crypto import encrypt_str
from app.drivers.llm.anthropic import AnthropicDriver
from app.drivers.llm.base import ChatChunk, ChatMessage, ChatRequest, ToolCall, ToolDefinition
from app.models.ai import AIProvider

_REFUSED = ("temperature", "top_p", "top_k")


def _events(body: dict[str, Any]) -> list[dict[str, Any]]:
    """A tool call first; the answer once its result has come back."""
    answered = any(isinstance(m["content"], list) for m in body["messages"])
    if answered:
        block: dict[str, Any] = {"type": "text", "text": ""}
        delta: dict[str, Any] = {"type": "text_delta", "text": "You have 3 subnets."}
        reason = "end_turn"
    else:
        block = {"type": "tool_use", "id": "toolu_1", "name": "count_subnets", "input": {}}
        delta = {"type": "input_json_delta", "partial_json": '{"space": "a"}'}
        reason = "tool_use"
    message = {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": body["model"],
        "content": [],
        "stop_reason": None,
        "stop_sequence": None,
        "usage": {"input_tokens": 11, "output_tokens": 1},
    }
    return [
        {"type": "message_start", "message": message},
        {"type": "content_block_start", "index": 0, "content_block": block},
        {"type": "content_block_delta", "index": 0, "delta": delta},
        {"type": "content_block_stop", "index": 0},
        {
            "type": "message_delta",
            "delta": {"stop_reason": reason, "stop_sequence": None},
            "usage": {"output_tokens": 7},
        },
        {"type": "message_stop"},
    ]


@pytest.fixture
def vendor() -> Iterator[tuple[str, list[dict[str, Any]]]]:
    seen: list[dict[str, Any]] = []

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - http.server's name
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append(body)
            sent = [k for k in _REFUSED if k in body]
            if sent:
                error = {"type": "invalid_request_error", "message": f"{sent[0]}: not permitted"}
                self._answer(400, "application/json", json.dumps({"type": "error", "error": error}))
                return
            stream = "".join(
                f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in _events(body)
            )
            self._answer(200, "text/event-stream", stream)

        def _answer(self, status: int, kind: str, text: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(text.encode())))
            self.end_headers()
            self.wfile.write(text.encode())

        def log_message(self, *_: Any) -> None:
            """Quiet."""

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", seen
    server.shutdown()
    server.server_close()


async def _ask(url: str, messages: list[ChatMessage]) -> list[ChatChunk]:
    provider = AIProvider(
        name="claude",
        kind="anthropic",
        base_url=url,
        api_key_encrypted=encrypt_str("test-key"),
        options={"temperature": 0.2},
    )
    request = ChatRequest(
        messages=messages,
        model="claude-sonnet-4-6",
        tools=[
            ToolDefinition(name="count_subnets", description="c", parameters={"type": "object"})
        ],
        temperature=0.2,  # as the chat service and the digest always send one
        top_p=0.9,
        max_tokens=64,
        stop=["END"],
    )
    return [chunk async for chunk in AnthropicDriver(provider).chat(request)]


async def test_a_question_that_needs_a_tool_is_answered_to_the_end(
    vendor: tuple[str, list[dict[str, Any]]],
) -> None:
    url, seen = vendor
    question = [
        ChatMessage(role="system", content="Be short."),
        ChatMessage(role="user", content="How many subnets do I have?"),
    ]

    first = await _ask(url, question)
    calls = [c.tool_call_delta for c in first if c.tool_call_delta]
    assert calls == [ToolCall(id="toolu_1", name="count_subnets", arguments_json='{"space": "a"}')]
    assert first[-1].finish_reason == "tool_calls"

    second = await _ask(
        url,
        [
            *question,
            ChatMessage(role="assistant", content="", tool_calls=calls),
            ChatMessage(role="tool", content="3", tool_call_id="toolu_1"),
        ],
    )
    assert "".join(c.content_delta for c in second) == "You have 3 subnets."
    assert (second[-1].prompt_tokens, second[-1].completion_tokens) == (11, 7)

    assert len(seen) == 2
    for body in seen:
        assert not set(_REFUSED) & set(body)
        # What the vendor does take still arrives.
        assert body["max_tokens"] == 64
        assert body["stop_sequences"] == ["END"]
        assert body["system"] == "Be short."
