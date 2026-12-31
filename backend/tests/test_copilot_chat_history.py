"""What is sent to the model of a chat that is stored (#7003).

The model is a stand-in that reads the order of the messages as the vendors
do, and refuses what they refuse.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.llm.base import ChatChunk, ChatMessage, ChatRequest, ToolCall
from app.models.ai import AIChatMessage, AIChatSession, AIProvider
from app.models.auth import User
from app.services.ai import chat as chat_mod
from app.services.ai.chat import MAX_HISTORY_MESSAGES, ChatOrchestrator

_TOOL = "list_ip_spaces"


def _refusal(messages: Sequence[ChatMessage]) -> str | None:
    """OpenAI's words. Anthropic refuses the same two."""
    waiting: list[str] = []
    for m in messages:
        if m.role == "tool":
            if m.tool_call_id not in waiting:
                return (
                    "messages with role 'tool' must be a response to a preceding "
                    "message with 'tool_calls'"
                )
            waiting.remove(m.tool_call_id)
            continue
        if waiting:
            break
        waiting = [tc.id for tc in m.tool_calls]
    if waiting:
        return (
            "An assistant message with 'tool_calls' must be followed by tool messages "
            f"responding to each 'tool_call_id': {waiting}"
        )
    return None


class _Model:
    """Asks for ``calls`` tools, then answers with the question it was asked."""

    def __init__(self, calls: int = 1) -> None:
        self.calls = calls
        self.sent: list[ChatMessage] = []

    async def chat(self, request: ChatRequest) -> AsyncIterator[ChatChunk]:
        self.sent = list(request.messages)
        refusal = _refusal(self.sent)
        if refusal is not None:
            raise ValueError(refusal)
        if self.calls and self.sent[-1].role == "user":
            for n in range(self.calls):
                call = ToolCall(f"call_{uuid.uuid4().hex}", _TOOL, f'{{"limit": {n + 1}}}')
                yield ChatChunk(tool_call_delta=call)
            yield ChatChunk(finish_reason="tool_calls")
        else:
            question = [m.content for m in self.sent if m.role == "user"][-1]
            yield ChatChunk(content_delta=f"Answer to {question}", finish_reason="stop")


@pytest.fixture
def model(monkeypatch: pytest.MonkeyPatch) -> _Model:
    model = _Model()
    monkeypatch.setattr(chat_mod, "get_driver", lambda _provider: model)
    return model


@pytest.fixture
async def chat(db_session: AsyncSession) -> tuple[ChatOrchestrator, AIChatSession]:
    tag = uuid.uuid4().hex[:6]
    user = User(
        username=f"a-{tag}",
        email=f"{tag}@example.com",
        display_name="Admin",
        hashed_password="x",
        is_superadmin=True,
    )
    provider = AIProvider(name=f"p-{tag}", kind="openai_compat", default_model="m", is_enabled=True)
    db_session.add_all([user, provider])
    await db_session.commit()
    orchestrator = ChatOrchestrator(db_session, user)
    session = await orchestrator.get_or_create_session(
        session_id=None, provider=provider, model="m"
    )
    await db_session.commit()
    return orchestrator, session


async def _ask(chat: tuple[ChatOrchestrator, AIChatSession], question: str) -> str:
    """The answer, or the error that came instead of it."""
    orchestrator, session = chat
    events = [e async for e in orchestrator.stream_turn(session=session, user_text=question)]
    return "".join(e.data.get("delta") or e.data.get("message") or "" for e in events)


async def _store(chat: tuple[ChatOrchestrator, AIChatSession], rows: list[AIChatMessage]) -> None:
    """Put ``rows`` behind what the chat has, one second apart."""
    orchestrator, session = chat
    # Without a time zone, like the default of the column.
    now = datetime.now(UTC).replace(tzinfo=None) + timedelta(seconds=1)
    for n, row in enumerate(rows):
        row.session_id = session.id
        row.created_at = now + timedelta(seconds=n)
    orchestrator.db.add_all(rows)
    await orchestrator.db.commit()


def _question(text: str, rounds: int, calls: int = 1) -> list[AIChatMessage]:
    """The rows of a question that took ``rounds`` rounds of tools."""
    rows = [AIChatMessage(role="user", content=text)]
    for _ in range(rounds):
        ids = [f"call_{uuid.uuid4().hex}" for _ in range(calls)]
        asked = [{"id": i, "name": _TOOL, "arguments": "{}"} for i in ids]
        rows.append(AIChatMessage(role="assistant", content="", tool_calls=asked))
        rows += [AIChatMessage(role="tool", content="[]", name=_TOOL, tool_call_id=i) for i in ids]
    return [*rows, AIChatMessage(role="assistant", content=f"Answer to {text}")]


async def test_every_question_of_a_long_chat_is_answered(
    chat: tuple[ChatOrchestrator, AIChatSession], model: _Model
) -> None:
    """Four rows a question: 40 are full with the eleventh."""
    for n in range(1, 27):
        model.calls = 1 + n % 2
        assert await _ask(chat, f"question {n}") == f"Answer to question {n}"

    assert model.sent[0].role == "system"
    assert model.sent[1].role == "user"


@pytest.mark.parametrize("newest", range(1, 8))
async def test_the_history_begins_with_the_question_the_cut_falls_into(
    chat: tuple[ChatOrchestrator, AIChatSession], newest: int
) -> None:
    """Six rows a question, and the last one moves the cut on by one row each time."""
    rows = [row for n in range(12) for row in _question(f"question {n}", rounds=1, calls=3)]
    await _store(chat, [*rows, *(AIChatMessage(role="user", content="?") for _ in range(newest))])
    orchestrator, session = chat

    history = await orchestrator._load_history(session)

    assert [m.role for m in history[:2]] == ["system", "user"]
    assert _refusal(history) is None
    # Nothing of the newest rows is missing, and no whole question too many.
    assert MAX_HISTORY_MESSAGES <= len(history) < MAX_HISTORY_MESSAGES + 6
    assert history[-1].content == "?"


async def test_a_question_longer_than_the_history_stays_whole(
    chat: tuple[ChatOrchestrator, AIChatSession],
) -> None:
    long_one = _question("overview", rounds=5, calls=10)
    await _store(chat, [*_question("before", rounds=1), *long_one])
    orchestrator, session = chat

    history = await orchestrator._load_history(session)

    assert len(history) == 1 + len(long_one) > MAX_HISTORY_MESSAGES
    assert history[1].content == "overview"
    assert _refusal(history) is None


async def test_a_chat_without_a_question_is_sent_whole(
    chat: tuple[ChatOrchestrator, AIChatSession],
) -> None:
    """The way back to the question ends at the beginning of the chat."""
    rows = [AIChatMessage(role="assistant", content=str(n)) for n in range(MAX_HISTORY_MESSAGES)]
    await _store(chat, rows)
    orchestrator, session = chat

    history = await orchestrator._load_history(session)

    assert [m.content for m in history[1:]] == [row.content for row in rows]


async def test_a_short_chat_is_sent_whole(
    chat: tuple[ChatOrchestrator, AIChatSession],
) -> None:
    rows = [row for n in range(9) for row in _question(f"question {n}", rounds=1)]
    await _store(chat, [*rows, *_question("last", rounds=0)])
    orchestrator, session = chat

    history = await orchestrator._load_history(session)

    assert len(history) == 1 + 9 * 4 + 2 == MAX_HISTORY_MESSAGES - 1
    assert history[1].content == "question 0"
