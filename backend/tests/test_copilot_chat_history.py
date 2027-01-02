"""What is sent to the model of a chat that is stored (#7003, #7004).

The model is a stand-in that reads the order of the messages as the vendors
do, and refuses what they refuse.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator, Callable, Sequence
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.llm.base import ChatChunk, ChatMessage, ChatRequest, ToolCall
from app.models.ai import AIChatMessage, AIChatSession, AIProvider
from app.models.auth import User
from app.services.ai import chat as chat_mod
from app.services.ai.chat import MAX_HISTORY_MESSAGES, ChatOrchestrator

_TOOL = "list_ip_spaces"


def _refusal(messages: Sequence[ChatMessage]) -> str | None:
    """OpenAI's words. Anthropic refuses the same two, and an empty answer too.
    The chat templates of Mistral and Gemma want question and answer in turn."""
    if any(m.role == "assistant" and not (m.content or m.tool_calls) for m in messages):
        return "all messages must have non-empty content"
    if any(m.content and not m.content.strip() for m in messages):
        return "text content blocks must contain non-whitespace text"
    turns = [m.role for m in messages if m.role in ("user", "assistant") and not m.tool_calls]
    if any(role != ("assistant" if n % 2 else "user") for n, role in enumerate(turns)):
        return "conversation roles must alternate user/assistant/user/assistant/..."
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
    """Six rows a question, and the newest one moves the cut on by one row each time."""
    rows = [row for n in range(12) for row in _question(f"question {n}", rounds=1, calls=3)]
    rows += _question("the newest", rounds=1, calls=newest)
    await _store(chat, [*rows, AIChatMessage(role="user", content="?")])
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
    ids = [str(n) for n in range(MAX_HISTORY_MESSAGES)]
    rows = [row for i in ids for row in (_calls(i, text=f"call {i}"), _result(i, f"result {i}"))]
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


async def _stop_after(
    chat: tuple[ChatOrchestrator, AIChatSession], question: str, kind: str, count: int
) -> None:
    """Hang up when the ``count``-th event of this ``kind`` has arrived."""
    orchestrator, session = chat
    events = orchestrator.stream_turn(session=session, user_text=question)
    async for event in events:
        count -= event.kind == kind
        if count == 0:
            break
    await events.aclose()  # type: ignore[attr-defined]
    await orchestrator.db.rollback()  # the request is over, and its session with it
    await orchestrator.db.refresh(session)  # the next request reads the chat anew


async def _stored(chat: tuple[ChatOrchestrator, AIChatSession]) -> list[tuple[str, str]]:
    orchestrator, session = chat
    rows = await orchestrator.db.execute(
        select(AIChatMessage.role, AIChatMessage.content)
        .where(AIChatMessage.session_id == session.id)
        .order_by(AIChatMessage.created_at)
    )
    return [(role, content) for role, content in rows]


@pytest.mark.parametrize(
    ("kind", "count", "kept"),
    [
        pytest.param("tool_call", 1, 0, id="before-the-first-result"),
        pytest.param("tool_result", 1, 1, id="after-the-first-result"),
        pytest.param("tool_call", 3, 2, id="before-the-last-result"),
        pytest.param("tool_result", 3, 3, id="after-the-last-result"),
    ],
)
async def test_a_chat_goes_on_after_stop(
    chat: tuple[ChatOrchestrator, AIChatSession],
    model: _Model,
    kind: str,
    count: int,
    kept: int,
) -> None:
    model.calls = 3
    await _stop_after(chat, "overview", kind, count)
    # What the page had shown is stored, and no more than that.
    stored = await _stored(chat)
    assert [role for role, _ in stored] == ["system", "user", "assistant", *["tool"] * kept]

    for question in ("and now?", "once more"):
        assert await _ask(chat, question) == f"Answer to {question}"

    # The model sees the results there are, and is told of the others.
    results = [m.content for m in model.sent if m.role == "tool"][:3]
    told = ["no result" in r and "Call the tool again" in r for r in results]
    assert told == [False] * kept + [True] * (3 - kept)
    # That is said to the model only. The chat stays as it was.
    assert (await _stored(chat))[: 3 + kept] == stored


@pytest.mark.parametrize("error", [None, "the server is away"])
async def test_a_chat_goes_on_after_a_question_without_an_answer(
    chat: tuple[ChatOrchestrator, AIChatSession],
    model: _Model,
    monkeypatch: pytest.MonkeyPatch,
    error: str | None,
) -> None:
    async def silent(_request: ChatRequest) -> AsyncIterator[ChatChunk]:
        if error:
            raise ValueError(error)
        yield ChatChunk(finish_reason="stop")

    with monkeypatch.context() as once:
        once.setattr(model, "chat", silent)
        assert (error or "") in await _ask(chat, "overview")
    stored = await _stored(chat)

    for question in ("and now?", "once more"):
        assert await _ask(chat, question) == f"Answer to {question}"

    assert (await _stored(chat))[: len(stored)] == stored


def _calls(*ids: str, text: str = "", tool: str = _TOOL) -> AIChatMessage:
    asked = [{"id": i, "name": tool, "arguments": "{}"} for i in ids]
    return AIChatMessage(role="assistant", content=text, tool_calls=asked)


def _result(call: str, text: str, tool: str = _TOOL) -> AIChatMessage:
    return AIChatMessage(role="tool", content=text, name=tool, tool_call_id=call)


def _says(role: str, text: str) -> AIChatMessage:
    return AIChatMessage(role=role, content=text)


_NONE, _SILENCE = "no result", "(no answer)"
_YES_NO, _SHALL_I = "ask_yes_no", "Shall I list the addresses that look unused?"


def _asks(question: str) -> str:
    """The part of ``ask_yes_no``'s answer that counts here."""
    return json.dumps({"kind": "yes_no_question", "question": question})


@pytest.mark.parametrize(
    ("rows", "sent"),
    [
        pytest.param(
            lambda: [_says("user", "a"), _calls("1", "2"), _says("user", "b")],
            ["a", "1 2", _NONE, _NONE, _SILENCE, "b"],
            id="stopped-before-the-first-result",
        ),
        pytest.param(
            lambda: [_says("user", "a"), _calls("1", "2"), _result("2", "r2"), _says("user", "b")],
            ["a", "1 2", _NONE, "r2", _SILENCE, "b"],
            id="one-of-two-results",
        ),
        pytest.param(
            lambda: [
                _says("user", "a"),
                _calls("1"),
                _says("user", "b"),
                _calls("2"),
                _result("1", "r1"),
                _says("assistant", "A"),
                _result("2", "r2"),
                _says("assistant", "B"),
            ],
            ["a", "1", "r1", _SILENCE, "b", "2", "r2", "A\n\nB"],
            id="two-tabs-in-one-chat",
        ),
        pytest.param(
            lambda: [
                _says("user", "a"),
                _says("user", "b"),
                _says("assistant", "A"),
                _calls("2", text="Let me look."),
                _result("2", "r2"),
                _says("assistant", "B"),
                _says("assistant", ""),
                _says("user", "c"),
            ],
            ["a", _SILENCE, "b", "A\n\nLet me look.", "r2", "B", "c"],
            id="an-answer-while-the-other-tab-still-asks",
        ),
        pytest.param(
            lambda: [_says("user", "a"), _result("9", "r9"), _says("assistant", "A")],
            ["a", "A"],
            id="a-result-without-a-call",
        ),
        pytest.param(
            lambda: [
                _says("user", "a"),
                _calls("same"),
                _says("user", "b"),
                _calls("same", "same"),
                _result("same", "first"),
                _result("same", "second"),
            ],
            ["a", "same", _NONE, _SILENCE, "b", "same same", "first", "second"],
            id="a-server-that-gives-every-call-the-same-id",
        ),
        pytest.param(
            lambda: [_says("user", "a"), _says("assistant", " \n"), _says("user", "b")],
            ["a", _SILENCE, "b"],
            id="an-empty-answer",
        ),
        pytest.param(
            lambda: [
                _says("user", "a"),
                _calls("1", text=" \n"),
                _result("1", "r1"),
                _says("assistant", "A"),
            ],
            ["a", "1", "r1", "A"],
            id="blanks-beside-a-call",
        ),
        pytest.param(
            lambda: [
                _says("user", "a"),
                _calls("1"),
                _result("1", "r1"),
                _says("assistant", ""),
                _says("user", "b"),
            ],
            ["a", "1", "r1", _SILENCE, "b"],
            id="an-empty-answer-after-a-tool",
        ),
        pytest.param(
            lambda: [_says("user", "a"), _says("user", "b"), _says("user", "c")],
            ["a", _SILENCE, "b", _SILENCE, "c"],
            id="questions-that-got-an-error",
        ),
        pytest.param(
            lambda: [
                _says("user", "a"),
                _says("user", "b"),
                _says("assistant", ""),
                _says("assistant", "B"),
                _says("user", "c"),
            ],
            ["a", _SILENCE, "b", "B", "c"],
            id="an-empty-answer-before-the-other-tabs",
        ),
        pytest.param(
            lambda: [_says("user", "a"), _calls("1", tool=_YES_NO), _says("user", "b")],
            ["a", "1", _NONE, _SILENCE, "b"],
            id="stopped-before-the-yes-or-no-question",
        ),
        pytest.param(
            lambda: [
                _says("user", "a"),
                _calls("1", tool=_YES_NO),
                _result("1", _asks(_SHALL_I), tool=_YES_NO),
                _says("user", "Yes"),
                _says("user", "b"),
            ],
            ["a", "1", _asks(_SHALL_I), _SHALL_I, "Yes", _SILENCE, "b"],
            id="a-yes-that-got-an-error",
        ),
        pytest.param(
            lambda: [
                _says("user", "a"),
                _calls("1", "2", "3", tool=_YES_NO),
                _result("1", _asks(" "), tool=_YES_NO),
                _result("2", "what?", tool=_YES_NO),
                _result("3", "[]", tool=_YES_NO),
                _says("user", "b"),
            ],
            ["a", "1 2 3", _asks(" "), "what?", "[]", _SILENCE, "b"],
            id="a-yes-or-no-question-that-says-nothing",
        ),
    ],
)
async def test_a_broken_chat_is_sent_in_order(
    chat: tuple[ChatOrchestrator, AIChatSession],
    rows: Callable[[], list[AIChatMessage]],
    sent: list[str],
) -> None:
    await _store(chat, rows())
    stored = await _stored(chat)
    orchestrator, session = chat

    history = await orchestrator._load_history(session)

    assert _refusal(history) is None
    said = [m.content or " ".join(tc.id for tc in m.tool_calls) for m in history[1:]]
    assert [_NONE if _NONE in s else s for s in said] == sent
    assert await _stored(chat) == stored


async def test_a_chat_in_order_is_sent_as_it_is_stored(
    chat: tuple[ChatOrchestrator, AIChatSession],
) -> None:
    rows = [
        _says("user", "a"),
        _calls("1", "2", text="Let me look."),
        _result("1", "r1"),
        _result("2", "r2"),
        _calls("3"),
        _result("3", "r3"),
        _says("assistant", "A"),
    ]
    await _store(chat, rows)
    orchestrator, session = chat

    history = await orchestrator._load_history(session)

    assert [(m.role, m.content, m.tool_call_id) for m in history[1:]] == [
        (r.role, r.content, r.tool_call_id) for r in rows
    ]
    assert [len(m.tool_calls) for m in history[1:]] == [0, 2, 0, 0, 1, 0, 0]


@pytest.mark.parametrize("beside", [[], [_TOOL]], ids=["alone", "beside-another-call"])
async def test_the_model_reads_what_the_operator_says_yes_to(
    chat: tuple[ChatOrchestrator, AIChatSession],
    model: _Model,
    monkeypatch: pytest.MonkeyPatch,
    beside: list[str],
) -> None:
    """``ask_yes_no`` ends the turn, and the next message is the answer (#120)."""

    async def asks(_request: ChatRequest) -> AsyncIterator[ChatChunk]:
        yield ChatChunk(tool_call_delta=ToolCall("1", _YES_NO, json.dumps({"question": _SHALL_I})))
        for n, name in enumerate(beside, 2):
            yield ChatChunk(tool_call_delta=ToolCall(str(n), name, "{}"))
        yield ChatChunk(finish_reason="tool_calls")

    with monkeypatch.context() as once:
        once.setattr(model, "chat", asks)
        await _ask(chat, "clean up")
    stored = await _stored(chat)
    assert [role for role, _ in stored[1:]] == [
        "user",
        "assistant",
        "tool",
        *["tool"] * len(beside),
    ]

    model.calls = 0
    assert await _ask(chat, "Yes") == "Answer to Yes"

    assert [(m.role, m.content) for m in model.sent[-2:]] == [
        ("assistant", _SHALL_I),
        ("user", "Yes"),
    ]
    assert (await _stored(chat))[: len(stored)] == stored


@pytest.mark.parametrize("before", [1, 2, 12])
async def test_a_long_answer_to_a_yes_keeps_the_question(
    chat: tuple[ChatOrchestrator, AIChatSession], before: int
) -> None:
    """The cut falls behind the last "Yes" of ``before``. That one is sent with
    what it answers, and not the whole chain of them."""
    rows = [_says("user", "clean up")]
    for n in range(before):
        rows += [
            _calls("1", tool=_YES_NO),
            _result("1", _asks(f"Subnet {n}?"), tool=_YES_NO),
            _says("user", f"Yes to {n}"),
        ]
    await _store(chat, [*rows, *_question("", rounds=5, calls=10)[1:]])
    orchestrator, session = chat

    history = await orchestrator._load_history(session)

    assert _refusal(history) is None
    spoken = [m.content for m in history[1:7] if m.role != "tool" and m.content]
    last = before - 1
    begin = "clean up" if last == 0 else f"Yes to {last - 1}"
    assert spoken == [begin, f"Subnet {last}?", f"Yes to {last}"]
