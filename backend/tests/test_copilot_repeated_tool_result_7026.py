"""Every ``tool_result`` event names its call the same way (#7026): a repeated
call's result carried ``id``, so the drawer never put it on its card."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.llm.base import ChatChunk, ToolCall
from app.models.ai import AIProvider
from app.models.auth import User
from app.services.ai import chat as chat_mod
from app.services.ai.chat import ChatOrchestrator


class _RepeatingModel:
    """Asks for the same tool twice, then answers in words."""

    rounds = 0

    async def chat(self, _request: Any) -> AsyncIterator[ChatChunk]:
        self.rounds += 1
        if self.rounds <= 2:
            call = ToolCall(id=f"c{self.rounds}", name="no_such_tool", arguments_json="{}")
            yield ChatChunk(tool_call_delta=call)
            yield ChatChunk(finish_reason="tool_calls")
        else:
            yield ChatChunk(content_delta="ok", finish_reason="stop")


async def test_the_repeated_calls_result_names_its_call(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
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
    await db_session.refresh(user, ["groups"])
    model = _RepeatingModel()
    monkeypatch.setattr(chat_mod, "get_driver", lambda _p: model)
    orchestrator = ChatOrchestrator(db_session, user)
    session = await orchestrator.get_or_create_session(
        session_id=None, provider=provider, model="m"
    )

    events = [e async for e in orchestrator.stream_turn(session=session, user_text="go")]

    results = [e.data for e in events if e.kind == "tool_result"]
    assert [r.get("tool_call_id") for r in results] == ["c1", "c2"], events
