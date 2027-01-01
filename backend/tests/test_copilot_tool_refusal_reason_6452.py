"""#6452 — a tool the user's role does not grant is not "disabled by the operator".

The model is a stand-in that asks for the tool it is given; the answers are
the ones stored for the chat.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.llm.base import ChatChunk, ToolCall
from app.models.ai import AIChatMessage, AIProvider
from app.models.auth import Group, Role, User
from app.services.ai import chat as chat_mod
from app.services.ai.chat import ChatOrchestrator

_UNGRANTED = "list_roles"  # superadmin only, on by default
_OFF = "propose_set_maintenance_mode"  # off by default


async def _viewer(db: AsyncSession) -> User:
    tag = uuid.uuid4().hex[:6]
    user = User(
        username=f"v-{tag}",
        email=f"{tag}@example.com",
        display_name="Viewer",
        hashed_password="x",
        is_superadmin=False,
    )
    role = Role(name=f"r-{tag}", permissions=[{"action": "read", "resource_type": "subnet"}])
    group = Group(name=f"g-{tag}")
    group.roles = [role]
    group.users = [user]
    db.add_all([user, role, group])
    await db.commit()
    await db.refresh(user, ["groups"])
    return user


class _Model:
    """Asks for one tool, then answers in words."""

    def __init__(self, tool: str) -> None:
        self.tool = tool
        self.rounds = 0

    async def chat(self, _request: Any) -> AsyncIterator[ChatChunk]:
        self.rounds += 1
        if self.rounds == 1:
            yield ChatChunk(tool_call_delta=ToolCall(id="c1", name=self.tool, arguments_json="{}"))
            yield ChatChunk(finish_reason="tool_calls")
        else:
            yield ChatChunk(content_delta="ok", finish_reason="stop")


async def _ask(db: AsyncSession, monkeypatch: pytest.MonkeyPatch, tool: str) -> tuple[str, str]:
    """(stored tool answer, system prompt) for one turn that calls ``tool``."""
    user = await _viewer(db)
    provider = AIProvider(
        name=f"p-{uuid.uuid4().hex[:6]}", kind="openai_compat", default_model="m", is_enabled=True
    )
    db.add(provider)
    await db.commit()
    model = _Model(tool)
    monkeypatch.setattr(chat_mod, "get_driver", lambda _p: model)
    orchestrator = ChatOrchestrator(db, user)
    session = await orchestrator.get_or_create_session(
        session_id=None, provider=provider, model="m"
    )
    events = [e async for e in orchestrator.stream_turn(session=session, user_text="go")]
    answer = await db.scalar(
        select(AIChatMessage.content).where(
            AIChatMessage.session_id == session.id, AIChatMessage.role == "tool"
        )
    )
    assert answer is not None, [repr(e) for e in events]
    return answer, session.system_prompt


async def test_ungranted_tool_is_refused_for_the_role(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    answer, prompt = await _ask(db_session, monkeypatch, _UNGRANTED)

    body = json.loads(answer)
    assert "Permission denied" in body["error"] and "superadmin" in body["error"]
    assert "role does not grant" in body["hint"]
    assert "Tool Catalog" not in answer
    # The session prompt must not send the user to the administrator either.
    disabled = prompt.split("Disabled tools")[1].split("Not granted to this user")[0]
    assert f"- {_UNGRANTED}:" not in disabled
    assert _UNGRANTED in prompt.split("Not granted to this user")[1]


async def test_switched_off_tool_still_says_disabled(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    answer, prompt = await _ask(db_session, monkeypatch, _OFF)

    assert "disabled by the operator" in json.loads(answer)["error"]
    assert f"- {_OFF}:" in prompt


async def test_unknown_tool_lists_only_what_the_user_may_call(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    answer, _ = await _ask(db_session, monkeypatch, "no_such_tool")

    assert _UNGRANTED not in json.loads(answer)["available_tools"]
