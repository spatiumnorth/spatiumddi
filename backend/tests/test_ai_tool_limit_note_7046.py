"""A tool whose list stops at its limit says so, over MCP and in the chat (#7046)."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any, get_args

import pytest
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.ai import mcp
from app.drivers.llm.base import ChatChunk, ChatRequest, ToolCall
from app.models.ai import AIChatMessage, AIProvider
from app.models.auth import Group, Role, User
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.models.system_upgrade import SystemUpgradeRun
from app.services.ai import chat as chat_mod
from app.services.ai.chat import ChatOrchestrator
from app.services.ai.tools import REGISTRY, Tool, ToolRegistry
from app.services.ai.tools.base import LIMIT_FIELDS, count_rows, limit_field

_STOPS = "This answer stops at its limit"

# The tools that need no word from the registry, and what tells it instead: a
# field of the answer, or that the tool gives "the top N" by its name.
_TELL_THEMSELVES = {
    "count_devices_by_vendor": "distinct_vendors",
    "count_e911_resolutions": "count",
    "current_state": "top N",
    "export_dns_zone_records": "truncated",
    "find_cutover_plan_status": "items_truncated",
    "find_ddi_mirror_rehearsal": "matching_items",
    "find_icons": "total",
    "find_ip_addresses": "capped",
    "find_ip_hygiene_findings": "truncated",
    "find_provisioning_requests": "total",
    "find_stale_ips": "total",
    "find_top_dns_clients": "top N",
    "find_top_modified_resources": "top N",
    "find_top_owners_by_ip_count": "top N",
    "find_top_subnets_by_utilization": "top N",
    "list_backup_archives_at_target": "count",
}
# What a tool must be asked with before it answers at all.
_ASKED_WITH: dict[str, dict[str, Any]] = {
    "find_by_tag": {"key": "k"},
    "find_devices_by_vendor": {"vendor_search": "x"},
    "global_search": {"query": "x"},
}
# How the tools answer that need more than an empty database, from their code.
_ROW = {"id": "1"}
_ANSWERS: dict[str, Any] = {
    "find_ct_log_entries": {"host": "h", "entries": [_ROW], "count": 1, "error": None},
    "find_cutover_parity_check": {"plan_id": "p", "checked": 1, "in_parity": 1, "reports": [_ROW]},
    "find_ddi_mirror_objects": [_ROW],
    "find_dhcp_pool_expansion": {"pool_id": "p", "subnet": "s", "suggestions": [_ROW]},
    "find_internal_error_occurrences": {"id": "e", "recorded": 1, "occurrences": [_ROW]},
    "find_ip_timeline": {"address": "a", "events": [_ROW], "sources_available": ["ipam"]},
    "find_k8s_pods": {"pods": [_ROW], "count": 1},
    "find_vrf_learned_routes": {"routes": [_ROW], "count": 1},
    "find_wol_calendar_events": [_ROW],
}


async def _admin(db: AsyncSession) -> User:
    tag = uuid.uuid4().hex[:6]
    user = User(
        username=f"a-{tag}",
        email=f"{tag}@example.com",
        display_name="Admin",
        hashed_password="x",
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return user


async def _three_of_each(db: AsyncSession) -> dict[str, dict[str, Any]]:
    """Three subnets, blocks, zones and records; how each list is asked for them."""
    tag = uuid.uuid4().hex[:6]
    space, group = IPSpace(name=f"s-{tag}"), DNSServerGroup(name=f"g-{tag}", description="")
    db.add_all([space, group])
    await db.flush()
    blocks = [IPBlock(space_id=space.id, network=f"10.{n}.0.0/16", name=f"b{n}") for n in range(3)]
    zones = [
        DNSZone(group_id=group.id, name=f"z{n}.{tag}.example.", zone_type="primary", kind="forward")
        for n in range(3)
    ]
    db.add_all([*blocks, *zones])
    await db.flush()
    for n in range(3):
        name = f"www{n}"
        db.add(
            Subnet(space_id=space.id, block_id=blocks[0].id, network=f"10.0.{n}.0/24", name=name)
        )
        db.add(
            DNSRecord(
                zone_id=zones[0].id,
                name=name,
                fqdn=f"{name}.{zones[0].name}",
                record_type="A",
                value="192.0.2.10",
            )
        )
    await db.commit()
    return {
        "list_subnets": {"space_id": str(space.id)},
        "list_ip_blocks": {"space_id": str(space.id)},
        "list_dns_zones": {"group_id": str(group.id)},
        "list_dns_records": {"zone_id": str(zones[0].id)},
    }


async def _over_mcp(db: AsyncSession, user: User, name: str, asked: dict[str, Any]) -> list[str]:
    """The texts an MCP client gets for a call."""
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
    frame = {**call, "params": {"name": name, "arguments": asked}}
    answer = await mcp._dispatch_one(frame, db, user, token_scopes=[])
    assert not answer["result"]["isError"]
    assert {part["type"] for part in answer["result"]["content"]} == {"text"}
    return [part["text"] for part in answer["result"]["content"]]


# ── The registry ──────────────────────────────────────────────────────


def test_every_limit_has_a_name_the_registry_knows() -> None:
    """``max_items`` is a limit, ``max_attempts`` of a webhook is a setting."""
    unknown = [
        f"{tool.name}.{name}"
        for tool in REGISTRY.all()
        if not tool.name.startswith("propose_")
        for name, field in tool.args_model.model_fields.items()
        if int in (field.annotation, *get_args(field.annotation))
        and re.search(r"limit|^max_|^top|rows|page", name)
        and name not in LIMIT_FIELDS
    ]
    assert unknown == []


def test_the_tools_that_say_it_themselves() -> None:
    assert {t.name for t in REGISTRY.all() if t.tells_when_cut} == set(_TELL_THEMSELVES)


async def test_the_rows_of_every_tool_with_a_limit_are_found(db_session: AsyncSession) -> None:
    """A tool that is missing here needs a ``rows_key``, or a total in its answer
    and ``tells_when_cut``: without one its list is cut without a word."""
    user = await _admin(db_session)
    missing = []
    for tool in REGISTRY.all():
        if limit_field(tool) is None or tool.tells_when_cut:
            continue
        result = _ANSWERS.get(tool.name)
        if result is None:
            args = tool.args_model.model_validate(_ASKED_WITH.get(tool.name, {}))
            nested = await db_session.begin_nested()
            result = await tool.executor(db_session, user, args)
            if nested.is_active:
                await nested.rollback()
        if count_rows(tool, result) is None:
            missing.append(tool.name)
    assert missing == []


class _Args(BaseModel):
    limit: int = Field(default=2, ge=1, le=5)


class _TopArgs(BaseModel):
    top_n: int = Field(default=2, ge=1)


class _NoLimit(BaseModel):
    pass


def _note(result: Any, asked: dict[str, Any] | None = None, **tool: Any) -> str | None:
    """What a registry says of ``result`` as the answer of its one tool."""
    registry = ToolRegistry()
    fields = {"args_model": _Args, "executor": None, "permission": "superadmin", **tool}
    registry.register(Tool(name="t", description="", **fields))
    return registry.limit_note("t", asked or {}, result)


@pytest.mark.parametrize(
    ("result", "tool"),
    [
        ([_ROW, _ROW], {}),
        ({"rows": [_ROW, _ROW], "count": 2}, {}),
        ({"rows": [_ROW, _ROW], "silent": []}, {"rows_key": "rows"}),
        # A list for each kind: one of them is full.
        ({"key": "k", "found": {"a": [_ROW], "b": [_ROW, _ROW]}}, {"rows_key": "found"}),
        ([["10.0.0.1"], ["10.0.0.2"]], {}),
    ],
)
def test_a_full_answer_gets_a_word(result: Any, tool: dict[str, Any]) -> None:
    assert _note(result, **tool) == (
        "This answer stops at its limit (limit = 2), and there may be more. Do not count it "
        "or call it complete. Ask again with a higher limit (at most 5) or a narrower filter "
        "to see the rest."
    )


@pytest.mark.parametrize(
    ("result", "tool"),
    [
        ([], {}),
        ([_ROW], {}),
        ({"rows": [_ROW], "count": 1}, {}),
        ({"rows": [_ROW], "silent": [_ROW, _ROW]}, {"rows_key": "rows"}),
        # Two lists, and nothing tells which one has the rows.
        ({"rows": [_ROW, _ROW], "silent": []}, {}),
        ({"key": "k", "found": {"a": [_ROW], "b": [_ROW]}}, {"rows_key": "found"}),
        ({"error": "no such zone"}, {}),
        ({"error": "no such zone"}, {"rows_key": "rows"}),
        ([_ROW, _ROW], {"tells_when_cut": True}),
        ([_ROW, _ROW], {"args_model": _NoLimit}),
        ("text", {}),
    ],
)
def test_any_other_answer_gets_none(result: Any, tool: dict[str, Any]) -> None:
    assert _note(result, **tool) is None


def test_nothing_found_is_no_row() -> None:
    """Some tools say it in a row of its own, which one row's limit does not cut."""
    said = {"result": "no matching client windows", "scored_until": None, "note": "Either ..."}
    assert _note([said], {"limit": 1}) is None
    assert _note([{"error": "group_id is not a UUID"}], {"limit": 1}) is None
    assert _note([{**said, "client": "10.0.0.1"}], {"limit": 1}) is not None


def test_no_higher_limit_is_offered_where_there_is_none() -> None:
    most = _note([_ROW] * 5, {"limit": 5})
    assert most is not None and "Ask again with a narrower filter to see the rest." in most
    open_end = _note([_ROW] * 2, args_model=_TopArgs)
    assert open_end is not None and "(top_n = 2)" in open_end and "higher" not in open_end


# ── The two that hand an answer to a model ────────────────────────────


@pytest.mark.parametrize(
    "name", ["list_subnets", "list_ip_blocks", "list_dns_zones", "list_dns_records"]
)
async def test_an_mcp_client_reads_it_behind_the_rows(db_session: AsyncSession, name: str) -> None:
    user = await _admin(db_session)
    asked = (await _three_of_each(db_session))[name]

    whole = await _over_mcp(db_session, user, name, {**asked, "limit": 100})
    assert len(whole) == 1 and len(json.loads(whole[0])) == 3

    rows, note = await _over_mcp(db_session, user, name, {**asked, "limit": 2})
    # The JSON is what it was, for the clients that read it: the bare list.
    assert rows == json.dumps(json.loads(whole[0])[:2])
    assert note.startswith(f"{_STOPS} (limit = 2)")


async def test_an_mcp_client_reads_it_with_the_limit_of_the_tool(db_session: AsyncSession) -> None:
    """Nobody has to name a limit to stop at it."""
    user = await _admin(db_session)
    db_session.add_all(IPSpace(name=f"s-{n:03}") for n in range(101))
    await db_session.commit()

    rows, note = await _over_mcp(db_session, user, "list_ip_spaces", {})
    default = REGISTRY.get("list_ip_spaces").args_model().limit
    assert len(json.loads(rows)) == default < 101
    assert f"(limit = {default})" in note


async def test_a_tool_that_tells_it_gets_no_second_word(db_session: AsyncSession) -> None:
    user = await _admin(db_session)
    (answer,) = await _over_mcp(db_session, user, "find_icons", {"limit": 2})
    assert json.loads(answer)["returned"] == 2 < json.loads(answer)["total"]


class _Model:
    """Calls the tool ``ask`` once, then answers."""

    def __init__(self, ask: ToolCall) -> None:
        self.ask = ask
        self.read = ""

    async def chat(self, request: ChatRequest) -> AsyncIterator[ChatChunk]:
        if request.messages[-1].role == "user":
            yield ChatChunk(tool_call_delta=self.ask, finish_reason="tool_calls")
        else:
            self.read = request.messages[-1].content
            yield ChatChunk(content_delta="Answer", finish_reason="stop")


async def _read_in_the_chat(
    db: AsyncSession, monkeypatch: pytest.MonkeyPatch, user: User, name: str, asked: dict[str, Any]
) -> Any:
    """What the model of the in-app chat reads for a call, which is what is stored too."""
    model = _Model(ToolCall("call_1", name, json.dumps(asked)))
    monkeypatch.setattr(chat_mod, "get_driver", lambda _provider: model)
    provider = AIProvider(
        name=f"p-{uuid.uuid4().hex[:6]}", kind="openai_compat", default_model="m", is_enabled=True
    )
    db.add(provider)
    await db.commit()
    chat = ChatOrchestrator(db, user)
    session = await chat.get_or_create_session(session_id=None, provider=provider, model="m")
    async for _event in chat.stream_turn(session=session, user_text="?"):
        pass
    stored = select(AIChatMessage.content).where(
        AIChatMessage.session_id == session.id, AIChatMessage.role == "tool"
    )
    assert (await db.execute(stored)).scalars().all() == [model.read]
    return json.loads(model.read)


async def test_the_chat_s_model_reads_it_before_the_rows(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _admin(db_session)
    asked = (await _three_of_each(db_session))["list_subnets"]

    whole = await _read_in_the_chat(db_session, monkeypatch, user, "list_subnets", asked)
    assert len(whole) == 3

    cut = {**asked, "limit": 2}
    answer = await _read_in_the_chat(db_session, monkeypatch, user, "list_subnets", cut)
    assert list(answer) == ["limit_note", "rows"]
    assert answer["limit_note"].startswith(f"{_STOPS} (limit = 2)")
    assert answer["rows"] == whole[:2]


async def test_an_answer_with_fields_keeps_them_in_the_chat(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _admin(db_session)
    db_session.add(SystemUpgradeRun(kind="k3s-rolling", state="failed", target_version="1.0.0"))
    await db_session.commit()
    answer = await _read_in_the_chat(
        db_session, monkeypatch, user, "find_upgrade_runs", {"limit": 1}
    )
    assert list(answer) == ["limit_note", "runs", "count"]
    assert (answer["runs"][0]["target_version"], answer["count"]) == ("1.0.0", 1)


# ── Two filters that looked at the first rows only ────────────────────


async def test_a_group_past_the_limit_is_found_by_its_role(db_session: AsyncSession) -> None:
    user = await _admin(db_session)
    tag = uuid.uuid4().hex[:6]
    role = Role(name=f"Reader-{tag}", description="", permissions=[])
    last = Group(name=f"z-{tag}", description="", roles=[role])
    db_session.add_all([*(Group(name=f"a{n}-{tag}", description="") for n in range(3)), last])
    await db_session.commit()

    asked = {"has_role": role.name.upper(), "limit": 2}
    found = await REGISTRY.call("list_groups", asked, db=db_session, user=user)
    assert [g["name"] for g in found] == [last.name]


async def test_an_upgrade_run_past_the_limit_is_found_by_its_state(
    db_session: AsyncSession,
) -> None:
    user = await _admin(db_session)
    now = datetime.now(UTC)
    states = ["succeeded", "succeeded", "failed", "failed", "failed"]
    db_session.add_all(
        SystemUpgradeRun(
            kind="k3s-rolling",
            state=state,
            target_version=f"1.0.{n}",
            started_at=now - timedelta(days=n),
        )
        for n, state in enumerate(states)
    )
    await db_session.commit()

    asked = {"state": "failed", "limit": 2}
    found = await REGISTRY.call("find_upgrade_runs", asked, db=db_session, user=user)
    assert [r["target_version"] for r in found["runs"]] == ["1.0.2", "1.0.3"]
    assert found["count"] == 2
