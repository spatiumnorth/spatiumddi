"""#7220: an agent with another identity does not take over a server whose own
agent is still heard from.

A second machine under a server name already in use reaches the row by name. It
used to be given a token at once, and both machines served the same pool. It is
now refused as a duplicate (#3143) until the row's agent has been silent for a
minute. DNS and DHCP alike.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dhcp import DHCPServer, DHCPServerGroup
from app.models.dns import DNSServer, DNSServerGroup
from app.services.audit_chain import _AUDIT_CHAIN_LOCK_KEY
from tests.test_dhcp_mark_lock_order_6717 import _side_by_side, api  # noqa: F401

PSK = "k7220"
NAME = "edge-7220"
GROUP = "g7220"
DUPLICATE = "X-Spatium-Duplicate-Agent-Instance"
INSTANCE = "X-Spatium-Agent-Instance"


@dataclass(frozen=True)
class Kind:
    name: str
    model: type[DHCPServer] | type[DNSServer]
    group_model: type[DHCPServerGroup] | type[DNSServerGroup]
    driver: str
    seen: str  # the column a heartbeat and a registration stamp
    token_hash: str

    @property
    def url(self) -> str:
        return f"/api/v1/{self.name}/agents/register"


DHCP = Kind("dhcp", DHCPServer, DHCPServerGroup, "kea", "agent_last_seen", "agent_token_hash")
DNS = Kind("dns", DNSServer, DNSServerGroup, "bind9", "last_seen_at", "agent_jwt_hash")


@pytest.fixture(params=[DHCP, DNS], ids=["dhcp", "dns"])
def kind(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Kind:
    for prefix in ("DHCP", "DNS"):
        monkeypatch.setenv(f"{prefix}_AGENT_KEY", PSK)
        monkeypatch.delenv(f"{prefix}_REQUIRE_AGENT_APPROVAL", raising=False)
    return request.param


class Machine:
    """One machine's saved identity."""

    def __init__(self, kind: Kind, name: str = NAME) -> None:
        self.kind = kind
        self.name = name
        self.agent_id = uuid.uuid4()

    async def register(self, client: AsyncClient, version: str = "1.0.0") -> Response:
        return await client.post(
            self.kind.url,
            headers={
                f"X-{self.kind.name.upper()}-Agent-Key": PSK,
                INSTANCE: uuid.uuid4().hex,
            },
            json={
                "hostname": self.name,
                "driver": self.kind.driver,
                "fingerprint": f"fp-{self.agent_id.hex}",
                "agent_id": str(self.agent_id),
                "group_name": GROUP,
                "version": version,
            },
        )


async def _rows(db: AsyncSession, kind: Kind, name: str = NAME) -> list[Any]:
    db.expire_all()
    return list(await db.scalars(select(kind.model).where(kind.model.name == name)))


async def _row(db: AsyncSession, kind: Kind, name: str = NAME) -> Any:
    (row,) = await _rows(db, kind, name)
    return row


async def _heard(db: AsyncSession, kind: Kind, seconds_ago: float | None) -> None:
    """When the server's own agent was last heard from."""
    row = await _row(db, kind)
    when = None if seconds_ago is None else datetime.now(UTC) - timedelta(seconds=seconds_ago)
    setattr(row, kind.seen, when)
    row.agent_instance_seen_at = when
    await db.commit()


def _state(kind: Kind, row: Any) -> tuple[Any, ...]:
    return (
        row.id,
        row.agent_id,
        row.agent_fingerprint,
        row.agent_version,
        row.status,
        getattr(row, kind.seen),
        getattr(row, kind.token_hash),
    )


async def _audits(db: AsyncSession) -> int:
    return await db.scalar(select(func.count()).select_from(AuditLog)) or 0


def _assert_refused(resp: Response) -> None:
    assert resp.status_code == 409, resp.text
    assert resp.headers.get(DUPLICATE) == "1"
    assert "agent_token" not in resp.json()
    assert "server name" in resp.json()["detail"]


async def test_a_second_machine_is_refused_while_the_first_is_heard_from(
    client: AsyncClient, db_session: AsyncSession, kind: Kind
) -> None:
    first = await Machine(kind).register(client)
    assert first.status_code == 200, first.text
    await _heard(db_session, kind, 45)
    before = _state(kind, await _row(db_session, kind))
    audits = await _audits(db_session)

    _assert_refused(await Machine(kind).register(client, version="2.0.0"))

    row = await _row(db_session, kind)
    assert _state(kind, row) == before
    assert row.duplicate_agent_first_at is not None
    assert row.duplicate_agent_last_at is not None
    assert await _audits(db_session) == audits


async def test_a_poll_alone_counts_as_heard_from(
    client: AsyncClient, db_session: AsyncSession, kind: Kind
) -> None:
    await Machine(kind).register(client)
    await _heard(db_session, kind, 600)
    row = await _row(db_session, kind)
    row.agent_instance = uuid.uuid4().hex
    row.agent_instance_seen_at = datetime.now(UTC) - timedelta(seconds=10)
    await db_session.commit()

    _assert_refused(await Machine(kind).register(client))


async def test_a_replacement_is_let_in_once_the_old_one_is_quiet(
    client: AsyncClient, db_session: AsyncSession, kind: Kind
) -> None:
    """A replaced machine, a lost state directory, a container made again."""
    first = await Machine(kind).register(client)
    await _heard(db_session, kind, 5)
    replacement = Machine(kind)
    _assert_refused(await replacement.register(client))

    await _heard(db_session, kind, 61)
    resp = await replacement.register(client)

    assert resp.status_code == 200, resp.text
    assert resp.json()["server_id"] == first.json()["server_id"]
    assert resp.json()["pending_approval"] is False
    row = await _row(db_session, kind)
    assert row.agent_fingerprint == f"fp-{replacement.agent_id.hex}"
    # Its restart is its own identity, although it was just heard from.
    assert (await replacement.register(client)).status_code == 200


async def test_the_first_machine_coming_back_does_not_take_the_name_back(
    client: AsyncClient, db_session: AsyncSession, kind: Kind
) -> None:
    old, new = Machine(kind), Machine(kind)
    await old.register(client)
    await _heard(db_session, kind, 61)
    assert (await new.register(client)).status_code == 200

    # By its saved agent id this time, not by the name.
    _assert_refused(await old.register(client))


async def test_the_same_machine_is_never_locked_out_by_itself(
    client: AsyncClient, db_session: AsyncSession, kind: Kind
) -> None:
    machine = Machine(kind)
    for _ in range(3):
        resp = await machine.register(client)
        assert resp.status_code == 200, resp.text
    assert len(await _rows(db_session, kind)) == 1
    assert (await _row(db_session, kind)).duplicate_agent_last_at is None


async def test_with_approval_on_nothing_changes(
    client: AsyncClient,
    db_session: AsyncSession,
    kind: Kind,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await Machine(kind).register(client)
    monkeypatch.setenv(f"{kind.name.upper()}_REQUIRE_AGENT_APPROVAL", "true")

    resp = await Machine(kind).register(client)

    assert resp.status_code == 200, resp.text
    assert resp.json()["pending_approval"] is True


async def test_a_server_no_agent_was_ever_heard_from_is_open(
    client: AsyncClient, db_session: AsyncSession, kind: Kind
) -> None:
    await Machine(kind).register(client)
    await _heard(db_session, kind, None)

    assert (await Machine(kind).register(client)).status_code == 200


async def test_a_server_made_by_hand_takes_its_first_agent(
    client: AsyncClient, db_session: AsyncSession, kind: Kind
) -> None:
    group = kind.group_model(name=GROUP)
    db_session.add(group)
    await db_session.flush()
    link = "server_group_id" if kind is DHCP else "group_id"
    made = kind.model(name=NAME, driver=kind.driver, host="192.0.2.7", **{link: group.id})
    # A health check may have stamped it; no agent has registered into it.
    setattr(made, kind.seen, datetime.now(UTC))
    db_session.add(made)
    await db_session.commit()
    made_id = made.id

    resp = await Machine(kind).register(client)

    assert resp.status_code == 200, resp.text
    assert resp.json()["server_id"] == str(made_id)


@pytest.mark.parametrize("seconds_ago", [5, 61])
async def test_a_server_waiting_for_approval(
    client: AsyncClient, db_session: AsyncSession, kind: Kind, seconds_ago: int
) -> None:
    await Machine(kind).register(client)
    row = await _row(db_session, kind)
    if kind is DHCP:
        row.agent_approved = False
    else:
        row.pending_approval = True
    await db_session.commit()
    await _heard(db_session, kind, seconds_ago)

    resp = await Machine(kind).register(client)

    if seconds_ago < 60:
        _assert_refused(resp)
    else:
        assert resp.status_code == 200, resp.text
    row = await _row(db_session, kind)
    # Registration approves nobody, in either case.
    assert (not row.agent_approved) if kind is DHCP else row.pending_approval


async def test_a_deleted_server_holds_no_name(
    client: AsyncClient, db_session: AsyncSession, kind: Kind
) -> None:
    first = await Machine(kind).register(client)
    await db_session.delete(await _row(db_session, kind))
    await db_session.commit()

    resp = await Machine(kind).register(client)

    assert resp.status_code == 200, resp.text
    assert resp.json()["server_id"] != first.json()["server_id"]


async def test_a_server_being_removed_is_not_reported_as_a_duplicate(
    client: AsyncClient, db_session: AsyncSession, kind: Kind
) -> None:
    await Machine(kind).register(client)
    row = await _row(db_session, kind)
    row.removing_at = datetime.now(UTC)
    await db_session.commit()

    resp = await Machine(kind).register(client)

    assert DUPLICATE not in resp.headers
    # DNS keeps the name until the row is gone; DHCP gives it up at once.
    assert resp.status_code == (409 if kind is DNS else 200), resp.text


async def test_two_servers_with_two_names_do_not_mind_each_other(
    client: AsyncClient, db_session: AsyncSession, kind: Kind
) -> None:
    pair = Machine(kind, "edge-7220-a"), Machine(kind, "edge-7220-b")
    for machine in (*pair, *pair):
        resp = await machine.register(client)
        assert resp.status_code == 200, resp.text


@pytest.mark.parametrize("existing", [True, False], ids=["quiet-server", "no-server-yet"])
async def test_two_machines_at_the_same_moment_give_one_winner(
    api: AsyncClient, db_session: AsyncSession, kind: Kind, existing: bool  # noqa: F811
) -> None:
    if existing:
        await Machine(kind).register(api)
        await _heard(db_session, kind, 61)
        server_id = (await _row(db_session, kind)).id
        held = (
            select(kind.model.id)
            .where(kind.model.id == server_id)
            .with_for_update(key_share=True, of=kind.model)
        )
    else:
        db_session.add(kind.group_model(name=GROUP))
        await db_session.commit()
        held = select(func.pg_advisory_xact_lock(_AUDIT_CHAIN_LOCK_KEY))
    one, two = Machine(kind), Machine(kind)
    second: list[Response] = []

    async def register_two() -> Response:
        second.append(await two.register(api))
        return second[0]

    statuses = await _side_by_side(held, lambda: one.register(api), register_two)

    assert statuses == [200, 409]
    _assert_refused(second[0])
    row = await _row(db_session, kind)
    assert row.agent_fingerprint == f"fp-{one.agent_id.hex}"
