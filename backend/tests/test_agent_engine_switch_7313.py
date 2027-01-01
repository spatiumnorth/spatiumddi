"""#7313: follow-up of #7220's refusal of a second identity under a server name.

An appliance's DNS engine switch is a new identity under the same name, but the
control plane knows of the switch, so once the old engine's agent has said it is
stopping (#7429) it does not wait out the old engine. And
letting a new identity in ends the duplicate episode, or two switches minutes
apart read as one long duplicate of a single agent.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import Appliance
from app.models.dns import DNSServerGroup
from app.services.agents.instance_ownership import duplicate_active
from app.services.appliance.dns_group_move import move_appliance_dns_servers
from tests.test_agent_register_name_in_use_7220 import (  # noqa: F401
    DNS,
    INSTANCE,
    NAME,
    Kind,
    Machine,
    _assert_refused,
    _heard,
    _row,
    kind,
)


class Engine(Machine):
    """The appliance's agent for one DNS engine: its own state directory."""

    def __init__(self, driver: str) -> None:
        super().__init__(Kind("dns", DNS.model, DNS.group_model, driver, DNS.seen, DNS.token_hash))
        self.token = ""

    async def register(self, client: AsyncClient, version: str = "1.0.0") -> Response:
        resp = await super().register(client, version)
        if resp.status_code == 200:
            self.token = resp.json()["agent_token"]
        return resp

    async def goodbye(self, client: AsyncClient) -> None:
        """What the running process does: it has heartbeated, then is stopped."""
        headers = {"Authorization": f"Bearer {self.token}", INSTANCE: self.agent_id.hex}
        beat = await client.post("/api/v1/dns/agents/heartbeat", headers=headers, json={})
        assert beat.status_code == 200, beat.text
        resp = await client.post("/api/v1/dns/agents/goodbye", headers=headers)
        assert resp.status_code == 204, resp.text


@pytest.fixture(autouse=True)
def _dns_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DNS_AGENT_KEY", "k7220")
    monkeypatch.delenv("DNS_REQUIRE_AGENT_APPROVAL", raising=False)


async def _appliance(db: AsyncSession, engine: str) -> Appliance:
    row = Appliance(
        hostname=NAME,
        state="approved",
        deployment_kind="appliance",
        assigned_roles=[engine],
        public_key_der=b"k7313",
        public_key_fingerprint="f" * 64,
    )
    db.add(row)
    await db.commit()
    return row


async def test_an_engine_switch_does_not_wait(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    appliance = await _appliance(db_session, "dns-bind9")
    bind, pdns = Engine("bind9"), Engine("powerdns")
    first = await bind.register(client)
    assert first.status_code == 200, first.text

    appliance.assigned_roles = ["dns-powerdns"]
    await db_session.commit()
    await bind.goodbye(client)
    resp = await pdns.register(client)

    assert resp.status_code == 200, resp.text
    assert resp.json()["server_id"] == first.json()["server_id"]
    row = await _row(db_session, DNS)
    assert row.driver == "powerdns"
    assert row.duplicate_agent_first_at is None
    # The engine switched away from may still be up: it does not take it back.
    _assert_refused(await bind.register(client))

    # And back again, as quickly.
    appliance.assigned_roles = ["dns-bind9"]
    await db_session.commit()
    await pdns.goodbye(client)
    assert (await bind.register(client)).status_code == 200


async def test_an_engine_and_group_switch_does_not_wait(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    appliance = await _appliance(db_session, "dns-bind9")
    bind = Engine("bind9")
    assert (await bind.register(client)).status_code == 200
    target = DNSServerGroup(name="other-7313")
    db_session.add(target)
    await db_session.commit()
    target_id = target.id

    # The Fleet save: the row moves and takes the new engine's driver (#1856).
    appliance.assigned_roles = ["dns-powerdns"]
    await move_appliance_dns_servers(db_session, appliance, target, _Actor())
    appliance.assigned_dns_group_id = target.id
    await db_session.commit()

    # The old engine restarting meanwhile does not take the row back.
    _assert_refused(await bind.register(client))
    await bind.goodbye(client)
    resp = await Engine("powerdns").register(client)

    assert resp.status_code == 200, resp.text
    row = await _row(db_session, DNS)
    assert row.group_id == target_id
    assert row.duplicate_agent_first_at is None
    # From then on it is a server like any other.
    _assert_refused(await Engine("powerdns").register(client))


class _Actor:
    id = None
    display_name = "walk"
    auth_source = "local"


@pytest.mark.parametrize("driver", ["bind9", "powerdns"])
async def test_a_second_machine_of_that_name_still_waits(
    client: AsyncClient, db_session: AsyncSession, driver: str
) -> None:
    """Not the appliance's engine, or the engine the row already has."""
    await _appliance(db_session, "dns-bind9")
    assert (await Engine("bind9").register(client)).status_code == 200

    _assert_refused(await Engine(driver).register(client))


async def test_letting_the_waiting_agent_in_ends_the_episode(
    client: AsyncClient,
    db_session: AsyncSession,
    kind: Kind,  # noqa: F811
) -> None:
    await Machine(kind).register(client)
    await _heard(db_session, kind, 5)
    replacement = Machine(kind)
    _assert_refused(await replacement.register(client))
    # As after three minutes of refusals: the chip is up.
    row = await _row(db_session, kind)
    row.duplicate_agent_first_at = datetime.now(UTC) - timedelta(minutes=3)
    await db_session.commit()
    assert duplicate_active(await _row(db_session, kind))

    await _heard(db_session, kind, 61)
    assert (await replacement.register(client)).status_code == 200

    row = await _row(db_session, kind)
    assert not duplicate_active(row)
    assert row.duplicate_agent_first_at is None
    assert row.duplicate_agent_last_at is None


async def test_the_refusal_says_a_new_name_needs_a_clean_state(
    client: AsyncClient, db_session: AsyncSession, kind: Kind  # noqa: F811
) -> None:
    await Machine(kind).register(client)
    await _heard(db_session, kind, 5)

    resp = await Machine(kind).register(client)

    assert "state directory" in resp.json()["detail"]
