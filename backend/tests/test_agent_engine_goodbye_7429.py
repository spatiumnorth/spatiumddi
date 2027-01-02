"""#7429: during a Fleet engine switch the name is free only once the old
engine's agent has said it is stopping, and a save back to the old engine puts
the server row back.

A second machine under the appliance's server name that already runs the new
engine asks every 30 s, the appliance's new agent only once the old one has
ended: it must not get in while the old one is alive.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.appliance import Appliance
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dns import DNSServerGroup
from app.services.ai.operations import (
    AssignApplianceRoleArgs,
    _apply_assign_appliance_role,
)
from app.services.appliance.dns_group_move import move_appliance_dns_servers
from tests.test_agent_engine_switch_7313 import Engine, _Actor, _appliance
from tests.test_agent_register_name_in_use_7220 import DNS, INSTANCE, _assert_refused, _heard, _row

HEARTBEAT = "/api/v1/dns/agents/heartbeat"
GOODBYE = "/api/v1/dns/agents/goodbye"


@pytest.fixture(autouse=True)
def _dns_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DNS_AGENT_KEY", "k7220")
    monkeypatch.delenv("DNS_REQUIRE_AGENT_APPROVAL", raising=False)


def _auth(agent: Engine, instance: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {agent.token}", INSTANCE: instance}


async def _heartbeat(client: AsyncClient, agent: Engine, instance: str) -> None:
    resp = await client.post(HEARTBEAT, headers=_auth(agent, instance), json={})
    assert resp.status_code == 200, resp.text


async def _goodbye(client: AsyncClient, agent: Engine, instance: str) -> Response:
    return await client.post(GOODBYE, headers=_auth(agent, instance))


async def _running(
    client: AsyncClient, db: AsyncSession, driver: str = "bind9"
) -> tuple[Engine, str]:
    """The appliance's agent: registered, heartbeating and polling."""
    agent, instance = Engine(driver), uuid.uuid4().hex
    assert (await agent.register(client)).status_code == 200
    await _heartbeat(client, agent, instance)
    row = await _row(db, DNS)
    row.agent_instance = instance  # as its first config poll does
    row.agent_instance_seen_at = datetime.now(UTC)
    await db.commit()
    return agent, instance


async def _switch(db: AsyncSession, appliance: Appliance, engine: str) -> None:
    await db.refresh(appliance)
    appliance.assigned_roles = [engine]
    await db.commit()


async def _save_engine_and_group(
    db: AsyncSession, appliance: Appliance, engine: str, group: DNSServerGroup
) -> None:
    await db.refresh(appliance)
    await db.refresh(group)
    appliance.assigned_roles = [engine]
    await move_appliance_dns_servers(db, appliance, group, _Actor())
    appliance.assigned_dns_group_id = group.id
    await db.commit()


async def _group(db: AsyncSession, name: str) -> DNSServerGroup:
    group = DNSServerGroup(name=name)
    db.add(group)
    await db.commit()
    return group


async def test_a_second_machine_waits_while_the_old_engine_is_alive(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    appliance = await _appliance(db_session, "dns-bind9")
    bind, instance = await _running(client, db_session)
    await _switch(db_session, appliance, "dns-powerdns")
    before = (await _row(db_session, DNS)).agent_jwt_hash

    _assert_refused(await Engine("powerdns").register(client))

    row = await _row(db_session, DNS)
    assert (row.driver, row.agent_jwt_hash) == ("bind9", before)
    await _heartbeat(client, bind, instance)


async def test_it_waits_after_an_engine_and_group_save_too(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    appliance = await _appliance(db_session, "dns-bind9")
    bind, instance = await _running(client, db_session)
    target = await _group(db_session, "other-7429")
    await _save_engine_and_group(db_session, appliance, "dns-powerdns", target)

    _assert_refused(await Engine("powerdns").register(client))

    assert (await _goodbye(client, bind, instance)).status_code == 204
    assert (await Engine("powerdns").register(client)).status_code == 200


async def test_an_older_agent_says_nothing_and_is_waited_out(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    appliance = await _appliance(db_session, "dns-bind9")
    await _running(client, db_session)
    await _switch(db_session, appliance, "dns-powerdns")
    pdns = Engine("powerdns")
    _assert_refused(await pdns.register(client))

    await _heard(db_session, DNS, 61)

    assert (await pdns.register(client)).status_code == 200


async def test_a_goodbye_without_a_switch_opens_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A plain restart: the name stays taken, and the agent stays itself."""
    await _appliance(db_session, "dns-bind9")
    bind, instance = await _running(client, db_session)

    assert (await _goodbye(client, bind, instance)).status_code == 204

    _assert_refused(await Engine("bind9").register(client))
    _assert_refused(await Engine("powerdns").register(client))
    # Its own registration is not a new identity.
    assert (await bind.register(client)).status_code == 200


async def test_the_restarted_agent_withdraws_its_goodbye(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    appliance = await _appliance(db_session, "dns-bind9")
    bind, instance = await _running(client, db_session)
    await _goodbye(client, bind, instance)
    # The same process's late heartbeat changes nothing; a new process does.
    await _heartbeat(client, bind, instance)
    await _heartbeat(client, bind, uuid.uuid4().hex)

    await _switch(db_session, appliance, "dns-powerdns")

    _assert_refused(await Engine("powerdns").register(client))


async def test_a_late_goodbye_is_not_about_the_new_agent(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    appliance = await _appliance(db_session, "dns-bind9")
    bind, instance = await _running(client, db_session)
    await _switch(db_session, appliance, "dns-powerdns")
    await _goodbye(client, bind, instance)
    pdns = Engine("powerdns")
    assert (await pdns.register(client)).status_code == 200

    assert (await _goodbye(client, bind, instance)).status_code == 401

    await _switch(db_session, appliance, "dns-bind9")
    _assert_refused(await Engine("bind9").register(client))


async def test_a_goodbye_from_another_process_is_not_heard(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    appliance = await _appliance(db_session, "dns-bind9")
    bind, _instance = await _running(client, db_session)
    await _switch(db_session, appliance, "dns-powerdns")

    await _goodbye(client, bind, uuid.uuid4().hex)

    _assert_refused(await Engine("powerdns").register(client))


async def test_the_refused_address_does_not_get_in_after_the_goodbye(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    appliance = await _appliance(db_session, "dns-bind9")
    bind, instance = await _running(client, db_session)
    await _switch(db_session, appliance, "dns-powerdns")
    pdns = Engine("powerdns")
    _assert_refused(await pdns.register(client))
    await _goodbye(client, bind, instance)
    row = await _row(db_session, DNS)
    row.last_seen_ip = "192.0.2.10"  # the appliance's own agent is elsewhere
    await db_session.commit()

    _assert_refused(await pdns.register(client))

    # The same address as the agent's own (NAT, a proxy, host network) says
    # nothing.
    row = await _row(db_session, DNS)
    row.duplicate_agent_last_at = datetime.now(UTC) - timedelta(seconds=30)
    row.last_seen_ip = row.duplicate_agent_ip
    await db_session.commit()
    assert (await pdns.register(client)).status_code == 200


@pytest.mark.parametrize("group_back", [True, False], ids=["both-back", "engine-only"])
async def test_a_save_back_restores_the_row(
    client: AsyncClient, db_session: AsyncSession, group_back: bool
) -> None:
    from app.services.agents.instance_ownership import engine_switch_of, held_fingerprint

    appliance = await _appliance(db_session, "dns-bind9")
    bind, instance = await _running(client, db_session)
    home_id = (await _row(db_session, DNS)).group_id
    fingerprint = (await _row(db_session, DNS)).agent_fingerprint
    target = await _group(db_session, "other-7429")
    target_id = target.id
    await _save_engine_and_group(db_session, appliance, "dns-powerdns", target)
    assert engine_switch_of(await _row(db_session, DNS)) == ("powerdns", "bind9")
    assert held_fingerprint(await _row(db_session, DNS)) == fingerprint

    back = await db_session.get(DNSServerGroup, home_id if group_back else target_id)
    assert back is not None
    await _save_engine_and_group(db_session, appliance, "dns-bind9", back)

    row = await _row(db_session, DNS)
    assert (row.driver, row.agent_fingerprint) == ("bind9", fingerprint)
    assert row.group_id == (home_id if group_back else target_id)
    # Nothing is left open, and the old agent's goodbye alone lets no one else in.
    assert engine_switch_of(row) is None
    await _goodbye(client, bind, instance)
    _assert_refused(await Engine("bind9").register(client))


async def test_a_roles_only_save_back_restores_the_row(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.services.appliance.dns_group_move import restore_running_engine

    appliance = await _appliance(db_session, "dns-bind9")
    await _running(client, db_session)
    target = await _group(db_session, "other-7429")
    await _save_engine_and_group(db_session, appliance, "dns-powerdns", target)

    await db_session.refresh(appliance)
    appliance.assigned_roles = ["dns-bind9"]
    await restore_running_engine(db_session, appliance, _Actor())
    await db_session.commit()

    assert (await _row(db_session, DNS)).driver == "bind9"
    audit = await db_session.scalar(
        select(AuditLog).where(
            AuditLog.resource_type == "dns_server", AuditLog.changed_fields == ["driver"]
        )
    )
    assert audit is not None
    assert audit.new_value["old_driver"] == "powerdns"


@pytest.mark.parametrize("group", [{}, {"dns_group_id": None}], ids=["roles-only", "unassigned"])
@pytest.mark.parametrize("via", ["fleet", "copilot"])
async def test_a_save_back_without_a_group_restores_the_row(
    client: AsyncClient, db_session: AsyncSession, via: str, group: dict[str, None]
) -> None:
    """#7454: through both doors, also with the group set to "(unassigned)"."""
    from app.services.agents.instance_ownership import engine_switch_of

    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="x",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    user.groups = []
    db_session.add(user)
    appliance = await _appliance(db_session, "dns-bind9")
    appliance.capabilities = {"can_run_dns_bind9": True, "can_run_dns_powerdns": True}
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    await _running(client, db_session)
    target = await _group(db_session, "other-7454")
    await _save_engine_and_group(db_session, appliance, "dns-powerdns", target)
    assert (await _row(db_session, DNS)).driver == "powerdns"
    await db_session.refresh(appliance)
    await db_session.refresh(user)
    await db_session.refresh(user, ["groups"])

    if via == "fleet":
        resp = await client.put(
            f"/api/v1/appliance/appliances/{appliance.id}/roles",
            json={"roles": ["dns-bind9"], **group},
            headers=headers,
        )
        assert resp.status_code == 200, resp.text
    else:
        args = AssignApplianceRoleArgs(appliance_id=str(appliance.id), roles=["dns-bind9"], **group)
        await _apply_assign_appliance_role(db_session, user, args)

    row = await _row(db_session, DNS)
    assert row.driver == "bind9"
    assert engine_switch_of(row) is None


async def test_the_advice_survives_a_cut_log_line(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Agents of earlier releases log the first 400 characters of a refusal."""
    name = "branch-office-montreal-ns1"
    first, second = Engine("bind9"), Engine("bind9")
    first.name = second.name = name
    assert (await first.register(client)).status_code == 200

    resp = await second.register(client)

    assert resp.status_code == 409
    assert "state directory" in resp.text[:400]
