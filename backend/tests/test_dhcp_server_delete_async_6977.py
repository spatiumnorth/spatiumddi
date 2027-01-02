"""The delete of a DHCP server, on the DHCP page or with its appliance, leaves
what the server wrote to the worker (#6977), as for a DNS server (#4173, #6943).

It used to delete the row in the request. Postgres then sets ``server_id`` to NULL
in every line of the server's activity log, in one statement, and every sign-in and
every change waited with it for the audit-chain lock.

No test here measures a time. Another transaction has what the removal has to
write, so a request that writes it waits.
"""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import pytest_asyncio
from httpx import AsyncClient, Response
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dhcp import agents as dhcp_agents
from app.models.alerts import AlertRule
from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.models.audit import AuditLog
from app.models.dhcp import DHCPLease, DHCPScope, DHCPServer, DHCPServerGroup
from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPAddress
from app.models.logs import DHCPLogEntry
from app.services.alerts import _matching_server_subjects
from app.services.audit_chain import lock_audit_chain
from app.services.dhcp import lease_cleanup, pull_leases
from app.services.dns import ddns
from app.tasks import dhcp_agent_bundles, dhcp_health, dhcp_pull_leases, dhcp_server_removal
from tests.conftest import _TestSessionLocal
from tests.test_appliance_delete_dependents import _make_superadmin, finish_removals
from tests.test_dhcp_mark_lock_order_6717 import _STEP, _until_waiting, api  # noqa: F401 - fixture
from tests.test_dhcp_pull_error_surfaced_2306 import _arm as _windows_server
from tests.test_lease_events_insert_order_3480 import _ddns_subnet

_PASSWORD = "test-pw-6977"
_IP = "10.31.1.40"

Request = Callable[[], Awaitable[Response]]


class Estate:
    """A hot-standby pair of Kea servers, ``gone`` and ``partner``, each on an
    appliance of its own. ``gone`` has a lease whose client is in IPAM and in DNS,
    and a line in its activity log from before the log had the server's name."""

    def __init__(self, api: AsyncClient) -> None:  # noqa: F811
        self.api = api

    async def create(self, db: AsyncSession) -> Estate:
        subnet, _block = await _ddns_subnet(db)
        self.subnet_id, self.zone_id = subnet.id, uuid.UUID(str(subnet.dns_zone_id))
        group = DHCPServerGroup(
            name=f"g-{uuid.uuid4().hex[:6]}", mode="hot-standby", network_mode="host"
        )
        db.add(group)
        await db.flush()
        scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, is_active=True)
        db.add(scope)
        servers = []
        for n in (5, 6):
            host = f"ddi-{uuid.uuid4().hex[:6]}"
            key = uuid.uuid4().bytes
            appliance = Appliance(
                hostname=host,
                state=APPLIANCE_STATE_APPROVED,
                public_key_der=key,
                public_key_fingerprint=hashlib.sha256(key).hexdigest(),
                deployment_kind="appliance",
                appliance_variant="application",
                assigned_roles=["dhcp"],
                assigned_dhcp_group_id=group.id,
                node_ips=[f"10.0.0.{n}"],
            )
            server = DHCPServer(
                name=host,
                driver="kea",
                host=host,
                roles=["standalone"],
                server_group_id=group.id,
                agent_id=uuid.uuid4(),
                agent_fingerprint="fp",
                agent_registered=True,
                agent_approved=True,
                agent_last_seen=datetime.now(UTC),
                ha_peer_url=f"http://10.0.0.{n}:8000/",
            )
            db.add_all([appliance, server])
            servers.append(server)
            if n == 5:
                await db.flush()
                self.appliance_id = appliance.id
        await db.flush()
        self.gone, self.partner = servers[0].id, servers[1].id
        self.name, self.group_id, self.scope_id = servers[0].name, group.id, scope.id
        self.group = group.name
        self.agents = {
            server.id: dhcp_agents.mint_agent_token(
                server_id=str(server.id), agent_id=str(server.agent_id), fingerprint="fp"
            )[0]
            for server in servers
        }
        self.agent_id = servers[0].agent_id
        self.lease_id = await self.add_lease(db, self.gone)
        address = IPAddress(
            subnet_id=subnet.id,
            address=_IP,
            status="dhcp",
            auto_from_lease=True,
            mac_address="aa:bb:cc:69:77:01",
        )
        db.add(address)
        await db.flush()
        assert await ddns.apply_ddns_for_lease(
            db, subnet=subnet, ipam_row=address, client_hostname="client"
        )
        db.add(DHCPLogEntry(server_id=self.gone, ts=datetime.now(UTC), raw="x"))
        _, token = await _make_superadmin(db, password=_PASSWORD)
        await db.commit()
        self.admin = {"Authorization": f"Bearer {token}"}
        return self

    async def add_lease(self, db: AsyncSession, server_id: uuid.UUID, ip: str = _IP) -> uuid.UUID:
        lease = DHCPLease(
            server_id=server_id,
            scope_id=self.scope_id,
            ip_address=ip,
            mac_address="aa:bb:cc:69:77:01",
            state="active",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        db.add(lease)
        await db.flush()
        return lease.id

    def delete(self, page: str = "dhcp") -> Request:
        if page == "dhcp":
            url = f"/api/v1/dhcp/servers/{self.gone}"
            return lambda: self.api.delete(url, headers=self.admin)
        url = f"/api/v1/appliance/appliances/{self.appliance_id}"
        return lambda: self.api.request(
            "DELETE", url, headers=self.admin, json={"password": _PASSWORD}
        )

    def _agent(self, server_id: uuid.UUID) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.agents[server_id]}"}

    async def poll(self, server_id: uuid.UUID, etag: str = "") -> Response:
        headers = {**self._agent(server_id), **({"If-None-Match": etag} if etag else {})}
        return await self.api.get("/api/v1/dhcp/agents/config", headers=headers)

    async def heartbeat(self, server_id: uuid.UUID) -> Response:
        return await self.api.post(
            "/api/v1/dhcp/agents/heartbeat", headers=self._agent(server_id), json={"status": "ok"}
        )

    async def register(self, monkeypatch: pytest.MonkeyPatch) -> uuid.UUID:
        """What the agent of ``gone`` does when it is answered 404."""
        monkeypatch.setenv("DHCP_AGENT_KEY", "psk")
        answer = await self.api.post(
            "/api/v1/dhcp/agents/register",
            headers={"X-DHCP-Agent-Key": "psk"},
            json={
                "hostname": self.name,
                "agent_id": str(self.agent_id),
                "fingerprint": "fp",
            },
        )
        assert answer.status_code == 200, answer.text
        assert answer.json()["pending_approval"] is False
        new = uuid.UUID(answer.json()["server_id"])
        self.agents[new] = answer.json()["agent_token"]
        return new

    async def listed(self) -> dict[uuid.UUID, dict[str, Any]]:
        answer = await self.api.get("/api/v1/dhcp/servers", headers=self.admin)
        assert answer.status_code == 200, answer.text
        return {uuid.UUID(server["id"]): server for server in answer.json()}

    async def logged(self) -> list[str]:
        """The servers that the lines of the activity log name for a reader."""
        answer = await self.api.post("/api/v1/logs/dhcp-activity", headers=self.admin, json={})
        assert answer.status_code == 200, answer.text
        return [line["server_name"] for line in answer.json()["events"]]

    async def row(self, server_id: uuid.UUID) -> DHCPServer | None:
        async with _TestSessionLocal() as db:
            return await db.get(DHCPServer, server_id)

    async def leases(self, server_id: uuid.UUID) -> int:
        async with _TestSessionLocal() as db:
            count = select(func.count()).where(DHCPLease.server_id == server_id)
            return int(await db.scalar(count) or 0)

    async def client(self) -> tuple[bool, bool]:
        """Is the address of the lease in IPAM, and is its name in DNS?"""
        async with _TestSessionLocal() as db:
            address = await db.scalar(select(IPAddress.id).where(IPAddress.address == _IP))
            name = await db.scalar(
                select(DNSRecord.id).where(
                    DNSRecord.zone_id == self.zone_id, DNSRecord.value == _IP
                )
            )
            return address is not None, name is not None

    async def since(self, age: timedelta) -> None:
        async with _TestSessionLocal() as db:
            await db.execute(
                update(DHCPServer)
                .where(DHCPServer.id == self.gone)
                .values(removing_at=datetime.now(UTC) - age)
            )
            await db.commit()


@pytest_asyncio.fixture
async def estate(
    api: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> Estate:
    monkeypatch.setattr(dhcp_agents, "LONGPOLL_TIMEOUT_SECONDS", 0)
    return await Estate(api).create(db_session)


@pytest.fixture(autouse=True)
def started(monkeypatch: pytest.MonkeyPatch) -> list[tuple[uuid.UUID, bool]]:
    """The removals that were started, each with whether a worker could read the
    server's mark at that moment."""
    calls: list[tuple[uuid.UUID, bool]] = []

    async def marked(server_id: uuid.UUID) -> bool:
        async with _TestSessionLocal() as worker:
            server = await worker.get(DHCPServer, server_id)
            return server is not None and server.removing_at is not None

    def delay(server_id: str) -> None:  # called in a thread, by ``dispatch``
        calls.append((uuid.UUID(server_id), asyncio.run(marked(uuid.UUID(server_id)))))

    monkeypatch.setattr(dhcp_server_removal.remove_dhcp_server, "delay", delay)
    return calls


@asynccontextmanager
async def _in_use(estate: Estate) -> AsyncGenerator[None, None]:
    """Another transaction has every row that the removal writes."""
    async with _TestSessionLocal() as other:
        for rows in (
            select(DHCPLogEntry.id).where(DHCPLogEntry.server_id == estate.gone),
            select(DHCPLease.id).where(DHCPLease.server_id == estate.gone),
            select(IPAddress.id).where(IPAddress.address == _IP),
            select(DNSZone.id).where(DNSZone.id == estate.zone_id),
        ):
            assert len(list(await other.scalars(rows.with_for_update()))) == 1
        yield
        await other.rollback()


@pytest.mark.asyncio
@pytest.mark.parametrize("page", ["dhcp", "fleet"])
async def test_a_dhcp_server_is_deleted_while_what_it_wrote_is_in_use(
    estate: Estate, started: list[tuple[uuid.UUID, bool]], db_session: AsyncSession, page: str
) -> None:
    """The request marks the server; the worker does the rest. The line of the
    activity log stays, under the server's name."""
    async with _in_use(estate):
        answer = await asyncio.wait_for(estate.delete(page)(), _STEP)
        assert answer.status_code == (202 if page == "dhcp" else 200), answer.text
        assert started == [(estate.gone, True)], "once, and after the commit"
        assert await estate.leases(estate.gone) == 1
        listed = await estate.listed()
        assert {sid: (s["name"], s["removing"]) for sid, s in listed.items()} == {
            estate.gone: (estate.name, True),
            estate.partner: (listed[estate.partner]["name"], False),
        }
        assert listed[estate.gone]["removing_group_id"] == str(estate.group_id)
        assert await estate.logged() == [estate.name]
        if page == "dhcp":
            assert answer.json() == listed[estate.gone]
    audit = await db_session.scalar(
        select(AuditLog).where(AuditLog.action.in_(["delete", "appliance.soft_deleted"]))
    )
    assert audit is not None and audit.resource_display == estate.name
    if page == "dhcp":
        assert audit.old_value == {"server_group": estate.group}
    else:
        assert audit.new_value["cascaded_dhcp_servers"] == [estate.name]
        assert audit.new_value["cascaded_dhcp_server_groups"] == [estate.group]

    await finish_removals(db_session)
    assert await estate.row(estate.gone) is None
    assert await estate.row(estate.partner) is not None
    assert await estate.leases(estate.gone) == 0
    assert await estate.client() == (False, False)
    lines = await db_session.execute(select(DHCPLogEntry.server_id, DHCPLogEntry.server_name))
    assert lines.tuples().all() == [(None, estate.name)]
    assert await estate.logged() == [estate.name]


@pytest.mark.asyncio
@pytest.mark.parametrize("page", ["dhcp", "fleet"])
async def test_the_partner_serves_alone_from_the_answer_on(estate: Estate, page: str) -> None:
    """The pair ends with the request, however long the worker takes: a partner
    that still had the other one in its config would wait for it."""
    before = await estate.poll(estate.partner)
    assert len(before.json()["bundle"]["failover"]["peers"]) == 2
    assert (await estate.delete(page)()).status_code in (200, 202)
    after = await estate.poll(estate.partner, before.headers["etag"])
    assert after.status_code == 200, "a new config, the pair is over"
    assert after.json()["bundle"]["failover"] is None
    assert after.json()["bundle"]["scopes"] == before.json()["bundle"]["scopes"] != []


@pytest.mark.asyncio
async def test_a_partner_that_was_away_comes_back_to_serve_alone(
    estate: Estate, db_session: AsyncSession
) -> None:
    """Nobody can tell it that the other one is gone while it cannot be reached. It
    learns it from the first config that it asks for, when the removal is over."""
    etag = (await estate.poll(estate.partner)).headers["etag"]
    long_ago = datetime.now(UTC) - timedelta(hours=1)
    away = update(DHCPServer).where(DHCPServer.id == estate.partner)
    await db_session.execute(away.values(status="unreachable", agent_last_seen=long_ago))
    await db_session.commit()
    assert (await estate.delete()()).status_code == 202
    await finish_removals(db_session)
    back = await estate.poll(estate.partner, etag)
    assert back.status_code == 200
    assert back.json()["bundle"]["failover"] is None
    assert back.json()["bundle"]["scopes"] != []


@pytest.mark.asyncio
@pytest.mark.parametrize("page", ["dhcp", "fleet"])
async def test_a_server_whose_agent_still_runs_is_back_at_once(
    estate: Estate, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, page: str
) -> None:
    """As it was when the request deleted the row. Its agent is answered 404,
    registers under its old name and is a new server, in the pair again, while the
    worker is still busy with the old one. A client that it serves keeps its
    address in IPAM and its name in DNS. An appliance that is authorized again is
    such a server as well."""
    assert (await estate.delete(page)()).status_code in (200, 202)
    assert (await estate.poll(estate.gone)).status_code == 404
    assert (await estate.heartbeat(estate.gone)).status_code == 404
    if page == "fleet":
        url = f"/api/v1/appliance/appliances/{estate.appliance_id}/reauthorize"
        answer = await estate.api.post(
            url, headers=estate.admin, json={"stepup_password": _PASSWORD}
        )
        assert answer.status_code == 200, answer.text

    new = await estate.register(monkeypatch)
    assert new != estate.gone
    for server_id in (new, estate.partner):
        bundle = (await estate.poll(server_id)).json()["bundle"]
        assert len(bundle["failover"]["peers"]) == 2
    listed = await estate.listed()
    assert {sid: s["removing"] for sid, s in listed.items() if s["name"] == estate.name} == {
        estate.gone: True,
        new: False,
    }

    await finish_removals(db_session)
    assert await estate.row(estate.gone) is None
    assert await estate.leases(estate.gone) == 0
    assert await estate.client() == (True, True)
    assert (await estate.heartbeat(new)).status_code == 200


@pytest.mark.asyncio
async def test_a_poll_that_waits_ends_when_its_server_is_deleted(
    estate: Estate, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With a 404. The config of a server without a group has no scopes: an agent
    that got it would take every scope out of its Kea before it registers again."""
    etag = (await estate.poll(estate.gone)).headers["etag"]
    monkeypatch.setattr(dhcp_agents, "LONGPOLL_TIMEOUT_SECONDS", 2 * _STEP)
    waiting = asyncio.ensure_future(estate.poll(estate.gone, etag))
    await asyncio.sleep(0.5)
    assert not waiting.done()
    assert (await estate.delete()()).status_code == 202
    assert (await asyncio.wait_for(waiting, _STEP)).status_code == 404


@pytest.mark.asyncio
async def test_the_leases_are_taken_out_in_batches(
    estate: Estate, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every one of them, and each batch is committed: whoever needs a lease or its
    address waits for one batch, not for the whole server."""
    monkeypatch.setattr(lease_cleanup, "SERVER_DELETE_BATCH", 1)
    ids = [estate.lease_id]
    ids += [await estate.add_lease(db_session, estate.gone, f"10.31.1.{n}") for n in (41, 42)]
    await db_session.commit()
    assert (await estate.delete()()).status_code == 202
    async with _TestSessionLocal() as other:
        last = select(DHCPLease.id).where(DHCPLease.id == max(ids)).with_for_update()
        await other.execute(last)
        run = asyncio.ensure_future(dhcp_server_removal._run(estate.gone))
        await _until_waiting(1, [run])  # type: ignore[list-item]
        assert await estate.leases(estate.gone) == 1
        await other.rollback()
    result = await asyncio.wait_for(run, _STEP)
    assert (result["status"], result["rows"]["dhcp_lease"]) == ("removed", 3)


@pytest.mark.asyncio
async def test_the_removal_leaves_the_audit_log_alone(estate: Estate) -> None:
    """Every sign-in and every change needs its lock, and a removal can take an hour."""
    assert (await estate.delete()()).status_code == 202
    async with _TestSessionLocal() as audited:
        await lock_audit_chain(audited)
        result = await asyncio.wait_for(dhcp_server_removal._run(estate.gone), _STEP)
        await audited.rollback()
    assert (result["status"], result["rows"]["dhcp_lease"]) == ("removed", 1)
    assert await estate.client() == (False, False)


@pytest.mark.asyncio
async def test_a_lease_reported_just_before_the_delete_goes_too(
    estate: Estate, db_session: AsyncSession
) -> None:
    """The report was let in before the server was marked, and it is committed when
    the worker has no lease left. The cascade would take the lease, and leave its
    address and its name behind."""
    await db_session.execute(delete(DHCPLease))
    await db_session.commit()
    async with _TestSessionLocal() as report:
        await estate.add_lease(report, estate.gone)
        assert (await asyncio.wait_for(estate.delete()(), _STEP)).status_code == 202
        run = asyncio.ensure_future(dhcp_server_removal._run(estate.gone))
        await _until_waiting(1, [run])  # type: ignore[list-item]
        await report.commit()
    result = await asyncio.wait_for(run, _STEP)
    assert (result["status"], result["rows"]["dhcp_lease"]) == ("removed", 1)
    assert await estate.client() == (False, False)


@pytest.mark.asyncio
@pytest.mark.parametrize("page", ["dhcp", "fleet"])
async def test_a_removal_that_could_not_be_started_is_started_later(
    estate: Estate, monkeypatch: pytest.MonkeyPatch, page: str
) -> None:
    """The mark is committed when the broker turns out to be away, so the server is
    gone either way. The sweep that runs every minute starts what should be over by
    now, leaves a removal alone that has just begun, and checks only the servers
    that are left."""
    asked: list[str] = []
    checked: list[str] = []

    def away(server_id: str) -> None:
        asked.append(server_id)
        raise ConnectionError("no broker")

    monkeypatch.setattr(dhcp_server_removal.remove_dhcp_server, "delay", away)
    monkeypatch.setattr(dhcp_health.check_dhcp_server_health, "delay", checked.append)
    assert (await estate.delete(page)()).status_code in (200, 202)
    assert asked == [str(estate.gone)]

    asked.clear()
    monkeypatch.setattr(dhcp_server_removal.remove_dhcp_server, "delay", asked.append)
    await dhcp_health._enqueue_all()
    assert asked == []
    await estate.since(timedelta(minutes=6))
    await dhcp_health._enqueue_all()
    assert asked == [str(estate.gone)]
    assert checked == [str(estate.partner)] * 2


@pytest.mark.asyncio
async def test_a_server_is_removed_by_one_run_at_a_time(estate: Estate) -> None:
    """The sweep starts a long removal again, and so does a second delete."""
    assert (await estate.delete()()).status_code == 202
    async with _in_use(estate):
        first = asyncio.ensure_future(dhcp_server_removal._run(estate.gone))
        await _until_waiting(1, [first])  # type: ignore[list-item]
        second = await asyncio.wait_for(dhcp_server_removal._run(estate.gone), _STEP)
        assert second == {"status": "running"}
    assert (await asyncio.wait_for(first, _STEP))["status"] == "removed"
    assert (await dhcp_server_removal._run(estate.gone))["status"] == "gone"
    assert (await dhcp_server_removal._run(estate.partner))["status"] == "not_removing"


@pytest.mark.asyncio
async def test_a_server_that_is_being_removed_takes_no_change(
    estate: Estate, started: list[tuple[uuid.UUID, bool]], db_session: AsyncSession
) -> None:
    """An edit could put it back into a group. A second delete is not refused: it
    starts the same removal again."""
    url = f"/api/v1/dhcp/servers/{estate.gone}"
    assert (await estate.delete()()).status_code == 202
    row = await estate.row(estate.gone)
    assert row is not None
    for method, path, body in (
        ("PUT", "", {"server_group_id": str(estate.group_id)}),
        ("PUT", "", {"name": "other"}),
        ("POST", "/sync", None),
        ("POST", "/sync-leases", None),
        ("POST", "/approve", None),
        ("POST", "/pause", {}),
        ("POST", "/resume", None),
    ):
        answer = await estate.api.request(method, url + path, headers=estate.admin, json=body)
        assert answer.status_code == 409, (path, answer.text)
        assert answer.json()["detail"] == f"DHCP server {estate.name} is being removed"
    assert (await estate.delete()()).status_code == 202
    after = await estate.row(estate.gone)
    assert after is not None
    assert (after.removing_at, after.removing_name, after.server_group_id) == (
        row.removing_at,
        estate.name,
        None,
    )
    assert started == [(estate.gone, True)] * 2
    deletes = select(func.count()).select_from(AuditLog).where(AuditLog.action == "delete")
    assert await db_session.scalar(deletes) == 1

    await finish_removals(db_session)
    assert (await estate.delete()()).status_code == 404


@pytest.mark.asyncio
async def test_a_move_that_waits_for_the_delete_does_not_undo_it(
    estate: Estate, db_session: AsyncSession
) -> None:
    """The move had read the server before it was marked. Written after the mark, it
    would put the row of a server that is gone into a group, as the partner of the
    servers there."""
    other = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(other)
    await db_session.commit()
    url = f"/api/v1/dhcp/servers/{estate.gone}"
    async with _TestSessionLocal() as audited:
        await lock_audit_chain(audited)
        tasks = [asyncio.ensure_future(estate.delete()())]  # type: ignore[arg-type]
        await _until_waiting(1, tasks)
        move = estate.api.put(url, headers=estate.admin, json={"server_group_id": str(other.id)})
        tasks.append(asyncio.ensure_future(move))
        await _until_waiting(2, tasks)
        await audited.rollback()
    answers = await asyncio.wait_for(asyncio.gather(*tasks), _STEP)
    assert [answer.status_code for answer in answers] == [202, 409]
    row = await estate.row(estate.gone)
    assert row is not None and row.server_group_id is None


@pytest.mark.asyncio
@pytest.mark.parametrize("page", ["dhcp", "fleet"])
async def test_a_delete_that_waits_for_a_move_takes_the_server_out_of_its_new_group(
    estate: Estate, db_session: AsyncSession, page: str
) -> None:
    """The delete had read the server before it was moved. The servers to be woken
    are those of the group it is in by then, and the page lists it there."""
    other = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(other)
    await db_session.commit()
    async with _TestSessionLocal() as move:
        await lock_audit_chain(move)
        moved = update(DHCPServer).where(DHCPServer.id == estate.gone)
        await move.execute(moved.values(server_group_id=other.id))
        task: asyncio.Future[Response] = asyncio.ensure_future(estate.delete(page)())
        await _until_waiting(1, [task])
        await move.commit()
    assert (await asyncio.wait_for(task, _STEP)).is_success
    row = await estate.row(estate.gone)
    assert row is not None
    assert (row.server_group_id, row.removing_group_id) == (None, other.id)


@pytest.mark.asyncio
async def test_a_server_that_is_being_removed_raises_no_alert(
    estate: Estate, db_session: AsyncSession
) -> None:
    """Whatever its last state was. A removal that fails every time is not kept
    quiet for good."""
    await db_session.execute(update(DHCPServer).values(status="unreachable"))
    await db_session.commit()
    rule = AlertRule(name="r", rule_type="server_unreachable", server_type="dhcp", severity="info")
    partner = (await estate.listed())[estate.partner]["name"]
    down = (f"dhcp:{estate.partner}", f"DHCP {partner}", f"DHCP server {partner} is unreachable")
    assert (await estate.delete()()).status_code == 202
    for age, stuck in ((timedelta(hours=5), []), (timedelta(hours=7), [estate.gone])):
        await estate.since(age)
        found = set(await _matching_server_subjects(db_session, rule))
        assert found == {down} | {
            (
                f"dhcp:{sid}",
                f"DHCP {estate.name}",
                f"DHCP server {estate.name} is still being removed",
            )
            for sid in stuck
        }


@pytest.mark.asyncio
async def test_no_bundle_is_rendered_for_a_server_that_is_being_removed(
    estate: Estate, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No agent asks for it. The partner's bundle is rendered as ever."""
    asked: list[str] = []

    def enqueue(server_id: str) -> bool:
        asked.append(server_id)
        return True

    monkeypatch.setattr(dhcp_agent_bundles, "enqueue_render", enqueue)
    assert (await estate.delete()()).status_code == 202
    assert await dhcp_agent_bundles._render_once(estate.gone) == {"status": "gone"}
    await dhcp_agent_bundles._sweep()
    assert asked == [str(estate.partner)]


@pytest.mark.asyncio
async def test_no_lease_is_pulled_from_a_server_that_is_being_removed(
    estate: Estate, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The worker takes its leases out. The pull would put them back."""
    asked: list[uuid.UUID] = []

    async def read(
        server: DHCPServer, snapshot_at: datetime, *_: Any, **__: Any
    ) -> pull_leases.WireRead:
        asked.append(server.id)
        return pull_leases.WireRead(snapshot_at=snapshot_at, read_driver=server.driver)

    async def pull(*_: Any, **__: Any) -> pull_leases.PullLeasesResult:
        return pull_leases.PullLeasesResult()

    monkeypatch.setattr(pull_leases, "read_wire", read)
    monkeypatch.setattr(pull_leases, "pull_leases_from_server", pull)
    gone, stays = [await _windows_server(db_session) for _ in range(2)]
    url = f"/api/v1/dhcp/servers/{gone}"
    assert (await estate.api.delete(url, headers=estate.admin)).status_code == 202
    assert (await dhcp_pull_leases._run_pull())["status"] == "ran"
    assert asked == [stays]


@pytest.mark.asyncio
async def test_a_marked_row_has_nothing_left_of_a_server(
    estate: Estate, db_session: AsyncSession
) -> None:
    """Whatever looks for a server looks by its group, its name or its agent. So
    none of those places needs to know that a server can be on its way out."""
    await db_session.execute(
        update(DHCPServer)
        .where(DHCPServer.id == estate.gone)
        .values(
            credentials_encrypted=b"x",
            config_apply_status="reverted",
            daemon_status="degraded",
            spool_status={"streams": {}},
            duplicate_agent_last_at=datetime.now(UTC),
        )
    )
    await db_session.commit()
    assert (await estate.delete()()).status_code == 202
    row = await estate.row(estate.gone)
    assert row is not None
    assert row.name == f"{estate.name} (removing {str(estate.gone)[:8]})"
    assert (row.removing_name, row.removing_group_id) == (estate.name, estate.group_id)
    left = {
        name: getattr(row, name)
        for name in (
            "server_group_id",
            "agent_id",
            "appliance_id",
            "credentials_encrypted",
            "config_apply_status",
            "daemon_status",
            "duplicate_agent_last_at",
        )
    }
    assert set(left.values()) == {None}, left
    # What a replica of the release before looks at in a rolling upgrade. NULL is no
    # check at all for it: the agent would get the config of a server without a
    # group, which has no scopes.
    assert (row.agent_token_hash, row.agent_instance) == ("removed", "removed")
    async with _TestSessionLocal() as db:
        spool = select(DHCPServer.id).where(DHCPServer.spool_status.is_(None))
        assert estate.gone in set(await db.scalars(spool)), "SQL NULL, which the alert reads"
