"""A group of DNS servers that is backed up and restored, for the tests of #7319.

The archive is a real ``pg_dump`` of the test's database, replayed over it by
``apply_backup_restore`` with the real ``pg_restore`` / ``psql``. ``Agent`` does what
an agent does with the answers of the real routes, so a test reads what the server
serves, not what was sent to it.
"""

from __future__ import annotations

import asyncio
import hashlib
import shutil
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dns import agents as agents_api
from app.config import settings
from app.core.crypto import encrypt_str
from app.models.audit import AuditLog
from app.models.dns import DNSServer, DNSServerGroup, DNSZone
from app.services.backup import restore
from app.services.backup.migrations import MigrationOutcome
from app.services.backup.rewrap import RewrapOutcome
from app.services.dns.agent_token import mint_agent_token
from app.services.dns.server_resync import resync_stamp
from tests.test_dns_server_reenable_resync import _headers
from tests.test_restore_clears_newer_schema import _URL, _pg_dump

needs_postgres_tools = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("pg_dump", "pg_restore", "psql")),
    reason="needs the PostgreSQL client tools",
)

TEST_DB = _URL.rsplit("/", 1)[1]
_ALEMBIC_VERSION = (
    "CREATE TABLE IF NOT EXISTS alembic_version (version_num varchar(32) PRIMARY KEY)"
)
SERIAL_SPACE = 2**32


def later(serial: int, other: int) -> bool:
    """Whether a secondary that holds ``other`` follows ``serial`` (RFC 1982)."""
    return 0 < (serial - other) % SERIAL_SPACE < 2**31


def _beside(key: tuple[str, str], others: Iterable[tuple[str, str]]) -> bool:
    """Whether ``others`` has a record that this one cannot stand beside. An alias stands
    alone, and PowerDNS refuses what is put beside one."""
    return any(n == key[0] and t != key[1] and "CNAME" in (t, key[1]) for n, t in others)


def _fingerprint(agent_id: uuid.UUID | None) -> str:
    """What an agent makes of the id in its state volume, and registers with."""
    return hashlib.sha256(str(agent_id).encode()).hexdigest()


class Agent:
    """What an agent does with what the control plane answers it: write every zone when
    the structural tag moves and when it starts, else only apply the ops, then report its
    serials."""

    def __init__(self, client: AsyncClient, server: DNSServer) -> None:
        token, _exp = mint_agent_token(str(server.id), str(server.agent_id), "fp")
        self.client = client
        self.server_id, self.agent_id = server.id, server.agent_id
        self.driver = server.driver
        self.headers = {"Authorization": f"Bearer {token}"}
        self.etag: str | None = None
        self.tag: str | None = None
        self.full_writes = 0
        self.serials: dict[str, int] = {}
        self.zones: dict[str, dict[tuple[str, str], set[str]]] = {}
        # The bundle it was sent last, and each zone as it was written last: the ops
        # since then are in what it serves, not in these.
        self.bundle: dict[str, Any] = {}
        self.files: dict[str, tuple[int, dict[tuple[str, str], set[str]]]] = {}
        # BIND9's list of the names it was sent, of each zone that clients write to.
        self.owned: dict[str, set[tuple[str, str]]] = {}
        # A PowerDNS agent from before this release: in a zone that clients write to it
        # leaves out a record that PowerDNS refuses beside the one it holds.
        self.is_older = False
        self.registered: int | None = None

    async def register(self, group: str, name: str) -> None:
        """When it starts for the first time, or its token is refused. It is a new server,
        or takes over the one of that name. There is a restore between two of these, and on
        an install that takes more than the second that a new server's number counts in."""
        while resync_stamp() == self.registered:
            await asyncio.sleep(0.05)
        resp = await self.client.post(
            "/api/v1/dns/agents/register",
            json={
                "hostname": name,
                "driver": self.driver,
                "group_name": group,
                "agent_id": str(self.agent_id),
                "fingerprint": _fingerprint(self.agent_id),
            },
            headers={"X-DNS-Agent-Key": "psk"},
        )
        assert resp.status_code == 200, resp.text
        self.registered = resync_stamp()
        self.server_id = uuid.UUID(resp.json()["server_id"])
        self.headers = {"Authorization": f"Bearer {resp.json()['agent_token']}"}

    async def poll(self) -> dict[str, Any] | None:
        """One config poll. None when the answer is 304 (nothing changed)."""
        headers = dict(self.headers)
        if self.etag is not None:
            headers["If-None-Match"] = self.etag
        resp = await self.client.get("/api/v1/dns/agents/config", headers=headers)
        if resp.status_code == 304:
            return None
        assert resp.status_code == 200, resp.text
        self.etag = resp.headers["etag"]
        return dict(resp.json())

    async def restart(self) -> None:
        """It starts from the bundle it was sent last, before it asks for another."""
        self.tag, self.files = None, {}
        await self.apply({**self.bundle, "pending_record_ops": []})

    async def apply(self, body: dict[str, Any]) -> None:
        self.bundle = body
        if body["structural_etag"] != self.tag:
            self.tag = body["structural_etag"]
            self.full_writes += 1
            before, served, files, owned = self.zones, self.serials, self.files, self.owned
            self.zones, self.serials, self.files, self.owned = {}, {}, {}, {}
            for zone in body["zones"]:
                name, rrsets, serial = zone["name"], {}, zone["serial"]
                for rec in zone["records"]:
                    rrsets.setdefault((rec["name"], rec["type"]), set()).add(rec["value"])
                self.files[name] = (serial, dict(rrsets))
                if zone["dynamic_update_enabled"]:
                    self.owned[name] = set(rrsets)
                    rrsets = self._with_its_clients(before.get(name, {}), rrsets, owned.get(name))
                if self.driver == "bind9" and name in served:
                    # named loads a zone again only for another file than the last one,
                    # and never at an earlier serial than it serves.
                    if files.get(name) == self.files[name]:
                        rrsets, serial = before[name], served[name]
                    elif not later(serial, served[name]):
                        serial = served[name] + (rrsets != before[name])
                if self.driver == "powerdns" and name in served:
                    # It never numbers a zone lower than PowerDNS does.
                    if not later(serial, served[name]):
                        serial = served[name]
                self.zones[name], self.serials[name] = rrsets, serial
            await self.report()
        for op in body["pending_record_ops"]:
            await self._apply_op(op)
        if body["pending_record_ops"]:
            await self.report()

    def _with_its_clients(
        self,
        held: dict[tuple[str, str], set[str]],
        sent: dict[tuple[str, str], set[str]],
        owned: set[tuple[str, str]] | None,
    ) -> dict[tuple[str, str], set[str]]:
        """What a full write leaves in a zone that clients write to. PowerDNS's agent keeps
        every name it was not sent, BIND9's only one that it never was."""
        if self.driver == "technitium":
            return sent
        ours = owned if self.driver == "bind9" and owned is not None else set()
        kept = {k: v for k, v in held.items() if k not in ours}
        if self.is_older:
            return {**kept, **{k: v for k, v in sent.items() if not _beside(k, kept)}}
        return {**{k: v for k, v in kept.items() if not _beside(k, sent)}, **sent}

    async def clients_write(self, zone: str, **hosts: str | None) -> dict[str, Any]:
        """Its clients register an address each, or take their name away (None), and the
        next report of the zone says so."""
        for name, address in hosts.items():
            self.zones[zone].pop((name, "A"), None)
            if address:
                self.zones[zone][(name, "A")] = {address}
        self.serials[zone] += 1
        await self.report()
        return await self.read_back(zone)

    async def read_back(self, zone: str) -> dict[str, Any]:
        held = [(name, vs) for (name, rtype), vs in self.zones[zone].items() if rtype == "A"]
        return await self.ingest(zone, *((name, value) for name, vs in held for value in vs))

    async def ingest(
        self, zone: str, *records: tuple[str, str], view: str | None = None
    ) -> dict[str, Any]:
        """The report of the records its clients wrote themselves (name, address), read from
        that view's copy of the zone."""
        resp = await self.client.post(
            "/api/v1/dns/agents/ingested-records",
            json={
                "zone_name": zone,
                "view_name": view,
                "records": [
                    {"name": name, "record_type": "A", "value": value} for name, value in records
                ],
            },
            headers=self.headers,
        )
        assert resp.status_code == 200, resp.text
        return dict(resp.json())

    async def _apply_op(self, op: dict[str, Any]) -> None:
        rrsets, record = self.zones.setdefault(op["zone_name"], {}), op["record"]
        key = (record["name"], record["type"])
        members = {m["value"] for m in (record.get("rrset") or {}).get("members", [])}
        if not members and op["op"] != "delete":
            members = {record["value"]}
        held = rrsets.pop(key, set())
        if (action := record.get("rrset_action")) in ("add", "delete_value"):
            members = held | members if action == "add" else held - {record["value"]}
        if members:
            assert self.driver != "powerdns" or not _beside(key, rrsets), "it refuses that"
            rrsets[key] = members
        if (ours := self.owned.get(op["zone_name"])) is not None:
            (ours.add if members else ours.discard)(key)
        self.serials[op["zone_name"]] = op["target_serial"]
        resp = await self.client.post(
            f"/api/v1/dns/agents/ops/{op['op_id']}/ack", json={"result": "ok"}, headers=self.headers
        )
        assert resp.status_code == 200, resp.text

    async def report(self, serials: dict[str, int] | None = None) -> dict[str, int]:
        resp = await self.client.post(
            "/api/v1/dns/agents/zone-state",
            json={
                "zones": [
                    {"zone_name": name, "serial": serial}
                    for name, serial in (serials or self.serials).items()
                ]
            },
            headers=self.headers,
        )
        assert resp.status_code == 200, resp.text
        return dict(resp.json())

    async def sync(self) -> None:
        """Poll until there is nothing left to do."""
        for _ in range(5):
            body = await self.poll()
            if body is None:
                return
            await self.apply(body)
        raise AssertionError("the agent never settled")

    def a_records(self, zone: str) -> dict[str, str]:
        return {
            name: value
            for (name, rtype), values in self.zones.get(zone, {}).items()
            if rtype == "A"
            for value in values
        }


class Site:
    """A group with agent servers, driven through the REST surface and backed up."""

    def __init__(
        self, client: AsyncClient, db: AsyncSession, monkeypatch: pytest.MonkeyPatch, tmp: Path
    ) -> None:
        self.client, self.db, self.monkeypatch, self.tmp = client, db, monkeypatch, tmp
        self.headers: dict[str, str] = {}

    async def group(self, *drivers: str) -> tuple[uuid.UUID, list[Agent]]:
        if not self.headers:
            self.headers = await _headers(self.db)
        group = DNSServerGroup(
            name=f"g-{uuid.uuid4().hex[:6]}",
            tsig_key_name="spatium-test",
            tsig_key_secret_encrypted=encrypt_str("c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MDE="),
        )
        self.db.add(group)
        await self.db.flush()
        agents = []
        for i, driver in enumerate(drivers):
            agents.append(await self.server(group.id, driver, primary=i == 0))
        await self.db.commit()
        return group.id, agents

    async def server(self, group_id: uuid.UUID, driver: str, *, primary: bool = False) -> Agent:
        agent_id = uuid.uuid4()
        server = DNSServer(
            group_id=group_id,
            driver=driver,
            host=f"10.0.0.{uuid.uuid4().int % 250 + 1}",
            name=f"ns-{uuid.uuid4().hex[:6]}",
            is_primary=primary,
            is_enabled=True,
            status="active",
            agent_id=agent_id,
            agent_fingerprint=_fingerprint(agent_id),
            agent_reports_served_serials=True,
        )
        self.db.add(server)
        await self.db.flush()
        return Agent(self.client, server)

    def machine(self, driver: str) -> Agent:
        """A DNS server that SpatiumDDI has not heard of yet."""
        return Agent(self.client, DNSServer(id=uuid.uuid4(), agent_id=uuid.uuid4(), driver=driver))

    async def zone(self, group_id: uuid.UUID, name: str, **fields: Any) -> uuid.UUID:
        resp = await self.client.post(
            f"/api/v1/dns/groups/{group_id}/zones",
            json={"name": name, **fields},
            headers=self.headers,
        )
        assert resp.status_code == 201, resp.text
        return uuid.UUID(resp.json()["id"])

    async def dynamic_zone(self, group_id: uuid.UUID, name: str) -> uuid.UUID:
        """A zone its clients write to themselves (RFC 2136)."""
        zone_id = await self.zone(group_id, name)
        await self.execute(
            update(DNSZone).where(DNSZone.id == zone_id).values(dynamic_update_enabled=True)
        )
        return zone_id

    def _records(self, group_id: uuid.UUID, zone_id: uuid.UUID) -> str:
        return f"/api/v1/dns/groups/{group_id}/zones/{zone_id}/records"

    async def add(
        self, group_id: uuid.UUID, zone_id: uuid.UUID, name: str, value: str, rtype: str = "A"
    ) -> str:
        resp = await self.client.post(
            self._records(group_id, zone_id),
            json={"name": name, "record_type": rtype, "value": value},
            headers=self.headers,
        )
        assert resp.status_code == 201, resp.text
        return str(resp.json()["id"])

    async def change(self, group_id: uuid.UUID, zone_id: uuid.UUID, rec: str, value: str) -> None:
        resp = await self.client.put(
            f"{self._records(group_id, zone_id)}/{rec}", json={"value": value}, headers=self.headers
        )
        assert resp.status_code == 200, resp.text

    async def delete(self, group_id: uuid.UUID, zone_id: uuid.UUID, rec: str) -> None:
        resp = await self.client.delete(
            f"{self._records(group_id, zone_id)}/{rec}?permanent=true", headers=self.headers
        )
        assert resp.status_code in (200, 204), resp.text

    async def backup(self, fmt: str = "custom") -> bytes:
        # A restore of some sections always brings this one; ``create_all`` does not make it.
        await self.execute(text(_ALEMBIC_VERSION))
        dump = self.tmp / f"{uuid.uuid4().hex}.dump"
        await _pg_dump(TEST_DB, dump, fmt)
        return dump.read_bytes()

    async def restore(
        self,
        dump: bytes,
        *,
        fmt: str = "custom",
        sections: Iterable[str] = (),
        put_back: bool = False,
        upgrade: Any = None,
        ago: timedelta = timedelta(),
    ) -> restore.RestoreOutcome:
        """The restore an operator starts, over the database the api is using."""
        manifest = {"format_version": next(iter(restore.SUPPORTED_FORMAT_VERSIONS))}

        async def none(*_a: Any, **_k: Any) -> None:
            return None

        async def up_to_date(**_k: Any) -> MigrationOutcome:
            if upgrade is not None:
                await upgrade()
            return MigrationOutcome(
                state="up_to_date", source_head=None, local_head=None, migrations_applied=[]
            )

        async def rewrapped(**_k: Any) -> RewrapOutcome:
            return RewrapOutcome()

        patch = self.monkeypatch.setattr
        patch(restore, "extract_archive_members", lambda _b: (manifest, dump, fmt, b"enc"))
        patch(restore, "decrypt_secrets", lambda *_a, **_k: {})
        patch(restore, "schema_direction_error", lambda _v: None)
        patch(restore, "_write_pre_restore_safety_dump", none)
        patch(restore, "maybe_upgrade_after_restore", up_to_date)
        patch(restore, "rewrap_secrets", rewrapped)
        await self.db.close()
        outcome = await restore.apply_backup_restore(
            self.db,
            db_url=_URL,
            archive_bytes=b"zip",
            passphrase="hunter2hunter2",
            confirmation_phrase=restore.CONFIRM_PHRASE,
            sections=list(sections) or None,
            put_back=put_back,
        )
        if not put_back:
            await self.audit("success", ago)
        return outcome

    async def audit(self, result: str, ago: timedelta = timedelta()) -> None:
        """The route's row about a restore: done, or refused for a wrong password."""
        of = {"resource_type": "platform", "resource_id": "backup", "resource_display": "backup"}
        who = {"user_display_name": "admin", "timestamp": datetime.now(UTC) - ago}
        self.db.add(AuditLog(action="backup_restored", result=result, **who, **of))
        await self.db.commit()

    async def a_week_passes(self) -> None:
        """What the clients wrote and the servers said so far was a week ago."""
        for table, column in (
            ("dns_record", "created_at"),
            ("dns_ingest_snapshot", "reported_at"),
            ("dns_server", "last_seen_at"),
        ):
            week = f"UPDATE {table} SET {column} = {column} - interval '7 days'"
            await self.db.execute(text(week))
        await self.db.commit()

    async def server_id(self, group_id: uuid.UUID) -> uuid.UUID:
        found = await self.db.scalar(select(DNSServer.id).where(DNSServer.group_id == group_id))
        assert found is not None
        return found

    async def row(self, model: Any, row_id: uuid.UUID) -> Any:
        """The row as the database has it now."""
        row = await self.db.get(model, row_id, populate_existing=True)
        await self.db.commit()
        return row

    async def sync_pill(self, group_id: uuid.UUID, zone_id: uuid.UUID) -> dict[str, Any]:
        """What the zone's page says about its servers."""
        resp = await self.client.get(
            f"/api/v1/dns/groups/{group_id}/zones/{zone_id}/server-state", headers=self.headers
        )
        assert resp.status_code == 200, resp.text
        return dict(resp.json())

    async def last_serial(self, zone_id: uuid.UUID) -> int:
        """``last_serial`` as the database has it now, of a zone in the trash too."""
        query = select(DNSZone.last_serial).where(DNSZone.id == zone_id)
        serial = await self.db.scalar(query, execution_options={"include_deleted": True})
        await self.db.commit()
        assert serial is not None
        return int(serial)

    async def execute(self, statement: Any) -> None:
        await self.db.execute(statement)
        await self.db.commit()


def make_site(
    client: AsyncClient, db: AsyncSession, monkeypatch: pytest.MonkeyPatch, tmp: Path
) -> Site:
    monkeypatch.setattr(agents_api, "LONGPOLL_TIMEOUT_SECONDS", 0)
    monkeypatch.setenv("DNS_AGENT_KEY", "psk")
    # No worker runs here: the api renders a bundle that is missing or behind itself.
    monkeypatch.setattr(settings, "dns_agent_bundle_inline_fallback", True)
    monkeypatch.setattr(settings, "dns_agent_bundle_inline_fallback_after_seconds", 0)
    return Site(client, db, monkeypatch, tmp)


async def changed_since_the_backup(
    site: Site, *drivers: str, fmt: str = "custom"
) -> tuple[uuid.UUID, uuid.UUID, list[Agent], bytes]:
    """The issue's steps: three names, a backup, then one changed, one deleted, one added,
    all of it served."""
    group, agents = await site.group(*drivers)
    zone = await site.zone(group, "corp.example")
    stays = await site.add(group, zone, "www", "192.0.2.1")
    gone = await site.add(group, zone, "mail", "192.0.2.2")
    for agent in agents:
        await agent.sync()
    dump = await site.backup(fmt)
    await site.change(group, zone, stays, "192.0.2.99")
    await site.delete(group, zone, gone)
    await site.add(group, zone, "new", "192.0.2.3")
    for agent in agents:
        await agent.sync()
        assert agent.a_records("corp.example.") == {"www": "192.0.2.99", "new": "192.0.2.3"}
    return group, zone, agents, dump


# What the database, and so every server, has after a restore of that backup.
ARCHIVED = {"www": "192.0.2.1", "mail": "192.0.2.2"}
