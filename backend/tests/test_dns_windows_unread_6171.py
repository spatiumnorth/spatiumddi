"""Nothing SpatiumDDI has not read is destroyed on a Windows server, and what
is left out is named (#6171, #6164, #6160, #6161)."""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.core.security import create_access_token, hash_password
from app.drivers.dns import windows
from app.drivers.dns.base import RecordData
from app.drivers.dns.windows import PulledRecords, WindowsDNSDriver
from app.models.auth import User
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSZone
from app.services.dns_import import parse_windows_dns_server

_CREDS = {"username": "a", "password": "b"}


def _pulled(records: list[RecordData], unread: list[tuple[str, str]]) -> PulledRecords:
    out = PulledRecords()
    out.extend(records)
    out.unread.extend(unread)
    return out


# ── The driver ───────────────────────────────────────────────────────


def test_records_of_a_type_that_cannot_be_read_are_counted_not_dropped() -> None:
    records = windows._parse_records(
        json.dumps(
            [
                {"HostName": "a", "Type": "A", "Value": "10.0.0.1"},
                {"HostName": "w", "Type": "WINS", "Value": "x"},
                {"HostName": "@", "Type": "DNSKEY", "Value": "x"},
            ]
        )
    )
    assert [r.name for r in records] == ["a"]
    assert records.unread == [("w", "WINS")]


@pytest.mark.parametrize(
    ("zone_type", "manageable"),
    [("Primary", True), ("Secondary", False), ("Stub", False), ("Forwarder", False)],
)
def test_only_a_primary_zone_is_adoptable(zone_type: str, manageable: bool) -> None:
    (zone,) = windows._parse_zones(
        json.dumps(
            {"ZoneName": "z.test", "ZoneType": zone_type, "MasterServers": "192.0.2.1 192.0.2.3"}
        )
    )
    assert zone["manageable"] is manageable
    assert zone["masters"] == ["192.0.2.1", "192.0.2.3"]


def test_delete_leaves_a_zone_that_is_not_primary() -> None:
    script = windows._ps_apply_zone(DNSZone(name="z.test."), "delete")
    guard = script.index("$zone.ZoneType -ne 'Primary'")
    assert guard < script.index("Remove-DnsServerZone")
    assert any(marker in script for marker in windows._ZONE_NOOP_MARKERS[2:])


# ── #6171: a move refuses to destroy what only Windows holds ──────────


async def _token(db: AsyncSession) -> str:
    user = User(
        username=f"root{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.com",
        display_name="root",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return create_access_token(str(user.id))


async def _group(db: AsyncSession) -> DNSServerGroup:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add(group)
    await db.flush()
    return group


async def _windows_server(db: AsyncSession, group: DNSServerGroup) -> DNSServer:
    server = DNSServer(
        group_id=group.id,
        name="dc1",
        driver="windows_dns",
        host="dc1",
        port=53,
        roles=["authoritative"],
        status="active",
        credentials_encrypted=encrypt_dict(_CREDS),
    )
    db.add(server)
    await db.flush()
    return server


@pytest.fixture
def zone_ops(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    ops: list[str] = []

    async def apply_zone_change(self: Any, server: Any, zone: Any, op: str) -> bool:
        ops.append(op)
        return True

    monkeypatch.setattr(WindowsDNSDriver, "apply_zone_change", apply_zone_change)
    return ops


def _serve(monkeypatch: pytest.MonkeyPatch, result: PulledRecords) -> None:
    async def pull_zone_records(self: Any, server: Any, zone_name: str) -> PulledRecords:
        return result

    monkeypatch.setattr(WindowsDNSDriver, "pull_zone_records", pull_zone_records)


async def _move(client: AsyncClient, db: AsyncSession) -> Any:
    token = await _token(db)
    src, dst = await _group(db), await _group(db)
    await _windows_server(db, src)
    zone = DNSZone(group_id=src.id, name="example.com.", zone_type="primary")
    db.add(zone)
    await db.flush()
    db.add(DNSRecord(zone_id=zone.id, name="a", record_type="A", value="10.0.0.1", fqdn="a"))
    await db.commit()
    return await client.post(
        f"/api/v1/dns/groups/{src.id}/zones/{zone.id}/move/commit",
        json={
            "target_group_id": str(dst.id),
            "confirmation_zone_name": zone.name,
            "acknowledgements": [],
        },
        headers={"Authorization": f"Bearer {token}"},
    )


_HELD = RecordData(name="a", record_type="A", value="10.0.0.1")


@pytest.mark.parametrize(
    ("records", "unread", "named"),
    [
        ([_HELD], [("geo", "LOC")], "geo LOC"),
        ([_HELD, RecordData(name="b", record_type="A", value="10.0.0.2")], [], "b A"),
    ],
)
async def test_move_is_refused_while_windows_holds_records_we_do_not(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    zone_ops: list[str],
    records: list[RecordData],
    unread: list[tuple[str, str]],
    named: str,
) -> None:
    _serve(monkeypatch, _pulled(records, unread))
    resp = await _move(client, db_session)
    assert resp.status_code == 422, resp.text
    assert named in resp.json()["detail"]
    assert zone_ops == []


async def test_move_goes_ahead_when_everything_on_windows_is_held(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    zone_ops: list[str],
) -> None:
    _serve(monkeypatch, _pulled([_HELD], []))
    resp = await _move(client, db_session)
    assert resp.status_code == 200, resp.text
    assert "delete" in zone_ops


# ── #6160 / #6161: import says what it leaves out ────────────────────


def _serve_zones(monkeypatch: pytest.MonkeyPatch, zones: list[dict[str, Any]]) -> None:
    async def pull_zones_from_server(self: Any, server: Any) -> list[dict[str, Any]]:
        return zones

    monkeypatch.setattr(WindowsDNSDriver, "pull_zones_from_server", pull_zones_from_server)


async def test_import_names_what_it_could_not_read(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = await _windows_server(db_session, await _group(db_session))
    _serve_zones(monkeypatch, [{"name": "example.com", "zone_type": "Primary"}])
    _serve(monkeypatch, _pulled([_HELD], [("geo", "LOC")]))
    preview = await parse_windows_dns_server(server)
    assert preview.zones[0].skipped_record_types == {"LOC": 1}
    assert any("geo LOC" in w for w in preview.warnings)


async def test_import_carries_a_conditional_forwarders_servers(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = await _windows_server(db_session, await _group(db_session))
    _serve_zones(
        monkeypatch,
        [
            {"name": "fwd.test", "zone_type": "Forwarder", "masters": ["192.0.2.1"]},
            {"name": "empty.test", "zone_type": "Forwarder", "masters": []},
        ],
    )
    preview = await parse_windows_dns_server(server)
    (zone,) = preview.zones
    assert (zone.name, zone.zone_type, zone.forwarders) == ("fwd.test.", "forward", ["192.0.2.1"])
    assert any("empty.test." in w for w in preview.warnings)


# ── #6164: sync neither adopts nor touches a replica zone ────────────


async def test_sync_does_not_import_a_replica_zone_as_primary(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, zone_ops: list[str]
) -> None:
    from app.api.v1.dns.router import _sync_single_server

    group = await _group(db_session)
    server = await _windows_server(db_session, group)
    # One zone an earlier version imported as primary, one not imported yet.
    db_session.add(DNSZone(group_id=group.id, name="old.test.", zone_type="primary"))
    token_user = User(
        username="sync-root",
        email="sync-root@example.com",
        display_name="root",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db_session.add(token_user)
    await db_session.commit()
    _serve_zones(
        monkeypatch,
        windows._parse_zones(
            json.dumps(
                [
                    {"ZoneName": "old.test", "ZoneType": "Stub"},
                    {"ZoneName": "new.test", "ZoneType": "Secondary"},
                ]
            )
        ),
    )

    async def pull_zone_records(self: Any, server: Any, zone_name: str) -> PulledRecords:
        raise AssertionError("a replica zone's records were read for sync")

    monkeypatch.setattr(WindowsDNSDriver, "pull_zone_records", pull_zone_records)

    result = await _sync_single_server(db_session, server, token_user)

    assert result.zones_imported == []
    assert result.zones_skipped_system == [
        "new.test (secondary zone on the server)",
        "old.test (stub zone on the server)",
    ]
    assert zone_ops == []


def test_a_refused_zone_read_fails_the_script() -> None:
    script = windows._ps_list_records("z.test")
    head = script.split("$out = @()", 1)[0]
    assert head.lstrip().startswith("try{")
    assert "{throw}" in head


# ── #6170: only primary zones are created on Windows ─────────────────


@pytest.mark.parametrize("zone_type", ["forward", "stub", "secondary"])
def test_a_zone_type_the_driver_cannot_create_is_refused(zone_type: str) -> None:
    with pytest.raises(ValueError, match="only creates primary zones"):
        windows._ps_apply_zone(DNSZone(name="z.test.", zone_type=zone_type), "create")
    # Deleting one is still possible to ask; the script leaves it on the server.
    assert windows._ps_apply_zone(DNSZone(name="z.test.", zone_type=zone_type), "delete")


def test_create_falls_back_to_a_file_zone_off_a_domain_controller() -> None:
    script = windows._ps_apply_zone(DNSZone(name="z.test.", zone_type="primary"), "create")
    domain = script.index("-ReplicationScope Domain")
    assert domain < script.index("WIN32 9901") < script.index("-ZoneFile 'z.test.dns'")


async def test_creating_a_forward_zone_on_a_windows_group_is_422(
    client: AsyncClient, db_session: AsyncSession, zone_ops: list[str]
) -> None:
    token = await _token(db_session)
    group = await _group(db_session)
    await _windows_server(db_session, group)
    await db_session.commit()
    resp = await client.post(
        f"/api/v1/dns/groups/{group.id}/zones",
        json={"name": "fwd.test", "zone_type": "forward", "forwarders": ["192.0.2.1"]},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 422, resp.text
    assert "only creates primary zones" in resp.json()["detail"]
    assert zone_ops == []


async def test_move_preview_says_a_windows_group_cannot_take_a_forward_zone(
    client: AsyncClient, db_session: AsyncSession, zone_ops: list[str]
) -> None:
    token = await _token(db_session)
    src, dst = await _group(db_session), await _group(db_session)
    await _windows_server(db_session, dst)
    zone = DNSZone(group_id=src.id, name="fwd.test.", zone_type="forward", forwarders=["192.0.2.1"])
    db_session.add(zone)
    await db_session.commit()
    resp = await client.post(
        f"/api/v1/dns/groups/{src.id}/zones/{zone.id}/move/preview",
        json={"target_group_id": str(dst.id)},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200, resp.text
    assert "only creates primary zones" in resp.json()["record_type_refusal"]
    assert zone_ops == []
