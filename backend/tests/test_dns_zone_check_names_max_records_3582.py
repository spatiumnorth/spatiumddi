"""Per-zone ``check-names`` and ``max-records-per-type``, and the ``selfsub`` /
``selfwild`` update-policy scopes (#3582).

BIND 9.20 refuses to load a zone holding more than ``max-records-per-type``
(default 100) records of one type at one name, and ``named-checkzone`` does not
apply the limit, so the record API is the only place the control plane can
stop it. ``selfsub`` / ``selfwild`` match on the signing identity alone: BIND
ignores the rule's name field and refuses one that is not the identity itself,
so the renderers write ``.`` (verified with named-checkconf 9.20.30).
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.core.security import create_access_token, hash_password
from app.drivers.dns import get_driver
from app.drivers.dns.base import UpdateAclEntry, ZoneData
from app.drivers.dns.bind9 import _render_update_clause
from app.models.auth import User
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSTSIGKey, DNSView, DNSZone
from app.services.dns.agent_config import build_config_bundle

# ── helpers ─────────────────────────────────────────────────────────────────


async def _admin(db: AsyncSession) -> dict[str, str]:
    u = User(
        username=f"sa-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@t.io",
        display_name="sa",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _group(db: AsyncSession, driver: str = "bind9") -> DNSServerGroup:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    db.add(DNSServer(group_id=group.id, name="ns1", driver=driver, host="10.0.0.53", port=53))
    await db.flush()
    return group


async def _zone(db: AsyncSession, group: DNSServerGroup, **kw: object) -> DNSZone:
    zone = DNSZone(
        group_id=group.id,
        name=f"z{uuid.uuid4().hex[:6]}.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
        ttl=3600,
        **kw,
    )
    db.add(zone)
    await db.flush()
    return zone


def _records_url(zone: DNSZone) -> str:
    return f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/records"


def _zone_url(zone: DNSZone) -> str:
    return f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}"


async def _count(db: AsyncSession, zone: DNSZone) -> int:
    return int(
        (
            await db.execute(
                select(func.count()).select_from(DNSRecord).where(DNSRecord.zone_id == zone.id)
            )
        ).scalar_one()
    )


def _fill(zone: DNSZone, n: int, name: str = "big", rtype: str = "A") -> list[DNSRecord]:
    return [
        DNSRecord(
            zone_id=zone.id,
            name=name,
            fqdn=f"{name}.{zone.name}",
            record_type=rtype,
            value=f"10.1.{i // 250}.{i % 250 + 1}" if rtype == "A" else f"t{i}",
            ttl=300,
        )
        for i in range(n)
    ]


# ── zone fields through the API ─────────────────────────────────────────────


async def test_zone_fields_roundtrip_and_clear(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    group = await _group(db_session)
    await db_session.commit()

    r = await client.post(
        f"/api/v1/dns/groups/{group.id}/zones",
        headers=headers,
        json={
            "name": "chk.example.",
            "zone_type": "primary",
            "primary_ns": "ns1.chk.example.",
            "admin_email": "admin.chk.example.",
            "check_names": "ignore",
            "max_records_per_type": 250,
        },
    )
    assert r.status_code == 201, r.text
    assert r.json()["check_names"] == "ignore"
    assert r.json()["max_records_per_type"] == 250
    zid = r.json()["id"]

    r = await client.put(
        f"/api/v1/dns/groups/{group.id}/zones/{zid}",
        headers=headers,
        json={"check_names": None, "max_records_per_type": None},
    )
    assert r.status_code == 200, r.text
    assert r.json()["check_names"] is None
    assert r.json()["max_records_per_type"] is None


@pytest.mark.parametrize(
    "body",
    [{"check_names": "maybe"}, {"max_records_per_type": -1}, {"max_records_per_type": 10**9}],
)
async def test_zone_fields_reject_bad_values(
    client: AsyncClient, db_session: AsyncSession, body: dict[str, object]
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session))
    await db_session.commit()
    r = await client.put(_zone_url(zone), headers=headers, json=body)
    assert r.status_code == 422, r.text


async def test_zone_fields_refused_on_a_group_with_a_non_bind9_server(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session, "powerdns"))
    await db_session.commit()
    for body in ({"check_names": "warn"}, {"max_records_per_type": 5}):
        r = await client.put(_zone_url(zone), headers=headers, json=body)
        assert r.status_code == 422, r.text
        assert "BIND9" in r.text


async def test_zone_fields_need_write_permission(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    viewer = User(
        username=f"v-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@t.io",
        display_name="v",
        hashed_password=hash_password("password123"),
    )
    viewer.groups = []
    db_session.add(viewer)
    await db_session.flush()
    zone = await _zone(db_session, await _group(db_session))
    await db_session.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(viewer.id))}"}
    r = await client.put(_zone_url(zone), headers=headers, json={"max_records_per_type": 5})
    assert r.status_code == 403, r.text


# ── max-records-per-type: the record write guard ────────────────────────────


async def test_create_refuses_the_record_past_bind_default_100(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session))
    db_session.add_all(_fill(zone, 100))
    await db_session.commit()

    body = {"name": "big", "record_type": "A", "value": "192.0.2.7"}
    r = await client.post(_records_url(zone), headers=headers, json=body)
    assert r.status_code == 422, r.text
    assert "101 A records" in r.text and "100" in r.text and "max_records_per_type" in r.text
    assert await _count(db_session, zone) == 100
    # Another type at the same name, and the same type at another name, are fine.
    r = await client.post(
        _records_url(zone), headers=headers, json={**body, "record_type": "TXT", "value": "hi"}
    )
    assert r.status_code == 201, r.text
    r = await client.post(_records_url(zone), headers=headers, json={**body, "name": "other"})
    assert r.status_code == 201, r.text


async def test_the_zone_value_replaces_the_default(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    group = await _group(db_session)
    small = await _zone(db_session, group, max_records_per_type=3)
    big = await _zone(db_session, group, max_records_per_type=200)
    unlimited = await _zone(db_session, group, max_records_per_type=0)
    db_session.add_all(_fill(small, 3) + _fill(big, 100) + _fill(unlimited, 100))
    await db_session.commit()

    body = {"name": "big", "record_type": "A", "value": "192.0.2.7"}
    r = await client.post(_records_url(small), headers=headers, json=body)
    assert r.status_code == 422, r.text
    assert "more than 3" in r.text and "this zone's max_records_per_type" in r.text
    assert (await client.post(_records_url(big), headers=headers, json=body)).status_code == 201
    assert (
        await client.post(_records_url(unlimited), headers=headers, json=body)
    ).status_code == 201


async def test_trashed_records_do_not_count(client: AsyncClient, db_session: AsyncSession) -> None:
    from datetime import UTC, datetime

    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session), max_records_per_type=2)
    rows = _fill(zone, 2)
    rows[0].deleted_at = datetime.now(UTC)
    db_session.add_all(rows)
    await db_session.commit()
    r = await client.post(
        _records_url(zone),
        headers=headers,
        json={"name": "big", "record_type": "A", "value": "192.0.2.7"},
    )
    assert r.status_code == 201, r.text


async def test_view_scoped_records_count_per_view(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    group = await _group(db_session)
    zone = await _zone(db_session, group, max_records_per_type=2)
    v1 = DNSView(group_id=group.id, name="v1", match_clients=["any"])
    v2 = DNSView(group_id=group.id, name="v2", match_clients=["any"])
    db_session.add_all([v1, v2])
    await db_session.flush()
    rows = _fill(zone, 2)
    for r_ in rows:
        r_.view_id = v1.id
    db_session.add_all(rows)
    await db_session.commit()

    body = {"name": "big", "record_type": "A", "value": "192.0.2.7"}
    # v2 holds none, so v2 has room; v1 is full.
    assert (
        await client.post(_records_url(zone), headers=headers, json={**body, "view_id": str(v2.id)})
    ).status_code == 201
    r = await client.post(_records_url(zone), headers=headers, json={**body, "view_id": str(v1.id)})
    assert r.status_code == 422, r.text
    # An unscoped record lands in every view, so full v1 refuses it too.
    r = await client.post(_records_url(zone), headers=headers, json=body)
    assert r.status_code == 422, r.text


async def test_bulk_create_counts_the_batch_with_what_is_stored(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session), max_records_per_type=3)
    db_session.add_all(_fill(zone, 2))
    await db_session.commit()

    def rec(i: int, name: str = "big") -> dict[str, object]:
        return {"name": name, "record_type": "A", "value": f"192.0.2.{i}"}

    url = _records_url(zone) + "/bulk-create"
    r = await client.post(url, headers=headers, json={"records": [rec(1), rec(2)]})
    assert r.status_code == 422, r.text
    assert "4 A records" in r.text
    assert await _count(db_session, zone) == 2
    r = await client.post(url, headers=headers, json={"records": [rec(1), rec(2, "other")]})
    assert r.status_code in (200, 201), r.text
    assert await _count(db_session, zone) == 4


async def test_renaming_a_record_onto_a_full_name_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session), max_records_per_type=2)
    mover = _fill(zone, 1, name="small")[0]
    db_session.add_all([*_fill(zone, 2), mover])
    await db_session.commit()

    url = f"{_records_url(zone)}/{mover.id}"
    r = await client.put(url, headers=headers, json={"name": "big"})
    assert r.status_code == 422, r.text
    # Editing a record in place never moves the count.
    r = await client.put(url, headers=headers, json={"ttl": 600})
    assert r.status_code == 200, r.text


# ── check-names per zone ────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("mode", "status"), [(None, 422), ("fail", 422), ("warn", 201), ("ignore", 201)]
)
async def test_record_api_follows_the_zones_check_names(
    client: AsyncClient, db_session: AsyncSession, mode: str | None, status: int
) -> None:
    headers = await _admin(db_session)
    zone = await _zone(db_session, await _group(db_session), check_names=mode)
    await db_session.commit()
    r = await client.post(
        _records_url(zone),
        headers=headers,
        json={"name": "bad_name", "record_type": "A", "value": "192.0.2.33"},
    )
    assert r.status_code == status, r.text


# ── the agent bundle ────────────────────────────────────────────────────────


async def test_bundle_ships_the_fields_only_when_set(db_session: AsyncSession) -> None:
    group = await _group(db_session)
    server = (
        await db_session.execute(select(DNSServer).where(DNSServer.group_id == group.id))
    ).scalar_one()
    plain = await _zone(db_session, group)
    tuned = await _zone(db_session, group, check_names="ignore", max_records_per_type=500)
    bundle = await build_config_bundle(db_session, server)
    by_name = {z["name"]: z for z in bundle["zones"]}
    assert "check_names" not in by_name[plain.name]
    assert "max_records_per_type" not in by_name[plain.name]
    assert by_name[tuned.name]["check_names"] == "ignore"
    assert by_name[tuned.name]["max_records_per_type"] == 500


# ── control-plane preview render ────────────────────────────────────────────


def _zone_data(**kw: object) -> ZoneData:
    return ZoneData(
        name="a.example.",
        zone_type=str(kw.pop("zone_type", "primary")),
        kind="forward",
        ttl=3600,
        refresh=3600,
        retry=600,
        expire=86400,
        minimum=300,
        primary_ns="ns1.a.example.",
        admin_email="admin.a.example.",
        serial=1,
        **kw,  # type: ignore[arg-type]
    )


def test_preview_stanza_renders_the_clauses_only_when_set() -> None:
    drv = get_driver("bind9")
    plain = drv.render_zone_config(_zone_data())
    tuned = drv.render_zone_config(_zone_data(check_names="warn", max_records_per_type=0))
    assert "check-names" not in plain and "max-records-per-type" not in plain
    assert "check-names warn;" in tuned and "max-records-per-type 0;" in tuned
    # Unset stays byte-identical to a render that never heard of the fields.
    assert plain == drv.render_zone_config(_zone_data(check_names=None, max_records_per_type=None))


# ── selfsub / selfwild ──────────────────────────────────────────────────────


def _acl(scope: str, pattern: str | None = None, **kw: object) -> UpdateAclEntry:
    return UpdateAclEntry(
        match_kind="tsig_key",
        tsig_key_name="host1.a.example.",
        name_scope=scope,
        name_pattern=pattern,
        **kw,  # type: ignore[arg-type]
    )


@pytest.mark.parametrize("scope", ["selfsub", "selfwild"])
def test_identity_scopes_render_a_dot_name_and_ignore_a_stale_pattern(scope: str) -> None:
    for pattern in (None, "stale.a.example."):
        z = _zone_data(
            dynamic_update_enabled=True,
            update_acl=(_acl(scope, pattern, record_types=("A", "TXT")),),
        )
        assert (
            _render_update_clause(z)
            == f"update-policy {{ grant host1.a.example. {scope} . A TXT; }};"
        )


def test_identity_scopes_validate_without_a_name() -> None:
    drv = get_driver("bind9")
    for scope in ("selfsub", "selfwild"):
        drv.validate_update_acl("a.example.", [_acl(scope)])
    # The name-taking scopes still insist on one.
    with pytest.raises(ValueError, match="requires a name_pattern"):
        drv.validate_update_acl("a.example.", [_acl("subdomain")])


async def test_update_acl_api_accepts_selfsub_and_selfwild_but_not_the_rest(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    group = await _group(db_session)
    zone = await _zone(db_session, group)
    key = DNSTSIGKey(
        group_id=group.id,
        name="host1.example.",
        algorithm="hmac-sha256",
        secret_encrypted=encrypt_str("c2VjcmV0"),
    )
    db_session.add(key)
    await db_session.commit()
    url = f"{_zone_url(zone)}/update-acl"

    def body(scope: str) -> dict[str, object]:
        return {
            "dynamic_update_enabled": True,
            "entries": [
                {"match_kind": "tsig_key", "tsig_key_id": str(key.id), "name_scope": scope}
            ],
        }

    for scope in ("selfsub", "selfwild"):
        r = await client.put(url, headers=headers, json=body(scope))
        assert r.status_code == 200, r.text
        assert r.json()["entries"][0]["name_scope"] == scope
    for scope in ("tcp-self", "6to4-self", "external"):
        r = await client.put(url, headers=headers, json=body(scope))
        assert r.status_code == 422, (scope, r.text)
