"""A tenant user is refused a name another tenant holds in a shared zone.

DNS zones are shared between tenants and a tenant user's reads are narrowed to
their own, so the collision check did not see the other tenant's address.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import Group
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress
from tests._tenancy_helpers import (
    Side,
    bearer,
    make_side,
    make_user,
    reload_user,
    reset_scope,
    send,
)

TAKEN = "The name alder-mail is already in use."


@pytest.fixture
async def scene(db_session: AsyncSession) -> tuple[Side, Side, dict[str, str], DNSZone]:
    """Two tenants whose spaces publish into one zone; Acme holds alder-mail."""
    a = await make_side(db_session, "Acme")
    b = await make_side(db_session, "Beta", network="10.70.0.0/16", subnet="10.70.1.0/24")
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(group)
    await db_session.flush()
    zone = DNSZone(group_id=group.id, name="shared.test.", zone_type="primary")
    db_session.add(zone)
    await db_session.flush()
    for side in (a, b):
        side.space.dns_group_ids = [str(group.id)]
        side.space.dns_zone_id = str(zone.id)
    admin = await make_user(db_session, superadmin=True)
    await db_session.commit()
    reset_scope(db_session)
    return a, b, bearer(admin), zone


async def _hold(client: AsyncClient, db: AsyncSession, side: Side, name: str = "alder-mail") -> str:
    r = await send(
        client,
        db,
        "POST",
        f"/api/v1/ipam/subnets/{side.subnet.id}/addresses",
        side.headers,
        json={"address": str(side.subnet.network).replace("0/24", "40"), "hostname": name},
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


async def _holders(db: AsyncSession, name: str) -> int:
    reset_scope(db)
    rows = await db.scalars(select(DNSRecord).where(DNSRecord.name == name))
    return len(rows.all())


async def _row(db: AsyncSession, side: Side, address: str, name: str, **kw: Any) -> str:
    """A row put there directly, as data from before the refusal."""
    row = IPAddress(subnet_id=side.subnet.id, address=address, hostname=name, **kw)
    db.add(row)
    await db.commit()
    ip_id = str(row.id)
    reset_scope(db)
    return ip_id


def _refused(r: Any) -> None:
    assert r.status_code == 409, r.text
    assert r.json() == {"detail": TAKEN}


async def test_create_and_next_refuse_also_with_force(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, b, _, _ = scene
    await _hold(client, db_session, a)
    base = f"/api/v1/ipam/subnets/{b.subnet.id}"
    for force in (False, True):
        for path, body in (
            (f"{base}/addresses", {"address": "10.70.1.41", "hostname": "Alder-Mail"}),
            (f"{base}/next", {"hostname": "alder-mail"}),
        ):
            r = await send(
                client, db_session, "POST", path, b.headers, json={**body, "force": force}
            )
            assert r.status_code == 409, r.text
            assert r.json()["detail"].lower() == TAKEN.lower()
            assert set(r.json()) == {"detail"}
    assert await _holders(db_session, "alder-mail") == 1


async def test_update_refuses_the_name_also_with_force(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, b, _, _ = scene
    await _hold(client, db_session, a)
    url = f"/api/v1/ipam/addresses/{b.address.id}"
    for force in (False, True):
        _refused(
            await send(
                client,
                db_session,
                "PUT",
                url,
                b.headers,
                json={"hostname": "alder-mail", "force": force},
            )
        )
    assert await _holders(db_session, "alder-mail") == 1


async def test_update_refuses_a_move_into_the_zone(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, b, _, zone = scene
    await _hold(client, db_session, a)
    # A row that shares the name and was given no zone.
    ip_id = await _row(db_session, b, "10.70.1.41", "alder-mail")
    _refused(
        await send(
            client,
            db_session,
            "PUT",
            f"/api/v1/ipam/addresses/{ip_id}",
            b.headers,
            json={"dns_zone_id": str(zone.id), "force": True},
        )
    )
    r = await send(
        client,
        db_session,
        "POST",
        "/api/v1/ipam/addresses/bulk-edit",
        b.headers,
        json={"ip_ids": [ip_id], "changes": {"dns_zone_id": str(zone.id)}},
    )
    assert r.status_code == 200, r.text
    assert r.json()["updated_count"] == 0
    assert list(r.json()["skipped_reasons"].values()) == [TAKEN]
    assert await _holders(db_session, "alder-mail") == 1


async def test_bulk_allocate_skips_the_name(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, b, _, _ = scene
    await _hold(client, db_session, a, "node-2")
    base = f"/api/v1/ipam/subnets/{b.subnet.id}/bulk-allocate"
    body = {
        "range_start": "10.70.1.20",
        "range_end": "10.70.1.22",
        "hostname_template": "node-{n}",
    }
    r = await send(client, db_session, "POST", f"{base}/preview", b.headers, json=body)
    assert r.status_code == 200 and r.json()["conflicts_fqdn"] == 1, r.text
    r = await send(
        client, db_session, "POST", base, b.headers, json={**body, "on_collision": "abort"}
    )
    assert r.status_code == 409, r.text
    r = await send(client, db_session, "POST", base, b.headers, json=body)
    assert r.status_code == 200 and r.json()["created"] == 2, r.text
    assert await _holders(db_session, "node-2") == 1


async def test_import_refuses_the_row(client: AsyncClient, db_session: AsyncSession, scene) -> None:
    a, b, _, _ = scene
    await _hold(client, db_session, a)
    # An overwrite of a row, a new one, an ``orphan`` one (it holds the name for
    # Restore) and a free name.
    csv = (
        b"address,hostname,status\n10.70.1.10,alder-mail,\n10.70.1.41,alder-mail,\n"
        b"10.70.1.43,alder-mail,orphan\n10.70.1.42,free,\n"
    )
    for step in ("preview", "commit"):
        db_session.expunge_all()
        r = await client.post(
            f"/api/v1/ipam/import/addresses/{step}",
            headers=b.headers,
            files={"file": ("a.csv", csv, "text/csv")},
            data={"subnet_id": str(b.subnet.id), "strategy": "overwrite"},
        )
        assert r.status_code == 200, r.text
        assert r.text.count("is already in use.") == 3, r.text
    assert await _holders(db_session, "alder-mail") == 1
    assert await _holders(db_session, "free") == 1


async def test_a_name_held_without_a_record_is_refused(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, b, _, zone = scene
    db_session.add(
        IPAddress(
            subnet_id=a.subnet.id,
            address="10.50.1.60",
            hostname="alder-mail",
            status="reserved",
            forward_zone_id=zone.id,
        )
    )
    await db_session.commit()
    reset_scope(db_session)
    _refused(
        await send(
            client,
            db_session,
            "POST",
            f"/api/v1/ipam/subnets/{b.subnet.id}/addresses",
            b.headers,
            json={"address": "10.70.1.41", "hostname": "alder-mail", "status": "reserved"},
        )
    )


# Sync DNS gives a row without a zone the subnet's, so naming one is a claim too.


async def test_a_name_without_dns_records_is_refused(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, b, _, _ = scene
    await _hold(client, db_session, a)
    base = f"/api/v1/ipam/subnets/{b.subnet.id}"
    for path, body in (
        (f"{base}/addresses", {"address": "10.70.1.41"}),
        (f"{base}/next", {}),
    ):
        _refused(
            await send(
                client,
                db_session,
                "POST",
                path,
                b.headers,
                json={**body, "hostname": "alder-mail", "dns_zone_id": "", "force": True},
            )
        )


async def test_bulk_allocate_without_dns_records_skips_the_name(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, b, _, _ = scene
    await _hold(client, db_session, a, "node-2")
    r = await send(
        client,
        db_session,
        "POST",
        f"/api/v1/ipam/subnets/{b.subnet.id}/bulk-allocate",
        b.headers,
        json={
            "range_start": "10.70.1.20",
            "range_end": "10.70.1.22",
            "hostname_template": "node-{n}",
            "create_dns_records": False,
        },
    )
    assert r.status_code == 200 and r.json()["created"] == 2, r.text


async def test_rename_while_clearing_the_zone_is_refused(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, b, _, _ = scene
    await _hold(client, db_session, a)
    _refused(
        await send(
            client,
            db_session,
            "PUT",
            f"/api/v1/ipam/addresses/{b.address.id}",
            b.headers,
            json={"hostname": "alder-mail", "dns_zone_id": "", "force": True},
        )
    )


async def test_another_tenants_row_without_a_zone_holds_its_name(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, b, _, _ = scene
    r = await send(
        client,
        db_session,
        "POST",
        f"/api/v1/ipam/subnets/{a.subnet.id}/addresses",
        a.headers,
        json={"address": "10.50.1.40", "hostname": "alder-mail", "dns_zone_id": ""},
    )
    assert r.status_code == 201, r.text
    _refused(
        await send(
            client,
            db_session,
            "POST",
            f"/api/v1/ipam/subnets/{b.subnet.id}/addresses",
            b.headers,
            json={"address": "10.70.1.41", "hostname": "alder-mail"},
        )
    )


@pytest.mark.parametrize("with_zone", [False, True])
async def test_bulk_edit_does_not_bring_back_a_released_name(
    client: AsyncClient, db_session: AsyncSession, scene, with_zone: bool
) -> None:
    a, b, _, zone = scene
    ip_id = await _row(
        db_session,
        b,
        "10.70.1.41",
        "alder-mail",
        status="available",
        mac_address="02:00:00:00:00:41",
        forward_zone_id=zone.id,
    )
    await _hold(client, db_session, a)
    changes = {"status": "allocated"} | ({"dns_zone_id": str(zone.id)} if with_zone else {})
    r = await send(
        client,
        db_session,
        "POST",
        "/api/v1/ipam/addresses/bulk-edit",
        b.headers,
        json={"ip_ids": [ip_id], "changes": changes},
    )
    assert r.status_code == 200, r.text
    assert list(r.json()["skipped_reasons"].values()) == [TAKEN]
    assert await _holders(db_session, "alder-mail") == 1


async def test_operator_is_warned_and_may_force(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, b, admin, _ = scene
    await _hold(client, db_session, a)
    path = f"/api/v1/ipam/subnets/{b.subnet.id}/addresses"
    body = {"address": "10.70.1.41", "hostname": "alder-mail"}
    r = await send(client, db_session, "POST", path, admin, json=body)
    assert r.status_code == 409 and r.json()["detail"]["requires_confirmation"], r.text
    r = await send(client, db_session, "POST", path, admin, json={**body, "force": True})
    assert r.status_code == 201, r.text
    # The tenant's own row keeps the shared name through an ordinary edit.
    r2 = await send(
        client,
        db_session,
        "PUT",
        f"/api/v1/ipam/addresses/{r.json()['id']}",
        b.headers,
        json={"hostname": "Alder-Mail", "description": "kept"},
    )
    assert r2.status_code == 200, r2.text


async def test_a_tenants_own_name_is_still_only_warned(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, b, _, _ = scene
    await _hold(client, db_session, a)
    # A user of both tenants: neither is another tenant to them.
    user = await reload_user(db_session, b.user)
    group_a = await db_session.scalar(select(Group).where(Group.tenant_id == a.tenant.id))
    user.groups = [*user.groups, group_a]
    await db_session.commit()
    path = f"/api/v1/ipam/subnets/{b.subnet.id}/addresses"
    body = {"address": "10.70.1.41", "hostname": "alder-mail"}
    r = await send(client, db_session, "POST", path, b.headers, json=body)
    assert r.status_code == 409 and r.json()["detail"]["requires_confirmation"], r.text
    r = await send(client, db_session, "POST", path, b.headers, json={**body, "force": True})
    assert r.status_code == 201, r.text


async def test_a_name_is_free_again_once_the_address_is_gone(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, b, _, _ = scene
    ip_id = await _hold(client, db_session, a)
    url = f"/api/v1/ipam/addresses/{ip_id}"
    path = f"/api/v1/ipam/subnets/{b.subnet.id}/addresses"
    body = {"address": "10.70.1.40", "hostname": "alder-mail"}
    # Deleted but restorable: the row still holds its address and name.
    assert (await send(client, db_session, "DELETE", url, a.headers)).status_code == 204
    _refused(await send(client, db_session, "POST", path, b.headers, json=body))
    r = await send(client, db_session, "DELETE", f"{url}?permanent=true", a.headers)
    assert r.status_code == 204, r.text
    r = await send(client, db_session, "POST", path, b.headers, json=body)
    assert r.status_code == 201, r.text


# ── Resize preview ───────────────────────────────────────────────────────────


async def test_resize_preview_leaves_out_another_spaces_reverse_zone(
    client: AsyncClient, db_session: AsyncSession, scene
) -> None:
    a, b, admin, zone = scene
    db_session.add(
        DNSZone(
            group_id=zone.group_id,
            name="1.70.10.in-addr.arpa.",
            zone_type="primary",
            kind="reverse",
            linked_subnet_id=a.subnet.id,
        )
    )
    await db_session.commit()
    reset_scope(db_session)
    path = f"/api/v1/ipam/subnets/{b.subnet.id}/resize/preview"
    body = {"new_cidr": "10.70.0.0/23"}
    r = await send(client, db_session, "POST", path, b.headers, json=body)
    assert r.status_code == 200, r.text
    assert r.json()["reverse_zones_existing"] == []
    r = await send(client, db_session, "POST", path, admin, json=body)
    assert r.status_code == 200, r.text
    assert r.json()["reverse_zones_existing"] == ["1.70.10.in-addr.arpa."]
