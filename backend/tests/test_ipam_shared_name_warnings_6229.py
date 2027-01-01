"""A second address under one DNS name is said, on every path (#6229).

The address form refused it with a 409 that ``force`` overrides; a DHCP
reservation, an import and a bulk zone change gave the name away in silence.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPServerGroup, DHCPStaticAssignment
from app.models.dns import DNSZone
from app.models.ipam import IPAddress, Subnet
from app.services.ai.operations import (
    CreateDHCPStaticArgs,
    _apply_create_dhcp_static,
    _preview_create_dhcp_static,
    _validate_submit_create_dhcp_static,
)
from app.services.ipam.name_collisions import PlannedName, planned_name_warnings
from tests.test_address_set_delegate_list_5641 import _grant
from tests.test_address_set_security import _auth, _user
from tests.test_ipam_alias_cname_exclusive_2080 import _alloc, _setup
from tests.test_ipam_cname_held_review_6090 import _zone

FIRST = "10.98.5.31"


async def _named(
    client: AsyncClient, db: AsyncSession, host: str = "cam-12"
) -> tuple[dict[str, str], str, DNSZone, str, DHCPScope]:
    """An address called ``host`` and a DHCP scope on its subnet."""
    headers, sid, zone = await _setup(client, db)
    r = await _alloc(client, headers, sid, FIRST, host)
    assert r.status_code == 201, r.text
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add(group)
    await db.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=uuid.UUID(sid), is_active=True)
    db.add(scope)
    await db.commit()
    return headers, sid, zone, str(r.json()["id"]), scope


def _static(address: str, mac_tail: int, host: str, **extra: object) -> dict:
    return {
        "ip_address": address,
        "mac_address": f"02:62:29:00:00:{mac_tail:02x}",
        "hostname": host,
        **extra,
    }


async def _import(
    client: AsyncClient, headers: dict[str, str], sid: str, body: str, *, step: str = "commit"
) -> dict:
    r = await client.post(
        f"/api/v1/ipam/import/addresses/{step}",
        headers=headers,
        data={"subnet_id": sid, "strategy": "overwrite"},
        files={"file": ("a.csv", body, "text/csv")},
    )
    assert r.status_code == 200, r.text
    return dict(r.json())


@pytest.mark.asyncio
async def test_a_reservation_under_a_taken_name_needs_force(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _sid, zone, _ip_id, scope = await _named(client, db_session)
    url = f"/api/v1/dhcp/scopes/{scope.id}/statics"

    r = await client.post(url, headers=headers, json=_static("10.98.5.40", 1, "CAM-12"))

    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail["requires_confirmation"] is True
    (warning,) = detail["warnings"]
    assert warning["kind"] == "fqdn_collision" and warning["existing_ip"] == FIRST, warning
    assert warning["fqdn"] == f"cam-12.{zone.name.rstrip('.')}"
    assert (await client.get(url, headers=headers)).json() == []

    r = await client.post(url, headers=headers, json=_static("10.98.5.40", 1, "cam-12", force=True))
    assert r.status_code == 201, r.text
    # An untouched name is not asked about again.
    r = await client.put(
        f"/api/v1/dhcp/statics/{r.json()['id']}",
        headers=headers,
        json={"hostname": "cam-12", "description": "kept"},
    )
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_renaming_a_reservation_onto_a_taken_name_needs_force(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _sid, _zone_, _ip_id, scope = await _named(client, db_session)
    url = f"/api/v1/dhcp/scopes/{scope.id}/statics"
    r = await client.post(url, headers=headers, json=_static("10.98.5.40", 1, "door"))
    assert r.status_code == 201, r.text
    static_id = r.json()["id"]

    r = await client.put(
        f"/api/v1/dhcp/statics/{static_id}", headers=headers, json={"hostname": "cam-12"}
    )
    assert r.status_code == 409, r.text
    st = await db_session.get(DHCPStaticAssignment, uuid.UUID(static_id), populate_existing=True)
    assert st is not None and st.hostname == "door"

    r = await client.put(
        f"/api/v1/dhcp/statics/{static_id}",
        headers=headers,
        json={"hostname": "cam-12", "force": True},
    )
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_pinning_a_named_address_and_another_zones_name_are_not_collisions(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _sid, zone, ip_id, scope = await _named(client, db_session)
    url = f"/api/v1/dhcp/scopes/{scope.id}/statics"
    # The reservation pins the address that already has the name.
    r = await client.post(url, headers=headers, json=_static(FIRST, 1, "cam-12"))
    assert r.status_code == 201, r.text

    other = await _zone(db_session, zone)
    r = await client.put(
        f"/api/v1/ipam/addresses/{ip_id}",
        headers=headers,
        json={"dns_zone_id": str(other.id), "force": True},
    )
    assert r.status_code == 200, r.text
    # cam-12 now lives in the other zone only: free in the subnet's.
    r = await client.post(url, headers=headers, json=_static("10.98.5.40", 2, "cam-12"))
    assert r.status_code == 201, r.text


@pytest.mark.asyncio
async def test_the_other_half_of_a_dual_stack_host_is_not_a_collision(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _headers, _sid, zone, _ip_id, _scope = await _named(client, db_session)
    v6 = PlannedName("2001:db8::31", zone.id, "cam-12")
    v4 = PlannedName("10.98.5.40", zone.id, "cam-12")

    assert await planned_name_warnings(db_session, [v6], batch="in this file") == []
    (line,) = await planned_name_warnings(db_session, [v6, v4], batch="in this file")
    assert line.startswith("10.98.5.40:") and "2001:db8" not in line, line


@pytest.mark.asyncio
async def test_a_user_who_may_not_see_the_other_address_is_not_told_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _headers, _sid, _zone_, _ip_id, scope = await _named(client, db_session)
    _row, token = await _user(
        db_session, name="dhcp-only", permissions=[_grant("admin", "dhcp_static")]
    )
    await db_session.commit()

    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/statics",
        headers=_auth(token),
        json=_static("10.98.5.40", 1, "cam-12"),
    )

    assert r.status_code == 409, r.text
    (warning,) = r.json()["detail"]["warnings"]
    assert set(warning) == {"kind", "fqdn"} and warning["fqdn"] == "cam-12", warning


@pytest.mark.asyncio
async def test_the_copilot_and_the_portal_refuse_the_name(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _headers, _sid, _zone_, _ip_id, scope = await _named(client, db_session)
    admin = (
        await db_session.execute(select(User).where(User.is_superadmin.is_(True)).limit(1))
    ).scalar_one()
    await db_session.refresh(admin, ["groups"])
    args = CreateDHCPStaticArgs(
        scope_id=str(scope.id), **_static("10.98.5.40", 1, "cam-12")  # type: ignore[arg-type]
    )

    preview = await _preview_create_dhcp_static(db_session, admin, args)
    assert not preview.ok and FIRST in preview.detail and "force=true" in preview.detail
    with pytest.raises(Exception) as refused:
        await _apply_create_dhcp_static(db_session, admin, args)
    assert getattr(refused.value, "status_code", None) == 409
    assert FIRST not in refused.value.requester_text  # type: ignore[attr-defined]

    forced = args.model_copy(update={"force": True})
    assert (await _preview_create_dhcp_static(db_session, admin, forced)).ok
    with pytest.raises(Exception) as portal:
        await _validate_submit_create_dhcp_static(db_session, admin, forced)
    assert getattr(portal.value, "status_code", None) == 422


@pytest.mark.asyncio
async def test_an_import_lists_the_shared_names_and_still_imports(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, _ip_id, _scope = await _named(client, db_session)
    body = (
        "address,hostname\n"
        "10.98.5.40,cam-12\n"  # taken in IPAM
        "10.98.5.41,twin\n"
        "10.98.5.42,TWIN\n"  # taken by the row above
        f"{FIRST},cam-12\n"  # unchanged
    )

    preview = await _import(client, headers, sid, body, step="preview")

    domain = zone.name.rstrip(".")
    assert preview["name_warnings"] == [
        f"10.98.5.40: the name cam-12.{domain} is already used by {FIRST}",
        f"10.98.5.42: the name twin.{domain} is also given to 10.98.5.41 in this file",
    ]
    result = await _import(client, headers, sid, body)
    assert (result["created"], result["errors"]) == (3, []), result
    assert result["name_warnings"] == preview["name_warnings"]


@pytest.mark.asyncio
async def test_an_import_rename_that_frees_a_name_is_not_a_collision(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, _zone_, _ip_id, _scope = await _named(client, db_session)

    result = await _import(
        client, headers, sid, f"address,hostname\n{FIRST},moved\n10.98.5.40,cam-12\n"
    )

    assert result["name_warnings"] == [], result


@pytest.mark.asyncio
async def test_a_bulk_zone_change_reports_shared_names_before_and_after(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, _ip_id, _scope = await _named(client, db_session)
    other = await _zone(db_session, zone)
    ids = []
    for address in ("10.98.5.40", "10.98.5.41"):
        r = await client.post(
            f"/api/v1/ipam/subnets/{sid}/addresses",
            headers=headers,
            json={"address": address, "hostname": "cam-12", "dns_zone_id": str(other.id)},
        )
        if r.status_code == 409:  # the second one, on purpose
            r = await client.post(
                f"/api/v1/ipam/subnets/{sid}/addresses",
                headers=headers,
                json={
                    "address": address,
                    "hostname": "cam-12",
                    "dns_zone_id": str(other.id),
                    "force": True,
                },
            )
        assert r.status_code == 201, r.text
        ids.append(r.json()["id"])
    body = {"ip_ids": ids, "changes": {"dns_zone_id": str(zone.id)}}

    r = await client.post("/api/v1/ipam/addresses/bulk-edit/preview", headers=headers, json=body)

    assert r.status_code == 200, r.text
    lines = r.json()["name_warnings"]
    domain = zone.name.rstrip(".")
    assert lines == [
        f"10.98.5.40: the name cam-12.{domain} is already used by {FIRST}",
        f"10.98.5.41: the name cam-12.{domain} is already used by {FIRST} and is also given "
        "to 10.98.5.40 in this change",
    ]
    moved = await db_session.get(IPAddress, uuid.UUID(ids[0]), populate_existing=True)
    assert moved is not None and moved.forward_zone_id == other.id  # nothing written

    r = await client.post("/api/v1/ipam/addresses/bulk-edit", headers=headers, json=body)
    assert r.status_code == 200, r.text
    assert (r.json()["updated_count"], r.json()["name_warnings"]) == (2, lines), r.text


@pytest.mark.asyncio
async def test_sync_dns_marks_a_record_whose_name_is_shared(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A subnet given its zone after the addresses were named publishes both."""
    headers, sid, zone = await _setup(client, db_session)
    subnet = await db_session.get(Subnet, uuid.UUID(sid))
    assert subnet is not None
    for address, host in (("10.98.5.40", "pair"), ("10.98.5.41", "Pair"), ("10.98.5.42", "one")):
        db_session.add(
            IPAddress(subnet_id=subnet.id, address=address, status="allocated", hostname=host)
        )
    await db_session.commit()

    r = await client.get(f"/api/v1/ipam/subnets/{sid}/dns-sync/preview", headers=headers)

    assert r.status_code == 200, r.text
    taken = {
        m["ip_address"]: m["name_taken"] for m in r.json()["missing"] if m["record_type"] == "A"
    }
    assert (taken["10.98.5.40"], taken["10.98.5.41"], taken["10.98.5.42"]) == (True, True, False)


@pytest.mark.asyncio
async def test_a_restore_says_that_a_name_was_given_away_meanwhile(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, zone, _ip_id, _scope = await _named(client, db_session)
    first = await db_session.get(Subnet, uuid.UUID(sid))
    assert first is not None
    block_id, space_id = str(first.block_id), str(first.space_id)
    r = await client.delete(f"/api/v1/ipam/subnets/{sid}?force=true", headers=headers)
    assert r.status_code == 204, r.text
    r = await client.post(
        "/api/v1/ipam/subnets",
        headers=headers,
        json={
            "space_id": space_id,
            "block_id": block_id,
            "network": "10.98.6.0/24",
            "dns_group_id": str(zone.group_id),
            "dns_zone_id": str(zone.id),
            "skip_reverse_zone": True,
        },
    )
    assert r.status_code == 201, r.text
    r = await _alloc(client, headers, r.json()["id"], "10.98.6.10", "cam-12")
    assert r.status_code == 201, r.text

    r = await client.post(f"/api/v1/admin/trash/subnet/{sid}/restore", headers=headers)

    assert r.status_code == 200, r.text
    domain = zone.name.rstrip(".")
    assert f"{FIRST}: the name cam-12.{domain} is already used by 10.98.6.10" in (
        r.json()["warnings"]
    ), r.text


@pytest.mark.asyncio
async def test_a_thousand_addresses_take_no_more_queries_than_one(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _headers, _sid, zone, _ip_id, _scope = await _named(client, db_session)

    async def _queries(count: int) -> int:
        planned = [
            PlannedName(f"10.1.{i // 250}.{i % 250}", zone.id, f"host-{i}") for i in range(count)
        ]
        planned.append(PlannedName("10.2.0.1", zone.id, "cam-12"))
        statements: list[str] = []
        engine = (await db_session.connection()).sync_connection.engine

        def _count(_conn, _cursor, statement, *_args) -> None:
            statements.append(statement)

        event.listen(engine, "before_cursor_execute", _count)
        try:
            lines = await planned_name_warnings(db_session, planned, batch="in this file")
        finally:
            event.remove(engine, "before_cursor_execute", _count)
        assert len(lines) == 1, lines
        return len(statements)

    assert await _queries(1000) == await _queries(1) <= 4
