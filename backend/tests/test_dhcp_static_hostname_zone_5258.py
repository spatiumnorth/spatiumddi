"""A reservation's hostname is checked against the subnet's zone (#5258)."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dhcp import DHCPScope, DHCPServer, DHCPServerGroup
from app.models.dns import DNSServerGroup, DNSZone
from app.models.ipam import IPBlock, IPSpace, Subnet


async def _setup(db: AsyncSession) -> tuple[uuid.UUID, dict[str, str]]:
    tag = uuid.uuid4().hex[:6]
    user = User(
        username=f"u-{tag}",
        email=f"{tag}@example.test",
        display_name="admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    space = IPSpace(name=f"sp-{tag}", description="")
    group = DHCPServerGroup(name=f"g-{tag}")
    dgrp = DNSServerGroup(name=f"dg-{tag}")
    db.add_all([user, space, group, dgrp])
    await db.flush()
    zone = DNSZone(
        group_id=dgrp.id,
        name=f"z{tag}.example.",
        zone_type="primary",
        kind="forward",
        primary_ns=f"ns1.z{tag}.example.",
        admin_email=f"admin.z{tag}.example.",
    )
    block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="root")
    db.add_all([zone, block])
    await db.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="10.61.0.0/24",
        name="lan",
        dns_zone_id=str(zone.id),
        dns_group_ids=[str(dgrp.id)],
        dns_inherit_settings=False,
    )
    db.add(subnet)
    db.add(DHCPServer(name=f"s-{tag}", driver="kea", host="127.0.0.1", server_group_id=group.id))
    await db.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, name="sc", address_family="ipv4")
    db.add(scope)
    await db.flush()
    await db.refresh(user, ["groups"])
    scope_id = scope.id
    token = create_access_token(str(user.id))
    await db.commit()
    return scope_id, {"Authorization": f"Bearer {token}"}


def _long_name() -> str:
    return ".".join(["a" * 60] * 4)


@pytest.mark.asyncio
async def test_create_refuses_name_the_zone_cannot_hold(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    scope_id, headers = await _setup(db_session)
    url = f"/api/v1/dhcp/scopes/{scope_id}/statics"
    ok = await client.post(
        url,
        headers=headers,
        json={"ip_address": "10.61.0.10", "mac_address": "02:00:00:00:52:10", "hostname": "ok"},
    )
    assert ok.status_code == 201, ok.text
    bad = await client.post(
        url,
        headers=headers,
        json={
            "ip_address": "10.61.0.11",
            "mac_address": "02:00:00:00:52:11",
            "hostname": _long_name(),
        },
    )
    assert bad.status_code == 422, bad.text
    assert "253" in bad.json()["detail"]
    listed = await client.get(url, headers=headers)
    assert [s["ip_address"] for s in listed.json()] == ["10.61.0.10"]


@pytest.mark.asyncio
async def test_update_refuses_name_the_zone_cannot_hold(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    scope_id, headers = await _setup(db_session)
    created = await client.post(
        f"/api/v1/dhcp/scopes/{scope_id}/statics",
        headers=headers,
        json={"ip_address": "10.61.0.12", "mac_address": "02:00:00:00:52:12", "hostname": "ok"},
    )
    assert created.status_code == 201, created.text
    sid = created.json()["id"]
    bad = await client.put(
        f"/api/v1/dhcp/statics/{sid}", headers=headers, json={"hostname": _long_name()}
    )
    assert bad.status_code == 422, bad.text
    assert "253" in bad.json()["detail"]
    fine = await client.put(
        f"/api/v1/dhcp/statics/{sid}", headers=headers, json={"hostname": "renamed"}
    )
    assert fine.status_code == 200, fine.text


# ── validation-pass additions ─────────────────────────────────────────────


@pytest.mark.asyncio
async def test_create_checks_the_zone_of_the_row_it_takes_over(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The mirror keeps the zone of the IPAM row at the address (#2104); the
    name is checked against that zone, not the subnet's."""
    from sqlalchemy import select

    from app.models.ipam import IPAddress

    scope_id, headers = await _setup(db_session)
    scope = await db_session.get(DHCPScope, scope_id)
    subnet = await db_session.get(Subnet, scope.subnet_id)
    dgrp = (await db_session.execute(select(DNSServerGroup))).scalars().first()
    long_zone = DNSZone(
        group_id=dgrp.id,
        name=("b" * 63) + f".z{uuid.uuid4().hex[:6]}.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
    )
    db_session.add(long_zone)
    await db_session.flush()
    db_session.add(
        IPAddress(
            subnet_id=subnet.id,
            address="10.61.0.30",
            status="allocated",
            forward_zone_id=long_zone.id,
        )
    )
    await db_session.commit()
    # Three 60-character labels: fits the subnet's short zone, not the row's.
    name = ".".join(["a" * 60] * 3)
    resp = await client.post(
        f"/api/v1/dhcp/scopes/{scope_id}/statics",
        headers=headers,
        json={"ip_address": "10.61.0.30", "mac_address": "02:00:00:00:52:30", "hostname": name},
    )
    assert resp.status_code == 422, resp.text
    assert "253" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_copilot_and_portal_refuse_name_the_zone_cannot_hold(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The Copilot's create_dhcp_static and the request portal's reservation
    share the REST create's rule (#5258)."""
    from fastapi import HTTPException
    from sqlalchemy import func, select

    from app.models.change_request import ChangeRequest
    from app.models.dhcp import DHCPStaticAssignment
    from app.services.ai import operations
    from tests.test_self_service_requests import (
        MODULE,
        REQUESTER_PERMS,
        _auth,
        _enable_module,
        _user,
    )

    scope_id, _ = await _setup(db_session)
    op = operations.get_operation("create_dhcp_static")
    admin, _ = await _user(db_session, name="adm", superadmin=True)
    args = op.args_model(
        scope_id=str(scope_id),
        ip_address="10.61.0.40",
        mac_address="02:00:00:00:52:40",
        hostname=_long_name(),
    )
    preview = await op.preview(db_session, admin, args)
    assert not preview.ok and "253" in preview.detail
    with pytest.raises(HTTPException) as exc:
        await op.apply(db_session, admin, args)
    assert exc.value.status_code == 422
    assert await db_session.scalar(select(func.count()).select_from(DHCPStaticAssignment)) == 0

    await _enable_module(db_session, MODULE)
    _, tok = await _user(db_session, name="req", permissions=REQUESTER_PERMS)
    resp = await client.post(
        "/api/v1/requests",
        headers=_auth(tok),
        json={
            "kind": "dhcp_reservation",
            "args": {
                "scope_id": str(scope_id),
                "ip_address": "10.61.0.41",
                "mac_address": "02:00:00:00:52:41",
                "hostname": _long_name(),
            },
            "justification": "please",
        },
    )
    # The portal runs the preview first, and answers its refusal with 400.
    assert resp.status_code == 400, resp.text
    assert "253" in resp.json()["detail"]
    assert await db_session.scalar(select(func.count()).select_from(ChangeRequest)) == 0


@pytest.mark.asyncio
async def test_unrelated_edit_and_zoneless_subnet_are_not_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A reservation stored before the rule keeps editing its other fields, and
    a subnet with no zone has no name rule to apply."""
    from app.models.dhcp import DHCPStaticAssignment

    scope_id, headers = await _setup(db_session)
    legacy = DHCPStaticAssignment(
        scope_id=scope_id,
        ip_address="10.61.0.50",
        mac_address="02:00:00:00:52:50",
        hostname=_long_name(),
    )
    db_session.add(legacy)
    await db_session.commit()
    resp = await client.put(
        f"/api/v1/dhcp/statics/{legacy.id}",
        headers=headers,
        json={"hostname": _long_name(), "description": "rack 4"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["description"] == "rack 4"

    scope = await db_session.get(DHCPScope, scope_id)
    subnet = await db_session.get(Subnet, scope.subnet_id)
    subnet.dns_zone_id = None
    await db_session.commit()
    resp = await client.post(
        f"/api/v1/dhcp/scopes/{scope_id}/statics",
        headers=headers,
        json={
            "ip_address": "10.61.0.51",
            "mac_address": "02:00:00:00:52:51",
            "hostname": _long_name(),
        },
    )
    assert resp.status_code == 201, resp.text


# ── the refusal names the zone only to a user who can read it ────────────


_WRITER = [
    {"action": "write", "resource_type": "dhcp_static"},
    {"action": "read", "resource_type": "dhcp_static"},
    {"action": "read", "resource_type": "dhcp_scope"},
]
_READ_ZONES = [{"action": "read", "resource_type": "dns_zone"}]


async def _zone_name(db: AsyncSession, scope_id: uuid.UUID) -> str:
    scope = await db.get(DHCPScope, scope_id)
    subnet = await db.get(Subnet, scope.subnet_id)
    zone = await db.get(DNSZone, uuid.UUID(str(subnet.dns_zone_id)))
    return zone.name.rstrip(".")


@pytest.mark.asyncio
@pytest.mark.parametrize("can_read_zone", [False, True])
async def test_rest_refusal_names_zone_only_to_a_reader(
    client: AsyncClient, db_session: AsyncSession, can_read_zone: bool
) -> None:
    from tests.test_self_service_requests import _auth, _user

    scope_id, admin_headers = await _setup(db_session)
    zone = await _zone_name(db_session, scope_id)
    perms = _WRITER + (_READ_ZONES if can_read_zone else [])
    _, tok = await _user(db_session, name="w", permissions=perms)
    await db_session.commit()
    url = f"/api/v1/dhcp/scopes/{scope_id}/statics"
    bad = await client.post(
        url,
        headers=_auth(tok),
        json={
            "ip_address": "10.61.0.60",
            "mac_address": "02:00:00:00:52:60",
            "hostname": _long_name(),
        },
    )
    assert bad.status_code == 422, bad.text
    detail = bad.json()["detail"]
    assert "253" in detail
    assert (zone in detail) is can_read_zone

    ok = await client.post(
        url,
        headers=admin_headers,
        json={"ip_address": "10.61.0.61", "mac_address": "02:00:00:00:52:61", "hostname": "ok"},
    )
    sid = ok.json()["id"]
    bad = await client.put(
        f"/api/v1/dhcp/statics/{sid}", headers=_auth(tok), json={"hostname": _long_name()}
    )
    assert bad.status_code == 422, bad.text
    assert (zone in bad.json()["detail"]) is can_read_zone


@pytest.mark.asyncio
@pytest.mark.parametrize("can_read_zone", [False, True])
async def test_portal_refusal_names_zone_only_to_a_reader(
    client: AsyncClient, db_session: AsyncSession, can_read_zone: bool
) -> None:
    from fastapi import HTTPException

    from app.services.ai import operations
    from app.services.ai.operations import _validate_submit_create_dhcp_static
    from tests.test_self_service_requests import (
        BARE_REQUESTER_PERMS,
        MODULE,
        _auth,
        _enable_module,
        _user,
    )

    scope_id, _ = await _setup(db_session)
    zone = await _zone_name(db_session, scope_id)
    perms = [
        *BARE_REQUESTER_PERMS,
        {"action": "read", "resource_type": "subnet"},
        {"action": "read", "resource_type": "dhcp_scope"},
        *(_READ_ZONES if can_read_zone else []),
    ]
    await _enable_module(db_session, MODULE)
    user, tok = await _user(db_session, name="req", permissions=perms)
    await db_session.refresh(user, ["groups"])
    await db_session.commit()
    payload = {
        "scope_id": str(scope_id),
        "ip_address": "10.61.0.62",
        "mac_address": "02:00:00:00:52:62",
        "hostname": _long_name(),
    }
    op = operations.get_operation("create_dhcp_static")
    args = op.args_model(**payload)

    preview = await op.preview(db_session, user, args)
    assert not preview.ok and "253" in preview.detail
    assert (zone in preview.detail) is can_read_zone

    with pytest.raises(HTTPException) as exc:
        await _validate_submit_create_dhcp_static(db_session, user, args)
    assert exc.value.status_code == 422
    assert (zone in exc.value.detail) is can_read_zone

    resp = await client.post(
        "/api/v1/requests",
        headers=_auth(tok),
        json={"kind": "dhcp_reservation", "args": payload, "justification": "please"},
    )
    assert resp.status_code == 400, resp.text
    assert (zone in resp.json()["detail"]) is can_read_zone


_IPAM_WRITER = [
    {"action": "write", "resource_type": "ip_address"},
    {"action": "read", "resource_type": "ip_address"},
    {"action": "write", "resource_type": "subnet"},
    {"action": "read", "resource_type": "subnet"},
]


@pytest.mark.asyncio
@pytest.mark.parametrize("can_read_zone", [False, True])
async def test_ipam_create_and_edit_refusal_names_zone_only_to_a_reader(
    client: AsyncClient, db_session: AsyncSession, can_read_zone: bool
) -> None:
    from tests.test_self_service_requests import _auth, _user

    scope_id, admin_headers = await _setup(db_session)
    zone = await _zone_name(db_session, scope_id)
    scope = await db_session.get(DHCPScope, scope_id)
    perms = _IPAM_WRITER + (_READ_ZONES if can_read_zone else [])
    _, tok = await _user(db_session, name="ipam", permissions=perms)
    await db_session.commit()
    url = f"/api/v1/ipam/subnets/{scope.subnet_id}/addresses"
    bad = await client.post(
        url, headers=_auth(tok), json={"address": "10.61.0.70", "hostname": _long_name()}
    )
    assert bad.status_code == 422, bad.text
    assert "253" in bad.json()["detail"]
    assert (zone in bad.json()["detail"]) is can_read_zone

    made = await client.post(
        url, headers=admin_headers, json={"address": "10.61.0.71", "hostname": "ok"}
    )
    assert made.status_code == 201, made.text
    bad = await client.put(
        f"/api/v1/ipam/addresses/{made.json()['id']}",
        headers=_auth(tok),
        json={"hostname": _long_name()},
    )
    assert bad.status_code == 422, bad.text
    assert "253" in bad.json()["detail"]
    assert (zone in bad.json()["detail"]) is can_read_zone


@pytest.mark.asyncio
@pytest.mark.parametrize("can_read_zone", [False, True])
async def test_portal_ip_request_refusal_names_zone_only_to_a_reader(
    client: AsyncClient, db_session: AsyncSession, can_read_zone: bool
) -> None:
    from app.services.ai import operations
    from tests.test_self_service_requests import (
        BARE_REQUESTER_PERMS,
        MODULE,
        _auth,
        _enable_module,
        _user,
    )

    scope_id, _ = await _setup(db_session)
    zone = await _zone_name(db_session, scope_id)
    scope = await db_session.get(DHCPScope, scope_id)
    perms = [
        *BARE_REQUESTER_PERMS,
        {"action": "read", "resource_type": "subnet"},
        *(_READ_ZONES if can_read_zone else []),
    ]
    await _enable_module(db_session, MODULE)
    user, tok = await _user(db_session, name="req", permissions=perms)
    await db_session.refresh(user, ["groups"])
    await db_session.commit()
    payload = {
        "subnet_id": str(scope.subnet_id),
        "address": "10.61.0.72",
        "hostname": _long_name(),
    }
    from fastapi import HTTPException

    from app.services.ai.operations import _validate_submit_create_ip_address

    op = operations.get_operation("create_ip_address")
    with pytest.raises(HTTPException) as exc:
        await _validate_submit_create_ip_address(db_session, user, op.args_model(**payload))
    assert exc.value.status_code == 422 and "253" in exc.value.detail
    assert (zone in exc.value.detail) is can_read_zone

    resp = await client.post(
        "/api/v1/requests",
        headers=_auth(tok),
        json={"kind": "ip_address", "args": payload, "justification": "please"},
    )
    assert resp.status_code in (400, 422), resp.text
    assert "253" in resp.json()["detail"]
    assert (zone in resp.json()["detail"]) is can_read_zone


# ── later reads of the same refusals: stored error, re-preview, import ────


@pytest.mark.asyncio
@pytest.mark.parametrize("can_read_zone", [False, True])
async def test_portal_ip_request_preview_and_stored_error_name_zone_only_to_a_reader(
    client: AsyncClient, db_session: AsyncSession, can_read_zone: bool
) -> None:
    from app.services.ai import operations
    from tests.test_self_service_requests import (
        BARE_REQUESTER_PERMS,
        MODULE,
        _auth,
        _enable_module,
        _user,
    )

    scope_id, _ = await _setup(db_session)
    zone = await _zone_name(db_session, scope_id)
    scope = await db_session.get(DHCPScope, scope_id)
    subnet = await db_session.get(Subnet, scope.subnet_id)
    zone_id = subnet.dns_zone_id
    subnet_id = subnet.id
    perms = [
        *BARE_REQUESTER_PERMS,
        {"action": "read", "resource_type": "subnet"},
        *(_READ_ZONES if can_read_zone else []),
    ]
    await _enable_module(db_session, MODULE)
    user, tok = await _user(db_session, name="req", permissions=perms)
    _, appr = await _user(
        db_session,
        name="appr",
        permissions=[
            {"action": "approve", "resource_type": "change_request"},
            {"action": "read", "resource_type": "change_request"},
            {"action": "write", "resource_type": "subnet"},
            {"action": "read", "resource_type": "subnet"},
            {"action": "write", "resource_type": "ip_address"},
            {"action": "read", "resource_type": "ip_address"},
            *_READ_ZONES,
        ],
    )
    await db_session.refresh(user, ["groups"])
    subnet.dns_zone_id = None  # unbound at submit, bound before the approval
    await db_session.commit()

    # The preview refuses a name the zone cannot hold, naming the zone only to a reader.
    subnet.dns_zone_id = zone_id
    await db_session.commit()
    op = operations.get_operation("create_ip_address")
    long_args = op.args_model(subnet_id=str(subnet_id), address="10.61.0.73", hostname=_long_name())
    preview = await op.preview(db_session, user, long_args)
    assert not preview.ok and "253" in preview.detail
    assert (zone in preview.detail) is can_read_zone
    ok_args = op.args_model(subnet_id=str(subnet_id), address="10.61.0.74", hostname="web")
    preview = await op.preview(db_session, user, ok_args)
    assert preview.ok
    assert (zone in (preview.preview_text or "")) is can_read_zone

    # Stored error: submit while unbound, bind, approve, read as the requester.
    subnet.dns_zone_id = None
    await db_session.commit()
    payload = {"subnet_id": str(subnet_id), "address": "10.61.0.75", "hostname": _long_name()}
    sub = await client.post(
        "/api/v1/requests",
        headers=_auth(tok),
        json={"kind": "ip_address", "args": payload, "justification": "please"},
    )
    assert sub.status_code == 201, sub.text
    rid = sub.json()["id"]
    subnet.dns_zone_id = zone_id
    await db_session.commit()
    resp = await client.post(
        f"/api/v1/requests/{rid}/approve", headers=_auth(appr), json={"decision_note": "ok"}
    )
    assert resp.status_code in (200, 422), resp.text
    got = await client.get(f"/api/v1/requests/{rid}", headers=_auth(tok))
    assert got.json()["state"] == "failed", got.text
    assert "253" in got.json()["error"]
    # The stored error is read by every approver too, so it names no zone,
    # even for a requester who can read it.
    assert zone not in got.json()["error"]
    listed = await client.get("/api/v1/requests", headers=_auth(tok))
    assert zone not in listed.text
    _, other = await _user(
        db_session,
        name="appr2",
        permissions=[
            {"action": "approve", "resource_type": "change_request"},
            {"action": "read", "resource_type": "change_request"},
            {"action": "read", "resource_type": "subnet"},
        ],
    )
    await db_session.commit()
    for url in (f"/api/v1/requests/{rid}", "/api/v1/requests"):
        seen = await client.get(url, headers=_auth(other))
        assert seen.status_code == 200, seen.text
        assert "253" in seen.text and zone not in seen.text


@pytest.mark.asyncio
@pytest.mark.parametrize("can_read_zone", [False, True])
async def test_address_import_skip_reason_names_zone_only_to_a_reader(
    db_session: AsyncSession, can_read_zone: bool
) -> None:
    from app.services.ipam_io.importer import commit_address_import
    from app.services.ipam_io.parser import ParsedPayload
    from tests.test_self_service_requests import _user

    scope_id, _ = await _setup(db_session)
    zone = await _zone_name(db_session, scope_id)
    scope = await db_session.get(DHCPScope, scope_id)
    perms = _IPAM_WRITER + (_READ_ZONES if can_read_zone else [])
    user, _ = await _user(db_session, name="imp", permissions=perms)
    await db_session.refresh(user, ["groups"])
    await db_session.commit()
    result = await commit_address_import(
        db_session,
        ParsedPayload(
            addresses=[{"address": "10.61.0.80", "hostname": _long_name(), "status": "allocated"}]
        ),
        current_user=user,
        subnet_id=scope.subnet_id,
        strategy="skip",
    )
    assert result.errors, result
    assert any("253" in e for e in result.errors)
    assert (zone in " ".join(result.errors)) is can_read_zone


@pytest.mark.asyncio
@pytest.mark.parametrize("approver_reads_zone", [False, True])
async def test_approved_request_preview_text_names_zone_only_to_a_reader(
    client: AsyncClient, db_session: AsyncSession, approver_reads_zone: bool
) -> None:
    from tests.test_self_service_requests import (
        BARE_REQUESTER_PERMS,
        MODULE,
        _auth,
        _enable_module,
        _user,
    )

    scope_id, _ = await _setup(db_session)
    zone = await _zone_name(db_session, scope_id)
    scope = await db_session.get(DHCPScope, scope_id)
    subnet_id = scope.subnet_id
    await _enable_module(db_session, MODULE)
    _, tok = await _user(
        db_session,
        name="req",
        permissions=[*BARE_REQUESTER_PERMS, {"action": "read", "resource_type": "subnet"}],
    )
    _, appr = await _user(
        db_session,
        name="appr",
        permissions=[
            {"action": "approve", "resource_type": "change_request"},
            {"action": "read", "resource_type": "change_request"},
            {"action": "write", "resource_type": "subnet"},
            {"action": "read", "resource_type": "subnet"},
            {"action": "write", "resource_type": "ip_address"},
            {"action": "read", "resource_type": "ip_address"},
            *(_READ_ZONES if approver_reads_zone else []),
        ],
    )
    await db_session.commit()
    sub = await client.post(
        "/api/v1/requests",
        headers=_auth(tok),
        json={
            "kind": "ip_address",
            "args": {"subnet_id": str(subnet_id), "address": "10.61.0.90", "hostname": "web"},
            "justification": "please",
        },
    )
    assert sub.status_code == 201, sub.text
    rid = sub.json()["id"]
    assert zone not in sub.json()["preview_text"]

    pending = await client.get(f"/api/v1/requests/{rid}/current-preview", headers=_auth(appr))
    assert (zone in pending.json()["preview_text"]) is approver_reads_zone

    done = await client.post(
        f"/api/v1/requests/{rid}/approve", headers=_auth(appr), json={"decision_note": "ok"}
    )
    assert done.status_code == 200, done.text
    assert done.json()["state"] == "executed", done.json()

    for headers in (_auth(tok), _auth(appr)):
        got = await client.get(f"/api/v1/requests/{rid}", headers=headers)
        assert got.status_code == 200, got.text
        assert "web" in got.json()["preview_text"]
        assert zone not in got.json()["preview_text"]
        cur = await client.get(f"/api/v1/requests/{rid}/current-preview", headers=headers)
        assert zone not in cur.json()["preview_text"]
    listed = await client.get("/api/v1/requests", headers=_auth(tok))
    assert zone not in listed.text


@pytest.mark.asyncio
async def test_stored_request_text_never_names_zone_a_reading_requester_can_read(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from tests.test_self_service_requests import (
        BARE_REQUESTER_PERMS,
        MODULE,
        _auth,
        _enable_module,
        _user,
    )

    scope_id, _ = await _setup(db_session)
    zone = await _zone_name(db_session, scope_id)
    scope = await db_session.get(DHCPScope, scope_id)
    subnet_id = scope.subnet_id
    await _enable_module(db_session, MODULE)
    _, tok = await _user(
        db_session,
        name="req",
        permissions=[
            *BARE_REQUESTER_PERMS,
            {"action": "read", "resource_type": "subnet"},
            *_READ_ZONES,
        ],
    )
    _, appr = await _user(
        db_session,
        name="appr",
        permissions=[
            {"action": "approve", "resource_type": "change_request"},
            {"action": "read", "resource_type": "change_request"},
            {"action": "write", "resource_type": "subnet"},
            {"action": "read", "resource_type": "subnet"},
            {"action": "write", "resource_type": "ip_address"},
            {"action": "read", "resource_type": "ip_address"},
        ],
    )
    await db_session.commit()
    sub = await client.post(
        "/api/v1/requests",
        headers=_auth(tok),
        json={
            "kind": "ip_address",
            "args": {"subnet_id": str(subnet_id), "address": "10.61.0.91", "hostname": "web"},
            "justification": "please",
        },
    )
    assert sub.status_code == 201, sub.text
    rid = sub.json()["id"]
    assert zone not in sub.text

    async def approver_sees() -> list[str]:
        by_id = await client.get(f"/api/v1/requests/{rid}", headers=_auth(appr))
        listed = await client.get("/api/v1/requests", headers=_auth(appr))
        assert by_id.status_code == 200 and listed.status_code == 200
        return [by_id.text, listed.text]

    assert all(zone not in t for t in await approver_sees())
    # The requester, who can read the zone, still sees it named in their own live preview.
    mine = await client.get(f"/api/v1/requests/{rid}/current-preview", headers=_auth(tok))
    assert zone in mine.json()["preview_text"]

    done = await client.post(
        f"/api/v1/requests/{rid}/approve", headers=_auth(appr), json={"decision_note": "ok"}
    )
    assert done.status_code == 200, done.text
    assert zone not in done.text
    assert all(zone not in t for t in await approver_sees())
    assert zone not in (await client.get(f"/api/v1/requests/{rid}", headers=_auth(tok))).text


@pytest.mark.asyncio
@pytest.mark.parametrize("can_read_zone", [False, True])
async def test_collision_refusals_name_zone_only_to_a_reader(
    db_session: AsyncSession, can_read_zone: bool
) -> None:
    from fastapi import HTTPException

    from app.models.ipam import IPAddress
    from app.services.ai.operations import (
        CreateIPAddressArgs,
        _address_request_refusal,
        _describe_address_warnings,
    )
    from tests.test_self_service_requests import _user

    scope_id, _ = await _setup(db_session)
    zone = await _zone_name(db_session, scope_id)
    scope = await db_session.get(DHCPScope, scope_id)
    subnet = await db_session.get(Subnet, scope.subnet_id)
    zone_id = uuid.UUID(str(subnet.dns_zone_id))
    db_session.add(
        IPAddress(
            subnet_id=subnet.id,
            address="10.61.0.40",
            status="allocated",
            hostname="taken",
            forward_zone_id=zone_id,
        )
    )
    perms = _IPAM_WRITER + (_READ_ZONES if can_read_zone else [])
    user, _ = await _user(db_session, name="col", permissions=perms)
    await db_session.refresh(user, ["groups"])
    await db_session.commit()

    refusal = await _address_request_refusal(
        db_session,
        subnet,
        CreateIPAddressArgs(subnet_id=str(subnet.id), address="10.61.0.41", hostname="taken"),
        user,
    )
    assert isinstance(refusal, HTTPException)
    assert "taken" in refusal.detail
    assert (zone in refusal.detail) is can_read_zone

    text = _describe_address_warnings(
        [
            {
                "type": "public_facing_private_ip",
                "address": "10.61.0.41",
                "zone": zone,
                "group": "pub",
            }
        ],
        subnet,
        user,
        zone_id,
    )
    assert (zone in text) is can_read_zone
    assert "public-facing" in text


@pytest.mark.asyncio
@pytest.mark.parametrize("can_read_zone", [False, True])
async def test_public_facing_confirm_prompt_carries_no_zone_id(
    client: AsyncClient, db_session: AsyncSession, can_read_zone: bool
) -> None:
    from app.models.dns import DNSServerGroup
    from tests.test_self_service_requests import _auth, _user

    scope_id, _ = await _setup(db_session)
    scope = await db_session.get(DHCPScope, scope_id)
    subnet = await db_session.get(Subnet, scope.subnet_id)
    zone_row = await db_session.get(DNSZone, uuid.UUID(str(subnet.dns_zone_id)))
    group = await db_session.get(DNSServerGroup, zone_row.group_id)
    group.is_public_facing = True
    perms = _IPAM_WRITER + (_READ_ZONES if can_read_zone else [])
    _, tok = await _user(db_session, name="pub", permissions=perms)
    await db_session.commit()
    resp = await client.post(
        f"/api/v1/ipam/subnets/{subnet.id}/addresses",
        headers=_auth(tok),
        json={"address": "10.61.0.44", "hostname": "pubhost", "status": "allocated"},
    )
    assert resp.status_code == 409, resp.text
    warning = next(
        w for w in resp.json()["detail"]["warnings"] if w.get("type") == "public_facing_private_ip"
    )
    # The confirm prompt's payload is what it was before #5258: no zone id added.
    assert "zone_id" not in warning


@pytest.mark.asyncio
async def test_public_facing_failure_stored_on_a_request_names_no_zone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.models.dns import DNSServerGroup
    from tests.test_self_service_requests import (
        BARE_REQUESTER_PERMS,
        MODULE,
        _auth,
        _enable_module,
        _user,
    )

    scope_id, admin = await _setup(db_session)
    zone = await _zone_name(db_session, scope_id)
    scope = await db_session.get(DHCPScope, scope_id)
    subnet = await db_session.get(Subnet, scope.subnet_id)
    zone_row = await db_session.get(DNSZone, uuid.UUID(str(subnet.dns_zone_id)))
    group_id = zone_row.group_id
    await _enable_module(db_session, MODULE)
    _, tok = await _user(
        db_session,
        name="req",
        permissions=[*BARE_REQUESTER_PERMS, {"action": "read", "resource_type": "subnet"}],
    )
    await db_session.commit()
    sub = await client.post(
        "/api/v1/requests",
        headers=_auth(tok),
        json={
            "kind": "ip_address",
            "args": {"subnet_id": str(subnet.id), "address": "10.61.0.45", "hostname": "pubreq"},
            "justification": "please",
        },
    )
    assert sub.status_code == 201, sub.text
    rid = sub.json()["id"]
    # The zone's group is marked public-facing after the submit.
    group = await db_session.get(DNSServerGroup, group_id)
    group.is_public_facing = True
    await db_session.commit()
    done = await client.post(
        f"/api/v1/requests/{rid}/approve", headers=admin, json={"decision_note": "ok"}
    )
    assert done.status_code in (200, 409, 422), done.text
    got = await client.get(f"/api/v1/requests/{rid}", headers=_auth(tok))
    assert got.json()["state"] == "failed", got.text
    assert "public-facing" in got.json()["error"]
    assert zone not in got.text


def test_zone_free_wording_ends_with_its_block_even_on_an_error() -> None:
    from app.services.ai import operations

    with pytest.raises(RuntimeError):
        with operations.previewing_for_requester(zone_free=True):
            with operations.previewing_zone_free():
                raise RuntimeError("boom")
    assert operations._PREVIEW_ZONE_FREE.get() is False
    assert operations.preview_is_for_requester() is False
