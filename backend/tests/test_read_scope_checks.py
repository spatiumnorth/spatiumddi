"""What a wildcard or single-type reader is offered: packet captures, tag
suggestions, and the Copilot steps the REST API keeps to superadmins."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import explicit_grant_allows
from app.core.security import create_access_token, hash_password
from app.models.ai import AIOperationProposal
from app.models.auth import Group, Role, User
from app.models.dns import DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.pcap import PacketCapture
from app.services.ai import operations
from app.services.ai.tools import REGISTRY
from app.services.ai.tools.base import tool_callable_by, tool_permission_allows

pytestmark = pytest.mark.asyncio


async def _user(
    db: AsyncSession, grants: list[tuple[str, str]], *, superadmin: bool = False
) -> tuple[User, dict[str, str]]:
    uid = uuid.uuid4().hex[:8]
    user = User(
        username=f"u-{uid}",
        email=f"{uid}@example.test",
        display_name="U",
        hashed_password=hash_password("x"),
        is_superadmin=superadmin,
    )
    db.add(user)
    if grants:
        role = Role(
            name=f"r-{uid}",
            description="",
            permissions=[{"action": a, "resource_type": t} for a, t in grants],
        )
        group = Group(name=f"g-{uid}", description="")
        group.roles = [role]
        group.users = [user]
        db.add_all([role, group])
    await db.commit()
    await db.refresh(user, ["groups"])
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


# ── Packet captures ──────────────────────────────────────────────────


async def _capture(db: AsyncSession, tmp_path: Any) -> PacketCapture:
    artifact = tmp_path / "c.pcap"
    artifact.write_bytes(b"\xd4\xc3\xb2\xa1bytes")
    row = PacketCapture(
        vantage_kind="server",
        interface="eth0",
        status="completed",
        pcap_path=str(artifact),
        pcap_size_bytes=artifact.stat().st_size,
    )
    db.add(row)
    await db.commit()
    return row


@pytest.mark.parametrize("grants", [[("read", "*")], [("admin", "*")]])
async def test_wildcard_type_does_not_reach_captures(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Any, grants: list[tuple[str, str]]
) -> None:
    cap = await _capture(db_session, tmp_path)
    user, headers = await _user(db_session, grants)

    for path in ("interfaces", "captures", f"captures/{cap.id}", f"captures/{cap.id}/download"):
        r = await client.get(f"/api/v1/pcap/{path}", headers=headers)
        assert r.status_code == 403, f"{path}: {r.status_code}"
    r = await client.delete(f"/api/v1/pcap/captures/{cap.id}", headers=headers)
    assert r.status_code == 403
    r = await client.post(
        "/api/v1/pcap/captures/bulk-delete",
        json={"capture_ids": [str(cap.id)]},
        headers=headers,
    )
    assert r.status_code == 403

    for name in ("find_packet_captures", "count_packet_captures", "get_packet_capture"):
        tool = REGISTRY.get(name)
        assert tool is not None
        assert not tool_callable_by(user, tool), name
    with pytest.raises(operations.OperationPermissionError):
        operations.enforce_operation_permission(
            user, operations.get_operation("run_packet_capture")
        )


@pytest.mark.parametrize(
    ("grants", "superadmin"),
    [
        ([], True),
        ([("*", "*")], False),  # the builtin Superadmin role, as an LDAP user holds it
        ([("admin", "manage_packet_capture")], False),  # Network Editor
        ([("read", "manage_packet_capture")], False),
        ([("read", "*"), ("read", "manage_packet_capture")], False),
    ],
)
async def test_named_grant_and_superadmins_still_read_captures(
    client: AsyncClient,
    db_session: AsyncSession,
    tmp_path: Any,
    grants: list[tuple[str, str]],
    superadmin: bool,
) -> None:
    cap = await _capture(db_session, tmp_path)
    user, headers = await _user(db_session, grants, superadmin=superadmin)

    for path in ("captures", f"captures/{cap.id}", f"captures/{cap.id}/download"):
        r = await client.get(f"/api/v1/pcap/{path}", headers=headers)
        assert r.status_code == 200, f"{path}: {r.text}"
    assert tool_permission_allows(user, ("read", "manage_packet_capture"))


async def test_superadmin_role_rule_is_not_extended_to_the_e911_trail(
    db_session: AsyncSession,
) -> None:
    user, _ = await _user(db_session, [("*", "*")])
    assert explicit_grant_allows(user, "read", "manage_packet_capture")
    assert not explicit_grant_allows(user, "read", "e911_resolution_log")


# ── Tag suggestions ──────────────────────────────────────────────────


async def _tagged(db: AsyncSession) -> None:
    space = IPSpace(name="tag-space", tags={"spacekey": "space-value"})
    db.add(space)
    await db.flush()
    block = IPBlock(
        space_id=space.id,
        network="10.91.0.0/16",
        name="b",
        tags={"blockkey": "block-value"},
    )
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        network="10.91.1.0/24",
        name="s",
        tags={"subnetkey": "subnet-value"},
    )
    db.add(subnet)
    await db.flush()
    db.add(IPAddress(subnet_id=subnet.id, address="10.91.1.5", tags={"addrkey": "addr-value"}))
    await db.commit()


_VALUES = {
    "spacekey": "space-value",
    "blockkey": "block-value",
    "subnetkey": "subnet-value",
    "addrkey": "addr-value",
}


@pytest.mark.parametrize(
    ("grants", "keys"),
    [
        ([("read", "ip_space")], {"spacekey"}),
        ([("read", "ip_block")], {"blockkey"}),
        # A subnet's own address list shows its addresses.
        ([("read", "subnet")], {"subnetkey", "addrkey"}),
        ([("read", "ip_address")], {"addrkey"}),
        ([("read", "*")], set(_VALUES)),
    ],
)
async def test_tags_come_only_from_readable_types(
    client: AsyncClient,
    db_session: AsyncSession,
    grants: list[tuple[str, str]],
    keys: set[str],
) -> None:
    await _tagged(db_session)
    _, headers = await _user(db_session, grants)

    r = await client.get("/api/v1/tags/keys", headers=headers)
    assert r.status_code == 200, r.text
    assert set(r.json()["keys"]) == keys
    for key, value in _VALUES.items():
        r = await client.get("/api/v1/tags/values", params={"key": key}, headers=headers)
        assert r.json()["values"] == ([value] if key in keys else []), key


async def test_tags_of_rows_in_the_trash_are_not_offered(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _tagged(db_session)
    _, headers = await _user(db_session, [], superadmin=True)
    subnet = (await db_session.execute(select(Subnet))).scalar_one()
    r = await client.delete(f"/api/v1/ipam/subnets/{subnet.id}?force=true", headers=headers)
    assert r.status_code == 204, r.text

    r = await client.get("/api/v1/tags/keys", headers=headers)
    assert set(r.json()["keys"]) == {"spacekey", "blockkey"}
    r = await client.get("/api/v1/tags/values", params={"key": "addrkey"}, headers=headers)
    assert r.json()["values"] == []


# ── Copilot steps the REST API keeps to superadmins ──────────────────


async def _proposal(
    db: AsyncSession, user: User, operation: str, args: dict
) -> AIOperationProposal:
    row = AIOperationProposal(
        session_id=None,
        user_id=user.id,
        operation=operation,
        args=args,
        preview_text="preview",
        expires_at=operations.expires_at_default(),
    )
    db.add(row)
    await db.commit()
    return row


async def _dns_group(db: AsyncSession) -> DNSServerGroup:
    group = DNSServerGroup(name=f"grp-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.commit()
    return group


def _zone_args(group: DNSServerGroup, *, dnssec: bool) -> operations.CreateDNSZoneArgs:
    return operations.CreateDNSZoneArgs(
        name="signed.example.test", group_id=str(group.id), dnssec_enabled=dnssec
    )


async def _zone_count(db: AsyncSession) -> int:
    return int(await db.scalar(select(func.count()).select_from(DNSZone)) or 0)


async def test_copilot_zone_create_with_dnssec_needs_a_superadmin(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    group = await _dns_group(db_session)
    editor, headers = await _user(db_session, [("admin", "dns_zone")])
    args = _zone_args(group, dnssec=True)
    op = operations.get_operation("create_dns_zone")
    assert op is not None

    preview = await op.preview(db_session, editor, args)
    assert not preview.ok
    assert preview.detail == "Superadmin required to change DNSSEC signing"

    row = await _proposal(db_session, editor, "create_dns_zone", args.model_dump())
    r = await client.post(f"/api/v1/ai/proposals/{row.id}/apply", headers=headers)
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == "Superadmin required to change DNSSEC signing"
    assert await _zone_count(db_session) == 0


@pytest.mark.parametrize(("superadmin", "dnssec"), [(False, False), (True, True)])
async def test_copilot_zone_create_still_allowed(
    client: AsyncClient, db_session: AsyncSession, superadmin: bool, dnssec: bool
) -> None:
    group = await _dns_group(db_session)
    user, headers = await _user(db_session, [("admin", "dns_zone")], superadmin=superadmin)
    args = _zone_args(group, dnssec=dnssec)
    op = operations.get_operation("create_dns_zone")
    assert op is not None

    assert (await op.preview(db_session, user, args)).ok
    row = await _proposal(db_session, user, "create_dns_zone", args.model_dump())
    r = await client.post(f"/api/v1/ai/proposals/{row.id}/apply", headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True, r.text
    assert await _zone_count(db_session) == 1


@pytest.mark.parametrize("name", ["approve_appliance", "assign_appliance_role"])
async def test_copilot_appliance_steps_need_a_superadmin(
    db_session: AsyncSession, name: str
) -> None:
    op = operations.get_operation(name)
    assert op is not None
    operator, _ = await _user(db_session, [("admin", "appliance")])
    with pytest.raises(operations.OperationPermissionError):
        operations.enforce_operation_permission(operator, op)
    for grants, flag in (([], True), ([("*", "*")], False)):
        boss, _ = await _user(db_session, grants, superadmin=flag)
        operations.enforce_operation_permission(boss, op)
