"""Decommission host (#4493): preview a host's footprint, then remove it.

The commit removes rows only through the existing delete route handlers, so
the assertions are on what those leave behind: the address orphaned, its own
records deleted until a Restore re-creates them, other records in the Trash,
the reservation and MAC block gone, one request id on every audit row.
"""

from __future__ import annotations

import uuid

import pytest
from fastapi import HTTPException
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import Group, Role, User
from app.models.dhcp import DHCPMACBlock, DHCPScope, DHCPServerGroup, DHCPStaticAssignment
from app.models.dns import DNSRecord
from app.models.ipam import IPAddress
from tests.test_ipam_alias_cname_exclusive_2080 import _alloc, _setup

MAC = "aa:bb:cc:00:44:93"
FP = "/api/v1/ipam/host-footprint"


class _Ref:
    """An id that survives the session's expire-on-commit."""

    def __init__(self, id: uuid.UUID) -> None:
        self.id = id


async def _host(client: AsyncClient, db: AsyncSession):  # type: ignore[no-untyped-def]
    """A host with two addresses (same MAC), a CNAME at its name, a loose
    reservation and a MAC block."""
    headers, sid, zone = await _setup(client, db)
    a = await _alloc(client, headers, sid, "10.98.5.10", "web", mac_address=MAC)
    assert a.status_code == 201, a.text
    b = await _alloc(client, headers, sid, "10.98.5.11", "web-mgmt", mac_address=MAC, force=True)
    assert b.status_code == 201, b.text
    cname = DNSRecord(
        zone_id=zone.id,
        name="www",
        fqdn=f"www.{zone.name}",
        record_type="CNAME",
        value=f"web.{zone.name}",
    )
    dhcp_grp = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db.add_all([cname, dhcp_grp])
    await db.flush()
    scope = DHCPScope(group_id=dhcp_grp.id, subnet_id=uuid.UUID(sid), is_active=True)
    db.add(scope)
    await db.flush()
    static = DHCPStaticAssignment(
        scope_id=scope.id, ip_address="10.98.5.12", mac_address=MAC, hostname="web-old"
    )
    block = DHCPMACBlock(group_id=dhcp_grp.id, mac_address=MAC, reason="other")
    db.add_all([static, block])
    await db.flush()
    refs = [_Ref(x.id) for x in (cname, static, block)]
    await db.commit()
    return headers, sid, zone, a.json(), b.json(), *refs


def _by_kind(items: list[dict]) -> dict[str, list[dict]]:  # type: ignore[type-arg]
    out: dict[str, list[dict]] = {}  # type: ignore[type-arg]
    for i in items:
        out.setdefault(i["kind"], []).append(i)
    return out


@pytest.mark.asyncio
async def test_preview_finds_everything_tied_to_the_host(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _sid, _zone, a, b, cname, static, block = await _host(client, db_session)
    r = await client.get(FP, headers=headers, params={"address_id": a["id"]})
    assert r.status_code == 200, r.text
    kinds = _by_kind(r.json()["items"])
    assert {i["id"] for i in kinds["ip_address"]} == {a["id"], b["id"]}
    rec_ids = {i["id"] for i in kinds["dns_record"]}
    assert str(cname.id) in rec_ids
    # Each address's own A record is listed and marked as removed with it.
    own = [i for i in kinds["dns_record"] if i["implicit_with"]]
    assert {i["implicit_with"] for i in own} == {a["id"], b["id"]}
    assert not any(i["selectable"] for i in own)
    assert [i["id"] for i in kinds["dhcp_static"]] == [str(static.id)]
    assert [i["id"] for i in kinds["dhcp_mac_block"]] == [str(block.id)]
    assert kinds["dhcp_static"][0]["recoverable"] is False
    # The CNAME is its own action.
    assert next(i for i in kinds["dns_record"] if i["id"] == str(cname.id))["selectable"] is True

    # The same host from its MAC and from its name.
    by_mac = await client.get(FP, headers=headers, params={"mac": MAC})
    assert {i["id"] for i in by_mac.json()["items"]} == {i["id"] for i in r.json()["items"]}
    by_name = await client.get(FP, headers=headers, params={"hostname": "web"})
    assert str(cname.id) in {i["id"] for i in by_name.json()["items"]}
    assert (await client.get(FP, headers=headers)).status_code == 422
    assert (await client.get(FP, headers=headers, params={"mac": "zz"})).status_code == 422


def _sel(items: list[dict], *, skip: set[str] = frozenset()) -> list[dict]:  # type: ignore[type-arg]
    return [
        {"kind": i["kind"], "id": i["id"], "version": i["version"]}
        for i in items
        if i["id"] not in skip and (i["selectable"] or i["implicit_with"])
    ]


@pytest.mark.asyncio
async def test_commit_removes_through_the_normal_paths(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _sid, _zone, a, b, cname, static, block = await _host(client, db_session)
    items = (await client.get(FP, headers=headers, params={"address_id": a["id"]})).json()["items"]
    r = await client.post(
        f"{FP}/decommission",
        headers=headers,
        json={"address_id": a["id"], "items": _sel(items)},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["failed"] == 0 and body["deleted"] == 5, body
    assert {x["status"] for x in body["results"]} == {"deleted", "removed_with_address"}

    db_session.expire_all()
    for ip_id in (a["id"], b["id"]):
        row = await db_session.get(IPAddress, uuid.UUID(ip_id))
        assert row is not None and row.status == "orphan"  # Restorable on the row
    live = (await db_session.execute(select(DNSRecord.id))).scalars().all()
    assert str(cname.id) not in {str(i) for i in live}
    trashed = (
        await db_session.execute(
            select(DNSRecord)
            .where(DNSRecord.id == cname.id)
            .execution_options(include_deleted=True, populate_existing=True)
        )
    ).scalar_one()
    assert trashed.deleted_at is not None
    assert await db_session.get(DHCPMACBlock, block.id) is None
    assert (
        await db_session.execute(
            select(DHCPStaticAssignment.id).where(DHCPStaticAssignment.id == static.id)
        )
    ).first() is None

    # One correlation id across the per-row audit rows, plus the summary.
    rows = (
        (
            await db_session.execute(
                select(AuditLog).where(AuditLog.request_id == body["correlation_id"])
            )
        )
        .scalars()
        .all()
    )
    actions = {(r.action, r.resource_type) for r in rows}
    assert ("decommission_host", "ip_address") in actions
    assert ("delete", "dhcp_mac_block") in actions
    assert ("soft_delete", "dns_record") in actions
    assert ("update", "ip_address") in actions


@pytest.mark.asyncio
async def test_unticked_rows_are_left_alone(client: AsyncClient, db_session: AsyncSession) -> None:
    headers, _sid, _zone, a, _b, cname, _static, block = await _host(client, db_session)
    items = (await client.get(FP, headers=headers, params={"address_id": a["id"]})).json()["items"]
    keep = {str(cname.id), str(block.id)}
    r = await client.post(
        f"{FP}/decommission",
        headers=headers,
        json={"address_id": a["id"], "items": _sel(items, skip=keep)},
    )
    assert r.status_code == 200, r.text
    db_session.expire_all()
    assert await db_session.get(DHCPMACBlock, block.id) is not None
    assert (
        await db_session.execute(select(DNSRecord.id).where(DNSRecord.id == cname.id))
    ).first() is not None


@pytest.mark.asyncio
async def test_changed_row_refuses_everything(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _sid, _zone, a, b, _cname, _static, block = await _host(client, db_session)
    items = (await client.get(FP, headers=headers, params={"address_id": a["id"]})).json()["items"]
    sel = _sel(items)
    edit = await client.put(
        f"/api/v1/ipam/addresses/{b['id']}", headers=headers, json={"description": "moved on"}
    )
    assert edit.status_code == 200, edit.text
    r = await client.post(
        f"{FP}/decommission", headers=headers, json={"address_id": a["id"], "items": sel}
    )
    assert r.status_code == 409, r.text
    assert "changed since the preview" in r.json()["detail"]
    db_session.expire_all()
    assert await db_session.get(DHCPMACBlock, block.id) is not None
    assert (await db_session.get(IPAddress, uuid.UUID(a["id"]))).status != "orphan"  # type: ignore[union-attr]


@pytest.mark.asyncio
async def test_row_outside_the_footprint_and_implicit_row_alone_are_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _sid, _zone, a, _b, _cname, _static, block = await _host(client, db_session)
    items = (await client.get(FP, headers=headers, params={"address_id": a["id"]})).json()["items"]
    stray = {"kind": "dhcp_mac_block", "id": str(uuid.uuid4()), "version": "x"}
    r = await client.post(
        f"{FP}/decommission", headers=headers, json={"address_id": a["id"], "items": [stray]}
    )
    assert r.status_code == 409, r.text
    own = next(i for i in items if i["implicit_with"])
    r = await client.post(
        f"{FP}/decommission",
        headers=headers,
        json={
            "address_id": a["id"],
            "items": [{"kind": own["kind"], "id": own["id"], "version": own["version"]}],
        },
    )
    assert r.status_code == 422, r.text
    assert "only together with their address" in r.json()["detail"]
    db_session.expire_all()
    assert await db_session.get(DHCPMACBlock, block.id) is not None


@pytest.mark.asyncio
async def test_lease_mirror_is_locked(client: AsyncClient, db_session: AsyncSession) -> None:
    headers, _sid, _zone, a, _b, _cname, _static, _block = await _host(client, db_session)
    row = await db_session.get(IPAddress, uuid.UUID(a["id"]))
    assert row is not None
    row.auto_from_lease = True
    await db_session.commit()
    items = (await client.get(FP, headers=headers, params={"address_id": a["id"]})).json()["items"]
    me = next(i for i in items if i["id"] == a["id"])
    assert me["selectable"] is False and me["refusal_kind"] == "locked"
    r = await client.post(
        f"{FP}/decommission",
        headers=headers,
        json={
            "address_id": a["id"],
            "items": [{"kind": "ip_address", "id": a["id"], "version": me["version"]}],
        },
    )
    assert r.status_code == 422, r.text
    assert "dynamic DHCP lease" in r.json()["detail"]


@pytest.mark.asyncio
async def test_one_failing_row_is_reported_and_the_rest_apply(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers, _sid, _zone, a, _b, cname, _static, block = await _host(client, db_session)
    items = (await client.get(FP, headers=headers, params={"address_id": a["id"]})).json()["items"]

    async def boom(*_a: object, **_k: object) -> None:
        raise HTTPException(status_code=502, detail="provider refused")

    monkeypatch.setattr("app.api.v1.dns.router.delete_record", boom)
    r = await client.post(
        f"{FP}/decommission",
        headers=headers,
        json={"address_id": a["id"], "items": _sel(items)},
    )
    assert r.status_code == 200, r.text
    failed = [x for x in r.json()["results"] if x["status"] == "failed"]
    assert [x["id"] for x in failed] == [str(cname.id)]
    assert failed[0]["detail"] == "provider refused"
    db_session.expire_all()
    assert await db_session.get(DHCPMACBlock, block.id) is None
    assert (await db_session.get(IPAddress, uuid.UUID(a["id"]))).status == "orphan"  # type: ignore[union-attr]


async def _user(db: AsyncSession, perms: list[dict[str, str]]) -> dict[str, str]:
    u = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Test",
        hashed_password=hash_password("x"),
        is_superadmin=False,
    )
    db.add(u)
    await db.flush()
    role = Role(name=f"r-{uuid.uuid4().hex[:6]}", description="", permissions=perms)
    db.add(role)
    await db.flush()
    group = Group(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    group.roles = [role]
    group.users = [u]
    db.add(group)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


@pytest.mark.asyncio
async def test_preview_shows_only_what_the_caller_can_read(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _h, _sid, _zone, a, _b, cname, static, block = await _host(client, db_session)
    reader = await _user(
        db_session,
        [
            {"action": "read", "resource_type": "subnet"},
            {"action": "read", "resource_type": "dns_record"},
        ],
    )
    r = await client.get(FP, headers=reader, params={"address_id": a["id"]})
    assert r.status_code == 200, r.text
    kinds = _by_kind(r.json()["items"])
    assert "dhcp_static" not in kinds and "dhcp_mac_block" not in kinds
    assert all(not i["selectable"] for i in kinds["ip_address"])
    assert kinds["dns_record"]

    blind = await _user(db_session, [{"action": "read", "resource_type": "dns_record"}])
    assert (await client.get(FP, headers=blind, params={"address_id": a["id"]})).status_code == 403
    scoped_elsewhere = await _user(
        db_session,
        [{"action": "read", "resource_type": "subnet", "resource_id": str(uuid.uuid4())}],
    )
    # A grant scoped to one subnet does not reach this route at all.
    r = await client.get(FP, headers=scoped_elsewhere, params={"address_id": a["id"]})
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_commit_needs_delete_on_every_selected_row(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _sid, _zone, a, _b, cname, _static, block = await _host(client, db_session)
    # Subnet delete + DNS record delete, but no delete on reservations / MAC blocks.
    partial = await _user(
        db_session,
        [
            {"action": "read", "resource_type": "*"},
            {"action": "write", "resource_type": "subnet"},
            {"action": "delete", "resource_type": "subnet"},
            {"action": "delete", "resource_type": "dns_record"},
        ],
    )
    items = (await client.get(FP, headers=partial, params={"address_id": a["id"]})).json()["items"]
    refused = [i for i in items if i["refusal_kind"] == "permission"]
    assert {i["kind"] for i in refused} >= {"dhcp_static", "dhcp_mac_block"}
    r = await client.post(
        f"{FP}/decommission",
        headers=partial,
        json={
            "address_id": a["id"],
            "items": [
                {"kind": i["kind"], "id": i["id"], "version": i["version"]}
                for i in items
                if i["selectable"] or i["implicit_with"] or i["refusal_kind"] == "permission"
            ],
        },
    )
    assert r.status_code == 403, r.text
    db_session.expire_all()
    assert await db_session.get(DHCPMACBlock, block.id) is not None
    assert (await db_session.get(IPAddress, uuid.UUID(a["id"]))).status != "orphan"  # type: ignore[union-attr]

    viewer = await _user(db_session, [{"action": "read", "resource_type": "*"}])
    r = await client.post(
        f"{FP}/decommission",
        headers=viewer,
        json={
            "address_id": a["id"],
            "items": [{"kind": "dns_record", "id": str(cname.id), "version": "x"}],
        },
    )
    assert r.status_code == 403, r.text


@pytest.mark.asyncio
async def test_copilot_tools_and_operation(client: AsyncClient, db_session: AsyncSession) -> None:
    from app.services.ai import operations
    from app.services.ai.tools.base import REGISTRY

    _h, _sid, _zone, a, _b, cname, _static, block = await _host(client, db_session)
    ff = REGISTRY.get("find_host_footprint")
    pd = REGISTRY.get("propose_decommission_host")
    assert ff is not None and pd is not None
    assert ff.default_enabled is True
    assert pd.default_enabled is False

    user = (
        (await db_session.execute(select(User).where(User.is_superadmin.is_(True))))
        .scalars()
        .first()
    )
    assert user is not None
    from app.services.ai.tools.ipam import (
        FindHostFootprintArgs,
        find_host_footprint,
        propose_decommission_host,
    )

    found = await find_host_footprint(db_session, user, FindHostFootprintArgs(address_id=a["id"]))
    assert found["count"] >= 5 and not found.get("error")
    proposal = await propose_decommission_host(
        db_session, user, FindHostFootprintArgs(address_id=a["id"])
    )
    assert proposal["kind"] == "proposal", proposal
    op = operations.get_operation("decommission_host")
    assert op is not None and op.required_permission == ("delete", "subnet")
    from app.models.ai import AIOperationProposal

    row = await db_session.get(AIOperationProposal, uuid.UUID(proposal["proposal_id"]))
    assert row is not None
    result = await op.apply(db_session, user, op.args_model.model_validate(row.args))
    assert result["failed"] == 0 and result["deleted"] >= 3
    # Only the selected host's own rows were proposed: the same-MAC address and
    # the CNAME pointing at the name are the operator's call in the dialog.
    sent = {i["id"] for i in row.args["items"]}
    assert str(cname.id) not in sent and _b["id"] not in sent
    assert a["id"] in sent
    # What the operator reads before Apply.
    assert "Addresses become orphans" in row.preview_text
    assert "addresses and DNS records go to the Trash" not in row.preview_text
    db_session.expire_all()
    assert await db_session.get(DHCPMACBlock, block.id) is None


@pytest.mark.asyncio
async def test_expanded_and_pointing_rows_start_unselected(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, _sid, _zone, a, b, cname, static, block = await _host(client, db_session)
    items = (await client.get(FP, headers=headers, params={"address_id": a["id"]})).json()["items"]
    by_id = {i["id"]: i for i in items}
    assert by_id[a["id"]]["default_selected"] is True and by_id[a["id"]]["warning"] is None
    # Found only through the shared MAC: not the selected host's own.
    assert by_id[b["id"]]["default_selected"] is False and by_id[b["id"]]["warning"]
    # A CNAME pointing at the host belongs to whoever created it.
    assert by_id[str(cname.id)]["default_selected"] is False and by_id[str(cname.id)]["warning"]
    # Reservation and MAC block on the selected host's own MAC stay ticked.
    assert by_id[str(static.id)]["default_selected"] is True
    assert by_id[str(block.id)]["default_selected"] is True
    # A name anchor that matches several addresses is not a confident anchor.
    many = (await client.get(FP, headers=headers, params={"mac": MAC})).json()["items"]
    assert not any(i["default_selected"] for i in many if i["kind"] == "ip_address")


@pytest.mark.asyncio
@pytest.mark.parametrize("shared", ["00:00:00:00:00:00", "00:00:5e:00:01:0a", "00:00:0c:07:ac:05"])
async def test_placeholder_and_virtual_macs_do_not_expand(
    client: AsyncClient, db_session: AsyncSession, shared: str
) -> None:
    headers, sid, _zone = await _setup(client, db_session)
    a = await _alloc(client, headers, sid, "10.98.5.20", "router-a", mac_address=shared)
    b = await _alloc(client, headers, sid, "10.98.5.21", "router-b", mac_address=shared, force=True)
    assert a.status_code == 201 and b.status_code == 201, (a.text, b.text)
    block_grp = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    db_session.add(block_grp)
    await db_session.flush()
    db_session.add(DHCPMACBlock(group_id=block_grp.id, mac_address=shared, reason="other"))
    await db_session.commit()
    r = await client.get(FP, headers=headers, params={"address_id": a.json()["id"]})
    assert r.status_code == 200, r.text
    ids = {i["id"] for i in r.json()["items"]}
    assert a.json()["id"] in ids and b.json()["id"] not in ids
    assert not [i for i in r.json()["items"] if i["kind"] == "dhcp_mac_block"]
    # A shared MAC cannot be the anchor either.
    assert (await client.get(FP, headers=headers, params={"mac": shared})).status_code == 422


def test_only_the_multi_address_delete_is_approval_gated() -> None:
    """The delete handlers a decommission calls are plain ones. The one gate over
    any of these types is ``bulk_delete:ip_address`` (#717), which the commit
    checks itself. A new one must be checked there before this list is edited."""
    from app.services.approvals.policy import gateable_pairs

    removed_types = {"ip_address", "dns_record", "dhcp_static", "dhcp_mac_block"}
    gated = {(a, rt) for a, rt in gateable_pairs() if rt in removed_types}
    assert gated == {("bulk_delete", "ip_address")}


@pytest.mark.asyncio
async def test_a_bulk_delete_approval_policy_is_not_bypassed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.models.change_request import ApprovalPolicy
    from tests.test_approval_workflows import _enable_module

    headers, _sid, _zone, a, b, _cname, _static, block = await _host(client, db_session)
    await _enable_module(db_session)
    db_session.add(
        ApprovalPolicy(
            name="bulk_delete:ip_address",
            resource_type="ip_address",
            action="bulk_delete",
            min_count=2,
            enabled=True,
            applies_to_superadmin=True,
            ttl_hours=168,
            is_builtin=False,
        )
    )
    await db_session.commit()
    items = (await client.get(FP, headers=headers, params={"address_id": a["id"]})).json()["items"]
    r = await client.post(
        f"{FP}/decommission", headers=headers, json={"address_id": a["id"], "items": _sel(items)}
    )
    assert r.status_code == 409, r.text
    assert "approval policy" in r.json()["detail"]
    db_session.expire_all()
    assert await db_session.get(DHCPMACBlock, block.id) is not None
    for ip_id in (a["id"], b["id"]):
        row = await db_session.get(IPAddress, uuid.UUID(ip_id))
        assert row is not None and row.status != "orphan"

    # One address is under the policy's threshold, as it is for the bulk delete.
    one = [i for i in items if i["id"] == a["id"] or i["implicit_with"] == a["id"]]
    r = await client.post(
        f"{FP}/decommission", headers=headers, json={"address_id": a["id"], "items": _sel(one)}
    )
    assert r.status_code == 200 and r.json()["failed"] == 0, r.text


@pytest.mark.asyncio
async def test_bound_token_is_refused_on_preview_and_decommission(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A subnet- or zone-bound token cannot reach rows outside its grant via a
    host footprint (found by MAC / name across subnets) or a decommission body."""
    from tests.test_token_path_scope_sweep import _owner, _token

    headers, sid, zone, a, _b, _cname, _static, _block = await _host(client, db_session)
    owner = await _owner(db_session)
    sub_tok = await _token(
        db_session, owner, [{"action": "*", "resource_type": "subnet", "resource_id": sid}]
    )
    zone_tok = await _token(
        db_session,
        owner,
        [{"action": "*", "resource_type": "dns_zone", "resource_id": str(zone.id)}],
    )
    await db_session.commit()
    for tok in (sub_tok, zone_tok):
        h = {"Authorization": f"Bearer {tok}"}
        r = await client.get(f"/api/v1/ipam/host-footprint?address_id={a['id']}", headers=h)
        assert r.status_code == 403, r.text
        r = await client.post(
            "/api/v1/ipam/host-footprint/decommission",
            json={
                "address_id": a["id"],
                "items": [{"kind": "ip_address", "id": a["id"], "version": "x"}],
            },
            headers=h,
        )
        assert r.status_code == 403, r.text
    row = await db_session.get(IPAddress, uuid.UUID(a["id"]))
    assert row is not None and row.status != "orphan"


@pytest.mark.asyncio
async def test_what_comes_back_after_a_decommission(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """What the dialog tells the operator: an address's own records are not in
    the Trash, its Restore re-creates them once, and a record removed on its own
    is in the Trash and restores from there."""
    headers, _sid, _zone, a, _b, cname, _static, _block = await _host(client, db_session)
    items = (await client.get(FP, headers=headers, params={"address_id": a["id"]})).json()["items"]
    own_ids = {
        i["id"] for i in items if i["implicit_with"] == a["id"] and i["kind"] == "dns_record"
    }
    sent = [i for i in items if i["id"] in own_ids | {a["id"], str(cname.id)}]
    r = await client.post(
        f"{FP}/decommission",
        headers=headers,
        json={"address_id": a["id"], "items": _sel(sent)},
    )
    assert r.status_code == 200 and r.json()["failed"] == 0, r.text

    trash = await client.get("/api/v1/admin/trash?type=dns_record", headers=headers)
    assert [t["id"] for t in trash.json()["items"]] == [str(cname.id)]

    async def own_records() -> list[tuple[str, str]]:
        db_session.expire_all()
        rows = await db_session.execute(
            select(DNSRecord.record_type, DNSRecord.name).where(
                DNSRecord.ip_address_id == uuid.UUID(a["id"])
            )
        )
        return sorted((t, n) for t, n in rows.all())

    assert await own_records() == []
    back = await client.put(
        f"/api/v1/ipam/addresses/{a['id']}", headers=headers, json={"status": "allocated"}
    )
    assert back.status_code == 200, back.text
    restored = await own_records()
    assert restored.count(("A", "web")) == 1 and len(restored) == len(own_ids), restored

    r = await client.post(f"/api/v1/admin/trash/dns_record/{cname.id}/restore", headers=headers)
    assert r.status_code == 200, r.text
