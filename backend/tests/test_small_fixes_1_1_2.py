"""One check for each of the small fixes #6979, #7124, #6942, #6889, #6810,
#7020, #7027 and #7058. #7066, #6696 and #7072 are checked beside the tests of
the same feature."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.bgp_looking_glass import BGPLGPeer, LookingGlassCollector
from app.models.change_request import ChangeRequest
from app.models.dhcp import DHCPLease, DHCPScope, DHCPServer, DHCPServerGroup
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.ownership import Customer
from app.services import audit_forward
from app.services.ai import operations, operations_risky
from app.services.ai.pricing import compute_cost
from app.services.approvals import service as approvals
from app.services.ipam.resize import preview_subnet_resize
from app.services.ipam.subnet_split import preview_subnet_split
from app.services.ipam_io import commit_address_import, preview_address_import
from app.services.ipam_io.parser import ParsedPayload
from app.services.looking_glass import routes_ingest


async def _admin(db: AsyncSession) -> tuple[User, dict[str, str]]:
    user = User(
        username=f"sf-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="Abel",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _subnet(db: AsyncSession, network: str = "10.66.0.0/24", **kw: Any) -> Subnet:
    space = IPSpace(name=f"sf-{uuid.uuid4().hex[:8]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id, block_id=block.id, network=network, name="s", total_ips=254, **kw
    )
    db.add(subnet)
    await db.flush()
    return subnet


# ── #6979 ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_a_taken_webhook_name_is_409_without_the_database_text(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, auth = await _admin(db_session)
    await db_session.commit()

    def body(name: str) -> dict[str, Any]:
        return {"name": name, "url": "https://192.0.2.11/h", "secret": "s3cret-fixture"}

    assert (await client.post("/api/v1/webhooks", headers=auth, json=body("a"))).status_code == 201
    other = await client.post("/api/v1/webhooks", headers=auth, json=body("b"))
    other_id = other.json()["id"]
    create = await client.post("/api/v1/webhooks", headers=auth, json=body("a"))
    await db_session.rollback()  # the test shares one session across requests
    rename = await client.put(f"/api/v1/webhooks/{other_id}", headers=auth, json={"name": "a"})
    for resp in (create, rename):
        assert resp.status_code == 409, resp.text
        assert "name" in resp.json()["detail"]
        for word in ("SQL", "parameters", "duplicate key", "IntegrityError"):
            assert word not in resp.text


# ── #7124 ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize("door", ["dns", "dhcp", "looking-glass"])
async def test_a_token_that_is_no_jwt_is_refused_with_one_label(
    client: AsyncClient, door: str
) -> None:
    resp = await client.get(
        f"/api/v1/{door}/agents/config", headers={"Authorization": "Bearer nonsense"}
    )
    assert resp.status_code == 401, resp.text
    assert resp.json()["detail"].startswith("Invalid token: ")
    assert resp.json()["detail"].count("Invalid token") == 1


# ── #6942 ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize("mirrored", ["unifi-client", "kubernetes-pod"])
async def test_a_mirrored_row_imports_again_and_no_new_one_is_made(
    db_session: AsyncSession, mirrored: str
) -> None:
    user, _ = await _admin(db_session)
    subnet = await _subnet(db_session)
    db_session.add(IPAddress(subnet_id=subnet.id, address="10.66.0.10", status=mirrored))
    db_session.add(IPAddress(subnet_id=subnet.id, address="10.66.0.11", status="allocated"))
    await db_session.flush()
    payload = ParsedPayload(
        addresses=[
            {"address": "10.66.0.10", "status": mirrored, "description": "edited"},
            # A status the sync alone writes: neither set on a row nor created.
            {"address": "10.66.0.11", "status": mirrored},
            {"address": "10.66.0.12", "status": mirrored},
        ]
    )

    preview = await preview_address_import(
        db_session, payload, subnet_id=subnet.id, strategy="overwrite"
    )
    assert [r.network for r in preview.updates] == ["10.66.0.10"]
    assert [r.network for r in preview.errors] == ["10.66.0.11", "10.66.0.12"]

    result = await commit_address_import(
        db_session, payload, current_user=user, subnet_id=subnet.id, strategy="overwrite"
    )
    assert (result.updated, result.created, len(result.errors)) == (1, 0, 2)
    rows = {
        str(r.address): r for r in (await db_session.execute(select(IPAddress))).scalars().all()
    }
    assert rows["10.66.0.10"].description == "edited"
    assert rows["10.66.0.11"].status == "allocated"
    assert "10.66.0.12" not in rows


# ── #6889 ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_an_ha_pair_s_leases_are_counted_once(db_session: AsyncSession) -> None:
    user, _ = await _admin(db_session)
    subnet = await _subnet(db_session)
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:8]}")
    db_session.add(group)
    await db_session.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, name="sc")
    servers = [
        DHCPServer(server_group_id=group.id, name=f"kea{n}", driver="kea", host=f"192.0.2.{n}")
        for n in (1, 2)
    ]
    db_session.add_all([scope, *servers])
    await db_session.flush()
    for server in servers:
        db_session.add(
            DHCPLease(
                server_id=server.id,
                scope_id=scope.id,
                ip_address="10.66.0.50",
                mac_address="02:00:00:00:00:01",
                state="active",
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
        )
    await db_session.flush()

    resize = await preview_subnet_resize(db_session, subnet, "10.66.0.0/23")
    assert resize.affected_active_leases == 1
    split = await preview_subnet_split(db_session, subnet, 25)
    assert any(w.startswith("1 active DHCP lease(s)") for w in split.warnings), split.warnings
    delete = await operations_risky._preview_delete_scope(
        db_session, user, operations_risky.DeleteScopeArgs(scope_id=scope.id)
    )
    assert "1 dynamic lease" in delete.preview_text
    assert "2 dynamic lease" not in delete.preview_text
    block = await operations._preview_block_mac(
        db_session, user, operations.BlockMacArgs(mac_address="02:00:00:00:00:01")
    )
    assert "1 active lease(s)" in block.preview_text


# ── #6810 ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_top_owners_counts_only_allocated_addresses(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, auth = await _admin(db_session)
    customer = Customer(name=f"c-{uuid.uuid4().hex[:8]}")
    db_session.add(customer)
    await db_session.flush()
    for owner in (customer.id, None):
        subnet = await _subnet(db_session, customer_id=owner)
        for address, state in (
            ("10.66.0.0", "network"),
            ("10.66.0.1", "reserved"),
            ("10.66.0.2", "allocated"),
            ("10.66.0.3", "available"),
            ("10.66.0.255", "broadcast"),
        ):
            db_session.add(IPAddress(subnet_id=subnet.id, address=address, status=state))
    await db_session.commit()

    resp = await client.get("/api/v1/reports/top-owners-by-ip-count", headers=auth)
    assert resp.status_code == 200, resp.text
    assert sorted(r["ip_count"] for r in resp.json()["rows"]) == [2, 2]


# ── #7020 ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_a_session_counts_its_rpki_invalid_routes(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _judge(db: Any, pairs: set[tuple[str, int]]) -> dict[tuple[str, int], str]:
        return {p: "invalid" if p[0] == "10.1.0.0/24" else "valid" for p in pairs}

    monkeypatch.setattr(routes_ingest, "derive_rpki_status_batch", _judge)
    collector = LookingGlassCollector(name="c", agent_id=uuid.uuid4().hex, status="active")
    db_session.add(collector)
    await db_session.flush()
    peer = BGPLGPeer(
        name="p",
        collector_id=collector.id,
        local_asn=65000,
        peer_asn=65001,
        peer_address="192.0.2.1",
    )
    db_session.add(peer)
    await db_session.flush()
    wire = [
        {"prefix": p, "next_hop": "192.0.2.1", "origin_asn": 65001}
        for p in ("10.1.0.0/24", "10.2.0.0/24")
    ]

    await routes_ingest.ingest_routes(db_session, peer, wire, snapshot=True)
    assert peer.rpki_invalid_count == 1
    await routes_ingest.ingest_routes(db_session, peer, wire[1:], snapshot=True)
    assert peer.rpki_invalid_count == 0


# ── #7027 ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("model", "expected"),
    [
        ("gpt-4.1", 2),
        ("openai/gpt-4.1-2025-04-14", 2),
        ("gpt-4.1-mini-2025-04-14", 0.4),
        ("gpt-4o-2024-08-06", 2.5),
        ("gpt-4-0613", 30),
        ("claude-opus-4-7", 5),
        ("claude-3-5-sonnet-20241022", 3),
        # Another model behind a shorter name: not metered.
        ("gpt-4.1-nano", None),
        ("gpt-4.5-preview", None),
        ("o1-pro", None),
    ],
)
def test_a_model_is_charged_its_own_price(model: str, expected: float | None) -> None:
    cost = compute_cost(model, 1_000_000, 0)
    assert (None if cost is None else float(cost)) == expected


# ── #7058 ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("step", "starts"),
    [
        ("requested", "Abel asks for: Create IP"),
        ("rejected", "Refused by Abel, not carried out: Create IP"),
        ("cancelled", "Withdrawn by Abel, not carried out: Create IP"),
        ("executed", "Carried out, approved by Abel: Create IP"),
        ("failed", "Approved by Abel but it failed, not carried out: Create IP"),
        ("expired", "Expired without a decision, not carried out: Create IP"),
    ],
)
async def test_the_message_says_what_became_of_a_request(
    db_session: AsyncSession, step: str, starts: str
) -> None:
    user, _ = await _admin(db_session)
    cr = ChangeRequest(
        operation="create_ip_address",
        args={},
        preview_text="Create IP 192.0.2.20",
        resource_type="ip_address",
        resource_display="Create IP 192.0.2.20",
        state="approved" if step in ("executed", "failed") else "pending",
        requested_by_display="Rita",
        risk_reason="r",
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    db_session.add(cr)
    await db_session.flush()
    if step == "requested":
        approvals._audit(db_session, user=user, request=None, action=step, cr=cr)
    elif step == "rejected":
        await approvals.mark_rejected(
            db_session, cr, approver=user, request=None, note="floor two is full"
        )
    elif step == "cancelled":
        await approvals.mark_cancelled(db_session, cr, user=user, request=None)
    elif step == "executed":
        await approvals.mark_executed(
            db_session, cr, approver=user, requester_id=None, request=None, result={}
        )
    elif step == "failed":
        await approvals.mark_failed(
            db_session, cr, approver=user, requester_id=None, request=None, error="taken"
        )
    else:
        await approvals.mark_expired(db_session, cr)
    await db_session.flush()
    row = (
        (await db_session.execute(select(AuditLog).where(AuditLog.action == step))).scalars().one()
    )

    payload = audit_forward._serialize(row)
    body = audit_forward._slack_payload(payload)["blocks"][1]["text"]["text"]
    _, mail = audit_forward._smtp_subject_body(payload)

    assert body.startswith(starts), body
    assert "(success)" not in mail and "Result: success" not in mail
    if step != "requested":
        assert "(asked for by Rita)" in body
    if step == "rejected":
        assert "Reason: floor two is full" in body
