"""Two-person approval over ``POST /ipam/addresses/bulk-delete`` (#717).

* module off (default) -> the bulk delete runs inline, no change request
* a ``bulk_delete:ip_address`` policy -> 202 + pending request, nothing deleted
* ``min_count`` compares with the number of ids sent
* approve replays the delete under the approver; a list that changed since the
  request is refused (409) and deletes nothing; reject leaves the data
* ``change_request_pending`` alert: one event per waiting request, silent with
  the module off, resolved once the request is decided
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alerts import AlertEvent, AlertRule
from app.models.change_request import ApprovalPolicy, ChangeRequest
from app.models.dhcp import DHCPScope, DHCPServerGroup, DHCPStaticAssignment
from app.models.ipam import IPAddress, Subnet
from app.services.alerts import (
    RULE_TYPE_CHANGE_REQUEST_PENDING,
    _matching_change_request_pending_subjects,
    evaluate_all,
)
from tests.test_approval_workflows import _auth, _enable_module, _subnet, _user

pytestmark = pytest.mark.asyncio

_REQUESTER_PERMS = [
    {"action": "write", "resource_type": "subnet"},
    {"action": "delete", "resource_type": "subnet"},
    {"action": "delete", "resource_type": "ip_address"},
]
_APPROVER_PERMS = [
    {"action": "approve", "resource_type": "change_request"},
    {"action": "read", "resource_type": "change_request"},
    *_REQUESTER_PERMS,
]


async def _policy(db: AsyncSession, *, min_count: int | None = None) -> None:
    db.add(
        ApprovalPolicy(
            name="bulk_delete:ip_address",
            resource_type="ip_address",
            action="bulk_delete",
            min_count=min_count,
            enabled=True,
            applies_to_superadmin=True,
            ttl_hours=168,
            is_builtin=False,
        )
    )
    await db.flush()


async def _ips(db: AsyncSession, subnet: Subnet, n: int) -> list[IPAddress]:
    rows = [
        IPAddress(subnet_id=subnet.id, address=f"10.0.5.{10 + i}", status="allocated")
        for i in range(n)
    ]
    db.add_all(rows)
    await db.flush()
    return rows


async def _status(db: AsyncSession, ip: IPAddress) -> str | None:
    await db.refresh(ip)
    return ip.status


async def _bulk(client: AsyncClient, token: str, ips: list[IPAddress], **extra: Any) -> Any:
    return await client.post(
        "/api/v1/ipam/addresses/bulk-delete",
        headers=_auth(token),
        json={"ip_ids": [str(i.id) for i in ips], **extra},
    )


async def _cr_count(db: AsyncSession) -> int:
    return (await db.execute(select(func.count(ChangeRequest.id)))).scalar_one()


async def test_module_off_executes_inline(client: AsyncClient, db_session: AsyncSession) -> None:
    await _enable_module(db_session, enabled=False)
    await _policy(db_session)  # exists, never consulted
    ips = await _ips(db_session, await _subnet(db_session, "10.0.5.0/24"), 2)
    _, token = await _user(db_session, name="r", permissions=_REQUESTER_PERMS)

    r = await _bulk(client, token, ips)
    assert r.status_code == 200, r.text
    assert r.json()["deleted_count"] == 2
    assert [await _status(db_session, i) for i in ips] == ["orphan", "orphan"]
    assert await _cr_count(db_session) == 0


async def test_module_on_without_policy_executes_inline(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _enable_module(db_session)
    ips = await _ips(db_session, await _subnet(db_session, "10.0.5.0/24"), 2)
    _, token = await _user(db_session, name="r", permissions=_REQUESTER_PERMS)

    r = await _bulk(client, token, ips)
    assert r.status_code == 200, r.text
    assert await _cr_count(db_session) == 0


async def test_policy_queues_and_deletes_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _enable_module(db_session)
    await _policy(db_session)
    ips = await _ips(db_session, await _subnet(db_session, "10.0.5.0/24"), 3)
    requester, token = await _user(db_session, name="r", permissions=_REQUESTER_PERMS)

    r = await _bulk(client, token, ips)
    assert r.status_code == 202, r.text
    body = r.json()
    assert body["state"] == "pending"
    assert "Soft-delete (orphan) 3 IP address(es)" in body["preview_text"]
    assert [await _status(db_session, i) for i in ips] == ["allocated"] * 3

    cr = await db_session.get(ChangeRequest, uuid.UUID(body["change_request_id"]))
    assert cr is not None
    assert cr.operation == "bulk_delete_addresses"
    assert cr.resource_type == "ip_address"
    assert cr.requested_by_user_id == requester.id
    assert sorted(cr.args["ip_ids"]) == sorted(str(i.id) for i in ips)
    assert cr.args["permanent"] is False


async def test_min_count_compares_with_the_number_of_ids(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _enable_module(db_session)
    await _policy(db_session, min_count=3)
    ips = await _ips(db_session, await _subnet(db_session, "10.0.5.0/24"), 4)
    _, token = await _user(db_session, name="r", permissions=_REQUESTER_PERMS)

    small = await _bulk(client, token, ips[:2])
    assert small.status_code == 200, small.text
    assert await _cr_count(db_session) == 0

    big = await _bulk(client, token, ips)
    assert big.status_code == 202, big.text
    # The two already orphaned would be skipped; the request is for the whole list.
    assert await _cr_count(db_session) == 1


async def test_a_single_delete_is_not_gated_by_the_bulk_policy(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The bulk policy does not cover ``DELETE /addresses/{id}``: today a loop of
    single deletes bypasses a ``min_count`` bulk policy (left for a follow-up)."""
    await _enable_module(db_session)
    await _policy(db_session)
    (ip,) = await _ips(db_session, await _subnet(db_session, "10.0.5.0/24"), 1)
    _, token = await _user(db_session, name="r", permissions=_REQUESTER_PERMS)

    r = await client.delete(f"/api/v1/ipam/addresses/{ip.id}", headers=_auth(token))
    assert r.status_code in (200, 204), r.text
    assert await _cr_count(db_session) == 0


async def test_approve_applies_and_reports_per_item(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _enable_module(db_session)
    await _policy(db_session)
    ips = await _ips(db_session, await _subnet(db_session, "10.0.5.0/24"), 3)
    _, rtoken = await _user(db_session, name="r", permissions=_REQUESTER_PERMS)
    approver, atoken = await _user(db_session, name="a", permissions=_APPROVER_PERMS)

    r = await _bulk(client, rtoken, ips, permanent=True)
    assert r.status_code == 202, r.text
    cr_id = r.json()["change_request_id"]

    a = await client.post(
        f"/api/v1/change-requests/{cr_id}/approve", headers=_auth(atoken), json={}
    )
    assert a.status_code == 200, a.text
    assert a.json()["state"] == "executed"
    remaining = (
        await db_session.execute(
            select(func.count(IPAddress.id)).where(IPAddress.id.in_([i.id for i in ips]))
        )
    ).scalar_one()
    assert remaining == 0
    cr = await db_session.get(ChangeRequest, uuid.UUID(cr_id))
    assert cr is not None and cr.decided_by_user_id == approver.id


async def test_approve_refuses_a_list_that_changed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _enable_module(db_session)
    await _policy(db_session)
    ips = await _ips(db_session, await _subnet(db_session, "10.0.5.0/24"), 3)
    _, rtoken = await _user(db_session, name="r", permissions=_REQUESTER_PERMS)
    _, atoken = await _user(db_session, name="a", permissions=_APPROVER_PERMS)

    r = await _bulk(client, rtoken, ips)
    cr_id = r.json()["change_request_id"]

    # One address is deleted, another changes status, after the request was filed.
    await db_session.delete(ips[0])
    ips[1].status = "reserved"
    await db_session.flush()

    a = await client.post(
        f"/api/v1/change-requests/{cr_id}/approve", headers=_auth(atoken), json={}
    )
    assert a.status_code == 409, a.text
    cr = await db_session.get(ChangeRequest, uuid.UUID(cr_id))
    assert cr is not None and cr.state == "pending"
    assert await _status(db_session, ips[1]) == "reserved"
    assert await _status(db_session, ips[2]) == "allocated"


async def test_reject_leaves_the_data(client: AsyncClient, db_session: AsyncSession) -> None:
    await _enable_module(db_session)
    await _policy(db_session)
    ips = await _ips(db_session, await _subnet(db_session, "10.0.5.0/24"), 2)
    _, rtoken = await _user(db_session, name="r", permissions=_REQUESTER_PERMS)
    _, atoken = await _user(db_session, name="a", permissions=_APPROVER_PERMS)

    cr_id = (await _bulk(client, rtoken, ips)).json()["change_request_id"]
    rej = await client.post(
        f"/api/v1/change-requests/{cr_id}/reject",
        headers=_auth(atoken),
        json={"decision_note": "no"},
    )
    assert rej.status_code == 200, rej.text
    assert rej.json()["state"] == "rejected"
    assert [await _status(db_session, i) for i in ips] == ["allocated"] * 2


async def test_rbac(client: AsyncClient, db_session: AsyncSession) -> None:
    await _enable_module(db_session)
    await _policy(db_session)
    ips = await _ips(db_session, await _subnet(db_session, "10.0.5.0/24"), 2)
    _, rtoken = await _user(db_session, name="r", permissions=_REQUESTER_PERMS)
    # No delete grant: refused before anything is queued.
    _, wtoken = await _user(
        db_session, name="w", permissions=[{"action": "write", "resource_type": "subnet"}]
    )
    assert (await _bulk(client, wtoken, ips)).status_code == 403
    assert await _cr_count(db_session) == 0

    # An approver who may approve but not delete addresses cannot approve this.
    _, weak = await _user(
        db_session,
        name="weak",
        permissions=[
            {"action": "approve", "resource_type": "change_request"},
            {"action": "read", "resource_type": "change_request"},
        ],
    )
    cr_id = (await _bulk(client, rtoken, ips)).json()["change_request_id"]
    a = await client.post(f"/api/v1/change-requests/{cr_id}/approve", headers=_auth(weak), json={})
    assert a.status_code == 403, a.text
    assert [await _status(db_session, i) for i in ips] == ["allocated"] * 2


async def test_policy_api_offers_the_bulk_pair_only_on_addresses(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, token = await _user(db_session, name="root", superadmin=True)
    pairs = (
        await client.get("/api/v1/change-requests/policies/gateable", headers=_auth(token))
    ).json()
    assert {"action": "bulk_delete", "resource_type": "ip_address"} in pairs
    assert {"action": "bulk_delete", "resource_type": "subnet"} not in pairs
    bad = await client.post(
        "/api/v1/change-requests/policies",
        headers=_auth(token),
        json={"name": "x", "action": "bulk_delete", "resource_type": "subnet"},
    )
    assert bad.status_code == 422


# ── change_request_pending alert ─────────────────────────────────────────────


class _Spy:
    def __init__(self) -> None:
        self.calls = 0

    async def __call__(self, rule, event, targets):  # type: ignore[no-untyped-def]
        self.calls += 1
        return (False, False, False)


async def test_pending_alert_opens_and_resolves(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = _Spy()
    monkeypatch.setattr("app.services.alerts._deliver", spy)
    await _enable_module(db_session)
    await _policy(db_session)
    ips = await _ips(db_session, await _subnet(db_session, "10.0.5.0/24"), 2)
    _, rtoken = await _user(db_session, name="r", permissions=_REQUESTER_PERMS)
    _, atoken = await _user(db_session, name="a", permissions=_APPROVER_PERMS)
    rule = AlertRule(
        name="cr", rule_type=RULE_TYPE_CHANGE_REQUEST_PENDING, severity="info", enabled=True
    )
    db_session.add(rule)
    await db_session.commit()
    rule_id = rule.id

    async def open_events() -> list[AlertEvent]:
        return list(
            (
                await db_session.execute(
                    select(AlertEvent).where(
                        AlertEvent.rule_id == rule_id, AlertEvent.resolved_at.is_(None)
                    )
                )
            )
            .scalars()
            .all()
        )

    await evaluate_all(db_session)
    assert await open_events() == []  # nothing waiting

    cr_id = (await _bulk(client, rtoken, ips)).json()["change_request_id"]
    await evaluate_all(db_session)
    await evaluate_all(db_session)
    events = await open_events()
    assert len(events) == 1
    assert events[0].subject_type == "change_request"
    assert events[0].subject_id == cr_id
    assert "bulk_delete_addresses" in events[0].message
    assert str(ips[0].address) not in events[0].message  # no object names leave the install
    assert spy.calls == 1

    a = await client.post(
        f"/api/v1/change-requests/{cr_id}/approve", headers=_auth(atoken), json={}
    )
    assert a.status_code == 200, a.text
    await evaluate_all(db_session)
    assert await open_events() == []


async def test_pending_alert_silent_with_module_off(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _enable_module(db_session)
    await _policy(db_session)
    ips = await _ips(db_session, await _subnet(db_session, "10.0.5.0/24"), 2)
    _, rtoken = await _user(db_session, name="r", permissions=_REQUESTER_PERMS)
    assert (await _bulk(client, rtoken, ips)).status_code == 202
    rule = AlertRule(
        name="cr", rule_type=RULE_TYPE_CHANGE_REQUEST_PENDING, severity="info", enabled=True
    )
    db_session.add(rule)
    await db_session.flush()
    assert len(await _matching_change_request_pending_subjects(db_session, rule)) == 1

    await _enable_module(db_session, enabled=False)
    assert await _matching_change_request_pending_subjects(db_session, rule) == []


async def test_request_holds_only_what_the_requester_may_delete(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A requester without ``delete`` on reservations cannot use a broader approver."""
    await _enable_module(db_session)
    await _policy(db_session)
    subnet = await _subnet(db_session, "10.0.5.0/24")
    plain = await _ips(db_session, subnet, 2)
    linked = IPAddress(subnet_id=subnet.id, address="10.0.5.99", status="static_dhcp")
    db_session.add(linked)
    grp = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(grp)
    await db_session.flush()
    scope = DHCPScope(group_id=grp.id, subnet_id=subnet.id, is_active=True)
    db_session.add(scope)
    await db_session.flush()
    db_session.add(
        DHCPStaticAssignment(
            scope_id=scope.id,
            ip_address="10.0.5.99",
            mac_address="aa:bb:cc:00:11:22",
            hostname="printer",
            ip_address_id=linked.id,
        )
    )
    await db_session.flush()
    _, rtoken = await _user(db_session, name="r", permissions=_REQUESTER_PERMS)
    _, atoken = await _user(
        db_session,
        name="a",
        permissions=[*_APPROVER_PERMS, {"action": "delete", "resource_type": "dhcp_static"}],
    )

    r = await _bulk(client, rtoken, [*plain, linked])
    assert r.status_code == 202, r.text
    cr_id = r.json()["change_request_id"]
    cr = await db_session.get(ChangeRequest, uuid.UUID(cr_id))
    assert cr is not None
    assert sorted(cr.args["ip_ids"]) == sorted(str(i.id) for i in plain)

    a = await client.post(
        f"/api/v1/change-requests/{cr_id}/approve", headers=_auth(atoken), json={}
    )
    assert a.status_code == 200, a.text
    assert [await _status(db_session, i) for i in plain] == ["orphan"] * 2
    assert await _status(db_session, linked) == "static_dhcp"

    # Nothing the requester may delete: nothing is queued, nothing deleted.
    before = await _cr_count(db_session)
    r2 = await _bulk(client, rtoken, [linked])
    assert r2.status_code == 200, r2.text
    assert r2.json()["deleted_count"] == 0
    assert await _cr_count(db_session) == before
    assert await _status(db_session, linked) == "static_dhcp"


async def test_a_changed_list_can_still_be_rejected_or_resubmitted(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _enable_module(db_session)
    await _policy(db_session)
    ips = await _ips(db_session, await _subnet(db_session, "10.0.5.0/24"), 3)
    _, rtoken = await _user(db_session, name="r", permissions=_REQUESTER_PERMS)
    _, atoken = await _user(db_session, name="a", permissions=_APPROVER_PERMS)

    cr_id = (await _bulk(client, rtoken, ips)).json()["change_request_id"]
    await db_session.delete(ips[0])
    await db_session.flush()
    hdr = _auth(atoken)
    assert (
        await client.post(f"/api/v1/change-requests/{cr_id}/approve", headers=hdr, json={})
    ).status_code == 409
    rej = await client.post(
        f"/api/v1/change-requests/{cr_id}/reject", headers=hdr, json={"decision_note": "stale"}
    )
    assert rej.status_code == 200 and rej.json()["state"] == "rejected"

    # Re-submitted with the current list, it approves.
    cr2 = (await _bulk(client, rtoken, ips[1:])).json()["change_request_id"]
    ok = await client.post(f"/api/v1/change-requests/{cr2}/approve", headers=hdr, json={})
    assert ok.status_code == 200, ok.text
    assert [await _status(db_session, i) for i in ips[1:]] == ["orphan"] * 2


async def test_scoped_token_cannot_submit_out_of_scope_ids_for_approval(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A subnet-bound token's ids outside its subnet are never frozen onto the
    change request, so an approver with broader grants cannot replay them; the
    in-scope ids still reach the gate (the bulk delete skips, not refuses)."""
    from app.models.auth import User
    from tests.test_token_path_scope_sweep import _token

    await _enable_module(db_session)
    await _policy(db_session)
    sub_a = await _subnet(db_session, "10.0.5.0/24")
    sub_b = await _subnet(db_session, "10.0.6.0/24")
    ips_a = await _ips(db_session, sub_a, 2)
    ips_b = [IPAddress(subnet_id=sub_b.id, address="10.0.6.10", status="allocated")]
    db_session.add_all(ips_b)
    await db_session.flush()
    owner, _ = await _user(db_session, name="root", superadmin=True)
    assert isinstance(owner, User)
    tok = await _token(
        db_session,
        owner,
        [{"action": "*", "resource_type": "subnet", "resource_id": str(sub_a.id)}],
    )
    await db_session.commit()

    r = await _bulk(client, tok, [*ips_a, *ips_b])
    assert r.status_code == 202, r.text
    cr = await db_session.get(ChangeRequest, uuid.UUID(r.json()["change_request_id"]))
    assert cr is not None
    assert sorted(cr.args["ip_ids"]) == sorted(str(i.id) for i in ips_a)
    assert await _status(db_session, ips_b[0]) == "allocated"
    assert [await _status(db_session, i) for i in ips_a] == ["allocated", "allocated"]
