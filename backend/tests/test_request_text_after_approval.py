"""After approval, a portal request's stored text names nothing its requester
cannot read, for every kind the portal offers.

The approval re-runs the preview as the approver; the text stored on the row
(which the requester reads back) is the requester's own rendering, so it reads
as it did at submit. The approver's Approve dialog still gets its own, fuller
rendering, and does not call an unchanged request changed because the two
renderings differ.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPServerGroup
from app.models.dns import DNSServerGroup
from app.models.ipam import IPSpace
from tests.test_portal_dhcp_static_ipam_mirror_2901 import _estate
from tests.test_portal_requester_failure_text import _zone
from tests.test_portal_submit_refusals_2903 import _submit
from tests.test_self_service_requests import (
    BARE_REQUESTER_PERMS,
    MODULE,
    _auth,
    _block,
    _enable_module,
    _user,
)

# Each kind: the one read its requester holds, and a builder returning the
# submit args plus the names of parents that requester may not read.
Builder = Callable[[AsyncSession], Awaitable[tuple[dict, list[str]]]]


async def _subnet_case(db: AsyncSession) -> tuple[dict, list[str]]:
    block = await _block(db, "10.20.0.0/16")
    space = await db.get(IPSpace, block.space_id)
    assert space is not None
    return {"block_id": str(block.id), "prefix_len": 26, "name": "lab"}, [space.name]


async def _ip_case(db: AsyncSession) -> tuple[dict, list[str]]:
    _, subnet, block = await _estate(db)
    space = await db.get(IPSpace, subnet.space_id)
    assert space is not None
    return {"subnet_id": str(subnet.id), "address": "10.60.0.70"}, [
        str(block.network),
        space.name,
    ]


async def _dns_case(db: AsyncSession) -> tuple[dict, list[str]]:
    zone = await _zone(db)
    group = await db.get(DNSServerGroup, zone.group_id)
    assert group is not None
    args = {"zone_id": str(zone.id), "name": "www", "record_type": "A", "value": "10.9.9.9"}
    return args, [group.name]


async def _dhcp_case(db: AsyncSession) -> tuple[dict, list[str]]:
    scope, subnet, block = await _estate(db)
    scope.name = ""
    await db.flush()
    space = await db.get(IPSpace, subnet.space_id)
    group = await db.get(DHCPServerGroup, scope.group_id)
    assert space is not None and group is not None
    args = {
        "scope_id": str(scope.id),
        "ip_address": "10.60.0.50",
        "mac_address": "02:00:5e:00:00:50",
    }
    return args, [str(subnet.network), str(block.network), space.name, group.name]


CASES: list[tuple[str, str, Builder]] = [
    ("subnet", "ip_block", _subnet_case),
    ("ip_address", "subnet", _ip_case),
    ("dns_record", "dns_zone", _dns_case),
    ("dhcp_reservation", "dhcp_scope", _dhcp_case),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "readable", "build"), CASES, ids=[c[0] for c in CASES])
async def test_requester_read_back_after_approval_names_only_what_they_read(
    client: AsyncClient,
    db_session: AsyncSession,
    kind: str,
    readable: str,
    build: Builder,
) -> None:
    await _enable_module(db_session, MODULE)
    _, tok = await _user(
        db_session,
        name="req",
        permissions=[*BARE_REQUESTER_PERMS, {"action": "read", "resource_type": readable}],
    )
    _, appr = await _user(db_session, name="appr", superadmin=True)
    args, unreadable = await build(db_session)

    sub = await _submit(client, tok, kind, args)
    assert sub.status_code == 201, sub.text
    rid, submitted = sub.json()["id"], sub.json()["preview_text"]

    done = await client.post(
        f"/api/v1/requests/{rid}/approve", headers=_auth(appr), json={"decision_note": "ok"}
    )
    assert done.status_code == 200, done.text
    assert done.json()["state"] == "executed", done.text

    one = await client.get(f"/api/v1/requests/{rid}", headers=_auth(tok))
    listed = await client.get("/api/v1/requests", headers=_auth(tok))
    assert one.status_code == listed.status_code == 200, (one.text, listed.text)
    # Nothing changed between submit and approval, so the requester reads
    # back exactly what they were shown at submit.
    assert one.json()["preview_text"] == submitted
    for name in unreadable:
        assert name not in one.text, (kind, name)
        assert name not in listed.text, (kind, name)


@pytest.mark.asyncio
async def test_approver_dialog_keeps_full_text_and_unchanged_request_reads_unchanged(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _enable_module(db_session, MODULE)
    _, tok = await _user(
        db_session,
        name="req",
        permissions=[*BARE_REQUESTER_PERMS, {"action": "read", "resource_type": "dhcp_scope"}],
    )
    _, appr = await _user(db_session, name="appr", superadmin=True)
    args, unreadable = await _dhcp_case(db_session)
    network = unreadable[0]
    sub = await _submit(client, tok, "dhcp_reservation", args)
    assert sub.status_code == 201, sub.text
    assert network not in sub.json()["preview_text"]

    cur = await client.get(
        f"/api/v1/requests/{sub.json()['id']}/current-preview", headers=_auth(appr)
    )
    assert cur.status_code == 200, cur.text
    body = cur.json()
    assert body["ok"] is True
    assert network in body["preview_text"]
    assert body["changed"] is False


@pytest.mark.asyncio
async def test_requester_rendering_that_fails_keeps_the_submit_time_text(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The fallback is the text stored at submit, never the approver's."""
    import dataclasses

    from app.services.ai import operations

    await _enable_module(db_session, MODULE)
    _, tok = await _user(
        db_session,
        name="req",
        permissions=[*BARE_REQUESTER_PERMS, {"action": "read", "resource_type": "dhcp_scope"}],
    )
    _, appr = await _user(db_session, name="appr", superadmin=True)
    args, unreadable = await _dhcp_case(db_session)
    sub = await _submit(client, tok, "dhcp_reservation", args)
    assert sub.status_code == 201, sub.text
    submitted = sub.json()["preview_text"]

    op = operations._OPERATIONS["create_dhcp_static"]
    real = op.preview

    async def requester_side_raises(db, user, a):  # noqa: ANN001
        if operations.preview_is_for_requester():
            raise RuntimeError("requester rendering unavailable")
        return await real(db, user, a)

    monkeypatch.setitem(
        operations._OPERATIONS,
        "create_dhcp_static",
        dataclasses.replace(op, preview=requester_side_raises),
    )
    done = await client.post(
        f"/api/v1/requests/{sub.json()['id']}/approve",
        headers=_auth(appr),
        json={"decision_note": "ok"},
    )
    assert done.status_code == 200, done.text
    assert done.json()["state"] == "executed", done.text
    one = await client.get(f"/api/v1/requests/{sub.json()['id']}", headers=_auth(tok))
    assert one.json()["preview_text"] == submitted
    assert unreadable[0] not in one.text
