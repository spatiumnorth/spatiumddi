"""#6000 meets #6078: one Overwrite of a live scope whose file repeats some
reservations, drops others and moves others to another MAC.

The import records reservations in IPAM (#6078) and keeps the addresses
something hangs off (#6000). Each row has one fate: the preview names it, the
commit does it once, and audits and counts it once.
"""

from __future__ import annotations

import uuid
from collections import Counter
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dhcp import DHCPStaticAssignment
from app.models.dns import DNSRecord
from app.models.e911 import ERLBinding
from app.models.ipam import IPAddress
from app.models.ot import OTDevice
from app.services.dhcp.static_ipam import sweep_orphaned_static_mirrors
from tests import test_dhcp_import_reservations_in_ipam_6078 as base
from tests.test_e911_address_row_bindings_3899 import _bind_ip, _erl

pytestmark = pytest.mark.asyncio

CIDR = "10.71.5.0/28"


def _ip(n: int) -> str:
    return f"10.71.5.{n}"


def _mac(n: int, *, new: bool = False) -> str:
    return f"02:00:00:00:{'0b' if new else '0a'}:{n:02x}"


# .1 .2 repeated; .3 .4 .7 moved to another MAC; .5 .6 .9 dropped; .8 new.
BEFORE = [base._res(_ip(n), _mac(n), f"old{n}") for n in (1, 2, 3, 4, 5, 6, 7, 9)]
AFTER = [
    base._res(_ip(1), _mac(1), "new1"),
    base._res(_ip(2), _mac(2), "old2"),
    base._res(_ip(3), _mac(3, new=True), "new3"),
    base._res(_ip(4), _mac(4, new=True), "new4"),
    base._res(_ip(7), _mac(7, new=True), "new7"),
    base._res(_ip(8), _mac(8), "new8"),
]

KEPT = [_ip(n) for n in (1, 2, 3, 4, 5)]
REMOVED = [_ip(6), _ip(7)]
FREED = [_ip(9)]


async def _setup(db: AsyncSession, client: AsyncClient) -> dict[str, Any]:
    env = await base._estate(db, dns=True)
    await base._import(client, env, BEFORE)
    rows = await base._rows(client, env)
    for n in (1, 3):
        r = await client.post(
            f"/api/v1/ipam/addresses/{rows[_ip(n)]['id']}/aliases",
            headers=env["h"],
            json={"name": f"al{n}", "record_type": "CNAME"},
        )
        assert r.status_code == 201, r.text
    erl = await _erl(db)
    env["erl"] = erl.id
    for n in (1, 2, 3, 5, 6, 7):
        row = await db.get(IPAddress, uuid.UUID(rows[_ip(n)]["id"]))
        assert row is not None
        row.custom_fields = {"asset": f"a{n}"}
    for n in (3, 5):
        db.add(OTDevice(ip_address_id=uuid.UUID(rows[_ip(n)]["id"]), ot_protocol="profinet"))
    for n in (4, 9):
        row = await db.get(IPAddress, uuid.UUID(rows[_ip(n)]["id"]))
        assert row is not None
        await _bind_ip(db, erl, row)
    await db.commit()
    return env


async def _state(db: AsyncSession, env: dict[str, Any]) -> dict[str, Any]:
    db.expire_all()
    rows = (
        await db.scalars(select(IPAddress).where(IPAddress.subnet_id == uuid.UUID(env["subnet"])))
    ).all()
    records = (await db.scalars(select(DNSRecord).where(DNSRecord.zone_id == env["zone"]))).all()
    audits = (await db.scalars(select(AuditLog.id))).all()
    return {
        "rows": {
            str(r.address): (
                str(r.id),
                r.status,
                r.hostname,
                str(r.mac_address) if r.mac_address else None,
                r.static_assignment_id,
                r.custom_fields,
            )
            for r in rows
        },
        "records": sorted((r.name, r.record_type, r.value) for r in records),
        "audits": set(audits),
    }


async def test_each_row_has_one_fate(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(base, "CIDR", CIDR)
    env = await _setup(db_session, client)
    before = await _state(db_session, env)

    preview, result = await base._import(client, env, AFTER, action="overwrite")

    conflict = preview["conflicts"][0]
    assert conflict["overwrite_keeps"] == KEPT
    assert conflict["overwrite_removes"] == REMOVED
    assert conflict["overwrite_frees"] == FREED
    (scope,) = result["scopes"]
    assert scope["action_taken"] == "overwrote", scope
    assert scope["addresses_kept"] == KEPT
    assert scope["addresses_freed"] == FREED
    # .7's old row is deleted and a new one made; .8 is new.
    for warnings in (preview["warnings"], result["warnings"]):
        assert any("(2 new, 4 already there), 0 left" in w for w in warnings), warnings

    after = await _state(db_session, env)
    old, new = before["rows"], after["rows"]
    statics = {
        str(s.ip_address): str(s.id)
        for s in (await db_session.scalars(select(DHCPStaticAssignment))).all()
    }
    assert sorted(statics) == sorted(r["ip-address"] for r in AFTER)

    for n, mac, name in (
        (1, _mac(1), "new1"),
        (2, _mac(2), "old2"),
        (3, _mac(3, new=True), "new3"),
        (4, _mac(4, new=True), "new4"),
    ):
        ident, status, hostname, got_mac, link, custom = new[_ip(n)]
        assert ident == old[_ip(n)][0], n
        assert (status, hostname, got_mac, link) == ("static_dhcp", name, mac, statics[_ip(n)])
        assert custom == old[_ip(n)][5], n
    assert new[_ip(5)][0] == old[_ip(5)][0]
    assert new[_ip(5)][1:5] == ("allocated", "old5", _mac(5), None)
    assert new[_ip(5)][5] == {"asset": "a5"}
    assert _ip(6) not in new
    for n in (7, 8):
        assert new[_ip(n)][1:3] == ("static_dhcp", f"new{n}")
        assert new[_ip(n)][4] == statics[_ip(n)]
    assert new[_ip(7)][0] != old[_ip(7)][0] and not new[_ip(7)][5]
    assert new[_ip(9)][0] == old[_ip(9)][0]
    assert new[_ip(9)][1:5] == ("available", "", None, None)

    # One A record per named address, the aliases still there.
    names = {1: "new1", 2: "old2", 3: "new3", 4: "new4", 5: "old5", 7: "new7", 8: "new8"}
    assert sorted((n, v) for n, t, v in after["records"] if t == "A") == sorted(
        (name, _ip(n)) for n, name in names.items()
    )
    assert sorted(n for n, t, _ in after["records"] if t == "CNAME") == ["al1", "al3"]

    bindings = {
        str(b.ip_address_id): b.is_active
        for b in (
            await db_session.scalars(select(ERLBinding).where(ERLBinding.erl_id == env["erl"]))
        ).all()
    }
    assert bindings == {old[_ip(4)][0]: True, old[_ip(9)][0]: False}
    ot = set((await db_session.scalars(select(OTDevice.ip_address_id))).all())
    assert {str(i) for i in ot} == {old[_ip(3)][0], old[_ip(5)][0]}

    # One ip_address audit row per address row that changed, none twice.
    written = (
        await db_session.scalars(
            select(AuditLog).where(
                AuditLog.resource_type == "ip_address", AuditLog.id.not_in(before["audits"])
            )
        )
    ).all()
    assert Counter((a.resource_display, a.action) for a in written) == Counter(
        {
            (_ip(1), "update"): 1,
            (_ip(3), "update"): 1,
            (_ip(4), "update"): 1,
            (_ip(5), "update"): 1,
            (_ip(6), "delete"): 1,
            (_ip(7), "delete"): 1,
            (_ip(7), "create"): 1,
            (_ip(8), "create"): 1,
        }
    )
    (scope_audit,) = (
        await db_session.scalars(
            select(AuditLog).where(
                AuditLog.resource_type == "dhcp_scope", AuditLog.id.not_in(before["audits"])
            )
        )
    ).all()
    said = scope_audit.new_value
    assert said is not None
    assert (said["ipam_created"], said["ipam_updated"], said["ipam_left"]) == (2, 4, 0)
    assert (said["addresses_kept"], said["addresses_freed"]) == (KEPT, FREED)
    assert await sweep_orphaned_static_mirrors(db_session) == 0

    # The same file again: every row stays as it is and none is audited.
    preview, result = await base._import(client, env, AFTER, action="overwrite")
    assert preview["conflicts"][0]["overwrite_removes"] == []
    again = await _state(db_session, env)
    assert preview["conflicts"][0]["overwrite_keeps"] == result["scopes"][0]["addresses_kept"]
    assert {address: r[:4] for address, r in again["rows"].items()} == {
        address: r[:4] for address, r in new.items()
    }
    assert again["records"] == after["records"]
    repeated = await db_session.scalars(
        select(AuditLog.resource_display).where(
            AuditLog.resource_type == "ip_address", AuditLog.id.not_in(after["audits"])
        )
    )
    assert repeated.all() == []


async def test_a_rolled_back_overwrite_loses_nothing(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The scope fails after every IPAM and DNS write: none of them stays."""
    from app.services.dhcp_import import commit as commit_module  # noqa: PLC0415

    monkeypatch.setattr(base, "CIDR", CIDR)
    env = await _setup(db_session, client)
    before = await _state(db_session, env)

    async def _boom(*_: Any, **__: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(commit_module, "recount_subnets_and_blocks", _boom)

    _, result = await base._import(client, env, AFTER, action="overwrite")

    assert result["scopes"][0]["action_taken"] == "failed", result
    assert await _state(db_session, env) == before
