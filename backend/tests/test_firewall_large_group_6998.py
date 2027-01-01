"""#6998: one address group with many members ended the sync of the whole firewall.

The names of a group's members are one text, and an index on it takes no more
than 2,704 bytes. No query uses that index, so it is gone. And whatever the
database refuses, a value or a name, is the only thing that is left out: the rest
of the firewall is mirrored, and its page says what is missing and why.
"""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import event, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

import app.models  # noqa: F401  every table
from app.models.audit import AuditLog
from app.models.base import Base
from app.models.fortinet import FortinetFirewall
from app.models.ipam import IPAddress, IPSpace, NATMapping, Subnet
from app.models.panos import FirewallObject
from app.services import firewall_mirror
from app.services.audit_chain import _AUDIT_CHAIN_LOCK_KEY
from app.services.fortinet import client as fortinet
from app.services.fortinet import reconcile as fortinet_reconcile
from app.services.fortinet.reconcile import reconcile_firewall
from tests import test_fortinet_reconcile
from tests.conftest import _test_engine, _TestSessionLocal
from tests.firewall_mirror_helpers import Firewall, every_firewall, firewall

WEB = ("web", "host", "10.40.1.10")
LAN = ("lan", "network", "10.40.1.0/24")
RULE = ("mail", "10.40.1.25")
LEASE = ("10.40.1.50", "aa:bb:cc:00:00:50", "laptop")


def _members(count: int) -> str:
    """Names that do not compress away, as a firewall with many sites has them."""
    names = (hashlib.sha256(str(n).encode()).hexdigest()[:16] for n in range(count))
    return ", ".join(f"srv-{name}" for name in names)


async def _leases(fw: Firewall) -> list[str]:
    rows = await fw.db.scalars(select(IPAddress.address).filter_by(**{fw.fk: fw.id}))
    return [str(a) for a in rows]


async def _audited_warnings(fw: Firewall) -> list[str]:
    audit = await fw.db.scalar(
        select(AuditLog)
        .where(AuditLog.resource_id == str(fw.id), AuditLog.action.endswith(".reconcile"))
        .order_by(AuditLog.seq.desc())
        .limit(1)
    )
    assert audit is not None
    return list(audit.new_value["warnings"])


@every_firewall
@pytest.mark.asyncio
async def test_a_group_with_1000_members_is_mirrored_whole(
    db_session: AsyncSession, vendor: str
) -> None:
    fw = await firewall(db_session, vendor)
    members = _members(1000)

    summary = await fw.sync(objects=[WEB, LAN, ("all", "group", members)], nat=[RULE])

    assert (summary.ok, await fw.error()) == (True, None)
    assert await fw.objects() == {"web": WEB[2], "lan": LAN[2], "all": members}
    assert await fw.nat() == {"mail": RULE[1]}

    # It grows on, and is read again.
    grown = members + ", one-more"
    summary = await fw.sync(objects=[WEB, LAN, ("all", "group", grown)], nat=[RULE])
    assert (summary.objects_updated, await fw.error()) == (1, None)
    assert (await fw.objects())["all"] == grown
    summary = await fw.sync(objects=[WEB, LAN, ("all", "group", grown)], nat=[RULE])
    assert (summary.objects_created, summary.objects_updated, summary.objects_deleted) == (0, 0, 0)


REFUSED = {
    "a name longer than its column": ("n" * 256, "host", "10.40.1.11", "too long"),
    "a zero byte": ("odd", "fqdn", "a\x00b.example.test", "0x00"),
    "a zero byte in the name": ("od\x00d", "host", "10.40.1.11", "0x00"),
    "half a character": ("half", "fqdn", "a\ud800.example.test", "utf-8"),
}


@pytest.mark.parametrize("why", list(REFUSED))
@every_firewall
@pytest.mark.asyncio
async def test_what_the_database_refuses_is_all_that_is_left_out(
    db_session: AsyncSession, vendor: str, why: str
) -> None:
    name, kind, value, reason = REFUSED[why]
    fw = await firewall(db_session, vendor)

    summary = await fw.sync(objects=[WEB, (name, kind, value), LAN], nat=[RULE], leases=[LEASE])

    assert summary.ok, summary.error
    assert await fw.objects() == {"web": WEB[2], "lan": LAN[2]}
    assert summary.objects_created == 2
    assert await fw.nat() == {"mail": RULE[1]}
    assert await _leases(fw) == [LEASE[0]]
    # The page says which object it is and why. It cuts the sentence to its first
    # line, so the name is at the start, shortened, and without what the
    # database refuses in it.
    told = await fw.error()
    assert told is not None
    assert told.replace("?", "\x00").startswith(f'Left out: address object "{name[:60]}')
    assert reason in told and "Correct it on the firewall; the rest of this sync" in told
    assert len(told) < 400
    assert [w for w in await _audited_warnings(fw) if w == told]

    # Mended on the firewall, it goes in, and the sentence goes.
    summary = await fw.sync(objects=[WEB, ("mended", kind, "10.40.1.11"), LAN], nat=[RULE])
    assert await fw.error() is None
    assert set(await fw.objects()) == {"web", "lan", "mended"}


@every_firewall
@pytest.mark.asyncio
async def test_with_the_index_of_before_only_the_group_is_left_out(
    db_session: AsyncSession, vendor: str
) -> None:
    """The fault as it was, "index row requires ... bytes". Another limit of the
    database would come the same way."""
    fw = await firewall(db_session, vendor)
    group = ("all", "group", _members(1000))
    await db_session.execute(
        sa.text("CREATE INDEX ix_of_before ON firewall_endpoint_object (value)")
    )
    await db_session.commit()
    try:
        summary = await fw.sync(objects=[WEB, group, LAN], nat=[RULE], leases=[LEASE])

        assert summary.ok, summary.error
        assert await fw.objects() == {"web": WEB[2], "lan": LAN[2]}
        assert (await fw.nat(), await _leases(fw)) == ({"mail": RULE[1]}, [LEASE[0]])
        told = await fw.error()
        assert told is not None and told.startswith('Left out: address object "all" (index row')
    finally:
        await db_session.rollback()
        await db_session.execute(sa.text("DROP INDEX ix_of_before"))
        await db_session.commit()


@every_firewall
@pytest.mark.asyncio
async def test_a_refused_change_leaves_the_object_as_it_was(
    db_session: AsyncSession, vendor: str
) -> None:
    fw = await firewall(db_session, vendor)
    site = ("site", "fqdn", "old.example.test")
    await fw.sync(objects=[WEB, site, LAN])

    changed = ("web", "host", "10.40.1.77")
    for others in (1, 0):  # it is tried again at each sync, which says so again
        summary = await fw.sync(objects=[changed, ("site", "fqdn", "new\x00.example.test")])
        assert await fw.objects() == {"web": changed[2], "site": site[2]}
        assert (summary.objects_updated, summary.objects_deleted) == (others, others)
        told = await fw.error()
        assert told is not None and 'address object "site"' in told


@pytest.mark.parametrize("told, kept", [("phone\x00", "phone"), ("pho\ud83d", "pho"), ("\x00", "")])
@every_firewall
@pytest.mark.asyncio
async def test_a_device_cannot_end_the_sync_with_its_name(
    db_session: AsyncSession, vendor: str, told: str, kept: str
) -> None:
    """The host name in a DHCP request is whatever the device sends."""
    fw = await firewall(db_session, vendor)

    summary = await fw.sync(objects=[WEB], leases=[LEASE, ("10.40.1.51", LEASE[1], told)])

    assert (summary.ok, await fw.error()) == (True, None)
    assert await fw.objects() == {"web": WEB[2]}
    rows = await db_session.execute(
        select(IPAddress.hostname, IPAddress.description)
        .filter_by(**{fw.fk: fw.id})
        .order_by(IPAddress.address)
    )
    (first, _), (second, description) = rows.all()
    assert (first, second) == (LEASE[2], kept)
    assert description.endswith(f"name: {kept}")


@every_firewall
@pytest.mark.asyncio
async def test_a_refused_nat_rule_is_all_that_is_left_out(
    db_session: AsyncSession, vendor: str
) -> None:
    """A Meraki rule is stored as "<network>/<rule>", in 128 characters."""
    fw = await firewall(db_session, vendor)

    summary = await fw.sync(
        objects=[WEB], nat=[("r" * 128 + "x", "10.40.1.26"), RULE], leases=[LEASE]
    )

    assert summary.ok, summary.error
    assert (await fw.nat(), summary.nat_created) == ({"mail": RULE[1]}, 1)
    assert await fw.objects() == {"web": WEB[2]}
    assert await _leases(fw) == [LEASE[0]]
    told = await fw.error()
    assert told is not None and 'NAT rule "' in told and "too long" in told


@pytest.mark.parametrize("vendor", ["fortinet", "meraki"])
@pytest.mark.asyncio
async def test_a_nat_rule_whose_address_is_none_keeps_its_last_good_one(
    db_session: AsyncSession, vendor: str
) -> None:
    """A Palo Alto rule may name an address object there, so that mirror takes
    what is no address for no address, as before."""
    fw = await firewall(db_session, vendor)
    await fw.sync(nat=[RULE, ("web", "10.40.1.26")])

    summary = await fw.sync(objects=[WEB], nat=[(RULE[0], "10.40.1.999"), ("web", "10.40.1.27")])

    assert summary.ok, summary.error
    assert await fw.nat() == {"mail": RULE[1], "web": "10.40.1.27"}
    assert (summary.nat_updated, await fw.objects()) == (1, {"web": WEB[2]})
    told = await fw.error()
    assert told is not None and 'mail" (' in told and "10.40.1.999" in told


@pytest.mark.asyncio
async def test_a_long_name_given_here_costs_no_nat_rule(db_session: AsyncSession) -> None:
    """The firewall's own name may have 255 characters, its label on a rule 128."""
    fw = await firewall(db_session, "fortinet")
    target = await db_session.get(FortinetFirewall, fw.id)
    assert target is not None
    target.name = "f" * 200
    await db_session.commit()

    await fw.sync(nat=[RULE])

    assert (await fw.error(), await fw.nat()) == (None, {"mail": RULE[1]})
    label = await db_session.scalar(select(NATMapping.device_label).filter_by(name=RULE[0]))
    assert label == "f" * 128


@pytest.mark.asyncio
async def test_several_are_told_together_and_a_long_list_is_cut(db_session: AsyncSession) -> None:
    fw = await firewall(db_session, "fortinet")
    rule = ("r" * 129, "10.40.1.26")

    await fw.sync(objects=[WEB, ("odd", "fqdn", "\x00")], nat=[rule, RULE])
    told = await fw.error()
    assert told is not None
    assert 'Left out: address object "odd"' in told and '; NAT rule "rrr' in told
    assert "cannot store them. Correct them on the firewall" in told

    await fw.sync(objects=[WEB, *((f"bad-{n}", "fqdn", "\x00") for n in range(40))], nat=[rule])
    told = await fw.error()
    assert told is not None and '"bad-9"' in told and "; and 31 more. " in told
    assert len(told) < 1200
    assert await fw.objects() == {"web": WEB[2]}


@pytest.mark.asyncio
async def test_one_refused_object_among_many_costs_few_statements(
    db_session: AsyncSession,
) -> None:
    """Halves, not one by one: a firewall may have ten thousand objects."""
    fw = await firewall(db_session, "fortinet")
    objects = [(f"o-{n}", "host", f"10.41.{n // 256}.{n % 256}") for n in range(1024)]
    objects[700] = ("bad", "fqdn", "\x00")
    statements: list[str] = []

    def count(_c: Any, _cur: Any, statement: str, *_rest: Any) -> None:
        statements.append(statement)

    event.listen(_test_engine.sync_engine, "before_cursor_execute", count)
    try:
        summary = await fw.sync(objects=objects)
    finally:
        event.remove(_test_engine.sync_engine, "before_cursor_execute", count)

    assert (summary.objects_created, len(await fw.objects())) == (1023, 1023)
    assert len(statements) < 120, len(statements)


@pytest.mark.asyncio
async def test_a_fault_of_the_database_still_ends_the_sync(db_session: AsyncSession) -> None:
    """Only a refused value is left out. A lock that is not given in time says
    nothing about the object, so nothing is skipped for it and the sync ends."""
    fw = await firewall(db_session, "fortinet")
    await fw.sync(objects=[WEB, LAN])
    async with _TestSessionLocal() as other:
        await other.execute(
            select(FirewallObject.id).where(FirewallObject.name == "web").with_for_update()
        )
        await db_session.execute(sa.text("SET LOCAL lock_timeout = '200ms'"))
        with pytest.raises(DBAPIError) as fault:
            await fw.sync(objects=[("web", "host", "10.40.1.77"), LAN])
        assert getattr(fault.value.orig, "sqlstate", None) == "55P03"
        await db_session.rollback()
        await other.rollback()
    assert await fw.error() is None
    assert (await fw.objects())["web"] == WEB[2]


@pytest.mark.asyncio
async def test_an_object_another_sync_wrote_first_is_not_called_refused(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Sync now beside the scheduled one. The object is there, so a page that
    says it was left out would be wrong. The slower sync ends, as before."""
    fw = await firewall(db_session, "fortinet")
    look_up = firewall_mirror._load_ipam_resolve_maps

    async def after_the_other(db: AsyncSession, space_id: Any) -> Any:
        async with _TestSessionLocal() as other:
            name, kind, value = WEB
            other.add(FirewallObject(name=name, kind=kind, value=value, **{fw.fk: fw.id}))
            await other.commit()
        return await look_up(db, space_id)

    monkeypatch.setattr(firewall_mirror, "_load_ipam_resolve_maps", after_the_other)
    with pytest.raises(IntegrityError):
        await fw.sync(objects=[WEB, LAN])
    await db_session.rollback()
    assert (await fw.error(), await fw.objects()) == (None, {"web": WEB[2]})


def test_no_index_is_on_a_text_without_a_limit() -> None:
    """An ordinary index refuses a row whose indexed text is longer than 2,704
    bytes, and the write that carried it fails. Limit the column, or index a
    hash of it."""
    found = [
        f"{index.name} on {table.name}.{column.name}"
        for table in Base.metadata.tables.values()
        for index in (*table.indexes, *table.constraints)
        if isinstance(index, sa.Index | sa.UniqueConstraint | sa.PrimaryKeyConstraint)
        and index.dialect_options["postgresql"].get("using") in (None, False, "", "btree")
        for column in index.columns
        if isinstance(column.type, sa.String) and column.type.length is None
    ]
    assert found == []


@pytest.mark.parametrize("refused", [False, True], ids=["nothing refused", "one refused"])
@pytest.mark.asyncio
async def test_the_audit_rows_of_a_sync_wait_for_its_commit(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, refused: bool
) -> None:
    """The mirror puts off the audit row about an address it had to keep, and
    the Integrations dashboard reads it. The end of a savepoint is no commit: a
    row written then has the lock of the audit log before the subnets and the
    zones are written (#3389), and it goes when an entry is refused."""
    space = IPSpace(name=f"fw-{uuid.uuid4().hex[:8]}", description="")
    db_session.add(space)
    await db_session.flush()
    target = await test_fortinet_reconcile._make_fw(
        db_session, space, mirror_interfaces=True, mirror_dhcp_leases=True
    )
    await db_session.commit()
    objects = [fortinet._FortiAddressObject("web", "host", "10.40.1.10/32", "", [])]
    if refused:
        objects.append(fortinet._FortiAddressObject("n" * 300, "fqdn", "a.example", "", []))

    async def sync(network: str, objects: list[Any]) -> Any:
        lan = fortinet._FortiInterface("lan", network, "10.40.1.1", "")
        told = test_fortinet_reconcile._FakeClient(objects=objects, interfaces=[lan])
        with test_fortinet_reconcile._patch(told):
            return await reconcile_firewall(db_session, target)

    assert (await sync("10.40.1.0/24", [])).ok
    subnet_id = await db_session.scalar(select(Subnet.id).filter_by(space_id=space.id))
    db_session.add(IPAddress(subnet_id=subnet_id, address="10.40.1.200", status="allocated"))
    await db_session.commit()

    write_subnets = fortinet_reconcile.apply_subnets
    free: list[bool] = []

    async def note(*args: Any, **kwargs: Any) -> None:
        async with _TestSessionLocal() as other:
            asked = text("SELECT pg_try_advisory_xact_lock(:key)")
            free.append(bool(await other.scalar(asked, {"key": _AUDIT_CHAIN_LOCK_KEY})))
        await write_subnets(*args, **kwargs)

    monkeypatch.setattr(fortinet_reconcile, "apply_subnets", note)
    summary = await sync("10.40.1.0/25", objects)

    assert summary.ok and len(summary.left_out) == refused
    assert free == [True]
    entries = await db_session.scalars(
        select(AuditLog).filter_by(
            action="integration.release_outside_space", resource_id=str(target.id)
        )
    )
    assert len(entries.all()) == 1
