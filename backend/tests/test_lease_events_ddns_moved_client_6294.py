"""A client keeps its DNS name when it gets another address (#6294).

Kea writes the new lease, then the end of the old one, and the agent cuts its
batches wherever the count or the clock says. A batch that brought only the new
lease found the client's name still held by the record of its old address, so
the new address was published as ``dhcp-<address>``. The end then removed the
old record and nothing looked at the new address again, until the client
renewed. The end of a lease now publishes the name again for the active leases
of the same client that asked for it.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dhcp import agents
from app.models.audit import AuditLog
from app.models.dhcp import DHCPServer
from app.models.dns import DNSRecord, DNSZone
from app.models.ipam import IPAddress, Subnet
from tests.test_lease_events_ha_renewal_3773 import _post
from tests.test_lease_events_insert_order_3480 import _ddns_subnet, _two_agents
from tests.test_lease_events_trashed_scope_3733 import (
    concurrent_client,  # noqa: F401 — the fixture, shared
)

_OLD = "10.31.1.59"
_NEW = "10.31.1.159"
_MAC = "aa:bb:cc:62:94:01"
_OTHER_MAC = "aa:bb:cc:62:94:02"


def _grant(ip: str, name: str = "mx-050", mac: str | None = _MAC, **extra: Any) -> dict[str, Any]:
    now = datetime.now(UTC)
    end = (now + timedelta(days=1)).isoformat()
    return {
        "ip_address": ip,
        "mac_address": mac,
        "hostname": name,
        "state": "active",
        "starts_at": now.isoformat(),
        "ends_at": end,
        "expires_at": end,
        **extra,
    }


def _end(
    ip: str,
    name: str = "mx-050",
    mac: str | None = _MAC,
    state: str = "released",
    **extra: Any,
) -> dict[str, Any]:
    """The end of a lease as Kea's lease file has it: a lifetime of 0, so no
    start time, and an end time that has passed."""
    ended = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
    return {
        "ip_address": ip,
        "mac_address": mac,
        "hostname": name,
        "state": state,
        "ends_at": ended,
        "expires_at": ended,
        **extra,
    }


async def _send(client: AsyncClient, server: DHCPServer, *events: dict[str, Any]) -> None:
    r = await _post(client, server, list(events))
    assert r.status_code == 200, r.text


async def _records(db: AsyncSession) -> list[tuple[str, str, str]]:
    """Every live generated record as (type, name, value)."""
    rows = (
        await db.execute(
            select(DNSRecord.record_type, DNSRecord.name, DNSRecord.value)
            .where(DNSRecord.deleted_at.is_(None), DNSRecord.auto_generated.is_(True))
            .execution_options(populate_existing=True)
        )
    ).all()
    return sorted((t, n, v) for t, n, v in rows)


async def _names(db: AsyncSession) -> dict[str, str]:
    """Address -> the IPAM row's hostname."""
    rows = (
        (await db.execute(select(IPAddress).execution_options(populate_existing=True)))
        .scalars()
        .all()
    )
    return {str(r.address): r.hostname for r in rows if r.auto_from_lease}


async def _moved_to_new(db: AsyncSession, subnet: Subnet, name: str = "mx-050") -> None:
    """The name, its PTR and IPAM are all on the new address, and nothing of
    the old address or of the generated name is left."""
    zone = await db.get(DNSZone, uuid.UUID(str(subnet.dns_zone_id)))
    assert zone is not None
    records = await _records(db)
    forward = [(n, v) for t, n, v in records if t == "A"]
    assert forward == [(name, _NEW)], records
    ptrs = [(n, v) for t, n, v in records if t == "PTR"]
    assert ptrs == [("159", f"{name}.{zone.name.rstrip('.')}.")], records
    assert await _names(db) == {_NEW: name}


async def _setup(client: AsyncClient, db: AsyncSession) -> tuple[DHCPServer, DHCPServer, Subnet]:
    """A pair on a DDNS subnet where the client holds its name at ``_OLD``,
    reported by both members."""
    subnet, _block = await _ddns_subnet(db)
    peer_a, peer_b = await _two_agents(db, [subnet])
    grant = _grant(_OLD)
    await _send(client, peer_a, grant)
    await _send(client, peer_b, grant)
    assert ("A", "mx-050", _OLD) in await _records(db)
    return peer_a, peer_b, subnet


# ── one server ──────────────────────────────────────────────────────────


async def _single(client: AsyncClient, db: AsyncSession) -> tuple[DHCPServer, Subnet]:
    subnet, _block = await _ddns_subnet(db)
    server, _ = await _two_agents(db, [subnet])
    await _send(client, server, _grant(_OLD))
    assert ("A", "mx-050", _OLD) in await _records(db)
    return server, subnet


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["released", "expired"])
async def test_the_name_follows_when_a_batch_ends_between_the_two_rows(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    state: str,
) -> None:
    server, subnet = await _single(concurrent_client, db_session)

    await _send(concurrent_client, server, _grant(_NEW))
    # Between the reports the name still answers, with the old address.
    assert ("A", "mx-050", _OLD) in await _records(db_session)

    # Kea's reclaimed copy of an expired lease carries no host name (#5510).
    name = "" if state == "expired" else "mx-050"
    await _send(concurrent_client, server, _end(_OLD, name, state=state))
    await _moved_to_new(db_session, subnet)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "batches",
    [("new end",), ("end new",), ("end", "new")],
    ids=["one-batch", "one-batch-end-first", "end-first"],
)
async def test_the_other_orders_and_cuts_publish_the_name_too(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    batches: tuple[str, ...],
) -> None:
    server, subnet = await _single(concurrent_client, db_session)
    for batch in batches:
        rows = [_grant(_NEW) if w == "new" else _end(_OLD) for w in batch.split()]
        await _send(concurrent_client, server, *rows)
    await _moved_to_new(db_session, subnet)


@pytest.mark.asyncio
async def test_a_replayed_end_changes_nothing(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    server, subnet = await _single(concurrent_client, db_session)
    await _send(concurrent_client, server, _grant(_NEW))
    await _send(concurrent_client, server, _end(_OLD))
    before = await _records(db_session)
    # The agent re-reads its lease file and sends everything again.
    await _send(concurrent_client, server, _grant(_OLD), _end(_OLD), _grant(_NEW))
    await _send(concurrent_client, server, _end(_OLD))
    assert await _records(db_session) == before
    await _moved_to_new(db_session, subnet)


@pytest.mark.asyncio
async def test_a_resend_after_the_database_went_away_publishes_the_freed_name(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The end commits (with its receipt) before the name is published, so the
    resend is a duplicate and still has to publish it (#3816)."""
    server, subnet = await _single(concurrent_client, db_session)
    await _send(concurrent_client, server, _grant(_NEW))

    real = agents._publish_ddns_chunk

    async def _gone(*_a: Any, **_k: Any) -> Any:
        raise OperationalError(
            "SELECT 1", {}, ConnectionResetError("gone"), connection_invalidated=True
        )

    monkeypatch.setattr(agents, "_publish_ddns_chunk", _gone)
    body = {"leases": [_end(_OLD)], "batch_id": uuid.uuid4().hex}
    headers = {"x-test-server": str(server.id)}
    url = "/api/v1/dhcp/agents/lease-events"
    try:
        first = await concurrent_client.post(url, headers=headers, json=body)
        assert first.status_code >= 500, first.text
    except OperationalError:
        pass  # the ASGI test transport re-raises what production answers 503
    monkeypatch.setattr(agents, "_publish_ddns_chunk", real)
    again = await concurrent_client.post(url, headers=headers, json=body)
    assert again.status_code == 200, again.text
    await _moved_to_new(db_session, subnet)


# ── a pair ──────────────────────────────────────────────────────────────


def _interleavings(a: list[str], b: list[str]) -> list[list[tuple[str, str]]]:
    if not a:
        return [[("b", x) for x in b]]
    if not b:
        return [[("a", x) for x in a]]
    return [[("a", a[0]), *rest] for rest in _interleavings(a[1:], b)] + [
        [("b", b[0]), *rest] for rest in _interleavings(a, b[1:])
    ]


# What one member can send: both rows in one batch, or cut between them, in
# the order Kea writes them on the member that answered or on its partner.
_CUTS = {"whole": ["new end"], "cut": ["new", "end"], "cut-end-first": ["end", "new"]}
_PAIR_CASES = {
    f"a-{ca}.b-{cb}." + "-".join(f"{m}:{w.replace(' ', '+')}" for m, w in order): order
    for ca in _CUTS
    for cb in _CUTS
    for order in _interleavings(_CUTS[ca], _CUTS[cb])
}


@pytest.mark.asyncio
@pytest.mark.parametrize("order", _PAIR_CASES.values(), ids=_PAIR_CASES.keys())
async def test_a_pair_publishes_the_name_in_every_order_and_cut(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    order: list[tuple[str, str]],
) -> None:
    peer_a, peer_b, subnet = await _setup(concurrent_client, db_session)
    peers = {"a": peer_a, "b": peer_b}
    rows = {"new": _grant(_NEW), "end": _end(_OLD)}
    for member, batch in order:
        await _send(concurrent_client, peers[member], *(rows[w] for w in batch.split()))
        forward = [n for t, n, _v in await _records(db_session) if t == "A"]
        assert "mx-050" in forward or order[0][1].startswith("end"), "the name stopped resolving"
    await _moved_to_new(db_session, subnet)


@pytest.mark.asyncio
async def test_a_partner_that_never_reports_the_new_lease_still_frees_the_name(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    peer_a, peer_b, subnet = await _setup(concurrent_client, db_session)
    await _send(concurrent_client, peer_a, _grant(_NEW))
    await _send(concurrent_client, peer_a, _end(_OLD))
    await _send(concurrent_client, peer_b, _end(_OLD))
    await _moved_to_new(db_session, subnet)


# ── what must not change ────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_another_device_asking_for_the_name_keeps_its_generated_one(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    server, _subnet = await _single(concurrent_client, db_session)
    await _send(concurrent_client, server, _grant(_NEW, mac=_OTHER_MAC))
    await _send(concurrent_client, server, _end(_OLD))
    forward = [(n, v) for t, n, v in await _records(db_session) if t == "A"]
    assert forward == [("dhcp-10-31-1-159", _NEW)], forward


@pytest.mark.asyncio
async def test_the_freed_name_goes_to_the_same_client_not_to_the_other_device(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    server, _subnet = await _single(concurrent_client, db_session)
    other = "10.31.1.7"
    await _send(concurrent_client, server, _grant(other, mac=_OTHER_MAC), _grant(_NEW))
    await _send(concurrent_client, server, _end(_OLD))
    forward = sorted((v, n) for t, n, v in await _records(db_session) if t == "A")
    assert forward == sorted([(other, "dhcp-10-31-1-7"), (_NEW, "mx-050")]), forward


@pytest.mark.asyncio
async def test_an_operators_record_keeps_the_name(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    server, subnet = await _single(concurrent_client, db_session)
    zone_id = uuid.UUID(str(subnet.dns_zone_id))
    db_session.add(
        DNSRecord(
            zone_id=zone_id,
            name="mx-050",
            fqdn="mx-050.example.",
            record_type="A",
            value="192.0.2.10",
        )
    )
    await db_session.commit()
    await _send(concurrent_client, server, _grant(_NEW))
    await _send(concurrent_client, server, _end(_OLD))
    assert [(n, v) for t, n, v in await _records(db_session) if t == "A"] == [
        ("dhcp-10-31-1-159", _NEW)
    ]
    operator = (
        await db_session.execute(
            select(func.count()).select_from(DNSRecord).where(DNSRecord.value == "192.0.2.10")
        )
    ).scalar_one()
    assert operator == 1


@pytest.mark.asyncio
async def test_two_live_leases_of_one_client_do_not_trade_the_name(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    """A laptop or a router on two VLANs that share a zone: the second lease
    has a generated name for as long as the first one lives, and takes the
    name when the first one ends."""
    subnet, block = await _ddns_subnet(db_session)
    second = Subnet(
        space_id=subnet.space_id,
        block_id=block.id,
        network="10.31.2.0/24",
        name="s2",
        dns_zone_id=subnet.dns_zone_id,
        dns_group_ids=subnet.dns_group_ids,
        dns_inherit_settings=False,
        ddns_enabled=True,
        ddns_inherit_settings=False,
        ddns_hostname_policy="client_or_generated",
    )
    db_session.add(second)
    await db_session.commit()
    server, _ = await _two_agents(db_session, [subnet, second])
    there = "10.31.2.20"

    await _send(concurrent_client, server, _grant(_OLD))
    await _send(concurrent_client, server, _grant(there))
    for _ in range(2):
        await _send(concurrent_client, server, _grant(_OLD))
        await _send(concurrent_client, server, _grant(there))
        forward = sorted((v, n) for t, n, v in await _records(db_session) if t == "A")
        assert forward == [(_OLD, "mx-050"), (there, "dhcp-10-31-2-20")], forward

    await _send(concurrent_client, server, _end(_OLD))
    forward = [(n, v) for t, n, v in await _records(db_session) if t == "A"]
    assert forward == [("mx-050", there)], forward


@pytest.mark.asyncio
async def test_a_dhcpv6_client_is_matched_by_its_duid(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    subnet, block = await _ddns_subnet(db_session)
    v6 = Subnet(
        space_id=subnet.space_id,
        block_id=block.id,
        network="2001:db8:62::/64",
        name="v6",
        dns_zone_id=subnet.dns_zone_id,
        dns_group_ids=subnet.dns_group_ids,
        dns_inherit_settings=False,
        ddns_enabled=True,
        ddns_inherit_settings=False,
        ddns_hostname_policy="client_or_generated",
    )
    db_session.add(v6)
    await db_session.commit()
    server, _ = await _two_agents(db_session, [v6])
    old, new = "2001:db8:62::59", "2001:db8:62::159"
    ids = {"mac": None, "duid": "00:01:00:01:62:94:00:01", "iaid": 1}
    stranger = {"mac": None, "duid": "00:01:00:01:62:94:00:02", "iaid": 1}

    await _send(concurrent_client, server, _grant(old, **ids))
    await _send(concurrent_client, server, _grant(new, **ids))
    await _send(concurrent_client, server, _grant("2001:db8:62::7", **stranger))
    await _send(concurrent_client, server, _end(old, **ids))
    forward = sorted((n, v) for t, n, v in await _records(db_session) if t == "AAAA")
    assert ("mx-050", new) in forward and len(forward) == 2, forward
    assert all(n != "mx-050" for n, v in forward if v == "2001:db8:62::7"), forward


@pytest.mark.asyncio
async def test_a_batch_that_frees_no_name_looks_for_nobody(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Renewals and first grants must not pay for this."""
    server, _subnet = await _single(concurrent_client, db_session)
    calls: list[Any] = []
    real = agents._leases_wanting

    async def _count(*args: Any, **kwargs: Any) -> Any:
        calls.append(args)
        return await real(*args, **kwargs)

    monkeypatch.setattr(agents, "_leases_wanting", _count)
    await _send(concurrent_client, server, _grant(_OLD), _grant(_NEW, mac=_OTHER_MAC))
    await _send(concurrent_client, server, _grant(_OLD))
    assert calls == []
    conflicts = (
        await db_session.execute(
            select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.action == "ddns_name_conflict")
        )
    ).scalar_one()
    assert conflicts == 1  # another device's clash is still on the record


# ── another client takes the old address (the second way) ───────────────


def _who(letter: str) -> dict[str, str]:
    return {"name": f"host-{letter}", "mac": f"aa:bb:cc:62:94:{ord(letter):02x}"}


# Each case: who holds what, then the one batch Kea's rows make (the order of
# the lease file), then where each name must be.
_A12, _B12, _A113, _C113 = "10.31.1.12", "10.31.1.12", "10.31.1.113", "10.31.1.113"
_REUSE: dict[str, tuple[list[tuple[str, str]], list[tuple[str, str, str]], dict[str, str]]] = {
    # A releases .12, B takes it, C releases .113, A takes that.
    "comment-steps": (
        [("a", _A12), ("c", _C113)],
        [("end", "a", _A12), ("new", "b", _B12), ("end", "c", _C113), ("new", "a", _A113)],
        {"a": _A113, "b": _B12},
    ),
    "mirrored": (
        [("a", _A113), ("c", _C113.replace("113", "12"))],
        [
            ("end", "a", _A113),
            ("new", "b", _A113),
            ("end", "c", "10.31.1.12"),
            ("new", "a", "10.31.1.12"),
        ],
        {"a": "10.31.1.12", "b": _A113},
    ),
    # Each takes the previous one's address; A goes to the text-first one.
    "chain": (
        [("a", "10.31.1.12"), ("b", "10.31.1.13"), ("c", "10.31.1.14")],
        [
            ("end", "c", "10.31.1.14"),
            ("new", "c", "10.31.1.115"),
            ("end", "b", "10.31.1.13"),
            ("new", "b", "10.31.1.14"),
            ("end", "a", "10.31.1.12"),
            ("new", "a", "10.31.1.13"),
        ],
        {"a": "10.31.1.13", "b": "10.31.1.14", "c": "10.31.1.115"},
    ),
    "swap": (
        [("a", "10.31.1.12"), ("b", "10.31.1.13")],
        [
            ("end", "a", "10.31.1.12"),
            ("end", "b", "10.31.1.13"),
            ("new", "a", "10.31.1.13"),
            ("new", "b", "10.31.1.12"),
        ],
        {"a": "10.31.1.13", "b": "10.31.1.12"},
    ),
}


def _row(kind: str, who: str, ip: str) -> dict[str, Any]:
    return (_grant if kind == "new" else _end)(ip, **_who(who))


async def _assert_names(db: AsyncSession, expected: dict[str, str]) -> None:
    records = await _records(db)
    forward = {n: v for t, n, v in records if t == "A"}
    assert forward == {f"host-{w}": ip for w, ip in expected.items()}, records
    ptrs = {n: v.split(".")[0] for t, n, v in records if t == "PTR"}
    assert ptrs == {ip.rsplit(".", 1)[1]: f"host-{w}" for w, ip in expected.items()}, records


# How the rows reach the control plane: one server; a pair where each member
# sends the whole batch; a pair that cuts it row by row, one member after the
# other or both in step; and the new leases before the ends, from one server or
# from the second member of a pair.
_DELIVERIES = [
    "one-kea",
    "one-kea-new-first",
    "pair-whole",
    "pair-row-by-row",
    "pair-in-step",
    "pair-new-first",
]


@pytest.mark.asyncio
@pytest.mark.parametrize("delivery", _DELIVERIES)
@pytest.mark.parametrize("case", _REUSE.values(), ids=_REUSE.keys())
async def test_a_client_keeps_its_name_when_another_takes_its_old_address(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    case: tuple[list[tuple[str, str]], list[tuple[str, str, str]], dict[str, str]],
    delivery: str,
) -> None:
    holding, rows, expected = case
    subnet, _block = await _ddns_subnet(db_session)
    peer_a, peer_b = await _two_agents(db_session, [subnet])
    members = [peer_a] if delivery.startswith("one-kea") else [peer_a, peer_b]
    for member in members:
        await _send(concurrent_client, member, *(_row("new", w, ip) for w, ip in holding))
    events = [_row(*r) for r in rows]

    if delivery in ("one-kea", "pair-whole"):
        for member in members:
            await _send(concurrent_client, member, *events)
    elif delivery == "pair-row-by-row":
        for member in members:
            for event in events:
                await _send(concurrent_client, member, event)
    elif delivery == "pair-in-step":
        for event in events:
            for member in members:
                await _send(concurrent_client, member, event)
    else:
        if delivery == "pair-new-first":
            await _send(concurrent_client, peer_a, *events)
        last = members[-1]
        await _send(concurrent_client, last, *(e for e in events if e["state"] == "active"))
        await _send(concurrent_client, last, *(e for e in events if e["state"] != "active"))
    await _assert_names(db_session, expected)


@pytest.mark.asyncio
async def test_a_newcomer_without_a_name_on_the_old_address_frees_it_too(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    server, _subnet = await _single(concurrent_client, db_session)
    await _send(
        concurrent_client,
        server,
        _end(_OLD),
        _grant(_OLD, name="", mac=_OTHER_MAC),
        _grant(_NEW),
    )
    forward = sorted((v, n) for t, n, v in await _records(db_session) if t == "A")
    assert forward == [(_NEW, "mx-050"), (_OLD, "dhcp-10-31-1-59")], forward


@pytest.mark.asyncio
async def test_a_client_renaming_itself_is_not_renamed_back_by_its_partner_row(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
) -> None:
    """A rename frees the old name too. The partner's lease row still has it
    until the partner reports."""
    peer_a, peer_b, _subnet = await _setup(concurrent_client, db_session)
    renamed = _grant(_OLD, name="mx-renamed")
    await _send(concurrent_client, peer_a, renamed)
    forward = [(n, v) for t, n, v in await _records(db_session) if t == "A"]
    assert forward == [("mx-renamed", _OLD)], forward
    await _send(concurrent_client, peer_b, renamed)
    forward = [(n, v) for t, n, v in await _records(db_session) if t == "A"]
    assert forward == [("mx-renamed", _OLD)], forward


@pytest.mark.asyncio
async def test_a_resend_publishes_a_name_the_resent_batch_itself_freed(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The database goes away between two publish chunks: the new address was
    published under its generated name, the old one not yet renamed. The resend
    renames it, and the name it frees is on an address of the same batch."""
    holding, rows, expected = _REUSE["comment-steps"]
    subnet, _block = await _ddns_subnet(db_session)
    server, _ = await _two_agents(db_session, [subnet])
    await _send(concurrent_client, server, *(_row("new", w, ip) for w, ip in holding))

    real = agents._publish_ddns_chunk
    chunks: list[int] = []

    async def _gone_at_the_second(*args: Any, **kwargs: Any) -> Any:
        chunks.append(1)
        if len(chunks) == 2:
            await args[0].rollback()
            raise OperationalError(
                "SELECT 1", {}, ConnectionResetError("gone"), connection_invalidated=True
            )
        return await real(*args, **kwargs)

    monkeypatch.setattr(agents, "_DDNS_CHUNK_START", 1)
    monkeypatch.setattr(agents, "_publish_ddns_chunk", _gone_at_the_second)
    body = {"leases": [_row(*r) for r in rows], "batch_id": uuid.uuid4().hex}
    headers = {"x-test-server": str(server.id)}
    url = "/api/v1/dhcp/agents/lease-events"
    try:
        first = await concurrent_client.post(url, headers=headers, json=body)
        assert first.status_code >= 500, first.text
    except OperationalError:
        pass  # the ASGI test transport re-raises what production answers 503
    monkeypatch.setattr(agents, "_publish_ddns_chunk", real)
    again = await concurrent_client.post(url, headers=headers, json=body)
    assert again.status_code == 200, again.text
    await _assert_names(db_session, expected)


@pytest.mark.asyncio
@pytest.mark.parametrize("other", ["10.31.1.70", "10.31.1.112"])
async def test_an_earlier_holder_of_the_name_does_not_take_it_from_the_one_who_moves(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    other: str,
) -> None:
    """Two devices with one host name. X had the address and the name before Y,
    and its ended lease row is still there. When Y moves, the name is Y's, not
    X's, whichever of the two addresses sorts first."""
    subnet, _block = await _ddns_subnet(db_session)
    server, _ = await _two_agents(db_session, [subnet])
    x, y = _OTHER_MAC, _MAC
    old, new = "10.31.1.12", "10.31.1.200"
    before = (datetime.now(UTC) - timedelta(hours=5)).isoformat()
    since = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    await _send(concurrent_client, server, _grant(old, "laptop", x, starts_at=before))
    await _send(concurrent_client, server, _end(old, "laptop", x))
    await _send(concurrent_client, server, _grant(old, "laptop", y, starts_at=since))
    await _send(concurrent_client, server, _grant(other, "laptop", x))
    await _send(concurrent_client, server, _grant(new, "laptop", y))
    await _send(concurrent_client, server, _end(old, "laptop", y))
    forward = {v: n for t, n, v in await _records(db_session) if t == "A"}
    assert forward[new] == "laptop", forward
    assert forward[other] == f"dhcp-{other.replace('.', '-')}", forward


@pytest.mark.asyncio
async def test_a_failure_while_offering_the_name_does_not_fail_the_batch(
    concurrent_client: AsyncClient,  # noqa: F811
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server, _subnet = await _single(concurrent_client, db_session)
    await _send(concurrent_client, server, _grant(_NEW))

    async def _broken(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(agents, "_leases_wanting", _broken)
    await _send(concurrent_client, server, _end(_OLD))
