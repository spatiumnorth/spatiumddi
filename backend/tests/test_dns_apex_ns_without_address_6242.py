"""An apex NS with no address inside its BIND9 zone is said, never refused (#6242)."""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecordOp, DNSServer
from app.services.agents.config_apply import held_zone_state
from app.services.ai.operations import (
    CreateDNSRecordArgs,
    _apply_create_dns_record,
)
from app.services.dns.zone_apex import ns_target_has_address
from app.services.dns_import.apex_ns import unaddressed_ns_warning
from app.services.dns_import.canonical import ImportedRecord, ImportedZone
from tests.test_zone_served_apex_3518 import _h, _rec, _user, _zone

_ORIGIN = "e.test."


# Each case was checked against named-checkzone of BIND 9.20.
@pytest.mark.parametrize(
    ("owners", "target", "accepted"),
    [
        ({"ns2": "A"}, "ns2", True),
        ({"ns2": "AAAA"}, "ns2", True),
        ({}, "ns2", False),
        ({"ns2": "TXT"}, "ns2", False),
        ({"ns2": "CNAME", "a": "A"}, "ns2", False),
        ({"*": "A"}, "ns2", True),
        ({"*": "CNAME"}, "ns2", False),
        ({"*": "TXT"}, "ns2", False),
        ({"*": "A", "ns2": "TXT"}, "ns2", False),
        ({"*": "A", "x.sub": "A"}, "ns2.sub", False),
        ({"*.sub": "A"}, "ns2.sub", True),
        ({"x.sub": "A"}, "sub", False),
        ({"child": "NS"}, "ns.child", True),
        ({"child": "NS"}, "child", True),
        ({"d": "DNAME"}, "a.d", False),
        ({"@": "A"}, "@", True),
        ({}, "@", False),
    ],
)
async def test_the_rule_matches_bind(owners: dict[str, str], target: str, accepted: bool) -> None:
    def fqdn(n: str) -> str:
        return _ORIGIN if n == "@" else f"{n}.{_ORIGIN}"

    held = {fqdn(n): {t} for n, t in owners.items()}
    assert ns_target_has_address(fqdn(target), _ORIGIN, held) is accepted


async def _setup(
    client: AsyncClient, db: AsyncSession, **kwargs: Any
) -> tuple[dict[str, str], Any, str]:
    h = _h(await _user(db, None))
    zone = await _zone(db, name="e.test.", **kwargs)
    await db.commit()
    base = f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}"
    return h, zone, base


async def _post(
    client: AsyncClient, base: str, h: dict[str, str], name: str, rtype: str, value: str
) -> dict[str, Any]:
    res = await client.post(
        f"{base}/records", headers=h, json={"name": name, "record_type": rtype, "value": value}
    )
    assert res.status_code == 201, res.text
    return res.json()


async def test_saving_the_ns_warns_and_names_the_missing_address(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, _, base = await _setup(client, db_session)
    body = await _post(client, base, h, "@", "NS", "ns2.e.test.")
    assert "ns2.e.test." in body["zone_warning"]
    assert "no A or AAAA record" in body["zone_warning"]
    # An unrelated record says nothing; the address clears it.
    assert (await _post(client, base, h, "www", "A", "10.0.0.1"))["zone_warning"] is None
    assert (await _post(client, base, h, "ns2", "A", "10.0.0.2"))["zone_warning"] is None


@pytest.mark.parametrize(
    "kwargs, value",
    [({}, "ns.example.org."), ({"driver": "powerdns"}, "ns2.e.test.")],
)
async def test_no_warning_where_the_server_accepts_it(
    client: AsyncClient, db_session: AsyncSession, kwargs: dict[str, str], value: str
) -> None:
    h, _, base = await _setup(client, db_session, **kwargs)
    assert (await _post(client, base, h, "@", "NS", value))["zone_warning"] is None


async def test_removing_the_last_address_warns_and_the_zone_page_agrees(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, _, base = await _setup(client, db_session)
    a4 = await _post(client, base, h, "ns2", "A", "10.0.0.2")
    a6 = await _post(client, base, h, "ns2", "AAAA", "2001:db8::2")
    assert (await _post(client, base, h, "@", "NS", "ns2"))["zone_warning"] is None
    # An addressed name server other than the placeholder is not "unaddressed".
    apex = (await client.get(f"{base}/records", headers=h)).json()
    res = await client.post(
        f"{base}/records/bulk-delete", headers=h, json={"record_ids": [a4["id"]]}
    )
    assert res.json()["zone_warning"] is None
    res = await client.post(
        f"{base}/records/bulk-delete", headers=h, json={"record_ids": [a6["id"]]}
    )
    assert "ns2.e.test." in res.json()["zone_warning"]
    after = (await client.get(f"{base}/records", headers=h)).json()
    assert apex["served_apex"]["unaddressed_ns"] == []
    assert after["served_apex"]["unaddressed_ns"] == ["ns2.e.test."]


@pytest.mark.parametrize(
    "records, unaddressed",
    [
        ([("*", "A", "10.0.0.9")], []),
        ([("child", "NS", "x.example.org.")], ["ns2.e.test."]),
        ([("ns2", "CNAME", "www")], ["ns2.e.test."]),
    ],
)
async def test_the_records_list_reads_the_rows_the_rule_needs(
    client: AsyncClient,
    db_session: AsyncSession,
    records: list[tuple[str, str, str]],
    unaddressed: list[str],
) -> None:
    h = _h(await _user(db_session, None))
    zone = await _zone(db_session, name="e.test.")
    db_session.add_all([_rec(zone, *r) for r in [("@", "NS", "ns2"), *records]])
    await db_session.commit()
    res = await client.get(f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/records", headers=h)
    assert res.json()["served_apex"]["unaddressed_ns"] == unaddressed


async def test_bulk_create_warns(client: AsyncClient, db_session: AsyncSession) -> None:
    h, _, base = await _setup(client, db_session)
    res = await client.post(
        f"{base}/records/bulk-create",
        headers=h,
        json={"records": [{"name": "@", "record_type": "NS", "value": "ns2.e.test."}]},
    )
    assert "ns2.e.test." in res.json()["zone_warning"]


async def test_a_zone_file_import_warns(client: AsyncClient, db_session: AsyncSession) -> None:
    h, _, base = await _setup(client, db_session)
    res = await client.post(
        f"{base}/import/commit",
        headers=h,
        json={"zone_file": "$ORIGIN e.test.\n@ 300 IN NS ns2\n", "conflict_strategy": "merge"},
    )
    assert res.status_code == 200, res.text
    assert "ns2.e.test." in res.json()["zone_warning"]


async def test_the_copilot_apply_warns(client: AsyncClient, db_session: AsyncSession) -> None:
    user = await _user(db_session, None)
    zone = await _zone(db_session, name="e.test.")
    await db_session.commit()
    result = await _apply_create_dns_record(
        db_session,
        user,
        CreateDNSRecordArgs(zone_id=str(zone.id), name="@", record_type="NS", value="ns2.e.test."),
    )
    assert "ns2.e.test." in result["warning"]


def test_a_server_import_warns() -> None:
    def zone(*records: tuple[str, str, str]) -> ImportedZone:
        return ImportedZone(
            name="e.test.",
            zone_type="primary",
            kind="forward",
            soa=None,
            records=[ImportedRecord(name=n, record_type=t, value=v) for n, t, v in records],
        )

    assert "ns2.e.test." in str(unaddressed_ns_warning(zone(("@", "NS", "ns2"))))
    assert unaddressed_ns_warning(zone(("@", "NS", "ns2"), ("ns2", "A", "10.0.0.1"))) is None


async def _ops(db: AsyncSession, rtype: str) -> list[DNSRecordOp]:
    rows = (
        await db.execute(
            select(DNSRecordOp)
            .order_by(DNSRecordOp.created_at, DNSRecordOp.seq)
            .execution_options(populate_existing=True)
        )
    ).scalars()
    return [o for o in rows if o.record.get("type") == rtype]


@pytest.mark.parametrize("state", ["failed", "pending"])
async def test_adding_the_address_queues_the_refused_ns_again(
    client: AsyncClient, db_session: AsyncSession, state: str
) -> None:
    h, _, base = await _setup(client, db_session)
    await _post(client, base, h, "@", "NS", "ns2.e.test.")
    (refused,) = await _ops(db_session, "NS")
    refused.state = state
    refused.attempts = 8 if state == "failed" else 2
    refused.last_error = "nsupdate returned rcode=5"
    await db_session.commit()

    state_body = (await client.get(f"{base}/server-state", headers=h)).json()
    (change,) = state_body["servers"][0]["refused_changes"]
    assert (change["name"], change["record_type"], change["state"]) == ("@", "NS", state)
    assert "rcode=5" in change["error"]

    await _post(client, base, h, "ns2", "A", "10.0.0.2")
    ns_ops = await _ops(db_session, "NS")
    assert [o.state for o in ns_ops] == [state, "pending"]
    assert [m["value"] for m in ns_ops[-1].record["rrset"]["members"]] == ["ns2.e.test."]
    # After the address it needs, not before.
    (a_op,) = await _ops(db_session, "A")
    assert (a_op.created_at, a_op.seq) < (ns_ops[-1].created_at, ns_ops[-1].seq)


async def test_an_applied_ns_is_not_queued_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, _, base = await _setup(client, db_session)
    await _post(client, base, h, "@", "NS", "ns2.e.test.")
    (op,) = await _ops(db_session, "NS")
    op.state = "applied"
    await db_session.commit()
    await _post(client, base, h, "ns2", "A", "10.0.0.2")
    assert len(await _ops(db_session, "NS")) == 1


async def test_the_server_state_says_what_a_held_zone_serves(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, zone, base = await _setup(client, db_session)
    server = (
        await db_session.execute(select(DNSServer).where(DNSServer.group_id == zone.group_id))
    ).scalar_one()
    server.config_apply_status = "reverted"
    server.config_apply_error = (
        "partial apply: named-checkzone refused a zone file, held back until the data loads; "
        "every other change in this config is live: e.test: zone e.test/IN: NS 'ns2.e.test' "
        "is a CNAME (illegal) (still served from its last good copy)"
    )
    await db_session.commit()
    res = await client.get(f"{base}/server-state", headers=h)
    assert res.json()["servers"][0]["held"] == "last_good"


def test_held_zone_state_reads_only_the_named_zone() -> None:
    error = (
        "partial apply: named-checkzone refused 2 zone files, held back until the data loads; "
        "every other change in this config is live: a.test (view in): bad "
        "(still served from its last good copy); b.a.test: bad (not served)"
    )
    assert held_zone_state("reverted", error, "a.test.") == "last_good"
    assert held_zone_state("reverted", error, "b.a.test.") == "not_served"
    assert held_zone_state("reverted", error, "test.") is None
    assert held_zone_state("ok", error, "a.test.") is None


@pytest.mark.parametrize(
    "records",
    [
        [("@", "NS", "ns2.e.test."), ("ns2", "A", "10.0.0.2")],
        [("ns2", "A", "10.0.0.2"), ("@", "NS", "ns2.e.test.")],
    ],
)
async def test_an_ns_saved_with_its_address_is_queued_once(
    client: AsyncClient, db_session: AsyncSession, records: list[tuple[str, str, str]]
) -> None:
    h, _, base = await _setup(client, db_session)
    res = await client.post(
        f"{base}/records/bulk-create",
        headers=h,
        json={"records": [{"name": n, "record_type": t, "value": v} for n, t, v in records]},
    )
    assert res.json()["created"] == 2, res.text
    assert len(await _ops(db_session, "NS")) == 1


async def test_an_ns_still_on_its_way_is_not_queued_again(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, _, base = await _setup(client, db_session)
    await _post(client, base, h, "@", "NS", "ns2.e.test.")
    await _post(client, base, h, "ns2", "A", "10.0.0.2")
    await _post(client, base, h, "ns2", "A", "10.0.0.3")
    assert len(await _ops(db_session, "NS")) == 1


@pytest.mark.parametrize("may_read_records", [False, True])
async def test_refused_changes_need_read_on_records(
    client: AsyncClient, db_session: AsyncSession, may_read_records: bool
) -> None:
    h, zone, base = await _setup(client, db_session)
    await _post(client, base, h, "@", "NS", "ns2.e.test.")
    (refused,) = await _ops(db_session, "NS")
    refused.state = "failed"
    refused.last_error = "nsupdate returned rcode=5"
    types = ["dns_group", "dns_zone"] + (["dns_record"] if may_read_records else [])
    reader = await _user(db_session, [{"action": "read", "resource_type": t} for t in types])
    await db_session.commit()

    res = await client.get(f"{base}/server-state", headers=_h(reader))
    assert res.status_code == 200, res.text
    assert len(res.json()["servers"][0]["refused_changes"]) == int(may_read_records)


def test_a_cut_report_does_not_say_the_zone_is_not_held() -> None:
    error = (
        "partial apply: named-checkzone refused 40 zone files, held back until the data loads; "
        "every other change in this config is live: a.test: bad (not served); b.te…"
    )
    assert held_zone_state("reverted", error, "a.test.") == "not_served"
    assert held_zone_state("reverted", error, "z.test.") == "unknown"


def test_a_delegation_outranks_a_dname_at_the_same_name() -> None:
    # named loads this and takes the name server: the name is delegated.
    owners = {"sub.e.test.": {"NS", "DNAME"}}
    assert ns_target_has_address("a.sub.e.test.", _ORIGIN, owners)
