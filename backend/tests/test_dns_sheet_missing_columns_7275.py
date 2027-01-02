"""#7275: a records sheet says nothing about a column it does not have.

Only ``name``, ``type`` and ``value`` are required. The import read any other
column that was not in the file as an empty cell, and an empty cell clears. So
a sheet without a ``view`` column took the view off each record it named, and
names of an inside view were answered outside. TTLs, comments and the priority
of an MX went the same way.

The contract: a record keeps what the file has no column for, in its own view.
An empty cell in a column that is there still clears. Where the file would
leave open which view a new record is for, the row is an error.
"""

from __future__ import annotations

import csv
import io
from typing import Any

import pytest
from httpx import AsyncClient
from openpyxl import Workbook
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSPool, DNSPoolMember, DNSRecord, DNSView
from app.services.dns.ingest import EXTERNAL_IMPORT_SOURCE
from app.services.dns.tsig import zone_holding_views
from tests.test_dns_zone_spreadsheet_2139 import ZONE, _commit, _headers, _preview, _rec, _zone

ALL = "id,name,type,ttl,value,priority,weight,port,view,comment"
REST = "ttl,priority,weight,port,view,comment"


async def _split(db: AsyncSession) -> tuple[Any, Any, dict[str, DNSView]]:
    """A zone with records of its own in two views, and one that every view has."""
    grp, zone, _ = await _zone(db)
    views = {n: DNSView(group_id=grp.id, name=n) for n in ("inside", "outside")}
    db.add_all(views.values())
    await db.flush()
    inside, outside = views["inside"].id, views["outside"].id
    db.add_all(
        [
            _rec(zone, "payroll", "A", "198.51.100.7", view_id=inside, ttl=300),
            _rec(
                zone, "www", "A", "198.51.100.80", view_id=inside, tags={"comment": "the old one"}
            ),
            _rec(zone, "www", "A", "203.0.113.80", view_id=outside),
            _rec(zone, "_sip._tcp", "SRV", "sip", view_id=inside, priority=1, weight=2, port=5061),
            _rec(zone, "@", "MX", "mail.example.com.", priority=5, ttl=600),
        ]
    )
    await db.commit()
    return grp, zone, views


async def _state(db: AsyncSession, zone: Any) -> list[dict[str, str]]:
    """Every record as the cells of a full sheet, ``view`` by its name."""
    names = {v.id: v.name for v in (await db.execute(select(DNSView))).scalars()}
    query = select(DNSRecord).where(DNSRecord.zone_id == zone.id)
    query = query.execution_options(populate_existing=True)
    rows = [
        {
            "id": r.id,
            "name": r.name,
            "type": r.record_type,
            "ttl": r.ttl,
            "value": r.value,
            "priority": r.priority,
            "weight": r.weight,
            "port": r.port,
            "view": names.get(r.view_id) if r.view_id else None,
            "comment": (r.tags or {}).get("comment"),
        }
        for r in (await db.execute(query)).scalars()
    ]
    cells = [{k: "" if v is None else str(v) for k, v in row.items()} for row in rows]
    return sorted(cells, key=lambda c: (c["name"], c["type"], c["value"], c["view"]))


def _sheet(columns: str, rows: list[dict[str, str]], filename: str = "records.csv") -> bytes:
    """The *rows* with these columns and no other."""
    heads = columns.split(",")
    table = [heads] + [[row.get(h.lower().rstrip("s"), "") for h in heads] for row in rows]
    if filename.endswith(".xlsx"):
        wb = Workbook()
        for line in table:
            wb.active.append(line)
        out = io.BytesIO()
        wb.save(out)
        return out.getvalue()
    buf = io.StringIO()
    csv.writer(buf).writerows(table)
    return buf.getvalue().encode()


def _row(name: str, rtype: str, value: str, **cells: str) -> dict[str, str]:
    return {"name": name, "type": rtype, "value": value, **cells}


def _nothing_planned(p: dict[str, Any]) -> None:
    assert [p[k] for k in ("to_create", "to_update", "to_delete", "errors")] == [[], [], [], []]


@pytest.mark.parametrize("mode", ["merge", "replace"])
@pytest.mark.parametrize("filename", ["records.csv", "records.xlsx"])
@pytest.mark.parametrize(
    "columns", ["id,name,type,value", "name,type,value", "id,name,type,value,Views"]
)
async def test_a_record_keeps_what_the_sheet_has_no_column_for(
    client: AsyncClient, db_session: AsyncSession, columns: str, filename: str, mode: str
) -> None:
    h = await _headers(db_session)
    grp, zone, views = await _split(db_session)
    # Two views with the same record: without the column their rows are alike.
    db_session.add_all(_rec(zone, "ns1", "A", "192.0.2.53", view_id=v.id) for v in views.values())
    await db_session.commit()
    before = await _state(db_session, zone)
    data = _sheet(columns, before, filename)

    p = await _preview(client, h, grp, zone, data, mode=mode, filename=filename)
    _nothing_planned(p)
    assert len(p["unchanged"]) == len(before)
    await _commit(client, h, grp, zone, data, mode=mode, confirm=ZONE, filename=filename)
    assert await _state(db_session, zone) == before


async def test_a_row_changes_what_it_says_and_no_more(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    grp, zone, _ = await _split(db_session)
    rows = {(r["name"], r["type"], r["view"]): r for r in await _state(db_session, zone)}
    rows["payroll", "A", "inside"]["value"] = "198.51.100.8"
    rows["_sip._tcp", "SRV", "inside"]["name"] = "_sips._tcp"
    # With an id the type may be left empty.
    data = _sheet("id,name,type,value", [r | {"type": ""} for r in rows.values()])

    p = await _preview(client, h, grp, zone, data)
    assert sorted((u["name"], u["changed_fields"], u["view"]) for u in p["to_update"]) == [
        ("_sips._tcp", ["name"], "inside"),
        ("payroll", ["value"], "inside"),
    ]
    await _commit(client, h, grp, zone, data)
    after = {(r["name"], r["type"], r["view"]): r for r in await _state(db_session, zone)}
    assert after["payroll", "A", "inside"] == rows["payroll", "A", "inside"]
    assert after["_sips._tcp", "SRV", "inside"] == rows["_sip._tcp", "SRV", "inside"]


async def test_an_empty_cell_in_a_column_that_is_there_still_clears(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    grp, zone, _ = await _split(db_session)
    rows = await _state(db_session, zone)
    for r in rows:
        r.update(ttl="", view="", comment="")
    data = _sheet(ALL, rows)
    p = await _preview(client, h, grp, zone, data)
    changed = {(u["name"], u["value"]): u["changed_fields"] for u in p["to_update"]}
    assert changed == {
        ("payroll", "198.51.100.7"): ["ttl", "view"],
        ("www", "198.51.100.80"): ["view", "comment"],
        ("www", "203.0.113.80"): ["view"],
        ("_sip._tcp", "sip"): ["view"],
        ("@", "mail.example.com."): ["ttl"],
    }


@pytest.mark.parametrize(
    ("columns", "has", "rows", "after"),
    [
        # One row stands for the record of every view that has it.
        ("ttl", "in/10/60 out/10/90", ["ttl=60"], "in/10/60 out/10/60"),
        ("comment", "in/10/60 out/10/90 out/20/90", [""], "in/10/60 out/10/90 out/20/90"),
        # An export has a row for each record. Rows that are alike are one, and
        # where they differ each stands for the record that is as it says.
        ("ttl", "in/10/60 out/10/60", ["ttl=90", "ttl=90"], "in/10/90 out/10/90"),
        ("ttl", "in/10/60 out/10/90", ["ttl=90", "ttl=60"], "in/10/60 out/10/90"),
        ("comment", "in/10/60/a out/10/60/b", ["comment=b", "comment=a"], "in/10/60/a out/10/60/b"),
        # One of two that differ was changed. The file does not say which one.
        ("ttl", "in/10/60 out/10/90", ["ttl=300", "ttl=60"], "2: column view or id"),
        ("ttl,view", "in/10/60 in/20/90", ["ttl=300,view=in", "ttl=60,view=in"], "2: column id"),
        # Another number is another record.
        ("priority", "in/10/60 out/10/90 out/20/60", ["priority=20"], "out/20/60"),
        # A new number is for the record, in every view, that no row describes.
        ("priority", "in/10/60 out/20/90", ["priority=30"], "in/30/60 out/30/90"),
        ("priority", "all/10/60 all/20/90", ["priority=30", "priority=10"], "all/10/60 all/30/90"),
        ("priority", "all/10/60 all/20/90", ["priority=30", "priority=40"], "all/30/60 all/40/90"),
        ("priority", "in/10/60 out/20/90", ["priority=30", "priority=40"], "3: column view or id"),
        # A number may be in the value.
        ("comment", "in/10/60 in/20/90", ["", "value=20 mx.example.com."], "in/10/60 in/20/90"),
        # A row more than there are records.
        ("ttl", "in/10/60 out/10/60", ["ttl=60"] * 3, "4: row 2 already names this record"),
        ("ttl", "in/10/60", ["ttl=90", "ttl=60"], "3: row 2 already names this record"),
        # A sheet with every column: one row, one record, also of two that are alike.
        (REST, "in/10/60 in/10/60", ["ttl=60,priority=10,view=in"], "in/10/60"),
    ],
)
async def test_which_records_a_row_stands_for(
    client: AsyncClient,
    db_session: AsyncSession,
    columns: str,
    has: str,
    rows: list[str],
    after: str,
) -> None:
    """The records of one name, type and value, each as view/priority/TTL and
    perhaps its comment, before and after a replace, or the row that is an
    error and why. Each view has one more record, so it goes on to answer."""
    h = await _headers(db_session)
    grp, zone, _ = await _zone(db_session)
    views = {n: DNSView(group_id=grp.id, name=n) for n in ("in", "out")}
    db_session.add_all(views.values())
    await db_session.flush()
    for view, priority, ttl, *comment in (r.split("/") for r in has.split()):
        db_session.add(
            _rec(
                *(zone, "eu", "MX", "mx.example.com."),
                view_id=views[view].id if view in views else None,
                priority=int(priority),
                ttl=int(ttl),
                tags={"comment": c for c in comment},
            )
        )
    db_session.add_all(_rec(zone, n, "TXT", '"x"', view_id=v.id) for n, v in views.items())
    await db_session.commit()
    said = [dict(c.split("=", 1) for c in row.split(",") if c) for row in rows]
    sheet = [_row("eu", "MX", "mx.example.com.") | cells for cells in said]
    sheet += [_row(n, "TXT", '"x"', view=n) for n in views]
    data = _sheet(f"name,type,value,{columns}", sheet)

    if after[1] == ":":
        p = await _preview(client, h, grp, zone, data, mode="replace")
        assert [e["row"] for e in p["errors"]] == [int(after[0])]
        assert after[3:] in p["errors"][0]["reason"]
        return
    done = await _commit(client, h, grp, zone, data, mode="replace", confirm=ZONE)
    assert done["unchanged"] + done["updated"] + done["deleted"] == len(has.split()) + len(views)
    left = [
        "/".join([r["view"] or "all", r["priority"], r["ttl"], r["comment"]]).rstrip("/")
        for r in await _state(db_session, zone)
        if r["name"] == "eu"
    ]
    assert sorted(left) == after.split()


async def test_a_row_with_an_id_goes_first(client: AsyncClient, db_session: AsyncSession) -> None:
    """In whatever order they are, a row without one cannot take its record."""
    h = await _headers(db_session)
    grp, zone, _ = await _split(db_session)
    row = next(r for r in await _state(db_session, zone) if r["name"] == "payroll")
    data = _sheet("id,name,type,value", [row | {"id": ""}, row | {"value": "198.51.100.8"}])
    p = await _preview(client, h, grp, zone, data)
    assert [(u["row"], u["value"]) for u in p["to_update"]] == [(3, "198.51.100.8")]
    assert [e["row"] for e in p["errors"]] == [2]
    assert "row 3 already names this record" in p["errors"][0]["reason"]


async def test_a_row_with_a_view_means_that_view(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    grp, zone, views = await _split(db_session)
    db_session.add_all(
        _rec(zone, "api", "A", "192.0.2.5", view_id=v.id, ttl=60) for v in views.values()
    )
    await db_session.commit()
    rows = [
        _row("api", "A", "192.0.2.5", ttl="120", view="inside"),
        # An empty cell is every view, whatever a view of its own has.
        _row("payroll", "A", "198.51.100.7", ttl="300"),
    ]
    p = await _preview(client, h, grp, zone, _sheet("name,type,value,ttl,view", rows))
    assert [(u["name"], u["view"], u["changed_fields"]) for u in p["to_update"]] == [
        ("api", "inside", ["ttl"])
    ]
    assert [(c["name"], c["view"]) for c in p["to_create"]] == [("payroll", None)]


async def test_replace_deletes_what_no_row_names(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    grp, zone, _ = await _split(db_session)
    before = await _state(db_session, zone)
    kept = [r for r in before if r["value"] != "198.51.100.80"]
    data = _sheet("name,type,value", kept)
    p = await _preview(client, h, grp, zone, data, mode="replace")
    assert [(d["name"], d["value"], d["view"]) for d in p["to_delete"]] == [
        ("www", "198.51.100.80", "inside")
    ]
    await _commit(client, h, grp, zone, data, mode="replace", confirm=ZONE)
    assert await _state(db_session, zone) == kept


@pytest.mark.parametrize("mode", ["merge", "replace"])
async def test_a_new_record_where_only_views_have_the_name_is_an_error(
    client: AsyncClient, db_session: AsyncSession, mode: str
) -> None:
    """``payroll`` moved to another address: added for every view, the new
    address would be answered outside, where the old one never was."""
    h = await _headers(db_session)
    grp, zone, _ = await _split(db_session)
    before = await _state(db_session, zone)
    rows = [_row("payroll", "A", "198.51.100.8"), _row("www", "AAAA", "2001:db8::80")]
    data = _sheet("name,type,value", rows)

    # The errors are in the order of the rows, whatever they are about.
    p = await _preview(
        client, h, grp, zone, _sheet("name,type,value", [*rows, _row("x", "A", "none")]), mode=mode
    )
    assert [e["row"] for e in p["errors"]] == [2, 3, 4]
    p = await _preview(client, h, grp, zone, data, mode=mode)
    assert p["to_create"] == []
    reasons = {e["name"]: e["reason"] for e in p["errors"]}
    assert set(reasons) == {"payroll", "www"}
    assert "inside" in reasons["payroll"] and "outside" not in reasons["payroll"]
    assert "inside, outside" in reasons["www"]
    assert all("column view" in r for r in reasons.values())
    await _commit(client, h, grp, zone, data, mode=mode, confirm=ZONE, expect=422)
    assert await _state(db_session, zone) == before

    # With the column there the sheet says it, and an empty cell is every view.
    rows[1]["view"] = "outside"
    p = await _preview(client, h, grp, zone, _sheet("name,type,value,view", rows))
    assert p["errors"] == []
    assert [(c["name"], c["view"]) for c in p["to_create"]] == [
        ("payroll", None),
        ("www", "outside"),
    ]


async def test_a_new_record_beside_shared_ones(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A name that every view has takes a new record for every view, unless
    the records of that type are split by view."""
    h = await _headers(db_session)
    grp, zone, views = await _split(db_session)
    db_session.add(_rec(zone, "@", "A", "198.51.100.1", view_id=views["inside"].id))
    await db_session.commit()
    rows = [_row("@", "TXT", '"v=spf1 -all"'), _row("@", "A", "198.51.100.2")]
    p = await _preview(client, h, grp, zone, _sheet("name,type,value", rows))
    assert [(c["record_type"], c["view"]) for c in p["to_create"]] == [("TXT", None)]
    assert [(e["row"], e["record_type"]) for e in p["errors"]] == [(3, "A")]


async def test_what_every_view_will_answer_is_told(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    grp, zone, _ = await _split(db_session)
    data = _sheet("name,type,value", [_row("added", "A", "203.0.113.81")])
    for answer in (
        await _preview(client, h, grp, zone, data),
        await _commit(client, h, grp, zone, data),
    ):
        assert answer["notes"] == [
            "New records without a view: 1. Every view that serves this zone will answer them."
        ]
    rows = await _state(db_session, zone)
    assert [r["view"] for r in rows if r["name"] == "added"] == [""]

    # An empty cell means the same, for a new record and for one that had a view.
    sheet = [
        _row("added2", "A", "203.0.113.82"),
        _row("added3", "A", "203.0.113.83"),
        _row("added4", "A", "203.0.113.84", view="inside"),
        next(r for r in rows if r["name"] == "payroll") | {"view": ""},
    ]
    p = await _preview(client, h, grp, zone, _sheet(ALL, sheet))
    assert p["notes"] == [
        "New records without a view: 2. Every view that serves this zone will answer them.",
        "Records that lose their view: 1. Every view that serves this zone will answer them.",
    ]


@pytest.mark.parametrize("mode", ["merge", "replace"])
async def test_a_pinned_zone_has_one_view_to_mean(
    client: AsyncClient, db_session: AsyncSession, mode: str
) -> None:
    """Also when a replace deletes the only record that names the view."""
    h = await _headers(db_session)
    grp, zone, _ = await _zone(db_session)
    view = DNSView(group_id=grp.id, name="inside")
    db_session.add_all([view, DNSView(group_id=grp.id, name="outside")])
    await db_session.flush()
    zone.view_id = view.id
    db_session.add(_rec(zone, "db", "A", "198.51.100.3", view_id=view.id))
    await db_session.commit()
    data = _sheet("name,type,value", [_row("db", "A", "198.51.100.4")])
    p = await _preview(client, h, grp, zone, data, mode=mode)
    assert p["errors"] == [] and p["notes"] == []
    assert [c["value"] for c in p["to_create"]] == ["198.51.100.4"]


@pytest.mark.parametrize("others", [["outside"], ["inside", "outside"]])
async def test_a_pinned_zone_asks_for_a_name_that_another_view_has(
    client: AsyncClient, db_session: AsyncSession, others: list[str]
) -> None:
    """``db`` has an address in ``outside`` from before the zone was pinned to
    ``inside``. A new one could be meant for either, and would be answered
    inside."""
    h = await _headers(db_session)
    grp, zone, _ = await _zone(db_session)
    views = {n: DNSView(group_id=grp.id, name=n) for n in ("inside", "outside")}
    db_session.add_all(views.values())
    await db_session.flush()
    zone.view_id = views["inside"].id
    for i, n in enumerate(others):
        db_session.add(_rec(zone, "db", "A", f"198.51.100.{i}", view_id=views[n].id))
    await db_session.commit()
    data = _sheet("name,type,value", [_row("db", "A", "198.51.100.9")])
    p = await _preview(client, h, grp, zone, data)
    reasons = [(e["row"], f" {', '.join(others)}," in e["reason"]) for e in p["errors"]]
    assert reasons == [(2, True)]


@pytest.mark.parametrize("views", [["inside"], ["inside", "outside"]])
async def test_where_one_view_serves_the_zone_there_is_no_question(
    client: AsyncClient, db_session: AsyncSession, views: list[str]
) -> None:
    """Each record that has a view is in ``inside``, so only that serves the zone."""
    h = await _headers(db_session)
    grp, zone, _ = await _zone(db_session)
    made = [DNSView(group_id=grp.id, name=n) for n in views]
    db_session.add_all(made)
    await db_session.flush()
    db_session.add(_rec(zone, "db", "A", "198.51.100.3", view_id=made[0].id))
    await db_session.commit()
    data = _sheet("name,type,value", [_row("db", "A", "198.51.100.4")])
    done = await _commit(client, h, grp, zone, data)
    assert done["created"] == 1
    assert [v["name"] for v in await zone_holding_views(db_session, zone)] == ["inside"]


@pytest.mark.parametrize("beside", [[], [_row("shop", "TXT", '"x"', view="inside")]])
async def test_a_view_that_would_be_left_alone_is_no_answer(
    client: AsyncClient, db_session: AsyncSession, beside: list[dict[str, str]]
) -> None:
    """A replace that deletes the last record of ``outside`` would leave the
    zone in ``inside`` alone. That does not have the address of ``shop``, or no
    more than a record of another type there."""
    h = await _headers(db_session)
    grp, zone, _ = await _split(db_session)
    kept = [_row("payroll", "A", "198.51.100.7", view="inside"), *beside]
    rows = [*kept, _row("shop", "A", "203.0.113.8", view="outside")]
    sheet = _sheet("name,type,value,view", rows)
    await _commit(client, h, grp, zone, sheet, mode="replace", confirm=ZONE)

    data = _sheet("name,type,value", [*kept, _row("shop", "A", "203.0.113.9")])
    p = await _preview(client, h, grp, zone, data, mode="replace")
    assert [(e["name"], "the view outside," in e["reason"]) for e in p["errors"]] == [
        ("shop", True)
    ]
    # Nor is it for a name that ``inside`` has: both views answer the zone today.
    data = _sheet("name,type,value", [*kept, _row("payroll", "A", "198.51.100.8")])
    p = await _preview(client, h, grp, zone, data, mode="replace")
    assert [(e["name"], "the view inside," in e["reason"]) for e in p["errors"]] == [
        ("payroll", True)
    ]


async def _www_in_two_views(db: AsyncSession) -> tuple[Any, Any]:
    """``www`` has an address in each view, and no other record has a view."""
    grp, zone, _ = await _zone(db)
    views = {n: DNSView(group_id=grp.id, name=n) for n in ("inside", "outside")}
    db.add_all(views.values())
    await db.flush()
    db.add_all(
        [
            _rec(zone, "www", "A", "198.51.100.80", view_id=views["inside"].id),
            _rec(zone, "www", "A", "203.0.113.80", view_id=views["outside"].id),
            _rec(zone, "mail", "A", "203.0.113.25"),
        ]
    )
    await db.commit()
    return grp, zone


@pytest.mark.parametrize("step", ["preview", "commit"])
@pytest.mark.parametrize(
    ("side", "value"), [("inside", "198.51.100.81"), ("outside", "203.0.113.81")]
)
async def test_a_name_that_two_views_have_is_asked_for_when_one_is_left(
    client: AsyncClient, db_session: AsyncSession, side: str, value: str, step: str
) -> None:
    """The file changes one of the two addresses, so a replace deletes the old
    one and the other view alone would serve the zone. That has the name, but
    never had this address."""
    h = await _headers(db_session)
    grp, zone = await _www_in_two_views(db_session)
    before = await _state(db_session, zone)
    rows = [r | {"value": value} if r["view"] == side else r for r in before]
    data = _sheet("name,type,value", rows)
    if step == "preview":
        p = await _preview(client, h, grp, zone, data, mode="replace")
        assert [(e["name"], "views inside, outside," in e["reason"]) for e in p["errors"]] == [
            ("www", True)
        ]
        return
    await _commit(client, h, grp, zone, data, mode="replace", confirm=ZONE, expect=422)
    assert await _state(db_session, zone) == before
    served = [v["name"] for v in await zone_holding_views(db_session, zone)]
    assert served == ["inside", "outside"]


@pytest.mark.parametrize("pinned", [False, True])
async def test_the_views_of_a_geo_pool_serve_the_zone_too(
    client: AsyncClient, db_session: AsyncSession, pinned: bool
) -> None:
    """A pool that is steered by the client's network (#530) has views of its
    own, and one for all other clients. They answer what has no view."""
    h = await _headers(db_session)
    grp, zone, _ = await _zone(db_session)
    view = DNSView(group_id=grp.id, name="inside")
    pool = DNSPool(
        group_id=grp.id, zone_id=zone.id, name="p", record_name="p", record_type="A", ttl=30
    )
    db_session.add_all([view, pool])
    await db_session.flush()
    zone.view_id = view.id if pinned else None
    db_session.add_all(
        [
            DNSPoolMember(pool_id=pool.id, address="203.0.113.9", serving_cidrs=["203.0.113.0/24"]),
            _rec(zone, "db", "A", "198.51.100.3", view_id=view.id),
        ]
    )
    await db_session.commit()
    data = _sheet("name,type,value", [_row("db", "A", "198.51.100.4")])
    p = await _preview(client, h, grp, zone, data)
    assert [(e["row"], "view inside" in e["reason"]) for e in p["errors"]] == [(2, True)]


async def _one_scoped(db: AsyncSession) -> tuple[Any, Any, dict[str, DNSView]]:
    """``vault`` alone keeps the whole zone in ``inside``. The record that a
    client registered there does not decide where the zone is served."""
    grp, zone, _ = await _zone(db)
    views = {n: DNSView(group_id=grp.id, name=n) for n in ("inside", "outside")}
    db.add_all(views.values())
    await db.flush()
    inside = views["inside"].id
    db.add_all(
        [
            _rec(zone, "vault", "A", "198.51.100.3", view_id=inside),
            _rec(zone, "srv1", "A", "198.51.100.11"),
            _rec(zone, "srv2", "A", "198.51.100.12"),
            _rec(
                *(zone, "pc1", "A", "198.51.100.13"),
                view_id=inside,
                import_source=EXTERNAL_IMPORT_SOURCE,
            ),
        ]
    )
    await db.commit()
    assert [v["name"] for v in await zone_holding_views(db, zone)] == ["inside"]
    return grp, zone, views


OPENS = (
    "Views that start to answer this zone: outside. Each will answer the whole zone, "
    "except records that are in another view."
)


@pytest.mark.parametrize(
    ("mode", "notes"),
    [
        (
            "merge",
            [
                "Records that lose their view: 1. "
                "Every view that serves this zone will answer them.",
                OPENS,
            ],
        ),
        ("replace", [OPENS]),
    ],
)
async def test_a_view_that_gets_the_whole_zone_is_told(
    client: AsyncClient, db_session: AsyncSession, mode: str, notes: list[str]
) -> None:
    """One record loses its view, or is deleted: every name is answered outside."""
    h = await _headers(db_session)
    grp, zone, _ = await _one_scoped(db_session)
    rows = await _state(db_session, zone)
    vault = next(r for r in rows if r["name"] == "vault")
    if mode == "merge":
        vault["view"] = ""
    else:
        rows.remove(vault)
    data = _sheet(ALL, rows)
    assert (await _preview(client, h, grp, zone, data, mode=mode))["notes"] == notes
    done = await _commit(client, h, grp, zone, data, mode=mode, confirm=ZONE)
    assert done["notes"] == notes
    served = [v["name"] for v in await zone_holding_views(db_session, zone)]
    assert served == ["inside", "outside"]


@pytest.mark.parametrize("names", [["srv1", "srv2"], ["new1", "new2"]])
async def test_a_sheet_without_a_view_column_opens_the_zone_to_no_view(
    client: AsyncClient, db_session: AsyncSession, names: list[str]
) -> None:
    """A replace that leaves out ``vault`` would answer the rest outside, the
    names it has and the ones that are new."""
    h = await _headers(db_session)
    grp, zone, _ = await _one_scoped(db_session)
    before = await _state(db_session, zone)
    rows = [_row(n, "A", f"198.51.100.1{i}") for i, n in enumerate(names, start=1)]
    data = _sheet("name,type,value", rows)
    p = await _preview(client, h, grp, zone, data, mode="replace")
    assert [(e["row"], e["name"]) for e in p["errors"]] == [(None, None)]
    reason = p["errors"][0]["reason"]
    assert "whole zone" in reason and "(outside)" in reason and "column view" in reason
    assert "deletes vault A 198.51.100.3, " in reason
    await _commit(client, h, grp, zone, data, mode="replace", confirm=ZONE, expect=422)
    assert await _state(db_session, zone) == before
    # It opens nothing when it deletes nothing, or when a row that is wrong is
    # the reason why it would delete ``vault``.
    assert (await _preview(client, h, grp, zone, data))["errors"] == []
    wrong = _sheet("name,type,value", [*rows, _row("vault", "A", "none")])
    p = await _preview(client, h, grp, zone, wrong, mode="replace")
    assert [e["row"] for e in p["errors"]] == [4]

    # With the column there the sheet says it.
    p = await _preview(client, h, grp, zone, _sheet("name,type,value,view", rows), mode="replace")
    assert p["errors"] == [] and p["notes"][-1] == OPENS


@pytest.mark.parametrize("step", ["preview", "commit"])
@pytest.mark.parametrize(
    ("more", "deletes"),
    [
        (0, "deletes www A 203.0.113.80, and"),
        (4, "deletes www A 203.0.113.80, x0 A 203.0.113.90, x1 A 203.0.113.91 and 2 more, and"),
    ],
)
async def test_a_sheet_without_a_view_column_closes_the_zone_to_no_view(
    client: AsyncClient, db_session: AsyncSession, more: int, deletes: str, step: str
) -> None:
    """A replace that leaves out what ``outside`` has of its own: nobody there
    would get an answer for any name of the zone, ``mail`` among them. That it
    deletes ``gone`` too does not matter, as ``inside`` still has ``www``."""
    h = await _headers(db_session)
    grp, zone = await _www_in_two_views(db_session)
    rows = [_row(f"x{i}", "A", f"203.0.113.9{i}", view="outside") for i in range(more)]
    rows.append(_row("gone", "A", "198.51.100.9", view="inside"))
    await _commit(client, h, grp, zone, _sheet("name,type,value,view", rows))
    before = await _state(db_session, zone)
    kept = [r for r in before if r["view"] != "outside" and r["name"] != "gone"]
    data = _sheet("name,type,value", kept)
    if step == "preview":
        p = await _preview(client, h, grp, zone, data, mode="replace")
        assert [(e["row"], e["name"]) for e in p["errors"]] == [(None, None)]
        reason = p["errors"][0]["reason"]
        assert "close the whole zone" in reason and "(outside)" in reason
        assert deletes in reason and "column view" in reason
        assert [n for n in p["notes"] if n.startswith("Views")] == []
        return
    await _commit(client, h, grp, zone, data, mode="replace", confirm=ZONE, expect=422)
    assert await _state(db_session, zone) == before
    served = [v["name"] for v in await zone_holding_views(db_session, zone)]
    assert served == ["inside", "outside"]

    # With the column there the sheet says it.
    data = _sheet("name,type,value,view", kept)
    done = await _commit(client, h, grp, zone, data, mode="replace", confirm=ZONE)
    assert done["notes"][-1] == "Views that stop answering this zone: outside."
    assert await _state(db_session, zone) == kept
    assert [v["name"] for v in await zone_holding_views(db_session, zone)] == ["inside"]


async def test_the_error_names_no_record_that_every_view_has(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The views of a geo pool have no id, and a record for every view names
    none. ``srv2`` is deleted too, but the zone would not open because of it."""
    h = await _headers(db_session)
    grp, zone, _ = await _one_scoped(db_session)
    pool = DNSPool(
        group_id=grp.id, zone_id=zone.id, name="p", record_name="p", record_type="A", ttl=30
    )
    db_session.add(pool)
    await db_session.flush()
    db_session.add(
        DNSPoolMember(pool_id=pool.id, address="203.0.113.9", serving_cidrs=["203.0.113.0/24"])
    )
    await db_session.commit()
    data = _sheet("name,type,value", [_row("srv1", "A", "198.51.100.11")])
    p = await _preview(client, h, grp, zone, data, mode="replace")
    assert sorted(d["name"] for d in p["to_delete"]) == ["srv2", "vault"]
    assert [e["row"] for e in p["errors"]] == [None]
    assert "because it deletes vault A 198.51.100.3, and" in p["errors"][0]["reason"]


async def test_a_view_that_loses_the_whole_zone_is_told(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    grp, zone, _ = await _one_scoped(db_session)
    rows = await _state(db_session, zone)
    vault = next(r for r in rows if r["name"] == "vault")
    await _commit(client, h, grp, zone, _sheet(ALL, [vault | {"view": ""}]))
    served = [v["name"] for v in await zone_holding_views(db_session, zone)]
    assert served == ["inside", "outside"]

    stops = ["Views that stop answering this zone: outside."]
    assert (await _preview(client, h, grp, zone, _sheet(ALL, [vault])))["notes"] == stops
    new = _sheet("name,type,value,view", [_row("new", "A", "198.51.100.9", view="inside")])
    assert (await _preview(client, h, grp, zone, new))["notes"] == stops
    # A row that is skipped changes nothing: ``srv1`` has an address in every view.
    row = _row("srv1", "CNAME", "x.example.com.", view="inside")
    p = await _preview(client, h, grp, zone, _sheet("name,type,value,view", [row]))
    assert [s["row"] for s in p["skipped"]] == [2]
    assert [n for n in p["notes"] if n.startswith("Views")] == []


async def test_a_heading_the_import_does_not_know_is_told(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    grp, zone, _ = await _zone(db_session)
    await db_session.commit()
    data = b"Name,Record Type,Value,Views,managed,,Owner\nx,A,192.0.2.1,inside,,,me\n"
    p = await _preview(client, h, grp, zone, data)
    assert [c["name"] for c in p["to_create"]] == ["x"]
    assert p["notes"] == [
        'Columns not read: "Views", "Owner". A records sheet has id, name, type, ttl, value, '
        "priority, weight, port, view, comment."
    ]


async def test_what_stays_is_told_and_views_only_where_there_are_some(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    grp, zone, _ = await _zone(db_session)
    db_session.add(_rec(zone, "x", "A", "192.0.2.1", ttl=60))
    await db_session.commit()
    data = _sheet("name,type,value,comment", [_row("x", "A", "192.0.2.1", comment="new")])
    p = await _preview(client, h, grp, zone, data)
    assert [u["changed_fields"] for u in p["to_update"]] == [["comment"]]
    assert p["notes"] == [
        "Columns not in the file: ttl, priority, weight, port. "
        "The records it names keep what they have there."
    ]


async def test_numbers_of_a_new_record_the_sheet_has_no_column_for(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    grp, zone, _ = await _zone(db_session)
    await db_session.commit()
    rows = [
        _row("@", "MX", "mail.example.com."),
        _row("_sip._tcp", "SRV", "sip.example.com."),
        _row("_sips._tcp", "SRV", "1 2 5061 sip.example.com."),
    ]
    p = await _preview(client, h, grp, zone, _sheet("name,type,value", rows))
    assert [(c["record_type"], c["priority"], c["port"]) for c in p["to_create"]] == [
        ("MX", 10, None),
        ("SRV", 1, 5061),
    ]
    assert [e["row"] for e in p["errors"]] == [3]
    assert "SRV records require priority, weight, port" in p["errors"][0]["reason"]


@pytest.mark.parametrize("columns", ["id,name,type,value", "name,type,value"])
async def test_a_record_from_before_a_rule_is_left_as_it_is(
    client: AsyncClient, db_session: AsyncSession, columns: str
) -> None:
    """A number that is not in the file is not judged either."""
    h = await _headers(db_session)
    grp, zone, _ = await _zone(db_session)
    db_session.add_all(
        [
            _rec(zone, "a", "A", "192.0.2.1", priority=7, ttl=-1),
            _rec(zone, "@", "MX", "30 mail.example.com.", priority=5),
            _rec(zone, "_sip._tcp", "SRV", "sip.example.com.", priority=1),
        ]
    )
    await db_session.commit()
    p = await _preview(client, h, grp, zone, _sheet(columns, await _state(db_session, zone)))
    _nothing_planned(p)
    assert len(p["unchanged"]) == 3
    # The MX is served with the 30 in its value: a row without a number keeps that.
    p = await _preview(
        client, h, grp, zone, _sheet("name,type,value", [_row("@", "MX", "mail.example.com.")])
    )
    _nothing_planned(p)


async def test_a_number_in_the_value_is_said(client: AsyncClient, db_session: AsyncSession) -> None:
    """#6797: an MX or SRV value may carry its numbers; no column is needed."""
    h = await _headers(db_session)
    grp, zone, _ = await _split(db_session)
    rows = [_row("@", "MX", "20 mail.example.com.")]
    p = await _preview(client, h, grp, zone, _sheet("name,type,value", rows))
    assert [(u["priority"], u["ttl"], u["changed_fields"]) for u in p["to_update"]] == [
        (20, 600, ["priority"])
    ]


@pytest.mark.parametrize("columns", ["name,type,value,comment", ALL])
async def test_a_ttl_that_the_sheet_leaves_alone_is_not_judged(
    client: AsyncClient, db_session: AsyncSession, columns: str
) -> None:
    """Cloudflare takes no TTL under 30 (#2942). A record from before that rule
    can get a comment, as on the record API: the TTL is not what changes."""
    h = await _headers(db_session)
    grp, zone, servers = await _zone(db_session)
    servers[0].driver = "cloudflare"
    db_session.add(_rec(zone, "www", "A", "203.0.113.80", ttl=10))
    await db_session.commit()
    row = (await _state(db_session, zone))[0] | {"comment": "shop"}
    done = await _commit(client, h, grp, zone, _sheet(columns, [row]))
    assert done["updated"] == 1
    assert await _state(db_session, zone) == [row]

    # One that the sheet sets is judged.
    data = _sheet(ALL, [row | {"ttl": "20"}])
    refused = await _commit(client, h, grp, zone, data, expect=422)
    assert "TTL 20" in refused["detail"]
