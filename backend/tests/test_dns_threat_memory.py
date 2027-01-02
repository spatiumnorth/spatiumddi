"""aggregate_window's memory is bounded by neither the hour's clients (#4275)
nor the queries of one client (#6978), and the bound does not change what the
hour is scored."""

from __future__ import annotations

import os
import random
import tracemalloc
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSServer, DNSServerGroup
from app.models.dns_threat import DNSClientWindow
from app.models.logs import DNSQueryLogEntry
from app.services.dns_threat.aggregate import aggregate_window, floor_hour
from app.services.dns_threat.beaconing import score_beaconing
from app.services.dns_threat.dga import score_dga
from app.services.dns_threat.scoring import (
    DEFAULT_BENIGN_PARENTS,
    ClientFeatures,
    is_benign_parent,
    score_tunneling,
    shannon_entropy,
    split_qname,
)

CLIENTS = int(os.environ.get("T4275_CLIENTS", "30"))
PER_CLIENT = int(os.environ.get("T4275_PER_CLIENT", "1500"))
ONE_CLIENT = int(os.environ.get("T6978_QUERIES", "45000"))


async def _server(db: AsyncSession, name: str = "s-4275") -> DNSServer:
    g = DNSServerGroup(name=f"g-{name}", description="")
    db.add(g)
    await db.flush()
    s = DNSServer(
        name=name,
        host="127.0.0.1",
        port=53,
        driver="bind9",
        group_id=g.id,
        is_primary=True,
        is_enabled=True,
    )
    db.add(s)
    await db.flush()
    return s


async def _seed(db: AsyncSession, bucket: datetime, clients: int, per_client: int) -> None:
    s = await _server(db)
    await db.execute(
        text(
            "INSERT INTO dns_query_log_entry (server_id, ts, client_ip, qname, qtype, raw) "
            "SELECT CAST(:sid AS uuid), CAST(:ts AS timestamptz) + (n % 3000) * interval '1 second', "
            "('10.' || (c / 250) || '.' || (c % 250) || '.1')::inet, "
            "md5(c::text || '-' || n::text) || '.' || md5(n::text) || '.tun' || (c % 7) || '.evil.example', "
            "'TXT', '' "
            "FROM generate_series(0, :c - 1) c, generate_series(0, :n - 1) n"
        ),
        {"sid": str(s.id), "ts": bucket, "c": clients, "n": per_client},
    )
    await db.flush()


async def _traced(db: AsyncSession, bucket: datetime) -> tuple[int, int]:
    """(rows written, peak bytes) of the bucket's rollup."""
    tracemalloc.start()
    try:
        written = await aggregate_window(db, window_start=bucket)
        return written, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


@pytest.mark.asyncio
async def test_aggregate_memory_is_bounded_by_one_client(db_session: AsyncSession) -> None:
    bucket = floor_hour(datetime.now(UTC))
    await _seed(db_session, bucket, CLIENTS, PER_CLIENT)
    written, peak = await _traced(db_session, bucket)
    print(f"RESULT clients={CLIENTS} per_client={PER_CLIENT} peak_mb={peak/1e6:.1f}")
    assert written == CLIENTS
    # One client's rows plus one fetch batch is ~3 MB here; holding the
    # hour (the #4275 defect) is ~33 MB at the default size and grows
    # with the clients, so the cap is far below it and far above noise.
    assert peak < 12e6, f"peak {peak/1e6:.1f} MB scales with the hour, not one client"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "names",
    [
        pytest.param("md5(n::text) || '.' || md5((n * 7)::text) || '.evil.example'", id="tunnel"),
        pytest.param("'www.' || substr(md5(n::text), 1, 12) || '.com'", id="a-domain-each"),
        pytest.param("'api.vendor.example'", id="one-name"),
    ],
)
async def test_aggregate_memory_does_not_grow_with_one_client(
    db_session: AsyncSession, names: str
) -> None:
    """A site's forwarder, or a tunnel, is ONE client with every query of the
    hour. Holding them killed the worker at a million (#6978)."""
    bucket = floor_hour(datetime.now(UTC))
    s = await _server(db_session)
    await db_session.execute(
        text(
            "INSERT INTO dns_query_log_entry (server_id, ts, client_ip, qname, qtype, raw) "
            "SELECT CAST(:sid AS uuid), CAST(:ts AS timestamptz) + n * interval '50 milliseconds', "
            f"'10.6.9.78', {names}, 'TXT', '' FROM generate_series(1, :n) n"
        ),
        {"sid": str(s.id), "ts": bucket, "n": ONE_CLIENT},
    )
    written, peak = await _traced(db_session, bucket)
    print(f"RESULT queries={ONE_CLIENT} peak_mb={peak/1e6:.1f}")
    assert written == 1
    assert peak < 12e6, f"peak {peak/1e6:.1f} MB scales with the queries of one client"


# ── What the hour is scored ───────────────────────────────────────────


def _labels(rng: random.Random, n: int, length: int) -> list[str]:
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    return ["".join(rng.choice(alphabet) for _ in range(length)) for _ in range(n)]


def _traffic() -> dict[str, list[tuple[str | None, str | None, float]]]:
    """``client -> [(name, type, second of the hour)]``, in no order."""
    rng = random.Random(6978)
    at = lambda: rng.uniform(0, 3599)  # noqa: E731
    out: dict[str, list[tuple[str | None, str | None, float]]] = {}
    # One domain, every name another one, some of it in two labels.
    out["10.0.0.1"] = [
        (f"{a}.{b}.t.evil.example", "TXT", at())
        for a, b in zip(_labels(rng, 400, 40), _labels(rng, 400, 20), strict=True)
    ]
    # A crop of domains, among them words.
    out["10.0.0.2"] = [
        (f"{label}.{tld}", "A", at())
        for label in [*_labels(rng, 150, 12), "northwind", "warehouse", "go", "bit"]
        for tld in ("com", "net", "co.uk")
    ]
    # Two callbacks, one of them with a jitter and asked for in both cases,
    # and a name that repeats too fast to be one.
    out["10.0.0.3"] = [
        *(("beacon.evil.example", "A", 60.0 * i) for i in range(50)),
        *(
            (rng.choice(["C2.Evil.Example", "c2.evil.example"]), "A", 45.0 * i + rng.uniform(0, 2))
            for i in range(70)
        ),
        *(("retry.evil.example", "A", 0.7 * i) for i in range(5000)),
        # Two queries at one instant are two samples and one time.
        *(("twice.evil.example", "A", 90.0 * (i // 2)) for i in range(60)),
    ]
    # What stands around a domain when names are sorted: a hyphen before it,
    # a name that is itself a domain, a final dot, digits, an underscore.
    around = [
        "example.com",
        "x-example.com",
        "www.example.com",
        "WWW.example.com",
        "www.example.com.",
        "a.b.example.com",
        "b.example.com",
        "xexample.com",
        "0example.com",
        "_ldap._tcp.example.com",
        "example.co.uk",
        "www.example.co.uk",
        "co.uk",
        "x.co",
        "www.com",
        "x.windows.net",
        "y.blob.core.windows.net",
        "z.windows.net",
    ]
    out["10.0.0.4"] = [(name, rng.choice(["A", "txt", "CNAME", None]), at()) for name in around * 9]
    # Nothing but names on the allowlist, and nothing readable at all.
    out["10.0.0.5"] = [(f"{i}.2.0.192.zen.spamhaus.org", "A", at()) for i in range(90)]
    out["10.0.0.6"] = [(name, "A", at()) for name in [None, "", "."] * 20]
    # Two domains side by side: the last host of the one is the first of the
    # other, which has more of them.
    hosts = ["www.northwind.com", "www.tailspin.com", "proxy.tailspin.com"]
    out["10.0.0.8"] = [(name, "A", at()) for name in hosts * 9]
    # All of it from one client, and an IPv6 one.
    out["10.0.0.7"] = [row for rows in out.values() for row in rows]
    out["2001:db8::7"] = out["10.0.0.4"] + out["10.0.0.1"][:40]
    for rows in out.values():
        rng.shuffle(rows)
    return out


def _from_everything(
    rows: list[tuple[str | None, str | None, datetime]],
) -> tuple[dict[str, Any], set[str | None]]:
    """The window's columns out of maps of all the client asked for, as the
    rollup took them until #6978, and every domain that may be its top one."""
    names: set[str] = set()
    under: dict[str, set[str]] = defaultdict(set)
    lengths: list[int] = []
    entropies: list[float] = []
    timings: dict[str, list[datetime]] = defaultdict(list)
    feats = ClientFeatures(query_count=len(rows), server_count=2)
    for qname, qtype, ts in rows:
        if not qname:
            feats.unparseable_count += 1
            continue
        names.add(qname.lower())
        timings[qname.lower()].append(ts)
        if is_benign_parent(qname, DEFAULT_BENIGN_PARENTS):
            continue
        labels, parent = split_qname(qname)
        if not parent:
            feats.unparseable_count += 1
            continue
        feats.scored_query_count += 1
        feats.payload_qtype_count += (qtype or "").upper() in {"TXT", "NULL", "CNAME"}
        under[parent].add(".".join(labels))
        lengths += [len(label) for label in labels]
        if labels:
            entropies.append(shannon_entropy("".join(labels)))
    feats.distinct_qnames, feats.distinct_parents = len(names), len(under)
    most = max((len(subs) for subs in under.values()), default=0)
    feats.top_parent_subdomains = most
    feats.max_label_length = max(lengths, default=0)
    feats.avg_label_length = sum(lengths) / len(lengths) if lengths else 0.0
    feats.mean_label_entropy = sum(entropies) / len(entropies) if entropies else 0.0
    feats.allowlisted = not feats.scored_query_count and feats.unparseable_count < len(rows)
    beacons = [score_beaconing({name: stamps}).score for name, stamps in timings.items()]
    dga = score_dga({parent: parent.split(".")[0] for parent in under})
    columns = {
        **{
            column: getattr(feats, column)
            for column in (
                "query_count",
                "distinct_qnames",
                "distinct_parents",
                "top_parent_subdomains",
                "max_label_length",
                "avg_label_length",
                "payload_qtype_count",
                "server_count",
                "allowlisted",
            )
        },
        # The same sum in another order: equal but for the last digits.
        "mean_label_entropy": pytest.approx(feats.mean_label_entropy, rel=1e-12),
        "tunnel_score": pytest.approx(score_tunneling(feats).score, rel=1e-12),
        "beacon_score": max(beacons, default=0.0),
        "dga_score": dga.score,
        "dga_signals": dga.signals_json(),
    }
    return columns, {parent for parent, subs in under.items() if len(subs) == most} or {None}


@pytest.mark.asyncio
async def test_one_name_at_a_time_scores_what_all_of_them_did(db_session: AsyncSession) -> None:
    bucket = floor_hour(datetime.now(UTC))
    servers = [(await _server(db_session, name)).id for name in ("s-one", "s-two")]
    want: dict[str, dict[str, Any]] = {}
    top_parents: dict[str, set[str | None]] = {}
    for client, traffic in _traffic().items():
        rows = [(qname, qtype, bucket + timedelta(seconds=s)) for qname, qtype, s in traffic]
        want[client], top_parents[client] = _from_everything(rows)
        db_session.add_all(
            DNSQueryLogEntry(
                server_id=servers[i % 2], ts=ts, client_ip=client, qname=qname, qtype=qtype, raw=""
            )
            for i, (qname, qtype, ts) in enumerate(rows)
        )
    await db_session.flush()

    assert await aggregate_window(db_session, window_start=bucket) == len(want)

    windows = (await db_session.execute(select(DNSClientWindow))).scalars().all()
    got = {
        str(w.client_ip): {column: getattr(w, column) for column in want[str(w.client_ip)]}
        for w in windows
    }
    assert got == want
    for w in windows:
        assert w.top_parent in top_parents[str(w.client_ip)]
    # The three that call back are named, and the one that only repeats fast is not.
    beacons = next(w.beacon_candidates for w in windows if str(w.client_ip) == "10.0.0.3")
    assert {(b["qname"], b["samples"]) for b in beacons} == {
        ("beacon.evil.example", 50),
        ("c2.evil.example", 70),
        ("twice.evil.example", 60),
    }
