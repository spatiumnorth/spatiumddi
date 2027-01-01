"""Building the business series must not stall the API's event loop (#6716).

The api has one loop; with thousands of subnets the per-subnet part of
``/metrics`` held it for most of a second on every rebuild. These assert the
structure that prevents it (which thread does the per-row work, what the
queries read) rather than a time, so a busy runner cannot make them flake.
"""

from __future__ import annotations

import asyncio
import gc
import re
import threading
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession

from app import metrics as metrics_mod
from app.config import settings
from app.metrics import metrics_endpoint
from app.models.dhcp import (
    DHCPLease,
    DHCPPool,
    DHCPScope,
    DHCPServer,
    DHCPServerGroup,
    DHCPStaticAssignment,
)
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services import business_metrics
from app.services.business_metrics import business_metrics_text
from app.services.dhcp import pool_occupancy
from app.services.influxdb import collect

TOKEN = "scrape-token-6716"


@pytest.fixture(autouse=True)
def _fresh_cache() -> None:
    business_metrics.clear_cache()


async def _subnets(db: AsyncSession, count: int) -> list[Subnet]:
    """``count`` subnets, the LAST one inserted being the oldest, so that
    "oldest first" cannot be mistaken for the order they happen to be stored."""
    space = IPSpace(name="lab", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.90.0.0/16", name="b")
    db.add(block)
    await db.flush()
    start = datetime.now(UTC)
    rows = []
    for i in range(count):
        row = Subnet(
            space_id=space.id,
            block_id=block.id,
            network=f"10.90.{i}.0/24",
            name=f"s{i}",
            total_ips=254,
            allocated_ips=i,
            created_at=start - timedelta(hours=i),
        )
        db.add(row)
        await db.flush()
        rows.append(row)
    return rows


async def _scope_with_pool(db: AsyncSession, subnet: Subnet, leases: int) -> DHCPPool:
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(group)
    await db.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, name="s")
    server = DHCPServer(name="kea-6716", host="10.0.0.1", driver="kea", server_group_id=group.id)
    db.add_all([scope, server])
    await db.flush()
    pool = DHCPPool(
        scope_id=scope.id, start_ip="10.90.0.10", end_ip="10.90.0.19", pool_type="dynamic"
    )
    db.add(pool)
    for i in range(leases):
        db.add(
            DHCPLease(
                server_id=server.id,
                scope_id=scope.id,
                ip_address=f"10.90.0.{10 + i}",
                mac_address="aa:bb:cc:00:00:01",
                state="active",
            )
        )
    await db.flush()
    return pool


def _record_thread(monkeypatch: pytest.MonkeyPatch, module: Any, name: str) -> set[int]:
    seen: set[int] = set()
    real = getattr(module, name)

    def _wrapper(*args: Any, **kwargs: Any) -> Any:
        seen.add(threading.get_ident())
        return real(*args, **kwargs)

    monkeypatch.setattr(module, name, _wrapper)
    return seen


@pytest.mark.asyncio
async def test_the_per_row_work_runs_off_the_event_loop(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    subnet = (await _subnets(db_session, 3))[0]
    await _scope_with_pool(db_session, subnet, leases=2)
    families: dict[str, int] = {}
    real_family = business_metrics._family

    def _family(out: list[str], name: str, help_text: str, series: Any) -> bool:
        families[name] = threading.get_ident()
        return real_family(out, name, help_text, series)

    monkeypatch.setattr(business_metrics, "_family", _family)
    seen = {
        "points": _record_thread(monkeypatch, collect, "Point"),
        "pool counting": _record_thread(monkeypatch, pool_occupancy, "served_segments"),
    }
    await business_metrics_text(db_session)
    loop_thread = threading.get_ident()
    for what, threads in seen.items():
        assert threads, f"{what}: not exercised"
        assert loop_thread not in threads, f"{what} ran on the event loop"
    # The families that grow with the estate are written off the loop too.
    large = ("spatiumddi_subnet_", "spatiumddi_dhcp_scope_", "spatiumddi_dhcp_pool_")
    written = {name: t for name, t in families.items() if name.startswith(large)}
    assert len(written) == 6, sorted(families)
    assert loop_thread not in written.values()


@pytest.mark.asyncio
async def test_only_the_published_columns_are_read(db_session: AsyncSession) -> None:
    subnet = (await _subnets(db_session, 1))[0]
    await _scope_with_pool(db_session, subnet, leases=1)
    statements: list[str] = []

    def _record(conn: object, cursor: object, statement: str, *_a: object) -> None:
        statements.append(statement)

    engine = db_session.get_bind()
    event.listen(engine, "before_cursor_execute", _record)
    try:
        await business_metrics_text(db_session)
    finally:
        event.remove(engine, "before_cursor_execute", _record)
    sql = "\n".join(statements)
    for unused in ("subnet.description", "dhcp_scope.options", "dhcp_pool.options_override"):
        assert unused not in sql
    # Selecting a scope entity would also load every reservation column.
    assert "dhcp_static_assignment.hostname" not in sql


@pytest.mark.asyncio
async def test_the_cap_keeps_the_oldest_and_says_so(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = await _subnets(db_session, 5)
    # 3, not less: the alerts family always has one series per severity.
    monkeypatch.setattr(business_metrics, "MAX_SERIES_PER_FAMILY", 3)
    text = await business_metrics_text(db_session)
    shown = {str(r.id) for r in rows if str(r.id) in text}
    assert shown == {str(r.id) for r in rows[2:]}
    assert "spatiumddi_business_metrics_truncated 1" in text
    # The InfluxDB push shares the collector and has no cap.
    assert len(await collect.collect_subnet_utilization_points(db_session, datetime.now(UTC))) == 5


@pytest.mark.asyncio
async def test_exactly_the_cap_is_not_truncation(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _subnets(db_session, 3)
    monkeypatch.setattr(business_metrics, "MAX_SERIES_PER_FAMILY", 3)
    assert "spatiumddi_business_metrics_truncated 0" in await business_metrics_text(db_session)


@pytest.mark.asyncio
async def test_occupancy_counts_leases_read_over_several_batches(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    subnet = (await _subnets(db_session, 1))[0]
    pool = await _scope_with_pool(db_session, subnet, leases=7)
    monkeypatch.setattr(pool_occupancy, "_LEASE_BATCH", 2)
    occupancy = await pool_occupancy.compute_pool_occupancy(db_session, pool)
    assert (occupancy.assigned, occupancy.total) == (7, 10)


@pytest.mark.asyncio
async def test_occupancy_reads_leases_and_reservations_in_batches(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Either table can hold tens of thousands of rows, and one fetch of them
    all is turned into rows on the event loop."""
    subnet = (await _subnets(db_session, 1))[0]
    pool = await _scope_with_pool(db_session, subnet, leases=1)
    for i in range(5):
        db_session.add(
            DHCPStaticAssignment(
                scope_id=pool.scope_id,
                ip_address=f"10.90.0.{15 + i}",
                mac_address=f"aa:bb:cc:00:01:{i:02x}",
            )
        )
    await db_session.flush()
    monkeypatch.setattr(pool_occupancy, "_LEASE_BATCH", 2)
    batch_sizes: dict[str, Any] = {}

    def _record(
        conn: object, cursor: object, statement: str, params: object, context: Any, many: bool
    ) -> None:
        for table in ("dhcp_lease", "dhcp_static_assignment"):
            if f"FROM {table}" in statement:
                batch_sizes[table] = context.execution_options.get("yield_per")

    engine = db_session.get_bind()
    event.listen(engine, "before_cursor_execute", _record)
    try:
        occupancy = await pool_occupancy.compute_pool_occupancy(db_session, pool)
    finally:
        event.remove(engine, "before_cursor_execute", _record)
    assert (occupancy.assigned, occupancy.total) == (6, 10)
    assert batch_sizes == {"dhcp_lease": 2, "dhcp_static_assignment": 2}


@pytest.mark.asyncio
async def test_scrapes_arriving_together_share_one_build(monkeypatch: pytest.MonkeyPatch) -> None:
    """Also when the build alone outlasts the cache lifetime, where each
    waiting scrape used to build again, one after another."""
    builds = 0

    async def _render(db: object) -> dict[str, Any]:
        nonlocal builds
        builds += 1
        await asyncio.sleep(0.05)
        return {s: business_metrics._Section("", False) for s in business_metrics.SECTIONS}

    monkeypatch.setattr(business_metrics, "_render", _render)
    monkeypatch.setattr(business_metrics, "CACHE_TTL_SECONDS", 0.0)
    await asyncio.gather(*(business_metrics_text(None) for _ in range(5)))  # type: ignore[arg-type]
    assert builds == 1
    # A later scrape does not get the old text.
    await asyncio.sleep(0.01)
    await business_metrics_text(None)  # type: ignore[arg-type]
    assert builds == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("ending", ["done", "failed", "hanging"])
async def test_a_build_holds_the_garbage_collector_and_lets_it_go(
    monkeypatch: pytest.MonkeyPatch, ending: str
) -> None:
    """A full collection inside a build held every other request for over a
    second on a slow appliance."""
    during: list[bool] = []

    async def _render(db: object) -> dict[str, Any]:
        during.append(gc.isenabled())
        if ending == "failed":
            raise RuntimeError("no database")
        if ending == "hanging":
            await asyncio.sleep(0.1)
            during.append(gc.isenabled())
        return {s: business_metrics._Section("", False) for s in business_metrics.SECTIONS}

    monkeypatch.setattr(business_metrics, "_render", _render)
    if ending == "hanging":
        monkeypatch.setattr(business_metrics, "GC_PAUSE_MAX_SECONDS", 0.02)
    assert gc.isenabled()
    if ending == "failed":
        with pytest.raises(RuntimeError):
            await business_metrics_text(None)  # type: ignore[arg-type]
    else:
        await business_metrics_text(None)  # type: ignore[arg-type]
    assert during == ([False, True] if ending == "hanging" else [False])
    assert gc.isenabled()


def _client(monkeypatch: pytest.MonkeyPatch, built: list[object]) -> TestClient:
    async def _block(sections: frozenset[str]) -> bytes:
        built.append(sections)
        return b'spatiumddi_subnet_total_ips{subnet="x"} 1\n'

    monkeypatch.setattr(metrics_mod, "_business_block", _block)
    monkeypatch.setattr(settings, "prometheus_metrics_require_auth", True)
    monkeypatch.setattr(settings, "prometheus_metrics_token", TOKEN)
    monkeypatch.setattr(settings, "prometheus_business_metrics_enabled", True)
    app = FastAPI()
    app.add_route("/metrics", metrics_endpoint)
    return TestClient(app)


@pytest.mark.parametrize("value", ["false", "0"])
def test_business_false_answers_without_building_the_series(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    built: list[object] = []
    client = _client(monkeypatch, built)
    r = client.get(f"/metrics?business={value}", headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 200
    assert "spatiumddi_api_active_requests" in r.text
    assert "spatiumddi_subnet" not in r.text
    assert built == []
    r = client.get("/metrics", headers={"Authorization": f"Bearer {TOKEN}"})
    assert "spatiumddi_subnet" in r.text and len(built) == 1


CONSOLE_QUERY = (
    "/metrics?business=false"
    "&name%5B%5D=spatiumddi_api_requests_total"
    "&name%5B%5D=spatiumddi_api_active_requests"
)


def test_named_samples_only_are_answered(monkeypatch: pytest.MonkeyPatch) -> None:
    """#7327 — what the appliance console asks, byte for byte."""
    built: list[object] = []
    client = _client(monkeypatch, built)
    metrics_mod.REQUEST_COUNT.labels(method="GET", path_template="/x", status_code=200).inc()
    metrics_mod.REQUEST_DURATION.labels(method="GET", path_template="/x").observe(0.1)
    auth = {"Authorization": f"Bearer {TOKEN}"}

    for query in (CONSOLE_QUERY, CONSOLE_QUERY.replace("business=false&", "")):
        r = client.get(query, headers=auth)
        assert r.status_code == 200
        names = {
            re.split(r"[{ ]", line)[0] for line in r.text.splitlines() if not line.startswith("#")
        }
        assert names == {"spatiumddi_api_requests_total", "spatiumddi_api_active_requests"}
    assert built == []


def test_named_samples_still_need_the_token(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, [])
    assert client.get(CONSOLE_QUERY).status_code == 401
    assert client.get(CONSOLE_QUERY, headers={"Authorization": "Bearer no"}).status_code == 401


def test_business_false_still_needs_the_token(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, [])
    assert client.get("/metrics?business=false").status_code == 401
    wrong = {"Authorization": "Bearer nope"}
    assert client.get("/metrics?business=false", headers=wrong).status_code == 401
