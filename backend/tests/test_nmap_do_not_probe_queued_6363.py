"""#6363: a do-not-probe mark set after an nmap scan was asked for stops it.

The scan may wait its turn for a long time. A mark that is there when it starts
is only one that was overridden when the request said so.
"""

from __future__ import annotations

import asyncio
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPBlock, IPSpace
from app.services.nmap import runner
from app.tasks import nmap as nmap_task
from tests import test_nmap_sweep_pacing_6130 as sweep
from tests.test_probe_policy import _make_superadmin

# The stand-in nmap of the #6130 tests.
nmap = sweep.nmap


@pytest.mark.parametrize(
    ("level", "target"),
    [
        ("subnet", "10.80.3.0/24"),
        ("subnet", "10.80.3.9"),
        ("subnet", "10.80.0.0/22"),
        ("block", "10.80.3.0/24"),
        ("space", "10.80.3.9"),
    ],
)
@pytest.mark.asyncio
async def test_a_flag_set_while_the_scan_waited_stops_it(
    db_session: AsyncSession, nmap: sweep._Nmap, level: str, target: str
) -> None:
    subnet = await sweep._subnet(db_session, "10.80.3.0/24")
    scan_id = await sweep._queue(db_session, target)

    row = {
        "subnet": subnet,
        "block": await db_session.get(IPBlock, subnet.block_id),
        "space": await db_session.get(IPSpace, subnet.space_id),
    }[level]
    row.do_not_probe = True
    row.do_not_probe_reason = "infusion pumps"
    await db_session.commit()
    await runner.run_scan(scan_id)

    scan = await sweep._scan(db_session, scan_id)
    assert scan.status == "failed"
    assert scan.error_message.startswith("Scan not started.")
    assert "do-not-probe" in scan.error_message
    assert "infusion pumps" in scan.error_message
    assert scan.finished_at is not None
    assert scan.started_at is None
    assert nmap.data["runs"] == []


@pytest.mark.parametrize("target", ["10.81.0.0/24", "10.81.0.9"])
@pytest.mark.asyncio
async def test_a_flag_set_while_nmap_runs_ends_it(
    db_session: AsyncSession, nmap: sweep._Nmap, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    monkeypatch.setattr(runner, "_MARK_CHECK_SECONDS", 1.0)
    subnet = await sweep._subnet(db_session, "10.81.0.0/24")
    nmap.set(up="all", sleep=60.0)
    scan_id = await sweep._queue(db_session, target)
    task = asyncio.create_task(runner.run_scan(scan_id))
    await sweep._until(lambda: len(nmap.data["runs"]) == 1)

    subnet.do_not_probe = True
    await db_session.commit()
    await asyncio.wait_for(task, 20)

    scan = await sweep._scan(db_session, scan_id)
    assert scan.status == "failed"
    assert "do-not-probe" in scan.error_message


@pytest.mark.asyncio
async def test_an_overriding_scan_is_not_ended_while_nmap_runs(
    db_session: AsyncSession, nmap: sweep._Nmap, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner, "_MARK_CHECK_SECONDS", 0.5)
    subnet = await sweep._subnet(db_session, "10.82.0.0/24")
    subnet.do_not_probe = True
    await db_session.commit()
    nmap.set(up=[], sleep=3.0)
    scan_id = await sweep._queue(db_session, "10.82.0.0/24")

    await runner.run_scan(scan_id, override_do_not_probe=True)

    assert (await sweep._scan(db_session, scan_id)).status == "completed"


@pytest.mark.parametrize("marked", [True, False])
@pytest.mark.asyncio
async def test_the_request_hands_its_override_to_the_task(
    db_session: AsyncSession,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    marked: bool,
) -> None:
    subnet = await sweep._subnet(db_session, "10.83.0.0/24")
    subnet.do_not_probe = marked
    _, token = await _make_superadmin(db_session)
    await db_session.commit()
    sent: list[tuple[tuple, dict]] = []
    monkeypatch.setattr(nmap_task.run_scan_task, "delay", lambda *a, **kw: sent.append((a, kw)))

    resp = await client.post(
        "/api/v1/nmap/scans",
        headers={"Authorization": f"Bearer {token}"},
        json={"target_ip": "10.83.0.7", "override_do_not_probe": True},
    )

    assert resp.status_code == 202, resp.text
    # Sent without the override when there was nothing to override, so a mark
    # set later still stops the scan.
    expected = {"override_do_not_probe": True} if marked else {}
    assert sent == [((resp.json()["id"],), expected)]


@pytest.mark.parametrize("kwargs", [{}, {"override_do_not_probe": True}])
def test_the_task_passes_the_override_on(
    monkeypatch: pytest.MonkeyPatch, kwargs: dict[str, bool]
) -> None:
    seen: list[dict[str, bool]] = []

    async def run(_scan_id: uuid.UUID, **kw: bool) -> None:
        seen.append(kw)

    monkeypatch.setattr(nmap_task, "run_scan", run)

    nmap_task.run_scan_task.apply(args=(str(uuid.uuid4()),), kwargs=kwargs).get()

    assert seen == [kwargs]


@pytest.mark.parametrize("retries", [8, 200])
def test_a_scan_deleted_before_it_ran_ends_quietly(
    monkeypatch: pytest.MonkeyPatch, retries: int
) -> None:
    async def gone(scan_id: uuid.UUID) -> None:
        raise runner.NmapScanRowMissing(str(scan_id))

    monkeypatch.setattr(nmap_task, "run_scan", gone)

    result = nmap_task.run_scan_task.apply(args=(str(uuid.uuid4()),), retries=retries)

    assert result.get()["status"] == "missing"
