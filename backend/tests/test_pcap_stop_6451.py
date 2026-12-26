"""#6451 — Stop ends a control-plane capture and keeps what it captured.

tcpdump is a stand-in script on PATH (no traffic is captured): it writes
the ``-w`` file, keeps appending, and ends on SIGTERM like tcpdump does.
"""

from __future__ import annotations

import asyncio
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from httpx import AsyncClient
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.pcap import PacketCapture
from app.services.appliance.pcap_capture import finalize_capture
from app.services.pcap import runner
from tests.test_pcap_api import _hdr, _superadmin

_FAKE = """#!{python}
import pathlib, signal, sys, time

out = pathlib.Path(sys.argv[sys.argv.index("-w") + 1])
here = pathlib.Path(__file__).parent
(here / "started").touch()

def end(*_):
    sys.stderr.write("3 packets captured\\n")
    sys.exit(0)

signal.signal(signal.SIGTERM, end)
with out.open("wb") as fh:
    while True:
        fh.write(b"x" * 64)
        fh.flush()
        if (here / "exit").exists():
            end()
        time.sleep(0.05)
"""


@pytest.fixture
def tcpdump(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Put the stand-in on PATH; captures land under ``tmp_path`` too."""
    fake = tmp_path / "tcpdump"
    fake.write_text(_FAKE.format(python=sys.executable))
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    monkeypatch.setenv("SPATIUM_PCAP_DIR", str(tmp_path / "pcaps"))
    return tmp_path


async def _capture(db: AsyncSession, **kw: object) -> uuid.UUID:
    cap = PacketCapture(
        vantage_kind="server",
        vantage_label="control plane",
        interface="any",
        max_duration_s=60,
        **kw,  # type: ignore[arg-type]
    )
    db.add(cap)
    await db.commit()
    return cap.id


async def _row(db: AsyncSession, cap_id: uuid.UUID) -> PacketCapture:
    row = await db.get(PacketCapture, cap_id, populate_existing=True)
    assert row is not None
    await db.commit()
    return row


async def _until_running(db: AsyncSession, cap_id: uuid.UUID) -> None:
    for _ in range(100):
        row = await _row(db, cap_id)
        if row.status == "running" and row.bytes_captured > 0:
            return
        await asyncio.sleep(0.1)
    raise AssertionError("capture never started")


async def _stop(client: AsyncClient, token: str, cap_id: uuid.UUID) -> None:
    r = await client.delete(
        f"/api/v1/pcap/captures/{cap_id}", params={"stop": True}, headers=_hdr(token)
    )
    assert r.status_code == 204, r.text


async def test_stop_ends_the_running_capture_and_keeps_the_file(
    client: AsyncClient, db_session: AsyncSession, tcpdump: Path
) -> None:
    _, token = await _superadmin(db_session)
    cap_id = await _capture(db_session, status="queued")
    run = asyncio.create_task(runner.run_pcap(cap_id))
    try:
        await _until_running(db_session, cap_id)
        await _stop(client, token, cap_id)
        await asyncio.wait_for(asyncio.shield(run), 8)
    finally:
        (tcpdump / "exit").touch()
        await run

    row = await _row(db_session, cap_id)
    assert row.status == "cancelled"
    assert row.metadata_json is not None and row.metadata_json["stop_reason"] == "cancelled"
    r = await client.get(f"/api/v1/pcap/captures/{cap_id}/download", headers=_hdr(token))
    assert r.status_code == 200, r.text
    assert len(r.content) == row.pcap_size_bytes > 0


async def test_stop_as_tcpdump_ends_by_itself_stays_cancelled(
    client: AsyncClient,
    db_session: AsyncSession,
    tcpdump: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # No poll tick between the Stop and the end: only the final write can see it.
    monkeypatch.setattr(runner, "_POLL_INTERVAL_S", 30.0)
    _, token = await _superadmin(db_session)
    cap_id = await _capture(db_session, status="queued")
    run = asyncio.create_task(runner.run_pcap(cap_id))
    try:
        for _ in range(100):
            if (tcpdump / "started").exists():
                break
            await asyncio.sleep(0.1)
        await _stop(client, token, cap_id)
    finally:
        (tcpdump / "exit").touch()
        await asyncio.wait_for(run, 8)

    row = await _row(db_session, cap_id)
    assert row.status == "cancelled"
    assert row.pcap_path


async def test_stop_while_queued_never_starts_tcpdump(
    client: AsyncClient, db_session: AsyncSession, tcpdump: Path
) -> None:
    _, token = await _superadmin(db_session)
    cap_id = await _capture(db_session, status="queued")
    await _stop(client, token, cap_id)
    await runner.run_pcap(cap_id)

    assert not (tcpdump / "started").exists()
    assert (await _row(db_session, cap_id)).status == "cancelled"


@pytest.mark.parametrize("status", ["completed", "cancelled", "failed"])
async def test_stop_on_an_ended_capture_deletes_nothing(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Path, status: str
) -> None:
    _, token = await _superadmin(db_session)
    f = tmp_path / "done.pcap"
    f.write_bytes(b"packets")
    cap_id = await _capture(db_session, status=status, pcap_path=str(f), pcap_size_bytes=7)
    await _stop(client, token, cap_id)

    assert (await _row(db_session, cap_id)).status == status
    assert f.read_bytes() == b"packets"


def _left_behind(tcpdump: Path, cap_id: uuid.UUID) -> None:
    """The file a runner that died mid-capture leaves on disk."""
    (runner.pcap_dir() / f"{cap_id}.pcap").write_bytes(b"half a capture")


async def test_stop_after_the_worker_restarted_records_the_file(
    client: AsyncClient, db_session: AsyncSession, tcpdump: Path
) -> None:
    _, token = await _superadmin(db_session)
    cap_id = await _capture(db_session, status="running", started_at=datetime.now(UTC))
    await db_session.execute(
        update(PacketCapture)
        .where(PacketCapture.id == cap_id)
        .values(modified_at=datetime.now(UTC) - timedelta(minutes=1))
    )
    await db_session.commit()
    _left_behind(tcpdump, cap_id)
    await _stop(client, token, cap_id)

    row = await _row(db_session, cap_id)
    assert row.status == "cancelled"
    r = await client.get(f"/api/v1/pcap/captures/{cap_id}/download", headers=_hdr(token))
    assert r.content == b"half a capture"


@pytest.mark.parametrize(("status", "after"), [("cancelled", "cancelled"), ("running", "failed")])
async def test_redelivery_records_the_file_and_captures_nothing(
    db_session: AsyncSession, tcpdump: Path, status: str, after: str
) -> None:
    (tcpdump / "exit").touch()  # so a capture that wrongly starts also ends
    cap_id = await _capture(db_session, status=status, started_at=datetime.now(UTC))
    _left_behind(tcpdump, cap_id)
    await runner.run_pcap(cap_id)

    assert not (tcpdump / "started").exists()
    row = await _row(db_session, cap_id)
    assert row.status == after
    assert row.pcap_size_bytes == len(b"half a capture")


async def test_bulk_delete_after_the_worker_restarted_records_the_file(
    client: AsyncClient, db_session: AsyncSession, tcpdump: Path
) -> None:
    _, token = await _superadmin(db_session)
    cap_id = await _capture(db_session, status="running", started_at=datetime.now(UTC))
    await db_session.execute(
        update(PacketCapture)
        .where(PacketCapture.id == cap_id)
        .values(modified_at=datetime.now(UTC) - timedelta(minutes=1))
    )
    await db_session.commit()
    _left_behind(tcpdump, cap_id)
    r = await client.post(
        "/api/v1/pcap/captures/bulk-delete",
        json={"capture_ids": [str(cap_id), str(cap_id), str(uuid.uuid4())]},
        headers=_hdr(token),
    )
    assert r.json() == {"deleted": 0, "cancelled": 1}, r.text

    r = await client.get(f"/api/v1/pcap/captures/{cap_id}/download", headers=_hdr(token))
    assert r.content == b"half a capture"


async def test_an_appliance_upload_does_not_undo_a_stop(db_session: AsyncSession) -> None:
    cap_id = await _capture(db_session, status="running", started_at=datetime.now(UTC))
    # The upload handler holds the row from before the bytes arrive ...
    held = await db_session.get(PacketCapture, cap_id)
    assert held is not None and held.status == "running"
    # ... and Stop is pressed, by another session, while they do.
    async with AsyncSession(db_session.bind) as other:
        await other.execute(
            update(PacketCapture).where(PacketCapture.id == cap_id).values(status="cancelled")
        )
        await other.commit()

    status = await finalize_capture(
        db_session,
        cap_id,
        pcap_path="/var/lib/spatiumddi/pcaps/x.pcap",
        pcap_size_bytes=7,
        pcap_sha256=None,
        packet_count=1,
        metadata=None,
        error=None,
    )

    assert status == "cancelled"
    assert (await _row(db_session, cap_id)).status == "cancelled"
