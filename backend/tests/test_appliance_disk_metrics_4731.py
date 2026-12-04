"""Per-disk SMART / wear series on /metrics (#4731 follow-up).

Rendered from the ``cluster_health["disk_health"]`` the supervisors report,
by the ``appliance`` business section: values are the stored readings, a
disk that hides SMART has no verdict series, and a stale reading or a
revoked appliance drops out instead of holding its last value.
"""

from __future__ import annotations

import os
import time
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from prometheus_client.parser import text_string_to_metric_families
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.services import business_metrics
from app.services.appliance import disk_health as dh
from app.services.business_metrics import SECTIONS, business_metrics_text

P = "spatiumddi_appliance_disk_"


@pytest.fixture(autouse=True)
def _fresh_cache() -> None:
    business_metrics.clear_cache()


def _disk(name: str = "sda", **over: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "name": name,
        "model": "ACME SSD",
        "serial": "SECRET-SERIAL",
        "smart_available": True,
        "smart_passed": True,
        "temperature_c": 31,
        "power_on_hours": 1000,
        "percentage_used": 3,
        "available_spare": None,
        "media_errors": None,
        "reallocated_sectors": 0,
        "pending_sectors": 0,
    }
    row.update(over)
    return row


def _block(*disks: dict[str, Any], age: int = 60) -> dict[str, Any]:
    return {
        "smartctl_available": True,
        "collected_at": int(time.time()) - age,
        "disks": list(disks),
    }


async def _appliance(
    db: AsyncSession, hostname: str, block: dict | None, *, revoked: bool = False
) -> Appliance:
    ch: dict = {"kubeapi_ready": True}
    if block is not None:
        ch["disk_health"] = block
    row = Appliance(
        id=uuid.uuid4(),
        hostname=hostname,
        public_key_der=os.urandom(32),
        public_key_fingerprint=uuid.uuid4().hex * 2,
        state=APPLIANCE_STATE_APPROVED,
        deployment_kind="appliance",
        appliance_variant="control-plane",
        session_token_hash=uuid.uuid4().hex,
        cluster_health=ch,
        revoked_at=datetime.now(UTC) if revoked else None,
    )
    db.add(row)
    await db.flush()
    return row


async def _samples(db: AsyncSession) -> dict[str, dict[tuple[str, str], float]]:
    text = await business_metrics_text(db, {"appliance"})
    out: dict[str, dict[tuple[str, str], float]] = {}
    for fam in text_string_to_metric_families(text):
        for s in fam.samples:
            if s.name.startswith(P):
                assert set(s.labels) == {"appliance_id", "appliance", "disk"}
                out.setdefault(s.name, {})[(s.labels["appliance"], s.labels["disk"])] = s.value
    assert "SECRET-SERIAL" not in text and "ACME" not in text
    return out


def test_the_section_needs_the_appliance_read_grant() -> None:
    assert SECTIONS["appliance"] == ("appliance",)


@pytest.mark.asyncio
async def test_series_carry_the_stored_readings(db_session: AsyncSession) -> None:
    nvme = _disk(
        "nvme0n1",
        percentage_used=42,
        temperature_c=55,
        available_spare=88,
        media_errors=2,
        reallocated_sectors=None,
        pending_sectors=None,
    )
    await _appliance(
        db_session, "node-a", _block(_disk("sda", reallocated_sectors=7, pending_sectors=3), nvme)
    )
    s = await _samples(db_session)
    a_sda, a_nvme = ("node-a", "sda"), ("node-a", "nvme0n1")
    assert s[P + "smart_available"] == {a_sda: 1.0, a_nvme: 1.0}
    assert s[P + "smart_passed"] == {a_sda: 1.0, a_nvme: 1.0}
    assert s[P + "percentage_used"] == {a_sda: 3.0, a_nvme: 42.0}
    assert s[P + "temperature_celsius"][a_nvme] == 55.0
    assert s[P + "power_on_hours"][a_sda] == 1000.0
    assert s[P + "reallocated_sectors"] == {a_sda: 7.0}
    assert s[P + "pending_sectors"] == {a_sda: 3.0}
    assert s[P + "media_errors"] == {a_nvme: 2.0}
    assert s[P + "available_spare_percent"] == {a_nvme: 88.0}


@pytest.mark.asyncio
async def test_failed_disk_is_zero_and_a_smart_less_disk_has_no_verdict(
    db_session: AsyncSession,
) -> None:
    vm = _disk("vda", smart_available=False, smart_passed=None, percentage_used=None)
    await _appliance(db_session, "node-b", _block(_disk("sda", smart_passed=False), vm))
    s = await _samples(db_session)
    assert s[P + "smart_passed"] == {("node-b", "sda"): 0.0}
    assert s[P + "smart_available"][("node-b", "vda")] == 0.0
    assert ("node-b", "vda") not in s.get(P + "percentage_used", {})


@pytest.mark.asyncio
async def test_stale_unreported_and_revoked_nodes_are_dropped(
    db_session: AsyncSession,
) -> None:
    await _appliance(db_session, "fresh", _block(_disk()))
    await _appliance(db_session, "stale", _block(_disk(), age=dh.REPORT_MAX_AGE_SECONDS + 60))
    await _appliance(db_session, "old-supervisor", None)
    await _appliance(db_session, "gone", _block(_disk()), revoked=True)
    s = await _samples(db_session)
    assert {k[0] for k in s[P + "smart_available"]} == {"fresh"}
