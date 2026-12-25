"""A refused zone operation reads as a sentence for every caller (#6558).

The texts were built from the caller's verb with "ed" behind it, which gave
"records cannot be schedule record changes ined in it".
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dns.router import _reject_if_synthesised_record
from app.services.dns import zone_synthesis
from app.services.dns.zone_synthesis import synthesised_zone_error, unauthored_zone_error
from tests.test_dns_record_unauthored_zone_3838 import _setup

_APP = Path(__file__).resolve().parents[1] / "app"

# caller's function -> the table of texts it can ask for
_CHECKS = {
    "_reject_if_synthesised_zone": "_SYNTHESISED_REFUSALS",
    "synthesised_zone_error": "_SYNTHESISED_REFUSALS",
    "_reject_if_unauthored_zone": "_UNAUTHORED_REFUSALS",
    "unauthored_zone_error": "_UNAUTHORED_REFUSALS",
}


def _calls() -> list[tuple[str, str, str]]:
    """Every (file:line, function, op) in the app whose op is written out."""
    found = []
    for path in _APP.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if not isinstance(node, ast.Call) or len(node.args) < 2:
                continue
            name = getattr(node.func, "attr", getattr(node.func, "id", None))
            op = node.args[1]
            if name in _CHECKS and isinstance(op, ast.Constant):
                found.append((f"{path.name}:{node.lineno}", name, op.value))
            # The copilot's DNSSEC lookup passes its op through a variable.
            if getattr(node.func, "id", None) == "_dnssec_lookup":
                last = node.args[-1]
                assert isinstance(last, ast.Constant)
                found.append((f"{path.name}:{node.lineno}", "synthesised_zone_error", last.value))
    return found


def test_every_caller_has_a_text() -> None:
    calls = _calls()
    assert len(calls) > 25
    assert [c for c in calls if c[2] not in getattr(zone_synthesis, _CHECKS[c[1]])] == []


@pytest.mark.parametrize(
    ("op", "clause"),
    [
        ("edit", "it cannot be edited manually"),
        ("add", "records cannot be added to it manually"),
        ("import", "records cannot be imported into it manually"),
        ("schedule", "record changes cannot be scheduled in it"),
        ("move", "it cannot be moved manually"),
        ("delete", "it cannot be deleted manually"),
        ("dnssec_sign", "it cannot be DNSSEC-signed manually"),
        ("dnssec_unsign", "it cannot be DNSSEC-unsigned manually"),
        ("dnssec_rollover", "its DNSSEC keys cannot be rolled over manually"),
    ],
)
@pytest.mark.parametrize("owner", ["Tailscale", "NetBird"])
def test_synthesised_zone_sentence(owner: str, op: str, clause: str) -> None:
    zone = SimpleNamespace(
        name="x.",
        tailscale_tenant_id=1 if owner == "Tailscale" else None,
        netbird_instance_id=1 if owner == "NetBird" else None,
    )
    text = synthesised_zone_error(zone, op)
    assert text is not None
    assert text.startswith(f"Zone 'x.' is synthesised by the {owner} integration, so {clause}. ")


@pytest.mark.parametrize(
    ("op", "clause"),
    [
        ("add", "records cannot be added in it"),
        ("create", "records cannot be created in it"),
        ("edit", "records cannot be edited in it"),
        ("import", "records cannot be imported into it"),
        ("schedule", "record changes cannot be scheduled in it"),
        ("pool", "no pool can publish records in it"),
    ],
)
def test_unauthored_zone_sentence(op: str, clause: str) -> None:
    text = unauthored_zone_error(SimpleNamespace(name="x.", zone_type="forward"), op)
    assert text == (
        f"Zone 'x.' is a forward zone, not one SpatiumDDI serves as primary, so {clause}: "
        "it holds no records, queries are sent to its forwarders."
    )


def test_synthesised_record_schedule_sentence() -> None:
    record = SimpleNamespace(fqdn="h.x.", tailscale_tenant_id=1)
    with pytest.raises(HTTPException) as refused:
        _reject_if_synthesised_record(record, "schedule a change to")
    assert "cannot be changed on a schedule manually." in refused.value.detail


@pytest.mark.parametrize("zone_type", ["forward", "secondary", "stub"])
async def test_scheduling_is_refused_in_a_sentence(
    client: AsyncClient, db_session: AsyncSession, zone_type: str
) -> None:
    zone, headers = await _setup(db_session, zone_type)
    await db_session.commit()
    resp = await client.post(
        f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/scheduled-changes",
        headers=headers,
        json={
            "action": "create",
            "scheduled_at": "2099-01-01T00:00:00Z",
            "record": {"name": "www", "record_type": "A", "value": "192.0.2.10"},
        },
    )
    assert resp.status_code == 422, resp.text
    assert "so record changes cannot be scheduled in it: " in resp.json()["detail"]
