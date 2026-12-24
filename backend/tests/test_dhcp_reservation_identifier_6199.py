"""#6199 — Kea takes exactly one identifier per host reservation.

Every Windows DHCP reservation carries a ``ClientId`` (the MAC, in dash form),
and the importer stored it beside the MAC. Both were rendered, and Kea refused
the whole configuration: ``'hw-address' and 'client-id' are mutually
exclusive``.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dhcp.kea import KeaDriver
from app.drivers.dhcp.windows import WindowsDHCPReadOnlyDriver, _parse_scopes
from app.models.dhcp import DHCPScope, DHCPServer, DHCPStaticAssignment
from app.services.dhcp import agent_bundle as store
from app.services.dhcp.config_bundle import build_config_bundle
from app.services.dhcp.normalize import distinct_client_id
from tests.test_dhcp_import import _make_admin, _make_block, _make_group, _make_space

MAC = "00:15:5d:0a:05:32"


@pytest.mark.parametrize(
    ("client_id", "kept"),
    [
        ("00-15-5d-0a-05-32", None),
        ("00:15:5D:0A:05:32", None),
        ("00155d0a0532", None),
        ("01-00-15-5d-0a-05-32", None),
        ("01:00:15:5d:0a:05:32", None),
        ("", None),
        (None, None),
        ("ff:00:00:00:02:00:01", "ff:00:00:00:02:00:01"),
        ("01:00:15:5d:0a:05:99", "01:00:15:5d:0a:05:99"),
    ],
)
def test_a_client_id_that_only_spells_the_mac_is_dropped(
    client_id: str | None, kept: str | None
) -> None:
    assert distinct_client_id(MAC, client_id) == kept


# What ``Get-DhcpServerv4Scope`` & co. come back as, for a Windows Server scope
# with an exclusion and two reservations.
WINDOWS_EXPORT = json.dumps(
    [
        {
            "scope_id": "10.250.5.0",
            "name": "Office",
            "description": "",
            "subnet_mask": "255.255.255.0",
            "start_range": "10.250.5.110",
            "end_range": "10.250.5.190",
            "lease_duration_seconds": 691200,
            "state": "Active",
            "options": {"3": {"value": ["10.250.5.1"]}},
            "exclusions": [{"start_ip": "10.250.5.130", "end_ip": "10.250.5.139"}],
            "exclusions_ok": True,
            "reservations": [
                {
                    "ip_address": "10.250.5.50",
                    "client_id": "00-15-5d-0a-05-32",
                    "name": "printer",
                    "description": "",
                },
                {
                    "ip_address": "10.250.5.51",
                    "client_id": "00-15-5d-0a-05-33",
                    "name": "scanner",
                    "description": "",
                },
            ],
            "reservations_ok": True,
        }
    ]
)


async def _import_from_windows(
    db: AsyncSession,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    **commit_extra: Any,
) -> dict[str, Any]:
    """Preview + commit a Windows server's export into a Kea group."""

    async def _get_scopes(self: Any, server: Any) -> list[dict[str, Any]]:
        return _parse_scopes(WINDOWS_EXPORT)

    monkeypatch.setattr(WindowsDHCPReadOnlyDriver, "get_scopes", _get_scopes)

    _, token = await _make_admin(db)
    headers = {"Authorization": f"Bearer {token}"}
    group = await _make_group(db, "kea-target-6199")
    windows_group = await _make_group(db, "windows-6199")
    space = await _make_space(db, "space-6199")
    block = await _make_block(db, space, "10.250.0.0/16")
    kea = DHCPServer(name="kea-6199", driver="kea", host="10.0.0.2", server_group_id=group.id)
    windows = DHCPServer(
        name="win-6199",
        driver="windows_dhcp",
        host="10.0.0.3",
        server_group_id=windows_group.id,
        credentials_encrypted=b"x",
    )
    db.add_all([kea, windows])
    await db.commit()

    preview = await client.post(
        "/api/v1/dhcp/import/windows/preview",
        json={
            "server_id": str(windows.id),
            "target_group_id": str(group.id),
            "ipam_space_id": str(space.id),
        },
        headers=headers,
    )
    assert preview.status_code == 200, preview.text
    commit_body = {
        "target_group_id": str(group.id),
        "ipam_space_id": str(space.id),
        "ipam_block_id": str(block.id),
        "plan": preview.json(),
        **commit_extra,
    }
    commit = await client.post(
        "/api/v1/dhcp/import/windows/commit", json=commit_body, headers=headers
    )
    assert commit.status_code == 200, commit.text
    assert commit.json()["total_scopes_failed"] == 0, commit.text
    return {
        "headers": headers,
        "preview": preview.json(),
        "commit_body": commit_body,
        "commit": commit.json(),
        "group_id": group.id,
        "kea": kea,
    }


@pytest.mark.asyncio
async def test_a_windows_import_stores_no_client_id(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    done = await _import_from_windows(db_session, client, monkeypatch)
    assert [r["client_id"] for r in done["preview"]["scopes"][0]["reservations"]] == [None, None]
    rows = (await db_session.execute(select(DHCPStaticAssignment))).scalars().all()
    assert len(rows) == 2
    assert [r.client_id for r in rows] == [None, None]


@pytest.mark.asyncio
async def test_rows_that_already_hold_both_render_one_identifier(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An install that imported before the fix: no row is edited, yet the
    control-plane render and the bundle an agent gets both carry one."""
    done = await _import_from_windows(db_session, client, monkeypatch)
    rows = (await db_session.execute(select(DHCPStaticAssignment))).scalars().all()
    for row in rows:
        row.client_id = str(row.mac_address).replace(":", "-")
    scope = (await db_session.execute(select(DHCPScope))).scalar_one()
    scope.is_active = True
    await db_session.commit()

    server = await db_session.get(DHCPServer, done["kea"].id)
    assert server is not None
    bundle = await build_config_bundle(db_session, server)

    rendered = json.loads(KeaDriver().render_config(bundle))["Dhcp4"]["subnet4"][0]
    assert len(rendered["reservations"]) == 2
    for reservation in rendered["reservations"]:
        assert "hw-address" in reservation
        assert "client-id" not in reservation
    # An agent older than the renderer fix reads these.
    wire = store.wire_bundle(bundle)["scopes"][0]["statics"]
    assert [s["client_id"] for s in wire] == [None, None]
