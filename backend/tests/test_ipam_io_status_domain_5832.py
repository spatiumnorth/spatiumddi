"""#5832 -- Import subnets keeps status and domain_name."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.models.auth import User
from app.models.ipam import IPSpace, Subnet
from app.services.ipam_io import commit_import, parse_payload, preview_import


async def _setup(db: AsyncSession, name: str) -> tuple[IPSpace, User]:
    space = IPSpace(name=name, description="")
    db.add(space)
    u = User(
        username=f"u-{name}",
        email=f"{name}@example.com",
        display_name="U",
        hashed_password=hash_password("x" * 10),
        is_superadmin=True,
    )
    db.add(u)
    await db.flush()
    return space, u


def _payload(rows: list[dict]) -> object:
    return parse_payload(json.dumps({"subnets": rows}).encode(), "s.json", None)


@pytest.mark.asyncio
async def test_create_keeps_status_and_domain(db_session: AsyncSession) -> None:
    space, user = await _setup(db_session, "SD1")
    rows = [
        {"network": "10.5.0.0/24", "status": "deprecated", "domain_name": "Lab.Example.com"},
        {"network": "10.6.0.0/24"},
    ]
    prev = await preview_import(db_session, _payload(rows), space_id=space.id)
    sub = [c for c in prev.creates if c.kind == "subnet"][0]
    assert sub.details["status"] == "deprecated"
    res = await commit_import(
        db_session, _payload(rows), current_user=user, space_id=space.id, strategy="fail"
    )
    assert res.created_subnets == 2
    got = {
        str(s.network): s
        for s in (await db_session.execute(select(Subnet).where(Subnet.space_id == space.id)))
        .scalars()
        .all()
    }
    assert got["10.5.0.0/24"].status == "deprecated"
    assert got["10.5.0.0/24"].domain_name == "lab.example.com"
    assert got["10.6.0.0/24"].status == "active"
    assert got["10.6.0.0/24"].domain_name is None


@pytest.mark.asyncio
async def test_overwrite_updates_and_blank_keeps(db_session: AsyncSession) -> None:
    space, user = await _setup(db_session, "SD2")
    await commit_import(
        db_session,
        _payload([{"network": "10.5.0.0/24", "status": "reserved", "domain_name": "a.example"}]),
        current_user=user,
        space_id=space.id,
        strategy="fail",
    )
    await commit_import(
        db_session,
        _payload([{"network": "10.5.0.0/24", "name": "x"}]),
        current_user=user,
        space_id=space.id,
        strategy="overwrite",
    )
    s = (await db_session.execute(select(Subnet).where(Subnet.space_id == space.id))).scalar_one()
    await db_session.refresh(s)
    assert (s.status, s.domain_name) == ("reserved", "a.example")
    await commit_import(
        db_session,
        _payload([{"network": "10.5.0.0/24", "status": "quarantine", "domain_name": "b.example"}]),
        current_user=user,
        space_id=space.id,
        strategy="overwrite",
    )
    await db_session.refresh(s)
    assert (s.status, s.domain_name) == ("quarantine", "b.example")


@pytest.mark.asyncio
async def test_bad_status_is_a_row_error(db_session: AsyncSession) -> None:
    space, user = await _setup(db_session, "SD3")
    rows = [{"network": "10.5.0.0/24", "status": "bogus"}]
    prev = await preview_import(db_session, _payload(rows), space_id=space.id)
    assert prev.errors and "status must be one of" in prev.errors[0].reason
    res = await commit_import(
        db_session, _payload(rows), current_user=user, space_id=space.id, strategy="fail"
    )
    assert res.created_subnets == 0 and res.errors


@pytest.mark.asyncio
async def test_overwrite_domain_change_wakes_dhcp_groups(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The DHCP bundle reads the domain name, so a changed one wakes the groups
    serving the subnet, as Edit Subnet does; an unchanged one does not."""
    from app.core import agent_wake
    from app.services.ipam_io import importer

    async def fake_channels(_db: object, _ids: object) -> list[str]:
        return ["dhcp:group:g1"]

    published: list[tuple[str, ...]] = []

    async def fake_publish(*channels: str) -> None:
        published.append(tuple(sorted(channels)))

    monkeypatch.setattr(importer, "dhcp_group_channels_for_subnets", fake_channels)
    monkeypatch.setattr(agent_wake, "publish_wake", fake_publish)
    space, user = await _setup(db_session, "SD4")
    row = {"network": "10.5.0.0/24", "domain_name": "a.example"}
    await commit_import(
        db_session, _payload([row]), current_user=user, space_id=space.id, strategy="fail"
    )
    for domain, expect in (("a.example", []), ("b.example", [("dhcp:group:g1",)])):
        published.clear()
        async with agent_wake.collecting_wakes():
            await commit_import(
                db_session,
                _payload([{**row, "domain_name": domain}]),
                current_user=user,
                space_id=space.id,
                strategy="overwrite",
            )
        assert published == expect
