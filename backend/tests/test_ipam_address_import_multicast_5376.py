"""#5376 — the address import refuses a multicast subnet, as Allocate IP does."""

from __future__ import annotations

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.models.auth import User
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.ipam_io import commit_address_import, preview_address_import
from app.services.ipam_io.parser import ParsedPayload


async def _seed(db: AsyncSession, network: str, kind: str) -> tuple[User, Subnet]:
    user = User(
        username="mcadmin",
        email="mc@example.com",
        display_name="MC",
        hashed_password=hash_password("x" * 10),
        is_superadmin=True,
    )
    space = IPSpace(name="mc-space", description="")
    db.add_all([user, space])
    await db.flush()
    block = IPBlock(space_id=space.id, network=network.rsplit(".", 2)[0] + ".0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id, block_id=block.id, network=network, name="s", total_ips=254, kind=kind
    )
    db.add(subnet)
    await db.flush()
    return user, subnet


def _payload() -> ParsedPayload:
    return ParsedPayload(
        addresses=[
            {"address": "239.70.1.10", "hostname": "m10", "status": "allocated"},
            {"address": "239.70.1.11", "status": "allocated"},
        ]
    )


@pytest.mark.asyncio
async def test_preview_reports_every_row_as_a_multicast_error(db_session: AsyncSession) -> None:
    _, subnet = await _seed(db_session, "239.70.1.0/24", "multicast")
    preview = await preview_address_import(db_session, _payload(), subnet_id=subnet.id)
    assert preview.creates == [] and preview.updates == []
    assert len(preview.errors) == 2
    assert all("multicast subnet" in (r.reason or "") for r in preview.errors)


@pytest.mark.asyncio
async def test_commit_refuses_and_writes_nothing(db_session: AsyncSession) -> None:
    user, subnet = await _seed(db_session, "239.70.1.0/24", "multicast")
    with pytest.raises(HTTPException) as exc:
        await commit_address_import(db_session, _payload(), current_user=user, subnet_id=subnet.id)
    assert exc.value.status_code == 422
    n = await db_session.scalar(
        select(func.count()).select_from(IPAddress).where(IPAddress.subnet_id == subnet.id)
    )
    assert n == 0


@pytest.mark.asyncio
async def test_unicast_subnet_still_previews_creates(db_session: AsyncSession) -> None:
    _, subnet = await _seed(db_session, "10.70.1.0/24", "unicast")
    payload = ParsedPayload(addresses=[{"address": "10.70.1.10", "status": "allocated"}])
    preview = await preview_address_import(db_session, payload, subnet_id=subnet.id)
    assert len(preview.creates) == 1 and preview.errors == []
