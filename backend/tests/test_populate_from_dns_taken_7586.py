"""#7586 — an address taken while Populate from DNS runs costs that address
alone."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import User
from app.models.ipam import IPAddress, Subnet
from app.services.ipam import populate_from_dns as pop

from .test_ipam_populate_from_dns_2251 import _rec, _rig, _user


@pytest.mark.asyncio
async def test_the_others_are_stored(db_session: AsyncSession) -> None:
    await _user(db_session)
    r = await _rig(db_session)
    db_session.add_all(
        [_rec(r.zone_id, r.zone_name, f"h{n}", f"10.51.1.{n}") for n in (10, 11, 12, 13)]
    )
    # A free slot in the plan, taken before the commit reaches it.
    db_session.add(IPAddress(subnet_id=r.subnet_id, address="10.51.1.13", status="available"))
    await db_session.commit()
    user = (await db_session.execute(select(User))).scalar_one()
    subnet = await db_session.get(Subnet, r.subnet_id)
    opts = pop.PopulateOptions(zone_ids=[r.zone_id])
    plan = await pop.build_plan(db_session, user, [subnet], opts)

    # Someone else, after the plan.
    db_session.add(
        IPAddress(subnet_id=r.subnet_id, address="10.51.1.11", status="allocated", hostname="desk")
    )
    await db_session.commit()
    slot = (
        await db_session.execute(select(IPAddress).where(IPAddress.address == "10.51.1.13"))
    ).scalar_one()
    slot.status, slot.hostname = "allocated", "desk2"
    await db_session.commit()

    res: Any = await pop.commit_plan(
        db_session, user, plan, opts, scope_type="subnet", scope_id=r.subnet_id
    )
    await db_session.commit()

    assert res.created == 2
    assert [e.split(":")[0] for e in res.errors] == ["10.51.1.11", "10.51.1.13"]
    assert not any("INSERT" in e for e in res.errors)
    rows = dict(
        (str(a), h)
        for a, h in await db_session.execute(select(IPAddress.address, IPAddress.hostname))
    )
    assert rows == {
        "10.51.1.10": "h10",
        "10.51.1.11": "desk",
        "10.51.1.12": "h12",
        "10.51.1.13": "desk2",
    }
