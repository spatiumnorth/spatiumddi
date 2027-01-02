"""Split / Merge previews name the Wake-on-LAN schedules they re-point (#5615)."""

from __future__ import annotations

import uuid

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.feature_module import FeatureModule
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.models.wol_schedule import WolSchedule
from app.services import feature_modules
from tests.row_gate_helpers import builtin, grant, make_user, read, set_modules


@pytest_asyncio.fixture
async def auth_headers(db_session: AsyncSession) -> dict:
    user = User(
        username=f"wolnm-{uuid.uuid4().hex[:8]}",
        email=f"wolnm-{uuid.uuid4().hex[:8]}@t.io",
        display_name="wol names admin",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db_session.add(user)
    # Names are shown only while the Wake Scheduler is on (it ships off).
    db_session.add(FeatureModule(id="tools.wake_scheduler", enabled=True))
    await db_session.commit()
    feature_modules.invalidate_cache()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _subnets(db: AsyncSession, *cidrs: str) -> list[Subnet]:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/16", name="b")
    db.add(block)
    await db.flush()
    out = [
        Subnet(space_id=space.id, block_id=block.id, network=c, name="s", total_ips=254)
        for c in cidrs
    ]
    db.add_all(out)
    await db.commit()
    return out


def _schedule(name: str, subnet: Subnet) -> WolSchedule:
    return WolSchedule(
        name=name, enabled=False, target_selector={"mode": "subnet", "subnet_ids": [str(subnet.id)]}
    )


async def test_split_preview_names_the_schedules(
    client: AsyncClient, db_session: AsyncSession, auth_headers: dict
) -> None:
    (parent,) = await _subnets(db_session, "10.0.0.0/24")
    db_session.add(_schedule("Lab morning wake", parent))
    await db_session.commit()
    r = await client.post(
        f"/api/v1/ipam/subnets/{parent.id}/split/preview",
        json={"new_prefix_length": 25},
        headers=auth_headers,
    )
    assert r.status_code == 200, r.text
    line = next(w for w in r.json()["warnings"] if "Wake-on-LAN" in w)
    assert '"Lab morning wake"' in line


async def test_merge_preview_names_the_schedules(
    client: AsyncClient, db_session: AsyncSession, auth_headers: dict
) -> None:
    a, b = await _subnets(db_session, "10.0.0.0/25", "10.0.0.128/25")
    db_session.add(_schedule("Classroom wake", b))
    await db_session.commit()
    r = await client.post(
        f"/api/v1/ipam/subnets/{a.id}/merge/preview",
        json={"sibling_subnet_ids": [str(b.id)]},
        headers=auth_headers,
    )
    assert r.status_code == 200, r.text
    line = next(w for w in r.json()["warnings"] if "Wake-on-LAN" in w)
    assert '"Classroom wake"' in line


# ── Who is told the names ───────────────────────────────────────────


async def _previews(client: AsyncClient, db: AsyncSession, headers: dict[str, str]) -> list[str]:
    """The Wake-on-LAN line of the split and of the merge preview."""
    a, b = await _subnets(db, "10.0.0.0/25", "10.0.0.128/25")
    db.add(_schedule("marker wake", a))
    await db.commit()
    lines = []
    for path, body in (
        ("split", {"new_prefix_length": 26}),
        ("merge", {"sibling_subnet_ids": [str(b.id)]}),
    ):
        r = await client.post(
            f"/api/v1/ipam/subnets/{a.id}/{path}/preview", json=body, headers=headers
        )
        assert r.status_code == 200, r.text
        lines.append(next(w for w in r.json()["warnings"] if "Wake-on-LAN" in w))
    return lines


@pytest.mark.parametrize(
    ("who", "named"),
    [
        ("IPAM Editor", False),
        ("subnet-writer", False),
        ("wol-reader", True),
        ("tools-reader", True),
        ("one-schedule-reader", False),
    ],
)
async def test_previews_name_schedules_only_to_their_readers(
    client: AsyncClient, db_session: AsyncSession, who: str, named: bool
) -> None:
    writer = [read("subnet"), grant("write", "subnet")]
    perms = {
        "IPAM Editor": builtin("IPAM Editor"),
        "subnet-writer": writer,
        "wol-reader": [*writer, read("wol_schedule")],
        "tools-reader": [*writer, read("use_network_tools")],
        "one-schedule-reader": [*writer, read("wol_schedule", uuid.uuid4())],
    }[who]
    _, headers = await make_user(db_session, *perms)
    await set_modules(db_session, tools__wake_scheduler=True)
    for line in await _previews(client, db_session, headers):
        assert line.startswith("1 Wake-on-LAN schedule(s)")
        assert ('"marker wake"' in line) is named


async def test_previews_give_the_count_alone_while_the_module_is_off(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await make_user(db_session, superadmin=True)
    await set_modules(db_session, tools__wake_scheduler=False)
    for line in await _previews(client, db_session, headers):
        assert line.startswith("1 Wake-on-LAN schedule(s) target")
