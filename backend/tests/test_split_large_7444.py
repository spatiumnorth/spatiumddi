"""Split refuses a number of new subnets it cannot hold (#7444)."""

from __future__ import annotations

import ipaddress
import random
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services.ipam import subnet_split
from app.services.ipam.subnet_split import (
    MAX_SPLIT_CHILDREN,
    SplitError,
    commit_subnet_split,
    longest_split_prefix,
    preview_subnet_split,
)
from tests.test_subnet_split import _make_admin


async def _subnet(db: AsyncSession, network: str) -> Subnet:
    space = IPSpace(name=f"sp-{network}-{random.random()}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network=network, name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network=network, name="p", total_ips=254)
    db.add(subnet)
    await db.flush()
    return subnet


def _never_list(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail at once, rather than fill the machine, if a list is started."""

    def refuse(*_a: Any) -> list[Any]:
        raise AssertionError("the list of new subnets was made")

    monkeypatch.setattr(subnet_split, "_children_of", refuse)


@pytest.mark.asyncio
async def test_too_many_new_subnets_are_refused_before_any_list(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _never_list(monkeypatch)
    subnet = await _subnet(db_session, "2001:db8:7::/64")

    preview = await preview_subnet_split(db_session, subnet, 126)

    assert preview.children == []
    [conflict] = preview.conflicts
    assert conflict.type == "validation"
    assert "too many subnets: 4,611,686,018,427,387,904." in conflict.detail
    assert "at most 1,024" in conflict.detail
    assert "/74" in conflict.detail

    with pytest.raises(SplitError) as exc:
        await commit_subnet_split(db_session, subnet, 126, confirm_cidr="2001:db8:7::/64")
    assert exc.value.status_code == 422
    assert str(exc.value) == conflict.detail


@pytest.mark.asyncio
async def test_the_limit_itself_is_accepted_and_one_step_more_is_not(
    db_session: AsyncSession,
) -> None:
    subnet = await _subnet(db_session, "2001:db8:8::/48")
    at = await preview_subnet_split(db_session, subnet, 58)
    assert len(at.children) == MAX_SPLIT_CHILDREN and at.conflicts == []
    over = await preview_subnet_split(db_session, subnet, 59)
    assert over.children == [] and "subnets: 2,048." in over.conflicts[0].detail

    assert longest_split_prefix(ipaddress.ip_network("10.0.0.0/8")) == 18
    assert longest_split_prefix(ipaddress.ip_network("10.0.0.0/24")) == 30
    assert longest_split_prefix(ipaddress.ip_network("2001:db8::/120")) == 126


@pytest.mark.asyncio
async def test_endpoints_refuse_a_split_over_the_limit(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _never_list(monkeypatch)
    _, token = await _make_admin(db_session)
    subnet = await _subnet(db_session, "2001:db8:9::/64")
    await db_session.commit()
    headers = {"Authorization": f"Bearer {token}"}
    base = f"/api/v1/ipam/subnets/{subnet.id}/split"

    preview = await client.post(f"{base}/preview", headers=headers, json={"new_prefix_length": 126})
    assert preview.status_code == 200, preview.text
    assert "at most 1,024" in preview.json()["conflicts"][0]["detail"]

    commit = await client.post(
        f"{base}/commit",
        headers=headers,
        json={"new_prefix_length": 126, "confirm_cidr": "2001:db8:9::/64"},
    )
    assert commit.status_code == 422, commit.text
    assert "at most 1,024" in commit.json()["detail"]
