"""Bulk allocate does not take the names of a trashed subnet for taken (#6966)."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import Subnet
from tests.test_ipam_alias_cname_exclusive_2080 import _setup


@pytest.mark.asyncio
@pytest.mark.parametrize("trashed", [True, False])
async def test_a_name_in_the_trash_is_free_and_a_live_one_is_not(
    client: AsyncClient, db_session: AsyncSession, trashed: bool
) -> None:
    headers, sid, zone = await _setup(client, db_session)
    old = await db_session.get(Subnet, sid)
    assert old is not None
    new = Subnet(
        space_id=old.space_id,
        block_id=old.block_id,
        network="10.98.6.0/24",
        name="next",
        dns_zone_id=old.dns_zone_id,
        dns_group_ids=old.dns_group_ids,
        dns_inherit_settings=old.dns_inherit_settings,
    )
    db_session.add(new)
    await db_session.commit()

    def _body(prefix: str) -> dict[str, object]:
        return {
            "range_start": f"{prefix}.21",
            "range_end": f"{prefix}.23",
            "hostname_template": "app-{n:02d}",
            "dns_zone_id": str(zone.id),
        }

    r = await client.post(
        f"/api/v1/ipam/subnets/{sid}/bulk-allocate", headers=headers, json=_body("10.98.5")
    )
    assert r.status_code == 200, r.text
    assert r.json()["created"] == 3, r.text
    if trashed:
        r = await client.delete(f"/api/v1/ipam/subnets/{sid}?force=true", headers=headers)
        assert r.status_code == 204, r.text

    url = f"/api/v1/ipam/subnets/{new.id}/bulk-allocate"
    preview = await client.post(f"{url}/preview", headers=headers, json=_body("10.98.6"))
    assert preview.status_code == 200, preview.text
    assert preview.json()["conflicts_fqdn"] == (0 if trashed else 3), preview.text
    done = await client.post(url, headers=headers, json=_body("10.98.6"))
    assert done.status_code == 200, done.text
    assert done.json()["created"] == (3 if trashed else 0), done.text
