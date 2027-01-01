"""Sync DNS says which reverse zones its Apply makes (#6882).

A subnet given its DNS group after it was made has no reverse zone. The preview
said its PTR records "are not written", and Apply then made the zone and wrote
them. The preview and the banner's summary now name the zones, by the rule the
reverse-zone backfill follows.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPAddress, Subnet
from tests.test_bound_group_reverse_zone_5052 import _env, _preview
from tests.test_subnet_delete_reverse_zone_1066 import _admin_headers

ZONE = "30.77.10.in-addr.arpa."
OPTED_OUT = "31.77.10.in-addr.arpa."


async def _subnet(
    db: AsyncSession, e: dict[str, str], network: str, host: str | None, *, skip: bool = False
) -> Subnet:
    subnet = Subnet(
        space_id=uuid.UUID(e["s"]),
        block_id=uuid.UUID(e["k"]),
        network=network,
        name=network,
        dns_group_ids=[e["g"]],
        dns_zone_id=e["f"],
        dns_inherit_settings=False,
        skip_reverse_zone=skip,
    )
    db.add(subnet)
    await db.flush()
    if host:
        db.add(
            IPAddress(
                subnet_id=subnet.id,
                address=network.replace(".0/24", ".5"),
                hostname=host,
                status="allocated",
            )
        )
    await db.commit()
    return subnet


async def _get(client: AsyncClient, headers: dict[str, str], path: str) -> dict[str, Any]:
    resp = await client.get(f"/api/v1/ipam/{path}", headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


@pytest.mark.asyncio
async def test_every_scope_names_the_zones_apply_makes(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin_headers(db_session)
    e = await _env(db_session)
    subnet = await _subnet(db_session, e, "10.77.30.0/24", "web")
    opted_out = await _subnet(db_session, e, "10.77.31.0/24", None, skip=True)

    preview = await _preview(client, headers, str(subnet.id))
    assert preview["reverse_zones_to_create"] == [ZONE]
    assert preview["reverse_zone_skipped_reason"] is None
    summary = await _get(client, headers, f"subnets/{subnet.id}/dns-sync/summary")
    assert summary["reverse_zones_to_create"] == [ZONE]
    # Asked for on the subnet itself, the backfill overrides the opt-out (#2735);
    # on a block or a space it does not.
    own = await _preview(client, headers, str(opted_out.id))
    assert own["reverse_zones_to_create"] == [OPTED_OUT]
    # Nothing to apply there, so no Apply: the reason still stands.
    assert "not written" in own["reverse_zone_skipped_reason"]

    for scope in (f"blocks/{e['k']}", f"spaces/{e['s']}"):
        wide = await _get(client, headers, f"{scope}/dns-sync/preview")
        assert wide["reverse_zones_to_create"] == [ZONE], scope

    made = await client.post(
        f"/api/v1/ipam/blocks/{e['k']}/reverse-zones/backfill", headers=headers
    )
    assert made.status_code == 200, made.text
    # What was named is what is made.
    assert [c["zone"] for c in made.json()["created"]] == [ZONE]

    after = await _preview(client, headers, str(subnet.id))
    assert after["reverse_zones_to_create"] == []
