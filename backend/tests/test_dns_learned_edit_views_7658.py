"""What an agent is sent when an operator edits a learned record under views
(#7658): the edit in the rows, still marked ``learned``, and no record op.

The BIND9 agent relies on both. It is why the render has to tell an edit from
a dynamic client's change by what its previous render listed.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import DNSRecord
from app.services.dns.agent_config import build_config_bundle

from .test_dns_ingest_views import ZONE, _post, _rec, _two_view_zones

pytestmark = pytest.mark.asyncio


async def _admin(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"a-{uuid.uuid4().hex[:8]}",
        display_name="Admin",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        hashed_password=hash_password("Passw0rd!Passw0rd!"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.mark.parametrize("edit", [{"value": "192.0.2.99"}, {"ttl": 900}, None])
async def test_an_edit_reaches_the_agent_in_the_rows_alone(
    client: AsyncClient, db_session: AsyncSession, edit: dict[str, object] | None
) -> None:
    server, z_in, _z_out = await _two_view_zones(db_session)
    await _post(client, server, [_rec("dc01")], "inside")
    headers = await _admin(db_session)
    row = (
        await db_session.execute(
            DNSRecord.__table__.select().where(
                DNSRecord.zone_id == z_in.id, DNSRecord.name == "dc01"
            )
        )
    ).one()
    url = f"/api/v1/dns/groups/{server.group_id}/zones/{z_in.id}/records/{row.id}"
    if edit is None:
        r = await client.delete(url, headers=headers)
        assert r.status_code == 204, r.text
    else:
        r = await client.put(url, json=edit, headers=headers)
        assert r.status_code == 200, r.text
    db_session.expire_all()
    await db_session.refresh(server)

    bundle = await build_config_bundle(db_session, server)
    await db_session.commit()

    (zone,) = [z for z in bundle["zones"] if z["name"] == ZONE + "." and z["view_name"] == "inside"]
    listed = [rec for rec in zone["records"] if rec["name"] == "dc01"]
    assert bundle["pending_record_ops"] == []
    if edit is None:
        assert listed == []
        return
    (rec,) = listed
    assert rec["learned"] is True
    assert {k: rec[k] for k in edit} == edit
