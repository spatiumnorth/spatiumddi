"""#6831 — the group delete confirmation can name what goes with the group."""

from __future__ import annotations

import uuid

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import Group
from app.models.auth_provider import AuthGroupMapping, AuthProvider
from tests.test_server_group_delete_1399 import _admin


async def test_delete_impact_names_the_mappings(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, headers = await _admin(db_session)
    group = Group(name=f"net-{uuid.uuid4().hex[:6]}")
    other = Group(name=f"other-{uuid.uuid4().hex[:6]}")
    provider = AuthProvider(name="Directory", type="ldap", config={})
    db_session.add_all([group, other, provider])
    await db_session.flush()
    for target, dn in ((group, "cn=netops,dc=example,dc=com"), (other, "cn=x,dc=example,dc=com")):
        db_session.add(
            AuthGroupMapping(
                provider_id=provider.id, external_group=dn, internal_group_id=target.id
            )
        )
    await db_session.commit()

    r = await client.get(f"/api/v1/groups/{group.id}/delete-impact", headers=headers)

    assert r.status_code == 200, r.text
    assert r.json() == {
        "sign_in_mappings": [
            {
                "provider_name": "Directory",
                "provider_type": "ldap",
                "external_group": "cn=netops,dc=example,dc=com",
            }
        ],
        "active_time_bound_grants": 0,
    }
