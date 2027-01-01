"""#6831 — the group delete confirmation can name what goes with the group."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import Group, Role
from app.models.auth_provider import AuthGroupMapping, AuthProvider
from app.models.tenant import Tenant
from app.models.time_bound_grant import TimeBoundGrant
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


async def test_delete_impact_is_for_who_may_delete_the_group(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A group admin sees it for a group within their own rights and, as on
    the delete itself, not for one that carries more."""
    group_admin = [{"action": "admin", "resource_type": "group"}]
    user, headers = await _admin(db_session)
    user.is_superadmin = False
    own, more, lent = (Group(name=f"{n}-{uuid.uuid4().hex[:6]}") for n in ("own", "more", "lent"))
    own.roles = [Role(name=f"r-{uuid.uuid4().hex[:6]}", permissions=group_admin)]
    own.users = [user]
    more.roles = [
        Role(
            name=f"r-{uuid.uuid4().hex[:6]}",
            permissions=[{"action": "admin", "resource_type": "subnet"}],
        )
    ]
    db_session.add_all([own, more, lent])
    await db_session.flush()
    db_session.add(
        TimeBoundGrant(
            group_id=lent.id,
            action="admin",
            resource_type="subnet",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    )
    await db_session.commit()

    answers = {
        g: (await client.get(f"/api/v1/groups/{g}/delete-impact", headers=headers)).status_code
        for g in (own.id, more.id, lent.id)
    }

    assert answers == {own.id: 200, more.id: 403, lent.id: 403}


async def test_delete_impact_of_a_tenant_group_is_for_a_superadmin(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, headers = await _admin(db_session)
    user.is_superadmin = False
    tenant = Tenant(name=f"t-{uuid.uuid4().hex[:6]}")
    own = Group(name=f"own-{uuid.uuid4().hex[:6]}")
    own.roles = [
        Role(
            name=f"r-{uuid.uuid4().hex[:6]}",
            permissions=[{"action": "admin", "resource_type": "group"}],
        )
    ]
    own.users = [user]
    db_session.add_all([tenant, own])
    await db_session.flush()
    bound = Group(name=f"bound-{uuid.uuid4().hex[:6]}", tenant_id=tenant.id)
    db_session.add(bound)
    await db_session.commit()

    r = await client.get(f"/api/v1/groups/{bound.id}/delete-impact", headers=headers)

    assert r.status_code == 403, r.text
