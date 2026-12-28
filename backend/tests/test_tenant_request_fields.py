"""What a tenant user's request may carry on the routes that serve it.

A tenant user is refused the DNS alias endpoints. The address create and Next
available take aliases in their body, so they refuse a non-empty list the same
way. The last test walks the request models of every tenant-served route, so a
new field that reaches DNS is reviewed before it ships.
"""

from __future__ import annotations

import typing
import uuid

import pytest
from httpx import AsyncClient
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.tenant_binding import TENANT_REFUSED_DETAIL, endpoint_is_tenant_aware
from app.main import app
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from tests._tenancy_helpers import Side, bearer, make_side, make_user, reset_scope, send


@pytest.fixture
async def side(db_session: AsyncSession) -> tuple[Side, dict[str, str]]:
    tenant = await make_side(db_session, "Acme")
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(group)
    await db_session.flush()
    zone = DNSZone(group_id=group.id, name="shared.test.", zone_type="primary")
    db_session.add(zone)
    await db_session.flush()
    tenant.space.dns_group_ids = [str(group.id)]
    tenant.space.dns_zone_id = str(zone.id)
    admin = await make_user(db_session, superadmin=True)
    await db_session.commit()
    reset_scope(db_session)
    return tenant, bearer(admin)


async def _names(db: AsyncSession) -> set[str]:
    reset_scope(db)
    return {r.name for r in (await db.execute(select(DNSRecord))).scalars().all()}


def _bodies(subnet_id: uuid.UUID) -> list[tuple[str, dict]]:
    base = f"/api/v1/ipam/subnets/{subnet_id}"
    return [
        (f"{base}/addresses", {"address": "10.50.1.40", "hostname": "h40"}),
        (f"{base}/next", {"hostname": "h41"}),
    ]


@pytest.mark.parametrize("alias", ["www", "*"])
async def test_tenant_user_may_not_send_aliases(
    client: AsyncClient, db_session: AsyncSession, side, alias: str
) -> None:
    tenant, _ = side
    for path, body in _bodies(tenant.subnet.id):
        r = await send(
            client,
            db_session,
            "POST",
            path,
            tenant.headers,
            json={**body, "aliases": [{"name": alias, "record_type": "CNAME"}]},
        )
        assert r.status_code == 403, (path, r.text)
        assert r.json()["detail"] == TENANT_REFUSED_DETAIL
    assert await _names(db_session) == set()


async def test_tenant_user_without_aliases_is_served(
    client: AsyncClient, db_session: AsyncSession, side
) -> None:
    tenant, _ = side
    for path, body in _bodies(tenant.subnet.id):
        r = await send(
            client, db_session, "POST", path, tenant.headers, json=body | {"aliases": []}
        )
        assert r.status_code == 201, (path, r.text)
    r = await send(
        client,
        db_session,
        "POST",
        _bodies(tenant.subnet.id)[0][0],
        tenant.headers,
        json={"address": "10.50.1.42", "hostname": "h42"},
    )
    assert r.status_code == 201, r.text


async def test_operator_may_send_aliases(
    client: AsyncClient, db_session: AsyncSession, side
) -> None:
    tenant, admin = side
    for i, (path, body) in enumerate(_bodies(tenant.subnet.id)):
        r = await send(
            client,
            db_session,
            "POST",
            path,
            admin,
            json={**body, "aliases": [{"name": f"www{i}", "record_type": "CNAME"}]},
        )
        assert r.status_code == 201, (path, r.text)
    assert {"www0", "www1"} <= await _names(db_session)


# Request fields on tenant-served routes whose name points at DNS, and what
# keeps each inside what a tenant user may do.
_WRITE_GUARD = "the tenancy write guard refuses a tenant that sets it"
_SCOPED_ZONES = "only the zones the subnet was given (_assert_scoped_zones)"
_REVIEWED = {
    "aliases": "refused for a tenant user (_refuse_tenant_aliases)",
    "record_type": "only inside an alias, so refused with `aliases`",
    "create_dns_records": "the host records of the tenant's own addresses",
    "dns_zone_id": f"on an address, {_SCOPED_ZONES}; on a row, {_WRITE_GUARD}",
    "extra_zone_ids": _SCOPED_ZONES,
    "dns_group_id": _WRITE_GUARD,
    "dns_group_ids": _WRITE_GUARD,
    "dns_additional_zone_ids": _WRITE_GUARD,
    "ddns_domain_override": _WRITE_GUARD,
    "dns_inherit_settings": "a flag; names no DNS object",
    "dns_split_horizon": "a flag; names no DNS object",
    "dns_servers": "resolver addresses handed to the tenant's own clients",
    "domain_name": "the domain handed to the tenant's own clients",
    "ddns_enabled": "a flag; names no DNS object",
    "ddns_hostname_policy": "a choice of words; names no DNS object",
    "ddns_inherit_settings": "a flag; names no DNS object",
    "ddns_ttl": "a number; names no DNS object",
    "skip_reverse_zone": "a flag; turns a zone off",
    "template_id": "refused for a tenant user (_refuse_tenant_template)",
    "hostname_template": "a pattern for the tenant's own host names",
    "template_start": "a number",
}
_WORDS = ("alias", "record", "dns", "domain", "zone", "template")


def _routes(routes):
    for route in routes:
        if getattr(route, "endpoint", None) is not None:
            yield route
        nested = getattr(route, "original_router", None)
        if nested is not None:
            yield from _routes(nested.routes)


def _models(annotation, seen: set):
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        if annotation not in seen:
            seen.add(annotation)
            yield annotation
            for field in annotation.model_fields.values():
                yield from _models(field.annotation, seen)
    for arg in typing.get_args(annotation):
        yield from _models(arg, seen)


def test_every_dns_field_a_tenant_can_send_is_reviewed() -> None:
    found: dict[str, set[str]] = {}
    for route in _routes(app.routes):
        if not endpoint_is_tenant_aware(route.endpoint):
            continue
        for name, hint in typing.get_type_hints(route.endpoint).items():
            if name == "return":
                continue
            for model in _models(hint, set()):
                for field in model.model_fields:
                    if any(word in field for word in _WORDS):
                        found.setdefault(field, set()).add(model.__name__)
    assert "aliases" in found, "the walk no longer sees the address request models"
    unreviewed = {f: sorted(m) for f, m in found.items() if f not in _REVIEWED}
    assert not unreviewed, f"decide what a tenant user may do with: {unreviewed}"
    assert not set(_REVIEWED) - set(found), "remove fields no tenant route takes any more"
