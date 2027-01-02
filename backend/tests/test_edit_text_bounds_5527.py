"""#5527: edits refuse an over-long text field by name, as their creates do.

The edit bodies of customers, providers, circuits, ASNs, alert rules and
conformity policies declared text fields with no ``max_length``, so an
over-long value reached the column and came back as the nameless catch-all
422. A site's edit answered every database error as a sibling-code clash.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from httpx import AsyncClient
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.ownership.sites import _raise_if_code_clash
from app.core.security import create_access_token, hash_password
from app.models.auth import User


async def _admin(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Test",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


_ID = "00000000-0000-0000-0000-000000000001"

# (method, url, field, limit). Body validation runs before the row lookup,
# so the id need not exist for the 422 to name the field.
_CASES = [
    ("put", f"/api/v1/customers/{_ID}", "account_number", 64),
    ("put", f"/api/v1/customers/{_ID}", "contact_email", 255),
    ("put", f"/api/v1/customers/{_ID}", "contact_phone", 64),
    ("put", f"/api/v1/providers/{_ID}", "account_number", 64),
    ("put", f"/api/v1/providers/{_ID}", "contact_email", 255),
    ("put", f"/api/v1/providers/{_ID}", "contact_phone", 64),
    ("put", f"/api/v1/sites/{_ID}", "code", 64),
    ("put", f"/api/v1/sites/{_ID}", "region", 128),
    ("put", f"/api/v1/circuits/{_ID}", "ckt_id", 128),
    ("put", f"/api/v1/asns/{_ID}", "name", 255),
    ("put", f"/api/v1/asns/{_ID}", "holder_org", 512),
    ("patch", f"/api/v1/alerts/rules/{_ID}", "name", 255),
    ("patch", f"/api/v1/alerts/rules/{_ID}", "description", 1000),
    ("patch", f"/api/v1/conformity/policies/{_ID}", "name", 255),
    ("patch", f"/api/v1/conformity/policies/{_ID}", "description", 2000),
    ("patch", f"/api/v1/conformity/policies/{_ID}", "framework", 40),
    ("patch", f"/api/v1/conformity/policies/{_ID}", "reference", 80),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("method,url,field,limit", _CASES)
async def test_overlong_edit_is_422_naming_field(
    client: AsyncClient,
    db_session: AsyncSession,
    method: str,
    url: str,
    field: str,
    limit: int,
) -> None:
    h = await _admin(db_session)
    r = await getattr(client, method)(url, json={field: "x" * (limit + 1)}, headers=h)
    assert r.status_code == 422, r.text
    errs = r.json()["detail"]
    assert any(e["type"] == "string_too_long" and e["loc"] == ["body", field] for e in errs), errs


@pytest.mark.asyncio
async def test_customer_edit_at_limit_stored_overlong_refused_row_unchanged(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    c = await client.post("/api/v1/customers", json={"name": "c1"}, headers=h)
    assert c.status_code == 201, c.text
    cid = c.json()["id"]
    ok = await client.put(f"/api/v1/customers/{cid}", json={"account_number": "a" * 64}, headers=h)
    assert ok.status_code == 200, ok.text
    bad = await client.put(f"/api/v1/customers/{cid}", json={"account_number": "a" * 65}, headers=h)
    assert bad.status_code == 422
    assert bad.json()["detail"][0]["loc"] == ["body", "account_number"]
    got = await client.get(f"/api/v1/customers/{cid}", headers=h)
    assert got.json()["account_number"] == "a" * 64


@pytest.mark.asyncio
async def test_site_edit_overlong_region_is_not_a_code_clash(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    s = await client.post("/api/v1/sites", json={"name": "s1"}, headers=h)
    sid = s.json()["id"]
    for field, n in (("region", 129), ("code", 65)):
        r = await client.put(f"/api/v1/sites/{sid}", json={field: "x" * n}, headers=h)
        assert r.status_code == 422, r.text
        assert r.json()["detail"][0]["loc"] == ["body", field]


@pytest.mark.asyncio
async def test_site_edit_real_code_clash_is_409(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    await client.post("/api/v1/sites", json={"name": "a", "code": "DC-1"}, headers=h)
    b = await client.post("/api/v1/sites", json={"name": "b", "code": "DC-2"}, headers=h)
    r = await client.put(f"/api/v1/sites/{b.json()['id']}", json={"code": "DC-1"}, headers=h)
    assert r.status_code == 409, r.text
    assert "sibling site" in r.json()["detail"]
    dup = await client.post("/api/v1/sites", json={"name": "c", "code": "DC-1"}, headers=h)
    assert dup.status_code == 409


def test_only_the_code_index_is_a_code_clash() -> None:
    def exc(constraint: str | None) -> IntegrityError:
        orig = SimpleNamespace(__cause__=SimpleNamespace(constraint_name=constraint))
        return IntegrityError("stmt", {}, orig)  # type: ignore[arg-type]

    with pytest.raises(HTTPException) as ei:
        _raise_if_code_clash(exc("ix_site_parent_code_unique"))
    assert ei.value.status_code == 409
    # Any other database error is not blamed on a sibling site.
    _raise_if_code_clash(exc("some_other_constraint"))
    _raise_if_code_clash(exc(None))
