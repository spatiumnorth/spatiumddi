"""#5828 — a redirect blocklist entry needs a target that can be served."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User


async def _setup(client: AsyncClient, db: AsyncSession):
    u = User(
        username=f"bl5828-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="bl5828",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db.add(u)
    await db.flush()
    h = {"Authorization": f"Bearer {create_access_token(str(u.id))}"}
    r = await client.post(
        "/api/v1/dns/blocklists",
        headers=h,
        json={"name": f"bl5828-{uuid.uuid4().hex[:6]}", "source_type": "manual"},
    )
    assert r.status_code == 201, r.text
    return h, r.json()["id"]


BAD = [None, "", "   ", "not a host name", "a..b.example", "..", "."]


@pytest.mark.asyncio
@pytest.mark.parametrize("target", BAD)
async def test_add_refuses_unusable_redirect_target(
    client: AsyncClient, db_session: AsyncSession, target
) -> None:
    h, lid = await _setup(client, db_session)
    r = await client.post(
        f"/api/v1/dns/blocklists/{lid}/entries",
        headers=h,
        json={"domain": "a.example.test", "entry_type": "redirect", "target": target},
    )
    assert r.status_code == 422, r.text
    assert "target" in r.text


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["192.0.2.33", "2001:db8::1", "safe.example.net"])
async def test_add_accepts_usable_redirect_and_block(
    client: AsyncClient, db_session: AsyncSession, target
) -> None:
    h, lid = await _setup(client, db_session)
    url = f"/api/v1/dns/blocklists/{lid}/entries"
    r = await client.post(
        url,
        headers=h,
        json={"domain": "a.example.test", "entry_type": "redirect", "target": target},
    )
    assert r.status_code == 201, r.text
    assert r.json()["target"] == target
    r = await client.post(url, headers=h, json={"domain": "b.example.test"})
    assert r.status_code == 201, r.text


@pytest.mark.asyncio
async def test_bulk_add_refuses_redirect_without_target(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, lid = await _setup(client, db_session)
    url = f"/api/v1/dns/blocklists/{lid}/entries/bulk"
    for target in (None, "not a host name"):
        r = await client.post(
            url,
            headers=h,
            json={"domains": ["a.example.test"], "entry_type": "redirect", "target": target},
        )
        assert r.status_code == 422, r.text
    r = await client.post(
        url,
        headers=h,
        json={"domains": ["a.example.test"], "entry_type": "redirect", "target": "192.0.2.33"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["added"] == 1


@pytest.mark.asyncio
async def test_update_checks_redirect_against_stored_row(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, lid = await _setup(client, db_session)
    url = f"/api/v1/dns/blocklists/{lid}/entries"
    blk = (await client.post(url, headers=h, json={"domain": "a.example.test"})).json()
    red = (
        await client.post(
            url,
            headers=h,
            json={"domain": "b.example.test", "entry_type": "redirect", "target": "192.0.2.33"},
        )
    ).json()
    # block -> redirect with no target
    r = await client.put(f"{url}/{blk['id']}", headers=h, json={"entry_type": "redirect"})
    assert r.status_code == 422, r.text
    # redirect target cleared / made unusable
    for body in ({"target": None}, {"target": "bad target"}):
        r = await client.put(f"{url}/{red['id']}", headers=h, json=body)
        assert r.status_code == 422, r.text
    # valid changes still work
    r = await client.put(f"{url}/{red['id']}", headers=h, json={"target": "safe.example.net"})
    assert r.status_code == 200 and r.json()["target"] == "safe.example.net"
    r = await client.put(
        f"{url}/{blk['id']}", headers=h, json={"entry_type": "redirect", "target": "192.0.2.9"}
    )
    assert r.status_code == 200, r.text
    # redirect -> block with a null target is fine
    r = await client.put(
        f"{url}/{red['id']}", headers=h, json={"entry_type": "block", "target": None}
    )
    assert r.status_code == 200, r.text


def test_catalog_template_targets_pass_the_check() -> None:
    """SafeSearch / family-filter rewrites are redirects: the shipped targets must stay valid."""
    from app.api.v1.dns.blocklist_router import _check_redirect_target
    from app.services.dns.blocklist_templates import all_templates, template_entries

    seen = 0
    for tpl in all_templates():
        for e in template_entries(tpl, None):
            assert _check_redirect_target(e.entry_type, e.target) == e.target.strip()
            seen += 1
    assert seen > 0


@pytest.mark.parametrize(
    "target",
    ["192.0.2.33", "2001:db8::1", "forcesafesearch.google.com", "a.b.", "x y", "a..b", " ", "."],
)
def test_check_matches_what_the_renderer_serves(target: str) -> None:
    """Accepted iff the control-plane renderer would emit rdata for it (the agent's rule)."""
    from app.api.v1.dns.blocklist_router import _check_redirect_target
    from app.drivers.dns.bind9 import _redirect_rdata

    try:
        _check_redirect_target("redirect", target)
        accepted = True
    except ValueError:
        accepted = False
    assert accepted == (_redirect_rdata(target) is not None)
