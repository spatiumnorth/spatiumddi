"""An exclusion outside the scope's range that Windows does not take is said at
the save and stays here (#7442)."""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.models.dhcp import DHCPPool, DHCPScope
from app.services.dhcp import windows_writethrough as wt
from tests.test_dhcp_windows_failover_manage import _auth, _token
from tests.test_dhcp_windows_poolless_7385 import SID
from tests.test_dhcp_windows_pull_during_write_7443 import Rig, Server, win  # noqa: F401

OUTSIDE = ("10.30.0.10", "10.30.0.20")
INSIDE = ("10.30.0.120", "10.30.0.129")


async def _exclude(client: AsyncClient, token: str, rig: Rig, ends: tuple[str, str]) -> Any:
    return await client.post(
        f"/api/v1/dhcp/scopes/{rig.scope_id}/pools",
        json={"name": "keep", "start_ip": ends[0], "end_ip": ends[1], "pool_type": "excluded"},
        headers=_auth(token),
    )


async def _excluded(rig: Rig) -> set[tuple[str, str]]:
    async with rig.new() as db:
        rows = await db.scalars(select(DHCPPool).where(DHCPPool.pool_type == "excluded"))
        return {(str(p.start_ip), str(p.end_ip)) for p in rows}


async def _rig(db_session: Any, win: Server) -> tuple[Rig, str]:  # noqa: F811
    rig = Rig(db_session)
    await rig.build(win)
    token = await _token(db_session)
    await db_session.commit()
    return rig, token


@pytest.mark.asyncio
async def test_new_pool_says_so_and_a_sync_keeps_it(client, db_session, win) -> None:  # noqa: F811
    rig, token = await _rig(db_session, win)

    res = await _exclude(client, token, rig, OUTSIDE)
    assert res.status_code == 201, res.text
    said = res.json()["warnings"]
    assert len(said) == 1
    assert "dhcp1 did not take the excluded range 10.30.0.10-10.30.0.20" in said[0]
    assert "10.30.0.100-10.30.0.150" in said[0]
    assert win.scopes[SID]["exclusions"] == []

    result = await rig.pull()
    assert result.pools_removed == 0 and not result.errors
    assert await _excluded(rig) == {OUTSIDE}


@pytest.mark.asyncio
async def test_one_removed_on_the_server_still_goes(client, db_session, win) -> None:  # noqa: F811
    rig, token = await _rig(db_session, win)
    assert (await _exclude(client, token, rig, OUTSIDE)).status_code == 201
    # One inside the range, as an import stores it (the API refuses it, #6174),
    # and as removed on Windows since.
    db_session.add(
        DHCPPool(
            scope_id=rig.scope_id,
            start_ip=INSIDE[0],
            end_ip=INSIDE[1],
            pool_type="excluded",
        )
    )
    await db_session.commit()
    assert win.scopes[SID]["exclusions"] == []
    result = await rig.pull()
    assert result.pools_removed == 1
    assert await _excluded(rig) == {OUTSIDE}


@pytest.mark.asyncio
async def test_the_save_that_sends_it_says_so(client, db_session, win) -> None:  # noqa: F811
    """A server that gets the scope anew gets the outside range after it."""
    rig, token = await _rig(db_session, win)
    assert (await _exclude(client, token, rig, OUTSIDE)).status_code == 201
    win.scopes.clear()

    res = await client.put(f"/api/v1/dhcp/scopes/{rig.scope_id}", json={}, headers=_auth(token))
    assert res.status_code == 200, res.text
    assert "10.30.0.10-10.30.0.20" in res.json()["warnings"][0]
    assert await _excluded(rig) == {OUTSIDE}


@pytest.mark.asyncio
async def test_a_dynamic_pool_added_later_says_so(
    client, db_session, win, monkeypatch  # noqa: F811
) -> None:
    async def _state(_server: Any, scope_id: str) -> dict[str, Any]:
        sc = win.scopes.get(scope_id)  # exclusions as the driver reports them
        if sc is None:
            return {"present": False}
        have = [" ".join(e) for e in sc["exclusions"]]
        return {"present": True, "lease": 86400, "exclusions": have}

    monkeypatch.setattr(win, "read_scope_state", _state)
    rig, token = await _rig(db_session, win)
    async with rig.new() as db:
        scope = await db.get(DHCPScope, rig.scope_id)
        pool = await db.scalar(select(DHCPPool).where(DHCPPool.scope_id == scope.id))
        await db.delete(pool)
        await db.flush()
        await wt.push_scope_upsert(db, scope)
        await db.commit()
    res = await _exclude(client, token, rig, OUTSIDE)
    assert res.status_code == 201 and res.json()["warnings"] == [], res.text

    res = await client.post(
        f"/api/v1/dhcp/scopes/{rig.scope_id}/pools",
        json={"start_ip": "10.30.0.100", "end_ip": "10.30.0.150", "pool_type": "dynamic"},
        headers=_auth(token),
    )
    assert res.status_code == 201, res.text
    assert "10.30.0.10-10.30.0.20" in res.json()["warnings"][0]


@pytest.mark.asyncio
async def test_a_server_that_cannot_be_reached_still_fails(
    client, db_session, win, monkeypatch  # noqa: F811
) -> None:
    rig, token = await _rig(db_session, win)

    async def _gone(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("connection refused")

    async def _refuse(*_a: Any, **_k: Any) -> Any:
        monkeypatch.setattr(win, "read_exclusions", _gone)
        raise RuntimeError("connection reset")

    monkeypatch.setattr(win, "apply_exclusion", _refuse)
    res = await _exclude(client, token, rig, OUTSIDE)
    assert res.status_code == 502, res.text
    assert "connection reset" in res.json()["detail"]
    await db_session.rollback()
    assert await _excluded(rig) == set()
