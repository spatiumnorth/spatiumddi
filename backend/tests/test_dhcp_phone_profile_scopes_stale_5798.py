"""The phone-profile scopes PUT refuses a stale whole-list write (#5798)."""

from __future__ import annotations

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPPhoneProfile, DHCPPhoneProfileScope
from tests.test_dhcp_class_refs_scope_3388 import _second_scope
from tests.test_dhcp_phone_profiles import _make_group_server_scope
from tests.test_dhcp_pxe_vendor_match_validation import _headers


async def _setup(db: AsyncSession):
    h = await _headers(db)
    _g, _srv, a = await _make_group_server_scope(db)
    b = await _second_scope(db, a, octet=23)
    prof = DHCPPhoneProfile(
        group_id=a.group_id, name="polycom", enabled=False, vendor_class_match="Polycom"
    )
    db.add(prof)
    await db.flush()
    db.add(DHCPPhoneProfileScope(profile_id=prof.id, scope_id=a.id))
    await db.commit()
    return h, prof, a, b


async def test_stale_expected_list_is_refused_and_changes_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, prof, a, b = await _setup(db_session)
    url = f"/api/v1/dhcp/phone-profiles/{prof.id}/scopes"
    # The caller read [] (before another client attached A).
    r = await client.put(url, headers=h, json={"scope_ids": [str(b.id)], "expected_scope_ids": []})
    assert r.status_code == 409, r.text
    d = r.json()["detail"]
    assert d["attached_meanwhile"] == [str(a.id)]
    assert d["detached_meanwhile"] == []
    got = (await client.get(f"/api/v1/dhcp/phone-profiles/{prof.id}", headers=h)).json()
    assert got["scope_ids"] == [str(a.id)]


async def test_matching_expected_list_applies_and_omitted_stays_unconditional(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, prof, a, b = await _setup(db_session)
    url = f"/api/v1/dhcp/phone-profiles/{prof.id}/scopes"
    r = await client.put(
        url,
        headers=h,
        json={"scope_ids": [str(a.id), str(b.id)], "expected_scope_ids": [str(a.id)]},
    )
    assert r.status_code == 200, r.text
    assert sorted(r.json()["scope_ids"]) == sorted([str(a.id), str(b.id)])
    r = await client.put(url, headers=h, json={"scope_ids": [str(b.id)]})
    assert r.status_code == 200, r.text
    assert r.json()["scope_ids"] == [str(b.id)]


async def test_put_locks_the_profile_row_before_comparing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Two PUTs with one expected list must serialize (SELECT ... FOR UPDATE)."""
    from sqlalchemy import event

    h, prof, a, b = await _setup(db_session)
    seen: list[str] = []

    def spy(conn, cursor, statement, *args):  # type: ignore[no-untyped-def]
        if "FOR UPDATE" in statement and "dhcp_phone_profile" in statement:
            seen.append(statement)

    bind = db_session.get_bind()
    target = getattr(bind, "sync_engine", bind)
    event.listen(target, "before_cursor_execute", spy)
    try:
        r = await client.put(
            f"/api/v1/dhcp/phone-profiles/{prof.id}/scopes",
            headers=h,
            json={"scope_ids": [str(a.id), str(b.id)], "expected_scope_ids": [str(a.id)]},
        )
    finally:
        event.remove(target, "before_cursor_execute", spy)
    assert r.status_code == 200, r.text
    assert seen, "the profile row was not locked FOR UPDATE"
