"""A Windows zone's dynamic-update setting is read, shown, and set to None only
when asked in so many words (#7389)."""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.drivers.dns.windows import WindowsDNSDriver
from app.models.dns import DNSTSIGKey, DNSZone

from .test_dns_windows_unread_6171 import _group, _token, _windows_server


@pytest.fixture
def server_modes(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """The server's zone setting, as read and as written."""
    state: dict[str, Any] = {"mode": "Secure", "written": []}

    async def read(self: Any, server: Any, zone_name: str) -> Any:
        return state["mode"]

    async def apply(self: Any, server: Any, zone_name: str, mode: str) -> None:
        state["written"].append(mode)
        state["mode"] = mode

    monkeypatch.setattr(WindowsDNSDriver, "read_dynamic_update_mode", read, raising=False)
    monkeypatch.setattr(WindowsDNSDriver, "apply_dynamic_update_mode", apply)
    return state


async def _setup(db: AsyncSession) -> tuple[str, dict[str, str], str]:
    group = await _group(db)
    await _windows_server(db, group)
    zone = DNSZone(group_id=group.id, name="corp.example.com.", zone_type="primary")
    key = DNSTSIGKey(
        group_id=group.id,
        name="k.",
        algorithm="hmac-sha256",
        secret_encrypted=encrypt_str("c2VjcmV0"),
    )
    db.add_all([zone, key])
    await db.flush()
    headers = {"Authorization": f"Bearer {await _token(db)}"}
    await db.commit()
    return (
        f"/api/v1/dns/groups/{group.id}/zones/{zone.id}/update-acl",
        headers,
        str(key.id),
    )


async def test_the_read_shows_the_server(
    client: AsyncClient, db_session: AsyncSession, server_modes: dict[str, Any]
) -> None:
    url, headers, _ = await _setup(db_session)
    body = (await client.get(url, headers=headers)).json()
    assert body["windows_servers"] == [{"server_name": "dc1", "mode": "secure", "error": None}]


async def test_no_save_writes_none_unasked(
    client: AsyncClient, db_session: AsyncSession, server_modes: dict[str, Any]
) -> None:
    url, headers, key = await _setup(db_session)
    tsig = {"match_kind": "tsig_key", "tsig_key_id": key}
    ip = {"match_kind": "ip", "ip_cidr": "10.0.0.0/24"}

    # A key saved with the box empty, then taken out again.
    for entries in ([tsig], []):
        r = await client.put(url, headers=headers, json={"entries": entries})
        assert r.status_code == 200, r.text
    assert server_modes["written"] == []

    # Box ticked and cleared again, as a script does it.
    for enabled in (True, False):
        r = await client.put(
            url, headers=headers, json={"dynamic_update_enabled": enabled, "entries": []}
        )
        assert r.status_code == 200, r.text
    assert "None" not in server_modes["written"]
    assert server_modes["mode"] == "Secure"
    assert any("was not changed" in w for w in r.json()["warnings"])

    # An address let in and taken out again closes what it opened.
    for body in (
        {"dynamic_update_enabled": True, "entries": [ip]},
        {"dynamic_update_enabled": False, "entries": []},
    ):
        assert (await client.put(url, headers=headers, json=body)).status_code == 200
    assert server_modes["written"][-2:] == ["NonsecureAndSecure", "Secure"]


async def test_switching_on_does_not_narrow_a_zone_open_on_the_server(
    client: AsyncClient, db_session: AsyncSession, server_modes: dict[str, Any]
) -> None:
    url, headers, _ = await _setup(db_session)
    server_modes["mode"] = "NonsecureAndSecure"
    for enabled in (True, False):
        r = await client.put(
            url, headers=headers, json={"dynamic_update_enabled": enabled, "entries": []}
        )
        assert r.status_code == 200, r.text
    assert server_modes["written"] == []


async def test_refuse_all_writes_none_and_says_so(
    client: AsyncClient, db_session: AsyncSession, server_modes: dict[str, Any]
) -> None:
    url, headers, _ = await _setup(db_session)
    # The stored flag is already off: asking is still a change.
    r = await client.put(
        url, headers=headers, json={"windows_updates": "refuse_all", "entries": []}
    )
    assert r.status_code == 200, r.text
    assert server_modes["written"] == ["None"]
    assert any("can no longer register" in w for w in r.json()["warnings"])
    assert r.json()["windows_servers"][0]["mode"] == "none"

    r = await client.put(url, headers=headers, json={"windows_updates": "allow", "entries": []})
    assert server_modes["written"] == ["None", "Secure"]
    r = await client.put(
        url,
        headers=headers,
        json={"windows_updates": "refuse_all", "dynamic_update_enabled": True, "entries": []},
    )
    assert r.status_code == 422, r.text


async def test_copilot_apply_does_not_write_none_unasked(
    db_session: AsyncSession, server_modes: dict[str, Any]
) -> None:
    from sqlalchemy import select

    from app.models.auth import User
    from app.services.ai.operations_writes import (
        SetZoneUpdateAclArgs,
        _apply_set_zone_update_acl,
        _preview_set_zone_update_acl,
    )

    url, _, _ = await _setup(db_session)
    parts = url.split("/")
    ids = {"group_id": parts[5], "zone_id": parts[7]}
    user = await db_session.scalar(select(User))
    assert user is not None
    await _apply_set_zone_update_acl(db_session, user, SetZoneUpdateAclArgs(**ids, entries=[]))
    assert server_modes["written"] == []

    asked = SetZoneUpdateAclArgs(**ids, entries=[], windows_updates="refuse_all")
    preview = await _preview_set_zone_update_acl(db_session, user, asked)
    assert "can no longer register" in (preview.preview_text or ""), preview.detail
