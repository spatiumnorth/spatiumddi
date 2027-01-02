"""#6136: a provider's stored secret is asked for on a real change only.

The console writes the whole config back with defaults filled in and a backup
list turned into text, so ``absent`` / ``""`` / ``[]`` and list / text forms of
the same entries must save, while every real change still refuses.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.auth_provider import AuthProvider

pytestmark = pytest.mark.asyncio

# type -> (primary key, backup key, secrets)
_TYPES = {
    "ldap": ("host", "backup_hosts", {"bind_password": "s"}),
    "radius": ("server", "backup_servers", {"secret": "s"}),
    "tacacs": ("server", "backup_servers", {"secret": "s"}),
}
_ABSENT = object()
_TWO = ["dc2.example.com", "dc3.example.com"]


async def _admin(db: AsyncSession) -> dict[str, str]:
    u = User(
        username=f"admin-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:6]}@x.com",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _put(
    client: AsyncClient, db: AsyncSession, kind: str, stored: Any, sent: Any
) -> tuple[int, str, bool]:
    """Create through the API with ``stored`` backups, then save ``sent``.

    Returns the status, the body text and whether the stored secret is intact.
    """
    primary, backups, secrets = _TYPES[kind]
    h = await _admin(db)
    config: dict[str, Any] = {primary: "dc1.example.com"}
    if stored is not _ABSENT:
        config[backups] = stored
    r = await client.post(
        "/api/v1/auth-providers",
        headers=h,
        json={"name": f"p-{uuid.uuid4().hex}", "type": kind, "config": config, "secrets": secrets},
    )
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    row = await db.get(AuthProvider, uuid.UUID(pid))
    assert row is not None
    before = row.secrets_encrypted
    changed: dict[str, Any] = {primary: "dc1.example.com", "attr_groups": "other"}
    if sent is not _ABSENT:
        changed[backups] = sent
    r = await client.put(f"/api/v1/auth-providers/{pid}", headers=h, json={"config": changed})
    await db.refresh(row)
    return r.status_code, r.text, row.secrets_encrypted == before


@pytest.mark.parametrize("kind", _TYPES)
@pytest.mark.parametrize(
    ("stored", "sent"),
    [
        (_ABSENT, ""),
        (_ABSENT, []),
        (None, ""),
        ([], ""),
        ("", _ABSENT),
        (_TWO, "dc2.example.com\ndc3.example.com"),
        (_TWO, "dc2.example.com, dc3.example.com\n"),
        (_TWO, " dc2.example.com \n\ndc3.example.com"),
        ("dc2.example.com,dc3.example.com", _TWO),
    ],
)
async def test_the_same_servers_written_differently_save(
    client: AsyncClient, db_session: AsyncSession, kind: str, stored: Any, sent: Any
) -> None:
    status, body, intact = await _put(client, db_session, kind, stored, sent)
    assert status == 200, body
    assert intact


@pytest.mark.parametrize("kind", _TYPES)
@pytest.mark.parametrize(
    ("stored", "sent"),
    [
        (_ABSENT, "evil.example.com"),
        (_TWO, "dc2.example.com\nevil.example.com"),
        (_TWO, "dc2.example.com\ndc3.example.com\nevil.example.com"),
        (_TWO, "dc2.example.com"),
        (_TWO, ""),
        (_TWO, _ABSENT),
        (_TWO, "dc3.example.com\ndc2.example.com"),
        (_TWO, "dc2.example.com\ndc3.example.com\ndc3.example.com"),
        (_TWO, "DC2.example.com\ndc3.example.com"),
        (_TWO, "dc2.example.com:1389\ndc3.example.com"),
        (_TWO, "dc2.example.com dc3.example.com"),
        # One entry holding a comma is not the two entries of the text.
        (["dc2.example.com,dc3.example.com"], "dc2.example.com,dc3.example.com"),
        # Malformed values only match themselves.
        (_ABSENT, {}),
        (_ABSENT, 0),
        (_ABSENT, False),
        (_ABSENT, [None]),
        ([1], "1"),
        ({"a": "dc2.example.com"}, ""),
    ],
)
async def test_a_changed_backup_list_still_asks_for_the_secret(
    client: AsyncClient, db_session: AsyncSession, kind: str, stored: Any, sent: Any
) -> None:
    status, body, intact = await _put(client, db_session, kind, stored, sent)
    assert status == 422, body
    assert _TYPES[kind][1] in body
    assert intact


@pytest.mark.parametrize("kind", _TYPES)
async def test_a_changed_primary_host_still_asks_for_the_secret(
    client: AsyncClient, db_session: AsyncSession, kind: str
) -> None:
    primary, _, secrets = _TYPES[kind]
    h = await _admin(db_session)
    r = await client.post(
        "/api/v1/auth-providers",
        headers=h,
        json={
            "name": f"p-{uuid.uuid4().hex}",
            "type": kind,
            "config": {primary: "dc1.example.com"},
            "secrets": secrets,
        },
    )
    pid = r.json()["id"]
    url = f"/api/v1/auth-providers/{pid}"
    for moved in ("evil.example.com", "", "DC1.example.com"):
        r = await client.put(url, headers=h, json={"config": {primary: moved}})
        assert r.status_code == 422, (moved, r.text)
    # Sign-in strips the host, so surrounding space is the same server.
    r = await client.put(url, headers=h, json={"config": {primary: " dc1.example.com "}})
    assert r.status_code == 200, r.text
