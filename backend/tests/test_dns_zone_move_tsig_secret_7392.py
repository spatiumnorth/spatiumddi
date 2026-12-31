"""#7392 — a TSIG key of the same name is the same key only with the same secret.

Move zone matched keys by name alone: a key made in the target with another
secret removed every warning, and each client was refused after the move. The
move now says so (names only) and can copy the keys the target lacks.
"""

from __future__ import annotations

import base64
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import decrypt_str, encrypt_str
from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dns import (
    DNSAcl,
    DNSAclEntry,
    DNSServerGroup,
    DNSTSIGKey,
    DNSZone,
    DNSZoneUpdateAcl,
)

MINE = base64.b64encode(b"a" * 32).decode()
OTHER = base64.b64encode(b"b" * 32).decode()
NAME = "upd.example.com."


async def _headers(db: AsyncSession) -> dict[str, str]:
    u = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="x",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    u.groups = []
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


def _key(group: DNSServerGroup, secret: str, algorithm: str = "hmac-sha256") -> DNSTSIGKey:
    return DNSTSIGKey(
        group_id=group.id,
        name=NAME,
        algorithm=algorithm,
        secret_encrypted=encrypt_str(secret),
    )


async def _estate(
    db: AsyncSession, target_key: tuple[str, str] | None = None
) -> tuple[DNSZone, DNSServerGroup]:
    """A zone with the key in its transfer list and in an update grant."""
    source = DNSServerGroup(name=f"s-{uuid.uuid4().hex[:6]}")
    target = DNSServerGroup(name=f"t-{uuid.uuid4().hex[:6]}")
    db.add_all([source, target])
    await db.flush()
    key = _key(source, MINE)
    zone = DNSZone(
        group_id=source.id,
        name=f"z{uuid.uuid4().hex[:6]}.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="a.example.",
        allow_transfer=[f"key {NAME}"],
    )
    db.add_all([key, zone])
    if target_key:
        db.add(_key(target, *target_key))
    await db.flush()
    db.add(DNSZoneUpdateAcl(zone_id=zone.id, match_kind="tsig_key", tsig_key_id=key.id, seq=0))
    await db.commit()
    return zone, target


def _url(zone: DNSZone, step: str) -> str:
    return f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/move/{step}"


async def _target_keys(db: AsyncSession, target: DNSServerGroup) -> list[DNSTSIGKey]:
    rows = await db.execute(select(DNSTSIGKey).where(DNSTSIGKey.group_id == target.id))
    return list(rows.scalars().all())


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "target_key", [(OTHER, "hmac-sha256"), (MINE, "hmac-sha512")], ids=["secret", "algorithm"]
)
async def test_a_different_key_of_the_same_name_needs_an_acknowledgement(
    client: AsyncClient, db_session: AsyncSession, target_key: tuple[str, str]
) -> None:
    zone, target = await _estate(db_session, target_key)
    headers = await _headers(db_session)
    await db_session.commit()
    body = {"target_group_id": str(target.id)}

    r = await client.post(_url(zone, "preview"), json=body, headers=headers)
    assert r.status_code == 200, r.text
    plan = r.json()
    assert plan["keys_differ"] == ["upd.example.com"]
    assert "tsig_key_differs" in plan["required_acknowledgements"]
    assert any("BADSIG" in w for w in plan["warnings"])
    assert MINE not in r.text and OTHER not in r.text

    commit = {**body, "confirmation_zone_name": zone.name, "acknowledgements": []}
    r = await client.post(_url(zone, "commit"), json=commit, headers=headers)
    assert r.status_code == 422, r.text
    assert "tsig_key_differs" in r.text

    # Copying never overwrites the target's key.
    commit |= {"acknowledgements": ["tsig_key_differs"], "copy_tsig_keys": True}
    r = await client.post(_url(zone, "commit"), json=commit, headers=headers)
    assert r.status_code == 200, r.text
    (kept,) = await _target_keys(db_session, target)
    assert (decrypt_str(kept.secret_encrypted), kept.algorithm) == target_key


@pytest.mark.asyncio
async def test_the_same_secret_and_algorithm_move_without_a_word(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    zone, target = await _estate(db_session, (MINE, "hmac-sha256"))
    headers = await _headers(db_session)
    await db_session.commit()
    r = await client.post(
        _url(zone, "preview"), json={"target_group_id": str(target.id)}, headers=headers
    )
    plan = r.json()
    assert plan["keys_differ"] == [] and plan["keys_copyable"] == []
    assert plan["required_acknowledgements"] == []


@pytest.mark.asyncio
async def test_a_missing_key_can_travel_with_the_zone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    zone, target = await _estate(db_session)
    headers = await _headers(db_session)
    await db_session.commit()
    body = {"target_group_id": str(target.id)}

    plan = (await client.post(_url(zone, "preview"), json=body, headers=headers)).json()
    assert plan["keys_copyable"] == ["upd.example.com"]
    assert plan["keys_to_copy"] == []
    assert plan["acl_keys_lost"] == [NAME]

    body["copy_tsig_keys"] = True
    plan = (await client.post(_url(zone, "preview"), json=body, headers=headers)).json()
    assert plan["keys_to_copy"] == ["upd.example.com"]
    assert plan["acl_keys_lost"] == [] and plan["key_names_lost"] == []
    assert plan["required_acknowledgements"] == []
    assert await _target_keys(db_session, target) == []  # the preview writes nothing

    commit = {**body, "confirmation_zone_name": zone.name, "acknowledgements": []}
    r = await client.post(_url(zone, "commit"), json=commit, headers=headers)
    assert r.status_code == 200, r.text
    assert MINE not in r.text

    (copy,) = await _target_keys(db_session, target)
    assert (copy.name, decrypt_str(copy.secret_encrypted)) == (NAME, MINE)
    grant = await db_session.scalar(
        select(DNSZoneUpdateAcl.tsig_key_id).where(DNSZoneUpdateAcl.zone_id == zone.id)
    )
    assert grant == copy.id
    rows = (await db_session.execute(select(AuditLog))).scalars().all()
    assert [a.resource_id for a in rows if a.resource_type == "dns_tsig_key"] == [str(copy.id)]
    assert all(MINE not in f"{a.old_value}{a.new_value}" for a in rows)


@pytest.mark.asyncio
@pytest.mark.parametrize("target_secret", [OTHER, MINE, None], ids=["other", "same", "missing"])
async def test_a_key_behind_a_named_acl_is_compared(
    client: AsyncClient, db_session: AsyncSession, target_secret: str | None
) -> None:
    source = DNSServerGroup(name=f"s-{uuid.uuid4().hex[:6]}")
    target = DNSServerGroup(name=f"t-{uuid.uuid4().hex[:6]}")
    db_session.add_all([source, target])
    await db_session.flush()
    for group in (source, target):
        # ``partners`` holds the key through a second ACL, which names it back.
        for name, values in (("partners", ["inner"]), ("inner", [f"key {NAME}", "partners"])):
            acl = DNSAcl(group_id=group.id, name=name)
            acl.entries = [DNSAclEntry(value=v, order=i) for i, v in enumerate(values)]
            db_session.add(acl)
    db_session.add(_key(source, MINE))
    if target_secret:
        db_session.add(_key(target, target_secret))
    zone = DNSZone(
        group_id=source.id,
        name=f"z{uuid.uuid4().hex[:6]}.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="a.example.",
        allow_transfer=["partners"],
    )
    db_session.add(zone)
    headers = await _headers(db_session)
    await db_session.commit()

    r = await client.post(
        _url(zone, "preview"), json={"target_group_id": str(target.id)}, headers=headers
    )
    assert r.status_code == 200, r.text
    plan = r.json()
    assert plan["keys_differ"] == (["upd.example.com"] if target_secret == OTHER else [])
    # The target's own ACL decides which keys it takes, so no copy is offered.
    assert plan["keys_copyable"] == []


@pytest.mark.asyncio
async def test_the_refusal_says_what_to_do_with_the_groups_own_key(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    zone, target = await _estate(db_session)
    own = _key(await db_session.get(DNSServerGroup, zone.group_id), OTHER)
    own.name = "spatium-own."
    db_session.add(own)
    zone.allow_transfer = ["key spatium-own."]
    headers = await _headers(db_session)
    await db_session.commit()
    r = await client.post(
        _url(zone, "commit"),
        json={
            "target_group_id": str(target.id),
            "confirmation_zone_name": zone.name,
            "acknowledgements": [],
        },
        headers=headers,
    )
    assert r.status_code == 422, r.text
    assert "take it out of the zone's lists first" in r.json()["detail"]
