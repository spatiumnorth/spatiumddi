"""#7604 — the target's ACL of the same name may not let the zone's key in.

Move zone compared the keys behind the source's ACL with the target's keys,
never with the keys behind the target's ACL of that name.
"""

from __future__ import annotations

import base64
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import DNSAcl, DNSAclEntry, DNSServerGroup, DNSTSIGKey, DNSZone

KEY = "partner.example."
SECRET = base64.b64encode(b"a" * 32).decode()
Entry = tuple[str, bool]


async def _move_preview(
    client: AsyncClient,
    db: AsyncSession,
    source_acls: dict[str, list[Entry]],
    target_acls: dict[str, list[Entry]],
    transfer: list[str] | None = None,
) -> tuple[DNSZone, DNSServerGroup, dict[str, str], dict]:
    source = DNSServerGroup(name=f"s-{uuid.uuid4().hex[:6]}")
    target = DNSServerGroup(name=f"t-{uuid.uuid4().hex[:6]}")
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="x",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    user.groups = []
    db.add_all([source, target, user])
    await db.flush()
    zone = DNSZone(
        group_id=source.id,
        name=f"z{uuid.uuid4().hex[:6]}.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="a.example.",
        allow_transfer=transfer or ["partners"],
    )
    db.add(zone)
    for group, acls in ((source, source_acls), (target, target_acls)):
        # The same key in both groups: only the ACLs differ.
        db.add(
            DNSTSIGKey(
                group_id=group.id,
                name=KEY,
                algorithm="hmac-sha256",
                secret_encrypted=encrypt_str(SECRET),
            )
        )
        for name, entries in acls.items():
            db.add(
                DNSAcl(
                    group_id=group.id,
                    name=name,
                    entries=[
                        DNSAclEntry(value=value, negate=negate, order=i)
                        for i, (value, negate) in enumerate(entries)
                    ],
                )
            )
    await db.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    r = await client.post(
        f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/move/preview",
        json={"target_group_id": str(target.id)},
        headers=headers,
    )
    assert r.status_code == 200, r.text
    return zone, target, headers, r.json()


KEYED: list[Entry] = [(f"key {KEY}", False)]
ADDRESS: list[Entry] = [("192.0.2.10", False)]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("source_acls", "target_acls"),
    [
        ({"partners": KEYED}, {"partners": ADDRESS}),
        # Through an ACL inside an ACL, on either side.
        ({"partners": [("inner", False)], "inner": KEYED}, {"partners": ADDRESS}),
        ({"partners": KEYED}, {"partners": [("inner", False)], "inner": ADDRESS}),
        # The target names the key, to keep it out.
        ({"partners": KEYED}, {"partners": [(f"key {KEY}", True), *ADDRESS]}),
        # Refused by name ahead of ``any``, named or let in by ``any`` here.
        ({"partners": KEYED}, {"partners": [(f"key {KEY}", True), ("any", False)]}),
        ({"partners": [("any", False)]}, {"partners": [(f"key {KEY}", True), ("any", False)]}),
        (
            {"partners": KEYED},
            {"partners": [("inner", False)], "inner": [(f"key {KEY}", True), ("any", False)]},
        ),
    ],
    ids=[
        "plain",
        "nested-source",
        "nested-target",
        "negated-target",
        "denied-before-any",
        "any-here",
        "nested-denied-before-any",
    ],
)
async def test_a_key_the_target_acl_does_not_let_in_is_named(
    client: AsyncClient,
    db_session: AsyncSession,
    source_acls: dict[str, list[Entry]],
    target_acls: dict[str, list[Entry]],
) -> None:
    zone, target, headers, plan = await _move_preview(client, db_session, source_acls, target_acls)
    assert plan["acl_list_keys_lost"] == ["partner.example"]
    assert "lost_update_grants" in plan["required_acknowledgements"]
    assert any("partner.example" in w and "refused" in w for w in plan["warnings"])
    assert SECRET not in str(plan)

    commit = {"target_group_id": str(target.id), "confirmation_zone_name": zone.name}
    url = f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/move/commit"
    r = await client.post(url, json={**commit, "acknowledgements": []}, headers=headers)
    assert r.status_code == 422, r.text
    assert "lost_update_grants" in r.text
    r = await client.post(
        url, json={**commit, "acknowledgements": ["lost_update_grants"]}, headers=headers
    )
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("source_acls", "target_acls", "transfer"),
    [
        ({"partners": KEYED}, {"partners": KEYED}, None),
        ({"partners": KEYED}, {"partners": [("inner", False)], "inner": KEYED}, None),
        ({"partners": KEYED}, {"partners": [("any", False)]}, None),
        # First match wins: granted before the deny, or ``any`` before it.
        ({"partners": KEYED}, {"partners": [*KEYED, (f"key {KEY}", True), ("any", False)]}, None),
        ({"partners": KEYED}, {"partners": [("any", False), (f"key {KEY}", True)]}, None),
        # Refused on both sides: nothing changes.
        (
            {"partners": [(f"key {KEY}", True), ("any", False)]},
            {"partners": [(f"key {KEY}", True), ("any", False)]},
            None,
        ),
        # Negated entries grant nothing here, so nothing is lost.
        ({"partners": [(f"key {KEY}", True), *ADDRESS]}, {"partners": ADDRESS}, None),
        ({"partners": KEYED}, {"partners": ADDRESS}, ["!partners", "192.0.2.1"]),
        # The same list names the key itself.
        ({"partners": KEYED}, {"partners": ADDRESS}, ["partners", f"key {KEY}"]),
    ],
    ids=[
        "same",
        "nested",
        "any",
        "granted-before-deny",
        "any-before-deny",
        "refused-both-sides",
        "negated-entry",
        "negated-acl",
        "also-direct",
    ],
)
async def test_nothing_is_said_when_no_key_is_lost(
    client: AsyncClient,
    db_session: AsyncSession,
    source_acls: dict[str, list[Entry]],
    target_acls: dict[str, list[Entry]],
    transfer: list[str] | None,
) -> None:
    *_, plan = await _move_preview(client, db_session, source_acls, target_acls, transfer)
    assert plan["acl_list_keys_lost"] == []
    assert plan["required_acknowledgements"] == []
