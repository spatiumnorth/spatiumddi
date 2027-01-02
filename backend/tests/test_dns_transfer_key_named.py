"""The agent bundle says which key the control plane signs zone transfers with,
so the agent can grant that one and otherwise only what allow-transfer names."""

from __future__ import annotations

import base64
import uuid
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.models.dns import (
    DNSAcl,
    DNSAclEntry,
    DNSServer,
    DNSServerGroup,
    DNSServerOptions,
    DNSTSIGKey,
    DNSZone,
)
from app.services.dns.agent_config import build_config_bundle
from app.services.dns.tsig import resolve_group_transfer_key, set_group_tsig_secret

pytestmark = pytest.mark.asyncio


def _b64(text: str) -> str:
    return base64.b64encode(text.encode().ljust(32, b".")).decode()


async def _server(
    db: AsyncSession, driver: str = "bind9", *, legacy: bool = True, host: str = "192.0.2.10"
) -> tuple[DNSServerGroup, DNSServer]:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:8]}")
    if legacy:
        group.tsig_key_name = f"spatium-{uuid.uuid4().hex[:6]}"
        group.tsig_key_algorithm = "hmac-sha256"
        set_group_tsig_secret(group, _b64(group.tsig_key_name))
    db.add(group)
    await db.flush()
    server = DNSServer(
        group_id=group.id,
        name=f"s-{uuid.uuid4().hex[:6]}",
        driver=driver,
        host=host,
        port=53,
        is_primary=True,
        agent_id=uuid.uuid4(),
    )
    db.add(server)
    await db.flush()
    return group, server


def _key(group: DNSServerGroup, name: str, secret: str = "shared") -> DNSTSIGKey:
    return DNSTSIGKey(
        group_id=group.id,
        name=name,
        algorithm="hmac-sha256",
        secret_encrypted=encrypt_str(_b64(secret)),
    )


@pytest.mark.parametrize("driver", ["bind9", "technitium"])
async def test_the_bundle_names_the_signing_key_and_follows_it(
    db_session: AsyncSession, driver: str
) -> None:
    group, server = await _server(db_session, driver)
    db_session.add(_key(group, "writer"))
    await db_session.commit()
    first = await build_config_bundle(db_session, server)
    assert first["transfer_key_name"] == group.tsig_key_name

    set_group_tsig_secret(group, _b64("rotated"))
    await db_session.commit()
    rotated = await build_config_bundle(db_session, server)
    assert rotated["etag"] != first["etag"]

    # No group key: the first operator key by name, as the resolver picks.
    group.tsig_key_name = None
    await db_session.commit()
    plain = await build_config_bundle(db_session, server)
    assert plain["transfer_key_name"] == "writer"
    db_session.add(_key(group, "earlier"))
    await db_session.commit()
    moved = await build_config_bundle(db_session, server)
    resolved = await resolve_group_transfer_key(db_session, group.id)
    assert resolved is not None
    assert moved["transfer_key_name"] == resolved.name == "earlier"
    assert moved["etag"] != plain["etag"]
    assert moved["structural_etag"] != plain["structural_etag"]


async def test_a_group_without_a_key_says_none(db_session: AsyncSession) -> None:
    _group, server = await _server(db_session, legacy=False)
    await db_session.commit()
    bundle = await build_config_bundle(db_session, server)
    assert bundle["transfer_key_name"] is None


async def test_a_powerdns_bundle_has_no_field(db_session: AsyncSession) -> None:
    _group, server = await _server(db_session, "powerdns")
    await db_session.commit()
    assert "transfer_key_name" not in await build_config_bundle(db_session, server)


@pytest.mark.parametrize("where", ["options", "zone", "acl"])
async def test_a_secondary_prefers_a_shared_key_the_master_names(
    db_session: AsyncSession, where: str
) -> None:
    """Of two keys both groups hold, only a named one may transfer."""
    primary_group, _ = await _server(db_session, "bind9", host="192.0.2.10")
    sec_group, sec_server = await _server(db_session, "technitium", host="192.0.2.20")
    for group in (primary_group, sec_group):
        db_session.add_all([_key(group, "aaa-writer"), _key(group, "xfer")])
    grant: list[str] = ["key xfer"]
    if where == "acl":
        db_session.add(
            DNSAcl(
                group_id=primary_group.id,
                name="secondaries",
                entries=[DNSAclEntry(value="key xfer", negate=False, order=0)],
            )
        )
        grant = ["secondaries"]
    options: dict[str, Any] = {"allow_transfer": ["none"] if where == "zone" else grant}
    db_session.add(DNSServerOptions(group_id=primary_group.id, **options))
    db_session.add(
        DNSZone(
            group_id=primary_group.id,
            name="s.test.",
            zone_type="primary",
            kind="forward",
            allow_transfer=grant if where == "zone" else None,
        )
    )
    db_session.add(
        DNSZone(
            group_id=sec_group.id,
            name="s.test.",
            zone_type="secondary",
            kind="forward",
            masters=["192.0.2.10"],
        )
    )
    await db_session.commit()

    bundle = await build_config_bundle(db_session, sec_server)
    assert bundle["zones"][0]["masters_tsig_key"] == "xfer"
