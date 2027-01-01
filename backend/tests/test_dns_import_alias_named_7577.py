"""#7577 — a hosted provider's record set that cannot be imported is named, in
the preview and in the result, and Overwrite leaves what is there alone."""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_dict
from app.core.security import hash_password
from app.drivers.dns import get_driver
from app.models.auth import User
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSZone
from app.services.dns_import import cloud as cloud_import

_AZ = "Microsoft.Network/dnszones/"


def _rs(name: str, rtype: str, *, a: str | None = None, alias: bool = False) -> Any:
    return SimpleNamespace(
        name=name,
        type=_AZ + rtype,
        ttl=300,
        a_records=[SimpleNamespace(ipv4_address=a)] if a else None,
        cname_record=None,
        # Azure sends an empty target on ordinary sets.
        target_resource=SimpleNamespace(id="/subscriptions/x/ip" if alias else None),
    )


_RECORD_SETS = [
    _rs("plain", "A", a="192.0.2.1"),
    _rs("@", "A", alias=True),
    _rs("www", "A", alias=True),
    _rs("shop", "CNAME", alias=True),
    _rs("@", "SOA"),
]


def _azure(monkeypatch: pytest.MonkeyPatch) -> None:
    driver = get_driver("azure_dns")
    client = SimpleNamespace(
        record_sets=SimpleNamespace(list_by_dns_zone=lambda rg, zone: list(_RECORD_SETS)),
        zones=SimpleNamespace(
            list_by_resource_group=lambda rg: [
                SimpleNamespace(name="example.com", number_of_record_sets=5)
            ]
        ),
    )
    monkeypatch.setattr(driver, "_client", lambda creds: client)

    async def _signed(server: Any, zone: Any) -> bool:
        return False

    monkeypatch.setattr(driver, "zone_signed", _signed)
    monkeypatch.setattr(cloud_import, "get_driver", lambda _name: driver)


async def _setup(db: AsyncSession) -> tuple[DNSServerGroup, DNSServer, User]:
    group = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:8]}", description="")
    db.add(group)
    await db.flush()
    server = DNSServer(
        group_id=group.id,
        name="az",
        driver="azure_dns",
        host="azure",
        port=443,
        credentials_encrypted=encrypt_dict(
            {
                "tenant_id": "t",
                "client_id": "c",
                "client_secret": "s",
                "subscription_id": "sub",
                "resource_group": "rg",
            }
        ),
    )
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="u",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add_all([server, user])
    await db.commit()
    return group, server, user


def _named(warnings: list[str]) -> str:
    return next(w for w in warnings if "not imported:" in w)


@pytest.mark.asyncio
async def test_azure_aliases_are_named_in_preview_and_result(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _azure(monkeypatch)
    group, server, user = await _setup(db_session)

    preview = await cloud_import.preview_cloud_import(
        db_session, server_id=server.id, target_group_id=group.id
    )
    result = await cloud_import.commit_cloud_import(
        db_session,
        preview=preview,
        target_group_id=group.id,
        target_view_id=None,
        conflict_actions={},
        current_user=user,
    )

    for warnings in (preview.warnings, result.warnings):
        note = _named(warnings)
        assert "3 record sets" in note
        for name in ("example.com A", "www.example.com A", "shop.example.com CNAME"):
            assert name in note
    assert [r.name for r in preview.zones[0].records] == ["plain"]


@pytest.mark.asyncio
async def test_overwrite_keeps_what_was_made_at_an_alias_name(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _azure(monkeypatch)
    group, server, user = await _setup(db_session)
    zone = DNSZone(group_id=group.id, name="example.com.", zone_type="primary", kind="forward")
    db_session.add(zone)
    await db_session.flush()
    for name, value in (("www", "192.0.2.80"), ("stale", "192.0.2.81")):
        db_session.add(
            DNSRecord(
                zone_id=zone.id,
                name=name,
                fqdn=f"{name}.example.com.",
                record_type="A",
                value=value,
            )
        )
    await db_session.commit()

    preview = await cloud_import.preview_cloud_import(
        db_session, server_id=server.id, target_group_id=group.id
    )
    await cloud_import.commit_cloud_import(
        db_session,
        preview=preview,
        target_group_id=group.id,
        target_view_id=None,
        conflict_actions={"example.com.": ("overwrite", None)},
        current_user=user,
    )

    names = (
        (await db_session.execute(select(DNSRecord.name).where(DNSRecord.zone_id == zone.id)))
        .scalars()
        .all()
    )
    assert "www" in names
    assert "stale" not in names


@pytest.mark.asyncio
async def test_route53_address_alias_is_left_out_and_cname_alias_kept(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    driver = get_driver("route53")

    def _alias(name: str, rtype: str) -> dict[str, Any]:
        return {"Name": name, "Type": rtype, "AliasTarget": {"DNSName": "lb.example.net."}}

    async def _rrsets(creds: Any, zone_name: str) -> list[dict[str, Any]]:
        return [
            _alias("example.com.", "A"),
            _alias("www.example.com.", "AAAA"),
            _alias("shop.example.com.", "CNAME"),
        ]

    monkeypatch.setattr(driver, "_load_credentials", lambda server: {})
    monkeypatch.setattr(driver, "_zone_rrsets", _rrsets)

    records, left_out = await driver.pull_zone_for_import(None, "example.com.")

    assert left_out == [("@", "A"), ("www", "AAAA")]
    assert [(r.name, r.record_type) for r in records] == [("shop", "CNAME")]


@pytest.mark.asyncio
async def test_hetzner_secondary_zones_are_named(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    driver = get_driver("hetzner")

    async def _paged(*args: Any, **kwargs: Any) -> list[dict[str, Any]]:
        return [{"id": 1, "name": "copied.example", "mode": "secondary"}]

    monkeypatch.setattr(driver, "_paged", _paged)
    monkeypatch.setattr(cloud_import, "get_driver", lambda _name: driver)
    group, server, _ = await _setup(db_session)
    server.driver = "hetzner"
    server.credentials_encrypted = encrypt_dict({"api_token": "t"})
    await db_session.commit()

    preview = await cloud_import.preview_cloud_import(
        db_session, server_id=server.id, target_group_id=group.id
    )

    note = next(w for w in preview.warnings if "secondary zones" in w)
    assert "copied.example." in note
    assert not any("No hosted zones" in w for w in preview.warnings)
