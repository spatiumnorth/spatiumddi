"""Tests for the firewall block-list feed rendering + token auth (#606)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.models.block_sync import NetworkBlock
from app.models.firewall_feed import FirewallFeed
from app.services.firewall_feeds.service import (
    generate_feed_token,
    render_blocklist,
    render_f5_afm,
    render_f5_datagroup,
    verify_feed_token,
)


def test_generate_feed_token_unique() -> None:
    a = generate_feed_token()
    b = generate_feed_token()
    assert a and b and a != b
    assert len(a) >= 20


def test_verify_feed_token() -> None:
    feed = FirewallFeed(name="f", kind="ip", token_encrypted=encrypt_str("s3cret"))
    assert verify_feed_token(feed, "s3cret") is True
    assert verify_feed_token(feed, "wrong") is False
    assert verify_feed_token(feed, "") is False
    assert verify_feed_token(feed, None) is False
    # A feed with no token never authorises.
    assert verify_feed_token(FirewallFeed(name="g", kind="ip", token_encrypted=b""), "x") is False


@pytest.mark.asyncio
async def test_render_blocklist_only_active_ip_blocks(db_session: AsyncSession) -> None:
    feed = FirewallFeed(name="feed", kind="ip", token_encrypted=encrypt_str("t"))
    db_session.add(feed)
    now = datetime.now(UTC)
    db_session.add_all(
        [
            NetworkBlock(kind="ip", value="10.0.0.9", enabled=True),
            NetworkBlock(kind="ip", value="10.0.0.8", enabled=True),
            NetworkBlock(kind="ip", value="10.0.0.7", enabled=False),  # disabled → excluded
            NetworkBlock(
                kind="ip",
                value="10.0.0.6",
                enabled=True,
                expires_at=now - timedelta(hours=1),  # expired → excluded
            ),
            NetworkBlock(kind="mac", value="aa:bb:cc:dd:ee:ff", enabled=True),  # wrong kind
        ]
    )
    await db_session.commit()

    body = await render_blocklist(db_session, feed)
    lines = body.splitlines()
    assert lines == ["10.0.0.8", "10.0.0.9"]  # sorted, active-ip only
    assert body.endswith("\n")


@pytest.mark.asyncio
async def test_render_blocklist_empty(db_session: AsyncSession) -> None:
    feed = FirewallFeed(name="empty", kind="ip", token_encrypted=encrypt_str("t"))
    db_session.add(feed)
    await db_session.commit()
    assert await render_blocklist(db_session, feed) == ""


# ── F5 BIG-IP formats (#5154) ────────────────────────────────────────

_MIXED = {"10.0.0.9", "10.0.0.0/8", "2001:db8::/32", "2001:db8::5", "10.0.0.9/32", "172.16.1.7"}


def test_render_f5_afm_literal() -> None:
    assert render_f5_afm(_MIXED) == (
        "10.0.0.0,8,bl,\n"
        "10.0.0.9,32,bl,\n"
        "172.16.1.7,32,bl,\n"
        "2001:db8::,32,bl,\n"
        "2001:db8::5,128,bl,\n"
    )


def test_render_f5_afm_category_and_normalisation() -> None:
    # A host-bit CIDR is normalised; junk is dropped rather than poisoning the file.
    assert render_f5_afm({"10.1.2.3/24", "not-an-ip"}, "spam_sources") == (
        "10.1.2.0,24,bl,spam_sources\n"
    )


def test_render_f5_datagroup_literal() -> None:
    assert render_f5_datagroup(_MIXED) == (
        "network 10.0.0.0/8,\n"
        "host 10.0.0.9,\n"
        "host 172.16.1.7,\n"
        "network 2001:db8::/32,\n"
        "host 2001:db8::5,\n"
    )


def test_render_f5_empty() -> None:
    assert render_f5_afm(set()) == ""
    assert render_f5_datagroup(set()) == ""


async def _poll_feed(db: AsyncSession, enabled: bool = True) -> FirewallFeed:
    feed = FirewallFeed(name="f5", kind="ip", enabled=enabled, token_encrypted=encrypt_str("tok"))
    db.add(feed)
    db.add_all(
        [
            NetworkBlock(kind="ip", value="10.0.0.0/8", enabled=True),
            NetworkBlock(kind="ip", value="192.0.2.7", enabled=True),
            NetworkBlock(kind="ip", value="192.0.2.8", enabled=False),
        ]
    )
    await db.commit()
    await db.refresh(feed)
    return feed


@pytest.mark.asyncio
async def test_poll_formats_endpoint(client: AsyncClient, db_session: AsyncSession) -> None:
    f = await _poll_feed(db_session)
    url = f"/api/v1/firewall-feeds/feeds/{f.id}/blocklist.txt"

    r = await client.get(url, params={"token": "tok"})
    assert r.status_code == 200
    assert r.text == "10.0.0.0/8\n192.0.2.7\n"
    assert r.headers["content-type"].startswith("text/plain")

    r = await client.get(url, params={"token": "tok", "format": "f5-afm", "category": "mine-1"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert r.text == "10.0.0.0,8,bl,mine-1\n192.0.2.7,32,bl,mine-1\n"

    r = await client.get(
        url, headers={"Authorization": "Bearer tok"}, params={"format": "f5-datagroup"}
    )
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    assert r.text == "network 10.0.0.0/8,\nhost 192.0.2.7,\n"


@pytest.mark.asyncio
async def test_poll_formats_auth_and_validation(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    f = await _poll_feed(db_session)
    url = f"/api/v1/firewall-feeds/feeds/{f.id}/blocklist.txt"
    assert (await client.get(url, params={"format": "f5-afm"})).status_code == 401
    assert (await client.get(url, params={"token": "bad", "format": "f5-afm"})).status_code == 401
    assert (await client.get(url, params={"token": "tok", "format": "nope"})).status_code == 422
    bad = await client.get(url, params={"token": "tok", "format": "f5-afm", "category": "a,b\nc"})
    assert bad.status_code == 422
    # A trailing newline must not slip past the pattern's `$` (line injection).
    nl = await client.get(url, params={"token": "tok", "format": "f5-afm", "category": "abc\n"})
    assert nl.status_code == 422


@pytest.mark.asyncio
async def test_poll_formats_disabled_feed_404(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    f = await _poll_feed(db_session, enabled=False)
    url = f"/api/v1/firewall-feeds/feeds/{f.id}/blocklist.txt"
    r = await client.get(url, params={"token": "tok", "format": "f5-datagroup"})
    assert r.status_code == 404


@pytest.mark.asyncio
async def test_poll_formats_empty_feed(client: AsyncClient, db_session: AsyncSession) -> None:
    feed = FirewallFeed(name="e", kind="ip", token_encrypted=encrypt_str("tok"))
    db_session.add(feed)
    await db_session.commit()
    await db_session.refresh(feed)
    for fmt in ("txt", "f5-afm", "f5-datagroup"):
        r = await client.get(
            f"/api/v1/firewall-feeds/feeds/{feed.id}/blocklist.txt",
            params={"token": "tok", "format": fmt},
        )
        assert r.status_code == 200 and r.text == ""
