"""A wrong token with a character outside ASCII is a wrong token, not a 500
(#6613, #6890)."""

from __future__ import annotations

import uuid

import pytest
from fastapi import HTTPException
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.appliance.slot_image_mirror import _verify_auth
from app.api.v1.appliance.upgrade_images import _verify_slot_image_download_token
from app.config import settings
from app.core.crypto import encrypt_str
from app.models.firewall_feed import FirewallFeed
from app.services.appliance.ca import generate_session_token, verify_session_token
from app.services.firewall_feeds.service import verify_feed_token

_WRONG = "0" * 63 + "\u00e9"


def test_the_upgrade_image_download_token_is_refused() -> None:
    assert _verify_slot_image_download_token(uuid.uuid4(), _WRONG) is False


def test_the_mirror_auth_header_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "slot_image_mirror_secret", "k")
    with pytest.raises(HTTPException) as refused:
        _verify_auth("upload", uuid.uuid4(), _WRONG)
    assert refused.value.status_code == 403


def test_the_feed_token_is_refused() -> None:
    feed = FirewallFeed(name="f", kind="ip", token_encrypted=encrypt_str("s3cret"))
    assert verify_feed_token(feed, _WRONG) is False


@pytest.mark.parametrize("submitted", [_WRONG, "x\ud800"])
def test_the_supervisor_session_token_is_refused(submitted: str) -> None:
    cleartext, stored = generate_session_token()
    assert verify_session_token(submitted, stored) is False
    assert verify_session_token(cleartext, stored) is True


@pytest.mark.asyncio
async def test_the_feed_poll_door_answers_401(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    feed = FirewallFeed(name="f", kind="ip", token_encrypted=encrypt_str("s3cret"))
    db_session.add(feed)
    await db_session.commit()
    url = f"/api/v1/firewall-feeds/feeds/{feed.id}/blocklist.txt"
    resp = await client.get(url, params={"token": _WRONG})
    assert resp.status_code == 401, resp.text
