"""A blocklist that refuses the question has not listed the address (#7015)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import dns.resolver
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dnsbl import DNSBLList, DNSBLListing
from app.services.dnsbl import sweep


class _Answer(list):
    @property
    def rrset(self) -> Any:
        return self or None


class _Resolver:
    def __init__(self, code: str) -> None:
        self.code = code

    async def resolve(self, _name: str, rdtype: str, **_kw: Any) -> _Answer:
        if rdtype != "A":
            raise dns.resolver.NXDOMAIN()
        return _Answer([self.code])


_LIST = SimpleNamespace(zone_suffix="zen.spamhaus.org")


@pytest.mark.parametrize("code", ["127.255.255.252", "127.255.255.254", "127.255.255.255"])
async def test_a_refusal_is_an_error_not_a_listing(code: str) -> None:
    got = await sweep.check_one("203.0.113.5", _LIST, resolver=_Resolver(code))
    assert got.listed is False
    assert got.error is not None and code in got.error


async def test_a_real_code_still_lists() -> None:
    got = await sweep.check_one("203.0.113.5", _LIST, resolver=_Resolver("127.0.0.2"))
    assert got.listed is True and got.error is None


@pytest.mark.parametrize(
    ("stored", "still_listed"), [("127.0.0.2", True), ("127.255.255.254", False)]
)
async def test_a_refusal_keeps_a_real_listing_and_drops_a_false_one(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    stored: str,
    still_listed: bool,
) -> None:
    row = DNSBLList(name="zen", zone_suffix="zen.spamhaus.org", enabled=True, return_codes={})
    db_session.add(row)
    await db_session.flush()
    db_session.add(
        DNSBLListing(ip="203.0.113.5", list_id=row.id, listed=True, return_codes=[stored])
    )
    await db_session.commit()
    monkeypatch.setattr(sweep, "build_resolver", lambda _r=None: _Resolver("127.255.255.254"))

    got = await sweep.check_ip_now(db_session, "203.0.113.5")

    assert got["listed"] == 0
    listing = (await db_session.execute(select(DNSBLListing))).scalar_one()
    await db_session.refresh(listing)
    assert listing.listed is still_listed
    assert listing.check_error is not None
