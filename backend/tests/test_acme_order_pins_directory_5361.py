"""#5361: an ACME order runs at the CA it was placed under, not wherever its
account points when the worker takes it."""

from __future__ import annotations

from unittest.mock import patch

import httpx
import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.models.acme_client import (
    ACME_ORDER_INVALID,
    ACME_ORDER_PENDING,
    ACMEClientAccount,
    ACMEOrder,
)
from app.services.acme_client import orchestrator
from app.services.acme_client.directory import account_url_issued_by, same_directory

_TEST_CA = "https://test-ca.example.test/directory"
_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"


class _MustNotRun:
    def __init__(self, *a: object, **kw: object) -> None:
        raise AssertionError("the order reached a CA client")


class _Unreachable:
    def __init__(self, *a: object, **kw: object) -> None:
        raise httpx.ConnectError("down", request=httpx.Request("GET", _TEST_CA))


async def _seed(db: AsyncSession, *, order_dir: str | None, account_dir: str) -> ACMEOrder:
    account = ACMEClientAccount(
        directory_url=account_dir,
        email="ops@example.com",
        account_key_encrypted=encrypt_str("-stub-"),
    )
    db.add(account)
    await db.flush()
    order = ACMEOrder(
        account_id=account.id,
        domains=["www.example.com"],
        directory_url=order_dir,
        status=ACME_ORDER_PENDING,
    )
    db.add(order)
    await db.commit()
    return order


@pytest.mark.asyncio
async def test_order_fails_when_account_was_repointed(db_session: AsyncSession) -> None:
    order = await _seed(db_session, order_dir=_TEST_CA, account_dir=_STAGING)
    oid = order.id
    with patch.object(orchestrator, "ACMEClient", _MustNotRun):
        status = await orchestrator.run_order(db_session, oid)
    assert status == ACME_ORDER_INVALID
    db_session.expire_all()
    row = await db_session.get(ACMEOrder, oid)
    assert row is not None
    assert row.status == ACME_ORDER_INVALID
    assert _TEST_CA in (row.last_error or "") and _STAGING in (row.last_error or "")


@pytest.mark.asyncio
async def test_legacy_order_is_pinned_on_first_run(db_session: AsyncSession) -> None:
    order = await _seed(db_session, order_dir=None, account_dir=_TEST_CA)
    oid = order.id
    with patch.object(orchestrator, "ACMEClient", _Unreachable), pytest.raises(httpx.ConnectError):
        await orchestrator.run_order(db_session, oid)
    await db_session.rollback()
    row = await db_session.get(ACMEOrder, oid)
    assert row is not None and row.directory_url == _TEST_CA


def test_same_directory_ignores_spelling() -> None:
    assert same_directory("HTTPS://CA.example:443/dir/", "https://ca.example/dir")
    assert not same_directory(_TEST_CA, _STAGING)


class _RepointedMidRegistration:
    """Registers at the CA, and the account is re-pointed while it does."""

    db: AsyncSession
    account_id: object

    def __init__(self, *a: object, **kw: object) -> None:
        pass

    async def __aenter__(self) -> _RepointedMidRegistration:
        return self

    async def __aexit__(self, *a: object) -> None:
        return None

    async def ensure_account(self, email: str | None = None) -> str:
        await self.db.execute(
            update(ACMEClientAccount)
            .where(ACMEClientAccount.id == self.account_id)
            .values(directory_url=_STAGING, account_url=None)
            # The real PUT runs in another session: leave this run's stale
            # copy of the row alone.
            .execution_options(synchronize_session=False)
        )
        await self.db.commit()
        return "https://test-ca.example.test/acct/1"

    async def get_order(self, *a: object, **kw: object) -> dict:
        raise httpx.ConnectError("stop", request=httpx.Request("GET", _TEST_CA))

    async def new_order(self, *a: object, **kw: object) -> dict:
        raise httpx.ConnectError("stop", request=httpx.Request("GET", _TEST_CA))


@pytest.mark.asyncio
async def test_account_url_not_written_back_after_repoint_5612(db_session: AsyncSession) -> None:
    order = await _seed(db_session, order_dir=_TEST_CA, account_dir=_TEST_CA)
    aid = order.account_id
    _RepointedMidRegistration.db = db_session
    _RepointedMidRegistration.account_id = aid
    with patch.object(orchestrator, "ACMEClient", _RepointedMidRegistration):
        try:
            await orchestrator.run_order(db_session, order.id)
        except httpx.HTTPError:
            pass  # the stub stops the run after registration; only the account row matters
    await db_session.rollback()
    db_session.expire_all()
    row = await db_session.get(ACMEClientAccount, aid)
    assert row is not None
    assert row.directory_url == _STAGING
    assert row.account_url is None


class _RegistersOnly(_RepointedMidRegistration):
    """Registers at the CA; nothing re-points the account."""

    async def ensure_account(self, email: str | None = None) -> str:
        return "https://test-ca.example.test/acct/1"


@pytest.mark.asyncio
async def test_account_url_written_back_when_not_repointed_5612(db_session: AsyncSession) -> None:
    order = await _seed(db_session, order_dir=_TEST_CA, account_dir=_TEST_CA)
    aid = order.account_id
    with patch.object(orchestrator, "ACMEClient", _RegistersOnly):
        try:
            await orchestrator.run_order(db_session, order.id)
        except httpx.HTTPError:
            pass  # the stub stops the run after registration
    await db_session.rollback()
    db_session.expire_all()
    row = await db_session.get(ACMEClientAccount, aid)
    assert row is not None and row.account_url == "https://test-ca.example.test/acct/1"


class _AccountUnknown(_RegistersOnly):
    async def new_order(self, *a: object, **kw: object) -> dict:
        raise orchestrator.ACMEProtocolError(
            "unknown account",
            problem={"type": "urn:ietf:params:acme:error:accountDoesNotExist"},
        )


@pytest.mark.asyncio
async def test_account_url_cleared_when_ca_does_not_know_it_5612(db_session: AsyncSession) -> None:
    order = await _seed(db_session, order_dir=_TEST_CA, account_dir=_TEST_CA)
    aid, oid = order.account_id, order.id
    await db_session.execute(
        update(ACMEClientAccount)
        .where(ACMEClientAccount.id == aid)
        .values(account_url="https://test-ca.example.test/acct/9")
    )
    await db_session.commit()
    with patch.object(orchestrator, "ACMEClient", _AccountUnknown):
        status = await orchestrator.run_order(db_session, oid)
    assert status == ACME_ORDER_INVALID
    db_session.expire_all()
    row = await db_session.get(ACMEClientAccount, aid)
    assert row is not None and row.account_url is None


class _RecordsKid(_RegistersOnly):
    """Records the account URL the client was constructed with."""

    seen: list[str | None] = []

    def __init__(self, *a: object, account_url: str | None = None, **kw: object) -> None:
        _RecordsKid.seen.append(account_url)

    async def new_order(self, *a: object, **kw: object) -> dict:
        raise httpx.ConnectError("stop", request=httpx.Request("GET", _TEST_CA))


async def _run_with_stored_url(db: AsyncSession, url: str) -> ACMEClientAccount:
    order = await _seed(db, order_dir=_TEST_CA, account_dir=_TEST_CA)
    aid = order.account_id
    await db.execute(
        update(ACMEClientAccount).where(ACMEClientAccount.id == aid).values(account_url=url)
    )
    await db.commit()
    _RecordsKid.seen = []
    with patch.object(orchestrator, "ACMEClient", _RecordsKid):
        try:
            await orchestrator.run_order(db, order.id)
        except httpx.HTTPError:
            pass  # the stub stops the run after registration
    await db.rollback()
    db.expire_all()
    row = await db.get(ACMEClientAccount, aid)
    assert row is not None
    return row


@pytest.mark.asyncio
async def test_foreign_account_url_is_not_sent_5612(db_session: AsyncSession) -> None:
    """Another CA's URL, verbatim, is dropped before any request is signed with it."""
    row = await _run_with_stored_url(db_session, "https://other-ca.example.test/acct/9")
    assert _RecordsKid.seen == [None]
    assert row.account_url == "https://test-ca.example.test/acct/1"  # registered afresh


@pytest.mark.asyncio
async def test_same_ca_account_url_is_kept_5612(db_session: AsyncSession) -> None:
    kept = "https://test-ca.example.test/acct/9"
    row = await _run_with_stored_url(db_session, kept)
    assert _RecordsKid.seen == [kept]
    assert row.account_url is not None


def test_account_url_issued_by_known_cas_5612() -> None:
    for directory, acct in [
        (
            "https://acme-v02.api.letsencrypt.org/directory",
            "https://acme-v02.api.letsencrypt.org/acme/acct/123",
        ),
        (_STAGING, "https://acme-staging-v02.api.letsencrypt.org/acme/acct/1"),
        ("https://acme.zerossl.com/v2/DV90", "https://acme.zerossl.com/v2/DV90/account/abc"),
        (
            "https://dv.acme-v02.api.pki.goog/directory",
            "https://dv.acme-v02.api.pki.goog/account/1",
        ),
        ("https://api.buypass.com/acme/directory", "https://api.buypass.com/acme/account/1"),
        ("https://pebble:14000/dir", "https://pebble:14000/my-account/1"),
        ("https://CA.example:443/dir", "https://ca.example/acct/1"),
    ]:
        assert account_url_issued_by(directory, acct), acct
    assert not account_url_issued_by(_STAGING, "https://acme-v02.api.letsencrypt.org/acme/acct/123")
    assert not account_url_issued_by(
        "https://pebble:14000/dir", "https://pebble:14001/my-account/1"
    )
