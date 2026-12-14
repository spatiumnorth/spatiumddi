"""#5361: an ACME order runs at the CA it was placed under, not wherever its
account points when the worker takes it."""

from __future__ import annotations

from unittest.mock import patch

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.models.acme_client import (
    ACME_ORDER_INVALID,
    ACME_ORDER_PENDING,
    ACMEClientAccount,
    ACMEOrder,
)
from app.services.acme_client import orchestrator
from app.services.acme_client.directory import same_directory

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
