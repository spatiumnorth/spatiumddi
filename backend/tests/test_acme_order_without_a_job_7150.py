"""#7150: a certificate order whose job was never sent does not hang.

An order is stored as ``pending`` first, and then its job is sent. When Redis did
not answer in that moment, or lost the job later, nothing took the order up: it
stayed ``pending`` for good, and the renewal skipped every certificate with its
names as "already being (re)issued", without a word.

Two doors place orders, ``POST /issue`` and the renewal. The first now ends its
order and says so. The second ends every order that has waited too long for its
job, whoever placed it, before it looks at what is due.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest
from httpx import AsyncClient
from kombu.exceptions import OperationalError
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.core.security import create_access_token, hash_password
from app.db import task_session
from app.models.acme_client import (
    ACME_ORDER_INVALID,
    ACME_ORDER_PENDING,
    ACME_ORDER_PROCESSING,
    ACMEClientAccount,
    ACMEOrder,
)
from app.models.appliance import CERT_SOURCE_LETSENCRYPT, ApplianceCertificate
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.settings import PlatformSettings
from app.services import feature_modules
from app.services.acme_client import orchestrator
from app.services.audit_chain import lock_audit_chain
from app.tasks import acme as acme_tasks

_ISSUE = "/api/v1/appliance/acme/issue"
_NAME = "x.example.com"
# What a Redis that refuses the connection gives the sender.
_REFUSED = OperationalError("Error 111 connecting to redis:6379. Connection refused.")


@pytest.fixture(autouse=True)
def _reset_module_cache() -> Any:
    feature_modules.invalidate_cache()
    yield
    feature_modules.invalidate_cache()


async def _account(db: AsyncSession, *, auto_renew: bool = True) -> uuid.UUID:
    """An ACME account, with issuance and (unless told otherwise) renewal on."""
    settings = await db.get(PlatformSettings, 1)
    if settings is None:
        settings = PlatformSettings(id=1)
        db.add(settings)
    settings.acme_enabled = True
    settings.acme_auto_renew = auto_renew
    settings.acme_domains = []  # a renewal uses the certificate's own names
    account = ACMEClientAccount(
        directory_url="https://ca.example.test/directory",
        account_key_encrypted=encrypt_str("-stub-account-key-"),
    )
    db.add(account)
    await db.commit()
    return account.id


async def _due_certificate(db: AsyncSession, name: str = _NAME) -> uuid.UUID:
    cert = ApplianceCertificate(
        name=f"le-{uuid.uuid4().hex[:8]}",
        source=CERT_SOURCE_LETSENCRYPT,
        key_encrypted=encrypt_str("-stub-key-"),
        subject_cn=name,
        sans_json=[name],
        is_active=True,
        valid_to=datetime.now(UTC) + timedelta(days=10),
    )
    db.add(cert)
    await db.commit()
    return cert.id


async def _order(
    db: AsyncSession,
    account_id: uuid.UUID,
    *,
    age: timedelta,
    status: str = ACME_ORDER_PENDING,
    name: str = _NAME,
) -> uuid.UUID:
    order = ACMEOrder(
        account_id=account_id,
        domains=[name],
        directory_url="https://ca.example.test/directory",
        status=status,
        created_at=datetime.now(UTC) - age,
    )
    db.add(order)
    await db.commit()
    return order.id


async def _orders(db: AsyncSession) -> list[ACMEOrder]:
    """Every order as it is stored, the oldest first."""
    db.expire_all()
    rows = await db.execute(select(ACMEOrder).order_by(ACMEOrder.created_at))
    return list(rows.scalars().all())


async def _admin(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"admin-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.com",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


# ── The click ───────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_an_order_whose_job_cannot_be_sent_ends_and_the_answer_says_so(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _account(db_session)
    headers = await _admin(db_session)

    with patch.object(acme_tasks.run_acme_order, "delay", side_effect=_REFUSED):
        r = await client.post(_ISSUE, json={"domains": [_NAME]}, headers=headers)

    assert r.status_code == 503, r.text
    said = r.json()["detail"]
    assert "was not requested" in said and "Redis" in said, said
    [order] = await _orders(db_session)
    assert (order.status, order.last_error) == (ACME_ORDER_INVALID, said)

    # Both are in the audit log: it was asked for, and it did not happen.
    rows = await db_session.execute(
        select(AuditLog.result, AuditLog.error_detail)
        .where(AuditLog.action == "acme_issue", AuditLog.resource_id == str(order.id))
        .order_by(AuditLog.timestamp)
    )
    assert [tuple(row) for row in rows] == [("success", None), ("error", said)]


@pytest.mark.asyncio
async def test_after_a_failed_click_the_next_click_and_the_renewal_are_free(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _account(db_session)
    await _due_certificate(db_session)
    headers = await _admin(db_session)
    body = {"domains": ["other.example.com"]}

    with patch.object(acme_tasks.run_acme_order, "delay", side_effect=_REFUSED):
        assert (
            await client.post(_ISSUE, json={"domains": [_NAME]}, headers=headers)
        ).status_code == 503
        assert (await client.post(_ISSUE, json=body, headers=headers)).status_code == 503

    with patch.object(acme_tasks.run_acme_order, "delay") as delay:
        assert await acme_tasks._renew() == "renewed=1"
        r = await client.post(_ISSUE, json=body, headers=headers)
    assert r.status_code == 201, r.text
    assert delay.call_count == 2
    # One order is under way for each name, not two.
    live = [o.domains for o in await _orders(db_session) if o.status == ACME_ORDER_PENDING]
    assert sorted(live) == [["other.example.com"], [_NAME]]


@pytest.mark.asyncio
async def test_a_job_that_went_out_although_the_send_failed_keeps_its_order(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """The connection can break after Redis has the job. A worker that has taken
    the order up by then is not cut off, and the answer is the order."""
    await _account(db_session)
    headers = await _admin(db_session)

    async def _take_up(order_id: str) -> None:
        async with task_session() as db:
            order = await db.get(ACMEOrder, uuid.UUID(order_id))
            assert order is not None
            order.status = ACME_ORDER_PROCESSING
            await db.commit()

    def _sent_and_then_cut(order_id: str) -> None:
        asyncio.run(_take_up(order_id))  # ``dispatch`` runs this in a thread
        raise _REFUSED

    with patch.object(acme_tasks.run_acme_order, "delay", side_effect=_sent_and_then_cut):
        r = await client.post(_ISSUE, json={"domains": [_NAME]}, headers=headers)

    assert r.status_code == 201, r.text
    assert (r.json()["status"], r.json()["last_error"]) == (ACME_ORDER_PROCESSING, None)
    [order] = await _orders(db_session)
    assert order.status == ACME_ORDER_PROCESSING


@pytest.mark.asyncio
async def test_a_failed_click_waits_for_the_audit_chain_without_its_order(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A cancel of the same order has the audit chain when it asks for the order.
    If the click held the order meanwhile, each would wait for the other."""
    await _account(db_session)
    headers = await _admin(db_session)
    loop = asyncio.get_running_loop()
    waiting = text(
        "SELECT count(*) FROM pg_locks JOIN pg_database d ON d.oid = database"
        " WHERE locktype = 'advisory' AND NOT granted AND datname = current_database()"
    )

    async with task_session() as cancel, task_session() as probe:

        def _refused_beside_a_cancel(_order_id: str) -> None:
            asyncio.run_coroutine_threadsafe(lock_audit_chain(cancel), loop).result()
            raise _REFUSED

        with patch.object(acme_tasks.run_acme_order, "delay", _refused_beside_a_cancel):
            click = asyncio.ensure_future(
                client.post(_ISSUE, json={"domains": [_NAME]}, headers=headers)
            )
            try:
                async with asyncio.timeout(20):
                    while not await probe.scalar(waiting):
                        assert not click.done(), "answered instead of waiting"
                        await asyncio.sleep(0.02)
                order = await cancel.scalars(select(ACMEOrder.id).with_for_update(nowait=True))
                assert len(order.all()) == 1
            finally:
                await cancel.rollback()
                r = await click
    assert r.status_code == 503, r.text


@pytest.mark.asyncio
async def test_a_job_that_arrives_after_its_order_was_ended_asks_no_ca(
    db_session: AsyncSession,
) -> None:
    order_id = await _order(
        db_session, await _account(db_session), age=timedelta(0), status=ACME_ORDER_INVALID
    )
    with patch.object(orchestrator, "ACMEClient", side_effect=AssertionError("asked a CA")):
        assert await acme_tasks._run(str(order_id)) == ACME_ORDER_INVALID


# ── The renewal ─────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_a_renewal_whose_job_could_not_be_sent_is_placed_again_by_the_next_one(
    db_session: AsyncSession,
) -> None:
    await _account(db_session)
    cert_id = await _due_certificate(db_session)

    with (
        patch.object(acme_tasks.run_acme_order, "delay", side_effect=_REFUSED),
        pytest.raises(OperationalError),
    ):
        await acme_tasks._renew()
    [lost] = await _orders(db_session)
    assert lost.status == ACME_ORDER_PENDING
    lost_id = lost.id
    lost.created_at -= timedelta(hours=12)  # the renewal runs twice a day
    await db_session.commit()

    with patch.object(acme_tasks.run_acme_order, "delay") as delay:
        assert await acme_tasks._renew() == "renewed=1"

    first, second = await _orders(db_session)
    assert (first.id, first.status) == (lost_id, ACME_ORDER_INVALID)
    assert "never started" in (first.last_error or ""), first.last_error
    assert (second.status, second.certificate_id) == (ACME_ORDER_PENDING, cert_id)
    delay.assert_called_once_with(str(second.id))


@pytest.mark.asyncio
@pytest.mark.parametrize("auto_renew", [True, False], ids=["nothing-due", "renewal-off"])
async def test_an_order_without_a_job_ends_also_when_nothing_is_renewed(
    db_session: AsyncSession, auto_renew: bool
) -> None:
    """The console shows a ``pending`` order as under way for as long as it is one."""
    account_id = await _account(db_session, auto_renew=auto_renew)
    await _order(db_session, account_id, age=timedelta(days=2))

    with patch.object(acme_tasks.run_acme_order, "delay") as delay:
        assert await acme_tasks._renew() == ("none-due" if auto_renew else "disabled")

    delay.assert_not_called()
    [order] = await _orders(db_session)
    assert order.status == ACME_ORDER_INVALID


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "age"),
    [
        # A job can wait an hour: that is how long Redis keeps one back for a
        # worker that took it and died.
        pytest.param(ACME_ORDER_PENDING, timedelta(hours=2), id="its-job-may-still-come"),
        # An order that waits for a person's TXT record is ``processing``.
        pytest.param(ACME_ORDER_PROCESSING, timedelta(days=2), id="a-worker-has-it"),
    ],
)
async def test_an_order_that_may_be_under_way_is_left_alone_and_still_holds_the_renewal(
    db_session: AsyncSession, status: str, age: timedelta
) -> None:
    await _due_certificate(db_session)
    await _order(db_session, await _account(db_session), age=age, status=status)

    with patch.object(acme_tasks.run_acme_order, "delay") as delay:
        assert await acme_tasks._renew() == "renewed=0"

    delay.assert_not_called()
    [order] = await _orders(db_session)
    assert (order.status, order.last_error) == (status, None)
