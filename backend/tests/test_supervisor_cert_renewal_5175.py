"""#5175 — supervisor certs renew on the heartbeat inside their window, and an
expired one is refused with a code the supervisor can log."""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.appliance.supervisor import _renew_cert_if_due
from app.models.audit import AuditLog
from app.services.appliance import cert_auth
from app.services.appliance.ca import ensure_ca, sign_supervisor_cert
from tests.test_supervisor_request_signing_3631 import (  # noqa: F401
    HEARTBEAT,
    _hb_body,
    _Supervisor,
    _supervisor,
    redis_store,
)

pytestmark = pytest.mark.usefixtures("redis_store")


async def _give_cert(db: AsyncSession, sup: _Supervisor, days_left: int) -> None:
    """Replace the supervisor's cert with one that has ``days_left`` to run,
    recorded on the row the way approval records it."""
    ca = await ensure_ca(db)
    cert_pem, serial, issued, expires = sign_supervisor_cert(
        ca=ca,
        appliance_id=sup.row.id,
        public_key_der=sup.row.public_key_der,
        public_key_fingerprint=sup.row.public_key_fingerprint,
        hostname=sup.row.hostname,
        validity_days=days_left,
    )
    sup.row.cert_pem = cert_pem
    sup.row.cert_serial = serial
    sup.row.cert_issued_at = issued
    sup.row.cert_expires_at = expires
    sup.cert_pem = cert_pem
    await db.commit()


async def _renewal_audits(db: AsyncSession, sup: _Supervisor) -> list[AuditLog]:
    rows = await db.execute(
        select(AuditLog).where(
            AuditLog.action == "appliance.cert_renewed",
            AuditLog.resource_id == str(sup.row.id),
        )
    )
    return list(rows.scalars())


async def _beat(client: AsyncClient, sup: _Supervisor) -> Any:
    body = _hb_body(sup)
    return await client.post(HEARTBEAT, content=body, headers=sup.headers(HEARTBEAT, body))


async def test_cert_inside_the_window_is_renewed_on_heartbeat(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    sup = await _supervisor(db_session)
    await _give_cert(db_session, sup, 10)
    old_serial = sup.row.cert_serial

    r = await _beat(client, sup)
    assert r.status_code == 200, r.text

    await db_session.refresh(sup.row)
    assert sup.row.cert_serial != old_serial
    assert sup.row.cert_expires_at - datetime.now(UTC) > timedelta(days=80)
    # The new cert is what the response ships, so the supervisor installs it.
    assert r.json()["cert_pem"] == sup.row.cert_pem
    assert r.json()["cert_expires_at"] is not None
    audits = await _renewal_audits(db_session, sup)
    assert len(audits) == 1
    assert audits[0].new_value["renewed"] == "automatically"
    assert audits[0].new_value["previous_cert_serial"] == old_serial

    # Idempotent: the renewed cert is outside the window, a second heartbeat
    # (signed by the old cert, still valid) leaves it alone.
    serial_after = sup.row.cert_serial
    r = await _beat(client, sup)
    assert r.status_code == 200, r.text
    await db_session.refresh(sup.row)
    assert sup.row.cert_serial == serial_after
    assert len(await _renewal_audits(db_session, sup)) == 1


async def test_cert_outside_the_window_is_left_alone(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    sup = await _supervisor(db_session)
    await _give_cert(db_session, sup, 60)
    old_serial = sup.row.cert_serial

    r = await _beat(client, sup)
    assert r.status_code == 200, r.text

    await db_session.refresh(sup.row)
    assert sup.row.cert_serial == old_serial
    assert await _renewal_audits(db_session, sup) == []


async def test_concurrent_renewals_renew_once(db_session: AsyncSession) -> None:
    """Two api pods read the same expiring cert; only the first to write wins."""
    sup = await _supervisor(db_session)
    await _give_cert(db_session, sup, 10)
    row = sup.row
    stale_serial = row.cert_serial

    # The other pod has already renewed (its UPDATE committed after our read).
    winner = "WINNERSERIAL"
    await db_session.execute(
        update(type(row))
        .where(type(row).id == row.id)
        .values(cert_serial=winner, cert_expires_at=datetime.now(UTC) + timedelta(days=90))
        .execution_options(synchronize_session=False)
    )
    assert row.cert_serial == stale_serial  # our copy is stale

    assert await _renew_cert_if_due(db_session, row) is False
    await db_session.commit()

    await db_session.refresh(row)
    assert row.cert_serial == winner
    assert await _renewal_audits(db_session, sup) == []


async def test_expired_cert_is_refused_with_its_code(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sup = await _supervisor(db_session)
    await _give_cert(db_session, sup, 1)
    # A session token the supervisor does not hold in the body: cert only.
    real = datetime.now(UTC)

    class _Later(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:  # type: ignore[override]
            return real + timedelta(days=2)

    monkeypatch.setattr(cert_auth, "datetime", _Later)

    r = await _beat(client, sup)
    assert r.status_code == 403
    assert r.json()["detail"].startswith("supervisor_cert_expired")
    assert r.headers["X-Spatium-Cert-Error"] == "supervisor_cert_expired"
    # Not the revocation signal: the supervisor must not count a strike.
    assert "X-Spatium-Revocation" not in r.headers


async def test_forged_cert_is_not_given_the_expired_code(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    sup = await _supervisor(db_session)
    sup.cert_pem = base64.b64decode(base64.b64encode(b"x")).decode()  # not a cert
    r = await _beat(client, sup)
    assert r.status_code == 403
    assert "X-Spatium-Cert-Error" not in r.headers


def _after_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    """Move cert_auth's clock past a 1-day cert's expiry."""
    real = datetime.now(UTC)

    class _Later(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:  # type: ignore[override]
            return real + timedelta(days=2)

    monkeypatch.setattr(cert_auth, "datetime", _Later)


async def test_expired_cert_with_its_session_token_is_renewed(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An appliance whose cert ran out while it was offline recovers on its
    first heartbeat back: the supervisor always sends its session token too,
    the heartbeat accepts it, and the cert is renewed and shipped."""
    sup = await _supervisor(db_session)
    await _give_cert(db_session, sup, 1)
    old_serial = sup.row.cert_serial
    sup.row.cert_expires_at = datetime.now(UTC) - timedelta(days=1)
    await db_session.commit()
    _after_expiry(monkeypatch)

    body = _hb_body(sup, session_token=sup.session_token)
    r = await client.post(HEARTBEAT, content=body, headers=sup.headers(HEARTBEAT, body))
    assert r.status_code == 200, r.text

    await db_session.refresh(sup.row)
    assert sup.row.cert_serial != old_serial
    assert sup.row.cert_expires_at - datetime.now(UTC) > timedelta(days=80)
    assert r.json()["cert_pem"] == sup.row.cert_pem
    assert len(await _renewal_audits(db_session, sup)) == 1


@pytest.mark.parametrize("fate", ["deleted", "revoked"])
async def test_expired_cert_of_a_gone_row_keeps_the_revocation_marker(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    fate: str,
) -> None:
    """The expired code must not stand in for the revocation answer: a
    supervisor whose row was deleted or revoked has to count its strikes and
    tear down, whatever state its certificate is in."""
    sup = await _supervisor(db_session)
    await _give_cert(db_session, sup, 1)
    if fate == "deleted":
        await db_session.delete(sup.row)
    else:
        sup.row.state = "revoked"
    await db_session.commit()
    _after_expiry(monkeypatch)

    r = await _beat(client, sup)
    assert r.status_code == 403
    assert "X-Spatium-Cert-Error" not in r.headers
    assert not r.json()["detail"].startswith("supervisor_cert_expired")
    assert r.headers["X-Spatium-Revocation"] in ("unknown", "revoked")
