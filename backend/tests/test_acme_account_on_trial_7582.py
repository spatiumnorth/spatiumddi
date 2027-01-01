"""#7582 — a certificate request at another CA moves neither the ACME account
nor the renewals until it succeeds."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.core.security import create_access_token, hash_password
from app.models.acme_client import ACME_ORDER_VALID, ACMEClientAccount, ACMEOrder
from app.models.appliance import CERT_SOURCE_LETSENCRYPT, ApplianceCertificate
from app.models.auth import User
from app.models.settings import PlatformSettings
from app.services.acme_client import orchestrator
from app.tasks import acme as acme_task

from .test_acme_client import _self_signed_chain

_BASE = "/api/v1/appliance/acme"
_PROD = "https://acme-v02.api.letsencrypt.org/directory"
_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"


async def _admin(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"a-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="a",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add_all([user, PlatformSettings(id=1)])
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


def _request(directory: str, domains: list[str]) -> dict[str, Any]:
    return {
        "domains": domains,
        "activate": False,
        "account": {"directory_url": directory, "email": "ops@example.test"},
    }


async def _current(client: AsyncClient, h: dict[str, str]) -> str:
    return (await client.get(f"{_BASE}/account", headers=h)).json()["directory_url"]


async def _at_production(client: AsyncClient, h: dict[str, str]) -> None:
    resp = await client.put(
        f"{_BASE}/account",
        headers=h,
        json={"directory_url": _PROD, "email": "ops@example.test"},
    )
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_a_refused_request_leaves_the_account(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    await _at_production(client, h)

    resp = await client.post(f"{_BASE}/issue", headers=h, json=_request(_STAGING, ["  "]))

    assert resp.status_code == 422, resp.text
    assert await _current(client, h) == _PROD


@pytest.mark.asyncio
async def test_the_account_moves_only_when_the_order_succeeds(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    await _at_production(client, h)
    prod = (await db_session.execute(select(ACMEClientAccount))).scalar_one()
    cert = ApplianceCertificate(
        name="ui",
        source=CERT_SOURCE_LETSENCRYPT,
        is_active=True,
        key_encrypted=encrypt_str("k"),
        subject_cn="www.example.test",
        valid_to=datetime.now(UTC) + timedelta(days=5),
    )
    db_session.add(cert)
    await db_session.flush()
    db_session.add(
        ACMEOrder(
            account_id=prod.id,
            domains=["www.example.test"],
            directory_url=_PROD,
            status=ACME_ORDER_VALID,
            certificate_id=cert.id,
        )
    )
    await db_session.commit()

    with patch("app.api.v1.appliance.acme.dispatch"):
        resp = await client.post(
            f"{_BASE}/issue", headers=h, json=_request(_STAGING, ["test.example.test"])
        )
    assert resp.status_code == 201, resp.text
    assert resp.json()["directory_url"] == _STAGING
    assert await _current(client, h) == _PROD

    cert_id = cert.id

    # The sweep renews at the CA that issued the certificate.
    with patch.object(acme_task.run_acme_order, "delay"):
        await acme_task._renew()
    db_session.expire_all()
    renewal = (
        await db_session.execute(
            select(ACMEOrder).where(
                ACMEOrder.certificate_id == cert_id, ACMEOrder.status == "pending"
            )
        )
    ).scalar_one()
    assert renewal.directory_url == _PROD

    # Deleting the account takes the trial one with it.
    assert (await client.delete(f"{_BASE}/account", headers=h)).status_code == 204
    db_session.expire_all()
    assert (await db_session.execute(select(ACMEClientAccount))).first() is None


class _Issuing:
    """A CA that wants no challenge and hands out a certificate."""

    def __init__(self, *a: object, **kw: object) -> None:
        pass

    async def __aenter__(self) -> _Issuing:
        return self

    async def __aexit__(self, *a: object) -> None:
        return None

    async def ensure_account(self, email: str | None = None) -> str:
        return "https://acme-staging-v02.api.letsencrypt.org/acct/1"

    async def new_order(self, domains: list[str]) -> dict[str, str]:
        return {"url": "https://ca.example.test/order/1"}

    async def get_authorizations(self, order: dict[str, str]) -> list[dict[str, str]]:
        return []

    async def poll_order(self, url: str, until: tuple[str, ...]) -> dict[str, str]:
        return {"url": url}

    async def finalize(self, order: dict[str, str], csr: bytes) -> dict[str, str]:
        return order

    async def download_certificate(self, order: dict[str, str]) -> str:
        return _self_signed_chain("test.example.test")[0]


@pytest.mark.asyncio
async def test_an_issued_certificate_makes_the_trial_account_current(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    await _at_production(client, h)
    with patch("app.api.v1.appliance.acme.dispatch"):
        resp = await client.post(
            f"{_BASE}/issue", headers=h, json=_request(_STAGING, ["test.example.test"])
        )

    with patch.object(orchestrator, "ACMEClient", _Issuing):
        status = await orchestrator.run_order(db_session, resp.json()["id"])

    assert status == ACME_ORDER_VALID
    db_session.expire_all()
    assert await _current(client, h) == _STAGING


@pytest.mark.asyncio
async def test_renewal_goes_to_the_issuer_after_the_current_account_moved(
    db_session: AsyncSession,
) -> None:
    rows = []
    for directory, age in ((_PROD, 2), (_STAGING, 1)):
        rows.append(
            ACMEClientAccount(
                directory_url=directory,
                account_key_encrypted=b"x",
                created_at=datetime.now(UTC) - timedelta(days=age),
            )
        )
    cert = ApplianceCertificate(
        name="ui",
        source=CERT_SOURCE_LETSENCRYPT,
        key_encrypted=encrypt_str("k"),
        subject_cn="www.example.test",
    )
    db_session.add_all([*rows, cert])
    await db_session.flush()
    db_session.add(
        ACMEOrder(
            account_id=rows[0].id,
            domains=["www.example.test"],
            directory_url=_PROD,
            status=ACME_ORDER_VALID,
            certificate_id=cert.id,
        )
    )
    await db_session.commit()

    assert await acme_task._issuing_account(db_session, cert, rows[1]) is rows[0]
