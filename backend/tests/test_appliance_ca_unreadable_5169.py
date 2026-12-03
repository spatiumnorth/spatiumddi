"""An undecryptable appliance CA key is a coded error, not a 500 (#5169)."""

from __future__ import annotations

import hashlib
import uuid

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance, ApplianceCA
from app.models.audit import AuditLog
from app.models.auth import User
from app.services.appliance.ca import ensure_ca
from app.services.encrypted_health import undecryptable_secrets

_BASE = "/api/v1/appliance"


async def _admin(db: AsyncSession) -> dict[str, str]:
    user = User(
        username="caadmin",
        email="caadmin@example.com",
        display_name="caadmin",
        hashed_password=hash_password("password123"),
        auth_source="local",
        is_superadmin=True,
    )
    user.groups = []
    db.add(user)
    await db.flush()
    token = create_access_token(str(user.id))
    await db.commit()
    return {"Authorization": f"Bearer {token}"}


def _pub() -> tuple[bytes, str]:
    der = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    return der, hashlib.sha256(der).hexdigest()


async def _appliance(db: AsyncSession, *, state: str) -> Appliance:
    der, fp = _pub()
    row = Appliance(
        id=uuid.uuid4(),
        hostname=f"h-{uuid.uuid4().hex[:6]}",
        public_key_der=der,
        public_key_fingerprint=fp,
        state=state,
        deployment_kind="appliance",
        appliance_variant="control-plane",
    )
    db.add(row)
    await db.commit()
    return row


async def _break_ca(db: AsyncSession) -> None:
    ca = await ensure_ca(db)
    ca.key_encrypted = Fernet(Fernet.generate_key()).encrypt(b"x")
    await db.commit()


@pytest.mark.parametrize("verb", ["approve", "rekey"])
async def test_approve_and_rekey_answer_coded_409(
    client: AsyncClient, db_session: AsyncSession, verb: str
) -> None:
    headers = await _admin(db_session)
    await _break_ca(db_session)
    state = "pending" if verb == "approve" else APPLIANCE_STATE_APPROVED
    row = await _appliance(db_session, state=state)
    resp = await client.post(f"{_BASE}/appliances/{row.id}/{verb}", headers=headers)
    assert resp.status_code == 409, resp.text
    detail = resp.json()["detail"]
    assert detail["code"] == "appliance_ca_key_unreadable"
    assert "TROUBLESHOOTING" in detail["docs"]


async def test_tls_pins_503_with_code(client: AsyncClient, db_session: AsyncSession) -> None:
    await _break_ca(db_session)
    resp = await client.get(f"{_BASE}/supervisor/tls-pins")
    assert resp.status_code == 503
    assert resp.json()["detail"]["code"] == "appliance_ca_key_unreadable"


async def test_regenerate_swaps_ca_resigns_and_audits(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    await _break_ca(db_session)
    old_pem = (await db_session.execute(select(ApplianceCA.cert_pem))).scalar_one()
    row = await _appliance(db_session, state=APPLIANCE_STATE_APPROVED)

    bad = await client.post(f"{_BASE}/ca/regenerate", json={"confirm": "no"}, headers=headers)
    assert bad.status_code == 422

    resp = await client.post(
        f"{_BASE}/ca/regenerate", json={"confirm": "REGENERATE CA"}, headers=headers
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["resigned"] == 1
    assert body["old_fingerprint"] != body["new_fingerprint"]

    new_pem = (await db_session.execute(select(ApplianceCA.cert_pem))).scalar_one()
    assert new_pem != old_pem
    cert = (
        await db_session.execute(select(Appliance.cert_pem).where(Appliance.id == row.id))
    ).scalar_one()
    assert cert
    # The CA is usable again: re-key now works.
    rk = await client.post(f"{_BASE}/appliances/{row.id}/rekey", headers=headers)
    assert rk.status_code == 200, rk.text

    audit = (
        await db_session.execute(
            select(AuditLog).where(AuditLog.action == "appliance.ca_regenerated")
        )
    ).scalar_one()
    assert audit.new_value["appliances_resigned"] == 1
    assert audit.new_value["ca_fingerprint_sha256"] == body["new_fingerprint"]
    assert audit.old_value["ca_fingerprint_sha256"] == body["old_fingerprint"]
    assert "key" not in str(audit.new_value).lower().replace("fingerprint", "")


async def test_regenerate_requires_superadmin(client: AsyncClient) -> None:
    resp = await client.post(f"{_BASE}/ca/regenerate", json={"confirm": "REGENERATE CA"})
    assert resp.status_code in (401, 403)


async def test_health_counts_unreadable_rows_without_values(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _admin(db_session)
    assert await undecryptable_secrets(db_session) == []
    await _break_ca(db_session)
    found = await undecryptable_secrets(db_session)
    assert {"column": "appliance_ca.key_encrypted", "unreadable": 1, "total": 1} in found
    resp = await client.get("/api/v1/diagnostics/undecryptable-secrets", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is False
    assert any(c["column"] == "appliance_ca.key_encrypted" for c in data["columns"])


async def test_copilot_approve_reports_the_code(db_session: AsyncSession) -> None:
    from app.services.ai.operations import ApproveApplianceArgs, _apply_approve_appliance

    await _admin(db_session)
    user = (await db_session.execute(select(User))).scalars().one()
    await db_session.refresh(user, ["groups"])
    await _break_ca(db_session)
    row = await _appliance(db_session, state="pending")
    with pytest.raises(ValueError, match="appliance_ca_key_unreadable"):
        await _apply_approve_appliance(
            db_session, user, ApproveApplianceArgs(appliance_id=str(row.id))
        )
