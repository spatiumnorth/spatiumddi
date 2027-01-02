"""#7305 — a served copy from the future is rewritten, and the certificate page
can say which appliances a new certificate would lock out."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.services.appliance import tls_pins
from app.services.appliance.ca import ensure_ca
from tests.test_ca_vouch_lockout_7255 import (  # noqa: F401
    _activate,
    _appliance,
    _fresh,
    _unreadable,
    _web_cert,
    configmap,
)


async def test_a_copy_stamped_in_the_future_is_rewritten_once(
    db_session: AsyncSession, configmap: dict[str, str]  # noqa: F811
) -> None:
    await _activate(db_session, _web_cert())
    await tls_pins.publish_served_certs(db_session)
    # Written while the clock was two days ahead.
    configmap["issued_at"] = (datetime.now(UTC) + timedelta(days=2)).isoformat()

    assert await tls_pins.publish_served_certs(db_session) == "published"
    assert datetime.fromisoformat(configmap["issued_at"]) <= datetime.now(UTC)
    assert await tls_pins.publish_served_certs(db_session) == "current"
    # A small step back leaves it alone: it is well inside what is accepted.
    configmap["issued_at"] = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
    assert await tls_pins.publish_served_certs(db_session) == "current"


async def _admin(db: AsyncSession) -> dict[str, str]:
    user = User(
        username="risk-admin",
        email="risk-admin@example.test",
        display_name="risk-admin",
        hashed_password=hash_password("x" * 16),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def test_the_activation_risk_names_the_remote_appliances(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    url = "/api/v1/appliance/tls/activation-risk"
    headers = await _admin(db_session)
    ca = await ensure_ca(db_session)
    db_session.add_all([_appliance("seed", ca=ca), _appliance("branch", ca=ca, remote=True)])
    await db_session.commit()

    healthy = (await client.get(url, headers=headers)).json()
    assert healthy == {"ca_key_unreadable": False, "stranded_appliances": []}

    _unreadable(ca)
    await db_session.commit()
    res = await client.get(url, headers=headers)
    assert res.json() == {"ca_key_unreadable": True, "stranded_appliances": ["branch"]}
    assert (await client.get(url)).status_code == 401
