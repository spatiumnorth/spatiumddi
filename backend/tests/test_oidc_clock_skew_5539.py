"""#5539: an OIDC sign-in refused for clock skew says so, not "check provider
configuration". The callback redirects with its own code and no token content."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

from app.api.v1.auth import router as auth_router
from app.core.auth.oidc import OIDCClockSkewError, OIDCServiceError
from tests import test_mfa_enrol_reauth_1354 as m


async def test_callback_clock_skew_gets_its_own_code(client: AsyncClient, db_session: AsyncSession):
    provider = await m._oidc_provider(db_session)
    authorize = AsyncMock(return_value="https://idp.example.com/auth?x=1")
    with patch.object(auth_router, "oidc_authorize_url", authorize):
        r = await client.get(f"/api/v1/auth/{provider.id}/authorize", follow_redirects=False)
    assert r.status_code == 302, r.text
    cookie = m._flow_cookie(r, "oidc_flow")
    state = authorize.await_args.args[2]

    for exc, want in (
        (OIDCClockSkewError("ID token invalid (time window): secret-detail"), "oidc_clock_skew"),
        (OIDCServiceError("ID token invalid: bad aud"), "oidc_exchange_failed"),
    ):

        async def refuse(*a, _exc=exc, **k):
            raise _exc

        with patch.object(auth_router, "oidc_exchange_code", refuse), capture_logs() as logs:
            cb = await client.get(
                f"/api/v1/auth/{provider.id}/callback",
                params={"code": "c", "state": state, "id_token": "eyJ.token.body"},
                headers={"Cookie": cookie},
                follow_redirects=False,
            )
        assert cb.status_code == 302
        assert cb.headers["location"].endswith(f"error={want}")
        assert "secret-detail" not in cb.headers["location"]
        assert "eyJ" not in cb.headers["location"]
        (event,) = [e for e in logs if e["event"] == want]
        assert ("hint" in event) == (want == "oidc_clock_skew")
        assert "eyJ" not in repr(event)
