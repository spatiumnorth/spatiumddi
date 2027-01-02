"""Testing unsaved settings of a saved provider (#6414).

The dialog tests what it shows. A secret field left blank means the stored
secret, which is only used where an edit could keep it: the address it was
entered for, checked at least as strictly.
"""

from __future__ import annotations

import uuid
from typing import Any

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.auth_providers.router import _audit_message, _tested_address
from app.core.auth import ldap, oidc
from app.core.auth.oidc import OIDCConfig
from app.models.auth_provider import AuthProvider
from tests import test_auth_provider_test_limit as base

pytestmark = pytest.mark.asyncio


class _Conn:
    def unbind(self) -> None:
        pass


@pytest.fixture
def binds(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str, str]]:
    """Every bind the probe makes: (host, user base, password)."""
    seen: list[tuple[str, str, str]] = []

    def _open(cfg, user, password):
        seen.append((cfg.host, cfg.user_base_dn, password))
        return _Conn()

    monkeypatch.setattr(ldap, "_open", _open)
    return seen


def _body(provider, *, secrets: dict[str, Any] | None = None, **config: Any) -> dict[str, Any]:
    return {
        "type": "ldap",
        "provider_id": str(provider.id),
        "config": {**base.CONFIG, **config},
        "secrets": secrets or {},
    }


async def test_unsaved_settings_are_tested_with_the_stored_secret(
    client: AsyncClient, db_session: AsyncSession, binds: list
):
    admin, headers = await base._admin(db_session)
    provider = await base._provider(db_session)

    r = await client.post(
        base.UNSAVED, headers=headers, json=_body(provider, user_base_dn="ou=new,dc=x")
    )

    assert r.status_code == 200 and r.json()["ok"], r.text
    assert binds == [("ldap.example.test", "ou=new,dc=x", base.BIND_SECRET)]
    [row] = await base._rows(db_session, admin)
    assert (row.resource_id, row.resource_display) == (str(provider.id), provider.name)
    assert row.new_value["unsaved_settings"] is True
    assert "message" not in row.new_value
    await db_session.refresh(provider)
    assert provider.config["user_base_dn"] == base.CONFIG["user_base_dn"]


@pytest.mark.parametrize(
    "change",
    [
        {"host": "elsewhere.example.test"},
        {"port": 1389},
        {"backup_hosts": ["elsewhere.example.test"]},
    ],
)
async def test_the_stored_secret_is_not_sent_to_another_address(
    client: AsyncClient, db_session: AsyncSession, binds: list, change: dict[str, Any]
):
    _, headers = await base._admin(db_session)
    provider = await base._provider(db_session)

    r = await client.post(base.UNSAVED, headers=headers, json=_body(provider, **change))

    assert r.status_code == 422, r.text
    assert "re-enter" in r.json()["detail"]
    assert binds == []


async def test_nor_over_a_weaker_connection(
    client: AsyncClient, db_session: AsyncSession, binds: list
):
    _, headers = await base._admin(db_session)
    provider = await base._provider(db_session, use_ssl=True, port=636)
    for change in ({"use_ssl": False}, {"use_ssl": True, "tls_insecure": True}):
        body = _body(provider, port=636, **change)
        r = await client.post(base.UNSAVED, headers=headers, json=body)
        assert r.status_code == 422, r.text
    assert binds == []


async def test_a_secret_entered_again_goes_to_the_new_address(
    client: AsyncClient, db_session: AsyncSession, binds: list
):
    _, headers = await base._admin(db_session)
    provider = await base._provider(db_session)
    body = _body(provider, secrets={"bind_password": "typed-again"}, host="new.example.test")

    r = await client.post(base.UNSAVED, headers=headers, json=body)

    assert r.status_code == 200 and r.json()["ok"], r.text
    assert [(h, p) for h, _, p in binds] == [("new.example.test", "typed-again")]


async def test_cleared_secrets_are_tested_as_that_provider_without_one(
    client: AsyncClient, db_session: AsyncSession, binds: list
):
    admin, headers = await base._admin(db_session)
    provider = await base._provider(db_session)
    body = {**_body(provider, host="new.example.test"), "clear_secrets": True}

    r = await client.post(base.UNSAVED, headers=headers, json=body)

    assert r.status_code == 200, r.text
    assert base.BIND_SECRET not in [p for _, _, p in binds]
    [row] = await base._rows(db_session, admin)
    assert (row.resource_id, row.resource_display) == (str(provider.id), provider.name)


async def test_a_saved_saml_provider_without_a_secret_names_its_acs_url(
    client: AsyncClient, db_session: AsyncSession
):
    admin, headers = await base._admin(db_session)
    config = {
        "idp_entity_id": "https://idp.example.test/id",
        "idp_sso_url": "https://idp.example.test/sso",
        "idp_x509_cert": "MIIB",
    }
    provider = AuthProvider(name=f"saml-{uuid.uuid4().hex[:6]}", type="saml", config=config)
    db_session.add(provider)
    await db_session.commit()
    pid = str(provider.id)

    r = await client.post(
        base.UNSAVED,
        # python3-saml refuses an SP address without a real host name.
        headers={**headers, "Host": "ddi.example.com"},
        json={"type": "saml", "provider_id": pid, "config": config, "clear_secrets": False},
    )

    assert r.status_code == 200 and r.json()["ok"], r.text
    assert f"/auth/{pid}/callback" in r.json()["details"]["sp_acs_url"]
    [row] = await base._rows(db_session, admin)
    assert row.resource_id == pid


async def test_the_type_and_the_id_have_to_fit(
    client: AsyncClient, db_session: AsyncSession, binds: list
):
    _, headers = await base._admin(db_session)
    provider = await base._provider(db_session)
    body = {**_body(provider), "type": "radius", "config": {"server": "r.example.test"}}
    assert (await client.post(base.UNSAVED, headers=headers, json=body)).status_code == 422
    body = {**_body(provider), "provider_id": str(uuid.uuid4())}
    assert (await client.post(base.UNSAVED, headers=headers, json=body)).status_code == 404
    assert binds == []


async def test_an_oidc_probe_answers_for_the_url_it_was_given(monkeypatch: pytest.MonkeyPatch):
    # The discovery cache is keyed on the provider; a probe must not read it.
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"issuer": f"https://{request.url.host}"})

    real = httpx.AsyncClient
    monkeypatch.setattr(
        oidc.httpx,
        "AsyncClient",
        lambda *a, **kw: real(*a, **{**kw, "transport": httpx.MockTransport(handler)}),
    )
    cfg = {"client_id": "c"}
    monkeypatch.setattr(
        OIDCConfig,
        "from_provider",
        classmethod(
            lambda cls, p: cls(p.config["discovery_url"], "c", "s", ["openid"], "u", "e", "n", "g")
        ),
    )
    for host in ("one.example.test", "two.example.test"):
        provider = type(
            "P", (), {"id": None, "config": {**cfg, "discovery_url": f"https://{host}/d"}}
        )
        report = await oidc.probe_discovery(provider)
        assert report["details"]["issuer"] == f"https://{host}"


@pytest.mark.parametrize(
    ("key", "typed", "kept"),
    [
        ("host", "ldap.example.com", "ldap.example.com"),
        ("host", "ldaps://ldap.example.com:636", "ldaps://ldap.example.com:636"),
        ("host", "[2001:db8::5]:636", "[2001:db8::5]:636"),
        ("host", "2001:db8::5", "2001:db8::5"),
        ("host", "admin:Planted1@ldap.example.com", "ldap.example.com"),
        ("host", "ldap://admin:Planted1@ldap.example.com", "ldap://ldap.example.com"),
        ("host", "admin:Plan/ted1@ldap.example.com", "(not an address)"),
        ("host", "admin:Plan?ted1@ldap.example.com", "(not an address)"),
        ("host", "Planted1! x", "(not an address)"),
        (
            "host",
            "ldap://svc:Planted1@dc01.example.com ldap://dc02.example.com",
            "(not an address)",
        ),
        (
            "host",
            "ldap://svc:Planted1@dc01.example.com,ldap://dc02.example.com",
            "(not an address)",
        ),
        ("host", "Planted1!://dc01.example.com", "(not an address)"),
        ("host", "dc01.example.com\nPlanted1", "(not an address)"),
        ("host", "dc01.example.com/a\tPlanted1", "(not an address)"),
        (
            "backup_hosts",
            "b1\nldap://svc:Planted1@b2 ldap://b3\nldap://b4",
            "b1, (not an address), ldap://b4",
        ),
        ("discovery_url", "https://u:Planted1@a.example.com/x https://b", "(not an address)"),
        ("port", "Planted1", "(not a port)"),
        ("port", 636, "636"),
        ("backup_hosts", "b1\nldap://admin:Planted1@b2:389", "b1, ldap://b2:389"),
        ("backup_servers", ["b1", "admin:Planted1@b2"], "b1, b2"),
        ("discovery_url", "admin:Planted1@idp.example.com/x", "idp.example.com"),
        (
            "discovery_url",
            "https://idp.example.com/a/b?t=Planted1#f",
            "https://idp.example.com/a/b",
        ),
        ("bind_dn", "Planted1", "(not a name)"),
        ("bind_dn", "P@Planted1", "(not a name)"),
        ("bind_dn", "cn=svc,dc=example,dc=com", "cn=svc,dc=example,dc=com"),
        ("bind_dn", "svc@example.com", "svc@example.com"),
        ("bind_dn", "EXAMPLE\\svc", "EXAMPLE\\svc"),
    ],
)
def test_the_audit_row_keeps_addresses_only(key: str, typed: Any, kept: str) -> None:
    assert _tested_address({key: typed}) == {key: kept}


@pytest.mark.parametrize(
    ("message", "kept"),
    [
        (
            "cannot reach https://u:Planted1@idp.example.com/x?t=Planted1: refused",
            "cannot reach https://idp.example.com/x: refused",
        ),
        ("cannot reach 'u:Planted1@ldap.example.com'", "cannot reach 'ldap.example.com'"),
        ("user 'ann@example.com' not found", "user 'ann@example.com' not found"),
        (
            "no answer from https://idp.example.com:8443.",
            "no answer from https://idp.example.com:8443.",
        ),
    ],
)
def test_the_audit_row_keeps_the_probes_sentence(message: str, kept: str) -> None:
    assert _audit_message(message) == kept
