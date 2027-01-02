"""A domain whose registry runs no RDAP service is "n/a", not "unreachable" (#6189).

The bootstrap is faked at ``_get_bootstrap`` so the real decision between
"loaded, TLD not listed" and "could not be loaded" is exercised.
"""

from __future__ import annotations

import json
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.domain import Domain
from app.models.feature_module import FeatureModule
from app.services import feature_modules, rdap, whois
from app.services.dns.name_scope import classify_zone_name
from app.services.domain_refresh import refresh_one_domain

_LOADED = {"com": "https://rdap.example/"}


@pytest.fixture(autouse=True)
def _no_whois_service(monkeypatch: pytest.MonkeyPatch) -> None:
    """A TLD with no RDAP is asked over WHOIS (#6190). These rows are about the
    registry that offers neither, so IANA names no WHOIS server either."""

    async def _none(tld: str) -> str | None:
        return None

    async def _redis(*_a: Any, **_kw: Any) -> Any:
        raise ConnectionError("tests keep pacing in process")

    monkeypatch.setattr(whois, "server_for", _none)
    # .edu only allows a lookup a person asked for; not what these rows are about.
    monkeypatch.setattr(whois, "is_manual_only", lambda _name: False)
    monkeypatch.setattr(whois, "_redis", _redis)
    monkeypatch.setattr(whois, "MIN_REPEAT_SECONDS", 0, raising=False)


def _fake_iana(monkeypatch: pytest.MonkeyPatch, body: object) -> None:
    class _Client:
        def __init__(self, **_kw: object) -> None:
            pass

        async def __aenter__(self) -> _Client:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        async def get(self, _url: str) -> httpx.Response:
            return httpx.Response(200, content=json.dumps(body))

    monkeypatch.setattr(rdap.httpx, "AsyncClient", _Client)


def _bootstrap(monkeypatch: pytest.MonkeyPatch, value: dict[str, str]) -> None:
    async def _get() -> dict[str, str]:
        return value

    monkeypatch.setattr(rdap, "_get_bootstrap", _get)


async def _setup(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    db.add(FeatureModule(id="network.domains", enabled=True))
    await db.flush()
    feature_modules.invalidate_cache()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _add(db: AsyncSession, name: str, **kw: Any) -> Domain:
    d = Domain(name=name, **kw)
    db.add(d)
    await db.commit()
    return d


async def _refresh(client: AsyncClient, h: dict[str, str], d: Domain) -> dict[str, Any]:
    r = await client.post(f"/api/v1/domains/{d.id}/refresh-whois", headers=h)
    assert r.status_code == 200, r.text
    return r.json()


@pytest.mark.asyncio
async def test_tld_without_rdap_is_not_available(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _bootstrap(monkeypatch, _LOADED)
    h = await _setup(db_session)
    d = await _add(db_session, "educause.edu", whois_state="unreachable")

    body = await _refresh(client, h, d)
    assert body["whois_state"] == "n/a"
    assert body["whois_na_reason"] == "no_rdap_service"

    listed = await client.get("/api/v1/domains", params={"whois_state": "n/a"}, headers=h)
    assert [i["name"] for i in listed.json()["items"]] == ["educause.edu"]
    red = await client.get("/api/v1/domains", params={"whois_state": "unreachable"}, headers=h)
    assert red.json()["total"] == 0


@pytest.mark.asyncio
async def test_unloaded_bootstrap_stays_unreachable(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _bootstrap(monkeypatch, {})
    h = await _setup(db_session)
    d = await _add(db_session, "educause.edu")

    body = await _refresh(client, h, d)
    assert body["whois_state"] == "unreachable"
    assert body["whois_na_reason"] is None


@pytest.mark.asyncio
async def test_a_200_that_is_not_the_registry_is_a_failed_load(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _empty_200(self: httpx.AsyncClient, url: str, **kw: Any) -> httpx.Response:
        return httpx.Response(200, json={"services": []})

    monkeypatch.setattr(httpx.AsyncClient, "get", _empty_200)
    monkeypatch.setattr(rdap, "_bootstrap_cache", dict(_LOADED))
    monkeypatch.setattr(rdap, "_bootstrap_fetched_at", None)

    assert await rdap.rdap_service_state("example.com") == "available"


@pytest.mark.asyncio
async def test_dropped_tld_keeps_its_registration_data(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _bootstrap(monkeypatch, _LOADED)
    h = await _setup(db_session)
    expires = datetime(2030, 7, 31, tzinfo=UTC)
    d = await _add(
        db_session,
        "example.io",
        whois_state="ok",
        expires_at=expires,
        registrar="Old Registrar",
        actual_nameservers=["ns1.example.io"],
    )

    body = await _refresh(client, h, d)
    assert body["whois_state"] == "n/a"
    assert body["registrar"] == "Old Registrar"
    assert datetime.fromisoformat(body["expires_at"]) == expires
    assert body["actual_nameservers"] == ["ns1.example.io"]


@pytest.mark.asyncio
async def test_pinning_nameservers_keeps_n_a_and_reports_no_drift(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _bootstrap(monkeypatch, _LOADED)
    h = await _setup(db_session)
    d = await _add(db_session, "educause.edu")
    await _refresh(client, h, d)

    r = await client.put(
        f"/api/v1/domains/{d.id}",
        json={"expected_nameservers": ["ns1.example.net"]},
        headers=h,
    )
    assert r.status_code == 200, r.text
    assert r.json()["whois_state"] == "n/a"
    assert r.json()["nameserver_drift"] is False


@pytest.mark.asyncio
async def test_renaming_an_n_a_row_drops_the_verdict_on_the_old_name(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _bootstrap(monkeypatch, _LOADED)
    h = await _setup(db_session)
    d = await _add(db_session, "educause.edu")
    await _refresh(client, h, d)

    r = await client.put(f"/api/v1/domains/{d.id}", json={"name": "example.com"}, headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["whois_state"] == "unknown"
    assert r.json()["whois_na_reason"] is None
    assert r.json()["next_check_at"] is None


@pytest.mark.asyncio
async def test_sweep_skips_and_picks_the_tld_up_once_it_has_rdap(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.tasks.domain_whois_refresh as task_mod

    @asynccontextmanager
    async def _session() -> Any:
        yield db_session

    monkeypatch.setattr(task_mod, "task_session", _session)

    async def _lookup(name: str) -> dict[str, Any]:
        return {"registrar": "New Registrar", "nameservers": [], "raw": {}}

    monkeypatch.setattr("app.services.domain_refresh.lookup_domain", _lookup)
    _bootstrap(monkeypatch, _LOADED)
    await _setup(db_session)
    d = await _add(db_session, "educause.edu", whois_state="unreachable")

    summary = await task_mod._refresh_due_async()
    assert summary["skipped_no_registry"] == 1
    assert summary["unreachable"] == 0
    assert d.whois_state == "n/a"

    _bootstrap(monkeypatch, {**_LOADED, "edu": "https://rdap.example/"})
    d.next_check_at = None
    await db_session.commit()
    summary = await task_mod._refresh_due_async()
    assert summary["skipped_no_registry"] == 0
    assert d.whois_state == "ok"
    assert d.registrar == "New Registrar"


@pytest.mark.asyncio
async def test_copilot_tools_say_why(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services.ai.tools.network_modeling import ListDomainsArgs, list_domains
    from app.services.ai.tools.whois import LookupWhoisDomainArgs, lookup_whois_domain

    _bootstrap(monkeypatch, _LOADED)
    await _add(db_session, "educause.edu", whois_state="n/a")

    rows = await list_domains(db_session, None, ListDomainsArgs())  # type: ignore[arg-type]
    assert rows[0]["whois_na_reason"] == "no_rdap_service"

    out = await lookup_whois_domain(
        db_session, None, LookupWhoisDomainArgs(name="educause.edu")  # type: ignore[arg-type]
    )
    assert "neither an RDAP nor a WHOIS" in out["error"]


@pytest.mark.parametrize(
    "body",
    [
        [],
        "maintenance",
        None,
        {"services": None},
        {"services": {"com": "x"}},
        {"services": []},
    ],
    ids=["list", "string", "null", "services-null", "services-object", "services-empty"],
)
@pytest.mark.parametrize("stale", [True, False], ids=["stale", "cold"])
async def test_wrong_shaped_200_keeps_the_last_good_list(
    monkeypatch: pytest.MonkeyPatch, body: object, stale: bool
) -> None:
    _fake_iana(monkeypatch, body)
    monkeypatch.setattr(rdap, "_bootstrap_cache", dict(_LOADED) if stale else None)
    monkeypatch.setattr(rdap, "_bootstrap_fetched_at", None)

    assert await rdap.rdap_service_state("educause.edu") == ("absent" if stale else "unknown")
    assert await rdap.rdap_service_state("example.com") == ("available" if stale else "unknown")


@pytest.mark.parametrize("name", ["example.游戏", "example.xn--unup4y"], ids=["u-label", "a-label"])
async def test_idn_tld_finds_its_registry_in_either_form(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    async def _get() -> dict[str, str]:
        return {**_LOADED, "xn--unup4y": "https://rdap.example/"}

    monkeypatch.setattr(rdap, "_get_bootstrap", _get)

    assert await rdap.rdap_service_state(name) == "available"
    assert classify_zone_name(name).scope == "public"


async def test_undelegated_reason_does_not_claim_what_the_list_cannot_know(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A TLD delegated after the TLD list was cut reads "undelegated" here."""
    _bootstrap(monkeypatch, _LOADED)
    d = Domain(name="example.newtld")
    db_session.add(d)
    await db_session.flush()

    result = await refresh_one_domain(d, interval_hours=24, tlds=frozenset({"com"}))

    assert result.skipped_reason == (
        "example.newtld: .newtld is not in SpatiumDDI's list of top-level domains "
        "and IANA names no RDAP server for it, so there is nothing to query."
    )
