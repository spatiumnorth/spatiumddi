"""Port-43 WHOIS for domains whose TLD runs no RDAP service (#6190).

Also the RDAP servers of ``.io`` and ``.de``, which IANA does not list: they
are asked first and WHOIS is the fallback. No test reaches a registry.

The parsers run on answers captured from the registries (contact values
replaced). The network side runs against a fake WHOIS server on a local port:
only the name resolution, the port and the address rule are swapped, so the
socket handling, limits and failure classification are the real ones.
"""

from __future__ import annotations

import asyncio
import json
import pathlib
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.domain import Domain
from app.models.feature_module import FeatureModule
from app.services import feature_modules, rdap, registry_rdap, whois
from app.services.domain_refresh import refresh_one_domain

_DATA = pathlib.Path(__file__).parent / "data" / "whois"
_RDAP_DATA = _DATA.parent / "rdap"


def _rdap(name: str) -> bytes:
    return (_RDAP_DATA / f"{name}.json").read_bytes()


def _sample(name: str) -> str:
    return (_DATA / f"{name}.txt").read_bytes().decode()


_QUERIES = {
    "mit.edu": "edu",
    "nic.io": "io",
    "about.us": "us",
    "nic.me": "me",
    "-T dn denic.de": "de",
}


def _iana(tld: str, server: str | None) -> str:
    line = f"whois:        {server}\n" if server else ""
    return f"% IANA WHOIS server\n\ndomain:       {tld.upper()}\n\n{line}status:       ACTIVE\n"


class FakeWhois:
    """One server playing IANA (a query without a dot) and every registry."""

    def __init__(self) -> None:
        self.queries: list[bytes] = []
        # query line -> bytes to send, or a mode: "slow" | "huge" | "half" | "silent"
        self.answers: dict[str, str | bytes] = {}
        self.mode: str | None = None
        self.no_server: set[str] = set()
        self.servers: dict[str, str] = {}

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await reader.readline()
            self.queries.append(raw)
            query = raw.decode().rstrip("\r\n")
            if "." not in query:
                server = self.servers.get(query, f"whois.nic.{query}")
                if query in self.no_server:
                    server = None
                writer.write(_iana(query, server).encode())
            elif self.mode == "slow":
                await asyncio.sleep(5)
            elif self.mode == "huge":
                writer.write(b"x" * (whois.MAX_ANSWER_BYTES + 4096))
            elif self.mode == "half":
                answer = _sample(_QUERIES[query]).encode()
                writer.write(answer[: answer.index(b"Name Server") + 5])
            elif self.mode == "silent":
                pass
            elif query in self.answers:
                body = self.answers[query]
                writer.write(body if isinstance(body, bytes) else body.encode())
            elif query in _QUERIES:
                writer.write(_sample(_QUERIES[query]).encode())
            await writer.drain()
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            writer.close()

    @property
    def domain_queries(self) -> list[bytes]:
        return [q for q in self.queries if b"." in q]


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _no_redis(*_a: Any, **_kw: Any) -> Any:
        raise ConnectionError("tests keep pacing in process")

    async def _bootstrap() -> dict[str, str]:
        return {"com": "https://rdap.example/"}

    monkeypatch.setattr(whois, "_redis", _no_redis)
    monkeypatch.setattr(whois, "MIN_GAP_SECONDS", 0.0)
    # Tests refresh one name repeatedly; the floor has its own test.
    monkeypatch.setattr(whois, "MIN_REPEAT_SECONDS", 0, raising=False)
    monkeypatch.setattr(rdap, "_get_bootstrap", _bootstrap)

    def _unreachable(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no network in tests", request=request)

    # The registry RDAP servers are unreachable unless a test answers for them,
    # so a ``.io`` / ``.de`` lookup falls back to WHOIS.
    monkeypatch.setattr(registry_rdap, "_transport", lambda: httpx.MockTransport(_unreachable))
    whois.reset_caches()


@pytest.fixture
async def server(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[FakeWhois]:
    fake = FakeWhois()
    listener = await asyncio.start_server(fake.handle, "127.0.0.1", 0)

    async def _resolve(_host: str) -> list[str]:
        return ["127.0.0.1"]

    monkeypatch.setattr(whois, "PORT", listener.sockets[0].getsockname()[1])
    monkeypatch.setattr(whois, "_resolve", _resolve)
    monkeypatch.setattr(whois, "_address_allowed", lambda _a: True)
    monkeypatch.setattr(whois, "EXCHANGE_TIMEOUT_SECONDS", 0.5)
    yield fake
    listener.close()


async def _admin(db: AsyncSession) -> dict[str, str]:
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


def _date(value: str) -> datetime:
    return datetime.fromisoformat(value)


# ── parsers ──────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "tld,domain,registrar,org,registered,expires,updated,ns,signed",
    [
        (
            "edu",
            "mit.edu",
            None,
            "Massachusetts Institute of Technology",
            "1985-05-23",
            "2027-07-31",
            "2026-06-25",
            8,
            None,
        ),
        (
            "io",
            "nic.io",
            "Registry Operator acts as Registrar (9999)",
            "Internet Computer Bureau Ltd",
            "2003-09-15",
            "2027-05-01",
            "2026-08-11",
            4,
            False,
        ),
        (
            "us",
            "about.us",
            ".us Registry Services LLC",
            "Registry Services, LLC",
            "2002-04-18",
            "2027-04-17",
            "2026-06-02",
            2,
            False,
        ),
        (
            "me",
            "nic.me",
            "Registry Operator acts as Registrar (9999)",
            "REGISTRY RESERVED NAME",
            "2008-04-29",
            "2027-04-29",
            "2026-08-12",
            5,
            True,
        ),
        ("de", "denic.de", None, None, None, None, "2024-12-19", 4, True),
    ],
)
def test_stored_answer_parses(
    tld: str,
    domain: str,
    registrar: str | None,
    org: str | None,
    registered: str | None,
    expires: str | None,
    updated: str,
    ns: int,
    signed: bool | None,
) -> None:
    got = whois.parse_answer(tld, domain, _sample(tld))

    def day(value: datetime | None) -> str | None:
        return value.date().isoformat() if value else None

    assert got["registrar"] == registrar
    assert got["registrant_org"] == org
    assert day(got["registered_at"]) == registered
    assert day(got["expires_at"]) == expires
    assert day(got["last_renewed_at"]) == updated
    assert len(got["nameservers"]) == ns
    assert got["nameservers"] == sorted(n.lower() for n in got["nameservers"])
    assert got["dnssec_signed"] is signed


def test_no_contact_detail_survives_parsing() -> None:
    for tld, domain in (("edu", "mit.edu"), ("us", "about.us")):
        kept = str(whois.parse_answer(tld, domain, _sample(tld)))
        for secret in ("Example Street", "Exampletown", "@", "+1.", "Example Person"):
            assert secret not in kept, (tld, secret)


@pytest.mark.parametrize("tld", sorted(whois.REGISTRIES))
def test_not_found(tld: str) -> None:
    with pytest.raises(whois.WhoisError) as err:
        whois.parse_answer(tld, f"no-such-name-example.{tld}", _sample(f"nf-{tld}"))
    assert err.value.code == "not_found"


@pytest.mark.parametrize(
    "tld,domain,old,new",
    [
        ("io", "nic.io", "Registry Expiry Date: 2027-05-01T00:00:02Z", "Expires: soon"),
        ("io", "nic.io", "2027-05-01T00:00:02Z", "05/01/2027"),
        ("me", "nic.me", "2027-04-29T", "2027-04-29 "),
        ("us", "about.us", "Registrar: .us Registry Services LLC", "Registrar:"),
        ("me", "nic.me", ">>> Last update of WHOIS database", "cut"),
        ("edu", "mit.edu", "31-Jul-2027", "07-08-2027"),
        ("edu", "mit.edu", "Domain expires:", "Expiry:"),
        ("de", "denic.de", "Changed:", "Modified:"),
        ("io", "other.io", "", ""),
    ],
)
def test_partial_or_ambiguous_answer_is_unreadable(
    tld: str, domain: str, old: str, new: str
) -> None:
    text = _sample(tld)
    assert old in text
    with pytest.raises(whois.WhoisError) as err:
        whois.parse_answer(tld, domain, text.replace(old, new) if old else text)
    assert err.value.code == "unreadable"


@pytest.mark.parametrize(
    "text",
    [
        "WHOIS LIMIT EXCEEDED - SEE WWW.PIR.ORG/WHOIS FOR DETAILS\n",
        "% Error: 55000000002 Connection refused; access control limit exceeded.\n",
        "Too many requests, please try again later.\n",
    ],
)
def test_rate_refusal_is_recognised(text: str) -> None:
    with pytest.raises(whois.WhoisError) as err:
        whois.parse_answer("io", "nic.io", text)
    assert err.value.code == "rate_limited"


# ── what may be sent, and where ──────────────────────────────────────


@pytest.mark.parametrize(
    "name",
    ["a b.io", "nic.io\r\nother.io", "nic.io\n", "-T dn x.de", "x\x00.io", "a..io", "_x.io", "io"],
)
def test_query_name_refuses(name: str) -> None:
    with pytest.raises(whois.WhoisError) as err:
        whois.query_name(name)
    assert err.value.code == "invalid_name"


def test_query_name_uses_a_labels() -> None:
    assert whois.query_name("Bücher.DE.") == "xn--bcher-kva.de"


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.1.2.3",
        "192.168.1.1",
        "172.16.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fd00::1",
        "::ffff:10.0.0.1",
    ],
)
def test_non_global_address_is_refused(address: str) -> None:
    assert whois._address_allowed(address) is False


def test_global_addresses_are_allowed() -> None:
    assert whois._address_allowed("93.184.215.14")
    assert whois._address_allowed("2606:4700:4700::1111")


@pytest.mark.parametrize("resolved", [["10.0.0.5"], ["93.184.215.14", "127.0.0.1"]])
async def test_private_answer_is_never_dialled(
    monkeypatch: pytest.MonkeyPatch, resolved: list[str]
) -> None:
    async def _resolve(_host: str) -> list[str]:
        return resolved

    async def _dial(*_a: Any) -> Any:
        raise AssertionError("dialled a refused address")

    monkeypatch.setattr(whois, "_resolve", _resolve)
    monkeypatch.setattr(asyncio, "open_connection", _dial)
    with pytest.raises(whois.WhoisError) as err:
        await whois.lookup_domain("nic.io", "whois.nic.io")
    assert err.value.code == "blocked_address"


@pytest.mark.parametrize("name", ["10.0.0.1", "localhost", "whois.nic.io/x", "a b.example"])
async def test_server_must_be_a_host_name(name: str) -> None:
    with pytest.raises(whois.WhoisError) as err:
        await whois.lookup_domain("nic.io", name)
    assert err.value.code == "blocked_address"


# ── a misbehaving server ─────────────────────────────────────────────


@pytest.mark.parametrize(
    "mode,code",
    [("slow", "timeout"), ("huge", "too_large"), ("half", "unreadable"), ("silent", "empty")],
)
async def test_bad_server(server: FakeWhois, mode: str, code: str) -> None:
    server.mode = mode
    with pytest.raises(whois.WhoisError) as err:
        await whois.lookup_domain("nic.io", "whois.nic.io")
    assert err.value.code == code


async def test_garbage_answer(server: FakeWhois) -> None:
    server.answers["nic.io"] = b"\xff\xfe\x00<html>not whois</html>"
    with pytest.raises(whois.WhoisError) as err:
        await whois.lookup_domain("nic.io", "whois.nic.io")
    assert err.value.code == "unreadable"


async def test_refused_port_is_a_connect_failure(
    server: FakeWhois, monkeypatch: pytest.MonkeyPatch
) -> None:
    listener = await asyncio.start_server(server.handle, "127.0.0.1", 0)
    closed = listener.sockets[0].getsockname()[1]
    listener.close()
    await listener.wait_closed()
    monkeypatch.setattr(whois, "PORT", closed)
    with pytest.raises(whois.WhoisError) as err:
        await whois.server_for("io")
    assert (err.value.code, err.value.server) == ("connect_refused", whois.IANA_SERVER)


async def test_rate_refusal_backs_off_that_server_only(server: FakeWhois) -> None:
    server.answers["nic.io"] = "WHOIS LIMIT EXCEEDED\n"
    for _ in range(2):
        with pytest.raises(whois.WhoisError) as err:
            await whois.lookup_domain("nic.io", "whois.nic.io")
        assert err.value.code == "rate_limited"
    assert len(server.domain_queries) == 1
    assert 3500 < await whois.backoff_seconds("whois.nic.io") <= 3600
    assert (await whois.lookup_domain("nic.me", "whois.nic.me"))["expires_at"]


async def test_queries_to_one_server_are_spaced(
    server: FakeWhois, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(whois, "MIN_GAP_SECONDS", 30.0)
    monkeypatch.setattr(whois, "MAX_TURN_WAIT_SECONDS", 0.1)
    await whois.lookup_domain("nic.io", "whois.nic.io")
    with pytest.raises(whois.WhoisError) as err:
        await whois.lookup_domain("nic.io", "whois.nic.io")
    assert err.value.code == "deferred"
    assert len(server.domain_queries) == 1


# ── the domain row ───────────────────────────────────────────────────


@pytest.mark.parametrize("name", ["mit.edu", "nic.io", "about.us", "nic.me"])
async def test_refresh_fills_the_row(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois, name: str
) -> None:
    h = await _admin(db_session)
    d = await _add(db_session, name)

    body = await _refresh(client, h, d)

    expected = whois.parse_answer(name.rsplit(".", 1)[1], name, _sample(name.rsplit(".", 1)[1]))
    assert body["whois_state"] == "ok"
    assert body["data_source"] == "whois"
    assert body["data_fetched_at"] == body["whois_last_checked_at"]
    assert body["lookup_error"] is None
    assert body["registrar"] == expected["registrar"]
    assert _date(body["expires_at"]) == expected["expires_at"]
    assert body["actual_nameservers"] == expected["nameservers"]
    assert server.domain_queries == [f"{name}\r\n".encode()]
    assert body["manual_refresh_only"] is name.endswith(".edu")
    if body["manual_refresh_only"]:
        assert body["next_check_at"] is None
    else:
        next_check = _date(body["next_check_at"]) - _date(body["whois_last_checked_at"])
        assert next_check >= timedelta(hours=24)


async def test_de_says_what_is_not_published(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois
) -> None:
    h = await _admin(db_session)
    d = await _add(db_session, "denic.de")

    body = await _refresh(client, h, d)

    assert body["whois_state"] == "ok"
    assert body["expires_at"] is None
    assert "expires_at" in body["unpublished_fields"]
    assert "registrar" in body["unpublished_fields"]
    assert body["dnssec_signed"] is True
    assert server.domain_queries == [b"-T dn denic.de\r\n"]


@pytest.mark.parametrize(
    "mode,code",
    [
        ("slow", "timeout"),
        ("huge", "too_large"),
        ("half", "unreadable"),
        ("silent", "empty"),
    ],
)
async def test_failure_keeps_what_was_known(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois, mode: str, code: str
) -> None:
    h = await _admin(db_session)
    d = await _add(db_session, "nic.io")
    first = await _refresh(client, h, d)

    server.mode = mode
    body = await _refresh(client, h, d)

    assert body["whois_state"] == "unreachable"
    assert body["lookup_error"] == code
    assert body["lookup_server"] == "whois.nic.io"
    for key in ("registrar", "expires_at", "actual_nameservers", "data_source", "data_fetched_at"):
        assert body[key] == first[key], key


async def test_blocked_port_reads_as_such(
    client: AsyncClient,
    db_session: AsyncSession,
    server: FakeWhois,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _hang(*_a: Any) -> Any:
        await asyncio.sleep(5)

    monkeypatch.setattr(asyncio, "open_connection", _hang)
    monkeypatch.setattr(whois, "CONNECT_TIMEOUT_SECONDS", 0.2)
    h = await _admin(db_session)
    d = await _add(
        db_session, "nic.io", registrar="Kept", expires_at=datetime(2030, 1, 1, tzinfo=UTC)
    )

    body = await _refresh(client, h, d)

    assert body["lookup_error"] == "connect_timeout"
    assert body["lookup_server"] == "whois.iana.org"
    assert body["registrar"] == "Kept"
    assert body["expires_at"].startswith("2030-01-01")


async def test_registry_without_a_parser_is_not_queried(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois
) -> None:
    h = await _admin(db_session)
    d = await _add(db_session, "example.eu")

    body = await _refresh(client, h, d)

    assert body["whois_state"] == "n/a"
    assert body["whois_na_reason"] == "whois_unsupported_format"
    assert body["registrar"] is None and body["expires_at"] is None
    assert server.domain_queries == []


async def test_registry_with_no_whois_server(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois
) -> None:
    server.no_server.add("gr")
    h = await _admin(db_session)
    d = await _add(db_session, "example.gr")

    body = await _refresh(client, h, d)

    assert (body["whois_state"], body["whois_na_reason"]) == ("n/a", "no_rdap_service")


async def test_a_name_with_a_space_is_never_sent(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois
) -> None:
    h = await _admin(db_session)
    d = await _add(db_session, "nic me.me")

    body = await _refresh(client, h, d)

    assert body["lookup_error"] == "invalid_name"
    assert server.domain_queries == []


async def test_reserved_and_undelegated_names_reach_no_server(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois
) -> None:
    h = await _admin(db_session)
    for name in ("printer.lan", "example.com.invalid"):
        body = await _refresh(client, h, await _add(db_session, name))
        assert body["whois_state"] == "n/a"
    assert server.queries == []


async def test_rdap_answer_is_marked_rdap(
    client: AsyncClient,
    db_session: AsyncSession,
    server: FakeWhois,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _lookup(_name: str) -> dict[str, Any]:
        return {"registrar": "R", "nameservers": [], "dnssec_signed": False, "raw": {}}

    monkeypatch.setattr("app.services.domain_refresh.lookup_domain", _lookup)
    h = await _admin(db_session)
    d = await _add(db_session, "iana-rdap.com", lookup_error="timeout", lookup_server="x.example")

    body = await _refresh(client, h, d)

    assert body["data_source"] == "rdap"
    assert body["lookup_error"] is None and body["lookup_server"] is None
    assert body["unpublished_fields"] == []
    assert server.queries == []


async def test_rename_forgets_the_old_attempt(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois
) -> None:
    h = await _admin(db_session)
    d = await _add(db_session, "example.eu")
    await _refresh(client, h, d)

    r = await client.put(f"/api/v1/domains/{d.id}", json={"name": "nic.io"}, headers=h)

    assert r.status_code == 200, r.text
    assert r.json()["lookup_error"] is None
    assert r.json()["next_check_at"] is None


async def test_expiry_alert_fires_on_a_whois_date(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois
) -> None:
    from app.models.alerts import AlertRule
    from app.services.alerts import _matching_domain_expiring_subjects

    soon = (datetime.now(UTC) + timedelta(days=10)).strftime("%Y-%m-%dT00:00:00Z")
    server.answers["nic.io"] = _sample("io").replace("2027-05-01T00:00:02Z", soon)
    h = await _admin(db_session)
    d = await _add(db_session, "nic.io")

    body = await _refresh(client, h, d)
    assert body["whois_state"] == "expiring"
    rule = AlertRule(name="x", rule_type="domain_expiring", severity="warning", threshold_days=30)
    matches = await _matching_domain_expiring_subjects(db_session, rule, datetime.now(UTC))
    assert [m[1] for m in matches] == ["nic.io"]


async def test_sweep_spreads_a_registry_over_ticks(
    db_session: AsyncSession, server: FakeWhois, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.tasks.domain_whois_refresh as task_mod

    @asynccontextmanager
    async def _session() -> Any:
        yield db_session

    monkeypatch.setattr(task_mod, "task_session", _session)
    monkeypatch.setattr(task_mod, "_UNLISTED_PER_TLD_PER_SWEEP", 2)
    await _admin(db_session)
    for i in range(5):
        await _add(db_session, f"d{i}.io")

    summary = await task_mod._refresh_due_async()
    assert (summary["refreshed"], summary["deferred"]) == (2, 3)
    assert len(server.domain_queries) == 2
    summary = await task_mod._refresh_due_async()
    assert (summary["refreshed"], summary["deferred"]) == (2, 1)


async def test_sweep_with_the_module_off_sends_nothing(
    db_session: AsyncSession, server: FakeWhois, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.tasks.domain_whois_refresh as task_mod

    @asynccontextmanager
    async def _session() -> Any:
        yield db_session

    monkeypatch.setattr(task_mod, "task_session", _session)
    db_session.add(FeatureModule(id="network.domains", enabled=False))
    await _add(db_session, "nic.io")
    feature_modules.invalidate_cache()

    assert (await task_mod._refresh_due_async())["status"] == "skipped"
    assert server.queries == []


async def test_deferred_row_stays_due(
    db_session: AsyncSession, server: FakeWhois, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(whois, "MIN_GAP_SECONDS", 30.0)
    monkeypatch.setattr(whois, "MAX_TURN_WAIT_SECONDS", 0.05)
    await whois.lookup_domain("nic.io", "whois.nic.io")
    d = Domain(name="nic.io", whois_state="ok", registrar="Kept")
    db_session.add(d)
    await db_session.flush()
    now = datetime.now(UTC)

    result = await refresh_one_domain(d, interval_hours=24, now=now)

    assert result.lookup_error == "deferred"
    assert (d.whois_state, d.registrar, d.next_check_at) == ("ok", "Kept", now)


# ── Copilot ──────────────────────────────────────────────────────────


async def test_copilot_tools_return_the_same_fields(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois
) -> None:
    from app.services.ai.tools.network_modeling import ListDomainsArgs, list_domains
    from app.services.ai.tools.whois import LookupWhoisDomainArgs, lookup_whois_domain

    h = await _admin(db_session)
    d = await _add(db_session, "denic.de")
    body = await _refresh(client, h, d)

    row = (await list_domains(db_session, None, ListDomainsArgs()))[0]  # type: ignore[arg-type]
    for key in ("data_source", "unpublished_fields", "lookup_error", "whois_na_reason"):
        assert row[key] == body[key], key
    gap = _date(row["data_fetched_at"]) - _date(body["data_fetched_at"])
    assert abs(gap) < timedelta(milliseconds=1)

    out = await lookup_whois_domain(
        db_session, None, LookupWhoisDomainArgs(name="about.us")  # type: ignore[arg-type]
    )
    assert out["source"] == "whois"
    assert out["registrant_org"] == "Registry Services, LLC"
    assert out["unpublished_fields"] == []
    assert out["fetched_at"]

    server.mode = "silent"
    out = await lookup_whois_domain(
        db_session, None, LookupWhoisDomainArgs(name="nic.io")  # type: ignore[arg-type]
    )
    assert (out["lookup_error"], out["lookup_server"]) == ("empty", "whois.nic.io")


# ── what a registry may put in an answer ─────────────────────────────


@pytest.mark.parametrize("junk", ["\x00", "\x1b[31m", "\u202e", "\x08"])
def test_control_characters_never_reach_a_column(junk: str) -> None:
    """Postgres refuses NUL in text and JSONB, which would fail the whole
    sweep's commit; the others only disguise what a page shows."""
    text = _sample("io").replace("Internet Computer", f"Internet{junk}Computer")
    text = text.replace("serverDeleteProhibited https", f"server{junk}DeleteProhibited https")
    got = whois.parse_answer("io", "nic.io", text)
    assert all(c.isprintable() for c in got["registrant_org"])
    assert all(c.isprintable() for s in got["raw"]["status"] for c in s)


async def test_nul_in_an_answer_is_stored(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois
) -> None:
    server.answers["nic.io"] = _sample("io").replace("Internet Computer", "Internet\x00Computer")
    h = await _admin(db_session)
    body = await _refresh(client, h, await _add(db_session, "nic.io"))
    assert body["whois_state"] == "ok"
    assert body["registrant_org"] == "Internet Computer Bureau Ltd"


@pytest.mark.parametrize("named", ["a" * 300 + ".example", "whois.example:4343", "10.0.0.1"])
async def test_a_bad_server_name_from_iana_is_not_stored(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois, named: str
) -> None:
    """``lookup_server`` is 255 wide, and a TLD with no parser never reached the
    check made before dialling."""
    server.servers["eu"] = named
    h = await _admin(db_session)
    body = await _refresh(client, h, await _add(db_session, "europa.eu"))
    assert body["lookup_server"] in (None, "whois.iana.org")
    assert server.domain_queries == []


@pytest.mark.parametrize(
    "text",
    [
        "Your connection limit has been exceeded. Please slow down.\n",
        "% Error: 55000000002 Connection refused; access control limit reached.\n",
        "Number of allowed queries exceeded.\n",
    ],
)
def test_other_rate_refusals_are_recognised(text: str) -> None:
    with pytest.raises(whois.WhoisError) as err:
        whois.parse_answer("io", "nic.io", text)
    assert err.value.code == "rate_limited"


def test_a_year_that_overflows_in_utc_is_unreadable() -> None:
    text = _sample("io").replace("2027-05-01T00:00:02Z", "9999-12-31T23:59:59-01:00")
    with pytest.raises(whois.WhoisError) as err:
        whois.parse_answer("io", "nic.io", text)
    assert err.value.code == "unreadable"


@pytest.mark.parametrize("shown", ["xn--mnchen-3ya.de", "münchen.de"])
def test_de_idn_record(shown: str) -> None:
    text = _sample("de").replace("Domain: denic.de", f"Domain: {shown}")
    assert whois.parse_answer("de", "xn--mnchen-3ya.de", text)["nameservers"]


def test_de_idn_is_asked_for_in_ace_form() -> None:
    """DENIC answers ``Status: invalid`` to an A-label without ``ace``."""
    line = whois.REGISTRIES["de"].query_line
    assert line("xn--mnchen-3ya.de") == "-T dn,ace xn--mnchen-3ya.de"
    assert line("denic.de") == "-T dn denic.de"


@pytest.mark.parametrize("address", ["64:ff9b::a00:1", "64:ff9b::7f00:1"])
def test_nat64_of_a_private_address_is_refused(address: str) -> None:
    assert whois._address_allowed(address) is False


def test_nat64_of_a_public_address_is_allowed() -> None:
    assert whois._address_allowed("64:ff9b::5db8:d70e")


# ── one name, pressed again ──────────────────────────────────────────


async def test_a_second_refresh_at_once_asks_nothing(
    client: AsyncClient,
    db_session: AsyncSession,
    server: FakeWhois,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(whois, "MIN_REPEAT_SECONDS", 60)
    h = await _admin(db_session)
    d = await _add(db_session, "nic.io")
    first = await _refresh(client, h, d)

    again = [await _refresh(client, h, d) for _ in range(3)]

    assert len(server.domain_queries) == 1
    for body in again:
        for key in ("whois_state", "lookup_error", "data_fetched_at", "whois_last_checked_at"):
            assert body[key] == first[key], key


# ── the first lookup after an upgrade ────────────────────────────────


async def test_first_answer_is_not_a_dnssec_change(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois
) -> None:
    from sqlalchemy import select

    from app.models.alerts import AlertEvent, AlertRule
    from app.services.alerts import _evaluate_domain_transition_rule

    rule = AlertRule(name="d", rule_type="domain_dnssec_status_changed", severity="warning")
    db_session.add(rule)
    h = await _admin(db_session)
    d = await _add(db_session, "nic.me", whois_state="unreachable")

    async def _evaluate() -> None:
        await _evaluate_domain_transition_rule(
            db_session, rule, field_name="dnssec_signed", rule_label="DNSSEC", now=datetime.now(UTC)
        )
        await db_session.commit()

    await _evaluate()  # never looked up: nothing is known to change from
    await _refresh(client, h, d)
    await _evaluate()

    events = (await db_session.execute(select(AlertEvent))).scalars().all()
    assert [e.resolved_at is None for e in events] == [False]


# ── .co: the registry does not allow storing the data ────────────────


async def test_co_is_not_available_and_nothing_is_sent(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois
) -> None:
    h = await _admin(db_session)
    d = await _add(db_session, "example.co")

    body = await _refresh(client, h, d)

    assert "co" not in whois.REGISTRIES
    assert (body["whois_state"], body["whois_na_reason"]) == ("n/a", "whois_terms_forbid")
    assert body["lookup_error"] is None
    assert body["manual_refresh_only"] is False
    assert server.queries == []  # not even IANA


async def test_copilot_says_co_is_not_available(
    db_session: AsyncSession, server: FakeWhois
) -> None:
    from app.services.ai.tools.whois import LookupWhoisDomainArgs, lookup_whois_domain

    out = await lookup_whois_domain(
        db_session, None, LookupWhoisDomainArgs(name="example.co")  # type: ignore[arg-type]
    )

    assert out["whois_na_reason"] == "whois_terms_forbid"
    assert "do not allow" in out["detail"]
    assert "error" not in out
    assert server.queries == []


# ── .edu: only when a person asks ────────────────────────────────────


@pytest.mark.parametrize("name", ["mit.edu", " MIT.EDU. "])
async def test_copilot_does_not_ask_the_edu_registry(
    db_session: AsyncSession, server: FakeWhois, name: str
) -> None:
    """A tool call, from a model or an MCP client, is not a person's Refresh."""
    from app.services.ai.tools.whois import LookupWhoisDomainArgs, lookup_whois_domain

    out = await lookup_whois_domain(
        db_session, None, LookupWhoisDomainArgs(name=name)  # type: ignore[arg-type]
    )

    assert server.queries == []  # not even IANA
    assert out["manual_refresh_only"] is True
    assert "Refresh WHOIS" in out["detail"]
    assert "error" not in out


def _as_task(monkeypatch: pytest.MonkeyPatch, db: AsyncSession) -> Any:
    import app.tasks.domain_whois_refresh as task_mod

    @asynccontextmanager
    async def _session() -> Any:
        yield db

    monkeypatch.setattr(task_mod, "task_session", _session)
    return task_mod


async def test_only_edu_is_manual_only() -> None:
    assert [t for t, r in whois.REGISTRIES.items() if r.manual_only] == ["edu"]
    assert whois.is_manual_only("MIT.EDU.")
    assert not whois.is_manual_only("edu.example.io")


async def test_adding_an_edu_domain_looks_nothing_up(
    client: AsyncClient,
    db_session: AsyncSession,
    server: FakeWhois,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    task_mod = _as_task(monkeypatch, db_session)
    queued: list[str] = []
    monkeypatch.setattr(task_mod.refresh_one_domain_by_id, "delay", queued.append)
    h = await _admin(db_session)
    r = await client.post("/api/v1/domains", json={"name": "mit.edu"}, headers=h)
    assert r.status_code == 201, r.text

    for domain_id in queued:
        await task_mod._refresh_one_by_id_async(domain_id)
    body = (await client.get(f"/api/v1/domains/{r.json()['id']}", headers=h)).json()

    assert queued == [body["id"]]
    assert server.queries == []
    assert body["manual_refresh_only"] is True
    assert (body["whois_state"], body["whois_last_checked_at"]) == ("unknown", None)
    assert body["next_check_at"] is None and body["lookup_error"] is None


async def test_the_sweep_never_asks_about_edu(
    client: AsyncClient,
    db_session: AsyncSession,
    server: FakeWhois,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    task_mod = _as_task(monkeypatch, db_session)
    h = await _admin(db_session)
    d = await _add(db_session, "mit.edu")
    url = f"/api/v1/domains/{d.id}"

    summary = await task_mod._refresh_due_async()
    assert server.queries == []
    assert (summary["manual_only"], summary["refreshed"], summary["unreachable"]) == (1, 0, 0)
    # Not selected again on the next tick.
    assert (await task_mod._refresh_due_async())["scanned"] == 0

    first = await _refresh(client, h, d)  # a person asks
    assert server.domain_queries == [b"mit.edu\r\n"]
    d.next_check_at = None
    await db_session.commit()
    sent = len(server.queries)
    await task_mod._refresh_due_async()
    # The task shares the test's session; production gives the read its own.
    await db_session.refresh(d)
    body = (await client.get(url, headers=h)).json()

    assert len(server.queries) == sent
    for key in ("whois_state", "expires_at", "data_fetched_at", "whois_last_checked_at"):
        assert body[key] == first[key], key


async def test_a_batch_refresh_leaves_edu_unasked(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois
) -> None:
    h = await _admin(db_session)
    edu = await _add(db_session, "mit.edu")
    io = await _add(db_session, "nic.io")

    rows = []
    for d in (edu, io):
        r = await client.post(f"/api/v1/domains/{d.id}/refresh-whois?bulk=true", headers=h)
        assert r.status_code == 200, r.text
        rows.append(r.json())

    assert server.domain_queries == [b"nic.io\r\n"]
    assert [row["manual_refresh_only"] for row in rows] == [True, False]
    assert rows[0]["data_fetched_at"] is None


@pytest.mark.parametrize("days,state", [(10, "expiring"), (-1, "expired")])
async def test_old_edu_data_still_ages(
    db_session: AsyncSession,
    server: FakeWhois,
    monkeypatch: pytest.MonkeyPatch,
    days: int,
    state: str,
) -> None:
    task_mod = _as_task(monkeypatch, db_session)
    await _admin(db_session)
    read = datetime.now(UTC) - timedelta(days=200)
    d = await _add(
        db_session,
        "mit.edu",
        whois_state="ok",
        expires_at=datetime.now(UTC) + timedelta(days=days),
        data_source="whois",
        data_fetched_at=read,
        whois_last_checked_at=read,
    )

    await task_mod._refresh_due_async()
    await db_session.refresh(d)

    assert d.whois_state == state
    assert (d.data_fetched_at, d.whois_last_checked_at) == (read, read)
    assert server.queries == []


async def test_an_edu_row_from_before_whois_is_not_left_unreachable(
    db_session: AsyncSession, server: FakeWhois, monkeypatch: pytest.MonkeyPatch
) -> None:
    task_mod = _as_task(monkeypatch, db_session)
    await _admin(db_session)
    old = await _add(db_session, "mit.edu", whois_state="unreachable")
    failed = await _add(
        db_session, "old.edu", whois_state="unreachable", lookup_error="connect_timeout"
    )

    await task_mod._refresh_due_async()
    await db_session.refresh(old)
    await db_session.refresh(failed)

    assert old.whois_state == "unknown"
    # A failed Refresh is a fact about that attempt: the sweep leaves it.
    assert (failed.whois_state, failed.lookup_error) == ("unreachable", "connect_timeout")


async def test_the_sweep_still_looks_up_the_other_registries(
    db_session: AsyncSession, server: FakeWhois, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rows kept across the upgrade start being asked without anyone's action."""
    task_mod = _as_task(monkeypatch, db_session)
    await _admin(db_session)
    for name in ("nic.io", "about.us", "nic.me", "denic.de", "mit.edu", "example.co"):
        await _add(db_session, name, whois_state="unreachable")

    await task_mod._refresh_due_async()

    assert sorted(server.domain_queries) == sorted(
        [b"nic.io\r\n", b"about.us\r\n", b"nic.me\r\n", b"-T dn denic.de\r\n"]
    )


async def test_alerts_on_old_edu_data_say_when_it_was_read(db_session: AsyncSession) -> None:
    from app.models.alerts import AlertRule
    from app.services.alerts import (
        _matching_domain_drift_subjects,
        _matching_domain_expiring_subjects,
    )

    now = datetime.now(UTC)
    for name in ("mit.edu", "nic.io"):
        await _add(
            db_session,
            name,
            expires_at=now + timedelta(days=10),
            nameserver_drift=True,
            data_source="whois",
            data_fetched_at=datetime(2026, 1, 2, 3, 4, tzinfo=UTC),
        )
    rule = AlertRule(name="x", rule_type="domain_expiring", severity="warning", threshold_days=30)

    for matches in (
        await _matching_domain_expiring_subjects(db_session, rule, now),
        await _matching_domain_drift_subjects(db_session, rule),
    ):
        messages = {m[1]: m[2] for m in matches}
        assert "Read from the registry on 2026-01-02" in messages["mit.edu"]
        assert "only by Refresh WHOIS" in messages["mit.edu"]
        assert "Read from the registry" not in messages["nic.io"]


async def test_renaming_to_edu_drops_the_old_names_facts(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois
) -> None:
    h = await _admin(db_session)
    d = await _add(db_session, "nic.io")
    await _refresh(client, h, d)

    r = await client.put(f"/api/v1/domains/{d.id}", json={"name": "mit.edu"}, headers=h)

    assert r.status_code == 200, r.text
    body = r.json()
    for key in ("registrar", "expires_at", "data_source", "data_fetched_at", "whois_data"):
        assert body[key] is None, key
    assert (body["whois_state"], body["actual_nameservers"]) == ("unknown", [])


async def test_edu_behind_an_rdap_service_is_on_the_schedule(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Were .edu to gain RDAP, its stored answers would be scheduled ones."""
    h = await _admin(db_session)
    d = await _add(db_session, "mit.edu", data_source="rdap")
    body = (await client.get(f"/api/v1/domains/{d.id}", headers=h)).json()
    assert body["manual_refresh_only"] is False


# ── registry RDAP servers IANA does not list (.io, .de) ──────────────


class FakeRdap:
    """Stored answers in place of the two registries' RDAP servers."""

    def __init__(self) -> None:
        self.requests: list[str] = []
        self.status = 200
        self.media = "application/rdap+json"
        self.body: bytes | None = None
        self.headers: dict[str, str] = {}
        self.error: type[httpx.TransportError] | None = None

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(str(request.url))
        if self.error is not None:
            raise self.error("boom", request=request)
        body = self.body
        if body is None:
            stored = {"nic.io": "io", "denic.de": "de", "unsigned.de": "de-unsigned"}
            body = _rdap(stored[request.url.path.rsplit("/", 1)[1]])
        headers = {"content-type": self.media, **self.headers}
        return httpx.Response(self.status, content=body, headers=headers)


@pytest.fixture
def registry(monkeypatch: pytest.MonkeyPatch) -> FakeRdap:
    fake = FakeRdap()
    monkeypatch.setattr(registry_rdap, "_transport", lambda: httpx.MockTransport(fake.handle))
    return fake


async def test_io_is_read_from_the_registrys_rdap_server(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois, registry: FakeRdap
) -> None:
    h = await _admin(db_session)
    d = await _add(db_session, "nic.io")

    body = await _refresh(client, h, d)

    assert registry.requests == ["https://rdap.identitydigital.services/rdap/domain/nic.io"]
    assert server.queries == []
    assert (body["data_source"], body["lookup_server"], body["lookup_error"]) == (
        "rdap",
        "rdap.identitydigital.services",
        None,
    )
    over_whois = whois.parse_answer("io", "nic.io", _sample("io"))
    for key in ("registrar", "registrant_org"):
        assert body[key] == over_whois[key], key
    assert _date(body["expires_at"]).date() == over_whois["expires_at"].date()
    assert body["actual_nameservers"] == over_whois["nameservers"]
    assert body["dnssec_signed"] is False
    assert body["whois_state"] == "ok"
    assert body["unpublished_fields"] == []
    # Parsed facts only: no contact detail of the payload is stored.
    stored = json.dumps(body["whois_data"])
    for secret in ("Placeholder", "example.invalid", "tel:", "vcard"):
        assert secret not in stored, secret
    # Not more than daily, whatever the interval.
    gap = _date(body["next_check_at"]) - _date(body["whois_last_checked_at"])
    assert gap >= timedelta(hours=24)


@pytest.mark.parametrize("name,signed", [("denic.de", True), ("unsigned.de", False)])
async def test_de_over_rdap_keeps_what_it_does_not_publish(
    client: AsyncClient,
    db_session: AsyncSession,
    server: FakeWhois,
    registry: FakeRdap,
    name: str,
    signed: bool,
) -> None:
    h = await _admin(db_session)
    d = await _add(
        db_session,
        name,
        registrar="Kept Registrar",
        registrant_org="Kept Org",
        expires_at=datetime(2030, 1, 1, tzinfo=UTC),
        dnssec_signed=not signed,
    )

    body = await _refresh(client, h, d)

    assert server.queries == []
    assert body["data_source"] == "rdap"
    assert body["lookup_server"] == "rdap.denic.de"
    assert body["registrar"] == "Kept Registrar"
    assert body["registrant_org"] == "Kept Org"
    assert body["expires_at"].startswith("2030-01-01")
    assert set(body["unpublished_fields"]) == {
        "registrar",
        "registrant_org",
        "registered_at",
        "expires_at",
    }
    # DENIC sends the key and no flag; an unsigned name has no secureDNS.
    assert body["dnssec_signed"] is signed
    assert len(body["actual_nameservers"]) >= 2
    assert not any(ns.endswith(".") for ns in body["actual_nameservers"])


async def test_a_row_filled_over_whois_moves_to_rdap(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois, registry: FakeRdap
) -> None:
    h = await _admin(db_session)
    d = await _add(db_session, "nic.io")
    registry.error = httpx.ConnectError
    before = await _refresh(client, h, d)
    assert before["data_source"] == "whois"

    registry.error = None
    whois.reset_caches()
    after = await _refresh(client, h, d)

    assert after["data_source"] == "rdap"
    assert after["lookup_server"] == "rdap.identitydigital.services"
    for key in ("registrar", "registrant_org", "actual_nameservers", "dnssec_signed"):
        assert after[key] == before[key], key
    assert _date(after["expires_at"]).date() == _date(before["expires_at"]).date()


@pytest.mark.parametrize(
    "change",
    [
        {"error": httpx.ConnectError},
        {"error": httpx.ConnectTimeout},
        {"error": httpx.ReadTimeout},
        {"status": 403},
        {"status": 500},
        {"status": 302, "headers": {"location": "https://elsewhere.example/domain/nic.io"}},
        {"status": 404, "media": "text/html", "body": b"<html>moved</html>"},
        {"body": b"not json"},
        {"body": b"[" * 30000},
        {"body": b'{"objectClassName": "domain", "ldhName": "other.io"}'},
        {"body": b'{"objectClassName": "domain", "ldhName": "nic.io"}'},
        {"body": b"x" * (64 * 1024 + 1)},
    ],
    ids=[
        "refused",
        "connect-timeout",
        "read-timeout",
        "403",
        "500",
        "redirect",
        "html-404",
        "not-json",
        "nested",
        "other-name",
        "partial",
        "too-large",
    ],
)
async def test_whois_is_the_fallback(
    client: AsyncClient,
    db_session: AsyncSession,
    server: FakeWhois,
    registry: FakeRdap,
    monkeypatch: pytest.MonkeyPatch,
    change: dict[str, Any],
) -> None:
    # The per-name floor must not stop the second protocol of one refresh.
    monkeypatch.setattr(whois, "MIN_REPEAT_SECONDS", 60)
    for key, value in change.items():
        setattr(registry, key, value)
    h = await _admin(db_session)
    d = await _add(db_session, "nic.io")

    body = await _refresh(client, h, d)

    assert len(registry.requests) == 1, "the redirect is not followed"
    assert server.domain_queries == [b"nic.io\r\n"]
    assert (body["data_source"], body["lookup_server"]) == ("whois", "whois.nic.io")
    assert body["whois_state"] == "ok"


async def test_no_such_domain_is_not_asked_again_over_whois(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois, registry: FakeRdap
) -> None:
    h = await _admin(db_session)
    d = await _add(db_session, "nic.io")
    first = await _refresh(client, h, d)

    registry.status, registry.body = 404, _rdap("nf-io")
    body = await _refresh(client, h, d)

    assert server.queries == []
    assert body["whois_state"] == "unreachable"
    assert body["lookup_error"] == "not_found"
    assert body["lookup_server"] == "rdap.identitydigital.services"
    for key in ("registrar", "expires_at", "actual_nameservers", "data_source"):
        assert body[key] == first[key], key


async def test_iana_wins_once_it_lists_the_tld(
    client: AsyncClient,
    db_session: AsyncSession,
    server: FakeWhois,
    registry: FakeRdap,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _bootstrap() -> dict[str, str]:
        return {"io": "https://rdap.example/"}

    async def _none(_name: str) -> None:
        return None

    monkeypatch.setattr(rdap, "_get_bootstrap", _bootstrap)
    monkeypatch.setattr("app.services.domain_refresh.lookup_domain", _none)
    h = await _admin(db_session)
    d = await _add(db_session, "nic.io")

    body = await _refresh(client, h, d)

    assert registry.requests == [] and server.queries == []
    assert body["whois_state"] == "unreachable"


async def test_us_is_never_asked_over_rdap(
    client: AsyncClient, db_session: AsyncSession, server: FakeWhois, registry: FakeRdap
) -> None:
    h = await _admin(db_session)
    d = await _add(db_session, "about.us")

    body = await _refresh(client, h, d)

    assert registry.requests == []
    assert body["data_source"] == "whois"


async def test_a_registry_rdap_server_on_a_private_address_is_not_contacted(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dialled: list[str] = []

    async def _private(_host: str) -> list[str]:
        return ["10.1.2.3"]

    async def _connect(*args: Any, **_kw: Any) -> Any:
        dialled.append(str(args))
        raise OSError("no")

    # The real transport, with only name resolution swapped.
    monkeypatch.undo()
    monkeypatch.setattr(whois, "_redis", _connect)
    monkeypatch.setattr(whois, "_resolve", _private)
    whois.reset_caches()

    with pytest.raises(whois.WhoisError) as exc:
        await registry_rdap.lookup_domain("nic.io")

    assert exc.value.code == "blocked_address"
    assert not any("10.1.2.3" in d for d in dialled)


async def test_rdap_is_held_to_the_per_name_floor_and_the_rate_back_off(
    client: AsyncClient,
    db_session: AsyncSession,
    server: FakeWhois,
    registry: FakeRdap,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(whois, "MIN_REPEAT_SECONDS", 60)
    h = await _admin(db_session)
    d = await _add(db_session, "nic.io")
    first = await _refresh(client, h, d)
    again = await _refresh(client, h, d)

    assert len(registry.requests) == 1 and server.queries == []
    assert again["whois_last_checked_at"] == first["whois_last_checked_at"]

    monkeypatch.setattr(whois, "MIN_REPEAT_SECONDS", 0)
    registry.status = 429
    refused = await _refresh(client, h, d)
    await _refresh(client, h, d)

    assert len(registry.requests) == 2, "left alone after the refusal"
    assert server.queries == [], "a rate refusal is not taken to WHOIS"
    assert (refused["whois_state"], refused["lookup_error"]) == ("unreachable", "rate_limited")
    assert (refused["registrar"], refused["expires_at"]) == (
        first["registrar"],
        first["expires_at"],
    )
    assert await whois.backoff_seconds("rdap.identitydigital.services") > 0


async def test_sweep_spreads_an_rdap_registry_over_ticks(
    db_session: AsyncSession,
    server: FakeWhois,
    registry: FakeRdap,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.tasks.domain_whois_refresh as task_mod

    _as_task(monkeypatch, db_session)
    monkeypatch.setattr(task_mod, "_UNLISTED_PER_TLD_PER_SWEEP", 2)
    registry.status, registry.body = 404, _rdap("nf-io")
    await _admin(db_session)
    for i in range(3):
        await _add(db_session, f"d{i}.io")

    summary = await task_mod._refresh_due_async()

    assert (summary["refreshed"], summary["deferred"]) == (2, 1)
    assert len(registry.requests) == 2


async def test_copilot_reads_io_from_the_registrys_rdap_server(
    db_session: AsyncSession, server: FakeWhois, registry: FakeRdap
) -> None:
    from app.services.ai.tools.whois import LookupWhoisDomainArgs, lookup_whois_domain

    out = await lookup_whois_domain(
        db_session, None, LookupWhoisDomainArgs(name="nic.io")  # type: ignore[arg-type]
    )

    assert out["source"] == "rdap"
    assert out["registrant_org"] == "Internet Computer Bureau Ltd"
    assert server.queries == []

    registry.status, registry.body = 404, _rdap("nf-io")
    whois.reset_caches()
    out = await lookup_whois_domain(
        db_session, None, LookupWhoisDomainArgs(name="nic.io")  # type: ignore[arg-type]
    )
    assert (out["lookup_error"], out["lookup_server"]) == (
        "not_found",
        "rdap.identitydigital.services",
    )


async def test_an_iana_rdap_payload_cannot_pass_for_a_parsed_record(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = {"source": "rdap", "unpublished": ["expires_at"], "ldhName": "a.com"}

    async def _get(self: Any, url: str, **_kw: Any) -> httpx.Response:
        return httpx.Response(200, json=payload, request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx.AsyncClient, "get", _get)

    result = await rdap.lookup_domain("a.com")

    assert result is not None
    assert "source" not in result["raw"] and "unpublished" not in result["raw"]
