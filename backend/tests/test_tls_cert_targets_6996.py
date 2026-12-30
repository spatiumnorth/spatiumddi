"""TLS certificate targets: one bad target, withheld targets, edited targets.

#6996, #7022, #7023 and #6761. The only TLS server here is a stand-in inside the
test process; nothing connects anywhere else.
"""

from __future__ import annotations

import asyncio
import importlib
import ssl
import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from socketserver import BaseRequestHandler, ThreadingTCPServer
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from httpx import AsyncClient
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.config import settings
from app.core.security import create_access_token, hash_password
from app.models.alerts import AlertEvent, AlertRule
from app.models.auth import User
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.models.tls_cert import TLSCertProbe, TLSCertTarget
from app.services import alerts as alerts_svc
from app.services.nettools import socket_tools
from app.services.tls_cert import probe as probe_mod
from app.services.tls_cert.discovery import reconcile_discovered_targets
from app.services.tls_cert.probe import ProbeOutcome
from app.tasks import tls_certs as tasks

pytestmark = pytest.mark.asyncio

URL = "/api/v1/tls-certs"
# The package re-exports the APIRouter under the module's own name.
tls_router = importlib.import_module("app.api.v1.tls_certs.router")


# ── helpers ──────────────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def queued(monkeypatch) -> list[str]:
    """Immediate checks the router queued (no broker in tests)."""
    calls: list[str] = []

    async def _dispatch(_task: Any, target_id: str) -> None:
        calls.append(target_id)

    monkeypatch.setattr(tls_router, "dispatch", _dispatch)
    return calls


async def _auth(db: AsyncSession) -> dict[str, str]:
    u = User(
        username=f"a-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:6]}@x.com",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(u)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


def _outcome(fingerprint: str, subject: str = "old.example.com") -> ProbeOutcome:
    return ProbeOutcome(
        ok=True,
        error=None,
        identity={
            "serial": "1",
            "subject_cn": subject,
            "issuer_cn": f"CA {fingerprint}",
            "not_before": datetime.now(UTC) - timedelta(days=1),
            "not_after": datetime.now(UTC) + timedelta(days=200),
            "sans_json": [subject],
            "key_algo": "EC",
            "key_size": 256,
            "sig_algo": "ecdsa-with-SHA256",
            "chain_depth": 1,
            "chain_valid": True,
            "chain_error": None,
            "self_signed": False,
            "fingerprint_sha256": fingerprint,
        },
        hostname_matches=True,
        leaf_pem=None,
        chain_pem=None,
    )


def _overdue(hours: int) -> datetime:
    return datetime.now(UTC) - timedelta(hours=hours)


async def _reload(db: AsyncSession, target_id: Any) -> TLSCertTarget:
    row = await db.get(TLSCertTarget, uuid.UUID(str(target_id)), populate_existing=True)
    assert row is not None
    return row


@pytest.fixture
def tls_port(tmp_path: Path, monkeypatch) -> Iterator[int]:
    """A self-signed TLS server on loopback that every host name resolves to."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "good.example.com")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    pem = tmp_path / "server.pem"
    pem.write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem)

    class _Handler(BaseRequestHandler):
        def handle(self) -> None:
            try:
                with ctx.wrap_socket(self.request, server_side=True) as s:
                    s.recv(1)
            except OSError:
                pass

    server = ThreadingTCPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(probe_mod, "_resolve_safe_ip", lambda _h: ("127.0.0.1", None))
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


# ── #6996 ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "bad",
    [
        {"server_name": "www..example.com"},
        {"server_name": ".example.com"},
        {"server_name": "a" * 64 + ".example.com"},
        {"host": "stored..example.com"},
    ],
    ids=["two-dots", "leading-dot", "long-label", "bad-host"],
)
async def test_a_stored_bad_name_is_recorded_and_the_others_are_checked(
    db_session: AsyncSession, tls_port: int, bad: dict[str, str]
):
    broken = TLSCertTarget(
        **{"host": "broken.example.com", **bad}, port=tls_port, next_check_at=_overdue(2)
    )
    good = TLSCertTarget(host="good.example.com", port=tls_port, next_check_at=_overdue(1))
    db_session.add_all([broken, good])
    await db_session.commit()
    broken_id, good_id = broken.id, good.id

    result = await tasks._probe_due_async()

    assert result["scanned"] == 2
    good = await _reload(db_session, good_id)
    assert good.subject_cn == "good.example.com"
    broken = await _reload(db_session, broken_id)
    assert broken.state == "unreachable"
    assert "not a valid host name" in (broken.last_error or "")
    assert broken.next_check_at > datetime.now(UTC)


async def test_a_target_that_raises_does_not_end_the_sweep(db_session: AsyncSession, monkeypatch):
    rows = [
        TLSCertTarget(host=f"{name}.example.com", port=443, next_check_at=_overdue(hours))
        for name, hours in (("boom", 3), ("boom2", 2), ("fine", 1))
    ]
    db_session.add_all(rows)
    await db_session.commit()
    ids = [r.id for r in rows]

    def _fetch(host: str, *_a: Any) -> ProbeOutcome:
        if host.startswith("boom"):
            raise RuntimeError("kaboom")
        return _outcome("AA")

    monkeypatch.setattr(probe_mod, "fetch_endpoint", _fetch)
    result = await tasks._probe_due_async()

    assert (result["scanned"], result["errors"]) == (1, 2)
    for target_id in ids[:2]:
        row = await _reload(db_session, target_id)
        assert (row.state, row.last_error) == ("unreachable", "kaboom")
        assert row.next_check_at > datetime.now(UTC)
    assert (await _reload(db_session, ids[2])).fingerprint_sha256 == "AA"


@pytest.mark.parametrize(
    "name",
    [
        "www..example.com",
        ".example.com",
        ".",
        "a" * 64 + ".com",
        ".".join(["a" * 60] * 5)[:255],
        "two words.example.com",
    ],
)
async def test_a_bad_server_name_is_refused_at_both_doors(
    client: AsyncClient, db_session: AsyncSession, name: str
):
    h = await _auth(db_session)
    r = await client.post(URL, headers=h, json={"host": "a.example.com", "server_name": name})
    assert r.status_code == 422, r.text
    assert "server name" in r.text

    r = await client.post(URL, headers=h, json={"host": "a.example.com"})
    r = await client.put(f"{URL}/{r.json()['id']}", headers=h, json={"server_name": name})
    assert r.status_code == 422, r.text


@pytest.mark.parametrize("field", ["host", "port", "enabled"])
async def test_an_edit_cannot_empty_what_a_target_needs(
    client: AsyncClient, db_session: AsyncSession, field: str
):
    h = await _auth(db_session)
    r = await client.post(URL, headers=h, json={"host": "a.example.com", "port": 8443})
    target = r.json()["id"]
    r = await client.put(f"{URL}/{target}", headers=h, json={field: None})
    assert r.status_code == 422, r.text
    r = await client.get(f"{URL}/{target}", headers=h)
    assert (r.json()["host"], r.json()["port"], r.json()["enabled"]) == (
        "a.example.com",
        8443,
        True,
    )


@pytest.mark.parametrize(
    ("typed", "stored"),
    [
        ("", None),
        ("   ", None),
        ("WWW.Example.com.", "www.example.com"),
        ("bücher.example", "bücher.example"),
        ("my_svc.example.com", "my_svc.example.com"),
        ("2001:db8::1", "2001:db8::1"),
        ("192.0.2.7", "192.0.2.7"),
    ],
)
async def test_server_names_that_are_still_taken(
    client: AsyncClient, db_session: AsyncSession, typed: str, stored: str | None
):
    h = await _auth(db_session)
    r = await client.post(URL, headers=h, json={"host": "a.example.com", "server_name": typed})
    assert r.status_code == 201, r.text
    assert r.json()["server_name"] == stored


async def test_tls_cert_tool_answers_for_a_bad_server_name(monkeypatch):
    async def _resolved(_host: str) -> tuple[str, None]:
        return "127.0.0.1", None

    monkeypatch.setattr(socket_tools, "resolve_checked_target", _resolved)
    result = await socket_tools.inspect_tls_cert("a.example.com", 9, "www..example.com")
    assert result.ok is False
    assert result.error


# ── #7022 ────────────────────────────────────────────────────────────


async def test_withheld_targets_do_not_fill_the_batch(db_session: AsyncSession, monkeypatch):
    space = IPSpace(name="sp-7022")
    db_session.add(space)
    await db_session.flush()
    block = IPBlock(space_id=space.id, network="10.70.0.0/16", name="b")
    db_session.add(block)
    await db_session.flush()
    subnet = Subnet(
        space_id=space.id, block_id=block.id, network="10.70.22.0/24", do_not_probe=True
    )
    marked = [
        TLSCertTarget(host=f"10.70.22.{i}", port=443, next_check_at=_overdue(10))
        for i in range(1, 4)
    ]
    other = TLSCertTarget(host="other.example.com", port=443, next_check_at=_overdue(1))
    db_session.add_all([subnet, *marked, other])
    await db_session.commit()
    marked_ids, other_id = [m.id for m in marked], other.id
    edited = marked[0].modified_at

    asked: list[str] = []

    def _fetch(host: str, *_a: Any) -> ProbeOutcome:
        asked.append(host)
        return _outcome("AA")

    monkeypatch.setattr(probe_mod, "fetch_endpoint", _fetch)
    monkeypatch.setattr(tasks, "_MAX_PROBES_PER_SWEEP", len(marked))

    first = await tasks._probe_due_async()
    await tasks._probe_due_async()

    assert first["suppressed"] == 3
    assert asked == ["other.example.com"]
    assert (await _reload(db_session, other_id)).last_checked_at is not None
    row = await _reload(db_session, marked_ids[0])
    assert (row.last_checked_at, row.state, row.modified_at) == (None, "unknown", edited)
    # Back within minutes, so lifting the flag takes effect soon.
    assert row.next_check_at < datetime.now(UTC) + timedelta(hours=1)


# ── #7023 ────────────────────────────────────────────────────────────


async def _checked_target(
    client: AsyncClient, h: dict[str, str], monkeypatch, **body: Any
) -> dict[str, Any]:
    monkeypatch.setattr(probe_mod, "fetch_endpoint", lambda *_a: _outcome("OLD"))
    r = await client.post(URL, headers=h, json={"host": "old.example.com", **body})
    assert r.status_code == 201, r.text
    r = await client.post(f"{URL}/{r.json()['id']}/probe", headers=h)
    assert r.json()["state"] == "ok", r.text
    return r.json()


@pytest.mark.parametrize(
    "change",
    [
        {"host": "new.example.com"},
        {"host": "2001:db8::25"},
        {"port": 8443},
        {"server_name": "other.example.com"},
    ],
)
async def test_an_endpoint_change_drops_the_old_certificate(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch,
    queued: list[str],
    change: dict[str, Any],
):
    h = await _auth(db_session)
    target = await _checked_target(client, h, monkeypatch)
    queued.clear()

    r = await client.put(f"{URL}/{target['id']}", headers=h, json=change)

    assert r.status_code == 200, r.text
    row = r.json()
    assert row["state"] == "unknown"
    for field in ("subject_cn", "issuer_cn", "not_after", "fingerprint_sha256", "chain_valid"):
        assert row[field] is None, field
    assert row["sans_json"] == []
    assert row["last_checked_at"] is None and row["next_check_at"] is None
    assert queued == [target["id"]]
    r = await client.get(f"{URL}/{target['id']}/chain", headers=h)
    assert r.status_code == 404, r.text
    assert (await db_session.scalars(select(TLSCertProbe))).all() == []


async def test_an_edit_of_other_fields_keeps_the_result(
    client: AsyncClient, db_session: AsyncSession, monkeypatch, queued: list[str]
):
    h = await _auth(db_session)
    target = await _checked_target(client, h, monkeypatch)
    queued.clear()

    r = await client.put(
        f"{URL}/{target['id']}",
        headers=h,
        # The host re-sent as it is, in another case, is no change.
        json={"host": "OLD.example.com.", "display_name": "Shop", "interval_hours": 12},
    )

    assert r.json()["fingerprint_sha256"] == "OLD"
    assert r.json()["state"] == "ok"
    assert r.json()["next_check_at"] == target["next_check_at"]
    assert queued == []


async def test_two_endpoint_edits_in_a_row(
    client: AsyncClient, db_session: AsyncSession, monkeypatch
):
    h = await _auth(db_session)
    target = await _checked_target(client, h, monkeypatch)
    for change in ({"host": "new.example.com"}, {"host": "old.example.com"}):
        r = await client.put(f"{URL}/{target['id']}", headers=h, json=change)
        assert r.status_code == 200, r.text
    assert r.json()["state"] == "unknown"
    assert r.json()["fingerprint_sha256"] is None


async def test_no_alert_speaks_of_the_old_certificate_after_a_move(
    client: AsyncClient, db_session: AsyncSession, monkeypatch
):
    h = await _auth(db_session)
    changed = AlertRule(name="c", rule_type="tls_cert_changed", severity="warning")
    down = AlertRule(name="d", rule_type="tls_cert_unreachable", severity="warning")
    db_session.add_all([changed, down])
    await db_session.commit()
    target = await _checked_target(client, h, monkeypatch)
    await alerts_svc._evaluate_tls_cert_transition_rule(db_session, changed, datetime.now(UTC))
    stale = AlertEvent(
        rule_id=down.id,
        subject_type="tls_cert",
        subject_id=target["id"],
        subject_display="old.example.com",
        severity="warning",
        message="TLS endpoint old.example.com unreachable",
        fired_at=datetime.now(UTC),
        last_observed_value={"resolved_by": "manual"},
    )
    db_session.add(stale)
    await db_session.commit()
    stale_id = stale.id

    await client.put(f"{URL}/{target['id']}", headers=h, json={"host": "new.example.com"})
    monkeypatch.setattr(probe_mod, "fetch_endpoint", lambda *_a: _outcome("NEW"))
    await client.post(f"{URL}/{target['id']}/probe", headers=h)
    opened, *_ = await alerts_svc._evaluate_tls_cert_transition_rule(
        db_session, changed, datetime.now(UTC)
    )
    await db_session.commit()

    assert opened == 0
    closed = await db_session.get(AlertEvent, stale_id, populate_existing=True)
    assert closed.resolved_at is not None
    assert closed.last_observed_value["manual_cleared"] is True
    # A real swap on the new endpoint is still reported.
    monkeypatch.setattr(probe_mod, "fetch_endpoint", lambda *_a: _outcome("NEWER"))
    await client.post(f"{URL}/{target['id']}/probe", headers=h)
    opened, *_ = await alerts_svc._evaluate_tls_cert_transition_rule(
        db_session, changed, datetime.now(UTC)
    )
    assert opened == 1


async def test_a_host_changed_while_it_is_checked_keeps_nothing_of_the_old_one(
    client: AsyncClient, db_session: AsyncSession, monkeypatch
):
    h = await _auth(db_session)
    row = TLSCertTarget(host="old.example.com", port=443)
    db_session.add(row)
    await db_session.commit()
    target_id = row.id
    started, release = threading.Event(), threading.Event()

    def _fetch(*_a: Any) -> ProbeOutcome:
        started.set()
        release.wait(20)
        return _outcome("OLD")

    monkeypatch.setattr(probe_mod, "fetch_endpoint", _fetch)
    sweep = asyncio.create_task(tasks._probe_due_async())
    assert await asyncio.to_thread(started.wait, 20)
    try:
        r = await client.put(f"{URL}/{target_id}", headers=h, json={"host": "new.example.com"})
        assert r.status_code == 200, r.text
    finally:
        release.set()
    result = await sweep

    assert result["scanned"] == 0
    row = await _reload(db_session, target_id)
    assert (row.host, row.state, row.fingerprint_sha256) == ("new.example.com", "unknown", None)
    assert row.next_check_at is None
    assert (await db_session.scalars(select(TLSCertProbe))).all() == []


async def test_probe_now_of_a_target_deleted_meanwhile_is_a_404(
    client: AsyncClient, db_session: AsyncSession, monkeypatch
):
    h = await _auth(db_session)
    row = TLSCertTarget(host="gone.example.com", port=443)
    db_session.add(row)
    await db_session.commit()
    target_id = row.id

    async def _deleted_meanwhile(db: AsyncSession, target: TLSCertTarget, **kw: Any):
        engine = create_async_engine(settings.database_url, poolclass=NullPool)
        async with engine.begin() as other:
            await other.execute(delete(TLSCertTarget).where(TLSCertTarget.id == target_id))
        await engine.dispose()
        return await real(db, target, **kw)

    real = tls_router.probe_one
    monkeypatch.setattr(tls_router, "probe_one", _deleted_meanwhile)
    monkeypatch.setattr(probe_mod, "fetch_endpoint", lambda *_a, **_k: _outcome("X"))
    r = await client.post(f"{URL}/{target_id}/probe", headers=h)
    assert (r.status_code, r.json()["detail"]) == (404, "target not found")


# ── #6761 ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("sent", [{}, {"display_name": None}, {"display_name": "  "}])
async def test_a_target_made_without_a_name_has_none(
    client: AsyncClient, db_session: AsyncSession, sent: dict[str, Any]
):
    h = await _auth(db_session)
    r = await client.post(URL, headers=h, json={"host": "shpo.example.com", **sent})
    assert r.json()["display_name"] is None


@pytest.mark.parametrize(
    ("stored", "body", "expected"),
    [
        # The copy an earlier release stored follows the host.
        ("shpo.example.com", {}, None),
        # ... also from a client that sends every field back.
        ("shpo.example.com", {"display_name": "shpo.example.com"}, None),
        # A name somebody typed stays.
        ("Web shop", {}, "Web shop"),
        ("SHPO.example.com", {}, "SHPO.example.com"),
        ("shpo.example.com", {"display_name": "Web shop"}, "Web shop"),
        ("Web shop", {"display_name": ""}, None),
    ],
)
async def test_the_name_after_a_host_correction(
    client: AsyncClient,
    db_session: AsyncSession,
    stored: str,
    body: dict[str, Any],
    expected: str | None,
):
    h = await _auth(db_session)
    row = TLSCertTarget(host="shpo.example.com", port=443, display_name=stored)
    db_session.add(row)
    await db_session.commit()

    r = await client.put(f"{URL}/{row.id}", headers=h, json={"host": "shop.example.com", **body})

    assert r.status_code == 200, r.text
    assert r.json()["display_name"] == expected


async def test_discovery_stores_no_copy_of_the_host(db_session: AsyncSession):
    from app.models.dns import DNSRecord, DNSServerGroup, DNSZone

    group = DNSServerGroup(name="g-6761")
    db_session.add(group)
    await db_session.flush()
    zone = DNSZone(group_id=group.id, name="example.com.", auto_tls_probe=True)
    db_session.add(zone)
    await db_session.flush()
    db_session.add(
        DNSRecord(
            zone_id=zone.id,
            name="www",
            fqdn="www.example.com.",
            record_type="A",
            value="192.0.2.1",
        )
    )
    await db_session.flush()

    await reconcile_discovered_targets(db_session)
    await db_session.flush()

    row = (await db_session.scalars(select(TLSCertTarget))).one()
    assert (row.host, row.display_name) == ("www.example.com", None)
