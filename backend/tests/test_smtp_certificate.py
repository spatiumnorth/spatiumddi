"""Email targets check the mail server's certificate and host name.

Every case talks to a real TLS SMTP server in this process, with
certificates made here, so the checks are the ones the ssl module performs.
"""

from __future__ import annotations

import contextlib
import ipaddress
import socket
import ssl
import threading
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.services import alerts
from app.services import audit_forward as svc

from .test_forward_target_secrets_at_rest import _TARGETS, _admin

_MODES = ("starttls", "ssl")


@dataclass
class _Cert:
    pem: str
    key_pem: str
    cert: x509.Certificate
    key: ec.EllipticCurvePrivateKey


def _make_cert(
    cn: str,
    *,
    issuer: _Cert | None = None,
    ca: bool = False,
    dns: tuple[str, ...] = (),
    ips: tuple[str, ...] = (),
    expired: bool = False,
) -> _Cert:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.cert.subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=30))
        .not_valid_after(now - timedelta(days=1) if expired else now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    names: list[x509.GeneralName] = [x509.DNSName(n) for n in dns]
    names += [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    cert = builder.sign(issuer.key if issuer else key, hashes.SHA256())
    return _Cert(
        pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
        key_pem=key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
        cert=cert,
        key=key,
    )


@dataclass
class _Server:
    port: int
    commands: list[str] = field(default_factory=list)
    messages: list[str] = field(default_factory=list)


def _talk(conn: socket.socket, ctx: ssl.SSLContext, mode: str, server: _Server) -> None:
    if mode == "ssl":
        conn = ctx.wrap_socket(conn, server_side=True)
    reader = conn.makefile("rb")

    def say(line: str) -> None:
        conn.sendall(f"{line}\r\n".encode())

    say("220 test ESMTP")
    while line := reader.readline():
        verb = line.decode().split(" ")[0].strip().upper()
        server.commands.append(verb)
        if verb == "EHLO":
            say("250-test")
            say("250-STARTTLS" if mode == "starttls" else "250-8BITMIME")
            say("250 AUTH PLAIN")
        elif verb == "STARTTLS":
            say("220 go ahead")
            conn = ctx.wrap_socket(conn, server_side=True)
            reader = conn.makefile("rb")
        elif verb == "AUTH":
            say("235 ok")
        elif verb == "DATA":
            say("354 send it")
            data = []
            while (part := reader.readline()) not in (b".\r\n", b""):
                data.append(part.decode())
            server.messages.append("".join(data))
            say("250 queued")
        elif verb == "QUIT":
            say("221 bye")
            return
        else:
            say("250 ok")


@contextlib.contextmanager
def _mail_server(cert: _Cert, mode: str, tmp_path: Any) -> Iterator[_Server]:
    certfile = tmp_path / f"{uuid.uuid4().hex}.pem"
    certfile.write_text(cert.pem + cert.key_pem)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile)
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.1)
    server = _Server(port=listener.getsockname()[1])
    stop = threading.Event()

    def handle(conn: socket.socket) -> None:
        conn.settimeout(10)
        # A client that refuses the certificate just hangs up.
        with contextlib.suppress(OSError), conn:
            _talk(conn, ctx, mode, server)

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        stop.set()
        thread.join()
        listener.close()


def _body(port: int, mode: str, **extra: Any) -> dict[str, Any]:
    return {
        "name": f"mail-{uuid.uuid4().hex[:6]}",
        "kind": "smtp",
        "smtp_host": "localhost",
        "smtp_port": port,
        "smtp_security": mode,
        "smtp_username": "svc",
        "smtp_password": "stored-pw",
        "smtp_from_address": "ddi@example.com",
        "smtp_to_addresses": ["ops@example.com"],
        **extra,
    }


async def _test_target(client: AsyncClient, db: AsyncSession, body: dict) -> tuple[int, str]:
    h = await _admin(db)
    created = await client.post(_TARGETS, headers=h, json=body)
    assert created.status_code == 201, created.text
    r = await client.post(f"{_TARGETS}/{created.json()['id']}/test", headers=h)
    return r.status_code, str(r.json().get("detail", ""))


def _assert_nothing_sent(server: _Server) -> None:
    assert not server.messages
    assert "AUTH" not in server.commands and "MAIL" not in server.commands


_PREFIX = "delivery failed: The mail server's certificate could not be verified: "


@pytest.mark.parametrize("mode", _MODES)
async def test_self_signed_is_refused_and_says_what_to_do(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Any, mode: str
) -> None:
    cert = _make_cert("localhost", dns=("localhost",))
    with _mail_server(cert, mode, tmp_path) as server:
        status, detail = await _test_target(client, db_session, _body(server.port, mode))
    assert status == 502, detail
    assert detail.startswith(_PREFIX + "unknown CA")
    assert "CA Certificate field" in detail
    _assert_nothing_sent(server)


@pytest.mark.parametrize("mode", _MODES)
async def test_self_signed_is_accepted_when_given_as_the_ca(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Any, mode: str
) -> None:
    cert = _make_cert("localhost", dns=("localhost",))
    with _mail_server(cert, mode, tmp_path) as server:
        status, detail = await _test_target(
            client, db_session, _body(server.port, mode, ca_cert_pem=cert.pem)
        )
    assert status == 200, detail
    assert server.messages and "AUTH" in server.commands


@pytest.mark.parametrize("mode", _MODES)
async def test_private_ca_with_and_without_the_ca(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Any, mode: str
) -> None:
    ca = _make_cert("Test Root", ca=True)
    leaf = _make_cert("localhost", issuer=ca, dns=("localhost",))
    with _mail_server(leaf, mode, tmp_path) as server:
        status, detail = await _test_target(client, db_session, _body(server.port, mode))
        assert status == 502 and detail.startswith(_PREFIX + "unknown CA"), detail
        _assert_nothing_sent(server)
        status, detail = await _test_target(
            client, db_session, _body(server.port, mode, ca_cert_pem=ca.pem)
        )
    assert status == 200, detail
    assert server.messages


async def test_wrong_ca_in_the_field_is_named(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Any
) -> None:
    ca, other = _make_cert("Test Root", ca=True), _make_cert("Other Root", ca=True)
    leaf = _make_cert("localhost", issuer=ca, dns=("localhost",))
    with _mail_server(leaf, "ssl", tmp_path) as server:
        status, detail = await _test_target(
            client, db_session, _body(server.port, "ssl", ca_cert_pem=other.pem)
        )
    assert status == 502
    assert "not signed by the CA in this target's CA Certificate field" in detail


@pytest.mark.parametrize("mode", _MODES)
@pytest.mark.parametrize(
    ("host", "names", "says"),
    [
        ("localhost", ("mail.example.test",), "it was not issued for 'localhost'"),
        ("127.0.0.1", ("localhost",), "SMTP Host is the IP address 127.0.0.1"),
    ],
)
async def test_wrong_name_is_refused(
    client: AsyncClient,
    db_session: AsyncSession,
    tmp_path: Any,
    mode: str,
    host: str,
    names: tuple[str, ...],
    says: str,
) -> None:
    ca = _make_cert("Test Root", ca=True)
    leaf = _make_cert("mail", issuer=ca, dns=names)
    with _mail_server(leaf, mode, tmp_path) as server:
        status, detail = await _test_target(
            client, db_session, _body(server.port, mode, smtp_host=host, ca_cert_pem=ca.pem)
        )
    assert status == 502, detail
    assert detail.startswith(_PREFIX + "name mismatch") and says in detail
    _assert_nothing_sent(server)


async def test_ip_host_is_accepted_when_the_certificate_lists_it(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Any
) -> None:
    cert = _make_cert("relay", ips=("127.0.0.1",))
    with _mail_server(cert, "starttls", tmp_path) as server:
        status, detail = await _test_target(
            client,
            db_session,
            _body(server.port, "starttls", smtp_host="127.0.0.1", ca_cert_pem=cert.pem),
        )
    assert status == 200, detail


@pytest.mark.parametrize("mode", _MODES)
async def test_expired_is_refused(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Any, mode: str
) -> None:
    ca = _make_cert("Test Root", ca=True)
    leaf = _make_cert("localhost", issuer=ca, dns=("localhost",), expired=True)
    with _mail_server(leaf, mode, tmp_path) as server:
        status, detail = await _test_target(
            client, db_session, _body(server.port, mode, ca_cert_pem=ca.pem)
        )
    assert status == 502, detail
    assert detail.startswith(_PREFIX + "it has expired")
    _assert_nothing_sent(server)


async def test_alert_delivery_uses_the_stored_ca(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Any
) -> None:
    """Alerts load their targets from the table, not from the Test path."""
    ca = _make_cert("Test Root", ca=True)
    leaf = _make_cert("localhost", issuer=ca, dns=("localhost",))
    rule = SimpleNamespace(
        id=uuid.uuid4(),
        name="r",
        rule_type="t",
        notify_syslog=False,
        notify_webhook=False,
        notify_smtp=True,
    )
    event = SimpleNamespace(
        id=uuid.uuid4(),
        severity="critical",
        fired_at=datetime.now(UTC),
        subject_type="subnet",
        subject_id="x",
        subject_display="x",
        message="alert-marker",
    )
    h = await _admin(db_session)
    with _mail_server(leaf, "starttls", tmp_path) as server:
        body = _body(server.port, "starttls", ca_cert_pem=ca.pem)
        created = await client.post(_TARGETS, headers=h, json=body)
        assert created.status_code == 201, created.text
        targets = await svc._load_targets()  # noqa: SLF001
        sent = await alerts._deliver(rule, event, targets)  # type: ignore[arg-type]  # noqa: SLF001
        assert sent == (False, False, True)
        assert any("alert-marker" in m for m in server.messages)
    with _mail_server(_make_cert("localhost", dns=("localhost",)), "starttls", tmp_path) as bad:
        targets = [{**t, "smtp_port": bad.port} for t in targets]
        sent = await alerts._deliver(rule, event, targets)  # type: ignore[arg-type]  # noqa: SLF001
    assert sent == (False, False, False)
    _assert_nothing_sent(bad)


async def test_plain_smtp_is_unchanged(
    client: AsyncClient, db_session: AsyncSession, tmp_path: Any
) -> None:
    cert = _make_cert("localhost")
    with _mail_server(cert, "starttls", tmp_path) as server:
        status, detail = await _test_target(client, db_session, _body(server.port, "none"))
    assert status == 200, detail
    assert "STARTTLS" not in server.commands


async def test_changing_or_clearing_the_ca_needs_the_password(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    first, second = _make_cert("One", ca=True), _make_cert("Two", ca=True)
    created = await client.post(_TARGETS, headers=h, json=_body(587, "starttls"))
    url = f"{_TARGETS}/{created.json()['id']}"
    # Setting, replacing and clearing the CA are all changes.
    for pem in (first.pem, second.pem, None):
        r = await client.put(url, headers=h, json={"ca_cert_pem": pem})
        assert r.status_code == 422, r.text
        assert "ca_cert_pem" in r.json()["detail"] and "smtp_password" in r.json()["detail"]
        r = await client.put(url, headers=h, json={"ca_cert_pem": pem, "smtp_password": "pw2"})
        assert r.status_code == 200, r.text
        # Sent again unchanged, it asks for nothing.
        r = await client.put(url, headers=h, json={"ca_cert_pem": pem})
        assert r.status_code == 200, r.text
    # A blank string is the same as no CA.
    r = await client.put(url, headers=h, json={"ca_cert_pem": ""})
    assert r.status_code == 200 and r.json()["ca_cert_pem"] is None, r.text


async def test_unreadable_ca_is_refused_at_save(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    r = await client.post(
        _TARGETS, headers=h, json=_body(587, "starttls", ca_cert_pem="not a certificate")
    )
    assert r.status_code == 422 and "PEM-encoded CA certificate" in r.text, r.text
    created = await client.post(_TARGETS, headers=h, json=_body(587, "starttls"))
    r = await client.put(
        f"{_TARGETS}/{created.json()['id']}",
        headers=h,
        json={"ca_cert_pem": "not a certificate", "smtp_password": "pw"},
    )
    assert r.status_code == 422 and "PEM-encoded CA certificate" in r.text, r.text


def test_context_requires_tls_1_2_and_checks_the_host_name() -> None:
    ctx = svc.mail_tls_context()
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


def test_password_is_not_in_a_certificate_message() -> None:
    reason = svc._failure_reason(  # noqa: SLF001
        svc.MailCertificateError("bad certificate for 'pw-marker'"), "pw-marker"
    )
    assert "pw-marker" not in reason
