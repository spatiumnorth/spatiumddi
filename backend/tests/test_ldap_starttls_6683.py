"""#6683 — LDAP StartTLS against a directory that refuses searches before a bind.

A small directory on a local socket answers as Active Directory / Samba do:
the rootDSE to anybody, everything else only after a bind. It records what it
was sent and whether TLS was up, so the tests also hold that no password goes
out in clear text.
"""

from __future__ import annotations

import datetime
import ipaddress
import socket
import ssl
import threading
from collections.abc import Iterator

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.core.auth.ldap import LDAPServiceError, authenticate_ldap
from app.core.auth.ldap import test_connection as probe_ldap
from app.core.crypto import encrypt_dict
from app.models.auth_provider import AuthProvider

SERVICE_PW = "service-pw-6683"
USER_PW = "user-pw-6683"
BASE = "OU=Users,DC=example,DC=com"

BIND_REQ, UNBIND_REQ, SEARCH_REQ, EXTENDED_REQ = 0x60, 0x42, 0x63, 0x77


def _tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 128:
        return bytes([tag, n]) + body
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def _split(data: bytes) -> tuple[int, bytes, bytes] | None:
    """(tag, body, rest) of the first BER element, or None if incomplete."""
    if len(data) < 2:
        return None
    length, start = data[1], 2
    if length & 0x80:
        count = length & 0x7F
        start = 2 + count
        length = int.from_bytes(data[2:start], "big")
    if len(data) < start + length:
        return None
    return data[0], data[start : start + length], data[start + length :]


def _result(msgid: bytes, tag: int, code: int = 0) -> bytes:
    body = _tlv(0x0A, bytes([code])) + _tlv(0x04, b"") + _tlv(0x04, b"")
    return _tlv(0x30, _tlv(0x02, msgid) + _tlv(tag, body))


def _entry(msgid: bytes, dn: str, attrs: dict[str, str]) -> bytes:
    listed = b"".join(
        _tlv(0x30, _tlv(0x04, k.encode()) + _tlv(0x31, _tlv(0x04, v.encode())))
        for k, v in attrs.items()
    )
    body = _tlv(0x04, dn.encode()) + _tlv(0x30, listed)
    return _tlv(0x30, _tlv(0x02, msgid) + _tlv(0x64, body))


class Directory:
    def __init__(self, context: ssl.SSLContext, *, ldaps: bool, refuse_starttls: bool) -> None:
        self.context = context
        self.ldaps = ldaps
        self.refuse_starttls = refuse_starttls
        #: (operation tag, was TLS up, raw request body)
        self.seen: list[tuple[int, bool, bytes]] = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        tls, bound, buf = False, False, b""
        try:
            conn.settimeout(10)
            if self.ldaps:
                conn = self.context.wrap_socket(conn, server_side=True)
                tls = True
            while True:
                message = _split(buf)
                if message is None:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                    continue
                _, body, buf = message
                _, msgid, rest = _split(body)  # type: ignore[misc]
                op, request, _ = _split(rest)  # type: ignore[misc]
                self.seen.append((op, tls, request))
                if op == UNBIND_REQ:
                    return
                if op == EXTENDED_REQ:
                    if self.refuse_starttls:
                        conn.sendall(_result(msgid, 0x78, 1))
                        continue
                    conn.sendall(_result(msgid, 0x78))
                    conn = self.context.wrap_socket(conn, server_side=True)
                    tls = True
                elif op == BIND_REQ:
                    bound = SERVICE_PW.encode() in request or USER_PW.encode() in request
                    conn.sendall(_result(msgid, 0x61, 0 if bound else 49))
                elif op == SEARCH_REQ:
                    base = _split(request)[1].decode()  # type: ignore[index]
                    if base == "":
                        conn.sendall(_entry(msgid, "", {"subschemaSubentry": "CN=Schema"}))
                    elif not bound:
                        conn.sendall(_result(msgid, 0x65, 1))  # operationsError
                        continue
                    elif base == BASE:
                        attrs = {"sAMAccountName": "alice", "mail": "alice@example.com"}
                        conn.sendall(_entry(msgid, f"CN=alice,{BASE}", attrs))
                    conn.sendall(_result(msgid, 0x65))
        except (OSError, ssl.SSLError):
            pass
        finally:
            conn.close()

    def passwords_in_clear(self) -> bool:
        return any(
            not tls and (SERVICE_PW.encode() in raw or USER_PW.encode() in raw)
            for _, tls, raw in self.seen
        )

    def binds(self) -> list[bool]:
        """For each bind received, whether TLS was up."""
        return [tls for op, tls, _ in self.seen if op == BIND_REQ]


@pytest.fixture(scope="module")
def tls_context(tmp_path_factory: pytest.TempPathFactory) -> ssl.SSLContext:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    pem = tmp_path_factory.mktemp("ldap6683") / "server.pem"
    pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + cert.public_bytes(serialization.Encoding.PEM)
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    return context


@pytest.fixture
def directory(tls_context: ssl.SSLContext) -> Iterator:
    started: list[Directory] = []

    def start(*, ldaps: bool = False, refuse_starttls: bool = False) -> Directory:
        d = Directory(tls_context, ldaps=ldaps, refuse_starttls=refuse_starttls)
        started.append(d)
        return d

    yield start
    for d in started:
        d.sock.close()


def _provider(d: Directory, **config: object) -> AuthProvider:
    return AuthProvider(
        name="corp",
        type="ldap",
        config={
            "host": "127.0.0.1",
            "port": d.port,
            "use_ssl": False,
            "start_tls": True,
            "tls_insecure": True,
            "bind_dn": "CN=svc,DC=example,DC=com",
            "user_base_dn": BASE,
            "user_filter": "(sAMAccountName={username})",
            **config,
        },
        secrets_encrypted=encrypt_dict({"bind_password": SERVICE_PW}),
    )


def test_starttls_test_connection_passes(directory) -> None:
    d = directory()
    report = probe_ldap(_provider(d), "alice", USER_PW)
    assert report["ok"], report
    assert report["details"]["user_bind"] == "ok"
    assert d.binds() == [True, True]
    # Nothing but the StartTLS request itself goes out before the encryption.
    assert {op for op, tls, _ in d.seen if not tls} == {EXTENDED_REQ}


def test_starttls_signs_a_person_in(directory) -> None:
    d = directory()
    result = authenticate_ldap(_provider(d), "alice", USER_PW)
    assert result is not None
    assert result.username == "alice"
    assert d.binds() == [True, True]
    assert not d.passwords_in_clear()


def test_refused_starttls_sends_no_password(directory) -> None:
    d = directory(refuse_starttls=True)
    assert not probe_ldap(_provider(d))["ok"]
    with pytest.raises(LDAPServiceError):
        authenticate_ldap(_provider(d), "alice", USER_PW)
    assert d.binds() == []


def test_untrusted_certificate_sends_no_password(directory) -> None:
    d = directory()
    provider = _provider(d, tls_insecure=False)
    assert not probe_ldap(provider)["ok"]
    with pytest.raises(LDAPServiceError):
        authenticate_ldap(provider, "alice", USER_PW)
    assert d.binds() == []


@pytest.mark.parametrize("ldaps", [False, True], ids=["plain", "ldaps"])
def test_plain_and_ldaps_still_work(directory, ldaps: bool) -> None:
    d = directory(ldaps=ldaps)
    provider = _provider(d, use_ssl=ldaps, start_tls=False)
    assert probe_ldap(provider)["ok"]
    assert authenticate_ldap(provider, "alice", USER_PW) is not None
    assert all(tls is ldaps for tls in d.binds())
