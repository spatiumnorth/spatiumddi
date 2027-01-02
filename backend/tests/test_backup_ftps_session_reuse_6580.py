"""#6580: FTP over TLS with a server that wants the TLS session of the control connection.

FTP opens a second connection for every listing and every file. vsftpd and
ProFTPD, as they come, take it only when it resumes the TLS session of the
first one (RFC 4217, 10.2). These tests run the driver against a small FTP
server in this process that asks for the same.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import ipaddress
import socket
import ssl
import threading
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.services.backup.targets.base import BackupDestinationError
from app.services.backup.targets.ftp import FtpDestination

NAME = "spatiumddi-backup-20261231-020000.zip"
GONE = "spatiumddi-backup-20261230-020000.zip"
ARCHIVE = b"PK\x03\x04" + bytes(range(256)) * 1200  # more than one TLS record, and one buffer
REFUSED = "522 SSL connection failed; session reuse required"


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """One PEM file with a key and a certificate for 127.0.0.1."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ftps test")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False
        )
        .sign(key, hashes.SHA256())
    )
    pem = tmp_path_factory.mktemp("ftps") / "server.pem"
    pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + cert.public_bytes(serialization.Encoding.PEM)
    )
    return pem


class _FtpsServer:
    """An FTP server with ``AUTH TLS``, one thread for each control connection."""

    def __init__(self, pem: Path, version: ssl.TLSVersion, *, wants: bool, keeps: bool) -> None:
        """``wants``: refuse a data connection whose TLS session is a new one.
        ``keeps``: hand a session on to the data connections at all."""
        self.wants = wants
        self.files: dict[str, bytes] = {NAME: ARCHIVE}
        #: For each control connection: was each of its data connections resumed?
        self.resumed: list[list[bool]] = []
        self._control = self._context(pem, version)
        # Another context has other keys, so nothing it is shown can be resumed.
        self._data = self._control if keeps else self._context(pem, version)
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    @staticmethod
    def _context(pem: Path, version: ssl.TLSVersion) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = version
        context.load_cert_chain(pem)
        return context

    def close(self) -> None:
        self._listener.close()

    def _accept(self) -> None:
        with contextlib.suppress(OSError):  # closed at the end of the test
            while True:
                conn, _ = self._listener.accept()
                threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        with contextlib.suppress(OSError, ValueError), conn:
            self._talk(conn)

    def _talk(self, conn: socket.socket) -> None:
        conn.settimeout(20)
        resumed: list[bool] = []
        self.resumed.append(resumed)
        lines = conn.makefile("r", encoding="utf-8")
        where: Callable[[], socket.socket] | None = None
        renamed = ""
        start = 0

        def say(text: str) -> None:
            conn.sendall(f"{text}\r\n".encode())

        def open_data() -> ssl.SSLSocket | None:
            assert where is not None
            raw = where()
            raw.settimeout(20)
            data = self._data.wrap_socket(raw, server_side=True)  # refuses a plain connection
            resumed.append(bool(data.session_reused))
            if self.wants and not data.session_reused:
                if verb == "STOR":
                    receive(data)
                finish(data, REFUSED)
                return None
            return data

        def receive(data: ssl.SSLSocket) -> bytes:
            return b"".join(iter(lambda: data.recv(65536), b""))

        def finish(data: ssl.SSLSocket, answer: str = "226 done") -> None:
            with contextlib.suppress(OSError):
                data.unwrap()
            data.close()
            say(answer)

        say("220 ready")
        while line := lines.readline():
            verb, _, arg = line.rstrip("\r\n").partition(" ")
            name = arg.rsplit("/", 1)[-1]
            if verb == "AUTH":
                say("234 go on")
                conn = self._control.wrap_socket(conn, server_side=True)
                lines = conn.makefile("r", encoding="utf-8")
            elif verb == "USER":
                say("331 password")
            elif verb == "PASS":
                say("230 in")
            elif verb in ("PBSZ", "PROT", "TYPE", "CWD"):
                say("200 ok")
            elif verb == "PASV":
                door = socket.create_server(("127.0.0.1", 0))
                port = door.getsockname()[1]

                def accept(door: socket.socket = door) -> socket.socket:
                    door.settimeout(20)
                    with door:
                        return door.accept()[0]

                where = accept
                say(f"227 ok (127,0,0,1,{port >> 8},{port & 255})")
            elif verb == "PORT":
                *_, high, low = arg.split(",")
                address = ("127.0.0.1", (int(high) << 8) + int(low))
                where = lambda address=address: socket.create_connection(address)  # noqa: E731
                say("200 ok")
            elif verb == "STOR":
                say("150 send")
                if (data := open_data()) is not None:
                    self.files[name] = receive(data)
                    finish(data)
            elif verb == "REST":
                start = int(arg)
                say("350 from there")
            elif verb == "RETR" and name in self.files:
                say("150 here it is")
                if (data := open_data()) is not None:
                    data.sendall(self.files[name][start:])
                    finish(data)
            elif verb == "MLSD":
                say("150 here it is")
                if (data := open_data()) is not None:
                    for entry, body in self.files.items():
                        fact = f"type=file;size={len(body)};modify=20261231020000; {entry}\r\n"
                        data.sendall(fact.encode())
                    finish(data)
            elif verb == "SIZE" and name in self.files:
                say(f"213 {len(self.files[name])}")
            elif verb == "DELE" and name in self.files:
                del self.files[name]
                say("250 gone")
            elif verb == "RNFR" and name in self.files:
                renamed = name
                say("350 to?")
            elif verb == "RNTO":
                self.files[name] = self.files.pop(renamed)
                say("250 renamed")
            elif verb == "QUIT":
                say("221 bye")
                return
            else:
                say("550 no such file")


Serve = Callable[..., _FtpsServer]


@pytest.fixture
def serve(certificate: Path) -> Iterator[Serve]:
    servers: list[_FtpsServer] = []

    def start(version: ssl.TLSVersion, *, wants: bool = True, keeps: bool = True) -> _FtpsServer:
        servers.append(_FtpsServer(certificate, version, wants=wants, keeps=keeps))
        return servers[-1]

    yield start
    for server in servers:
        server.close()


def _config(server: _FtpsServer, **more: str) -> dict[str, Any]:
    return {
        "host": "127.0.0.1",
        "port": str(server.port),
        "username": "backup",
        "password": "a password",
        "remote_path": "/backups",
        "mode": "ftps_explicit",
        "verify_tls": "false",
        **more,
    }


TLS = pytest.mark.parametrize(
    "version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3], ids=["TLS1.2", "TLS1.3"]
)


async def _test(config: dict[str, Any]) -> None:
    answer = await FtpDestination().test_connection(config=config)
    assert answer["ok"], answer


async def _write(config: dict[str, Any]) -> None:
    await FtpDestination().write(config=config, filename=GONE, archive_bytes=ARCHIVE)


async def _list(config: dict[str, Any]) -> None:
    rows = await FtpDestination().list_archives(config=config)
    assert [(r.filename, r.size_bytes) for r in rows] == [(NAME, len(ARCHIVE))]


async def _download(config: dict[str, Any]) -> None:
    assert await FtpDestination().download(config=config, filename=NAME) == ARCHIVE


async def _delete_what_is_gone(config: dict[str, Any]) -> None:
    """550, no SIZE: the driver reads the listing to see that it is not there (#6597)."""
    await FtpDestination().delete(config=config, filename=GONE)


Operation = Callable[[dict[str, Any]], Awaitable[None]]
OPERATIONS: list[Operation] = [_test, _write, _list, _download, _delete_what_is_gone]


@TLS
@pytest.mark.parametrize("operation", OPERATIONS, ids=lambda o: o.__name__.strip("_"))
async def test_every_operation_resumes_the_session_the_server_asks_for(
    serve: Serve, version: ssl.TLSVersion, operation: Operation
) -> None:
    server = serve(version)
    await operation(_config(server))
    # One transfer for each control connection. With TLS 1.3 a server may take
    # a ticket once only (RFC 8446, C.4), and ftplib hands us the newest one.
    assert server.resumed == [[True]]


@TLS
async def test_the_archive_arrives_whole(serve: Serve, version: ssl.TLSVersion) -> None:
    server = serve(version)
    await _write(_config(server))
    assert server.files == {NAME: ARCHIVE, GONE: ARCHIVE}


@TLS
async def test_active_mode_resumes_it_too(serve: Serve, version: ssl.TLSVersion) -> None:
    server = serve(version)
    await _test(_config(server, passive="false"))
    assert server.resumed == [[True]]


@TLS
async def test_it_works_with_the_certificate_checked(
    serve: Serve, version: ssl.TLSVersion, certificate: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``verify_tls`` as it comes. The other tests turn it off."""
    server = serve(version)
    config = _config(server, verify_tls="true")
    with pytest.raises(BackupDestinationError, match="certificate verify failed"):
        await _write(config)
    monkeypatch.setenv("SSL_CERT_FILE", str(certificate))  # as if a known authority had signed it
    await _write(config)
    assert server.files == {NAME: ARCHIVE, GONE: ARCHIVE}


async def test_a_transfer_can_still_start_further_on(serve: Serve) -> None:
    """``rest``, a part of ``ftplib``'s method that this driver does not use today."""
    client = FtpDestination()._connect(_config(serve(ssl.TLSVersion.TLSv1_3)))
    got = bytearray()
    with client:
        client.retrbinary(f"RETR /backups/{NAME}", got.extend, rest=1000)
    assert bytes(got) == ARCHIVE[1000:]


@TLS
@pytest.mark.parametrize("keeps", [True, False], ids=["keeps-sessions", "keeps-none"])
async def test_a_server_that_does_not_ask_takes_it_as_well(
    serve: Serve, version: ssl.TLSVersion, keeps: bool
) -> None:
    server = serve(version, wants=False, keeps=keeps)
    for operation in OPERATIONS:
        server.files.pop(GONE, None)
        await operation(_config(server))
    assert server.resumed == [[keeps]] * len(OPERATIONS)


@TLS
async def test_a_refused_data_connection_is_still_an_error(
    serve: Serve, version: ssl.TLSVersion
) -> None:
    """A server that wants a session and cannot take one: nothing is called written."""
    server = serve(version, wants=True, keeps=False)
    with pytest.raises(BackupDestinationError, match=f"FTP write failed: {REFUSED}"):
        await _write(_config(server))
    answer = await FtpDestination().test_connection(config=_config(server))
    assert answer == {"ok": False, "error": f"ftp: {REFUSED}"}
    assert server.files == {NAME: ARCHIVE}
