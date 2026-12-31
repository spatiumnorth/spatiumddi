"""#6581: a WebDAV request that the server only redirected is not done.

A server behind a sign-in proxy answers a request it does not accept with a
redirect to its sign-in page, and that page answers 200. The driver read that
200 as "stored", "deleted" or as the archive itself. These tests run it
against a small WebDAV server in this process.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import ssl
import threading
from collections.abc import Awaitable, Callable, Iterator
from email.utils import format_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.models.audit import AuditLog
from app.models.backup import BackupTarget
from app.services.backup import runner
from app.services.backup.health import evaluate_backup_health
from app.services.backup.targets import webdav
from app.services.backup.targets.base import BackupDestinationError

OLD = "spatiumddi-backup-20261230-020000.zip"
NEW = "spatiumddi-backup-20261231-020000.zip"
ARCHIVE = b"PK\x03\x04 an archive"
PAGE = b"<html><title>Sign in</title></html>"

#: For a request (method, path): the redirect that answers it, or None.
Redirect = Callable[[str, str], tuple[int, str] | None]


class _Handler(BaseHTTPRequestHandler):
    server: _Dav
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args: Any) -> None:
        pass

    def _send(self, status: int, body: bytes = b"", **headers: str) -> None:
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        if status != 204:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _answer(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        dav, path = self.server, urlsplit(self.path).path
        dav.heard.append(f"{self.command} {path}")
        if (redirect := dav.redirect(self.command, path)) is not None:
            return self._send(redirect[0], Location=redirect[1])
        if path == "/sign-in":  # answers 200 to anything, as many do
            return self._send(200, PAGE, **{"Content-Type": "text/html"})
        if dav.knows_nobody or (
            dav.wants_auth and not (self.headers.get("Authorization") or "").startswith("Basic ")
        ):
            return self._send(401)
        name = path.removeprefix("/dav/")
        if self.command == "PROPFIND":
            return self._send(207, self._listing(), **{"Content-Type": "application/xml"})
        if self.command == "PUT":
            dav.files[name] = body
            return self._send(201)
        if name not in dav.files:
            return self._send(404)
        if self.command == "DELETE":
            del dav.files[name]
            return self._send(204)
        return self._send(200, dav.files[name])

    do_GET = do_HEAD = do_PUT = do_DELETE = do_PROPFIND = _answer  # noqa: N815

    def _listing(self) -> bytes:
        when = format_datetime(dt.datetime(2026, 12, 30, 2, tzinfo=dt.UTC), usegmt=True)
        rows = "".join(
            f"<d:response><d:href>/dav/{name}</d:href><d:propstat><d:prop>"
            f"<d:getlastmodified>{when}</d:getlastmodified>"
            f"<d:getcontentlength>{len(data)}</d:getcontentlength><d:resourcetype/>"
            "</d:prop></d:propstat></d:response>"
            for name, data in self.server.files.items()
        )
        return f'<d:multistatus xmlns:d="DAV:">{rows}</d:multistatus>'.encode()


class _Dav(ThreadingHTTPServer):
    """A collection at ``/dav/`` holding ``OLD``, and a sign-in page."""

    daemon_threads = True

    def __init__(self, tls: ssl.SSLContext | None = None) -> None:
        self.files = {OLD: ARCHIVE}
        self.heard: list[str] = []
        self.redirect: Redirect = lambda _method, _path: None
        self.wants_auth, self.knows_nobody = True, False
        super().__init__(("127.0.0.1", 0), _Handler)
        if tls is not None:
            self.socket = tls.wrap_socket(self.socket, server_side=True)
        self.url = f"{'https' if tls else 'http'}://127.0.0.1:{self.server_address[1]}"
        threading.Thread(target=self.serve_forever, daemon=True).start()


def _to_sign_in(status: int) -> Redirect:
    """Every request for the collection goes to the sign-in page."""
    where = "/sign-in?next=%2Fdav%2F&ticket=not-for-a-log"
    return lambda _method, path: (status, where) if path.startswith("/dav/") else None


def _to(status: int, base: str, old: str = "/dav/") -> Redirect:
    """Every request for ``old`` goes to the same name under ``base``."""
    return lambda _m, path: (
        (status, base + path.removeprefix(old)) if path.startswith(old) else None
    )


@pytest.fixture
def dav() -> Iterator[_Dav]:
    server = _Dav()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def another() -> Iterator[_Dav]:
    server = _Dav()
    server.wants_auth = False
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def secure(tmp_path: Path) -> Iterator[_Dav]:
    """The same over https. It takes any user: the HTTP client keeps the
    password for the step from port 80 to 443 and drops it between others."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "webdav test")])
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
    pem = tmp_path / "server.pem"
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
    server = _Dav(context)
    server.wants_auth = False
    yield server
    server.shutdown()
    server.server_close()


def _config(server: _Dav, collection: str = "/dav") -> dict[str, Any]:
    return {
        "url": server.url + collection,
        "username": "backup",
        "password": "a password",
        "verify_tls": "false",
    }


ANY_REDIRECT = pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
KEEPS_THE_METHOD = pytest.mark.parametrize("status", [301, 307, 308])
driver = webdav.WebDAVDestination()


def _names_the_page(text: str, server: _Dav) -> bool:
    """Where it was sent, what to look at, and nothing of the query."""
    return (
        f"{server.url}/sign-in" in text
        and "sign-in page" in text
        and "Collection URL" in text
        and "ticket" not in text
    )


# ── A sign-in page is not an answer ───────────────────────────────────


@ANY_REDIRECT
async def test_an_upload_sent_to_a_sign_in_page_is_not_stored(dav: _Dav, status: int) -> None:
    dav.redirect = _to_sign_in(status)
    with pytest.raises(BackupDestinationError) as refused:
        await driver.write(config=_config(dav), filename=NEW, archive_bytes=ARCHIVE)
    assert f"WebDAV PUT was only redirected ({status})" in str(refused.value)
    assert _names_the_page(str(refused.value), dav)
    assert dav.files == {OLD: ARCHIVE}
    assert dav.heard == [f"PUT /dav/{NEW}"]  # the archive was not sent on


@ANY_REDIRECT
async def test_a_delete_sent_to_a_sign_in_page_is_not_done(dav: _Dav, status: int) -> None:
    dav.redirect = _to_sign_in(status)
    with pytest.raises(BackupDestinationError) as refused:
        await driver.delete(config=_config(dav), filename=OLD)
    assert f"WebDAV DELETE was only redirected ({status})" in str(refused.value)
    assert _names_the_page(str(refused.value), dav)
    assert dav.files == {OLD: ARCHIVE}


@ANY_REDIRECT
async def test_a_sign_in_page_is_not_handed_out_as_the_archive(dav: _Dav, status: int) -> None:
    dav.redirect = _to_sign_in(status)
    with pytest.raises(BackupDestinationError, match="not an archive") as refused:
        await driver.download(config=_config(dav), filename=OLD)
    assert _names_the_page(str(refused.value), dav)


@pytest.mark.parametrize("status", [302, 303])
async def test_the_archive_list_says_where_it_was_sent(dav: _Dav, status: int) -> None:
    dav.redirect = _to_sign_in(status)
    with pytest.raises(BackupDestinationError) as refused:
        await driver.list_archives(config=_config(dav))
    assert f"WebDAV PROPFIND was only redirected ({status})" in str(refused.value)
    assert _names_the_page(str(refused.value), dav)


@ANY_REDIRECT
async def test_test_connection_says_it_too(dav: _Dav, status: int) -> None:
    dav.redirect = _to_sign_in(status)
    answer = await driver.test_connection(config=_config(dav))
    assert answer["ok"] is False
    assert f"WebDAV PUT was only redirected ({status})" in answer["error"]
    assert _names_the_page(answer["error"], dav)


# ── Another server never gets the archive ─────────────────────────────


@KEEPS_THE_METHOD
async def test_an_archive_is_not_sent_on_to_another_server(
    dav: _Dav, another: _Dav, status: int
) -> None:
    elsewhere = another.url.replace("127.0.0.1", "localhost") + "/dav/"
    dav.redirect = _to(status, elsewhere)
    with pytest.raises(BackupDestinationError, match="WebDAV PUT was only redirected"):
        await driver.write(config=_config(dav), filename=NEW, archive_bytes=ARCHIVE)
    with pytest.raises(BackupDestinationError, match="WebDAV DELETE was only redirected"):
        await driver.delete(config=_config(dav), filename=OLD)
    with pytest.raises(BackupDestinationError, match="WebDAV PROPFIND was only redirected"):
        await driver.list_archives(config=_config(dav))
    assert another.heard == []


async def test_an_archive_is_not_sent_on_to_another_port(dav: _Dav, another: _Dav) -> None:
    dav.redirect = _to(307, another.url + "/dav/")
    with pytest.raises(BackupDestinationError, match="WebDAV PUT was only redirected"):
        await driver.write(config=_config(dav), filename=NEW, archive_bytes=ARCHIVE)
    assert another.heard == []


async def test_an_archive_is_not_sent_on_in_the_clear(secure: _Dav, another: _Dav) -> None:
    secure.redirect = _to(308, another.url + "/dav/")
    with pytest.raises(BackupDestinationError, match="WebDAV PUT was only redirected"):
        await driver.write(config=_config(secure), filename=NEW, archive_bytes=ARCHIVE)
    assert another.heard == []


# ── What works through a redirect today goes on working ───────────────


async def _everything_works(config: dict[str, Any], holder: _Dav) -> None:
    answer = await driver.test_connection(config=config)
    assert answer["ok"], answer
    # A passed test names the address to type instead.
    assert f"sends this on to {holder.url}/dav: put that address" in answer["detail"]
    await driver.write(config=config, filename=NEW, archive_bytes=ARCHIVE)
    assert holder.files == {OLD: ARCHIVE, NEW: ARCHIVE}
    assert {row.filename for row in await driver.list_archives(config=config)} == {OLD, NEW}
    assert await driver.download(config=config, filename=NEW) == ARCHIVE
    await driver.delete(config=config, filename=NEW)
    await driver.delete(config=config, filename=NEW)  # already gone is fine
    assert holder.files == {OLD: ARCHIVE}


@KEEPS_THE_METHOD
async def test_a_collection_that_moved_on_the_same_server(dav: _Dav, status: int) -> None:
    dav.redirect = _to(status, "/dav/", old="/remote/backups/")
    await _everything_works(_config(dav, "/remote/backups"), dav)


@KEEPS_THE_METHOD
async def test_a_server_that_sends_http_on_to_https(dav: _Dav, secure: _Dav, status: int) -> None:
    dav.redirect = _to(status, secure.url + "/dav/")
    await _everything_works(_config(dav), secure)
    assert dav.files == {OLD: ARCHIVE}


OPERATIONS: dict[str, Callable[[dict[str, Any]], Awaitable[Any]]] = {
    "PUT": lambda config: driver.write(config=config, filename=NEW, archive_bytes=ARCHIVE),
    "PROPFIND": lambda config: driver.list_archives(config=config),
    "GET": lambda config: driver.download(config=config, filename=OLD),
    "DELETE": lambda config: driver.delete(config=config, filename=OLD),
}


@pytest.mark.parametrize("method", [*OPERATIONS, "test"])
async def test_a_password_that_is_not_sent_along_names_the_address_to_type(
    dav: _Dav, secure: _Dav, method: str
) -> None:
    """It goes along from port 80 to 443, not from 8080 to 8443. The 401 of the
    new address then says nothing about the password that was typed."""
    secure.wants_auth = True
    dav.redirect = _to(308, secure.url + "/dav/")
    if method == "test":
        answer = await driver.test_connection(config=_config(dav))
        assert answer["ok"] is False
        said, method = answer["error"], "PUT"
    else:
        with pytest.raises(BackupDestinationError) as refused:
            await OPERATIONS[method](_config(dav))
        said = str(refused.value)
    assert said.startswith(f"WebDAV {method} was sent on to {secure.url}/dav, which wants the ")
    assert "not sent along to another port or server" in said
    assert "put that address into Collection URL" in said
    assert secure.files == {OLD: ARCHIVE}
    assert (await driver.test_connection(config=_config(secure)))["ok"]  # typed as told


async def test_the_address_of_a_list_is_the_collection_itself(dav: _Dav, secure: _Dav) -> None:
    """Sent on without the slash at its end."""
    secure.wants_auth = True
    dav.redirect = lambda _method, _path: (308, secure.url + "/dav")
    with pytest.raises(BackupDestinationError) as refused:
        await driver.list_archives(config=_config(dav))
    assert f"was sent on to {secure.url}/dav, which wants the" in str(refused.value)


@pytest.mark.parametrize("collection", ["/dav", "/moved"])
async def test_a_wrong_password_is_still_told_as_one(dav: _Dav, collection: str) -> None:
    """Also behind a redirect that takes the password along."""
    dav.knows_nobody = True
    dav.redirect = _to(308, "/dav/", old="/moved/")
    answer = await driver.test_connection(config=_config(dav, collection))
    assert answer["error"].startswith("auth failed (401). On Nextcloud, generate an")
    with pytest.raises(BackupDestinationError, match="WebDAV PUT returned 401"):
        await OPERATIONS["PUT"](_config(dav, collection))


@pytest.mark.parametrize("status", [302, 307])
async def test_a_download_that_the_server_serves_from_elsewhere(
    dav: _Dav, another: _Dav, status: int
) -> None:
    """Some servers hand a file out from a storage address of their own."""
    another.files = {"blob-1": ARCHIVE}
    dav.redirect = lambda method, _path: (
        (status, f"{another.url}/dav/blob-1") if method == "GET" else None
    )
    assert await driver.download(config=_config(dav), filename=OLD) == ARCHIVE


async def test_a_destination_that_is_not_redirected_reads_as_before(dav: _Dav) -> None:
    answer = await driver.test_connection(config=_config(dav))
    assert answer["ok"]
    assert answer["detail"].startswith(f"wrote + verified + deleted probe at {dav.url}/dav/")
    assert answer["detail"].endswith(".bin")


async def test_a_redirect_in_a_circle_ends(dav: _Dav) -> None:
    dav.redirect = _to(308, "/dav/")
    with pytest.raises(BackupDestinationError, match="WebDAV PUT failed"):
        await driver.write(config=_config(dav), filename=NEW, archive_bytes=ARCHIVE)


@pytest.mark.parametrize(
    ("method", "sent", "location", "followed"),
    [
        ("PUT", "http://nas/dav/a.zip", "https://nas/dav/a.zip", True),
        ("PUT", "http://nas:8080/dav/a.zip", "https://nas:8443/dav/a.zip", True),
        ("PUT", "https://nas/dav/a.zip", "/files/dav/a.zip", True),
        ("PUT", "https://nas/dav/a.zip", "/files/dav/b.zip", False),
        ("PUT", "https://nas/dav/a.zip", "https://nas:8443/dav/a.zip", False),
        ("PUT", "https://nas/dav/a.zip", "https://cloud/dav/a.zip", False),
        ("PUT", "https://nas/dav/a.zip", "http://nas/dav/a.zip", False),
        ("DELETE", "https://nas/dav/a.zip", "/sign-in?next=/dav/a.zip", False),
        ("PROPFIND", "https://nas/dav/", "/files/dav/new", True),
        ("PROPFIND", "https://nas/dav/", "https://cloud/dav/", False),
        ("HEAD", "https://nas/dav/a.zip", "https://store/blob", True),
        ("GET", "https://nas/dav/a.zip", "https://store/blob", True),
    ],
)
async def test_where_a_redirect_may_lead(
    method: str, sent: str, location: str, followed: bool
) -> None:
    answer = httpx.Response(
        308, headers={"location": location}, request=httpx.Request(method, sent)
    )
    if followed:
        await webdav._check_redirect(answer)
    else:
        with pytest.raises(BackupDestinationError, match=f"WebDAV {method} was only redirected"):
            await webdav._check_redirect(answer)


# ── What the run records ──────────────────────────────────────────────


async def _target(db: AsyncSession, dav: _Dav) -> BackupTarget:
    target = BackupTarget(
        name="behind a sign-in proxy",
        kind="webdav",
        config=_config(dav),
        enabled=True,
        schedule_cron="0 2 * * *",
        retention_keep_last_n=7,
        passphrase_encrypted=encrypt_str("a passphrase for this test"),
        last_run_status="never",
    )
    db.add(target)
    await db.commit()
    return target


async def test_the_run_the_audit_log_and_the_alerts_call_it_failed(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, dav: _Dav
) -> None:
    async def build(_db: AsyncSession, **_kw: Any) -> tuple[bytes, str]:
        return ARCHIVE, NEW

    monkeypatch.setattr(runner, "build_backup_archive", build)
    dav.redirect = _to_sign_in(302)
    target = await _target(db_session, dav)

    result = await runner.run_backup_for_target(db_session, target=target, triggered_by="schedule")

    assert result["success"] is False
    assert target.last_run_status == "failed"
    assert target.last_run_filename is None
    assert _names_the_page(target.last_run_error or "", dav)
    rows = await db_session.scalars(select(AuditLog).where(AuditLog.resource_id == str(target.id)))
    assert [(row.action, row.result) for row in rows] == [("backup_target_run_failed", "failed")]
    # What both backup alerts read.
    [health] = await evaluate_backup_health(db_session, now=dt.datetime.now(dt.UTC))
    assert health.failed and health.last_success_at is None
