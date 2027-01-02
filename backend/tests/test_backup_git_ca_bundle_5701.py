"""A private CA for a git backup destination over HTTPS (#5701).

The transfer tests run the real ``git`` against ``git http-backend`` behind a
TLS listener on 127.0.0.1 whose certificate a throwaway CA signed.
"""

from __future__ import annotations

import io
import ipaddress
import os
import shutil
import ssl
import subprocess
import threading
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import asyncpg
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.backup import BackupTarget
from app.services.backup import archive as archive_mod
from app.services.backup import restore
from app.services.backup.targets import git_repo
from app.services.backup.targets.base import BackupDestinationError, DestinationConfigError
from app.services.backup.targets.git_repo import GitRepoDestination

_NAME = "spatiumddi-backup-host-20260101-120000-abc123.zip"
_needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git binary not installed")


@dataclass
class _CA:
    pem: str
    key: ec.EllipticCurvePrivateKey
    name: x509.Name


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ca(cn: str = "Test CA", *, start_days: int = -1, end_days: int = 30) -> _CA:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=start_days))
        .not_valid_after(now + timedelta(days=end_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .sign(key, hashes.SHA256())
    )
    return _CA(cert.public_bytes(serialization.Encoding.PEM).decode(), key, _name(cn))


def _key_pem(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


# ── validation on save ────────────────────────────────────────────────


def _cfg(**extra: object) -> dict:
    return {"url": "https://git.example.com/o/r.git", "token": "tok", **extra}


def test_a_bundle_of_certificates_is_accepted_and_blank_means_none() -> None:
    d = GitRepoDestination()
    a, b = _ca("a"), _ca("b")
    for value in (None, "", "   \n", a.pem, a.pem + "\n" + b.pem, a.pem.replace("\n", "\r\n")):
        d.validate_config(_cfg(ca_bundle=value))
    # A rotation: the old CA has expired, the new one is valid.
    d.validate_config(_cfg(ca_bundle=_ca(start_days=-10, end_days=-1).pem + a.pem))


@pytest.mark.parametrize(
    ("bundle", "says"),
    [
        (lambda: _ca().pem + _key_pem(_ca().key), "private key"),
        (lambda: _key_pem(_ca().key), "private key"),
        (lambda: "not a certificate", "PEM certificates only"),
        (lambda: "subject=CN = x\n" + _ca().pem, "PEM certificates only"),
        (lambda: _ca().pem + "trailing words", "PEM certificates only"),
        (lambda: _ca().pem.replace("CERTIFICATE", "CERTIFICATE REQUEST"), "not a certificate"),
        (
            lambda: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            "could not be read",
        ),
        (lambda: _ca().pem.replace("\n", " "), "lost its line breaks"),
        (lambda: _ca(start_days=-30, end_days=-1).pem, "has expired"),
        (lambda: _ca(start_days=1).pem, "valid yet"),
        (lambda: _ca().pem * 200, "larger than"),
    ],
)
def test_anything_else_is_refused_without_repeating_it(bundle, says: str) -> None:
    value = bundle()
    with pytest.raises(DestinationConfigError) as err:
        GitRepoDestination().validate_config(_cfg(ca_bundle=value))
    assert says in str(err.value)
    assert "MII" not in str(err.value) and "AAAA" not in str(err.value)


# ── the API: add, edit, clear ─────────────────────────────────────────


_LOGIN = "Passw0rd!Passw0rd!"


async def _headers(db: AsyncSession, *, superadmin: bool = True) -> dict[str, str]:
    user = User(
        username=f"u{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="u",
        hashed_password=hash_password(_LOGIN),
        is_superadmin=superadmin,
    )
    user.groups = []
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.fixture
def _no_ssrf(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(git_repo, "assert_safe_target", lambda *a, **k: None)


async def test_add_edit_and_clear_over_the_api(
    client: AsyncClient, db_session: AsyncSession, _no_ssrf: None
) -> None:
    headers = await _headers(db_session)
    first, second = _ca("first"), _ca("second")
    body = {
        "name": "git-ca",
        "kind": "git",
        "passphrase": "a long enough passphrase",
        "config": _cfg(ca_bundle=first.pem),
        "stepup_password": _LOGIN,
    }
    url = "/api/v1/backup/targets"

    for bad in (_key_pem(first.key), 5, ["x"], {"pem": 1}, "junk"):
        r = await client.post(url, headers=headers, json={**body, "config": _cfg(ca_bundle=bad)})
        assert r.status_code == 422, (bad, r.text)
        assert "ca_bundle" in r.text and "PRIVATE KEY-----" not in r.text

    r = await client.post(url, headers=headers, json=body)
    assert r.status_code == 201, r.text
    assert r.json()["config"]["ca_bundle"] == first.pem  # public, shown in the clear
    assert r.json()["config"]["token"] == "<set>"
    one = f"{url}/{r.json()['id']}"

    async def stored() -> object:
        db_session.expire_all()
        row = await db_session.scalar(select(BackupTarget).where(BackupTarget.name == "git-ca"))
        assert row is not None
        return row.config.get("ca_bundle")

    # An untouched save keeps it and asks for nothing.
    r = await client.patch(
        one, headers=headers, json={"config": _cfg(token="", ca_bundle=first.pem)}
    )
    assert r.status_code == 200, r.text
    assert await stored() == first.pem
    # An edit that leaves the key out keeps it too.
    r = await client.patch(
        one, headers=headers, json={"config": {"branch": "main"}, "stepup_password": _LOGIN}
    )
    assert r.status_code == 200, r.text
    assert await stored() == first.pem

    # Another CA, or none, changes who the token is trusted to reach.
    for value in (second.pem, "", None):
        r = await client.patch(
            one, headers=headers, json={"config": {"ca_bundle": value}, "stepup_password": _LOGIN}
        )
        assert r.status_code == 422, r.text
        assert "trusted certificates" in r.json()["detail"]
    assert await stored() == first.pem

    r = await client.patch(
        one,
        headers=headers,
        json={"config": {"ca_bundle": second.pem, "token": "tok"}, "stepup_password": _LOGIN},
    )
    assert r.status_code == 200, r.text
    assert await stored() == second.pem
    r = await client.patch(
        one,
        headers=headers,
        json={
            "config": {"ca_bundle": _key_pem(second.key), "token": "tok"},
            "stepup_password": _LOGIN,
        },
    )
    assert r.status_code == 422, r.text
    assert await stored() == second.pem

    r = await client.patch(
        one,
        headers=headers,
        json={"config": {"ca_bundle": "", "token": "tok"}, "stepup_password": _LOGIN},
    )
    assert r.status_code == 200, r.text
    assert await stored() == ""

    other = await _headers(db_session, superadmin=False)
    r = await client.patch(one, headers=other, json={"config": {"ca_bundle": first.pem}})
    assert r.status_code == 403
    r = await client.patch(one, json={"config": {"ca_bundle": first.pem}})
    assert r.status_code == 401


# ── the real thing: git over HTTPS behind a private CA ────────────────


def _serve(root: Path, ca: _CA, tmp: Path) -> ThreadingHTTPServer:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(_name("127.0.0.1"))
        .issuer_name(ca.name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.key.public_key()), False
        )
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .sign(ca.key, hashes.SHA256())
    )
    (tmp / "leaf.pem").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    (tmp / "leaf.key").write_text(_key_pem(key))

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            pass

        def _body(self) -> bytes:
            if self.headers.get("Transfer-Encoding") != "chunked":
                return self.rfile.read(int(self.headers.get("Content-Length") or 0))
            out = bytearray()
            while size := int(self.rfile.readline().strip(), 16):
                out += self.rfile.read(size)
                self.rfile.readline()
            self.rfile.readline()
            return bytes(out)

        def _cgi(self) -> None:
            path, _, query = self.path.partition("?")
            data = self._body()
            env = {
                "PATH": os.environ["PATH"],
                "GIT_PROJECT_ROOT": str(root),
                "GIT_HTTP_EXPORT_ALL": "1",
                "REMOTE_USER": "git",  # http-backend allows a push only then
                "PATH_INFO": path,
                "QUERY_STRING": query,
                "REQUEST_METHOD": self.command,
                "CONTENT_TYPE": self.headers.get("Content-Type", ""),
                "CONTENT_LENGTH": str(len(data)),
                "HTTP_CONTENT_ENCODING": self.headers.get("Content-Encoding", ""),
                "GIT_PROTOCOL": self.headers.get("Git-Protocol", ""),
            }
            out = subprocess.run(
                ["git", "http-backend"], input=data, env=env, capture_output=True, check=True
            ).stdout
            head, _, payload = out.partition(b"\r\n\r\n")
            status = 200
            headers = []
            for line in head.decode().split("\r\n"):
                key_, _, value = line.partition(": ")
                if key_.lower() == "status":
                    status = int(value.split()[0])
                else:
                    headers.append((key_, value))
            self.send_response(status)
            for key_, value in headers:
                self.send_header(key_, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = _cgi  # noqa: N815 - http.server calls it by this name
        do_POST = _cgi  # noqa: N815 - http.server calls it by this name

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp / "leaf.pem", tmp / "leaf.key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def private_git(tmp_path: Path) -> Iterator[tuple[str, _CA]]:
    root = tmp_path / "srv"
    root.mkdir()
    subprocess.run(
        ["git", "init", "-q", "--bare", "--initial-branch=main", str(root / "r.git")], check=True
    )
    ca = _ca("private")
    server = _serve(root, ca, tmp_path)
    try:
        yield f"https://127.0.0.1:{server.server_address[1]}/r.git", ca
    finally:
        server.shutdown()
        server.server_close()


@_needs_git
async def test_a_private_ca_server_is_reached_with_the_bundle_only(
    private_git: tuple[str, _CA], _no_ssrf: None
) -> None:
    url, ca = private_git
    d = GitRepoDestination()

    without = {"url": url, "token": "tok"}
    with pytest.raises(BackupDestinationError, match="needs that CA's certificate in 'ca_bundle'"):
        await d.write(config=without, filename=_NAME, archive_bytes=b"x")
    wrong = {**without, "ca_bundle": _ca("someone else").pem}
    with pytest.raises(BackupDestinationError, match="does not verify against 'ca_bundle'"):
        await d.write(config=wrong, filename=_NAME, archive_bytes=b"x")

    right = {**without, "ca_bundle": ca.pem}
    result = await d.test_connection(config=right)
    assert result["ok"], result
    assert "CA certificate is valid until" in result["detail"]
    await d.write(config=right, filename=_NAME, archive_bytes=b"archive")
    assert [r.filename for r in await d.list_archives(config=right)] == [_NAME]
    assert await d.download(config=right, filename=_NAME) == b"archive"
    await d.delete(config=right, filename=_NAME)


# ── backup / restore of the setting ───────────────────────────────────


def _scratch_url(dbname: str) -> str:
    parts = urlsplit(str(settings.database_url))
    return urlunsplit(parts._replace(path=f"/{dbname}"))


def _dsn(url: str) -> str:
    return url.replace("postgresql+asyncpg://", "postgresql://", 1)


@pytest.fixture
async def scratch_db() -> AsyncIterator[str]:
    dbname = f"spatiumddi_test_ca_{uuid.uuid4().hex[:10]}"
    admin = await asyncpg.connect(_dsn(_scratch_url("postgres")))
    try:
        await admin.execute(f'CREATE DATABASE "{dbname}"')
    finally:
        await admin.close()
    try:
        yield _scratch_url(dbname)
    finally:
        admin = await asyncpg.connect(_dsn(_scratch_url("postgres")))
        try:
            await admin.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')
        finally:
            await admin.close()


class _RequestSession:
    async def close(self) -> None:
        return None


@pytest.mark.skipif(
    not all(shutil.which(t) for t in ("pg_dump", "pg_restore", "psql")),
    reason="needs the PostgreSQL client tools",
)
async def test_the_bundle_survives_a_backup_and_restore(
    db_session: AsyncSession, scratch_db: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    pem = _ca("kept").pem
    db_session.add(
        BackupTarget(
            name="git-ca",
            kind="git",
            config=_cfg(ca_bundle=pem),
            passphrase_encrypted=b"x",
        )
    )
    await db_session.commit()

    ini = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    ini.set_main_option("script_location", str(Path(__file__).resolve().parents[1] / "alembic"))
    head = ScriptDirectory.from_config(ini).get_current_head()

    async def _head(_db: object) -> str:
        return str(head)

    async def _no_safety_dump(_db: object) -> None:
        return None

    monkeypatch.setattr(archive_mod, "_read_alembic_head", _head)
    monkeypatch.setattr(restore, "_write_pre_restore_safety_dump", _no_safety_dump)
    passphrase = "a long enough passphrase"
    data, _ = await archive_mod.build_backup_archive(db_session, passphrase=passphrase)
    assert io.BytesIO(data).getbuffer().nbytes > 0

    await restore.apply_backup_restore(
        _RequestSession(),
        archive_bytes=data,
        passphrase=passphrase,
        confirmation_phrase=restore.CONFIRM_PHRASE,
        db_url=scratch_db,
    )
    conn = await asyncpg.connect(_dsn(scratch_db))
    try:
        restored = await conn.fetchval(
            "SELECT config->>'ca_bundle' FROM backup_target WHERE name = 'git-ca'"
        )
    finally:
        await conn.close()
    assert restored == pem


def test_git_is_told_to_trust_the_bundle_alone(tmp_path: Path) -> None:
    """The empty CA directory is what keeps the system's certificates out:
    with ``http.sslCAInfo`` alone, curl still reads the system directory."""
    pem = _ca().pem
    run = git_repo._Run(_cfg(ca_bundle=pem), tmp_path)
    count = int(run.env["GIT_CONFIG_COUNT"])
    settings_ = {
        run.env[f"GIT_CONFIG_KEY_{i}"]: run.env[f"GIT_CONFIG_VALUE_{i}"] for i in range(count)
    }
    assert settings_["http.sslVerify"] == "true"
    assert Path(settings_["http.sslCAInfo"]).read_text().strip() == pem.strip()
    ca_dir = Path(settings_["http.sslCAPath"])
    assert ca_dir.is_dir() and not list(ca_dir.iterdir())


@pytest.mark.parametrize(
    "stderr",
    [
        "server certificate verification failed. CAfile: none CRLfile: none",
        "server verification failed: certificate signer not trusted. (CAfile: none CRLfile: none)",
        "SSL certificate problem: unable to get local issuer certificate",
        "SSL certificate verification failed: certificate signer not trusted. (CAfile: none)",
    ],
)
def test_every_wording_of_an_untrusted_certificate_gets_the_hint(
    stderr: str, tmp_path: Path
) -> None:
    """libcurl words it by TLS library and version, so the image's git decides."""
    url = "https://git.example/r.git"
    run = git_repo._Run({"url": url, "token": "tok"}, tmp_path)
    text = run.scrub(f"fatal: unable to access '{url}/': {stderr}")
    assert "needs that CA's certificate in 'ca_bundle'" in text
