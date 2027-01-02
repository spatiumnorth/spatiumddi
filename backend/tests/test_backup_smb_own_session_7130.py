"""#7130: an SMB destination touches its files with its own port, user and password.

``smbclient`` keeps the connections it opened for the life of the process,
filed under server and port, and a file call that names no user takes the
first session of that server, whoever opened it. The driver gave its port,
user and password to the sign-in alone. These tests run it on the library's
own connection pool; under that pool stands a file server in this process.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import functools
import io
import threading
import types
from collections.abc import Awaitable, Callable, Iterator
from typing import Any

import pytest
import smbclient
from smbclient import _pool
from smbprotocol.exceptions import SMBAuthenticationError, SMBException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.models.audit import AuditLog
from app.models.backup import BackupTarget
from app.services.backup import runner
from app.services.backup.health import evaluate_backup_health
from app.services.backup.targets.base import BackupDestinationError
from app.services.backup.targets.smb import SmbDestination

OLD = "spatiumddi-backup-20261230-020000.zip"
NEW = "spatiumddi-backup-20261231-020000.zip"
ARCHIVE = b"PK\x03\x04 an archive"


class _Connection:
    """The library's connection, to the server of this test."""

    def __init__(
        self, server: _Server, _guid: object, name: str, port: int = 445, **_kw: Any
    ) -> None:
        self.server, self.server_name, self.port = server, name, port
        self.session_table: dict[int, _Session] = {}
        self.transport = types.SimpleNamespace(connected=False)
        self.supports_encryption = True

    def connect(self, **_kw: Any) -> None:
        if self.port not in self.server.ports:
            raise ValueError(f"Failed to connect to '{self.server_name}:{self.port}': refused")
        self.transport.connected = True
        self.server.open.append(self)

    def disconnect(self, close: bool = True, timeout: int | None = None) -> None:
        """As the library does it: with ``close`` it asks the server to end each
        session first, and when that fails, the connection stays open."""
        if close and self.transport.connected:
            for session in self.session_table.values():
                self.server.asked_to_end += 1
                if session.guest:
                    raise SMBException("Received unexpected status from the server")
        self.transport.connected = False
        self.server.open.remove(self)
        if self.server.closing_fails:
            raise ConnectionResetError("the connection was gone already")


class _Session:
    def __init__(
        self,
        connection: _Connection,
        username: str | None = None,
        password: str | None = None,
        require_encryption: bool = True,
        **_kw: Any,
    ) -> None:
        self.connection, self.username, self.password = connection, username, password
        self.encrypt_data, self.encryption_key = require_encryption, b"key"
        self.signing_required, self.guest = True, False
        self.tree_connect_table: dict[int, _Tree] = {}

    def connect(self) -> None:
        server = self.connection.server
        server.sign_ins += 1
        if server.takes_guests and self.username not in server.users:
            # The library files the session and then refuses to use it.
            self.connection.session_table[id(self)], self.guest = self, True
            raise SMBException("session was authenticated as a guest")
        if self.password is None or server.users.get(self.username or "") != self.password:
            raise SMBAuthenticationError("Failed to authenticate with server: logon failure")
        self.connection.session_table[id(self)] = self


class _Tree:
    is_dfs_share = False

    def __init__(self, session: _Session, share_name: str) -> None:
        self.session, self.share_name = session, share_name

    def connect(self, **_kw: Any) -> None:
        self.session.tree_connect_table[id(self)] = self


class _Server:
    """A file server: its ports, its users, its files, and who touched them."""

    def __init__(self) -> None:
        self.ports = {445}
        self.users = {"first": "one", "CORP\\second": "two"}
        self.files: dict[str, bytes] = {OLD: ARCHIVE}
        self.open: list[_Connection] = []
        self.sign_ins = 0
        #: (port, user, encrypted) of every file call.
        self.touched: list[tuple[int, str | None, bool]] = []
        #: The file server that a DFS path leads to.
        self.sends_on_to: list[str] = []
        #: Samba's "map to guest = bad user": a user it does not know is a guest.
        self.takes_guests = False
        #: How often it was asked to end a session before the connection went.
        self.asked_to_end = 0
        self.closing_fails = False
        self.disk_full = False
        #: Runs in the middle of an upload.
        self.while_writing: Callable[[str | None], None] = lambda _user: None

    def _reach(self, path: str, kw: dict[str, Any], *, must_exist: bool = True) -> tuple[Any, str]:
        for server in self.sends_on_to:  # a DFS path: the library signs in there too
            _pool.get_smb_tree(path, **kw)
            path = path.replace("files.test", server)
        tree, name = _pool.get_smb_tree(path, **kw)
        session = tree.session
        assert session.connection in self.open, "a file call on a connection that was closed"
        self.touched.append((session.connection.port, session.username, session.encrypt_data))
        if must_exist and name not in self.files:
            raise FileNotFoundError(2, "No such file or directory", path)
        return session, name

    def open_file(self, path: str, mode: str = "r", **kw: Any) -> io.BytesIO:
        session, name = self._reach(path, kw, must_exist="r" in mode)
        if "r" in mode:
            return io.BytesIO(self.files[name])
        server = self

        class Upload(io.BytesIO):
            def write(self, data: Any) -> int:
                server.while_writing(session.username)
                if session.connection not in server.open:
                    raise ConnectionAbortedError("the connection of this upload was closed")
                if server.disk_full:
                    raise OSError(28, "No space left on device")
                return super().write(data)

            def close(self) -> None:
                if not self.closed:
                    server.files[name] = self.getvalue()
                super().close()

        return Upload()

    def _about(self, name: str) -> types.SimpleNamespace:
        return types.SimpleNamespace(st_size=len(self.files[name]), st_mtime=0)

    def stat(self, path: str, **kw: Any) -> types.SimpleNamespace:
        return self._about(self._reach(path, kw)[1])

    def remove(self, path: str, **kw: Any) -> None:
        del self.files[self._reach(path, kw)[1]]

    def rename(self, src: str, dst: str, **kw: Any) -> None:
        to = self._reach(dst, kw, must_exist=False)[1]
        self.files[to] = self.files.pop(self._reach(src, kw)[1])

    def scandir(self, path: str, **kw: Any) -> Iterator[types.SimpleNamespace]:
        self._reach(path, kw, must_exist=False)
        # smbprotocol 1.17 hands an entry the cache alone, not port and user.
        cache = {"connection_cache": kw.get("connection_cache")}
        for name in list(self.files):
            yield types.SimpleNamespace(
                name=name,
                is_file=lambda: True,
                stat=functools.partial(self.stat, f"{path}\\{name}", **cache),
            )


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> _Server:
    served = _Server()
    monkeypatch.setattr(_pool, "_SMB_CONNECTIONS", {})
    monkeypatch.setattr(_pool, "Connection", functools.partial(_Connection, served))
    monkeypatch.setattr(_pool, "Session", _Session)
    monkeypatch.setattr(_pool, "TreeConnect", _Tree)
    for name in ("open_file", "stat", "remove", "rename", "scandir"):
        monkeypatch.setattr(smbclient, name, getattr(served, name))
    return served


driver = SmbDestination()

FIRST = {"server": "files.test", "share": "backups", "username": "first", "password": "one"}
SECOND = {**FIRST, "username": "second", "password": "two", "domain": "CORP"}

OPERATIONS: dict[str, Callable[[dict[str, Any]], Awaitable[Any]]] = {
    "write": lambda config: driver.write(config=config, filename=NEW, archive_bytes=ARCHIVE),
    "list": lambda config: driver.list_archives(config=config),
    "download": lambda config: driver.download(config=config, filename=OLD),
    "delete": lambda config: driver.delete(config=config, filename=OLD),
    "test": lambda config: driver.test_connection(config=config),
}
every_operation = pytest.mark.parametrize("operation", OPERATIONS)


async def _do(operation: str, config: dict[str, Any]) -> str:
    """``ok``, or what the destination says went wrong."""
    try:
        answer = await OPERATIONS[operation](config)
    except BackupDestinationError as exc:
        return str(exc)
    return "ok" if operation != "test" or answer["ok"] else str(answer["error"])


def _users(server: _Server) -> set[str | None]:
    return {user for _port, user, _encrypted in server.touched}


# ── Port, user and password ──────────────────────────────────────────


@every_operation
async def test_the_files_are_reached_on_the_port_of_the_destination(
    server: _Server, operation: str
) -> None:
    server.ports = {4450}
    assert await _do(operation, {**FIRST, "port": "4450"}) == "ok"
    assert {port for port, _user, _encrypted in server.touched} == {4450}


@every_operation
@pytest.mark.parametrize("port", [None, ""])
async def test_no_port_is_port_445(server: _Server, operation: str, port: str | None) -> None:
    assert await _do(operation, {**FIRST, "port": port}) == "ok"
    assert {port for port, _user, _encrypted in server.touched} == {445}


@every_operation
async def test_the_files_are_touched_as_the_user_of_the_destination(
    server: _Server, operation: str
) -> None:
    """After the destination of another user on the same server was used."""
    assert await _do("list", FIRST) == "ok"
    server.touched.clear()
    assert await _do(operation, SECOND) == "ok"
    assert _users(server) == {"CORP\\second"}


@every_operation
async def test_the_password_that_was_saved_is_tried(server: _Server, operation: str) -> None:
    """After the destination was used with the password that it had before."""
    assert await _do("list", FIRST) == "ok"
    server.touched.clear()
    said = await _do(operation, {**FIRST, "password": "wrong"})
    assert "Failed to authenticate with server" in said
    assert server.touched == []


async def test_a_new_password_is_used_at_once(server: _Server) -> None:
    """The server took a new password: the old one fails, the new one works."""
    assert await _do("list", FIRST) == "ok"
    server.users["first"] = "new"
    assert "Failed to authenticate with server" in await _do("write", FIRST)
    assert await _do("write", {**FIRST, "password": "new"}) == "ok"


# ── Side by side ─────────────────────────────────────────────────────


@every_operation
async def test_an_upload_goes_on_while_another_destination_is_used(
    server: _Server, operation: str
) -> None:
    """The other one starts and ends in the middle of the upload, in a thread of its own."""
    in_the_middle, go_on = threading.Event(), threading.Event()

    def while_writing(user: str | None) -> None:
        if user == "first" and not in_the_middle.is_set():
            in_the_middle.set()
            assert go_on.wait(10)

    server.while_writing = while_writing
    upload = asyncio.create_task(_do("write", FIRST))
    try:
        assert await asyncio.to_thread(in_the_middle.wait, 10)
        server.touched.clear()
        said = await _do(operation, SECOND)
        users = _users(server)
        server.touched.clear()
    finally:
        go_on.set()
    assert (said, users) == ("ok", {"CORP\\second"})
    assert await upload == "ok"
    assert _users(server) == {"first"}
    assert server.files[NEW] == ARCHIVE


# ── Encryption ───────────────────────────────────────────────────────


@every_operation
async def test_forced_encryption_holds_for_every_file_call(server: _Server, operation: str) -> None:
    assert await _do(operation, {**FIRST, "encrypt": "true"}) == "ok"
    assert {encrypted for _port, _user, encrypted in server.touched} == {True}


@every_operation
@pytest.mark.parametrize("encrypt", [None, "", "false"])
async def test_encryption_is_left_to_the_server_otherwise(
    server: _Server, operation: str, encrypt: str | None
) -> None:
    assert await _do(operation, {**FIRST, "encrypt": encrypt}) == "ok"
    assert {encrypted for _port, _user, encrypted in server.touched} == {False}


# ── The connection is closed again ───────────────────────────────────


@every_operation
async def test_nothing_stays_open(server: _Server, operation: str) -> None:
    assert await _do(operation, FIRST) == "ok"
    assert (server.open, _pool._SMB_CONNECTIONS) == ([], {})
    assert server.sign_ins == 1  # one for the whole operation


@every_operation
async def test_nothing_stays_open_at_the_server_that_a_dfs_path_leads_to(
    server: _Server, operation: str
) -> None:
    server.sends_on_to = ["far.test"]
    assert await _do(operation, FIRST) == "ok"
    assert (server.open, server.sign_ins) == ([], 2)


@every_operation
async def test_nothing_stays_open_after_a_refused_sign_in(server: _Server, operation: str) -> None:
    said = await _do(operation, {**FIRST, "password": "wrong"})
    assert said.startswith("SMB connect failed: ")
    assert (server.open, _pool._SMB_CONNECTIONS) == ([], {})


async def test_nothing_stays_open_after_a_failed_operation(server: _Server) -> None:
    server.disk_full = True
    assert "No space left on device" in await _do("write", FIRST)
    assert "No space left on device" in await _do("test", FIRST)
    server.files.clear()
    assert "not found" in await _do("download", FIRST)
    assert (server.open, _pool._SMB_CONNECTIONS) == ([], {})


@every_operation
async def test_nothing_stays_open_after_an_unknown_user_was_taken_as_a_guest(
    server: _Server, operation: str
) -> None:
    """Such a server refuses the library's goodbye, and the connection stayed open."""
    server.takes_guests = True
    said = await _do(operation, {**FIRST, "username": "frist"})
    assert said.startswith("SMB connect failed: ") and "as a guest" in said
    assert (server.open, _pool._SMB_CONNECTIONS) == ([], {})


@every_operation
async def test_the_server_is_asked_nothing_at_the_end(server: _Server, operation: str) -> None:
    """The library waits about 20 minutes for that answer. By then the work is
    done, so a server that falls silent held a finished backup back."""
    assert await _do(operation, FIRST) == "ok"
    assert (server.asked_to_end, server.open) == (0, [])


@every_operation
async def test_a_goodbye_that_fails_changes_no_answer(server: _Server, operation: str) -> None:
    server.closing_fails = True
    assert await _do(operation, FIRST) == "ok"
    said = await _do(operation, {**FIRST, "password": "wrong"})
    assert said.startswith("SMB connect failed: ") and "logon failure" in said
    server.disk_full = True
    assert "No space left on device" in await _do("write", FIRST)


# ── What the run records ─────────────────────────────────────────────


async def test_a_run_with_a_wrong_password_is_a_failed_run(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, server: _Server
) -> None:
    """Even though the list was read a moment ago with the password before."""

    async def build(_db: AsyncSession, **_kw: Any) -> tuple[bytes, str]:
        return ARCHIVE, NEW

    monkeypatch.setattr(runner, "build_backup_archive", build)
    assert await _do("list", FIRST) == "ok"
    target = BackupTarget(
        name="file server",
        kind="smb",
        config={**FIRST, "password": "wrong"},
        enabled=True,
        schedule_cron="0 2 * * *",
        retention_keep_last_n=7,
        passphrase_encrypted=encrypt_str("a passphrase for this test"),
        last_run_status="never",
    )
    db_session.add(target)
    await db_session.commit()

    result = await runner.run_backup_for_target(db_session, target=target, triggered_by="schedule")

    assert result["success"] is False
    assert target.last_run_status == "failed"
    assert (target.last_run_error or "").startswith("SMB connect failed: ")
    assert NEW not in server.files
    rows = await db_session.scalars(select(AuditLog).where(AuditLog.resource_id == str(target.id)))
    assert [(row.action, row.result) for row in rows] == [("backup_target_run_failed", "failed")]
    [health] = await evaluate_backup_health(db_session, now=dt.datetime.now(dt.UTC))
    assert health.failed and health.last_success_at is None
