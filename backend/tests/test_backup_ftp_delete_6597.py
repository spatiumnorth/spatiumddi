"""#6597: an FTP delete the server refuses with 550 is not a success.

550 is "file unavailable", which covers both "not there" (a delete stays
idempotent) and "not allowed". The driver looks before it decides.
"""

from __future__ import annotations

from collections.abc import Iterator
from ftplib import error_perm, error_temp
from typing import Any

import pytest

from app.services.backup.targets.base import BackupDestinationError
from app.services.backup.targets.ftp import FtpDestination

_NAME = "spatiumddi-backup-20261004-120000.zip"


class _Server:
    """Refuses every DELE with 550; the rest is set per case."""

    def __init__(self, *, size: str, mlsd: list[str] | None, nlst: list[str] | None) -> None:
        self._size, self._mlsd, self._nlst = size, mlsd, nlst

    def delete(self, _path: str) -> None:
        raise error_perm("550 Permission denied.")

    def voidcmd(self, _cmd: str) -> None:
        pass

    def size(self, _path: str) -> int:
        if self._size == "ok":
            return 3
        raise error_perm(self._size)

    def mlsd(self, _path: str) -> Iterator[tuple[str, dict[str, str]]]:
        if self._mlsd is None:
            raise error_perm("500 Unknown command.")
        yield from ((name, {}) for name in self._mlsd)

    def nlst(self, _path: str) -> list[str]:
        if self._nlst is None:
            raise error_temp("450 cannot list")
        return self._nlst

    def quit(self) -> None:
        pass


async def _delete(monkeypatch: pytest.MonkeyPatch, server: _Server) -> None:
    monkeypatch.setattr(FtpDestination, "_connect", lambda _self, _config: server)
    config: dict[str, Any] = {"remote_path": "/backups"}
    await FtpDestination().delete(config=config, filename=_NAME)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "server",
    [
        pytest.param(_Server(size="ok", mlsd=[], nlst=[]), id="size-finds-it"),
        pytest.param(
            _Server(size="500 Unknown.", mlsd=[_NAME], nlst=None), id="mlsd-finds-it-without-size"
        ),
        pytest.param(
            _Server(size="550 Denied.", mlsd=None, nlst=[f"/backups/{_NAME}"]),
            id="nlst-full-path-finds-it",
        ),
        pytest.param(_Server(size="550 Denied.", mlsd=None, nlst=None), id="cannot-look"),
    ],
)
async def test_refused_delete_is_an_error(monkeypatch: pytest.MonkeyPatch, server: _Server) -> None:
    with pytest.raises(BackupDestinationError, match="550 Permission denied"):
        await _delete(monkeypatch, server)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "server",
    [
        pytest.param(_Server(size="550 No file.", mlsd=["other.zip"], nlst=None), id="mlsd"),
        pytest.param(_Server(size="550 No file.", mlsd=None, nlst=[]), id="nlst"),
    ],
)
async def test_delete_of_a_missing_file_stays_idempotent(
    monkeypatch: pytest.MonkeyPatch, server: _Server
) -> None:
    await _delete(monkeypatch, server)
