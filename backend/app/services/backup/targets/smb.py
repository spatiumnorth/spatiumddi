"""SMB / CIFS backup destination (issue #117 Phase 2 — Tier 2).

Writes archives to a Windows / Samba share. Authentication is
username + password against the SMB server; Kerberos is not
exposed in the form because every Tier 2 deployment we expect
(homelab NAS, small enterprise file server) terminates at NTLM
or guest. Operators who need Kerberos can revisit later.

Config shape:

* ``server`` — SMB server hostname or IP.
* ``port`` — optional, default 445.
* ``share`` — share name (the part after ``\\\\server\\``).
* ``path`` — optional subdirectory inside the share, defaults
  to the share root.
* ``username`` — required.
* ``password`` — required, **secret** (Fernet-wrapped at rest).
* ``domain`` — optional NTLM domain / workgroup.
* ``encrypt`` — optional; ``"true"`` forces SMB3 encryption.

Implementation notes:

* The driver uses ``smbprotocol`` via its high-level
  ``smbclient`` shim. Both are sync; every method wraps the
  underlying calls in :func:`asyncio.to_thread`.
* ``smbclient`` keeps the connections it opened for the life of
  the process, filed under server and port. A file call looks
  there again: on port 445 when it names no port, and in the
  first session of that server when it names no user, whoever
  opened it. So each operation has a connection cache of its own
  (:meth:`SmbDestination._connection`), and every file call names
  port, user, password and encryption (#7130).
* Listings reuse the same archive-name regex as the other
  drivers — a share with unrelated files stays clean.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from typing import Any

import structlog

from app.core.exc_text import describe_exc
from app.services.backup.targets.base import (
    ARCHIVE_NAME_RE,
    ArchiveListing,
    ArchiveTooLargeError,
    BackupDestination,
    BackupDestinationError,
    ConfigFieldSpec,
    DestinationConfigError,
    read_capped,
    safe_filename,
)

logger = structlog.get_logger(__name__)


def _unc(config: dict[str, Any], filename: str | None = None) -> str:
    """Compose the ``\\\\server\\share\\path[\\filename]`` UNC path
    smbclient expects. ``safe_filename`` refuses operator-supplied
    filenames containing path separators.
    """
    server = config["server"]
    share = config["share"].strip("/\\")
    sub = (config.get("path") or "").strip("/\\")
    parts = [f"\\\\{server}\\{share}"]
    if sub:
        parts.append(sub.replace("/", "\\"))
    if filename is not None:
        parts.append(safe_filename(filename))
    return "\\".join(parts)


class SmbDestination(BackupDestination):
    kind = "smb"
    label = "SMB / CIFS"
    config_fields = (
        ConfigFieldSpec(
            name="server",
            label="Server hostname or IP",
            type="text",
            required=True,
        ),
        ConfigFieldSpec(
            name="port",
            label="Port",
            type="text",
            required=False,
            description="Default 445.",
        ),
        ConfigFieldSpec(
            name="share",
            label="Share name",
            type="text",
            required=True,
            description="The share name without leading slashes (e.g. backups).",
        ),
        ConfigFieldSpec(
            name="path",
            label="Path within share",
            type="text",
            required=False,
            description="Optional subdirectory inside the share (must already exist).",
        ),
        ConfigFieldSpec(
            name="username",
            label="Username",
            type="text",
            required=True,
        ),
        ConfigFieldSpec(
            name="password",
            label="Password",
            type="password",
            required=True,
            secret=True,
        ),
        ConfigFieldSpec(
            name="domain",
            label="NTLM domain / workgroup",
            type="text",
            required=False,
            description="Leave blank for standalone servers / Samba.",
        ),
        ConfigFieldSpec(
            name="encrypt",
            label="Force SMB3 encryption",
            type="text",
            required=False,
            description="'true' to force, blank/false to negotiate.",
        ),
    )

    def validate_config(self, config: dict[str, Any]) -> None:
        for required in ("server", "share", "username", "password"):
            value = config.get(required)
            if not value or not isinstance(value, str):
                raise DestinationConfigError(
                    f"{required!r} is required and must be a non-empty string"
                )
        port = config.get("port")
        if port is not None and port != "":
            try:
                port_n = int(port)
            except (TypeError, ValueError) as exc:
                raise DestinationConfigError(f"'port' must be a number ({exc})") from exc
            if not 1 <= port_n <= 65535:
                raise DestinationConfigError("'port' must be 1..65535")

    @contextmanager
    def _connection(self, config: dict[str, Any]) -> Iterator[dict[str, Any]]:
        """Sign in for one operation, and close everything after it.

        Yields the arguments that each ``smbclient`` call of the operation
        has to pass on. Without them the call reaches port 445, in a session
        that anybody may have opened (#7130).
        """
        from smbclient import register_session  # noqa: PLC0415

        username = config["username"]
        if config.get("domain"):
            username = f"{config['domain']}\\{username}"
        session: dict[str, Any] = {
            "username": username,
            "password": config["password"],
            "port": int(config.get("port") or 445),
            "connection_cache": {},
        }
        encrypt = (config.get("encrypt") or "").strip().lower()
        if encrypt in {"true", "1", "yes"}:
            session["encrypt"] = True
        try:
            try:
                register_session(config["server"], **session)
            except Exception as exc:  # noqa: BLE001
                raise BackupDestinationError(f"SMB connect failed: {describe_exc(exc)}") from exc
            yield session
        finally:
            # Also after a sign-in that was refused: its connection is open.
            # The library's goodbye (``close=True``) is left out. A server may
            # refuse it, as it does for a guest, and then the connection stays
            # open; or never answer it, and then the library waits for about 20
            # minutes. The server ends the session with the connection.
            for connection in session["connection_cache"].values():
                with suppress(OSError):  # it is gone already
                    connection.disconnect(close=False)

    async def write(
        self,
        *,
        config: dict[str, Any],
        filename: str,
        archive_bytes: bytes,
    ) -> None:
        target = _unc(config, filename)
        tmp = target + ".tmp"

        def _do() -> None:
            from smbclient import open_file, remove, rename  # noqa: PLC0415

            with self._connection(config) as session:
                try:
                    with open_file(tmp, mode="wb", **session) as fh:
                        fh.write(archive_bytes)
                    try:
                        remove(target, **session)
                    except OSError:
                        pass  # didn't exist
                    rename(tmp, target, **session)
                except Exception as exc:  # noqa: BLE001
                    # Best-effort cleanup of the staged file (#1570),
                    # mirroring the NFS driver: listing and retention only
                    # match ``*.zip``, so a leftover ``.tmp`` is invisible
                    # and is never pruned.
                    try:
                        remove(tmp, **session)
                    except FileNotFoundError:
                        pass  # the failure predates the staged file
                    except Exception as cleanup_exc:  # noqa: BLE001
                        logger.warning(
                            "smb_partial_cleanup_failed",
                            path=tmp,
                            error=str(cleanup_exc),
                        )
                    raise BackupDestinationError(f"SMB write failed: {describe_exc(exc)}") from exc

        await asyncio.to_thread(_do)

    async def list_archives(self, *, config: dict[str, Any]) -> list[ArchiveListing]:
        root = _unc(config)

        def _do() -> list[ArchiveListing]:
            from smbclient import scandir, stat  # noqa: PLC0415

            rows: list[ArchiveListing] = []
            with self._connection(config) as session:
                try:
                    for entry in scandir(root, **session):
                        if not ARCHIVE_NAME_RE.match(entry.name) or not entry.is_file():
                            continue
                        # Not ``entry.stat()``: smbprotocol 1.17 asks for that
                        # on port 445 and without the user.
                        about = stat(_unc(config, entry.name), **session)
                        rows.append(
                            ArchiveListing(
                                filename=entry.name,
                                size_bytes=int(about.st_size or 0),
                                created_at=datetime.fromtimestamp(about.st_mtime, UTC),
                            )
                        )
                except FileNotFoundError as exc:
                    raise BackupDestinationError(f"SMB path {root!r} not found") from exc
                except Exception as exc:  # noqa: BLE001
                    raise BackupDestinationError(
                        f"SMB scandir failed: {describe_exc(exc)}"
                    ) from exc
            rows.sort(key=lambda r: r.created_at, reverse=True)
            return rows

        return await asyncio.to_thread(_do)

    async def download(
        self, *, config: dict[str, Any], filename: str, max_bytes: int | None = None
    ) -> bytes:
        target = _unc(config, filename)

        def _do() -> bytes:
            from smbclient import open_file  # noqa: PLC0415

            with self._connection(config) as session:
                try:
                    with open_file(target, mode="rb", **session) as fh:
                        return read_capped(
                            fh.read, filename=safe_filename(filename), max_bytes=max_bytes
                        )
                except ArchiveTooLargeError:
                    raise
                except FileNotFoundError as exc:
                    raise BackupDestinationError(
                        f"archive {safe_filename(filename)!r} not found at {target}"
                    ) from exc
                except Exception as exc:  # noqa: BLE001
                    raise BackupDestinationError(f"SMB read failed: {describe_exc(exc)}") from exc

        return await asyncio.to_thread(_do)

    async def delete(self, *, config: dict[str, Any], filename: str) -> None:
        target = _unc(config, filename)

        def _do() -> None:
            from smbclient import remove  # noqa: PLC0415

            with self._connection(config) as session:
                try:
                    remove(target, **session)
                except FileNotFoundError:
                    return  # idempotent
                except Exception as exc:  # noqa: BLE001
                    raise BackupDestinationError(f"SMB delete failed: {describe_exc(exc)}") from exc

        await asyncio.to_thread(_do)

    async def test_connection(self, *, config: dict[str, Any]) -> dict[str, Any]:
        try:
            self.validate_config(config)
        except DestinationConfigError as exc:
            return {"ok": False, "error": str(exc)}
        probe_name = f"spatiumddi-test-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}.bin"
        probe_target = _unc(config, probe_name)

        def _do() -> dict[str, Any]:
            from smbclient import open_file, remove, stat  # noqa: PLC0415

            try:
                with self._connection(config) as session:
                    with open_file(probe_target, mode="wb", **session) as fh:
                        fh.write(os.urandom(16))
                    head = stat(probe_target, **session)
                    ok = (head.st_size or 0) == 16
                    remove(probe_target, **session)
            except FileNotFoundError as exc:
                return {"ok": False, "error": f"path missing: {exc}"}
            except OSError as exc:
                return {"ok": False, "error": f"smb: {exc}"}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": str(exc)}
            if not ok:
                return {"ok": False, "error": "wrote probe but stat disagreed on size"}
            return {
                "ok": True,
                "detail": f"wrote + verified + deleted probe at {probe_target}",
            }

        return await asyncio.to_thread(_do)
