"""Block list entries fetched apart from the config bundle (#4041).

A bundle for an agent that sends ``blocklist-stream`` does not carry its
entries: each response-policy zone's ``entries`` is one element naming them by
the SHA-256 of their JSON. This fetches the ones not held and puts them in
place, so everything after it (the driver, ``current.json``, ``previous.json``,
a restart with the control plane down, an older agent image reading the cache)
sees the whole bundle as before.

The held copies are ``config/blocklists/<sha256>.json.gz``, checked against
their name each time they are read, and only those the newest bundle names are
kept.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import zlib
from pathlib import Path
from typing import Any

import structlog

log = structlog.get_logger(__name__)

PATH = "/api/v1/dns/agents/blocklist/"
CACHE_DIR = "config/blocklists"
_KEY = "entries_sha256"
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class BlocklistUnavailable(Exception):
    """The entries a bundle names cannot be had now. Retried by the poll."""


def _marker(zone: dict[str, Any]) -> str | None:
    entries = zone.get("entries")
    if isinstance(entries, list) and len(entries) == 1 and _KEY in entries[0]:
        return str(entries[0][_KEY])
    return None


def _read(path: Path, digest: str) -> list[Any] | None:
    """The held entries, or None when there are none that match their name."""
    try:
        data = gzip.decompress(path.read_bytes())
    except (OSError, EOFError, zlib.error):
        return None
    if hashlib.sha256(data).hexdigest() != digest:
        return None
    entries = json.loads(data)
    return entries if isinstance(entries, list) else None


def _download(client: Any, digest: str, path: Path) -> None:
    resp = client.get(PATH + digest)
    if resp.status_code != 200:
        raise BlocklistUnavailable(f"block list entries answered {resp.status_code}")
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(path.name + ".part")
    try:
        with part.open("wb") as fh:
            fh.write(resp.content)
            fh.flush()
            os.fsync(fh.fileno())
        part.replace(path)
    except BaseException:
        part.unlink(missing_ok=True)
        raise


def attach(bundle: dict[str, Any], state_dir: Path, client_factory: Any) -> set[str]:
    """Replace every zone's marker with its entries, in place; the digests.

    All or nothing: ``bundle`` is untouched when any cannot be had, which
    raises ``BlocklistUnavailable`` (or the fetch's own error)."""
    found: dict[str, list[Any]] = {}
    wanted: list[tuple[dict[str, Any], str]] = []
    for zone in bundle.get("blocklists") or []:
        digest = _marker(zone)
        if digest is None:
            continue
        if not _DIGEST.match(digest):
            raise BlocklistUnavailable("the bundle names entries by no SHA-256")
        wanted.append((zone, digest))
        if digest in found:
            continue
        path = state_dir / CACHE_DIR / f"{digest}.json.gz"
        entries = _read(path, digest)
        if entries is None:
            with client_factory() as client:
                _download(client, digest, path)
            entries = _read(path, digest)
            if entries is None:
                path.unlink(missing_ok=True)
                raise BlocklistUnavailable("the entries received do not match their SHA-256")
            log.info("sync_blocklist_entries_fetched", sha256=digest)
        found[digest] = entries
    for zone, digest in wanted:
        zone["entries"] = found[digest]
    return set(found)


def prune(state_dir: Path, keep: set[str]) -> None:
    """Drop the held entries the newest bundle does not name."""
    try:
        for path in (state_dir / CACHE_DIR).iterdir():
            if path.name.partition(".")[0] not in keep or path.name.endswith(".part"):
                path.unlink(missing_ok=True)
    except OSError:
        pass  # nothing held yet, or a disk the next save will report
