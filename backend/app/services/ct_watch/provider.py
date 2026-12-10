"""CT log search provider interface + the crt.sh implementation (#4735).

One small interface so the engine never names a service: a provider turns a
domain into a list of :class:`CTEntry`. The only implementation is crt.sh's
JSON endpoint — the same service the on-demand lookup
(``services/tls_cert/ct_log.py``) uses.

OFF-PREM: :meth:`CrtShProvider.fetch` sends the watched domain name to
``crt.sh``. The request goes through ``app.core.safe_fetch`` (http/https only,
SSRF guard at resolve and connect time, no redirects, a body size cap and a
timeout).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import quote

import structlog

from app.core.safe_fetch import FetchFailedError, FetchRefusedError, safe_get_text

logger = structlog.get_logger(__name__)

CRT_SH_URL = "https://crt.sh/"
# A busy domain returns megabytes; anything past this is refused rather than
# buffered. 8 MiB holds a few thousand entries.
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
# Newest entries kept per lookup (the response is sorted newest first).
MAX_ENTRIES = 1000
TIMEOUT_SECONDS = 45.0


class CTFetchError(Exception):
    """A lookup failed; ``str(exc)`` is a fixed, host-free message."""


@dataclass(frozen=True)
class CTEntry:
    ct_entry_id: int | None
    serial_number: str
    issuer_name: str
    common_name: str | None
    sans: tuple[str, ...]
    not_before: datetime | None
    not_after: datetime | None
    logged_at: datetime | None


class CTProvider(Protocol):
    async def fetch(self, domain: str) -> list[CTEntry]: ...


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def names_cover(names: list[str], domain: str) -> bool:
    """True when any name is ``domain`` or a subdomain of it (``*.`` stripped)."""
    for name in names:
        n = name.strip().lower().rstrip(".")
        if n.startswith("*."):
            n = n[2:]
        if n == domain or n.endswith("." + domain):
            return True
    return False


def parse_crt_sh(raw: Any, domain: str) -> list[CTEntry]:
    """Turn crt.sh's JSON rows into entries for ``domain``.

    The query is a wildcard match (``%.domain``) so it also returns look-alikes
    such as ``notexample.com``; those are dropped here. Rows are de-duplicated
    on ``(issuer, serial)`` — crt.sh lists one row per log entry, so a
    certificate logged to several logs appears several times.
    """
    if not isinstance(raw, list):
        raise CTFetchError("unexpected response from the CT search service")
    seen: set[tuple[str, str]] = set()
    entries: list[CTEntry] = []
    for row in raw:
        if not isinstance(row, dict):
            continue
        serial = str(row.get("serial_number") or "").strip().lower()
        issuer = str(row.get("issuer_name") or "").strip()
        if not serial or not issuer:
            continue
        names = [n for n in str(row.get("name_value") or "").split("\n") if n.strip()]
        cn = row.get("common_name")
        if isinstance(cn, str) and cn.strip():
            names.append(cn)
        if not names_cover(names, domain):
            continue
        key = (issuer, serial)
        if key in seen:
            continue
        seen.add(key)
        sans = tuple(
            sorted(
                {
                    n.strip().lower()
                    for n in str(row.get("name_value") or "").split("\n")
                    if n.strip()
                }
            )
        )
        entry_id = row.get("id")
        entries.append(
            CTEntry(
                ct_entry_id=entry_id if isinstance(entry_id, int) else None,
                serial_number=serial[:128],
                issuer_name=issuer[:1024],
                common_name=cn.strip()[:255] if isinstance(cn, str) and cn.strip() else None,
                sans=sans[:200],
                not_before=_parse_ts(row.get("not_before")),
                not_after=_parse_ts(row.get("not_after")),
                logged_at=_parse_ts(row.get("entry_timestamp")),
            )
        )
    # crt.sh's JSON usually carries no entry_timestamp; its row id grows with
    # logging time, so it is the tiebreak that keeps "newest first" true.
    entries.sort(
        key=lambda e: (e.logged_at or datetime.min.replace(tzinfo=UTC), e.ct_entry_id or 0),
        reverse=True,
    )
    return entries[:MAX_ENTRIES]


class CrtShProvider:
    """crt.sh JSON search. Unexpired certificates only (``exclude=expired``)."""

    def __init__(self, *, transport: Any = None) -> None:
        self._transport = transport

    async def fetch(self, domain: str) -> list[CTEntry]:
        # ``%.domain`` (crt.sh's wildcard form): a bare ``%domain`` is refused by
        # crt.sh itself with "Unsupported use of '%'".
        url = f"{CRT_SH_URL}?q=%25.{quote(domain, safe='.-')}&output=json&exclude=expired"
        try:
            text = await safe_get_text(
                url,
                label="ct watch",
                timeout=TIMEOUT_SECONDS,
                max_redirects=0,
                transport=self._transport,
                max_bytes=MAX_RESPONSE_BYTES,
            )
        except FetchRefusedError as exc:
            raise CTFetchError(str(exc)) from None
        except FetchFailedError as exc:
            # crt.sh is frequently slow and rate-limited (429 / 502 / 504 /
            # timeout); the message names only the status or failure kind.
            raise CTFetchError(f"CT search service unavailable: {exc.description}") from None
        if not text.strip():
            return []
        try:
            raw = json.loads(text)
        except ValueError:
            raise CTFetchError("CT search service returned malformed JSON") from None
        return parse_crt_sh(raw, domain)
