"""RDAP servers that IANA's bootstrap list does not name (#6190).

Some registries run an RDAP server without registering it with IANA. For
those this map is consulted after the bootstrap and before port-43 WHOIS
(:mod:`app.services.whois`), which stays the fallback. If IANA lists the TLD
one day, IANA wins: :mod:`app.services.domain_refresh` only comes here for a
TLD the loaded bootstrap does not name.

A registry is listed only when its RDAP terms allow what is done here (one
lookup per domain a day, keeping registrar, dates and name servers):

* ``.io`` (Identity Digital) and ``.de`` (DENIC) state the same conditions
  for RDAP as for WHOIS.
* ``.us`` is **not** listed: its RDAP terms forbid "copying, compilation,
  repackaging, dissemination or other use of the information" without
  permission, which its WHOIS terms forbid only for the whole database or a
  substantial portion of it. It stays on WHOIS.

The same limits as the WHOIS lookup apply, shared with it: one name at most
once a minute, 3 s between queries to one server, the back-off after a rate
refusal, 64 KiB per answer, and a server that must resolve to public
addresses only. No redirect is followed. The answer is reduced to the facts a
WHOIS answer is reduced to; the payload, which carries contact details, is
not stored. ``HTTP_PROXY`` is not used, as for WHOIS.
"""

from __future__ import annotations

import asyncio
import json
import time
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx
import structlog

from app.core.safe_fetch import GuardedTransport
from app.core.ssrf import SSRFBlockedError
from app.services import rdap, whois
from app.services.whois import WhoisError

logger = structlog.get_logger(__name__)


@dataclass(frozen=True)
class Server:
    base: str
    # True where a signed name carries a key and an unsigned one carries no
    # ``secureDNS`` member at all. Elsewhere a missing member says nothing.
    unsigned_when_absent: bool = False

    @property
    def host(self) -> str:
        return urlsplit(self.base).hostname or ""


SERVERS: dict[str, Server] = {
    "io": Server("https://rdap.identitydigital.services/rdap/"),
    "de": Server("https://rdap.denic.de/", unsigned_when_absent=True),
}


async def _public_addresses(host: str, _port: int) -> list[str]:
    """The resolver of the WHOIS lookup, under the WHOIS address rule."""
    addresses = await whois._resolve(host)
    if not all(whois._address_allowed(a) for a in addresses):
        logger.warning("rdap_server_address_refused", server=host, resolved=addresses)
        raise SSRFBlockedError("registry RDAP server address refused")
    return addresses


def _transport() -> httpx.AsyncBaseTransport:
    return GuardedTransport(label="registry-rdap", resolver=_public_addresses)


async def _get(server: Server, domain: str) -> tuple[int, str, bytes]:
    """One GET: status, media type and at most 64 KiB of body."""
    host = server.host
    try:
        async with asyncio.timeout(rdap._TOTAL_TIMEOUT_SECONDS):
            async with httpx.AsyncClient(
                transport=_transport(),
                timeout=rdap._PER_REQUEST_TIMEOUT,
                follow_redirects=False,
            ) as client:
                async with client.stream(
                    "GET",
                    f"{server.base}domain/{domain}",
                    headers={"Accept": "application/rdap+json"},
                ) as resp:
                    body = bytearray()
                    async for chunk in resp.aiter_bytes():
                        body += chunk
                        if len(body) > whois.MAX_ANSWER_BYTES:
                            raise WhoisError("too_large", host)
                    media = resp.headers.get("content-type", "").split(";", 1)[0]
                    return resp.status_code, media.strip().lower(), bytes(body)
    except SSRFBlockedError as exc:
        raise WhoisError("blocked_address", host) from exc
    except httpx.ConnectTimeout as exc:
        raise WhoisError("connect_timeout", host) from exc
    except httpx.ConnectError as exc:
        raise WhoisError("connect_failed", host) from exc
    except (httpx.TimeoutException, TimeoutError) as exc:
        raise WhoisError("timeout", host) from exc
    except httpx.HTTPError as exc:
        raise WhoisError("http_error", host) from exc


def _text(value: Any) -> str | None:
    """A string from the answer as it may be stored, or None."""
    if not isinstance(value, str):
        return None
    # Outside data, cleaned as a WHOIS answer is.
    return whois._clean("".join(c if c.isprintable() else " " for c in value))


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _entity(payload: dict[str, Any], role: str, prop: str) -> str | None:
    """``prop`` of the first entity with ``role``. Nothing else is read from a
    contact: a person's name, mail, phone and address stay in the answer."""
    for entity in _dicts(payload.get("entities")):
        roles = entity.get("roles")
        if not isinstance(roles, list) or role not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == prop:
                    return _text(item[3])
    return None


def _date(payload: dict[str, Any], action: str) -> datetime | None:
    for event in _dicts(payload.get("events")):
        if str(event.get("eventAction", "")).lower() == action:
            when = rdap._parse_rdap_datetime(event.get("eventDate"))
            if when is None or when.tzinfo is None:
                return None
            try:
                return when.astimezone(UTC)
            except OverflowError:
                return None
    return None


def _signed(server: Server, payload: dict[str, Any]) -> bool | None:
    secure = payload.get("secureDNS")
    if not isinstance(secure, dict):
        return False if server.unsigned_when_absent else None
    # DENIC sends the key (``keyData``) and no ``delegationSigned`` flag.
    if secure.get("delegationSigned") is True or secure.get("dsData") or secure.get("keyData"):
        return True
    if secure.get("delegationSigned") is False or server.unsigned_when_absent:
        return False
    return None


def parse_answer(tld: str, domain: str, body: bytes) -> dict[str, Any]:
    """Turn one registry's RDAP answer about ``domain`` into the lookup dict.

    Raises :class:`WhoisError` ``unreadable`` rather than returning a partial
    record, which would blank what an earlier answer stored.
    """
    server = SERVERS[tld]
    unpublished = whois.REGISTRIES[tld].unpublished
    try:
        payload = json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise WhoisError("unreadable", server.host) from exc
    if (
        not isinstance(payload, dict)
        or payload.get("objectClassName") != "domain"
        or not isinstance(payload.get("ldhName"), str)
        or not whois._same_name(payload["ldhName"].rstrip("."), domain)
    ):
        raise WhoisError("unreadable", server.host)
    raw_status = payload.get("status")
    record = whois.Record(
        registrar=_entity(payload, "registrar", "fn"),
        registrant_org=_entity(payload, "registrant", "org"),
        registered_at=_date(payload, "registration"),
        expires_at=_date(payload, "expiration"),
        last_renewed_at=_date(payload, "last changed"),
        nameservers=whois._hostnames(
            [
                ns["ldhName"]
                for ns in _dicts(payload.get("nameservers"))
                if isinstance(ns.get("ldhName"), str)
            ]
        ),
        dnssec_signed=_signed(server, payload),
        status=tuple(
            s for s in map(_text, raw_status if isinstance(raw_status, list) else []) if s
        ),
    )
    # What a whole record of this registry always has.
    if "expires_at" in unpublished:
        whole = bool(record.status) and record.last_renewed_at is not None
    else:
        whole = record.registrar is not None and record.expires_at is not None
    if not whole:
        raise WhoisError("unreadable", server.host)
    result = whois._as_lookup(domain, record, unpublished, source="rdap")
    result["raw"]["server"] = server.host
    return result


# A server that could not be connected to is not dialled again for this long.
_DOWN_SECONDS = 60.0


async def lookup_domain(domain: str) -> dict[str, Any]:
    """Ask the RDAP server of ``domain``'s registry. ``domain`` is a
    :func:`app.services.whois.query_name`; the caller holds its name claim.

    Returns what :func:`app.services.whois.lookup_domain` returns. Raises
    :class:`WhoisError`; ``not_found`` is the registry's definite answer that
    there is no such domain, and ``rate_limited`` its refusal of more queries.
    Any other code means WHOIS may be asked.
    """
    tld = whois.tld_of(domain)
    server = SERVERS[tld]
    host = server.host
    if await whois.backoff_seconds(host):
        raise WhoisError("rate_limited", host)
    code, until = whois._down.get(host, ("", 0.0))
    if until > time.monotonic():
        raise WhoisError(code, host)
    await whois._take_turn(host)
    try:
        status, media, body = await _get(server, domain)
    except WhoisError as exc:
        if exc.code.startswith("connect_"):
            whois._down[host] = (exc.code, time.monotonic() + _DOWN_SECONDS)
        raise
    # A 404 that is not RDAP's own (a moved path, a proxy's page) says nothing
    # about the domain.
    if status == 404 and media == "application/rdap+json":
        raise WhoisError("not_found", host)
    if status == 429:
        await whois._record_refusal(host)
        raise WhoisError("rate_limited", host)
    if status != 200:
        logger.info("rdap_registry_http_error", domain=domain, server=host, status=status)
        raise WhoisError("http_error", host)
    result = parse_answer(tld, domain, body)
    with suppress(Exception):
        await whois._redis("delete", f"spatium:whois:strikes:{host}")
    return result


__all__ = ["SERVERS", "Server", "lookup_domain", "parse_answer"]
