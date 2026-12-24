"""Port-43 WHOIS for domains whose TLD IANA lists no RDAP server for (#6190).

:mod:`app.services.rdap` stays the only source for a TLD IANA lists an RDAP
server for. This module serves the others (``.edu``, ``.us``, ``.me``, ...),
and it is the fallback for the two whose registry runs an RDAP server IANA
does not list (``.io``, ``.de``; :mod:`app.services.registry_rdap`). It
follows the same switch: the ``network.domains`` feature module.

Registries set terms of use for WHOIS, and two of them shape what is asked. A
registry marked ``manual_only`` in :data:`REGISTRIES` is queried only when a
person asks, never on a schedule. A TLD in :data:`STORAGE_FORBIDDEN` is not
queried at all.

Two steps, both TCP 43:

1. ``whois.iana.org`` is asked about the TLD alone and names the registry's
   WHOIS server (cached 6 h).
2. That server is asked about the domain.

WHOIS answers are free text, so each registry has its own parser, and a TLD
without one is never queried: there would be nothing to do with the answer.
Only registration facts are kept. Contact names, phone numbers, mail and
postal addresses are never copied out of an answer, and the answer itself is
not stored.

**The server name is data from outside**, so before anything is sent it must be
a host name (not an address) whose every resolved address is globally
routable, and the address that was checked is the one dialled. No registrar
referral inside an answer is followed.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import structlog

from app.config import settings
from app.core.redis_client import make_async_redis
from app.core.ssrf import classify_address

logger = structlog.get_logger(__name__)

PORT = 43
IANA_SERVER = "whois.iana.org"

CONNECT_TIMEOUT_SECONDS = 5.0
EXCHANGE_TIMEOUT_SECONDS = 10.0
# A real answer is a few KiB; the longest stored sample is about 5 KiB.
MAX_ANSWER_BYTES = 64 * 1024

# Registries forbid bulk queries: one query per server per this many seconds,
# across the api and every worker.
MIN_GAP_SECONDS = 3.0
MAX_TURN_WAIT_SECONDS = 12.0
# After a refusal for rate reasons: 1 h, doubling up to 24 h.
BACKOFF_BASE_SECONDS = 3600
BACKOFF_MAX_SECONDS = 24 * 3600
_STRIKE_MEMORY_SECONDS = 48 * 3600
# One name is asked at most this often, so a Refresh pressed again (or by a
# second person) sends nothing. Scheduled lookups are daily at most.
MIN_REPEAT_SECONDS = 60
# A server that could not be connected to is not dialled again for this long,
# so a sweep behind a firewall does not spend a connect timeout on every row.
_DOWN_MEMORY_SECONDS = 60.0

_IANA_CACHE_SECONDS = 6 * 3600

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN_RE = re.compile(rf"(?:{_LABEL}\.)+{_LABEL}")


class WhoisError(Exception):
    """A lookup that produced no usable record.

    ``code`` is stored on the domain row (``lookup_error``) and is one of:
    ``connect_timeout``, ``connect_refused``, ``connect_failed``, ``timeout``,
    ``empty``, ``too_large``, ``blocked_address``, ``rate_limited``,
    ``not_found``, ``unreadable``, ``invalid_name``, ``deferred``, and
    ``too_soon`` (asked moments ago; never stored).
    """

    def __init__(self, code: str, server: str | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.server = server


# ── Parsing ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Record:
    registrar: str | None = None
    registrant_org: str | None = None
    registered_at: datetime | None = None
    expires_at: datetime | None = None
    last_renewed_at: datetime | None = None
    nameservers: tuple[str, ...] = ()
    # None: the registry's answer says nothing either way.
    dnssec_signed: bool | None = None
    status: tuple[str, ...] = ()


class _Unreadable(Exception):
    pass


_MONTHS = {
    m: i
    for i, m in enumerate(
        ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1
    )
}
_ISO_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})")
_DMY_RE = re.compile(r"(\d{1,2})-([A-Za-z]{3})-(\d{4})")


def _iso_date(value: str) -> datetime:
    """A full ISO 8601 timestamp with a zone. Nothing looser is accepted: a
    numeric date whose day and month could swap must not become an expiry."""
    if not _ISO_RE.fullmatch(value):
        raise _Unreadable("date")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)
    except (ValueError, OverflowError) as exc:
        raise _Unreadable("date") from exc


def _edu_date(value: str) -> datetime:
    """EDUCAUSE writes ``31-Jul-2027``: day, English month name, year."""
    match = _DMY_RE.fullmatch(value)
    month = _MONTHS.get(match.group(2).lower()) if match else None
    if match is None or month is None:
        raise _Unreadable("date")
    try:
        return datetime(int(match.group(3)), month, int(match.group(1)), tzinfo=UTC)
    except ValueError as exc:
        raise _Unreadable("date") from exc


def _hostname(value: str) -> str | None:
    parts = value.split()
    if not parts:
        return None
    host = parts[0].rstrip(".").lower()
    return host if _DOMAIN_RE.fullmatch(host) else None


def _hostnames(values: list[str]) -> tuple[str, ...]:
    return tuple(sorted({h for h in map(_hostname, values) if h}))


def _clean(value: str | None) -> str | None:
    """A name fit for a column, or None for blanks and redaction notices."""
    text = " ".join((value or "").split())
    if not text or text.upper().startswith(("REDACTED", "NOT DISCLOSED", "DATA REDACTED")):
        return None
    if "PLEASE QUERY" in text.upper():
        return None
    return text[:255]


_TRAILER = ">>> Last update of WHOIS database"


def _parse_icann(domain: str, lines: list[str]) -> Record:
    """The ``Key: value`` layout of ``.io``, ``.us`` and ``.me``."""
    fields: dict[str, list[str]] = {}
    complete = False
    for line in lines:
        # Everything after the trailer is the registry's terms of use. Its
        # presence also shows the record above it arrived whole.
        if line.startswith(_TRAILER):
            complete = True
            break
        key, sep, value = line.partition(":")
        if sep:
            fields.setdefault(key.strip(), []).append(value.strip())

    def one(key: str) -> str:
        return fields.get(key, [""])[0]

    if not complete or one("Domain Name").lower().rstrip(".") != domain:
        raise _Unreadable("not a whole record for this name")
    registrar = _clean(one("Registrar"))
    if registrar is None or not one("Registry Expiry Date"):
        raise _Unreadable("registrar or expiry date missing")
    dnssec = one("DNSSEC").lower()
    return Record(
        registrar=registrar,
        registrant_org=_clean(one("Registrant Organization")),
        registered_at=_iso_date(one("Creation Date")) if one("Creation Date") else None,
        expires_at=_iso_date(one("Registry Expiry Date")),
        last_renewed_at=_iso_date(one("Updated Date")) if one("Updated Date") else None,
        nameservers=_hostnames(fields.get("Name Server", [])),
        dnssec_signed=(
            False if dnssec == "unsigned" else True if dnssec.startswith("signed") else None
        ),
        status=tuple(v.split()[0] for v in fields.get("Domain Status", []) if v),
    )


def _parse_edu(domain: str, lines: list[str]) -> Record:
    """EDUCAUSE: headed blocks, then three ``Domain ...:`` date lines."""
    values: dict[str, str] = {}
    blocks: dict[str, list[str]] = {}
    block: str | None = None
    for line in lines:
        if not line.strip():
            block = None
        elif line[0].isspace():
            if block:
                blocks.setdefault(block, []).append(line.strip())
        else:
            key, sep, value = line.partition(":")
            block = key.strip() if sep and not value.strip() else None
            if sep and value.strip():
                values[key.strip()] = value.strip()

    if values.get("Domain Name", "").lower() != domain:
        raise _Unreadable("not a record for this name")
    expires = values.get("Domain expires")
    if not expires:
        raise _Unreadable("expiry date missing")
    activated = values.get("Domain record activated")
    updated = values.get("Domain record last updated")
    # Only the first line of the Registrant block is the institution; the rest
    # is its postal address. The contact blocks are never read.
    registrant = blocks.get("Registrant", [None])[0]
    return Record(
        registrant_org=_clean(registrant),
        registered_at=_edu_date(activated) if activated else None,
        expires_at=_edu_date(expires),
        last_renewed_at=_edu_date(updated) if updated else None,
        nameservers=_hostnames(blocks.get("Name Servers", [])),
    )


def _same_name(shown: str, domain: str) -> bool:
    try:
        return shown.lower().encode("idna").decode("ascii") == domain
    except UnicodeError:
        return False


def _parse_de(domain: str, lines: list[str]) -> Record:
    """DENIC: name servers and a change date; no registrar, holder or expiry."""
    fields: dict[str, list[str]] = {}
    for line in lines:
        if line.startswith("%"):
            continue
        key, sep, value = line.partition(":")
        if sep:
            fields.setdefault(key.strip(), []).append(value.strip())
    # An IDN record may print the name in Unicode, with the A-label beside it.
    names = fields.get("Domain-Ace", []) + fields.get("Domain", [])
    if not any(_same_name(name, domain) for name in names):
        raise _Unreadable("not a record for this name")
    # ``Changed`` is the last line of a record, so its presence shows the
    # record arrived whole.
    if not fields.get("Status") or not fields.get("Changed"):
        raise _Unreadable("record incomplete")
    return Record(
        last_renewed_at=_iso_date(fields["Changed"][0]),
        nameservers=_hostnames(fields.get("Nserver", [])),
        dnssec_signed=bool(fields.get("Dnskey")),
        status=tuple(fields["Status"]),
    )


@dataclass(frozen=True)
class Registry:
    parse: Callable[[str, list[str]], Record]
    not_found: re.Pattern[str]
    # Domain fields this registry's answers never carry.
    unpublished: tuple[str, ...] = ()
    query: str = "{}"
    # The registry's terms forbid automated harvesting: queried only when a
    # person asks, never by a schedule or by adding the domain.
    manual_only: bool = False
    # Used instead for a name with an ``xn--`` label, where it differs.
    idn_query: str | None = None

    def query_line(self, domain: str) -> str:
        idn = any(label.startswith("xn--") for label in domain.split("."))
        return ((self.idn_query if idn else None) or self.query).format(domain)


def _lines_re(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.MULTILINE)


_IDENTITY_DIGITAL = Registry(_parse_icann, _lines_re(r"^Domain not found\."))

REGISTRIES: dict[str, Registry] = {
    "edu": Registry(
        _parse_edu,
        _lines_re(r"^The domain name you requested was not found|^NO MATCH"),
        unpublished=("registrar", "dnssec_signed"),
        manual_only=True,
    ),
    "io": _IDENTITY_DIGITAL,
    "me": _IDENTITY_DIGITAL,
    "us": Registry(_parse_icann, _lines_re(r"^No Data Found")),
    "de": Registry(
        _parse_de,
        _lines_re(r"^Status:\s*free\s*$"),
        unpublished=("registrar", "registrant_org", "registered_at", "expires_at"),
        query="-T dn {}",
        # Without ``ace`` DENIC answers "invalid" to an IDN's A-label.
        idn_query="-T dn,ace {}",
    ),
}

# TLDs whose registry's terms forbid storing WHOIS data, which a lookup here
# would do. No query is made and no parser is kept.
STORAGE_FORBIDDEN: frozenset[str] = frozenset({"co"})


def tld_of(name: str) -> str:
    return name.rstrip(".").rsplit(".", 1)[-1].lower()


def is_manual_only(name: str) -> bool:
    """Whether ``name``'s registry may be asked only when a person asks."""
    registry = REGISTRIES.get(tld_of(name))
    return registry is not None and registry.manual_only


_RATE_RE = re.compile(
    r"limit\b.{0,30}\b(exceeded|reached)|exceeded .{0,40}(limit|quota|rate)"
    r"|(quota|queries) exceeded|rate limit|query limit|try again later"
    r"|too many (requests|queries|connections)",
    re.IGNORECASE,
)
# A refusal is a line or two. A real answer's terms of use also speak of rate
# limits, so a long answer is never read as a refusal.
_REFUSAL_MAX_CHARS = 1500


def parse_answer(tld: str, domain: str, text: str) -> dict[str, Any]:
    """Turn one registry's answer about ``domain`` into the lookup dict.

    Raises :class:`WhoisError` (``not_found``, ``rate_limited``,
    ``unreadable``) rather than returning a partial record.
    """
    registry = REGISTRIES[tld]
    # The answer is outside data: a NUL would fail the database write, and
    # other control or direction characters only disguise what a page shows.
    text = "".join(c if c.isprintable() or c in "\n\t" else " " for c in text.replace("\r\n", "\n"))
    if registry.not_found.search(text):
        raise WhoisError("not_found")
    try:
        record = registry.parse(domain, text.split("\n"))
    except _Unreadable as exc:
        if len(text) <= _REFUSAL_MAX_CHARS and _RATE_RE.search(text):
            raise WhoisError("rate_limited") from exc
        raise WhoisError("unreadable") from exc
    return _as_lookup(domain, record, registry.unpublished)


def _as_lookup(
    domain: str, record: Record, unpublished: tuple[str, ...], *, source: str = "whois"
) -> dict[str, Any]:
    events = [
        {"eventAction": action, "eventDate": when.isoformat()}
        for action, when in (
            ("registration", record.registered_at),
            ("expiration", record.expires_at),
            ("last changed", record.last_renewed_at),
        )
        if when is not None
    ]
    # ``raw`` borrows RDAP's field names so the one WHOIS/RDAP panel renders
    # both. It holds parsed registration facts only, never the answer text.
    raw: dict[str, Any] = {
        "source": source,
        "ldhName": domain,
        "status": list(record.status),
        "events": events,
        "nameservers": [{"ldhName": ns} for ns in record.nameservers],
        "unpublished": list(unpublished),
    }
    if record.dnssec_signed is not None:
        raw["secureDNS"] = {"delegationSigned": record.dnssec_signed}
    return {
        "registrar": record.registrar,
        "registrant_org": record.registrant_org,
        "registered_at": record.registered_at,
        "expires_at": record.expires_at,
        "last_renewed_at": record.last_renewed_at,
        "nameservers": list(record.nameservers),
        "dnssec_signed": record.dnssec_signed,
        "unpublished": list(unpublished),
        "raw": raw,
    }


# ── Pacing and back-off ──────────────────────────────────────────────

# Used only while Redis cannot be reached: key -> (value, monotonic expiry).
_local: dict[str, tuple[int, float]] = {}


def _local_get(key: str) -> int:
    value, until = _local.get(key, (0, 0.0))
    return value if until > time.monotonic() else 0


async def _redis(command: str, *args: Any, **kwargs: Any) -> Any:
    client = make_async_redis(settings.redis_url, socket_timeout=2)
    try:
        return await getattr(client, command)(*args, **kwargs)
    finally:
        with suppress(Exception):
            await client.aclose()


async def backoff_seconds(server: str) -> int:
    """How long ``server`` is still to be left alone after a rate refusal."""
    key = f"spatium:whois:backoff:{server}"
    try:
        return max(0, int(await _redis("ttl", key)))
    except Exception:  # noqa: BLE001 — pacing must not fail a lookup
        _, until = _local.get(key, (0, 0.0))
        return max(0, int(until - time.monotonic()))


async def _record_refusal(server: str) -> None:
    strikes_key = f"spatium:whois:strikes:{server}"
    key = f"spatium:whois:backoff:{server}"
    try:
        strikes = int(await _redis("incr", strikes_key))
        await _redis("expire", strikes_key, _STRIKE_MEMORY_SECONDS)
        await _redis("set", key, 1, ex=_delay(strikes))
    except Exception:  # noqa: BLE001
        strikes = _local_get(strikes_key) + 1
        now = time.monotonic()
        _local[strikes_key] = (strikes, now + _STRIKE_MEMORY_SECONDS)
        _local[key] = (1, now + _delay(strikes))
    logger.warning("whois_rate_limited", server=server, backoff_seconds=_delay(strikes))


def _delay(strikes: int) -> int:
    return int(min(BACKOFF_MAX_SECONDS, BACKOFF_BASE_SECONDS * 2 ** min(strikes - 1, 10)))


async def _claim(key: str, seconds: float) -> bool:
    """Take ``key`` for ``seconds``; False while someone else holds it."""
    try:
        return bool(await _redis("set", key, 1, nx=True, px=max(1, int(seconds * 1000))))
    except Exception:  # noqa: BLE001
        if _local_get(key):
            return False
        _local[key] = (1, time.monotonic() + seconds)
        return True


async def _take_turn(server: str) -> None:
    """Wait for this server's next slot; ``deferred`` if the queue is long."""
    key = f"spatium:whois:gap:{server}"
    deadline = time.monotonic() + MAX_TURN_WAIT_SECONDS
    while True:
        if await _claim(key, MIN_GAP_SECONDS):
            return
        if time.monotonic() >= deadline:
            raise WhoisError("deferred", server)
        await asyncio.sleep(min(0.25, max(0.01, MIN_GAP_SECONDS)))


# ── Transport ────────────────────────────────────────────────────────


_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _address_allowed(address: str) -> bool:
    """Globally routable unicast only. A registry's WHOIS server is on the
    Internet; anything else behind its name is not one."""
    if classify_address(address) is not None:
        return False
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    # NAT64 reaches the IPv4 address in the low 32 bits: judge that one.
    if ip.version == 6 and ip in _NAT64:
        ip = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
    return ip.is_global and not ip.is_multicast


async def _resolve(host: str) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, PORT, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


def _valid_server(server: str) -> bool:
    if len(server) > 253 or not _DOMAIN_RE.fullmatch(server):
        return False
    # ``10.0.0.1`` is four valid labels; a server must be a name.
    return not server.rsplit(".", 1)[-1].isdigit()


async def _connect(server: str) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    if not _valid_server(server):
        raise WhoisError("blocked_address", server)
    try:
        async with asyncio.timeout(CONNECT_TIMEOUT_SECONDS):
            addresses = await _resolve(server)
    except (OSError, UnicodeError, TimeoutError) as exc:
        raise WhoisError("connect_failed", server) from exc
    if not addresses:
        raise WhoisError("connect_failed", server)
    # One refused answer refuses the name, as in core.safe_fetch.
    if not all(_address_allowed(a) for a in addresses):
        logger.warning("whois_server_address_refused", server=server, resolved=addresses)
        raise WhoisError("blocked_address", server)

    code = "connect_failed"
    for address in addresses:
        try:
            async with asyncio.timeout(CONNECT_TIMEOUT_SECONDS):
                return await asyncio.open_connection(address, PORT)
        except TimeoutError:
            code = "connect_timeout"
        except ConnectionRefusedError:
            code = "connect_refused"
        except OSError:
            # No route (an IPv6 address on an IPv4-only host): keep what an
            # earlier address said about the port.
            continue
    raise WhoisError(code, server)


_down: dict[str, tuple[str, float]] = {}


async def _exchange(server: str, query: str) -> str:
    """Send one query line and read the whole answer."""
    code, until = _down.get(server, ("", 0.0))
    if until > time.monotonic():
        raise WhoisError(code, server)
    try:
        reader, writer = await _connect(server)
    except WhoisError as exc:
        if exc.code.startswith("connect_"):
            _down[server] = (exc.code, time.monotonic() + _DOWN_MEMORY_SECONDS)
        raise
    _down.pop(server, None)

    chunks: list[bytes] = []
    size = 0
    try:
        async with asyncio.timeout(EXCHANGE_TIMEOUT_SECONDS):
            writer.write(f"{query}\r\n".encode("ascii"))
            await writer.drain()
            while chunk := await reader.read(4096):
                size += len(chunk)
                if size > MAX_ANSWER_BYTES:
                    raise WhoisError("too_large", server)
                chunks.append(chunk)
    except TimeoutError as exc:
        raise WhoisError("timeout", server) from exc
    except OSError as exc:
        # A reset after the answer is common enough; the parser decides
        # whether what arrived is a whole record.
        if not chunks:
            raise WhoisError("empty", server) from exc
    finally:
        writer.close()
        with suppress(Exception):
            async with asyncio.timeout(1):
                await writer.wait_closed()
    if not chunks:
        raise WhoisError("empty", server)
    return b"".join(chunks).decode("utf-8", errors="replace")


# ── Lookups ──────────────────────────────────────────────────────────

_iana_cache: dict[str, tuple[str | None, float]] = {}


def reset_caches() -> None:
    """Forget everything remembered between lookups (tests)."""
    _iana_cache.clear()
    _down.clear()
    _local.clear()


def query_name(name: str) -> str:
    """``name`` as it may be put on the wire: lower-case A-labels, or
    :class:`WhoisError` ``invalid_name``.

    WHOIS is a line protocol, so a space or a control character would be a
    second argument or a second query.
    """
    text = name.removesuffix(".")
    if not text or any(c.isspace() or not c.isprintable() for c in text):
        raise WhoisError("invalid_name")
    try:
        ascii_name = text.lower().encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise WhoisError("invalid_name") from exc
    if len(ascii_name) > 253 or not _DOMAIN_RE.fullmatch(ascii_name):
        raise WhoisError("invalid_name")
    return ascii_name


async def server_for(tld: str) -> str | None:
    """The WHOIS server IANA names for ``tld``; None when it names none.

    Sends the TLD only, never a domain name.
    """
    cached = _iana_cache.get(tld)
    if cached and cached[1] > time.monotonic():
        return cached[0]
    if not re.fullmatch(_LABEL, tld):
        raise WhoisError("invalid_name")
    if await backoff_seconds(IANA_SERVER):
        raise WhoisError("rate_limited", IANA_SERVER)
    text = await _exchange(IANA_SERVER, tld)
    entry = re.search(r"^domain:\s*(\S+)\s*$", text, re.MULTILINE | re.IGNORECASE)
    if entry is None:
        if "returned 0 objects" not in text:
            if _RATE_RE.search(text):
                await _record_refusal(IANA_SERVER)
                raise WhoisError("rate_limited", IANA_SERVER)
            raise WhoisError("unreadable", IANA_SERVER)
        server = None
    else:
        named = re.search(r"^whois:[ \t]*(\S+)[ \t]*$", text, re.MULTILINE | re.IGNORECASE)
        server = named.group(1).lower().rstrip(".") if named else None
        # Checked here too: the name is stored on the row even when no parser
        # means it is never dialled.
        if server is not None and not _valid_server(server):
            raise WhoisError("unreadable", IANA_SERVER)
    _iana_cache[tld] = (server, time.monotonic() + _IANA_CACHE_SECONDS)
    return server


async def claim_name(domain: str) -> bool:
    """Take ``domain``'s turn; False when it was asked moments ago."""
    if not MIN_REPEAT_SECONDS:
        return True
    return await _claim(f"spatium:whois:name:{domain}", MIN_REPEAT_SECONDS)


async def lookup_domain(name: str, server: str, *, claimed: bool = False) -> dict[str, Any]:
    """Ask ``server`` about ``name``, whose TLD must have a parser.

    Returns the same keys as :func:`app.services.rdap.lookup_domain` plus
    ``unpublished``; raises :class:`WhoisError` otherwise. ``claimed`` is True
    when the caller already holds the name's turn (:func:`claim_name`).
    """
    domain = query_name(name)
    tld = domain.rsplit(".", 1)[-1]
    if await backoff_seconds(server):
        raise WhoisError("rate_limited", server)
    if not claimed and not await claim_name(domain):
        raise WhoisError("too_soon", server)
    await _take_turn(server)
    text = await _exchange(server, REGISTRIES[tld].query_line(domain))
    try:
        result = parse_answer(tld, domain, text)
    except WhoisError as exc:
        if exc.code == "rate_limited":
            await _record_refusal(server)
        logger.info("whois_answer_unusable", domain=domain, server=server, error=exc.code)
        raise WhoisError(exc.code, server) from exc
    with suppress(Exception):
        await _redis("delete", f"spatium:whois:strikes:{server}")
    result["raw"]["server"] = server
    return result


__all__ = [
    "IANA_SERVER",
    "REGISTRIES",
    "STORAGE_FORBIDDEN",
    "WhoisError",
    "backoff_seconds",
    "claim_name",
    "is_manual_only",
    "lookup_domain",
    "parse_answer",
    "query_name",
    "reset_caches",
    "server_for",
    "tld_of",
]
