"""Shared base for agentless cloud-hosted DNS drivers (issue #37, Part B).

Cloudflare / Route 53 / Azure DNS / Google Cloud DNS are managed exactly
like a local BIND9 / PowerDNS / Windows zone — same Zones / Records /
group surfaces — but the control plane calls the provider's REST/SDK API
directly instead of driving an agent. This mirrors how ``windows_dns``
Path B already works (see ``drivers/dns/windows.py``):

* No ConfigBundle / long-poll. The render_* methods return ``""`` and
  reload_* are no-ops — agentless drivers never render daemon config.
* Credentials live Fernet-encrypted in the existing
  ``DNSServer.credentials_encrypted`` column (no new credential store).
* Record writes run synchronously from the control plane via
  ``record_ops._apply_agentless`` once the driver name is listed in
  ``AGENTLESS_DRIVERS``.
* Zone topology reads use the same ``pull_zones_from_server`` /
  ``pull_zone_records`` method names Windows DNS exposes, so the existing
  ``sync-from-server`` drift path + the new "import existing zones"
  service both work against any cloud driver with no per-provider glue.

A concrete provider driver subclasses :class:`CloudDNSDriverBase` and
implements only the five cloud-specific hooks (``_list_zones``,
``_list_zone_records``, ``_apply_record``, ``_apply_zone``,
``capabilities``) plus the ``name`` / ``credential_fields`` class attrs.
Everything DNSDriver-shaped is handled here.

Per-driver credential dict shapes (decrypted from
``DNSServer.credentials_encrypted``):
    cloudflare → {"api_token"}
    route53    → {"access_key_id", "secret_access_key"}
    azure_dns  → {"tenant_id","client_id","client_secret",
                  "subscription_id","resource_group"}
    google_dns → {"service_account_json", "project_id"}
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from abc import abstractmethod
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from typing import Any

import structlog

from app.core.crypto import decrypt_dict
from app.drivers.dns._caa import caa_key, caa_presentation, caa_text, parse_caa
from app.drivers.dns._txt import _chunk_octets, quote_strings, quote_txt, txt_strings
from app.drivers.dns.base import (
    ConfigBundle,
    DNSDriver,
    EffectiveBlocklistData,
    RecordChange,
    RecordData,
    ServerOptions,
    TsigKey,
    ZoneData,
)

logger = structlog.get_logger(__name__)


class CloudDNSError(Exception):
    """Auth / API / config failure from a cloud DNS provider call.

    Raised so the record-ops + import + probe paths surface a clean
    operator-facing message instead of a raw SDK traceback.
    """


#: How ``last_error`` begins when a provider took the records and refused only
#: their TTL (#7300): the values are served, so nothing reads as unpublished.
TTL_NOT_SET = "The records were written, but not their TTL: "


class CloudDNSTTLNotSetError(CloudDNSError):
    """Raised by a driver whose TTL is a call of its own, after the write."""

    def __init__(self, cause: Exception) -> None:
        super().__init__(f"{TTL_NOT_SET}{str(cause) or cause.__class__.__name__}")


class CloudDNSConflictError(CloudDNSError):
    """The provider already holds a resource SpatiumDDI must not take over.

    Raised e.g. when a zone create names a hosted zone that already
    exists in the provider account: silently adopting it would put a
    zone SpatiumDDI never created under management (and a later delete
    would tear it down). Callers map this to HTTP 409; the remedy is
    the explicit "Import existing zones" flow, which is the one
    sanctioned adoption path.
    """


def parse_txt_rdata(rdata: str, base: int = 10) -> list[bytes]:
    """The character-strings (octets) of TXT rdata as a zone file reads it.

    A quoted string is one string and an unquoted word is one each, so
    ``v=spf1 -all`` is two. ``\\nnn`` is one octet, in ``base`` 10 (RFC 1035)
    or 8 (Route 53). Semicolons are text: rdata carries no comments.
    """
    strings: list[bytes] = []
    buf = bytearray()
    quoted = started = False
    digits = "01234567" if base == 8 else "0123456789"
    i, n = 0, len(rdata)
    while i < n:
        ch = rdata[i]
        if ch == "\\" and i + 1 < n:
            code = rdata[i + 1 : i + 4]
            if len(code) == 3 and all(c in digits for c in code) and int(code, base) <= 255:
                buf.append(int(code, base))
                i += 4
            else:
                buf += rdata[i + 1].encode("utf-8")
                i += 2
            started = True
            continue
        if ch == '"':
            if quoted or started:
                strings.append(bytes(buf))
                buf.clear()
            quoted, started = not quoted, False
        elif ch.isspace() and not quoted:
            if started:
                strings.append(bytes(buf))
                buf.clear()
                started = False
        else:
            buf += ch.encode("utf-8")
            started = True
        i += 1
    if quoted or started:
        strings.append(bytes(buf))
    return strings or [b""]


def render_txt_rdata(strings: list[bytes], base: int = 10) -> str:
    """Quoted strings for a provider's rdata: printable ASCII as itself, every
    other octet as ``\\nnn`` in ``base``."""
    width = "03o" if base == 8 else "03d"

    def _octet(c: int) -> str:
        if c in (0x22, 0x5C):
            return "\\" + chr(c)
        return chr(c) if 0x20 <= c < 0x7F else "\\" + format(c, width)

    return " ".join('"' + "".join(map(_octet, s)) + '"' for s in strings)


def joined_form(strings: list[bytes]) -> bool:
    """Whether ``strings`` are one text, cut only where 255 bytes force it: what
    a release that joined the strings on read stored."""
    return strings == _chunk_octets(b"".join(strings))


def managed_value_index(
    records: list[RecordData],
    apex: str,
    absolutize: Callable[[str, str], str],
    legacy: Callable[[str], list[list[bytes]]] | None = None,
) -> dict[tuple[str, str], set[tuple[Any, ...]]]:
    """Index managed (DB) records by (absolute name, type) → value keys.

    Used by zone-delete emptying: a provider rrset value may only be
    deleted when its key appears in this index — anything else belongs to
    whoever else writes to the zone and must be left untouched.
    """
    index: dict[tuple[str, str], set[tuple[Any, ...]]] = {}
    for rec in records:
        key = (normalize_fqdn(absolutize(rec.name, apex)), rec.record_type.upper())
        index.setdefault(key, set()).update(record_keys(rec, apex))
        if legacy is not None and key[1] == "TXT":
            index[key].update(rdata_key("TXT", quote_strings(s), apex) for s in legacy(rec.value))
    return index


_NAME_VALUED_TYPES = frozenset({"ALIAS", "CNAME", "DNAME", "MX", "NS", "PTR", "SRV"})


def _absolute_owner(name: str, apex: str) -> str:
    """The FQDN of a record name that is relative to ``apex`` (or already under it)."""
    label = (name or "").strip().lower().rstrip(".")
    bare = apex.rstrip(".")
    if label in ("", "@") or label == bare:
        return apex
    return label + "." if label.endswith("." + bare) else f"{label}.{apex}"


def _comparable_values(record: RecordData, apex: str) -> set[str]:
    """Spellings of one record's value under which two records are the same
    one, whichever of the DB and the provider it came from."""
    rtype = record.record_type.upper()
    value = record.value.strip()
    if rtype == "TXT":
        # The joined text too: a provider read that joins the strings (Hetzner,
        # Azure before #7076) still names the same record.
        return {quote_txt(record.value), "joined " + b"".join(txt_strings(record.value)).hex()}
    if rtype == "CAA":
        return {caa_key(value)}
    if rtype in ("A", "AAAA"):
        try:
            return {ipaddress.ip_address(value).compressed}
        except ValueError:
            return {value}
    if rtype not in _NAME_VALUED_TYPES:
        return {" ".join(value.split()).lower()}
    numbers: tuple[int | None, ...] = (record.priority, record.weight, record.port)
    target = value
    if rtype in ("MX", "SRV") and record.priority is None:
        # A provider that keeps the whole rdata in one string (Hetzner).
        target, *split = split_structured_rdata(rtype, value)
        numbers = tuple(split)
    prefix = ""
    if rtype == "MX":
        prefix = f"{10 if numbers[0] is None else numbers[0]} "
    elif rtype == "SRV":
        prefix = "".join(f"{n or 0} " for n in numbers)
    target = apex if target == "@" else target.lower()
    out = {prefix + target.rstrip(".")}
    if not target.endswith("."):
        out.add(prefix + f"{target}.{apex}".rstrip("."))
    return out


def records_in_zone(records: Iterable[RecordData], apex: str) -> list[RecordData]:
    """``records`` without what the provider itself puts in every zone."""
    apex = normalize_fqdn(apex)
    return [
        r
        for r in records
        if r.record_type.upper() != "SOA"
        and not (r.record_type.upper() == "NS" and _absolute_owner(r.name, apex) == apex)
    ]


def unmanaged_records(
    live: Iterable[RecordData],
    apex: str,
    managed: Iterable[RecordData],
    legacy: Callable[[str], list[list[bytes]]] | None = None,
) -> list[str]:
    """``"name TYPE"`` of every record at the provider that SpatiumDDI does not
    have (#7080). ``live`` are the zone's records as the driver reads them."""
    apex = normalize_fqdn(apex)
    ours: dict[tuple[str, str], set[str]] = {}
    for rec in managed:
        key = (_absolute_owner(rec.name, apex), rec.record_type.upper())
        ours.setdefault(key, set()).update(_comparable_values(rec, apex))
        if legacy is not None and key[1] == "TXT":
            ours[key].update(quote_strings(s) for s in legacy(rec.value))
    foreign: set[str] = set()
    for rec in records_in_zone(live, apex):
        key = (_absolute_owner(rec.name, apex), rec.record_type.upper())
        if not _comparable_values(rec, apex) & ours.get(key, set()):
            foreign.add(f"{key[0]} {key[1]}")
    return sorted(foreign)


@dataclass(frozen=True)
class CloudDNSZone:
    """A hosted zone discovered on a cloud DNS provider.

    ``name`` is normalised to a trailing-dot FQDN. ``zone_id`` is the
    provider's opaque handle (Cloudflare zone id, Route 53 hosted-zone
    id, Azure zone resource name, GCP managed-zone name) — providers may
    need it to scope record calls and should cache/resolve it from
    ``name`` when not threaded through.
    """

    name: str
    zone_id: str = ""
    is_reverse: bool = False
    dnssec_enabled: bool = False
    record_count: int | None = None
    private: bool = False


@dataclass(frozen=True)
class CloudDNSProbe:
    """Result of a cloud DNS credential probe (Add-DNS-server test button)."""

    ok: bool
    message: str
    zone_count: int | None = None


def normalize_fqdn(name: str) -> str:
    """Lower-case + ensure a single trailing dot. ``""`` / ``"@"`` → ``"."``."""
    n = (name or "").strip().lower()
    if not n or n == "@":
        return "."
    if not n.endswith("."):
        n += "."
    return n


def compose_structured_rdata(record: RecordData, txt_base: int = 10) -> str:
    """Compose the provider rdata string for one record from the split form.

    The record API stores MX / SRV split: ``value`` is the bare target and
    priority / weight / port live in their own columns (#1526). Providers
    whose rdata is a single string (Route 53, Google Cloud DNS) need the
    composed wire form — ``"<pref> <target>"`` for MX,
    ``"<priority> <weight> <port> <target>"`` for SRV. Defaults mirror the
    agent renderers: MX preference 10, SRV fields 0. A TXT value is quoted and
    cut into strings of at most 255 bytes (#7076), escapes in ``txt_base``.
    Every other type's rdata is the value verbatim.
    """
    rtype = record.record_type.upper()
    if rtype == "TXT":
        return render_txt_rdata(txt_strings(record.value), txt_base)
    if rtype == "MX":
        pref = record.priority if record.priority is not None else 10
        return f"{pref} {record.value}"
    if rtype == "SRV":
        prio = record.priority if record.priority is not None else 0
        weight = record.weight if record.weight is not None else 0
        port = record.port if record.port is not None else 0
        return f"{prio} {weight} {port} {record.value}"
    if rtype == "CAA":
        # Route 53 and Cloud DNS take the quoted presentation form; a bare
        # stored value would be refused, or stored without its quotes (#2943).
        return caa_presentation(record.value)
    return record.value


def split_structured_rdata(
    record_type: str, rdata: str
) -> tuple[str, int | None, int | None, int | None]:
    """Split a provider rdata string into ``(value, priority, weight, port)``.

    The inverse of :func:`compose_structured_rdata`, for MX / SRV reads so
    imports + drift store the same split shape the record API writes. A
    value that doesn't parse as the structured form is returned verbatim
    with all three fields ``None`` rather than failing the whole pull.
    """
    rtype = record_type.upper()
    raw = (rdata or "").strip()
    if rtype == "MX":
        head, sep, rest = raw.partition(" ")
        if sep and head.isascii() and head.isdigit() and rest.strip():
            return rest.strip(), int(head), None, None
        return raw, None, None, None
    if rtype == "SRV":
        parts = raw.split(None, 3)
        if len(parts) == 4 and all(p.isascii() and p.isdigit() for p in parts[:3]):
            return parts[3].strip(), int(parts[0]), int(parts[1]), int(parts[2])
        return raw, None, None, None
    return raw, None, None, None


# Types whose value is a host name: the same with or without the root dot, in
# any case.
_HOST_TYPES = frozenset({"CNAME", "NS", "MX", "PTR", "DNAME"})
# Types whose priority is part of the record's identity (two MX with the same
# exchange and different preferences are two records).
_PRIORITY_TYPES = frozenset({"MX", "SRV", "URI"})

# Types whose value is this many numbers and then hex digits, which a provider
# may keep in the other case or in groups.
_HEX_TYPES = {"DS": 3, "CDS": 3, "SSHFP": 2, "TLSA": 3, "SMIMEA": 3}


def host_key(value: str, zone_fqdn: str) -> str:
    text = (value or "").strip().lower()
    if text == "@":
        text = normalize_fqdn(zone_fqdn)
    return text.rstrip(".")


def _caa_value_key(value: str) -> str:
    parsed = parse_caa(value)
    if parsed is None:
        return caa_key(value)
    flags, tag, raw = parsed
    tag = tag.lower()
    if tag in ("issue", "issuewild"):
        # The value starts with the CA's domain name, which DigitalOcean wants
        # with a root dot and gives back without one.
        domain, sep, rest = raw.partition(b";")
        raw = domain.strip().lower().rstrip(b".") + sep + rest
    return caa_text(flags, tag, raw)


def value_key(record: RecordData, zone_fqdn: str) -> tuple[Any, ...]:
    """The form in which two spellings of one value compare equal, for every
    hosted driver's create, update and delete (#7328). The priority is
    compared separately (:func:`value_priority`)."""
    rtype = record.record_type.upper()
    value = record.value or ""
    if rtype == "TXT":
        # The character-strings, so quoted and unquoted text are one value.
        return tuple(txt_strings(value))
    if rtype == "CAA":
        return (_caa_value_key(value),)
    if rtype in ("A", "AAAA"):
        try:
            return (ipaddress.ip_address(value.strip()).compressed,)
        except ValueError:
            # An alias target under an address type (Route 53).
            return (host_key(value, zone_fqdn),)
    if rtype == "SRV":
        return (record.weight or 0, record.port or 0, host_key(value, zone_fqdn))
    if rtype in _HOST_TYPES:
        return (host_key(value, zone_fqdn),)
    if rtype in _HEX_TYPES:
        fields = value.split()
        numbers = _HEX_TYPES[rtype]
        return (*fields[:numbers], "".join(fields[numbers:]).lower())
    return (value.strip(),)


def value_priority(record: RecordData) -> int | None:
    rtype = record.record_type.upper()
    if rtype == "SRV":
        return record.priority or 0
    return record.priority if rtype in _PRIORITY_TYPES else None


def rdata_key(rtype: str, rdata: str, zone_fqdn: str, txt_base: int = 10) -> tuple[Any, ...]:
    """:func:`value_key` and priority of one rdata string, for the providers
    that keep the whole rdata in one (Route 53, Google, Hetzner). TXT escapes
    are read in ``txt_base``."""
    rtype = rtype.upper()
    priority = weight = port = None
    if rtype == "TXT":
        value = quote_strings(parse_txt_rdata(rdata, txt_base))
    else:
        value, priority, weight, port = split_structured_rdata(rtype, rdata)
    record = RecordData(
        name="@",
        record_type=rtype,
        value=value,
        ttl=None,
        priority=priority,
        weight=weight,
        port=port,
    )
    return (value_key(record, zone_fqdn), value_priority(record))


def record_key(record: RecordData, zone_fqdn: str) -> tuple[Any, ...]:
    """:func:`rdata_key` of one of our records, defaults filled in as the
    write sends them."""
    return rdata_key(record.record_type, compose_structured_rdata(record), zone_fqdn)


def record_keys(record: RecordData, zone_fqdn: str) -> set[tuple[Any, ...]]:
    """Every key a provider may hold one DB record's value under."""
    keys = {record_key(record, zone_fqdn)}
    if record.priority is None and record.record_type.upper() in ("MX", "SRV"):
        # A row whose numbers are still inside its value.
        keys.add(rdata_key(record.record_type, record.value, zone_fqdn))
    return keys


class CloudDNSDriverBase(DNSDriver):
    """Agentless base for cloud-hosted authoritative DNS providers."""

    name: str = "cloud_dns"
    # Ordered credential field names the Add-DNS-server modal renders +
    # the probe validates as required. Providers override.
    credential_fields: tuple[str, ...] = ()

    # ── Agentless no-ops (control plane talks to the cloud API) ─────────
    def render_server_config(
        self, server: Any, options: ServerOptions, *, bundle: ConfigBundle | None = None
    ) -> str:
        return ""

    def render_zone_config(self, zone: ZoneData) -> str:
        return ""

    def render_zone_file(self, zone: ZoneData, records: list[RecordData]) -> str:
        return ""

    def render_rpz_zone(self, blocklist: EffectiveBlocklistData) -> str:
        return ""

    async def reload_config(self, server: Any) -> None:
        return

    async def reload_zone(self, server: Any, zone_name: str) -> None:
        return

    def validate_config(self, bundle: ConfigBundle) -> tuple[bool, list[str]]:
        # No daemon config is rendered for cloud DNS; the bundle is
        # informational. Accept anything so upstream validators don't block.
        return (True, [])

    #: Whether ``CloudDNSZone.zone_id`` is an id of the provider's own, not the
    #: zone's name again.
    zone_id_is_opaque: bool = False

    async def zone_copy_ids(self, server: Any, zone_name: str) -> frozenset[str] | None:
        if not self.zone_id_is_opaque:
            return None
        apex = normalize_fqdn(zone_name)
        zones = await self._list_zones(server, self._load_credentials(server))
        return frozenset(z.zone_id for z in zones if z.name == apex and z.zone_id)

    def _account_identity(self, creds: dict[str, Any]) -> str | None:
        """The provider account these credentials reach; None when unknown."""
        return None

    def provider_identity(self, server: Any) -> str | None:
        try:
            account = self._account_identity(self._load_credentials(server))
        except Exception:  # noqa: BLE001 — unknown identity, caller fails safe
            return None
        return f"{self.name}:{account}" if account else None

    def unnamed_destination(self, server: Any) -> str | None:
        """The credentials themselves: another token may be another account."""
        try:
            creds = self._load_credentials(server)
        except CloudDNSError:
            return None
        # Only ever compared; a key-derivation function as the input is secret.
        return hashlib.scrypt(
            json.dumps(creds, sort_keys=True, default=str).encode(),
            salt=b"spatiumddi-zone-delete",
            n=2**14,
            r=8,
            p=1,
            dklen=16,
        ).hex()

    # ── TXT (#7076) ─────────────────────────────────────────────────────
    #: The base of a ``\\nnn`` escape in the provider's TXT rdata.
    txt_escape_base: int = 10
    #: True where an older release read a TXT of several strings as one: Azure
    #: before #7076, Hetzner before #7307.
    joined_txt_on_read: bool = False

    def legacy_txt_strings(self, value: str) -> list[list[bytes]]:
        """The strings a release before #7076 left at the provider for a
        stored TXT ``value``. Empty when it could not write one wrong."""
        return []

    def _as_held(
        self,
        changed: RecordData,
        members: list[RecordData],
        held: list[list[bytes]],
        *,
        deleting: bool,
    ) -> list[RecordData]:
        """``members`` for a write of the whole set, where a joined value stored
        by an older release goes in the strings the provider holds (``held``),
        so the write neither recuts it nor adds a second copy (#7307). The
        record being written keeps its own strings, and one being deleted does
        not come back."""
        if changed.record_type.upper() != "TXT":
            return members
        mine = txt_strings(changed.value)
        by_text = {b"".join(s): s for s in held if not (deleting and s == mine)}
        out: list[RecordData] = []
        for member in members:
            strings = txt_strings(member.value)
            other = by_text.get(b"".join(strings))
            if (
                other is not None
                and strings not in held
                and joined_form(strings)
                and (deleting or strings != mine)
            ):
                member = replace(member, value=quote_strings(other))
            out.append(member)
        return out

    def _live_key(self, rtype: str, rdata: str, zone_fqdn: str) -> tuple[Any, ...]:
        """A live rdata in the form :func:`record_key` gives ours (#7328)."""
        return rdata_key(rtype, rdata, zone_fqdn, self.txt_escape_base)

    def _legacy_live_keys(
        self, record: RecordData, members: Iterable[RecordData], zone_fqdn: str
    ) -> set[tuple[Any, ...]]:
        """:meth:`_legacy_keys` as keys (``quote_strings`` escapes in decimal)."""
        return {
            rdata_key(record.record_type, v, zone_fqdn) for v in self._legacy_keys(record, members)
        }

    def _doomed(
        self, record: RecordData, members: list[RecordData], zone_fqdn: str
    ) -> Callable[[str], bool]:
        """Which live rdata a delete of ``record`` takes out: its value in any
        spelling, or as an older release wrote it, unless a record that stays
        (``members``) is that value too."""
        rtype = record.record_type.upper()
        keys = {record_key(record, zone_fqdn)}
        keys |= self._legacy_live_keys(record, members, zone_fqdn)
        spared = {record_key(m, zone_fqdn) for m in members}
        return lambda rdata: (k := self._live_key(rtype, rdata, zone_fqdn)) in keys - spared

    def _distinct_rdata(self, rtype: str, values: list[str], zone_fqdn: str) -> list[str]:
        """``values`` with one spelling of each: a provider refuses a set that
        holds a value twice."""
        out: dict[tuple[Any, ...], str] = {}
        for value in values:
            out.setdefault(self._live_key(rtype, value, zone_fqdn), value)
        return list(out.values())

    def _legacy_keys(self, record: RecordData, members: Iterable[RecordData]) -> set[str]:
        """Live values that are ``record`` as an older release wrote it, and
        are not another record at the name (``members``) spelled that way."""
        if record.record_type.upper() != "TXT":
            return set()
        old = {quote_strings(s) for s in self.legacy_txt_strings(record.value)}
        return old - {quote_txt(m.value) for m in (record, *members)}

    # ── What the provider holds and SpatiumDDI does not write ───────────
    async def delete_refusals(
        self, server: Any, zone_name: str, records: list[RecordData]
    ) -> list[str | None]:
        """Why each record cannot be deleted at the provider, or None (#7082).

        Asked before a record leaves SpatiumDDI, so a refused one stays listed.
        A provider with nothing it refuses to delete answers without a call.
        """
        return [None] * len(records)

    def stored_record_name(self, name: str) -> str:
        """A stored record name in the form the provider's reads return it."""
        return name

    # ── Credential handling ─────────────────────────────────────────────
    def _load_credentials(self, server: Any) -> dict[str, Any]:
        """Decrypt the provider credential dict from the server row.

        Raises :class:`CloudDNSError` when unset so the caller can tell
        "not configured" apart from "API rejected the key".
        """
        blob = getattr(server, "credentials_encrypted", None)
        if not blob:
            raise CloudDNSError(
                f"DNS server {getattr(server, 'name', '<unknown>')!r} has no "
                f"{self.name} credentials configured."
            )
        try:
            return decrypt_dict(blob)
        except ValueError as exc:
            raise CloudDNSError(f"{self.name} credentials could not be decrypted: {exc}") from exc

    # ── Record write path (synchronous, control-plane) ──────────────────
    async def apply_record_change(self, server: Any, change: RecordChange) -> None:
        """Apply one record op against the cloud provider.

        ``record_ops._apply_agentless`` calls this and records the op as
        ``applied`` / ``failed`` on a ``DNSRecordOp`` row. Per-op failures
        raise here; the default batch loop in :class:`DNSDriver` isolates
        them into ``RecordChangeResult(ok=False)``.
        """
        creds = self._load_credentials(server)
        await self._apply_record(server, creds, change)
        logger.info(
            "cloud_dns.apply_record_change",
            driver=self.name,
            server=str(getattr(server, "id", "")),
            zone=change.zone_name,
            op=change.op,
            rtype=change.record.record_type,
        )

    #: True on a driver whose ``_apply_zone`` takes ``adopt_existing`` (it guards
    #: adoption of an existing zone). The others never see the keyword.
    honours_adopt_existing: bool = False

    async def apply_zone_change(
        self,
        server: Any,
        zone: Any,
        op: str,
        *,
        managed_records: list[RecordData] | None = None,
        adopt_existing: bool = False,
    ) -> bool:
        """Create / delete a hosted zone on the provider.

        Called by the zone-CRUD service helper for agentless drivers. ``op``
        is ``create`` | ``delete``. Cloud providers have no rename — the
        caller sends delete+create.

        ``managed_records`` (delete only) is the zone's record set as
        SpatiumDDI's DB knows it, loaded by the caller while the rows
        still exist. A provider that must empty a zone before deleting
        it scopes that emptying to these records: provider-side records
        SpatiumDDI never managed are left untouched, and if they keep
        the provider from deleting the zone, the provider's refusal
        surfaces as the error (an honest failure, never a silent wipe).
        ``None`` means "no scoping information" — the provider must
        not delete ANY record on the way out, only attempt the zone
        delete itself.

        ``adopt_existing`` (create only) tells a driver that guards adoption
        of an existing zone that the zone it finds is SpatiumDDI's own, held
        through another server of the same provider (a same-provider zone
        move, #3805), so its records are not foreign. Only drivers that
        set ``honours_adopt_existing`` receive it; the rest never see it.

        Returns whether the call CHANGED the provider (#1537). ``False``
        means the provider was already in the requested state — the zone
        already existed on create, or was already gone on delete — and
        the call did nothing. The caller's partial-failure compensation
        must not undo a change that was never made: compensating a
        create that found the zone already there would delete a zone
        this request did not create, records and all.
        """
        if op not in {"create", "delete"}:
            raise ValueError(f"{self.name}.apply_zone_change: unsupported op {op!r}")
        # #7086 — the API refuses this with a 422; refused here too for the
        # paths that do not come through it (Sync with Servers, a zone owed
        # from an older release). Only the create: a zone stored that way can
        # still be deleted. Technitium's API driver has its own refusal (#1784).
        zone_type = getattr(zone, "zone_type", None)
        if (
            self.name != "technitium_api"
            and op == "create"
            and zone_type not in (None, "", "primary")
        ):
            raise ValueError(
                f"a {zone_type} zone cannot be made at a hosted DNS provider: SpatiumDDI "
                "creates only primary zones there. Use a BIND9 group for it."
            )
        creds = self._load_credentials(server)
        extra: dict[str, Any] = (
            {"adopt_existing": True} if adopt_existing and self.honours_adopt_existing else {}
        )
        result = await self._apply_zone(
            server, creds, zone, op, managed_records=managed_records, **extra
        )
        # ``None`` = a driver that does not report the distinction; treat
        # it as a change, which is what every driver did before #1537.
        changed = result is not False
        logger.info(
            "cloud_dns.apply_zone_change",
            driver=self.name,
            server=str(getattr(server, "id", "")),
            zone=getattr(zone, "name", ""),
            op=op,
            changed=changed,
        )
        return changed

    # ── A zone that is there already (#7080) ────────────────────────────
    async def _live_records(
        self, server: Any, creds: dict[str, Any], zone_name: str
    ) -> list[RecordData]:
        """Every record the provider holds in the zone, for the two checks
        below. A driver whose record read leaves some out overrides this."""
        return await self._list_zone_records(server, creds, zone_name)

    def _take_existing_zone(
        self, server: Any, zone_name: str, live: list[RecordData], adopt_existing: bool
    ) -> bool:
        """What a zone create does with a zone of that name that is there
        already: ``False`` (nothing changed, take it as it is) when it holds no
        records, or is SpatiumDDI's own reached through another server
        (``adopt_existing``); otherwise refused, so that a later delete here
        cannot take somebody's live zone with it."""
        if records_in_zone(live, zone_name) and not adopt_existing:
            raise CloudDNSConflictError(
                f"{self.name}: a zone named {zone_name!r} already exists at the provider "
                "and holds records; SpatiumDDI will not adopt a zone it did not create. "
                "Use 'Import existing zones' (POST /api/v1/dns/import/cloud/preview, "
                "then POST /api/v1/dns/import/cloud/commit) to bring it under "
                "management, or delete it at the provider and retry."
            )
        logger.info(
            "cloud_dns.zone_create_already_exists",
            driver=self.name,
            server=str(getattr(server, "id", "")),
            zone=zone_name,
        )
        return False

    async def existing_zone_refusal(self, server: Any, zone_name: str) -> str | None:
        """Why a zone create would refuse the zone the provider lists under this
        name, or None where it would take it. Only reads (#7266)."""
        creds = self._load_credentials(server)
        live = await self._live_records(server, creds, zone_name)
        try:
            self._take_existing_zone(server, zone_name, live, False)
        except CloudDNSConflictError as exc:
            return str(exc)
        return None

    #: Added to a zone delete that fails after SpatiumDDI's records were
    #: taken out to make way for it (#7306).
    records_gone_note = (
        "SpatiumDDI's records had already been removed from the zone there. To "
        "publish them again, restore the zone from the Trash if it is in it, then "
        "use Sync with Servers."
    )

    # Route 53 and Google, which do not delete a zone that holds records, ask
    # this too, before they empty it (#7306).
    def _refuse_unmanaged_delete(
        self,
        zone_name: str,
        live: list[RecordData],
        managed_records: list[RecordData] | None,
    ) -> list[RecordData]:
        """Refuse a zone delete that would destroy records SpatiumDDI does not
        have. These providers delete a zone with everything in it."""
        foreign = unmanaged_records(live, zone_name, managed_records or [], self.legacy_txt_strings)
        if foreign:
            shown = ", ".join(foreign[:5]) + (
                f" and {len(foreign) - 5} more" if len(foreign) > 5 else ""
            )
            raise CloudDNSError(
                f"{self.name}: zone {zone_name!r} still contains records SpatiumDDI does "
                f"not manage ({shown}), so it was left in place. Remove those records at "
                "the provider (or import them), then retry."
            )
        return records_in_zone(live, zone_name)

    # ── Zone / record reads (import + drift sync) ───────────────────────
    async def pull_zones_from_server(self, server: Any) -> list[dict[str, Any]]:
        """List hosted zones on the provider account.

        Returns the same neutral dict shape ``windows_dns`` uses so the
        existing sync-from-server reconciliation + the cloud import
        service consume it identically::

            {"name": "example.com.", "zone_type": "Primary",
             "is_reverse_lookup": False, "dnssec_enabled": False,
             "zone_id": "<provider-handle>", "record_count": 12}
        """
        creds = self._load_credentials(server)
        zones = await self._list_zones(server, creds)
        return [
            {
                "name": normalize_fqdn(z.name),
                "zone_type": "Primary",
                "is_reverse_lookup": z.is_reverse,
                "dnssec_enabled": z.dnssec_enabled,
                "zone_id": z.zone_id,
                "record_count": z.record_count,
                **({"private": True} if z.private else {}),
            }
            for z in zones
        ]

    async def zone_signed(self, server: Any, zone: dict[str, Any]) -> bool | None:
        """Whether the provider signs ``zone`` (a ``pull_zones_from_server``
        entry), for the import preview (#6670). None, or raising, means it
        could not be told. The zone list answers it unless a provider
        overrides this with its own read."""
        return bool(zone.get("dnssec_enabled"))

    async def pull_zone_records(
        self,
        server: Any,
        zone_name: str,
        *,
        tsig: TsigKey | None = None,  # noqa: ARG002 — no AXFR here; see below
    ) -> list[RecordData]:
        """Return the records for ``zone_name`` from the provider.

        Record names are returned **relative** to the zone apex (``"@"``
        for apex) to match BIND9 / Windows pulls, so the import + drift
        machinery keys records consistently across drivers.

        ``tsig`` is accepted and ignored: cloud providers are read over
        their own authenticated HTTP APIs, not AXFR, so there is nothing to
        sign. Callers only pass a key for the drivers in
        ``AXFR_TSIG_DRIVERS``, so in practice this always arrives as None
        — the parameter exists to keep one call signature across drivers
        rather than making every call site branch (#734).
        """
        creds = self._load_credentials(server)
        records = await self._list_zone_records(server, creds, normalize_fqdn(zone_name))
        logger.info(
            "cloud_dns.pull_zone_records",
            driver=self.name,
            server=str(getattr(server, "id", "")),
            zone=zone_name,
            count=len(records),
        )
        return records

    async def pull_zone_for_import(
        self, server: Any, zone_name: str
    ) -> tuple[list[RecordData], list[tuple[str, str]]]:
        """``pull_zone_records``, plus ``(name, type)`` of every record set that
        cannot be imported, so the import can name it (#7577)."""
        return await self.pull_zone_records(server, zone_name), []

    async def zones_left_out(self, server: Any) -> list[str]:  # noqa: ARG002
        """Zones the account has that ``pull_zones_from_server`` does not list."""
        return []

    async def probe(self, server: Any) -> CloudDNSProbe:
        """Cheap credential check for the Add-DNS-server test button.

        Default: list zones and report the count. Providers with a
        cheaper auth-only call may override. Never raises for an expected
        failure — returns ``ok=False`` with the provider message.
        """
        try:
            zones = await self.pull_zones_from_server(server)
        except CloudDNSError as exc:
            return CloudDNSProbe(ok=False, message=str(exc))
        except Exception as exc:  # noqa: BLE001 — surface any SDK error cleanly
            return CloudDNSProbe(ok=False, message=f"{self.name} API error: {exc}")
        return CloudDNSProbe(
            ok=True,
            message=f"Authenticated; {len(zones)} hosted zone(s) visible.",
            zone_count=len(zones),
        )

    async def health_check(self, server: Any) -> tuple[bool, str]:
        """Health hook for ``app.tasks.dns._check_health`` (#1455).

        Without it the health task falls back to a SOA query against
        ``server.host:server.port`` — for a cloud provider that is the
        literal ``"cloudflare"`` on 443, which can never answer, so every
        cloud server sat at ``unreachable`` while its API calls worked.
        The provider API is what the control plane actually drives, so it
        is also what health should measure: reuse :meth:`probe`, which
        already never raises for an expected failure.
        """
        result = await self.probe(server)
        return result.ok, result.message

    # ── Provider hooks (subclasses implement) ───────────────────────────
    @abstractmethod
    async def _list_zones(self, server: Any, creds: dict[str, Any]) -> list[CloudDNSZone]:
        """Return every hosted zone visible to the credentials."""

    @abstractmethod
    async def _list_zone_records(
        self, server: Any, creds: dict[str, Any], zone_name: str
    ) -> list[RecordData]:
        """Return records for ``zone_name`` (FQDN), names relative to apex."""

    @abstractmethod
    async def _apply_record(self, server: Any, creds: dict[str, Any], change: RecordChange) -> None:
        """Create / update / delete one record on the provider."""

    @abstractmethod
    async def _apply_zone(
        self,
        server: Any,
        creds: dict[str, Any],
        zone: Any,
        op: str,
        *,
        managed_records: list[RecordData] | None = None,
    ) -> bool | None:
        """Create / delete one hosted zone on the provider.

        ``managed_records`` is threaded through from
        :meth:`apply_zone_change` — see its docstring for the
        delete-scoping contract. Return ``False`` when the provider was
        already in the requested state and nothing was changed (#1537);
        ``True`` or ``None`` when the zone was created / deleted.
        """

    @abstractmethod
    def capabilities(self) -> dict[str, Any]:
        """Driver capability dict (see ``windows.py`` for the shape)."""


__all__ = [
    "CloudDNSDriverBase",
    "CloudDNSConflictError",
    "CloudDNSError",
    "CloudDNSProbe",
    "CloudDNSZone",
    "compose_structured_rdata",
    "joined_form",
    "records_in_zone",
    "unmanaged_records",
    "managed_value_index",
    "normalize_fqdn",
    "parse_txt_rdata",
    "rdata_key",
    "record_key",
    "record_keys",
    "render_txt_rdata",
    "split_structured_rdata",
    "value_key",
    "value_priority",
    "host_key",
]
