"""Record writes for hosted providers that keep one row per value.

Cloudflare, DigitalOcean, Linode and Vultr have no RRset: every value is a
row with its own id, and a provider does not spell a value the way it was
typed (no root dot, SRV split into fields, a TXT in quotation marks). One
routine reads the rows at a name + type and compares values in one canonical
form (:func:`value_key`), for create, update and delete alike (#7075, #7078).

* A create or update that carries ``change.rrset`` (#783) makes the rows at
  that name + type match the set: missing values are written first, rows no
  member matches are removed afterwards, so the name is not left unanswered.
  A CNAME holds one value, so its row is changed in place. A row somebody
  added at the provider at the same name + type is removed too: SpatiumDDI
  owns the RRsets it manages, as with the drivers that write whole RRsets.
  The provider's own name servers at the apex are the exception.
* A delete removes the rows that hold the deleted value, and nothing else.
"""

from __future__ import annotations

import ipaddress
from abc import abstractmethod
from dataclasses import dataclass, replace
from typing import Any

import structlog

from app.drivers.dns._caa import caa_key, caa_text, parse_caa
from app.drivers.dns._cloud_base import CloudDNSDriverBase, CloudDNSError, normalize_fqdn
from app.drivers.dns._txt import txt_strings
from app.drivers.dns.base import RecordChange, RecordData

logger = structlog.get_logger(__name__)

# Types whose value is a host name: the same with or without the root dot, in
# any case.
_HOST_TYPES = frozenset({"CNAME", "NS", "MX", "PTR", "DNAME"})
# Types whose priority is part of the record's identity (two MX with the same
# exchange and different preferences are two records).
_PRIORITY_TYPES = frozenset({"MX", "SRV", "URI"})
# Types a name can hold only once: the row is changed in place, because a
# provider refuses a second one beside it.
_SINGLE_VALUE_TYPES = frozenset({"CNAME", "DNAME"})


def _host_key(value: str, zone_fqdn: str) -> str:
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
    """The form in which two spellings of one value compare equal. The
    priority is compared separately (:func:`_priority`)."""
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
            return (value.strip().lower(),)
    if rtype == "SRV":
        return (record.weight or 0, record.port or 0, _host_key(value, zone_fqdn))
    if rtype in _HOST_TYPES:
        return (_host_key(value, zone_fqdn),)
    return (value.strip(),)


def _priority(record: RecordData) -> int | None:
    rtype = record.record_type.upper()
    if rtype == "SRV":
        return record.priority or 0
    return record.priority if rtype in _PRIORITY_TYPES else None


def _a_labels(name: str) -> str:
    """``name`` with internationalised labels in their ``xn--`` form, which a
    provider may give back in Unicode."""
    if name.isascii():
        return name
    try:
        return name.encode("idna").decode("ascii")
    except UnicodeError:
        return name


def _relative(name: str, zone_fqdn: str) -> str:
    """``name`` as a lower-case label relative to the zone (apex → ``"@"``)."""
    text = _a_labels((name or "").strip().lower().rstrip("."))
    zone = _a_labels(normalize_fqdn(zone_fqdn).rstrip("."))
    if not text or text == zone:
        return "@"
    return text.removesuffix("." + zone)


@dataclass(frozen=True)
class HeldRow:
    """One row the provider holds: as it sent it, and as we read it."""

    raw: dict[str, Any]
    record: RecordData


def _holds(row: HeldRow, want: RecordData, zone_fqdn: str) -> bool:
    """Whether ``row`` holds ``want``'s value. A wanted record without a
    priority matches any."""
    if value_key(row.record, zone_fqdn) != value_key(want, zone_fqdn):
        return False
    return _priority(want) is None or _priority(row.record) == _priority(want)


def _claim(
    wanted: list[RecordData], rows: list[HeldRow], zone_fqdn: str
) -> list[tuple[RecordData, HeldRow | None]]:
    """Give each wanted record one row that holds it, taking it out of ``rows``."""
    out: list[tuple[RecordData, HeldRow | None]] = []
    for want in wanted:
        row = next((r for r in rows if _holds(r, want, zone_fqdn)), None)
        if row is not None:
            rows.remove(row)
        out.append((want, row))
    return out


class RowDNSDriverBase(CloudDNSDriverBase):
    """A hosted provider with one row per value.

    ``zone_ref`` below is whatever the driver addresses the zone by.
    """

    #: Host-name suffix of the provider's own name servers.
    provider_ns_suffix: str = ""
    #: True where a record name that ends in the zone name is sent as the part
    #: before it: ``www.example.com`` typed in zone ``example.com`` lands on
    #: ``www``.
    collapses_zone_suffix: bool = False

    def _name_key(self, name: str, zone_fqdn: str) -> str:
        """A record name, ours or a row's, in the form this driver writes it.
        Where it is sent as typed, ``www.example.com`` without a root dot is a
        name below the zone, not ``www``."""
        text = (name or "").strip().lower()
        if self.collapses_zone_suffix or text.endswith("."):
            return _relative(text, zone_fqdn)
        return _a_labels(text) or "@"

    def _lands_elsewhere(self, name: str, zone_fqdn: str) -> bool:
        """Whether ``name`` is written under another name than it is stored as,
        so the database's set for it says nothing about the rows there."""
        literal = _a_labels((name or "").strip().lower().rstrip(".")) or "@"
        return self._name_key(name, zone_fqdn) != literal

    @abstractmethod
    async def _list_rows(self, client: Any, zone_ref: Any, name: str, rtype: str) -> list[dict]:
        """Every row that may be at ``name`` + ``rtype``, all pages. Rows of
        other names or types may be among them."""

    @abstractmethod
    def _row_record(self, row: dict[str, Any], zone_fqdn: str) -> RecordData:
        """A provider row as a neutral record."""

    def _query_name(self, record: RecordData, zone_fqdn: str) -> str:
        return record.name

    @abstractmethod
    async def _create_row(
        self, client: Any, zone_ref: Any, change: RecordChange, held: list[HeldRow]
    ) -> None:
        """Add ``change.record``. ``held`` is what is at the name already."""

    @abstractmethod
    async def _replace_row(
        self, client: Any, zone_ref: Any, change: RecordChange, row: HeldRow
    ) -> None:
        """Rewrite ``row`` to hold ``change.record``."""

    @abstractmethod
    async def _delete_row(self, client: Any, zone_ref: Any, row: HeldRow) -> None: ...

    def _member_record(self, change: RecordChange, member: RecordData) -> RecordData:
        """An RRset member as it is to be written: with the op's own TTL."""
        return replace(member, ttl=change.record.ttl)

    def _row_is_stale(self, row: HeldRow, want: RecordData, own: bool) -> bool:
        """Whether a row that holds the value must still be rewritten."""
        return False

    async def _rows_at(
        self, client: Any, zone_ref: Any, zone_fqdn: str, record: RecordData
    ) -> list[HeldRow]:
        rtype = record.record_type.upper()
        name = self._name_key(record.name, zone_fqdn)
        held: list[HeldRow] = []
        query = self._query_name(record, zone_fqdn)
        for raw in await self._list_rows(client, zone_ref, query, record.record_type):
            if str(raw.get("type")).upper() != rtype:
                continue
            if self._name_key(str(raw.get("name") or ""), zone_fqdn) == name:
                held.append(HeldRow(raw, self._row_record(raw, zone_fqdn)))
        return held

    async def _apply_rows(self, client: Any, zone_ref: Any, change: RecordChange) -> None:
        if change.op not in ("create", "update", "delete"):
            raise CloudDNSError(f"{self.name}: unsupported record op {change.op!r}")
        zone_fqdn = normalize_fqdn(change.zone_name)
        rec = change.record
        rtype = rec.record_type.upper()
        held = await self._rows_at(client, zone_ref, zone_fqdn, rec)
        members = change.rrset.as_records(rec) if change.rrset else []

        if change.op == "delete":
            await self._delete_value(client, zone_ref, change, held, members)
            return

        if not members or self._lands_elsewhere(rec.name, zone_fqdn):
            # No resolved set (DNS pools, the cutover TTL pre-flight, or an op
            # that predates #783), or one that belongs to another name: only
            # this value is known, so no other row is removed. An empty set is
            # never read as "remove everything".
            row = next((r for r in held if _holds(r, rec, zone_fqdn)), None)
            if row is None and change.op == "update" and rtype in _SINGLE_VALUE_TYPES:
                row = held[0] if held else None
            if row is None:
                await self._create_row(client, zone_ref, change, held)
            elif change.op == "update":
                await self._replace_row(client, zone_ref, change, row)
            return

        wanted: list[RecordData] = []
        for member in members:
            want = self._member_record(change, member)
            if not any(
                value_key(want, zone_fqdn) == value_key(w, zone_fqdn)
                and _priority(want) == _priority(w)
                for w in wanted
            ):
                wanted.append(want)

        def is_own(want: RecordData) -> bool:
            return value_key(want, zone_fqdn) == value_key(rec, zone_fqdn) and _priority(
                want
            ) == _priority(rec)

        unmatched = list(held)
        missing: list[RecordData] = []
        for want, row in _claim(wanted, unmatched, zone_fqdn):
            if row is None:
                missing.append(want)
            elif self._row_is_stale(row, want, is_own(want)):
                await self._replace_row(client, zone_ref, replace(change, record=want), row)

        # A sibling the provider cannot hold at all (stored before the record
        # API refused it) must not stop every later change at the name.
        refusal = getattr(self, "record_value_refusal", None)
        for want in list(missing):
            if refusal and not is_own(want) and (reason := refusal(rtype, want.value)):
                logger.warning(
                    "cloud_dns.record_member_skipped", driver=self.name, name=rec.name, why=reason
                )
                missing.remove(want)

        extra = [r for r in unmatched if not self._is_provider_ns(r, zone_fqdn)]
        if rtype in _SINGLE_VALUE_TYPES:
            while missing and extra:
                await self._replace_row(
                    client, zone_ref, replace(change, record=missing.pop(0)), extra.pop(0)
                )
        for want in missing:
            await self._create_row(client, zone_ref, replace(change, record=want), held)
        for row in extra:
            await self._remove(client, zone_ref, change, row)

    def _is_provider_ns(self, row: HeldRow, zone_fqdn: str) -> bool:
        record = row.record
        return (
            bool(self.provider_ns_suffix)
            and record.record_type.upper() == "NS"
            and _relative(record.name, zone_fqdn) == "@"
            and _host_key(record.value, zone_fqdn).endswith(self.provider_ns_suffix)
        )

    async def _delete_value(
        self,
        client: Any,
        zone_ref: Any,
        change: RecordChange,
        held: list[HeldRow],
        survivors: list[RecordData],
    ) -> None:
        zone_fqdn = normalize_fqdn(change.zone_name)
        left = list(held)
        # Two records can differ only in spelling; the one that stays keeps
        # its row. Every other row with this value goes.
        _claim(survivors, left, zone_fqdn)
        doomed = [r for r in left if _holds(r, change.record, zone_fqdn)]
        if others := [r for r in left if r not in doomed]:
            # Not ours to remove, but worth a word: a delete that found no row
            # of its own and left these would otherwise look like any other.
            logger.warning(
                "cloud_dns.delete_left_other_rows",
                driver=self.name,
                zone=change.zone_name,
                name=change.record.name,
                rtype=change.record.record_type,
                value=change.record.value,
                removing=len(doomed),
                left=[r.record.value for r in others],
            )
        for row in doomed:
            await self._remove(client, zone_ref, change, row)

    async def _remove(self, client: Any, zone_ref: Any, change: RecordChange, row: HeldRow) -> None:
        await self._delete_row(client, zone_ref, row)
        logger.info(
            "cloud_dns.record_row_removed",
            driver=self.name,
            zone=change.zone_name,
            name=change.record.name,
            rtype=change.record.record_type,
            value=row.record.value,
            priority=row.record.priority,
        )
