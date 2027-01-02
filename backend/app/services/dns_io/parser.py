"""RFC 1035 zone-file parser using dnspython."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import dns.exception
import dns.grange
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.tokenizer
import dns.zone
import dns.zonefile

from app.models.dns import DNS_TTL_MAX, servable_ttl

# Record types SpatiumDDI stores in DNSRecord (matches VALID_RECORD_TYPES in router).
SUPPORTED_RECORD_TYPES = {
    "A",
    "AAAA",
    "CNAME",
    "MX",
    "TXT",
    "NS",
    "PTR",
    "SRV",
    "CAA",
    "TLSA",
    "SSHFP",
    "NAPTR",
    "LOC",
    "SOA",
    "SVCB",
    "HTTPS",
    "DNAME",
}


class ZoneParseError(ValueError):
    """Raised when a zone file cannot be parsed."""


#: The most records the ``$GENERATE`` lines of one zone file may make, all
#: together: the row cap of the spreadsheet import. dnspython sets none, and a
#: line of a few bytes can name any number of them.
MAX_GENERATED_RECORDS = 10_000

#: How many names of records outside the zone are kept to be shown (#7404); the
#: count is always the full one.
MAX_OUTSIDE_NAMES = 20

OUTSIDE_ZONE_PHRASE = "their names are not in the zone"


class _BoundedReader(dns.zonefile.Reader):
    """dnspython's zone reader, counting what ``$GENERATE`` is asked to make
    and what it passes over as outside the zone.

    The counts sit where the reader runs the directive, not in a scan of the
    text: the reader also runs one that follows another on the same line.
    """

    generated = 0
    #: Records left out because their name is not in the zone (#7404), and the
    #: first few of their names.
    outside = 0
    outside_names: list[str]
    #: Whether there are names past the ones kept.
    outside_more = False
    #: Records the ``$GENERATE`` line being read names, else 0.
    _range = 0

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.outside_names = []

    def _eat_line(self) -> None:
        # dnspython calls this for one thing only: a record whose name is not
        # below the zone's origin, which it drops without a word (#7404).
        rtype = None
        while True:
            token = self.tok.get()
            if token.is_eol_or_eof():
                break
            if rtype is None and token.is_identifier():
                try:
                    rtype = dns.rdatatype.from_text(token.value)
                except Exception:  # noqa: BLE001 - a TTL, class or rdata word
                    pass
        # An SOA is never imported as a record, so it is not one left out.
        if rtype == dns.rdatatype.SOA:
            return
        # A $GENERATE stops at its first name outside the zone: the names share
        # their suffix, so the whole range is outside.
        self.outside += self._range or 1
        name = self.last_name.to_text() if self.last_name is not None else "?"
        if name not in self.outside_names:
            if len(self.outside_names) < MAX_OUTSIDE_NAMES:
                self.outside_names.append(name)
            else:
                self.outside_more = True

    def _generate_line(self) -> None:
        token = self.tok.get()
        try:
            start, stop, step = dns.grange.from_text(token.value)
        except Exception:  # noqa: BLE001 - the parse reports it
            pass
        else:
            self._range = (stop - start) // step + 1
            self.generated += self._range
        if self.generated > MAX_GENERATED_RECORDS:
            raise ZoneParseError(
                f"The $GENERATE lines of this zone file make more than "
                f"{MAX_GENERATED_RECORDS:,} records, the most one import takes. "
                "Use smaller ranges, or import the file in parts."
            )
        self.tok.unget(token)
        try:
            super()._generate_line()  # type: ignore[misc]
        finally:
            self._range = 0


def _read_zone(text: str, origin: str) -> tuple[dns.zone.Zone, _BoundedReader]:
    """``dns.zone.from_text(..., relativize=False, check_origin=False)`` with
    the bounded reader, which ``from_text`` has no argument for."""
    zone = dns.zone.Zone(origin, dns.rdataclass.IN, relativize=False)
    with zone.writer(True) as txn:
        tokens = dns.tokenizer.Tokenizer(text, "<string>")
        reader = _BoundedReader(tokens, dns.rdataclass.IN, txn)
        reader.read()
    return zone, reader


@dataclass(frozen=True)
class ParsedRecord:
    """Normalized representation of one DNS resource record.

    `name` is the label relative to the zone (``@`` means the apex).
    `value` is the rdata in presentation format, without any trailing dot
    where dnspython would omit one — matching how records are stored in
    the DNSRecord table.
    """

    name: str
    record_type: str
    value: str
    ttl: int | None = None
    priority: int | None = None
    weight: int | None = None
    port: int | None = None
    # The file's TTL when it is past what a server can serve (RFC 2181's
    # 2^31-1). ``ttl`` is then None, so the BIND9 configuration importer keeps
    # inheriting $TTL; the zone-file import reports the row (#2913).
    bad_ttl: int | None = None

    def key(self) -> tuple[str, str, str]:
        """Identity tuple used for diffing (name, type, value)."""
        return (self.name.lower(), self.record_type.upper(), self.value)


@dataclass(frozen=True)
class ParsedSOA:
    """SOA fields extracted from a zone file."""

    primary_ns: str
    admin_email: str
    serial: int
    refresh: int
    retry: int
    expire: int
    minimum: int
    ttl: int


@dataclass(frozen=True)
class ParsedZone:
    """Full parsing result for a zone file.

    ``skipped_types`` is a histogram of rdtypes the parser saw but
    chose not to surface as ``ParsedRecord`` rows because they're
    not in :data:`SUPPORTED_RECORD_TYPES` (DNSKEY, RRSIG, NSEC, …).
    Callers like the DNS import pipeline use this to warn the
    operator about DNSSEC + experimental record types that won't
    survive the round trip into SpatiumDDI's record table.
    """

    soa: ParsedSOA | None
    records: list[ParsedRecord]
    skipped_types: dict[str, int] = field(default_factory=dict)
    # #7404 — records whose name is not in the zone: how many, and the first
    # MAX_OUTSIDE_NAMES names.
    outside_count: int = 0
    outside_names: list[str] = field(default_factory=list)
    outside_more: bool = False

    def outside_note(self, zone_name: str) -> str | None:
        """The line naming the records left out as outside the zone, or None."""
        if not self.outside_count:
            return None
        names = ", ".join(self.outside_names)
        more = ", and more" if self.outside_more else ""
        return (
            f"{self.outside_count} record(s) skipped - {OUTSIDE_ZONE_PHRASE} "
            f"{zone_name.rstrip('.')}: {names}{more}"
        )


def _normalize_zone_name(name: str) -> str:
    """Ensure name has a trailing dot."""
    return name if name.endswith(".") else name + "."


def _rel_name(rdata_name: dns.name.Name, origin: dns.name.Name) -> str:
    """Return the relative label for a record (``@`` for the apex)."""
    if rdata_name == origin:
        return "@"
    rel = rdata_name.relativize(origin)
    return rel.to_text()


def _format_rdata(rdtype: int, rdata: object) -> tuple[str, int | None, int | None, int | None]:
    """Return (value, priority, weight, port) for DB storage.

    ``value`` is the rdata in presentation format stripped of the priority
    (for MX) or priority/weight/port (for SRV) so those are stored in
    dedicated columns — matching how the DNSRecord create endpoint treats
    them today.
    """
    priority: int | None = None
    weight: int | None = None
    port: int | None = None

    if rdtype == dns.rdatatype.MX:
        priority = int(rdata.preference)  # type: ignore[attr-defined]
        value = rdata.exchange.to_text()  # type: ignore[attr-defined]
    elif rdtype == dns.rdatatype.SRV:
        priority = int(rdata.priority)  # type: ignore[attr-defined]
        weight = int(rdata.weight)  # type: ignore[attr-defined]
        port = int(rdata.port)  # type: ignore[attr-defined]
        value = rdata.target.to_text()  # type: ignore[attr-defined]
    else:
        value = rdata.to_text()  # type: ignore[attr-defined]

    return value, priority, weight, port


def parse_zone_file(text: str, zone_name: str) -> ParsedZone:
    """Parse an RFC 1035 zone file.

    ``zone_name`` is used as the $ORIGIN if the file does not provide one.
    Raises :class:`ZoneParseError` with a readable message on malformed input.
    """
    origin_str = _normalize_zone_name(zone_name)
    try:
        zone, reader = _read_zone(text, origin_str)
    except ZoneParseError:
        raise
    except dns.exception.DNSException as exc:
        raise ZoneParseError(f"Failed to parse zone file: {exc}") from exc
    except Exception as exc:  # pragma: no cover - defensive
        raise ZoneParseError(f"Unexpected error parsing zone file: {exc}") from exc

    origin = dns.name.from_text(origin_str)
    soa: ParsedSOA | None = None
    records: list[ParsedRecord] = []
    skipped_types: dict[str, int] = {}

    for name, node in zone.nodes.items():
        for rdataset in node.rdatasets:
            rtype_text = dns.rdatatype.to_text(rdataset.rdtype)
            rel = _rel_name(name, origin)

            if rdataset.rdtype == dns.rdatatype.SOA:
                # Only one SOA per zone.
                rdata = list(rdataset)[0]
                soa = ParsedSOA(
                    primary_ns=rdata.mname.to_text(),  # type: ignore[attr-defined]
                    admin_email=rdata.rname.to_text(),  # type: ignore[attr-defined]
                    serial=int(rdata.serial),  # type: ignore[attr-defined]
                    refresh=int(rdata.refresh),  # type: ignore[attr-defined]
                    retry=int(rdata.retry),  # type: ignore[attr-defined]
                    expire=int(rdata.expire),  # type: ignore[attr-defined]
                    minimum=int(rdata.minimum),  # type: ignore[attr-defined]
                    ttl=int(rdataset.ttl),
                )
                continue

            if rtype_text not in SUPPORTED_RECORD_TYPES:
                # Skip unsupported record types rather than fail the whole
                # import. Record the count by type so callers (e.g. the
                # DNS configuration importer, issue #128) can warn the
                # operator that DNSSEC / experimental rdtypes were
                # dropped on the way in.
                skipped_types[rtype_text] = skipped_types.get(rtype_text, 0) + len(rdataset)
                continue

            raw_ttl = int(rdataset.ttl)
            for rdata in rdataset:
                value, pri, wgt, prt = _format_rdata(rdataset.rdtype, rdata)
                records.append(
                    ParsedRecord(
                        name=rel,
                        record_type=rtype_text,
                        value=value,
                        # #2073 — dnspython accepts up to 2^32-1; past RFC
                        # 2181's 2^31-1 (and int4) the TTL is not servable.
                        # A TTL of 0 is a TTL (#2913), never "none".
                        ttl=servable_ttl(raw_ttl),
                        bad_ttl=raw_ttl if raw_ttl > DNS_TTL_MAX else None,
                        priority=pri,
                        weight=wgt,
                        port=prt,
                    )
                )

    return ParsedZone(
        soa=soa,
        records=records,
        skipped_types=skipped_types,
        outside_count=reader.outside,
        outside_names=reader.outside_names,
        outside_more=reader.outside_more,
    )
