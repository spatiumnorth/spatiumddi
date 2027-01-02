"""DDNS — dynamic DNS reconciliation from DHCP leases.

Complements the IPAM-driven A/AAAA + PTR sync (``_sync_dns_record`` in
``app.api.v1.ipam.router``) with a lease-driven path. When a lease
lands — either via an agent lease event or the agentless lease pull —
the DDNS service resolves a hostname per the subnet's
``ddns_hostname_policy`` and then calls the same sync path static IP
allocations use. So the DNS side of DDNS is identical to the DNS side
of static allocations; the only DDNS-specific logic is hostname
resolution.

Design:

* **Subnet-level opt-in.** ``Subnet.ddns_enabled`` gates everything;
  policy is only consulted when enabled. No DHCP scope / server / space
  toggle — it's one knob per subnet.
* **Static wins.** If the lease IP matches a ``DHCPStaticAssignment``
  with a hostname, we publish the static hostname regardless of the
  subnet policy (matches user expectation: "I gave this MAC a name,
  use that name").
* **Policy for dynamic leases:**
    ``client_provided``       — only publish if the lease has a hostname.
    ``client_or_generated``   — use client hostname if present, else
                                generate ``dhcp-<hyphenated-address>``.
    ``always_generate``       — always synthesise, ignore client hostname.
    ``disabled``               — never publish.
* **Generated hostnames** encode the whole address (#3364): ``dhcp-10-1-20-5``
  for ``10.1.20.5``, and all 128 bits as 32 hex digits for IPv6 (37
  characters, inside the 63 a label allows). Two subnets sharing a zone
  can hold ``10.1.20.5`` and ``10.2.20.5``, which the old last-two-octets
  form (``dhcp-20-5``) and low-32-bits IPv6 form (``dhcp-<8 hex>``) gave
  one name. Records already published under those legacy forms are left
  alone and move to the new name when the lease next renews.
* **Idempotent.** If the IPAM row already has the same hostname, its
  published record carries that name, its PTR exists, and both carry the
  effective ``ddns_ttl``, no DNS op is queued. Otherwise the sync repairs
  whatever drifted (#3776).

Circular-import note: ``_sync_dns_record`` lives in
``app.api.v1.ipam.router`` and is the canonical A/PTR pipeline. The
router imports DDNS-adjacent helpers (``services.dns.sync_check``,
``services.dns.reverse_zone``) at module load, so a top-level import
of the router from *here* would close the loop. The two entry points
lazy-import the router function at call time to dodge it.
"""

from __future__ import annotations

import ipaddress
import re
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

import structlog
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dns_names import sanitize_host_label
from app.models.dhcp import DHCPScope, DHCPStaticAssignment
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.dns.signed_zone_ttl import capped_ttl

logger = structlog.get_logger(__name__)


# #6294 — the names DDNS takes off an address, for a caller that wants to offer
# them again (:func:`collect_freed_names`).
_freed_names: ContextVar[set[tuple[str, str]] | None] = ContextVar("ddns_freed_names", default=None)


@contextmanager
def collect_freed_names() -> Iterator[set[tuple[str, str]]]:
    """Collect ``(address, name)`` for every published name that DDNS removes or
    renames inside the block: the only ways it makes a held name free (#6294)."""
    freed: set[tuple[str, str]] = set()
    token = _freed_names.set(freed)
    try:
        yield freed
    finally:
        _freed_names.reset(token)


async def _note_freed(db: AsyncSession, ipam_row: IPAddress, keeping: str | None) -> None:
    """Note the name ``ipam_row`` publishes now, unless it goes on publishing it
    (``keeping``). Called before the sync that writes."""
    from app.models.dns import DNSRecord  # noqa: PLC0415 — lazy, avoid cycle

    freed = _freed_names.get()
    if freed is None or ipam_row.dns_record_id is None:
        return
    record = await db.get(DNSRecord, ipam_row.dns_record_id)
    if record is not None and record.name.lower() != (keeping or "").lower():
        freed.add((str(ipam_row.address).split("/")[0], record.name.lower()))


class EffectiveDDNS:
    """Resolved DDNS config for a subnet, after walking subnet → block → space.

    Uses ``__slots__`` + plain attributes instead of a dataclass so it
    stays cheap on the hot path (every lease upsert calls this).
    """

    __slots__ = ("enabled", "hostname_policy", "domain_override", "ttl", "source")

    def __init__(
        self,
        *,
        enabled: bool,
        hostname_policy: str,
        domain_override: str | None,
        ttl: int | None,
        source: str,
    ) -> None:
        self.enabled = enabled
        self.hostname_policy = hostname_policy
        self.domain_override = domain_override
        self.ttl = ttl
        # source = "subnet" | "block:<id>" | "space:<id>" — useful for the
        # UI (effective-fields placeholder) and for debug logging.
        self.source = source


async def resolve_effective_ddns(db: AsyncSession, subnet: Subnet) -> EffectiveDDNS:
    """Return the effective DDNS config for a subnet.

    Walks the same chain as ``_resolve_effective_dns`` in the IPAM router:
    the subnet's own values win if ``ddns_inherit_settings`` is False;
    otherwise we walk up the block chain to the first non-inheriting
    ancestor, and finally fall back to the containing IPSpace (which has
    no inherit toggle — it's the root).
    """
    if not getattr(subnet, "ddns_inherit_settings", True):
        return EffectiveDDNS(
            enabled=subnet.ddns_enabled,
            hostname_policy=subnet.ddns_hostname_policy,
            domain_override=subnet.ddns_domain_override,
            ttl=subnet.ddns_ttl,
            source="subnet",
        )

    current = await db.get(IPBlock, subnet.block_id) if subnet.block_id else None
    while current is not None:
        if not current.ddns_inherit_settings:
            return EffectiveDDNS(
                enabled=current.ddns_enabled,
                hostname_policy=current.ddns_hostname_policy,
                domain_override=current.ddns_domain_override,
                ttl=current.ddns_ttl,
                source=f"block:{current.id}",
            )
        if current.parent_block_id:
            current = await db.get(IPBlock, current.parent_block_id)
        else:
            space = await db.get(IPSpace, current.space_id)
            if space is None:
                break
            return EffectiveDDNS(
                enabled=space.ddns_enabled,
                hostname_policy=space.ddns_hostname_policy,
                domain_override=space.ddns_domain_override,
                ttl=space.ddns_ttl,
                source=f"space:{space.id}",
            )
    # Orphan subnet with no block? Fall back to its own values (which
    # default to disabled/client_or_generated).
    return EffectiveDDNS(
        enabled=subnet.ddns_enabled,
        hostname_policy=subnet.ddns_hostname_policy,
        domain_override=subnet.ddns_domain_override,
        ttl=subnet.ddns_ttl,
        source="subnet",
    )


async def resolve_effective_ddns_for_block(db: AsyncSession, block: IPBlock) -> EffectiveDDNS:
    """Effective DDNS a subnet created directly under ``block`` would inherit.

    The same walk ``resolve_effective_ddns`` does after its own subnet check:
    the first non-inheriting block up the chain, else the space. Backs the
    New Subnet dialog's DDNS tab (#2475), where the subnet does not exist yet.
    """
    current: IPBlock | None = block
    while current is not None:
        if not current.ddns_inherit_settings:
            return EffectiveDDNS(
                enabled=current.ddns_enabled,
                hostname_policy=current.ddns_hostname_policy,
                domain_override=current.ddns_domain_override,
                ttl=current.ddns_ttl,
                source=f"block:{current.id}",
            )
        if current.parent_block_id:
            current = await db.get(IPBlock, current.parent_block_id)
            continue
        space = await db.get(IPSpace, current.space_id)
        if space is None:
            break
        return EffectiveDDNS(
            enabled=space.ddns_enabled,
            hostname_policy=space.ddns_hostname_policy,
            domain_override=space.ddns_domain_override,
            ttl=space.ddns_ttl,
            source=f"space:{space.id}",
        )
    return EffectiveDDNS(
        enabled=False,
        hostname_policy="client_or_generated",
        domain_override=None,
        ttl=None,
        source="none",
    )


_POLICIES: frozenset[str] = frozenset(
    {"client_provided", "client_or_generated", "always_generate", "disabled"}
)


def _sanitise(raw: str | None) -> str:
    """Fold a raw client hostname into a safe DNS label.

    Thin alias for the shared ``sanitize_host_label`` (issue #597) so the
    LDH-folding rule lives in exactly one place; empty after folding means
    "use the generated form instead".
    """
    return sanitize_host_label(raw)


def _generate_hostname(ip_str: str) -> str:
    """Synthesise ``dhcp-<whole address>`` for an IP with no client name (#3364)."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return "dhcp-unknown"
    if isinstance(addr, ipaddress.IPv4Address):
        return "dhcp-" + str(addr).replace(".", "-")  # ``10-1-20-5``
    return f"dhcp-{int(addr):032x}"


def _legacy_generated_hostname(ip_str: str) -> str | None:
    """The pre-#3364 generated name (last two octets / low 32 bits), which
    published records may still carry until their lease renews."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv4Address):
        return "dhcp-" + "-".join(str(addr).split(".")[-2:])
    return f"dhcp-{int(addr) & 0xFFFFFFFF:08x}"


async def _static_hostname_for(db: AsyncSession, subnet: Subnet, ip_str: str) -> str | None:
    """If this IP is a static DHCP reservation with a hostname, return it.

    Joins ``DHCPStaticAssignment`` through ``DHCPScope.subnet_id``.
    Returns the sanitised hostname, or ``None`` if no static match or
    the static has no hostname.
    """
    res = await db.execute(
        select(DHCPStaticAssignment.hostname)
        .join(DHCPScope, DHCPStaticAssignment.scope_id == DHCPScope.id)
        .where(
            DHCPScope.subnet_id == subnet.id,
            DHCPStaticAssignment.ip_address == ip_str,
        )
    )
    row = res.first()
    if row is None:
        return None
    # Case survives (#5335): the reservation's hostname is what the operator
    # typed, and the sanitiser only ever lower-cases a name it has no other
    # fault with. Every DNS name derived from it is folded at the record.
    raw = (row[0] or "").strip()
    folded = _sanitise(raw)
    return (raw if raw.lower() == folded else folded) or None


async def resolve_ddns_hostname(
    db: AsyncSession,
    subnet: Subnet,
    ip_str: str,
    client_hostname: str | None,
) -> str | None:
    """Pick a hostname for a lease per the subnet's DDNS policy.

    Returns ``None`` when DDNS should not fire for this lease (subnet
    disabled, policy ``disabled``, or ``client_provided`` without a
    client hostname). Otherwise returns a sanitised DNS label.

    Static assignments override the policy — a static with a hostname
    always publishes, regardless of what the lease client sent.

    Uses ``resolve_effective_ddns`` so block / space-level overrides are
    honoured — see ``ddns_inherit_settings`` on each model.
    """
    eff = await resolve_effective_ddns(db, subnet)
    if not eff.enabled:
        return None
    policy = eff.hostname_policy
    if policy not in _POLICIES or policy == "disabled":
        return None

    # Static wins — even over ``always_generate``, because a static
    # hostname is an explicit admin choice.
    static_name = await _static_hostname_for(db, subnet, ip_str)
    if static_name:
        return static_name

    client_name = _sanitise(client_hostname)

    if policy == "client_provided":
        return client_name or None
    if policy == "always_generate":
        return _generate_hostname(ip_str)
    # client_or_generated
    return client_name or _generate_hostname(ip_str)


class DDNSReadCache:
    """Per-batch memo for :func:`ddns_lease_writes_nothing` (#3776).

    A lease-events batch runs the read-only check for every grant before it
    writes anything, so the reads that depend only on the subnet (its
    reverse-zone candidates) or that can be made for every row at once (the
    records DDNS generated for each address) are made once per batch instead
    of once per lease. Valid only while nothing is written: the batch builds
    one for each read-only pass (the #3789 pre-lock read, then the check
    under its row locks) and drops it before the DDNS step runs, which reads
    fresh state through the same predicate without a cache.
    """

    __slots__ = ("generated", "reverse")

    def __init__(self) -> None:
        # Subnet id -> reverse-zone candidates (``load_reverse_candidates``).
        self.reverse: dict[Any, list[Any]] = {}
        # IPAM row id -> its DDNS-generated A/AAAA/PTR records, for the rows
        # ``prefetch_generated`` loaded; a row not in here is read on its own.
        self.generated: dict[Any, list[Any]] = {}

    async def prefetch_generated(self, db: AsyncSession, row_ids: list[Any]) -> None:
        """Load the generated records of every row in ``row_ids`` in one query."""
        from app.models.dns import DNSRecord  # noqa: PLC0415 — lazy, avoid cycle

        ids = [rid for rid in dict.fromkeys(row_ids) if rid is not None]
        if not ids:
            return
        for rid in ids:
            self.generated.setdefault(rid, [])
        rows = (await db.execute(_generated_records_query(DNSRecord, ids))).scalars().all()
        for rec in rows:
            self.generated[rec.ip_address_id].append(rec)


def _generated_records_query(record_cls: Any, row_ids: list[Any]) -> Any:
    """The records DDNS generated for ``row_ids``: what the TTL and PTR
    checks of :func:`_ddns_records_current` judge (an alias is not one)."""
    return select(record_cls).where(
        record_cls.ip_address_id.in_(row_ids),
        record_cls.auto_generated.is_(True),
        record_cls.ip_alias.is_(False),
        record_cls.record_type.in_(["A", "AAAA", "PTR"]),
    )


async def _ddns_records_current(
    db: AsyncSession,
    subnet: Subnet,
    ipam_row: IPAddress,
    hostname: str,
    eff: EffectiveDDNS,
    cache: DDNSReadCache | None = None,
) -> bool:
    """Is everything DDNS publishes for this row already as the sync would
    write it?

    The one no-write decision behind both :func:`apply_ddns_for_lease` (its
    idempotency guard) and :func:`ddns_lease_writes_nothing` (the read-only
    check a lease-events batch skips its zone locks on, #3773), so the two
    cannot disagree. Read-only. True only when:

    * the forward record the row published still exists and carries
      ``hostname`` (#1618: the ingest paths stamp the new name onto the row
      first, so a rename must be judged against the record);
    * every forward and PTR record DDNS generated for the row carries the
      effective ``ddns_ttl`` (#3776). An operator record the row adopted
      (``auto_generated`` false, #1867) keeps its own TTL and is not judged;
    * the reverse zone covering the address holds its PTR, naming the
      published name: ours, or an operator's the sync would adopt (#3776).
      An address no reverse zone covers needs none.

    False means the sync may write, and the full path runs it. ``cache`` (a
    read-only batch pass only) serves the per-subnet and per-batch reads.
    """
    from app.models.dns import DNSRecord, DNSZone  # noqa: PLC0415 — lazy, avoid cycle

    if ipam_row.dns_record_id is None:
        return False
    published = await db.get(DNSRecord, ipam_row.dns_record_id)
    if published is None or published.name.lower() != hostname.lower():
        return False
    if cache is not None and ipam_row.id in cache.generated:
        generated = cache.generated[ipam_row.id]
    else:
        generated = (
            (await db.execute(_generated_records_query(DNSRecord, [ipam_row.id]))).scalars().all()
        )
    for rec in generated:
        if rec.ttl == eff.ttl:
            continue
        # #6541 — a signed zone holds the record at its own limit instead.
        if rec.ttl != await capped_ttl(db, await db.get(DNSZone, rec.zone_id), eff.ttl):
            return False

    # The PTR, resolved as ``_sync_dns_record`` resolves it: the reverse zone
    # covering the address, the owner name inside it, and the published
    # forward FQDN as its value.
    from app.api.v1.ipam.router import (  # noqa: PLC0415 — lazy, avoid cycle
        _operator_record_twin,
        _resolve_effective_dns,
    )
    from app.services.dns.sync_check import (  # noqa: PLC0415 — lazy, avoid cycle
        load_reverse_candidates,
        pick_reverse_zone,
    )

    try:
        ip_obj = ipaddress.ip_address(str(ipam_row.address))
    except ValueError:
        return True
    # ``_resolve_reverse_zone``, with the subnet's candidates memoised per batch.
    cands = cache.reverse.get(subnet.id) if cache is not None else None
    if cands is None:
        group_ids, _, _ = await _resolve_effective_dns(db, subnet)
        cands = await load_reverse_candidates(db, subnet, group_ids)
        if cache is not None:
            cache.reverse[subnet.id] = cands
    fwd_zone = await db.get(DNSZone, published.zone_id)
    if fwd_zone is None:
        return False
    rev_zone = pick_reverse_zone(subnet, ip_obj, cands, fwd_zone.view_id)
    if rev_zone is None:
        return True
    rev_pointer_full = ip_obj.reverse_pointer + "."
    rev_zone_name = rev_zone.name.rstrip(".") + "."
    if rev_pointer_full == rev_zone_name:
        ptr_name = "@"
    else:
        ptr_name = rev_pointer_full[: -(len(rev_zone_name) + 1)]
    ptr_value = f"{hostname.lower()}.{fwd_zone.name.rstrip('.')}."
    ptrs = [rec for rec in generated if rec.record_type == "PTR"]
    if not ptrs:
        twin = await _operator_record_twin(
            db, rev_zone.id, name=ptr_name, rtype="PTR", value=ptr_value
        )
        return twin is not None
    return all(
        rec.zone_id == rev_zone.id and rec.name == ptr_name and rec.value.lower() == ptr_value
        for rec in ptrs
    )


async def _dual_stack_sibling_row_ids(
    db: AsyncSession, ipam_row: IPAddress, rows: Sequence[Any]
) -> set[Any]:
    """Ids of lease-owned rows of the OTHER address family on the same MAC (#4066).

    A dual-stack client asks for its one name over DHCPv4 and DHCPv6. The A
    record its v4 lease published is not another host holding the name, and an
    AAAA beside it is ordinary dual-stack DNS; treating it as a holder made the
    second lease of every dual-stack client fall back to ``dhcp-<address>``.
    Only an address-family record DDNS itself wrote for a lease row carrying the
    same (known) MAC counts, so another host's A record at the name still holds.
    """
    if ipam_row.mac_address is None:
        return set()
    own_v6 = ":" in str(ipam_row.address)
    other_type = "A" if own_v6 else "AAAA"
    ids = {
        rec.ip_address_id
        for rec in rows
        if rec.auto_generated
        and rec.ip_address_id is not None
        and (rec.record_type or "").upper() == other_type
    }
    if not ids:
        return set()
    found = await db.execute(
        select(IPAddress.id).where(
            IPAddress.id.in_(ids),
            IPAddress.auto_from_lease.is_(True),
            IPAddress.mac_address == ipam_row.mac_address,
        )
    )
    return set(found.scalars().all())


async def _name_holder(
    db: AsyncSession,
    ipam_row: IPAddress,
    zone_ids: list[Any],
    hostname: str,
) -> Any:
    """The record at ``hostname`` in one of ``zone_ids`` this address does not
    own, or None (#3362).

    RFC 4703 lets a client take a name only when nothing exists at it, so any
    record type holds the name: an A / AAAA / CNAME, and equally an operator's
    MX- or TXT-only name or an NS delegation, which an A written beside it
    would turn into an address answer the operator never published. Views do
    not matter: the generated record is unviewed and renders in every view,
    so a view-scoped record at the name is a holder too. Soft-deleted records
    are excluded by the session filter; a restored one is caught at the next
    renewal, which moves the lease off the name.

    Not holders: the address's own generated records (the host record, its
    aliases), so a renewal keeps its name; and the #1867 twin, an operator
    A / AAAA in no view with this address's value, which the sync adopts. When
    the operator has written such a twin, the name is theirs for this address,
    so their other non-address records at it (a TXT, an MX) do not hold it
    either; another address at the name still does.
    """
    from app.models.dns import DNSRecord  # noqa: PLC0415 — lazy, avoid cycle

    if not zone_ids:
        return None
    rows = (
        (
            await db.execute(
                select(DNSRecord)
                .where(
                    DNSRecord.zone_id.in_(zone_ids),
                    func.lower(DNSRecord.name) == hostname.lower(),
                )
                .order_by(DNSRecord.created_at, DNSRecord.id)
            )
        )
        .scalars()
        .all()
    )
    own = str(ipam_row.address)
    family_type = "AAAA" if ":" in own else "A"

    def _is_twin(rec: Any) -> bool:
        return (
            not rec.auto_generated
            and rec.view_id is None
            and (rec.record_type or "").upper() == family_type
            and (rec.value or "").strip() == own
        )

    twin_present = any(_is_twin(rec) for rec in rows)
    sibling_ids = await _dual_stack_sibling_row_ids(db, ipam_row, rows)
    for rec in rows:
        if rec.auto_generated and rec.ip_address_id == ipam_row.id:
            continue
        if rec.auto_generated and rec.ip_address_id in sibling_ids:
            continue
        if _is_twin(rec):
            continue
        if (
            twin_present
            and not rec.auto_generated
            and (rec.record_type or "").upper() not in ("A", "AAAA", "CNAME")
        ):
            continue
        return rec
    return None


# #3362 — a generated name belongs to the address it encodes. A client that
# names itself ``dhcp-10-1-2-51`` from 10.1.2.50 would otherwise take the name
# 10.1.2.51 falls back to, leaving that address unpublished. #3364: both the
# whole-address form and the legacy last-two-octets / low-32-bits form are
# reserved, since records published under the legacy form still exist. Only
# the exact shapes ``_generate_hostname`` / ``_legacy_generated_hostname`` can
# emit match: decimal octets 0-255 without leading zeros, lower-case hex.
_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
_GENERATED_NAME_RE = re.compile(
    rf"dhcp-(?:{_OCTET}(?:-{_OCTET}){{3}}|{_OCTET}-{_OCTET}|[0-9a-f]{{32}}|[0-9a-f]{{8}}|unknown)"
)

# #3362 — the visible signal (warning + audit row) for a name clash. It fires
# once per ``(subnet, ip, requested name)`` and at most once per address per
# ``_NAME_CONFLICT_AUDIT_INTERVAL`` seconds, so neither renewals nor a client
# cycling through held names floods the audit log; the rest log at debug. Both
# maps are bounded and per process.
_name_conflict_raised: dict[tuple[str, str, str], None] = {}
_name_conflict_audited_at: dict[tuple[str, str], float] = {}
_NAME_CONFLICT_RAISED_MAX = 4096
_NAME_CONFLICT_AUDIT_INTERVAL = 300.0


def _bound(d: dict[Any, Any]) -> None:
    while len(d) > _NAME_CONFLICT_RAISED_MAX:
        d.pop(next(iter(d)))


def _name_conflict_is_loud(subnet: Subnet, ipam_row: IPAddress, hostname: str) -> bool:
    key = (str(subnet.id), str(ipam_row.address), hostname)
    addr_key = key[:2]
    now = time.monotonic()
    first = key not in _name_conflict_raised
    last = _name_conflict_audited_at.get(addr_key)
    loud = first and (last is None or now - last >= _NAME_CONFLICT_AUDIT_INTERVAL)
    _name_conflict_raised[key] = None
    _bound(_name_conflict_raised)
    if loud:
        _name_conflict_audited_at.pop(addr_key, None)
        _name_conflict_audited_at[addr_key] = now
        _bound(_name_conflict_audited_at)
    return loud


async def _name_zone_ids(
    db: AsyncSession, subnet: Subnet, ipam_row: IPAddress, eff: EffectiveDDNS
) -> list[Any]:
    """The zones a lease's name is checked against (:func:`_name_holder`): the
    ones the sync would write the forward record into — the DDNS override zone
    or the subnet's, plus the address's extra zones."""
    from app.api.v1.ipam.router import _resolve_effective_zone  # noqa: PLC0415
    from app.services.dns.sync_check import forward_zone_ids_in_order  # noqa: PLC0415

    override_zone_id = await _resolve_override_zone_id(db, eff.domain_override)
    primary = override_zone_id or await _resolve_effective_zone(db, subnet)
    return forward_zone_ids_in_order(primary or ipam_row.forward_zone_id, ipam_row.extra_zone_ids)


def _is_reserved_name(ipam_row: IPAddress, hostname: str) -> bool:
    """Is ``hostname`` another address's generated name (#3362, #3364)?

    An address's own legacy name is not reserved against it, but the legacy
    IPv4 form is shared by every ``x.y.c.d`` with the same last two octets,
    so whether it is free is decided by ``_name_holder`` - by whoever holds
    the record - not here. Compared case-folded: a static assignment's name
    is the operator's spelling, not sanitised to lower case."""
    own_names = {
        _generate_hostname(str(ipam_row.address)),
        _legacy_generated_hostname(str(ipam_row.address)),
    }
    folded = hostname.lower()
    return folded not in own_names and _GENERATED_NAME_RE.fullmatch(folded) is not None


async def _name_or_generated(
    db: AsyncSession,
    subnet: Subnet,
    ipam_row: IPAddress,
    hostname: str,
    eff: EffectiveDDNS,
    *,
    client_hostname: str | None,
    audit_rows: list[Any],
) -> str | None:
    """RFC 4703 - a client publishes a name only when nobody else holds it.

    Returns ``hostname`` when it is free (or already this address's own),
    else the generated ``dhcp-<ip>`` name, and ``None`` when that is held too
    (nothing is published). Another address's generated name is never free.
    The zones checked are the ones the sync would write the forward record
    into: the DDNS override zone or the subnet's, plus the address's extra
    zones.

    A conflict worth auditing is appended to ``audit_rows`` for the caller to
    add once its DNS writes are done (#3503): added here, the next query's
    autoflush would take the audit-chain lock before the sync bumps the
    zone's serial, which deadlocks against a record create on that zone.
    """
    zone_ids = await _name_zone_ids(db, subnet, ipam_row, eff)
    fallback = _generate_hostname(str(ipam_row.address))
    reserved = _is_reserved_name(ipam_row, hostname)
    holder = None if reserved else await _name_holder(db, ipam_row, zone_ids, hostname)
    if not reserved and holder is None:
        return hostname

    # #6090 — a CNAME took the name, and the address is already published
    # under one: it keeps that until the client's name can be published, rather
    # than move to a generated name.
    published: str | None = None
    if holder is not None and (holder.record_type or "").upper() == "CNAME":
        published = await _published_name(db, ipam_row, hostname)
    if published is None:
        published = fallback
        if fallback == hostname or await _name_holder(db, ipam_row, zone_ids, fallback) is not None:
            published = None

    loud = _name_conflict_is_loud(subnet, ipam_row, hostname)
    detail: dict[str, Any] = {
        "subnet_id": str(subnet.id),
        "ip": str(ipam_row.address),
        "mac": str(ipam_row.mac_address) if ipam_row.mac_address else None,
        "requested_name": hostname,
        "client_hostname": client_hostname,
        "published_name": published,
        "reason": "reserved_generated_name" if reserved else "held",
        "holder_record_id": str(holder.id) if holder is not None else None,
        "holder_type": holder.record_type if holder is not None else None,
        "holder_value": holder.value if holder is not None else None,
        "holder_auto_generated": holder.auto_generated if holder is not None else None,
    }
    (logger.warning if loud else logger.debug)("ddns_name_conflict", **detail)
    if loud:
        from app.models.audit import AuditLog  # noqa: PLC0415

        held_by = (
            f"held by {holder.record_type} {holder.value}"
            if holder is not None
            else "reserved for the address it encodes"
        )
        outcome = f"published {published!r} instead" if published else "published nothing"
        audit_rows.append(
            AuditLog(
                user_display_name="system",
                auth_source="system",
                action="ddns_name_conflict",
                resource_type="ip_address",
                resource_id=str(ipam_row.id),
                resource_display=str(ipam_row.address),
                result="denied",
                error_detail=(f"DHCP client asked DDNS for {hostname!r}, {held_by}; {outcome}"),
                new_value=detail,
            )
        )
    return published


async def _published_name(db: AsyncSession, ipam_row: IPAddress, wanted: str) -> str | None:
    """The name the address's forward record carries now, when it is not
    ``wanted``."""
    from app.models.dns import DNSRecord  # noqa: PLC0415 — lazy, avoid cycle

    if ipam_row.dns_record_id is None:
        return None
    record = await db.get(DNSRecord, ipam_row.dns_record_id)
    if record is None or record.ip_address_id != ipam_row.id:
        return None
    return record.name if record.name.lower() != wanted.lower() else None


async def apply_ddns_for_lease(
    db: AsyncSession,
    *,
    subnet: Subnet,
    ipam_row: IPAddress,
    client_hostname: str | None,
) -> bool:
    """Evaluate policy + push A/AAAA + PTR for a freshly-mirrored lease.

    Returns True if DDNS fired (records enqueued), False otherwise.

    Only acts when:
      * the subnet has DDNS enabled,
      * the IPAM row is ``auto_from_lease=True`` (manual allocations
        are never touched by DDNS — the owner picked the hostname),
      * the resolved hostname differs from what's already on the row or
        from the name of the record it published.

    Lazy-imports ``_sync_dns_record`` from the IPAM router to avoid a
    circular import at module load.
    """
    if not ipam_row.auto_from_lease:
        return False
    eff = await resolve_effective_ddns(db, subnet)
    if not eff.enabled:
        return False

    hostname = await resolve_ddns_hostname(db, subnet, str(ipam_row.address), client_hostname)
    if not hostname:
        if not (ipam_row.hostname or "").strip():
            # The lease left the row with a blank name (a client that sent
            # only spaces, say) and the policy names nothing in its place: the
            # row publishes nothing, so the sync retracts the A / PTR an
            # earlier name published instead of leaving them served.
            from app.api.v1.ipam.router import _sync_dns_record  # noqa: PLC0415

            await _note_freed(db, ipam_row, None)
            await _sync_dns_record(db, ipam_row, subnet, action="create")
        return False

    # #3362 — a name another record holds is not the client's to publish.
    audit_rows: list[Any] = []
    published_name = await _name_or_generated(
        db,
        subnet,
        ipam_row,
        hostname,
        eff,
        client_hostname=client_hostname,
        audit_rows=audit_rows,
    )
    try:
        return await _publish_ddns_name(db, subnet, ipam_row, published_name, eff)
    finally:
        # #3503: after the DNS writes above, so they take the zone row first.
        db.add_all(audit_rows)


async def ddns_lease_writes_nothing(
    db: AsyncSession,
    *,
    subnet: Subnet,
    ipam_row: IPAddress,
    client_hostname: str | None,
    row_hostname: str | None,
    cache: DDNSReadCache | None = None,
) -> bool:
    """Would :func:`apply_ddns_for_lease` write nothing for this lease? (#3773)

    Read-only. ``row_hostname`` is the name ``ipam_row`` will carry when the
    lease is applied (the ingest path stamps the client's name onto the row
    before its DDNS runs). True only when the DDNS would end without a write:
    DDNS off for the subnet, no name to publish beside a row that keeps one,
    or the name already published for this address, still free, and already
    on the row. A renewal is the last case: under Kea HA both peers report
    every one, so a lease-events batch can skip its zone locks for it, which
    otherwise hold the zone row to the batch's commit and serialise the two
    peers' batches on it. False whenever a write may follow.
    ``cache`` is the batch's :class:`DDNSReadCache`, for a pass that writes
    nothing between its checks.
    """
    if not ipam_row.auto_from_lease:
        return False
    eff = await resolve_effective_ddns(db, subnet)
    if not eff.enabled:
        return True
    hostname = await resolve_ddns_hostname(db, subnet, str(ipam_row.address), client_hostname)
    if not hostname:
        # A blank row retracts what an earlier name published.
        return bool((row_hostname or "").strip())
    if (row_hostname or "").lower() != hostname.lower():
        return False
    if not await _ddns_records_current(db, subnet, ipam_row, hostname, eff, cache):
        return False
    if _is_reserved_name(ipam_row, hostname):
        return False
    zone_ids = await _name_zone_ids(db, subnet, ipam_row, eff)
    return await _name_holder(db, ipam_row, zone_ids, hostname) is None


async def _publish_ddns_name(
    db: AsyncSession,
    subnet: Subnet,
    ipam_row: IPAddress,
    published_name: str | None,
    eff: EffectiveDDNS,
) -> bool:
    """The rest of :func:`apply_ddns_for_lease`, once the name is decided."""
    if published_name is None:
        # Nothing may be published: the row must not keep the client's name
        # either, or Sync DNS and the auto-sync backstop (which publish a
        # row's hostname as it stands) would write it beside the holder. The
        # lease keeps what the client asked for; whatever an earlier name
        # published for this address is retracted.
        if (ipam_row.hostname or "").strip() or ipam_row.dns_record_id is not None:
            from app.api.v1.ipam.router import _sync_dns_record  # noqa: PLC0415

            ipam_row.hostname = ""
            await _note_freed(db, ipam_row, None)
            await _sync_dns_record(db, ipam_row, subnet, action="create")
        return False
    hostname = published_name

    # Idempotency: if the hostname is unchanged and what DDNS published for
    # this IP is still as the sync would write it (the forward record at that
    # name, the PTR, the effective TTL on both — #1618, #3776), skip the sync.
    # #3773: ``ddns_lease_writes_nothing`` reaches the same no-write outcome
    # through the same ``_ddns_records_current`` to let a lease-events batch
    # skip its zone locks.
    # Names compare as DNS does, case-insensitively (#5335): a row typed
    # ``Web1`` is not renamed by a lease that says ``web1``, and keeps its case.
    same_name = (ipam_row.hostname or "").lower() == hostname.lower()
    if same_name and await _ddns_records_current(db, subnet, ipam_row, hostname, eff):
        return False

    if not same_name:
        ipam_row.hostname = hostname
    await _note_freed(db, ipam_row, hostname)

    # #428 — honor the effective DDNS config that was resolved but never
    # consumed: publish into ddns_domain_override's zone when set (else the
    # subnet's default), and stamp the record TTL with ddns_ttl.
    override_zone_id = await _resolve_override_zone_id(db, eff.domain_override)

    # Lazy-import: the router imports sync_check / reverse_zone at top
    # level, so a top-level import of the router here would close the
    # cycle. Calling at the bottom of the service call is cycle-free.
    from app.api.v1.ipam.router import _sync_dns_record  # noqa: PLC0415

    # ``enforce_ttl``: the DDNS-generated records follow the effective
    # ddns_ttl on an update too, so a renamed lease or a changed setting does
    # not keep the TTL the record was first written with (#3776).
    published = await _sync_dns_record(
        db,
        ipam_row,
        subnet,
        zone_id=override_zone_id,
        action="create",
        ttl=eff.ttl,
        enforce_ttl=True,
    )
    if not published and getattr(ipam_row, "_dns_skipped_cname", False):
        # #1493 — the hostname already holds a CNAME, so no A / AAAA (and no
        # PTR naming the alias) was written. The router logged the clash at
        # warning once; every renewal re-runs this, so say it at debug here.
        logger.debug(
            "ddns_skipped_cname",
            subnet_id=str(subnet.id),
            ip=str(ipam_row.address),
            hostname=hostname,
        )
        return False
    if not published and getattr(ipam_row, "_dns_skipped_too_long", False):
        # #2072 — the name in its zone passes 253 characters, so nothing was
        # written. The router logged ``ipam_dns_name_too_long`` at warning.
        logger.debug(
            "ddns_skipped_name_too_long",
            subnet_id=str(subnet.id),
            ip=str(ipam_row.address),
            hostname=hostname,
        )
        return False
    if not published:
        # spatiumddi#1065 — the sync found no forward zone (no primary, no
        # extras) and enqueued nothing. This used to log ``ddns_applied``
        # anyway, so a DDNS-enabled subnet with nowhere to publish looked
        # exactly like one that worked. Say what happened, where an operator
        # will see it.
        _warn_not_published(subnet, ipam_row, hostname, eff)
        return False
    logger.info(
        "ddns_applied",
        subnet_id=str(subnet.id),
        ip=str(ipam_row.address),
        hostname=hostname,
        policy=subnet.ddns_hostname_policy,
        zone_override=eff.domain_override,
        ttl=eff.ttl,
    )
    return True


# spatiumddi#1065 — every lease that DDNS evaluated and could not publish gets
# its own ``ddns_not_published`` line, so the condition is visible for each
# lease it affects (the QA harness reads the log for the lease it just took,
# and a re-lease of the same address must read the same as a fresh one). The
# FIRST such lease on a subnet is a warning — the operator's signal, once per
# subnet per process, the #844 shape; the rest log at info, because the
# agentless lease pull re-evaluates every lease on every poll and the
# idempotency guard above never trips while no record exists — a warning per
# lease per poll would be a storm, silence would be the old lie in a new
# place. Log level only — never consulted for logic.
_not_published_warned: set[str] = set()


def _warn_not_published(
    subnet: Subnet, ipam_row: IPAddress, hostname: str, eff: EffectiveDDNS
) -> None:
    key = str(subnet.id)
    log_fn = logger.info if key in _not_published_warned else logger.warning
    _not_published_warned.add(key)
    log_fn(
        "ddns_not_published",
        subnet_id=str(subnet.id),
        ip=str(ipam_row.address),
        hostname=hostname,
        policy=eff.hostname_policy,
        zone_override=eff.domain_override,
        reason="no_forward_zone",
        note=(
            "DDNS is enabled for this subnet but it resolves no forward zone to "
            "publish into: bind one (dns_zone_id with dns_inherit_settings=false), "
            "inherit one from the block or space, or name one with "
            "ddns_domain_override"
        ),
    )


async def _resolve_override_zone_id(db: AsyncSession, domain_override: str | None) -> Any:
    """#428 — map ``ddns_domain_override`` to a forward DNSZone id so DDNS
    publishes the A/AAAA into that zone instead of the subnet's default.
    Returns None (→ default zone resolution) when unset, unknown, or
    ambiguous. The reverse/PTR zone is unaffected (it's keyed by IP)."""
    if not domain_override or not domain_override.strip():
        return None
    from app.models.dns import DNSZone  # noqa: PLC0415 — lazy, avoid cycle

    name = domain_override.strip().rstrip(".")
    zones = (
        (
            await db.execute(
                select(DNSZone).where(
                    DNSZone.name.in_([name, name + "."]),
                    DNSZone.kind == "forward",
                    DNSZone.deleted_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    )
    if len(zones) == 1:
        return zones[0].id
    logger.warning(
        "ddns_domain_override_unresolved",
        domain=domain_override,
        match_count=len(zones),
    )
    return None


async def revoke_ddns_for_lease(
    db: AsyncSession,
    *,
    subnet: Subnet,
    ipam_row: IPAddress,
) -> bool:
    """Delete DDNS-published records when a lease expires / is cleaned up.

    Mirrors ``apply_ddns_for_lease`` on the cleanup path. Only acts on
    ``auto_from_lease=True`` rows that actually have a linked DNS
    record — otherwise there's nothing to delete.
    """
    if not ipam_row.auto_from_lease:
        return False
    if ipam_row.dns_record_id is None and not ipam_row.hostname:
        return False

    from app.api.v1.ipam.router import _sync_dns_record  # noqa: PLC0415

    # Same honesty as the apply path (spatiumddi#1065): ``ddns_revoked`` only
    # when a record was actually retracted — a named row that never published
    # has nothing to revoke.
    await _note_freed(db, ipam_row, None)
    removed = await _sync_dns_record(db, ipam_row, subnet, action="delete")
    if removed:
        logger.info(
            "ddns_revoked",
            subnet_id=str(subnet.id),
            ip=str(ipam_row.address),
        )
    return removed


__all__ = [
    "EffectiveDDNS",
    "apply_ddns_for_lease",
    "collect_freed_names",
    "resolve_ddns_hostname",
    "resolve_effective_ddns",
    "revoke_ddns_for_lease",
]
