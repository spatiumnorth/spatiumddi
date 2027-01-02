"""Single-signer rule for DNSSEC on a multi-server group (#1762).

Every agent engine (BIND9 inline-signing, PowerDNS and Technitium) signs a zone
*independently on each server*
with keys that server generated and holds.
SpatiumDDI has no shared key custody, so a signed zone on a group with two
agent servers is served with two different DNSKEY sets: a validating
resolver that lands on server B holds a DS (published at the parent from
server A's report) that does not match B's keys, and gets SERVFAIL.

**Every agent server in the group counts, enabled or not.** ``is_enabled``
only pauses the record-op fan-out (``record_ops``); a disabled agent still
long-polls and receives the full bundle (nothing in the bundle path reads
``is_enabled``), so a disabled server still signs the zone with ITS OWN
keys: BIND9 renders ``inline-signing``, and the PowerDNS (#4566) and
Technitium (#1767) agents sign a flagged zone they hold no key for on every
reconcile. Before those two it was served unsigned under the parent's DS (no
sign op reaches a disabled server) — bogus either way. A ``pending_approval``
server counts too: approving it hands it the bundle.

Agentless drivers (``technitium_api``, Windows, cloud) are outside the rule:
the cloud providers hold one key set per hosted zone whatever the number of
server rows, and the others cannot sign at all (the router's
``_DRIVER_GATED_OPERATIONS["dnssec_sign"]`` refuses them).

Until keys are shared (out of scope for 1.0), a zone may only be signed when
at most one agent server would serve it, and a group holding signed zones
may not gain a second agent server through any operator path. A row the
control plane cannot refuse (an agent auto-registering into the group via
``AGENT_GROUP``; refusing would break its bootstrap) is recorded and
surfaced instead: the zone response's ``dnssec_multi_signer``, the zone
detail badge + DNSSEC card, and the default-on ``dnssec_multi_signer``
alert rule. Zones already signed on such a group are never unsigned
automatically.

The checks that refuse take a ``FOR NO KEY UPDATE`` lock on the group row
(:func:`lock_group`) so two concurrent "add a server" / "sign a zone"
requests serialise: the second re-reads after the first commits. The
``NO KEY`` strength does not block the FK ``KEY SHARE`` lock an ordinary
server insert takes, so agent registration is never stalled by it.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import datetime

from sqlalchemy import and_, cast, func, or_, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.dns import DNSServer, DNSServerGroup, DNSZone

#: Agent drivers SpatiumDDI signs on: the single source for the router's
#: ``_DRIVER_GATED_OPERATIONS["dnssec_sign"]`` and ``zone_move``'s
#: ``DNSSEC_SIGN_DRIVERS``, which both read it from here. Technitium is in it
#: since #1767: the agent reconciles a zone's signing state from every bundle
#: (a new server, a re-created zone or a lost volume is signed again), maps the
#: zone's ``DNSSECPolicy`` onto the sign parameters and reports key state back.
#: The PowerDNS agent reconciles the same way since #4566.
SIGNING_DRIVERS: frozenset[str] = frozenset({"bind9", "powerdns", "technitium"})

#: Agent drivers that SpatiumDDI no longer signs on but may still serve a
#: zone signed earlier. Empty since #1767 re-enabled Technitium; kept as the
#: seam a future withdrawal would use.
UNMANAGED_SIGNING_DRIVERS: frozenset[str] = frozenset()

#: Agent drivers whose servers hold their own per-server keys for a signed
#: zone: everything the single-signer rule counts.
PER_SERVER_SIGNING_DRIVERS: frozenset[str] = SIGNING_DRIVERS | UNMANAGED_SIGNING_DRIVERS

#: Drivers on which a new signing request is refused with the Technitium
#: explanation: the agentless ``technitium_api`` (#3806). It holds no
#: per-server keys SpatiumDDI created and has no agent to reconcile signing
#: state from the bundle, so a sign op against it would be one-shot.
SIGN_REFUSED_TECHNITIUM_DRIVERS: frozenset[str] = frozenset({"technitium_api"})

#: Audit action written when an agent reports a different DS set for a zone
#: that already had one (#4566): its keys were regenerated (a zone re-created
#: after a lost volume, on a replaced node) or rolled.
DS_CHANGED_AUDIT_ACTION = "dns.zone.dnssec_ds_changed"
DS_CHANGED_WARNING = (
    "The server reported a different DS set for this signed zone: its keys were "
    "regenerated or rolled. Publish the current DS records at the parent zone; "
    "validating resolvers fail the zone while the parent holds only a DS that "
    "no longer matches."
)

#: Written when the operator says the current DS set is published at the
#: parent (#4566); it carries that set, so a later change shows the warning
#: again.
DS_ACK_AUDIT_ACTION = "dns.zone.dnssec_ds_acknowledged"

#: Written when the operator says DS records of an earlier signing are gone from
#: the parent (#7605); it carries the records.
DS_REMOVED_AUDIT_ACTION = "dns.zone.dnssec_ds_removed"

WORKAROUND = (
    "Keep a single DNS server in the group (delete it or move the others to "
    "another group; disabling a server does not stop it serving the zone), "
    "or wait for shared DNSSEC keys."
)


async def lock_group(db: AsyncSession, group_id: uuid.UUID) -> None:
    """Serialise signer-count decisions for ``group_id`` until commit."""
    await db.execute(
        select(DNSServerGroup.id)
        .where(DNSServerGroup.id == group_id)
        .with_for_update(key_share=True)
    )


async def signing_server_count(
    db: AsyncSession, group_id: uuid.UUID, *, exclude_server_id: uuid.UUID | None = None
) -> int:
    """Agent servers in the group that would sign (or serve) its zones."""
    q = (
        select(func.count())
        .select_from(DNSServer)
        .where(
            DNSServer.group_id == group_id, DNSServer.driver.in_(sorted(PER_SERVER_SIGNING_DRIVERS))
        )
    )
    if exclude_server_id is not None:
        q = q.where(DNSServer.id != exclude_server_id)
    return int((await db.execute(q)).scalar_one())


async def signed_zone_count(db: AsyncSession, group_id: uuid.UUID) -> int:
    return int(
        (
            await db.execute(
                select(func.count())
                .select_from(DNSZone)
                .where(DNSZone.group_id == group_id, DNSZone.dnssec_enabled.is_(True))
            )
        ).scalar_one()
    )


async def multi_signer_group_ids(
    db: AsyncSession, group_ids: Iterable[uuid.UUID]
) -> set[uuid.UUID]:
    """Of ``group_ids``, those with more than one signing agent server."""
    ids = set(group_ids)
    if not ids:
        return set()
    res = await db.execute(
        select(DNSServer.group_id)
        .where(
            DNSServer.group_id.in_(ids), DNSServer.driver.in_(sorted(PER_SERVER_SIGNING_DRIVERS))
        )
        .group_by(DNSServer.group_id)
        .having(func.count() > 1)
    )
    return set(res.scalars().all())


async def unmanaged_signing_group_ids(
    db: AsyncSession, group_ids: Iterable[uuid.UUID]
) -> set[uuid.UUID]:
    """Of ``group_ids``, those with a server whose driver SpatiumDDI no longer
    signs on (#1783). One query for the whole set."""
    ids = set(group_ids)
    if not ids:
        return set()
    res = await db.execute(
        select(DNSServer.group_id)
        .where(
            DNSServer.group_id.in_(ids),
            DNSServer.driver.in_(sorted(SIGN_REFUSED_TECHNITIUM_DRIVERS)),
        )
        .distinct()
    )
    return set(res.scalars().all())


async def multi_signer_zones(db: AsyncSession) -> list[tuple[DNSZone, int]]:
    """Every signed zone on a multi-signer group, with that group's signer count."""
    counts = (
        select(DNSServer.group_id.label("gid"), func.count().label("n"))
        .where(DNSServer.driver.in_(sorted(PER_SERVER_SIGNING_DRIVERS)))
        .group_by(DNSServer.group_id)
        .having(func.count() > 1)
        .subquery()
    )
    rows = (
        await db.execute(
            select(DNSZone, counts.c.n)
            .join(counts, counts.c.gid == DNSZone.group_id)
            .where(DNSZone.dnssec_enabled.is_(True))
            .order_by(DNSZone.name)
        )
    ).all()
    return [(z, int(n)) for z, n in rows]


async def sign_refusal(db: AsyncSession, group_id: uuid.UUID, *, lock: bool = True) -> str | None:
    """Why a zone in ``group_id`` may not be signed, or None. Locks the group
    unless ``lock=False`` (a read-only preview)."""
    if lock:
        await lock_group(db, group_id)
    n = await signing_server_count(db, group_id)
    if n <= 1:
        return None
    group = await db.get(DNSServerGroup, group_id)
    return sign_refusal_message(repr(group.name) if group else group_id, n)


async def second_signer_refusal(
    db: AsyncSession,
    group: DNSServerGroup,
    *,
    driver: str | None,
    exclude_server_id: uuid.UUID | None = None,
    lock: bool = True,
) -> str | None:
    """Why a ``driver`` server may not join ``group``, or None. Locks the
    group unless ``lock=False`` (a read-only preview).

    ``driver=None`` means "an agent of a not-yet-known engine" and is
    treated as a signer.
    """
    if driver is not None and driver not in PER_SERVER_SIGNING_DRIVERS:
        return None
    if lock:
        await lock_group(db, group.id)
    if await signing_server_count(db, group.id, exclude_server_id=exclude_server_id) < 1:
        return None
    signed = await signed_zone_count(db, group.id)
    if not signed:
        return None
    return add_server_refusal_message(group.name, signed)


async def is_ds_reporter(db: AsyncSession, server: DNSServer) -> bool:
    """Whether ``server``'s DNSSEC state report is the one the group keeps.

    One signer: always. Several (zones signed before the rule, or an agent
    that auto-registered in): the group's primary; with no primary among the
    signers (the primary was deleted — nothing re-elects on delete), the
    oldest signer, so the report never stops landing. Deterministic either
    way, which ends the last-writer-wins flapping. Going back to one server
    re-opens it to whoever remains.
    """
    if server.driver not in PER_SERVER_SIGNING_DRIVERS:
        return True
    gid = server.group_id
    if await signing_server_count(db, gid) <= 1:
        return True
    if server.is_primary:
        return True
    signers = (DNSServer.group_id == gid, DNSServer.driver.in_(sorted(PER_SERVER_SIGNING_DRIVERS)))
    has_primary = (
        await db.execute(
            select(func.count())
            .select_from(DNSServer)
            .where(*signers, DNSServer.is_primary.is_(True))
        )
    ).scalar_one()
    if has_primary:
        return False
    oldest = (
        (
            await db.execute(
                select(DNSServer.id).where(*signers).order_by(DNSServer.created_at, DNSServer.id)
            )
        )
        .scalars()
        .first()
    )
    return bool(oldest == server.id)


def sign_refusal_message(group_name_or_id: object, servers: int) -> str:
    return (
        f"Refusing to enable DNSSEC: group {group_name_or_id} has {servers} DNS servers "
        f"and each would sign the zone with its own keys, so resolvers would see "
        f"mismatched DNSKEYs against the published DS (SERVFAIL). {WORKAROUND}"
    )


#: #7391 — unsigning a zone whose DS is still at the parent takes it offline for
#: validating resolvers, so every text that sends an operator to "unsign" says
#: the order. SpatiumDDI does not ask the parent: it cannot tell whether a DS is
#: there, so nothing refuses on it.
UNSIGN_ORDER = (
    "Before unsigning a zone, remove its DS record at the parent (registrar) and "
    "wait for that record's TTL to run out: with a DS and no signatures, "
    "validating resolvers answer SERVFAIL for every name in the zone."
)

#: Key in an unsign audit row's ``old_value``: the DS set the zone had, which the
#: unsign clears from the zone row (#7391).
UNSIGNED_DS_AUDIT_KEY = "dnssec_ds_records"


def _ds_key(ds: str) -> tuple[str, str]:
    """(key tag, algorithm) of a DS line, with or without ``<owner> IN DS``."""
    words = ds.split()
    upper = [w.upper() for w in words]
    at = upper.index("DS") + 1 if "DS" in upper else 0
    tag, algorithm = (words[at : at + 2] + ["", ""])[:2]
    return tag, algorithm


async def unsigned_ds_records(db: AsyncSession, zone: DNSZone) -> tuple[list[str], list[str]]:
    """The DS records unsigns of this zone may have left at the parent.

    Returns ``(records, earlier)``: every record once, newest unsign first, and
    the ones among them that are not of the last unsign (#7605). All are read
    from the zone's unsign audit rows, so the person can still find what to
    remove at the registrar after the act (#7391). An unsign with nothing to
    clear (sent twice, or signed again and unsigned before the agent reported a
    DS) adds nothing. A record the operator said is gone
    (:data:`DS_REMOVED_AUDIT_ACTION`) is left out unless a later unsign held it
    again.

    While the zone is signed, only records of a key that is not in use again,
    and nothing until the server has reported the current DS set to compare
    with.
    """
    current = {_ds_key(str(d)) for d in zone.dnssec_ds_records or []}
    if zone.dnssec_enabled and not current:
        return [], []
    rows = (
        await db.execute(
            select(AuditLog.action, AuditLog.old_value, AuditLog.new_value)
            .where(
                AuditLog.resource_type == "dns_zone",
                AuditLog.resource_id == str(zone.id),
                or_(
                    AuditLog.action == DS_REMOVED_AUDIT_ACTION,
                    and_(
                        AuditLog.action.in_(("dnssec_unsign", "update")),
                        AuditLog.old_value.has_key(UNSIGNED_DS_AUDIT_KEY),
                        AuditLog.old_value[UNSIGNED_DS_AUDIT_KEY] != cast([], JSONB),
                    ),
                ),
            )
            .order_by(AuditLog.timestamp.desc())
        )
    ).all()
    gone: set[str] = set()
    last: set[str] | None = None
    records: list[str] = []
    for row in rows:
        if row.action == DS_REMOVED_AUDIT_ACTION:
            gone |= {str(d) for d in (row.new_value or {}).get("ds_records") or []}
            continue
        held = [str(d) for d in (row.old_value or {}).get(UNSIGNED_DS_AUDIT_KEY) or []]
        if last is None:
            last = set(held)
        records += [d for d in held if d not in gone and d not in records]
    if zone.dnssec_enabled:
        records = [d for d in records if _ds_key(d) not in current]
        return records, records
    return records, [d for d in records if d not in (last or set())]


def add_server_refusal_message(group_name: str, signed: int) -> str:
    return (
        f"Group {group_name!r} has {signed} DNSSEC-signed zone(s) and already has a DNS "
        f"server. A second server would sign them with its own keys, or serve them "
        f"unsigned (a disabled server still serves them), so the DS published at the parent would not match it. "
        f"Unsign the zones first, use another group, or wait for shared DNSSEC keys. "
        f"{UNSIGN_ORDER}"
    )


def register_warning_message(group_name: str, server_name: str, signed: int, n: int) -> str:
    return (
        f"DNS agent {server_name!r} registered into group {group_name!r}, which holds "
        f"{signed} DNSSEC-signed zone(s); the group now has {n} servers each signing with "
        f"its own keys, so resolvers that reach a server whose keys the published DS does "
        f"not match will SERVFAIL. Move the agent to another group (or unsign the zones). "
        f"{UNSIGN_ORDER}"
    )


async def ds_changed_at(db: AsyncSession, zone: DNSZone) -> datetime | None:
    """When the zone's current DS set replaced an earlier one, or None.

    Read from the newest :data:`DS_CHANGED_AUDIT_ACTION` row, and only while
    that row still describes the DS on the zone: after an unsign and a fresh
    sign the zone has a first DS again, not a changed one. An operator's
    acknowledgement of this DS set (:data:`DS_ACK_AUDIT_ACTION`) clears it.
    """
    current = {str(d) for d in zone.dnssec_ds_records or []}
    if not zone.dnssec_enabled or not current:
        return None
    rows = (
        await db.execute(
            select(AuditLog.action, AuditLog.timestamp, AuditLog.new_value)
            .where(
                AuditLog.resource_type == "dns_zone",
                AuditLog.resource_id == str(zone.id),
                AuditLog.action.in_((DS_CHANGED_AUDIT_ACTION, DS_ACK_AUDIT_ACTION)),
            )
            .order_by(AuditLog.timestamp.desc())
        )
    ).all()
    changed = next(
        (
            r.timestamp
            for r in rows
            if r.action == DS_CHANGED_AUDIT_ACTION
            and {str(d) for d in (r.new_value or {}).get("ds_records") or []} == current
        ),
        None,
    )
    if changed is None:
        return None
    # Acknowledged: the operator confirmed this very DS set is at the parent.
    for r in rows:
        if (
            r.action == DS_ACK_AUDIT_ACTION
            and {str(d) for d in (r.new_value or {}).get("ds_records") or []} == current
        ):
            return None
    return changed
