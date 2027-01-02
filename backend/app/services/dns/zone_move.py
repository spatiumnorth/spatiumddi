"""Move a DNS zone from one server group to another (issue #935).

The sibling of the #934 server move, and a much sharper tool. A server
carries state ABOUT a group; a zone carries references INTO one. Every
one of these is group-scoped, so a bare ``group_id`` reassignment leaves
cross-group dangling references: ``DNSView``, ``DNSTSIGKey``, ``DNSAcl``,
``DNSServerOptions``, ``DNSPool``.

**The load-bearing property is that clearing a view widens exposure.**

Under split-horizon (#24) a record with ``view_id IS NOT NULL`` renders in
exactly that view; a record with ``view_id IS NULL`` is *shared* and
renders in EVERY view (``pool_geo.records_for_view``, and the zone-level
equivalent in ``agent_config``). So dropping a view reference that cannot
be resolved in the target is not a neutral tidy-up — it takes a zone or a
record that answered only on the internal view and starts answering on the
external one. That is a data-exposure change with no operator-visible
symptom, which is why it is surfaced as its own acknowledgement rather
than folded into a generic warning list.

Preview → commit, like the IPAM block move, because none of this is
guessable from the request: the operator has to see which views remap by
name, which do not, what happens to their dynamic-update grants, and that
a signed zone changes groups by ROLLING ITS KEYS rather than by moving
them.
"""

from __future__ import annotations

import uuid
import zlib
from collections.abc import Collection
from dataclasses import dataclass, field
from typing import Any

import structlog
from fastapi import HTTPException
from sqlalchemy import delete as sa_delete
from sqlalchemy import func, select, text
from sqlalchemy import update as sa_update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.agent_wake import collect_wake, dns_group_channel
from app.drivers._winrm import ps_error_text
from app.drivers.dns._damaged import holds_replacement
from app.models.acme import ACMEAccount
from app.models.dns import (
    DNSAcl,
    DNSIngestSnapshot,
    DNSKey,
    DNSPool,
    DNSRecord,
    DNSScheduledChange,
    DNSSecondaryZoneState,
    DNSServer,
    DNSServerGroup,
    DNSServerZoneState,
    DNSTSIGKey,
    DNSView,
    DNSZone,
    DNSZoneUpdateAcl,
)
from app.models.ipam import Subnet
from app.services.dns import dnssec_policy_support, technitium_api_scope
from app.services.dns.dnssec_signers import (
    SIGNING_DRIVERS,
    UNSIGN_ORDER,
    lock_group,
    signing_server_count,
)
from app.services.dns.named_conf_validation import is_name_reference, key_reference
from app.services.dns.pool_geo import EXTERNAL_IMPORT_SOURCE, build_geo_steering
from app.services.dns.record_limits import effective_max_records_per_type, rrsets_over_limit
from app.services.dns.record_ops import (
    _agentless_zone_targets,
    clear_dnssec_key_state,
    count_queued_zone_ops,
    sweep_zone_ops,
)
from app.services.dns.reverse_zone import compute_reverse_zone_names
from app.services.dns.scheduled_changes import record_fingerprint
from app.services.dns.server_move import (
    bind_names_refusal,
    classless_zone_refusal,
    record_type_refusal,
    served_zone_type_refusal,
    views_refusal,
    zone_record_types,
)
from app.services.dns.sync_check import bound_dns_groups
from app.services.dns.technitium_options import allow_query_problem, allow_transfer_problem
from app.services.dns.tsig import (
    RESERVED_TSIG_PREFIX,
    ensure_group_tsig_key,
    group_key_material,
    group_key_names,
    normalize_tsig_name,
    same_key_material,
    zone_master_key_names,
)
from app.services.dns.tsig_algorithms import key_refusal
from app.services.dns.view_collisions import ExtraZone, zone_render_collisions
from app.services.dns.zone_citations import ZONE_CITING_FIELDS
from app.services.dns.zone_forward_transport import zone_forward_transport_refusal
from app.services.ipam.zone_binding import stored_zone_uuid

logger = structlog.get_logger(__name__)

#: Advisory-lock namespace for zone moves. Distinct from the IPAM block
#: move's namespace so the two never contend on a colliding CRC.
_LOCK_NS_ZONE_MOVE = 0x5A4D  # "ZM"

#: Acknowledgement keys. Each names a consequence the operator has to
#: accept explicitly, because none of them is reversible by re-running
#: the move in the other direction.
ACK_VIEW_WIDENING = "view_widening"
ACK_DNSSEC_ROLLOVER = "dnssec_rollover"
ACK_LOST_UPDATE_GRANTS = "lost_update_grants"
#: #7392 — a key the zone uses exists in the target under its name with another
#: secret or algorithm: its clients are refused after the move.
ACK_TSIG_KEY_DIFFERS = "tsig_key_differs"

#: Drivers whose agents can actually sign a zone: the same set as the router's
#: ``_DRIVER_GATED_OPERATIONS["dnssec_sign"]`` gate (both read
#: ``dnssec_signers.SIGNING_DRIVERS``), which every other
#: path into a signed zone goes through — a move that skipped it would
#: leave the row saying ``dnssec_enabled`` while the zone is served
#: unsigned, indefinitely and with nothing to notice it.
DNSSEC_SIGN_DRIVERS = SIGNING_DRIVERS


class ZoneMoveError(Exception):
    """A move the control plane refuses, carrying the HTTP status the
    router should answer with."""

    def __init__(self, detail: str, status_code: int = 409) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code


@dataclass
class ZoneMovePlan:
    """Everything the preview reports and the commit re-derives.

    Assembled by ``assemble_move_plan`` and re-assembled INSIDE the
    commit's advisory lock, so a view created (or deleted) between
    preview and commit changes the answer rather than being applied
    against a stale reading.
    """

    zone_id: uuid.UUID
    zone_name: str
    source_group_id: uuid.UUID
    source_group_name: str
    target_group_id: uuid.UUID
    target_group_name: str

    # Split-horizon posture of each side. ``has_views`` is true when the
    # group renders inside ``view { … }`` blocks at all — which geo
    # steering (#530) forces on even for a group with no operator views.
    source_has_views: bool = False
    target_has_views: bool = False

    # What happens to the zone's own pinned view.
    #   kept_none        — it had none; nothing to do
    #   remapped         — the target has a view of the same name
    #   cleared_widening — no name match AND the target renders in views
    #                      mode, so the zone goes from one view to all
    #   cleared_inert    — no name match and the target has no views, so
    #                      the reference was going to be ignored anyway
    zone_view_action: str = "kept_none"
    zone_view_from: str | None = None
    zone_view_to_id: uuid.UUID | None = None

    # Per-record view scoping, same three outcomes.
    records_total: int = 0
    # Records in the Trash: they move with the zone, answer nowhere, and are
    # left out of every other figure here (#3921).
    records_trashed: int = 0
    # Trashed records whose view the move clears: restored later they come back
    # shared (every view), so the widening acknowledgement covers them too.
    records_trashed_widened: int = 0
    records_remapped: int = 0
    records_widened: int = 0
    records_cleared_inert: int = 0
    #: view name → count, for the operator to see WHICH scoping is lost.
    records_widened_by_view: dict[str, int] = field(default_factory=dict)

    # Dynamic-update (#641) grants. A ``tsig_key`` ACL row cannot simply
    # be cleared: ``num_nonnulls(tsig_key_id, ip_cidr) = 1`` forbids a row
    # with neither. So it is remapped by key name, or DELETED.
    acl_rows_remapped: int = 0
    acl_keys_lost: list[str] = field(default_factory=list)
    #: #7604 — keys a named ACL of the zone's lists grants here and the
    #: target's ACL of that name does not.
    acl_list_keys_lost: list[str] = field(default_factory=list)

    # Pools follow their zone (they are attached by ``zone_id``, and their
    # health checks run from the control plane rather than the group's
    # agents, so nothing about them is bound to the old group).
    pools_repointed: int = 0

    # Purged: both refer to the OLD group's servers.
    zone_state_rows: int = 0
    pending_ops: int = 0
    # Pending scheduled record changes (#4830) of the zone: they carry over.
    scheduled_changes: int = 0

    # DNSSEC. The private keys live on the old group's servers and do not
    # travel; the target re-signs from scratch under its own policy.
    dnssec_signed: bool = False
    dnssec_key_count: int = 0

    # ACME DNS-01 delegations (#28) pointing at this zone. The provider
    # writes TXT through ``enqueue_record_op``, which resolves the primary
    # from ``zone.group_id`` at call time — so after the move those writes
    # land on the target's servers while the NS delegation at the
    # registrar still points at the old group's hosts.
    acme_accounts: int = 0

    source_drivers: list[str] = field(default_factory=list)
    target_drivers: list[str] = field(default_factory=list)

    name_collision: bool = False
    #: Views of the target that would render this zone's name twice (#2275).
    name_collision_views: list[str] = field(default_factory=list)
    target_tsig_key_generated: bool = False
    #: Target drivers that cannot sign, when the zone is signed. A move
    #: onto one is refused rather than warned: the row keeps saying
    #: ``dnssec_enabled`` while the zone is served unsigned forever.
    dnssec_unsupported_drivers: list[str] = field(default_factory=list)
    #: Signing agent servers in the target, when the zone is signed (#1762).
    #: More than one is refused: each would sign with its own keys.
    dnssec_target_signers: int = 0
    #: Named ACLs cited in the zone's own address-match lists
    #: (``allow_query`` / ``allow_transfer`` / ``also_notify`` /
    #: ``allow_update_forwarding``). ``DNSAcl``
    #: is group-scoped, so a name that exists in the source and not the
    #: target becomes an undefined symbol in the target's named.conf —
    #: which BIND rejects WHOLE, so the agent declines the entire bundle
    #: and the group stops converging (the #882 / #899 failure).
    acl_names_remapped: list[str] = field(default_factory=list)
    acl_names_lost: list[str] = field(default_factory=list)
    #: TSIG keys cited as ``key <name>`` in those same lists (#1316). A
    #: ``key {}`` is group-scoped too, so a key the target does not define
    #: is the same undefined symbol and the same whole-group failure.
    key_names_lost: list[str] = field(default_factory=list)
    #: #1784 — why the experimental ``technitium_api`` driver in the target
    #: cannot take this zone (non-Primary, settings it never writes, pools).
    #: Set by the plan so the preview reports the same refusal the commit
    #: raises; ``None`` when the target is not such a group or the zone fits.
    technitium_api_refusal: str | None = None
    #: #1858 — a TSIG key this zone uses (update grant or ``key <name>``)
    #: resolves, by name, to a target key whose algorithm a target driver
    #: cannot use (Technitium has no hmac-sha224). Refused, never waived.
    tsig_algorithm_refusal: str | None = None
    #: #2121 — the forward zone's own upstream transport (``forward_transport``
    #: / ``forward_tls_hostname``) is one the target group cannot serve: a DoH
    #: or DoQ zone landing on BIND9, a TLS zone on Windows DNS. Derived by the
    #: same check zone create / update run, so the preview reports exactly the
    #: refusal the commit raises. Refused, never waived.
    forward_transport_refusal: str | None = None
    #: #2263 — the zone's own ``allow_query`` / ``allow_transfer`` holds an
    #: element the agent-managed Technitium driver in the target cannot
    #: express. The zone create / update gate refuses the same list; a move
    #: is another way into the group, and on a zone Technitium creates fresh
    #: "left as the daemon has it" means open to every client. Refused,
    #: never waived.
    technitium_acl_refusal: str | None = None
    #: #4435 — an RFC 2317 classless zone name (``64/26.…``) landing in a group
    #: whose driver cannot serve one. Refused, never waived.
    classless_refusal: str | None = None
    #: #4623 — the zone's custom DNSSEC policy would land on a PowerDNS group,
    #: which signs with fixed settings and ignores it. Refused, never waived.
    dnssec_policy_refusal: str | None = None
    #: #4570 — a forward / stub zone landing in a PowerDNS group. Refused, never waived.
    powerdns_refusal: str | None = None
    #: #4565 — the zone or a record of it would keep a view in a target whose
    #: servers cannot serve views (one that held views before they were
    #: refused there). Refused, never waived.
    views_refusal: str | None = None
    #: #5827 — the zone holds records (ALIAS, LUA, LOC, …) the target's driver
    #: cannot serve. Refused, never waived.
    record_type_refusal: str | None = None
    #: #5427 — live subnets bound to this zone (it is their effective or stored
    #: forward zone): their reverse zones and PTRs would stay in the old group
    #: and the next address would make a second reverse zone in the new one.
    #: Refused, never waived.
    bound_subnets_refusal: str | None = None
    #: The bound subnets' networks (for the preview), capped.
    bound_subnets: list[str] = field(default_factory=list)

    warnings: list[str] = field(default_factory=list)
    #: Acknowledgement keys the commit will demand.
    required_acknowledgements: list[str] = field(default_factory=list)

    # ── TSIG keys (#7392). Names only, never key material. ────────────
    #: Keys the zone uses that the target holds under the same name with
    #: another secret or algorithm.
    keys_differ: list[str] = field(default_factory=list)
    #: Keys the zone uses that the target lacks and the move can copy.
    keys_copyable: list[str] = field(default_factory=list)
    #: The subset of those this plan copies (``copy_tsig_keys``).
    keys_to_copy: list[str] = field(default_factory=list)
    #: The rows the commit created, for the caller's audit: (id, name, algorithm).
    copied_keys: list[tuple[uuid.UUID, str, str]] = field(default_factory=list)


def _advisory_lock_key(zone_id: uuid.UUID) -> tuple[int, int]:
    key = zlib.crc32(str(zone_id).encode("utf-8"))
    if key >= 2**31:
        key -= 2**32
    return (_LOCK_NS_ZONE_MOVE, key)


async def _try_advisory_lock(db: AsyncSession, zone_id: uuid.UUID) -> bool:
    ns, key = _advisory_lock_key(zone_id)
    return bool(
        (
            await db.execute(
                text("SELECT pg_try_advisory_xact_lock(:ns, :key)"),
                {"ns": ns, "key": key},
            )
        ).scalar_one()
    )


async def _group_has_views(db: AsyncSession, group_id: uuid.UUID) -> bool:
    """True when this group renders inside ``view { … }`` blocks.

    Operator views (#24) OR synthesized geo views (#530) — the second is
    easy to forget and matters here, because a group with geo steering and
    no operator views still renders in views mode, so a cleared reference
    still widens.
    """
    has_operator = (
        await db.execute(select(DNSView.id).where(DNSView.group_id == group_id).limit(1))
    ).first() is not None
    if has_operator:
        return True
    return bool((await build_geo_steering(db, group_id)).active)


@dataclass
class SharedProviderResult:
    """Source-group agentless servers whose zone copy a move must NOT delete."""

    #: Server ids to leave out of the source-group delete.
    keep_ids: set[uuid.UUID] = field(default_factory=set)
    #: Operator-readable reason per kept server.
    notes: list[str] = field(default_factory=list)


async def same_provider_target_ids(
    db: AsyncSession,
    source_group_id: uuid.UUID,
    target_group_id: uuid.UUID,
    never_made_on: Collection[uuid.UUID] = (),
) -> set[uuid.UUID]:
    """Target agentless servers whose provider identity KNOWN-equals a source server's.

    Such a target's create finds the zone the source group already holds,
    through the same provider, with SpatiumDDI's own records in it. The driver
    may then adopt it without the foreign-records refusal (#3805). An unknown
    identity on either side never qualifies: the refusal then still runs. Nor
    does a source server in ``never_made_on``, where the zone's create is still
    owed (#7084): a zone of the name there is somebody else's.
    """
    from app.drivers.dns import get_driver  # noqa: PLC0415

    # One that is turned off is no evidence either (#3805).
    sources = [
        s
        for s in await _agentless_servers(db, source_group_id)
        if s.is_enabled and s.id not in never_made_on
    ]
    targets = await _agentless_servers(db, target_group_id)
    known: set[tuple[str, str]] = set()
    for src in sources:
        ident = get_driver(src.driver).provider_identity(src)
        if ident is not None:
            known.add((src.driver, ident))
    out: set[uuid.UUID] = set()
    for tgt in targets:
        ident = get_driver(tgt.driver).provider_identity(tgt)
        if ident is not None and (tgt.driver, ident) in known:
            out.add(tgt.id)
    return out


def _named(items: list[str]) -> str:
    return ", ".join(items[:10]) + (f" and {len(items) - 10} more" if len(items) > 10 else "")


async def _unread_source_refusal(
    db: AsyncSession, zone: DNSZone, keep_ids: set[uuid.UUID]
) -> str | None:
    """Why this move would destroy records on a Windows source server (#6171).

    The move pushes the saved records to the target and then deletes the zone
    at the source. Whatever Windows holds that SpatiumDDI does not, a type it
    cannot read or a record it has not synced yet, would be gone with it, so
    the zone is read first and the move refused, naming them. A server whose
    copy is kept (``keep_ids``) loses nothing and is not read.
    """
    from app.drivers.dns import get_driver  # noqa: PLC0415
    from app.services.dns.pull_from_server import (  # noqa: PLC0415
        _damaged_rows,
        _key,
        _not_importable,
        targets_are_relative,
    )

    servers = [
        s
        for s in await _agentless_servers(db, zone.group_id)
        if s.driver == "windows_dns" and s.id not in keep_ids
    ]
    if not servers:
        return None
    rows = list(
        (await db.execute(select(DNSRecord).where(DNSRecord.zone_id == zone.id))).scalars().all()
    )
    for server in servers:
        driver: Any = get_driver(server.driver)
        try:
            on_wire = await driver.pull_zone_records(server, zone.name.rstrip("."))
        except Exception as exc:  # noqa: BLE001 — unknown contents are not deleted
            return (
                f"The move deletes this zone from '{server.name}', and its records could "
                f"not be read from there to check what would be lost: {ps_error_text(str(exc), 200)}"
            )
        rel = targets_are_relative(server)
        known = {_key(r, zone.name, relative_targets=rel) for r in rows}
        known |= _not_importable(server, rows, zone.name)
        unread = sorted({f"{n} {t}" for n, t in getattr(on_wire, "unread", [])})
        missing = sorted(
            {
                f"{r.name} {r.record_type}"
                for r in on_wire
                if _key(r, zone.name, relative_targets=rel) not in known
            }
        )
        damage = _damaged_rows(server, rows, on_wire, zone.name)
        stale = damage.row_ids()
        damaged = sorted(
            {
                f"{r.name} {r.record_type}"
                for r in rows
                if r.id in stale or holds_replacement(r.name, r.value)
            }
        )
        parts = []
        if damaged:
            parts.append(f"{_named(damaged)} (stored damaged: run Sync with Servers first)")
        if missing:
            parts.append(f"{_named(missing)} (not in SpatiumDDI yet: run Sync with Servers first)")
        if unread:
            parts.append(
                f"{_named(unread)} (types SpatiumDDI cannot read: recreate them elsewhere "
                "and delete them on the server first)"
            )
        if parts:
            return (
                f"The move deletes this zone from '{server.name}', which would destroy "
                f"records held only there: {'; '.join(parts)}."
            )
    return None


async def _agentless_servers(db: AsyncSession, group_id: uuid.UUID) -> list[DNSServer]:
    """The group's agentless servers with credentials. One that is turned off
    counts: it is sent what it is owed once it is on (#7084), a delete included."""
    from app.drivers.dns import is_agentless  # noqa: PLC0415

    rows = (
        (
            await db.execute(
                select(DNSServer).where(
                    DNSServer.group_id == group_id,
                    DNSServer.credentials_encrypted.isnot(None),
                )
            )
        )
        .scalars()
        .all()
    )
    return [r for r in rows if is_agentless(r.driver)]


async def shared_provider_sources(
    db: AsyncSession,
    source_group_id: uuid.UUID,
    target_group_id: uuid.UUID,
    adopted_on: Collection[str] | None = None,
) -> SharedProviderResult:
    """Find source servers that may reach the same provider as a target server (#3805).

    The move pushes a create into the target, then a delete into the source.
    When one provider sits behind a server on each side the create adopts the
    existing zone and the delete then removes the only copy. Delete is the
    destructive direction, so a source server is kept (not deleted) when ANY
    of these says it might share a store with a target server of its driver:

    * its provider identity equals a target server's;
    * its identity, or a same-driver target's, cannot be determined;
    * ``adopted_on`` (the commit passes the target servers whose create found
      the zone already there) names a target server of the same driver.

    The last rule is the one that does not depend on the identity being
    right. An identity is only what the credentials say: two Route 53 keys
    can belong to one AWS account, two Cloudflare tokens to one account, two
    Technitium URLs (an IP and a hostname) to one daemon, and two domain
    controllers share every AD-integrated zone by replication. In each of
    those the target's create finds the zone already present, and that is
    the evidence the identities cannot give.

    ``adopted_on=None`` is the preview, which cannot know the create's
    outcome yet: it says the copy WILL be kept if the target already holds
    the zone, rather than promising a delete it may not do.
    """
    from app.drivers.dns import get_driver  # noqa: PLC0415

    result = SharedProviderResult()
    targets = await _agentless_servers(db, target_group_id)
    if not targets:
        return result
    sources = await _agentless_servers(db, source_group_id)

    def _identity(server: DNSServer) -> str | None:
        return get_driver(server.driver).provider_identity(server)

    adopted = set(adopted_on or ())
    # Per target: (name, driver, identity). Only a same-driver target can
    # share a provider with a source server.
    tgt = [(t.name, t.driver, _identity(t)) for t in targets]
    for src in sources:
        same_driver = [(n, i) for n, d, i in tgt if d == src.driver]
        if not same_driver:
            continue
        ident = _identity(src)
        match = next((n for n, i in same_driver if ident is not None and i == ident), None)
        adopted_by = next((n for n, _ in same_driver if n in adopted), None)
        unknown = ident is None or any(i is None for _, i in same_driver)
        if match is not None:
            reason = f"it reaches the same provider as target server '{match}'"
        elif adopted_by is not None:
            reason = (
                f"target server '{adopted_by}' already held the zone, which means the "
                "two may be one provider"
            )
        elif unknown:
            logger.warning(
                "dns.zone_move.provider_identity_unknown",
                source_server=src.name,
                target_servers=[n for n, _ in same_driver],
            )
            reason = "whether it shares a provider with a target server could not be determined"
        else:
            if adopted_on is None:
                result.notes.append(
                    f"Source copy on '{src.name}' is deleted unless a target "
                    f"{src.driver} server already holds the zone when the move "
                    "runs; then it is kept, because the two may be one provider."
                )
            continue
        result.keep_ids.add(src.id)
        result.notes.append(
            f"Source copy kept on '{src.name}': {reason}, so deleting it there could "
            "remove the zone the target now serves. Remove it by hand if it is a "
            "separate copy."
        )
    return result


def provider_copies_kept_header(notes: Collection[str]) -> str:
    """The ``X-Provider-Copies-Kept`` header value for ``notes`` (#3812).

    A header must be latin-1 with no line breaks, and a server or zone name
    may be neither; escape rather than fail a delete that has already
    committed.
    """
    joined = " | ".join(" ".join(n.split()) for n in notes)
    return joined.encode("ascii", "backslashreplace").decode("ascii")


async def shared_zone_copy_servers(
    db: AsyncSession,
    zone: DNSZone,
    group_id: uuid.UUID | None = None,
    ignore: Collection[uuid.UUID] = (),
) -> SharedProviderResult:
    """Servers of ``zone``'s group whose provider copy another zone still uses (#3812).

    A delete (permanent, Trash purge, reverse-zone retirement, a move's source
    delete) pushes ``delete`` to every agentless server of the group it leaves
    (``group_id``, default the zone's own). A provider holds ONE copy of a zone
    name, so the copy is kept on a server when another zone of the same name
    may use it:

    - a zone in another view of the same group (the same servers push it);
    - a zone in another group that has an agentless server of the same driver
      sharing the provider (same identity, or either identity unreadable:
      unknown counts as shared, as in #3805). That server counts while paused
      and the zone counts while in the Trash, because neither re-creates the
      copy on resume or restore.

    One exception (#7237): a zone that never got a copy anywhere and still
    waits to be made at a server uses nothing there, and its waiting create
    makes it later. It is not left out where ``zone`` itself still waits to be
    made and no server is known to have it: nothing then shows that the copy
    there is SpatiumDDI's.

    Names compare without case or the trailing dot, as the provider compares
    them. Erring towards keeping is deliberate: a kept copy is named in the
    caller's audit row; a wrong delete removes a zone another group serves.
    ``ignore`` are zones whose copy the caller looks for itself.
    """
    from app.drivers.dns import get_driver, is_agentless  # noqa: PLC0415
    from app.services.dns import agentless_held  # noqa: PLC0415

    result = SharedProviderResult()
    source_group_id = group_id if group_id is not None else zone.group_id
    sources = await _agentless_servers(db, source_group_id)
    if not sources:
        return result
    bare = zone.name.rstrip(".").lower()
    same_name = (
        await db.execute(
            select(DNSZone)
            .where(
                func.lower(func.rtrim(DNSZone.name, ".")) == bare,
                DNSZone.id.not_in([zone.id, *ignore]),
            )
            .execution_options(include_deleted=True)
        )
    ).scalars()
    held = await agentless_held.held_as_ours_by(db, zone)

    def _ours(server_id: uuid.UUID) -> bool:
        return zone.agentless_create_due_at is None or server_id in held

    # Per group, each zone of the name with the servers it uses no copy at.
    other_zones: dict[uuid.UUID, list[tuple[DNSZone, set[uuid.UUID]]]] = {}
    for other in same_name.all():
        unused = await agentless_held.uses_no_copy_at(db, other)
        other_zones.setdefault(other.group_id, []).append((other, unused))

    def _users(gid: uuid.UUID, server_id: uuid.UUID, ours_here: bool) -> list[DNSZone]:
        return [z for z, unused in other_zones[gid] if not (ours_here and server_id in unused)]

    if source_group_id in other_zones:
        for src in sources:
            users = _users(source_group_id, src.id, _ours(src.id))
            if not users:
                continue
            where = "in the Trash" if all(z.deleted_at for z in users) else "another view"
            result.keep_ids.add(src.id)
            result.notes.append(
                f"Provider copy kept on '{src.name}': another zone '{zone.name}' in the "
                f"same server group ({where}) uses the same provider copy."
            )
    for gid in other_zones.keys() - {source_group_id}:
        others = [
            r
            for r in (
                await db.execute(
                    select(DNSServer).where(
                        DNSServer.group_id == gid,
                        DNSServer.credentials_encrypted.isnot(None),
                    )
                )
            )
            .scalars()
            .all()
            if is_agentless(r.driver)
        ]
        for src in sources:
            if src.id in result.keep_ids:
                continue
            ident = get_driver(src.driver).provider_identity(src)
            for oth in others:
                if oth.driver != src.driver or not _users(gid, oth.id, _ours(src.id)):
                    continue
                oident = get_driver(oth.driver).provider_identity(oth)
                if ident is None or oident is None or ident == oident:
                    result.keep_ids.add(src.id)
                    result.notes.append(
                        f"Provider copy kept on '{src.name}': another group still has a "
                        f"zone '{zone.name}' that may use the same provider copy "
                        f"(via '{oth.name}'). Remove it there by hand if it is separate."
                    )
                    break
    return result


async def _drivers_of(db: AsyncSession, group_id: uuid.UUID) -> list[str]:
    rows = (
        (
            await db.execute(
                select(DNSServer.driver).where(DNSServer.group_id == group_id).distinct()
            )
        )
        .scalars()
        .all()
    )
    return sorted(d for d in rows if d)


async def _zone_key_names(db: AsyncSession, zone: DNSZone) -> set[str]:
    """Normalised names of the TSIG keys the zone uses: its update grants, the
    ``key <name>`` elements of its lists and its per-primary options."""
    names = {
        name
        for values in (zone.allow_query, zone.allow_transfer, zone.also_notify)
        for element in values or []
        if (name := key_reference(str(element)))
    }
    names |= set(zone_master_key_names(zone.master_options))
    names |= set(
        (
            await db.execute(
                select(DNSTSIGKey.name)
                .join(DNSZoneUpdateAcl, DNSZoneUpdateAcl.tsig_key_id == DNSTSIGKey.id)
                .where(DNSZoneUpdateAcl.zone_id == zone.id)
            )
        ).scalars()
    )
    return {normalize_tsig_name(n) for n in names}


async def _acl_key_names(db: AsyncSession, zone: DNSZone) -> set[str]:
    """Normalised names of the TSIG keys cited by the named ACLs the zone's
    lists refer to, ACLs inside ACLs included."""
    todo = _acl_references(zone)
    if not todo:
        return set()
    acls = await _acl_definitions(db, zone.group_id)
    seen: set[str] = set()
    names: set[str] = set()
    while todo:
        acl = todo.pop()
        if acl in seen:
            continue
        seen.add(acl)
        for value, _ in acls.get(acl, []):
            if key := key_reference(value):
                names.add(normalize_tsig_name(key))
            elif nested := is_name_reference(value):
                todo.add(nested)
    return names


def _granted_keys(
    elements: list[tuple[str, bool]],
    acls: dict[str, list[tuple[str, bool]]],
    seen: frozenset[str] = frozenset(),
) -> tuple[set[str], set[str]]:
    """Normalised names of the TSIG keys an address-match list lets in, with
    ``*`` for ``any``, and beside ``*`` the keys it refuses all the same: those
    denied ahead of every ``any`` of the list.

    First match wins, so a negated element takes its keys out of what follows.
    A negation inside a nested ACL only means "no match" there, as in BIND.
    """
    granted: set[str] = set()
    denied: set[str] = set()
    refused: set[str] | None = None  # None until an ``any`` is reached
    for raw, negate in elements:
        value = (raw or "").strip()
        negated = negate or value.startswith("!")
        value = value.lstrip("!").strip()
        inner: set[str] = set()
        if key := key_reference(value):
            keys = {normalize_tsig_name(key)}
        elif value.lower() == "any":
            keys = {"*"}
        elif (name := is_name_reference(value)) and name not in seen:
            keys, inner = _granted_keys(acls.get(name, []), acls, seen | {name})
        else:
            continue
        if negated:
            denied |= keys
            continue
        if "*" in keys:
            excluded = (denied | inner) - granted - {"*"}
            refused = excluded if refused is None else refused & excluded
        granted |= keys - denied
    return granted, (refused or set()) - granted


def _lets_in(key: str, granted: set[str], refused: set[str]) -> bool:
    return key in granted or ("*" in granted and key not in refused)


async def _acl_list_keys_lost(
    db: AsyncSession, zone: DNSZone, target_group_id: uuid.UUID
) -> set[str]:
    """Keys one of the zone's lists lets in through a named ACL here, and no
    longer does with the target's ACL of that name (#7604).

    A name the target lacks altogether is ``acl_names_lost``, a refusal.
    """
    if not _acl_references(zone):
        return set()
    mine = await _acl_definitions(db, zone.group_id)
    theirs = await _acl_definitions(db, target_group_id)
    lost: set[str] = set()
    for values in (zone.allow_query, zone.allow_transfer, zone.also_notify):
        elements = [(str(v), False) for v in values or []]
        names = {n for v, _ in elements if (n := is_name_reference(v))}
        if not names <= theirs.keys():
            continue
        here = _granted_keys(elements, mine)
        there = _granted_keys(elements, theirs)
        # Named here, or let in by ``any`` here and refused by name there.
        lost |= {
            key
            for key in (here[0] | there[1]) - {"*"}
            if _lets_in(key, *here) and not _lets_in(key, *there)
        }
    return lost


async def _source_key_rows(db: AsyncSession, group_id: uuid.UUID) -> dict[str, DNSTSIGKey]:
    rows = (
        await db.execute(
            select(DNSTSIGKey).where(DNSTSIGKey.group_id == group_id).order_by(DNSTSIGKey.name)
        )
    ).scalars()
    out: dict[str, DNSTSIGKey] = {}
    for row in rows:
        out.setdefault(normalize_tsig_name(row.name), row)
    return out


async def _compare_keys(
    db: AsyncSession,
    plan: ZoneMovePlan,
    zone: DNSZone,
    target_group: DNSServerGroup,
    copy_tsig_keys: bool,
) -> None:
    """Fill ``keys_differ`` / ``keys_copyable`` / ``keys_to_copy`` (#7392).

    A key of the same name is the same key only with the same secret and
    algorithm. Only an operator key that decrypts can be copied; the group's
    generated key (``spatium-``) belongs to its group.

    A key cited only by a named ACL is compared but never offered for a copy:
    the target's ACL of that name decides which keys it takes.
    """
    used = await _zone_key_names(db, zone)
    by_acl = await _acl_key_names(db, zone) - used
    # An ACL that says ``any`` names no key here and still lets one in.
    acl_lost = await _acl_list_keys_lost(db, zone, target_group.id)
    if not used and not by_acl and not acl_lost:
        return
    source = await group_key_material(db, zone.group_id)
    target = await group_key_material(db, target_group.id)
    # Only a key that is rendered today: defined here, with a secret that opens.
    plan.acl_list_keys_lost = sorted(
        name for name in acl_lost if name in source and source[name][1] is not None
    )
    rows = await _source_key_rows(db, zone.group_id)
    for name in sorted(used | by_acl):
        mine = source.get(name)
        # A source secret that does not decrypt is not rendered today either,
        # so the move takes nothing from its clients.
        if mine is None or mine[1] is None:
            continue
        if name in target:
            if not same_key_material(mine, target[name]):
                plan.keys_differ.append(name)
        elif name in rows and name in used:
            plan.keys_copyable.append(name)
    if copy_tsig_keys:
        plan.keys_to_copy = list(plan.keys_copyable)


async def assemble_move_plan(
    db: AsyncSession,
    zone: DNSZone,
    target_group: DNSServerGroup,
    *,
    copy_tsig_keys: bool = False,
) -> ZoneMovePlan:
    """Work out exactly what moving ``zone`` into ``target_group`` does.

    Pure read — nothing here mutates. Called for the preview AND again
    inside the commit's lock so the applied plan is never a stale one.
    """
    source_group = await db.get(DNSServerGroup, zone.group_id)
    plan = ZoneMovePlan(
        zone_id=zone.id,
        zone_name=zone.name,
        source_group_id=zone.group_id,
        source_group_name=source_group.name if source_group else "(deleted)",
        target_group_id=target_group.id,
        target_group_name=target_group.name,
    )

    plan.source_has_views = await _group_has_views(db, zone.group_id)
    plan.target_has_views = await _group_has_views(db, target_group.id)
    plan.source_drivers = await _drivers_of(db, zone.group_id)
    plan.target_drivers = await _drivers_of(db, target_group.id)

    # ── Views, by NAME ────────────────────────────────────────────────
    # Name is the only stable identity across groups: ids are per-group
    # rows and a "internal" view in each group is the operator's own
    # statement that the two mean the same thing.
    target_views = {
        v.name: v.id
        for v in (await db.execute(select(DNSView).where(DNSView.group_id == target_group.id)))
        .scalars()
        .all()
    }
    source_views = {
        v.id: v.name
        for v in (await db.execute(select(DNSView).where(DNSView.group_id == zone.group_id)))
        .scalars()
        .all()
    }

    def _resolve(view_id: uuid.UUID | None) -> tuple[str, uuid.UUID | None, str | None]:
        """(action, new_view_id, old_view_name) for one view reference."""
        if view_id is None:
            return ("kept_none", None, None)
        old_name = source_views.get(view_id)
        if old_name is not None and old_name in target_views:
            return ("remapped", target_views[old_name], old_name)
        if plan.target_has_views:
            return ("cleared_widening", None, old_name)
        return ("cleared_inert", None, old_name)

    plan.zone_view_action, plan.zone_view_to_id, plan.zone_view_from = _resolve(zone.view_id)

    # ``records_total`` is what the operator is moving, so it counts LIVE
    # rows only. The view scan below deliberately does not — see there.
    plan.records_total = (
        await db.execute(
            select(func.count()).select_from(DNSRecord).where(DNSRecord.zone_id == zone.id)
        )
    ).scalar_one()
    plan.records_trashed = (
        await db.execute(
            select(func.count())
            .select_from(DNSRecord)
            .where(DNSRecord.zone_id == zone.id, DNSRecord.deleted_at.isnot(None))
            .execution_options(include_deleted=True)
        )
    ).scalar_one()

    # Only view-scoped rows need looking at, and only their ``view_id`` —
    # so this selects two columns rather than hydrating every DNSRecord in
    # the zone, which the modal would otherwise do on every dropdown change.
    #
    # ``include_deleted=True`` is load-bearing: DNSRecord is soft-deleted,
    # so the default filter would leave a deleted row pointing at a
    # SOURCE-group view. Restoring it later resurrects a dangling reference
    # into a group the zone has left — and under split-horizon that row
    # then renders into no operator view at all rather than into one.
    scoped = (
        await db.execute(
            select(DNSRecord.id, DNSRecord.view_id, DNSRecord.deleted_at, DNSRecord.import_source)
            .where(DNSRecord.zone_id == zone.id, DNSRecord.view_id.isnot(None))
            .execution_options(include_deleted=True)
        )
    ).all()
    # Where the zone's LIVE scoped records would place it in the target (#2275).
    # A learned record follows the zone and does not place it (``places_zone``).
    live_record_view_ids: set[uuid.UUID] = set()
    for _rid, view_id, deleted_at, import_source in scoped:
        action, new_id, old_name = _resolve(view_id)
        if deleted_at is None and new_id is not None and import_source != EXTERNAL_IMPORT_SOURCE:
            live_record_view_ids.add(new_id)
        if deleted_at is not None:
            # In the Trash: it answers nowhere now, so it stays out of the
            # live figures — but the commit rewrites its view, and a cleared
            # one comes back SHARED on restore. Counted apart; still acked.
            if action == "cleared_widening":
                plan.records_trashed_widened += 1
            continue
        if action == "remapped":
            plan.records_remapped += 1
        elif action == "cleared_widening":
            plan.records_widened += 1
            key = old_name or "(unknown view)"
            plan.records_widened_by_view[key] = plan.records_widened_by_view.get(key, 0) + 1
        elif action == "cleared_inert":
            plan.records_cleared_inert += 1

    # ── Name collision, against the RESOLVED view ─────────────────────
    # The constraint is ``(group_id, view_id, name)``, not
    # ``(group_id, name)`` — so whether this collides depends on where the
    # view resolves to. A zone whose view is cleared lands at
    # ``(target, NULL, name)``, which can collide with an unviewed zone a
    # (group_id, name) check would have missed.
    effective_view_id = plan.zone_view_to_id
    clash = await db.execute(
        select(DNSZone.id).where(
            DNSZone.group_id == target_group.id,
            DNSZone.name == zone.name,
            (
                DNSZone.view_id.is_(None)
                if effective_view_id is None
                else DNSZone.view_id == effective_view_id
            ),
            DNSZone.id != zone.id,
        )
    )
    plan.name_collision = clash.first() is not None
    # #2275 — the constraint is not the whole story: a zone with no view is
    # rendered into EVERY view of the target (and a zone's scoped records place
    # it in their views too), so it can land beside a same-name zone pinned to
    # one of them. BIND refuses a view declaring a zone twice, and the agent
    # then declines the whole target group's config.
    if zone.group_id != target_group.id:
        render = await zone_render_collisions(
            db,
            target_group.id,
            names=[zone.name],
            extra_zones=[
                ExtraZone(
                    id=zone.id,
                    name=zone.name,
                    view_id=effective_view_id,
                    record_view_ids=live_record_view_ids,
                )
            ],
        )
        plan.name_collision_views = sorted({c.view for c in render if str(zone.id) in c.zone_ids})
        plan.name_collision = plan.name_collision or bool(plan.name_collision_views)

    # ── Dynamic-update grants ─────────────────────────────────────────
    await _compare_keys(db, plan, zone, target_group, copy_tsig_keys)
    copied = set(plan.keys_to_copy)

    acl_rows = (
        (
            await db.execute(
                select(DNSZoneUpdateAcl).where(
                    DNSZoneUpdateAcl.zone_id == zone.id,
                    DNSZoneUpdateAcl.tsig_key_id.isnot(None),
                )
            )
        )
        .scalars()
        .all()
    )
    if acl_rows:
        source_keys = {
            k.id: k.name
            for k in (
                await db.execute(select(DNSTSIGKey).where(DNSTSIGKey.group_id == zone.group_id))
            )
            .scalars()
            .all()
        }
        target_keys = {
            normalize_tsig_name(k.name)
            for k in (
                await db.execute(select(DNSTSIGKey).where(DNSTSIGKey.group_id == target_group.id))
            )
            .scalars()
            .all()
        }
        for row in acl_rows:
            name = source_keys.get(row.tsig_key_id) if row.tsig_key_id else None
            if name is not None and normalize_tsig_name(name) in target_keys | copied:
                plan.acl_rows_remapped += 1
            else:
                plan.acl_keys_lost.append(name or "(unknown key)")

    # ── Everything else ───────────────────────────────────────────────
    source_acls = {
        a.name
        for a in (await db.execute(select(DNSAcl).where(DNSAcl.group_id == zone.group_id)))
        .scalars()
        .all()
    }
    target_acls = {
        a.name
        for a in (await db.execute(select(DNSAcl).where(DNSAcl.group_id == target_group.id)))
        .scalars()
        .all()
    }

    _scan_key_references(
        plan,
        zone,
        await group_key_names(db, zone.group_id),
        await group_key_names(db, target_group.id) | copied,
    )

    # #1858 — the keys the zone uses, as they resolve in the target.
    used_key_names = {
        name
        for values in (getattr(zone, f) for f in ZONE_CITING_FIELDS)
        for element in values or []
        if (name := key_reference(str(element)))
    }
    if acl_rows:
        granted = (
            await db.execute(
                select(DNSTSIGKey.name).where(
                    DNSTSIGKey.id.in_([r.tsig_key_id for r in acl_rows if r.tsig_key_id])
                )
            )
        ).scalars()
        used_key_names |= set(granted)
    used_key_names |= set(zone_master_key_names(zone.master_options))
    if used_key_names and plan.target_drivers:
        target_algos = (
            await db.execute(
                select(DNSTSIGKey.name, DNSTSIGKey.algorithm).where(
                    DNSTSIGKey.group_id == target_group.id,
                    DNSTSIGKey.name.in_(used_key_names),
                )
            )
        ).all()
        source_rows = await _source_key_rows(db, zone.group_id) if copied else {}
        incoming = [(source_rows[n].name, source_rows[n].algorithm) for n in copied]
        for kname, kalgo in sorted([(r.name, r.algorithm) for r in target_algos] + incoming):
            msg = key_refusal(kalgo, plan.target_drivers, key=kname)
            if msg:
                plan.tsig_algorithm_refusal = (
                    f"Group {target_group.name!r}: {msg} The zone uses that key."
                )
                break

    plan.pools_repointed = await _count(db, DNSPool, DNSPool.zone_id == zone.id)
    plan.zone_state_rows = await _count(
        db, DNSServerZoneState, DNSServerZoneState.zone_id == zone.id
    )
    plan.pending_ops = await _count_pending_ops(db, zone)
    plan.scheduled_changes = await _count(
        db,
        DNSScheduledChange,
        DNSScheduledChange.zone_id == zone.id,
        DNSScheduledChange.state == "pending",
    )
    plan.dnssec_key_count = await _count(db, DNSKey, DNSKey.zone_id == zone.id)
    plan.dnssec_signed = bool(zone.dnssec_enabled) or plan.dnssec_key_count > 0
    plan.acme_accounts = await _count(db, ACMEAccount, ACMEAccount.zone_id == zone.id)

    # ── DNSSEC support in the target (a refusal, not a warning) ───────
    if plan.dnssec_signed:
        allowed = DNSSEC_SIGN_DRIVERS
        plan.dnssec_unsupported_drivers = sorted(set(plan.target_drivers) - allowed)
        plan.dnssec_target_signers = await signing_server_count(db, target_group.id)

    # ── Named ACLs cited by the zone's own address-match lists ────────
    _scan_acl_references(plan, zone, source_acls, target_acls)

    # ── Experimental technitium_api target (#1784, a refusal) ─────────
    if technitium_api_scope.DRIVER in plan.target_drivers:
        try:
            technitium_api_scope.refuse_non_primary(zone.zone_type)
            technitium_api_scope.refuse_unapplied_zone_changes(
                {f: getattr(zone, f) for f in technitium_api_scope.ZONE_UNAPPLIED_DEFAULTS},
                None,
            )
            if plan.pools_repointed:
                raise technitium_api_scope.refusal(
                    "DNS pools are not supported; this zone has pools."
                )
        except HTTPException as exc:
            plan.technitium_api_refusal = str(exc.detail)

    # ── Agent-managed Technitium target (#2263, a refusal) ────────────
    # The agent applies a primary / secondary / stub zone's own allow_query,
    # and a primary's allow_transfer, through the address-match translation;
    # an inexpressible list is left unapplied, which on a zone the move makes
    # Technitium create means open. Same checks as zone create / update.
    if "technitium" in plan.target_drivers:
        defs = await _acl_definitions(db, target_group.id)
        problem = None
        if zone.zone_type in ("primary", "secondary", "stub") and zone.allow_query:
            problem = allow_query_problem(list(zone.allow_query), defs)
        if problem is None and zone.zone_type == "primary" and zone.allow_transfer:
            problem = allow_transfer_problem(list(zone.allow_transfer), defs)
        if problem:
            plan.technitium_acl_refusal = (
                f"Group {target_group.name!r} has a Technitium server, which cannot apply "
                f"this zone's {problem}. Change the zone's list first, or pick another group."
            )

    # ── The forward zone's own upstream transport (#2121, a refusal) ──
    if zone.zone_type == "forward":
        msg = zone_forward_transport_refusal(
            zone_name=zone.name,
            transport=zone.forward_transport,
            hostname=zone.forward_tls_hostname,
            forwarders=list(zone.forwarders or []),
            drivers=plan.target_drivers,
        )
        if msg:
            plan.forward_transport_refusal = f"Group {target_group.name!r}: {msg}"

    # ── A classless name the target's driver cannot serve (#4435, a refusal) ──
    plan.classless_refusal = classless_zone_refusal(plan.target_drivers, zone.name)
    if plan.classless_refusal:
        plan.classless_refusal = f"Group {target_group.name!r}: {plan.classless_refusal}"

    # ── A forward / stub zone a PowerDNS target cannot serve (#4570) ──
    plan.powerdns_refusal = served_zone_type_refusal(plan.target_drivers, zone.zone_type)
    if plan.powerdns_refusal:
        plan.powerdns_refusal = f"Group {target_group.name!r}: {plan.powerdns_refusal}"

    # ── A custom DNSSEC policy a PowerDNS target would ignore (#4623, a refusal) ──
    msg = await dnssec_policy_support.move_refusal(
        db, zone, plan.source_drivers, plan.target_drivers
    )
    if msg:
        plan.dnssec_policy_refusal = f"Group {target_group.name!r}: {msg}"

    # ── A view kept in a target that cannot serve views (#4565, a refusal) ──
    if plan.zone_view_action == "remapped" or plan.records_remapped:
        unservable = views_refusal(plan.target_drivers)
        if unservable:
            plan.views_refusal = (
                f"Group {target_group.name!r} has a view of the same name, so the "
                f"zone would stay scoped to it there. {unservable}"
            )

    # ── A name past the limit once views merge (#3582, a refusal) ──
    # Records whose view the move clears become shared and count in every view,
    # and a group with no BIND9 server never applied the limit.
    merges = bool(plan.records_widened or plan.records_cleared_inert)
    applies = not plan.target_drivers or "bind9" in plan.target_drivers
    unlimited_before = bool(plan.source_drivers) and "bind9" not in plan.source_drivers
    if applies and (merges or unlimited_before) and not plan.views_refusal:
        limit = effective_max_records_per_type(zone)
        over = await rrsets_over_limit(
            db, zone.id, limit, view_map={v: _resolve(v)[1] for v in source_views}
        )
        if over:
            name, rtype, count = over[0]
            plan.views_refusal = (
                f"In group {target_group.name!r}, {name!r} would hold {count} {rtype} "
                f"records ({len(over)} such name(s)), and BIND refuses to load a zone with "
                f"more than {limit} of one type at one name. Raise max_records_per_type on "
                "the zone, or remove records first."
            )

    # ── Records the target's driver cannot serve (#5827, a refusal) ──
    msg = record_type_refusal(plan.target_drivers, await zone_record_types(db, zone.id))
    if msg:
        plan.record_type_refusal = f"Group {target_group.name!r}: {msg}"

    # ── Names a BIND9 target would refuse the whole zone over (#7387) ──
    msg = await bind_names_refusal(db, plan.target_drivers, DNSZone.id == zone.id)
    if msg:
        msg = f"Group {target_group.name!r}: {msg}"
        plan.record_type_refusal = " ".join(p for p in (plan.record_type_refusal, msg) if p)

    # ── Subnets bound to the zone (#5427, a refusal) ──
    bound = await _bound_subnets(db, zone)
    if bound:
        plan.bound_subnets = bound[:20]
        shown = ", ".join(plan.bound_subnets) + (" …" if len(bound) > 20 else "")
        plan.bound_subnets_refusal = (
            f"{len(bound)} IPAM subnet(s) are bound to this zone ({shown}). Their reverse "
            f"zones and PTRs live in group '{plan.source_group_name}' and would be left "
            f"behind, and the next address would make a second reverse zone in "
            f"'{target_group.name}'. Re-bind those subnets to another zone first, "
            f"move their reverse zones with Move as well, and only then bind them to "
            f"this zone again: binding a subnet to a zone of another group does not "
            f"take its PTRs along."
        )
    else:
        # A reverse zone moved alone leaves its subnet's forward zone behind (#5692).
        stranded = await _reverse_zone_subnets_left_behind(db, zone, target_group.id)
        if stranded:
            shown = ", ".join(stranded[:20]) + (" …" if len(stranded) > 20 else "")
            plan.warnings.append(
                f"This is the reverse zone of IPAM subnet(s) {shown}, whose forward zone "
                f"is not in group '{target_group.name}'. Their PTRs would be served from "
                f"'{target_group.name}' only once the subnets are bound to a zone there; "
                f"until then the next address makes a second reverse zone in "
                f"'{plan.source_group_name}'."
            )

    _fill_warnings(plan)
    shared = await shared_provider_sources(db, zone.group_id, target_group.id)
    # The commit also keeps the source copy for a third group's (or a sibling
    # view's) zone of the same name (#3812); say so here instead of promising
    # a delete (#3896).
    others = await shared_zone_copy_servers(db, zone, group_id=zone.group_id)
    notes = list(shared.notes)
    if others.keep_ids:
        by_id = {s_.id: s_.name for s_ in await _agentless_servers(db, zone.group_id)}
        for sid in others.keep_ids:
            name = by_id.get(sid)
            notes = [n for n in notes if not n.startswith(f"Source copy on '{name}' is deleted")]
    plan.warnings.extend(notes)
    plan.warnings.extend(n for n in others.notes if n not in plan.warnings)

    # ── A zone type a Windows target cannot create (#6170, a refusal) ──
    # Only with WinRM credentials, as at commit: without them nothing is created.
    from app.drivers.dns.windows import zone_type_refusal  # noqa: PLC0415

    cannot = zone_type_refusal(zone.zone_type)
    if cannot and any(
        t.driver == "windows_dns" for t in await _agentless_servers(db, target_group.id)
    ):
        cannot = f"Group {target_group.name!r}: {cannot}"
        plan.record_type_refusal = " ".join(p for p in (plan.record_type_refusal, cannot) if p)

    # ── Records on a Windows source that the move would destroy (#6171) ──
    lost = await _unread_source_refusal(db, zone, shared.keep_ids | others.keep_ids)
    if lost:
        plan.record_type_refusal = " ".join(p for p in (plan.record_type_refusal, lost) if p)
    return plan


async def _acl_definitions(
    db: AsyncSession, group_id: uuid.UUID
) -> dict[str, list[tuple[str, bool]]]:
    """The group's named ACLs as ``name -> [(value, negate)]``, for the
    Technitium address-match translation (#1765, #2263)."""
    rows = (
        (
            await db.execute(
                select(DNSAcl)
                .where(DNSAcl.group_id == group_id)
                .options(selectinload(DNSAcl.entries))
            )
        )
        .scalars()
        .all()
    )
    return {
        a.name: [(e.value, bool(e.negate)) for e in sorted(a.entries, key=lambda x: x.order)]
        for a in rows
    }


async def _count(db: AsyncSession, model: type, *criteria: Any) -> int:
    """``SELECT count(*)`` rather than hydrating rows to call ``len()`` on.

    The preview runs on every change of the destination dropdown, so the
    difference between counting in Postgres and materialising every record,
    pool and key in the zone is the difference between a snappy modal and
    one that stalls on a large zone.
    """
    return int(
        (await db.execute(select(func.count()).select_from(model).where(*criteria))).scalar_one()
    )


def _acl_references(zone: DNSZone) -> set[str]:
    """Named ACLs the zone's own address-match lists refer to.

    ``allow_query`` / ``allow_transfer`` / ``also_notify`` /
    ``allow_update_forwarding`` are interpolated
    into the rendered zone statement, and a bare identifier in one of them
    is a reference to an ``acl "<name>" { … };`` block — which is defined
    PER GROUP (#899). ``is_name_reference`` is the same helper the bundle
    builder and the ACL ordering pass use, so the three cannot disagree
    about what counts as a reference.
    """
    names: set[str] = set()
    for values in (getattr(zone, f) for f in ZONE_CITING_FIELDS):
        for element in values or []:
            name = is_name_reference(str(element))
            if name:
                names.add(name)
    return names


def _scan_acl_references(
    plan: ZoneMovePlan, zone: DNSZone, source_acls: set[str], target_acls: set[str]
) -> None:
    for name in sorted(_acl_references(zone)):
        # Only a name the SOURCE group actually defines is something the
        # move can break. An unknown name is already broken (or is a
        # built-in this helper does not classify) and is not ours to
        # report as a consequence of moving.
        if name not in source_acls:
            continue
        if name in target_acls:
            plan.acl_names_remapped.append(name)
        else:
            plan.acl_names_lost.append(name)


def _scan_key_references(
    plan: ZoneMovePlan, zone: DNSZone, source_keys: frozenset[str], target_keys: frozenset[str]
) -> None:
    cited = {
        name
        for values in (getattr(zone, f) for f in ZONE_CITING_FIELDS)
        for element in values or []
        if (name := key_reference(str(element)))
    }
    # A secondary / stub zone's per-primary TSIG key (#5685); BIND compares
    # key names case-insensitively, so a stored ``Foo.`` is the key ``foo``.
    cited |= set(zone_master_key_names(zone.master_options))
    # As with ACL names, only a key the SOURCE defines is something the
    # move breaks; an undefined one is already broken.
    source = {normalize_tsig_name(n) for n in source_keys}
    target = {normalize_tsig_name(n) for n in target_keys}
    plan.key_names_lost = sorted(
        n
        for n in cited
        if normalize_tsig_name(n) in source and normalize_tsig_name(n) not in target
    )


async def _bound_subnets(db: AsyncSession, zone: DNSZone) -> list[str]:
    """Networks of the live subnets whose stored or effective forward zone is
    ``zone`` (#5427). Cheap prefilter: with no subnet, block or space naming the
    zone, nothing can inherit it."""
    zid = str(zone.id)
    named = (
        await db.execute(
            text(
                "SELECT (SELECT count(*) FROM ip_block WHERE dns_zone_id = :z) "
                "+ (SELECT count(*) FROM ip_space WHERE dns_zone_id = :z)"
            ),
            {"z": zid},
        )
    ).scalar_one()
    stmt = select(Subnet).order_by(Subnet.network)
    if not named:
        stmt = stmt.where(Subnet.dns_zone_id == zid)
    out: list[str] = []
    for subnet in (await db.execute(stmt)).scalars().all():
        _, forward = await bound_dns_groups(db, subnet)
        stored = stored_zone_uuid(subnet.dns_zone_id)
        if (forward is not None and forward.id == zone.id) or stored == zone.id:
            out.append(str(subnet.network))
    return out


async def _reverse_zone_subnets_left_behind(
    db: AsyncSession, zone: DNSZone, target_group_id: uuid.UUID
) -> list[str]:
    """Networks of the live subnets that ``zone`` is a reverse zone of and whose
    DNS groups do not include ``target_group_id`` (#5692)."""
    if not zone.name.lower().rstrip(".").endswith((".in-addr.arpa", ".ip6.arpa")):
        return []
    out: list[str] = []
    for subnet in (await db.execute(select(Subnet).order_by(Subnet.network))).scalars().all():
        if zone.name.rstrip(".").lower() + "." not in {
            n.lower() if n.endswith(".") else n.lower() + "."
            for n in compute_reverse_zone_names(str(subnet.network))
        }:
            continue
        groups, _ = await bound_dns_groups(db, subnet)
        if target_group_id not in groups:
            out.append(str(subnet.network))
    return out


async def _count_pending_ops(db: AsyncSession, zone: DNSZone) -> int:
    """Live record ops queued for this zone against the OLD group's servers.

    Scoped to the source group's servers and to this zone's own ops; another
    view's same-named zone keeps its own (#7274, see
    ``record_ops.queued_zone_ops_where``).
    """
    return await count_queued_zone_ops(db, zone, zone.group_id)


def _fill_warnings(plan: ZoneMovePlan) -> None:
    """Turn the measured plan into operator-readable warnings and the set
    of acknowledgements the commit will demand."""
    if plan.zone_view_action == "cleared_widening":
        plan.warnings.append(
            f"The zone is pinned to view '{plan.zone_view_from}', which does not exist in "
            f"'{plan.target_group_name}'. It will be UNPINNED — and an unpinned zone renders "
            f"into EVERY view in the target group, not none. Create a view named "
            f"'{plan.zone_view_from}' in the target first to keep the current scoping."
        )
    if plan.records_widened:
        detail = ", ".join(
            f"{n} from '{v}'" for v, n in sorted(plan.records_widened_by_view.items())
        )
        plan.warnings.append(
            f"{plan.records_widened} record(s) are scoped to views the target group does not "
            f"have ({detail}). They will become unscoped, which means they start answering in "
            f"EVERY view in the target rather than in one."
        )
    if plan.records_trashed_widened:
        plan.warnings.append(
            f"{plan.records_trashed_widened} records in the Trash would also lose their view "
            f"and come back shared (answering in EVERY view) if restored."
        )
    if (
        plan.zone_view_action == "cleared_widening"
        or plan.records_widened
        or plan.records_trashed_widened
    ):
        plan.required_acknowledgements.append(ACK_VIEW_WIDENING)

    if plan.zone_view_action == "cleared_inert":
        plan.warnings.append(
            f"The zone's view pin ('{plan.zone_view_from}') will be dropped. The target group "
            f"does not render views, so this changes nothing today — but the pin is not "
            f"recoverable by moving the zone back."
        )
    if plan.records_cleared_inert:
        plan.warnings.append(
            f"{plan.records_cleared_inert} record view-scoping(s) will be dropped. The target "
            f"group does not render views, so this changes nothing today."
        )

    if plan.dnssec_signed:
        plan.warnings.append(
            "This zone is DNSSEC-signed. The private keys live on the CURRENT group's servers "
            "and do not move — the target group signs from scratch with new keys, so this is a "
            "key rollover. The DS record at the registrar/parent will be wrong until you "
            "publish the new one, and the zone will fail validation in the interval."
        )
        plan.required_acknowledgements.append(ACK_DNSSEC_ROLLOVER)
        if plan.dnssec_target_signers > 1:
            plan.warnings.append(
                f"The target group has {plan.dnssec_target_signers} DNS servers, each of which "
                f"would sign this zone with its own keys. The move is refused until the zone "
                f"is unsigned or the target has a single DNS server (#1762). {UNSIGN_ORDER}"
            )

    if plan.acl_keys_lost:
        plan.warnings.append(
            f"{len(plan.acl_keys_lost)} dynamic-update grant(s) reference TSIG keys that do not "
            f"exist in the target group ({', '.join(sorted(set(plan.acl_keys_lost)))}). Those "
            f"grants will be DELETED — the clients using them lose the ability to update this "
            f"zone. To keep them, copy the keys with this move, or create keys in the target "
            f"first with the same name, algorithm and secret."
        )
        plan.required_acknowledgements.append(ACK_LOST_UPDATE_GRANTS)

    if plan.acl_list_keys_lost:
        plan.warnings.append(
            f"TSIG key(s) {', '.join(plan.acl_list_keys_lost)} are let in by an ACL of the "
            f"zone's lists here and not by the target group's ACL of the same name. After the "
            f"move whatever holds such a key is refused by the target's servers. To keep them "
            f"working, add them to that ACL in the target first (a key the target does not "
            f"have is created there with the same name, algorithm and secret)."
        )
        if ACK_LOST_UPDATE_GRANTS not in plan.required_acknowledgements:
            plan.required_acknowledgements.append(ACK_LOST_UPDATE_GRANTS)

    if plan.acl_names_lost:
        plan.warnings.append(
            f"The zone's address-match lists name ACL(s) that do not exist in the target group "
            f"({', '.join(plan.acl_names_lost)}). A named ACL is defined per group, so the "
            f"target's named.conf would carry an undefined symbol — BIND rejects the file "
            f"whole, which stops the WHOLE target group converging, not just this zone. "
            f"Create ACLs with the same names in the target first."
        )

    if plan.key_names_lost:
        plan.warnings.append(
            f"The zone's address-match lists or per-primary options name TSIG key(s) that do "
            f"not exist in the target group ({', '.join(plan.key_names_lost)}). A key is defined per group, so the "
            f"target's named.conf would carry an undefined symbol — BIND rejects the file "
            f"whole, which stops the WHOLE target group converging, not just this zone. "
            f"Copy the keys with this move, or create keys in the target first with the same "
            f"name, algorithm and secret (the group's generated key cannot be copied)."
        )

    if plan.keys_differ:
        plan.warnings.append(
            f"TSIG key(s) {', '.join(plan.keys_differ)} exist in the target group with another "
            f"secret or algorithm than here. After the move the target's servers accept only the "
            f"target's key: update clients, secondaries and primaries that hold the current one "
            f"are refused (BADSIG). The move never overwrites a key of the target group. To keep "
            f"them working, give them the target's secret."
        )
        plan.required_acknowledgements.append(ACK_TSIG_KEY_DIFFERS)

    if plan.keys_to_copy:
        plan.warnings.append(
            f"TSIG key(s) {', '.join(plan.keys_to_copy)} are copied into the target group with "
            f"their secret and algorithm. The source group keeps its own."
        )

    if plan.acme_accounts:
        plan.warnings.append(
            f"{plan.acme_accounts} ACME DNS-01 delegation account(s) use this zone. Their TXT "
            f"records will be written by the target group's servers, but the NS delegation at "
            f"your registrar still points at the current group's — certificate issuance will "
            f"fail until you repoint it."
        )

    if plan.target_drivers and plan.source_drivers and plan.target_drivers != plan.source_drivers:
        plan.warnings.append(
            f"Driver change: this zone is served by {plan.source_drivers} today and would be "
            f"served by {plan.target_drivers}. Driver-specific features (ALIAS records, "
            f"DNSSEC signing, per-driver record types) may not survive."
        )
    if not plan.target_drivers:
        plan.warnings.append(
            f"'{plan.target_group_name}' has no servers, so the zone will not be served by "
            f"anything until one is added."
        )

    if plan.scheduled_changes:
        plan.warnings.append(
            f"{plan.scheduled_changes} scheduled record change(s) for this zone carry over to "
            f"the new group and still run at their time."
        )

    if plan.pending_ops:
        plan.warnings.append(
            f"{plan.pending_ops} queued record update(s) for this zone target the current "
            f"group's servers and are dropped by the move; agentless target servers are given "
            f"the zone's records as they stand now, which already include every queued add or "
            f"update, and a queued delete is applied to a target server that already held the "
            f"zone (a provider shared with the source group)."
        )


async def preview_move(
    db: AsyncSession,
    zone: DNSZone,
    target_group: DNSServerGroup,
    *,
    copy_tsig_keys: bool = False,
) -> ZoneMovePlan:
    if zone.group_id == target_group.id:
        raise ZoneMoveError(
            f"Zone '{zone.name}' is already in group '{target_group.name}'.",
            status_code=422,
        )
    return await assemble_move_plan(db, zone, target_group, copy_tsig_keys=copy_tsig_keys)


async def commit_move(
    db: AsyncSession,
    zone: DNSZone,
    target_group: DNSServerGroup,
    *,
    confirmation_zone_name: str,
    acknowledgements: set[str],
    copy_tsig_keys: bool = False,
) -> ZoneMovePlan:
    """Apply the move. The caller commits.

    Re-assembles the plan inside an advisory xact-lock so a view or key
    created between preview and commit is reflected, and re-checks every
    refusal against that fresh reading rather than the operator's stale
    one.
    """
    if zone.group_id == target_group.id:
        raise ZoneMoveError(
            f"Zone '{zone.name}' is already in group '{target_group.name}'.",
            status_code=422,
        )
    if confirmation_zone_name.strip().rstrip(".") != zone.name.rstrip("."):
        raise ZoneMoveError(
            f"Confirmation '{confirmation_zone_name}' does not match the zone name "
            f"'{zone.name}'.",
            status_code=422,
        )
    if not await _try_advisory_lock(db, zone.id):
        raise ZoneMoveError(
            "Another move is in progress for this zone. Try again shortly.",
            status_code=423,
        )

    if zone.dnssec_enabled:
        # #1762 — serialise with a concurrent server add to the target.
        await lock_group(db, target_group.id)
    plan = await assemble_move_plan(db, zone, target_group, copy_tsig_keys=copy_tsig_keys)

    # Hard refusals that no acknowledgement can waive, because none of them
    # produces a state the operator could inspect and fix afterwards.
    if plan.dnssec_unsupported_drivers:
        raise ZoneMoveError(
            f"This zone is DNSSEC-signed and '{target_group.name}' runs "
            f"{plan.dnssec_unsupported_drivers}, which cannot sign. The zone would keep "
            f"reporting as signed while being served unsigned. Unsign it first, or pick a "
            f"group running one of {sorted(DNSSEC_SIGN_DRIVERS)}. {UNSIGN_ORDER}",
            status_code=422,
        )
    if plan.tsig_algorithm_refusal:
        raise ZoneMoveError(plan.tsig_algorithm_refusal, status_code=422)
    if plan.forward_transport_refusal:
        raise ZoneMoveError(plan.forward_transport_refusal, status_code=422)
    if plan.classless_refusal:
        raise ZoneMoveError(plan.classless_refusal, status_code=422)
    if plan.powerdns_refusal:
        raise ZoneMoveError(plan.powerdns_refusal, status_code=422)
    if plan.dnssec_policy_refusal:
        raise ZoneMoveError(plan.dnssec_policy_refusal, status_code=422)
    if plan.views_refusal:
        raise ZoneMoveError(plan.views_refusal, status_code=422)
    if plan.technitium_acl_refusal:
        raise ZoneMoveError(plan.technitium_acl_refusal, status_code=422)
    if plan.technitium_api_refusal:
        # #1784 — refused, not warned: the zone would read as configured on
        # a server that ignores the config. Derived in the plan so the
        # preview shows the same refusal.
        raise ZoneMoveError(plan.technitium_api_refusal, status_code=422)
    if plan.record_type_refusal:
        raise ZoneMoveError(plan.record_type_refusal, status_code=422)
    if plan.bound_subnets_refusal:
        raise ZoneMoveError(plan.bound_subnets_refusal, status_code=422)
    if plan.dnssec_signed and plan.dnssec_target_signers > 1:
        raise ZoneMoveError(
            f"This zone is DNSSEC-signed and '{target_group.name}' has "
            f"{plan.dnssec_target_signers} DNS servers; each would sign it with its own "
            f"keys, so resolvers would see DNSKEYs the published DS does not match "
            f"(#1762). Unsign it first, or pick a group with a single DNS server. "
            f"{UNSIGN_ORDER}",
            status_code=422,
        )
    if plan.acl_names_lost:
        raise ZoneMoveError(
            f"The zone names ACL(s) the target group does not define "
            f"({', '.join(plan.acl_names_lost)}). Moving it would leave an undefined symbol in "
            f"the target's named.conf, which BIND rejects whole — the entire target group "
            f"would stop converging, not just this zone. Create ACLs with those names in "
            f"'{target_group.name}' first.",
            status_code=422,
        )
    if plan.key_names_lost:
        own = [
            n
            for n in plan.key_names_lost
            if normalize_tsig_name(n).startswith(RESERVED_TSIG_PREFIX)
        ]
        # The group's generated key can be neither copied nor made by hand.
        own_text = (
            f" {', '.join(own)} is this group's own generated key, which cannot be copied "
            f"or created: take it out of the zone's lists first."
            if own
            else ""
        )
        raise ZoneMoveError(
            f"The zone names TSIG key(s) the target group does not define "
            f"({', '.join(plan.key_names_lost)}). Moving it would leave an undefined symbol in "
            f"the target's named.conf, which BIND rejects whole — the entire target group "
            f"would stop converging, not just this zone. Copy the keys with this move "
            f"(copy_tsig_keys), or create keys with the same name, algorithm and secret in "
            f"'{target_group.name}' first.{own_text}",
            status_code=422,
        )
    if plan.name_collision:
        where = f"view '{plan.zone_view_from}'" if plan.zone_view_to_id is not None else "no view"
        if plan.name_collision_views:
            where = "view(s) " + ", ".join(f"'{v}'" for v in plan.name_collision_views)
        raise ZoneMoveError(
            f"Group '{target_group.name}' already has a zone named '{zone.name}' in {where}. "
            f"Delete or rename it first.",
            status_code=409,
        )

    missing = [a for a in plan.required_acknowledgements if a not in acknowledgements]
    if missing:
        raise ZoneMoveError(
            "This move needs explicit acknowledgement of: "
            + ", ".join(sorted(missing))
            + ". Re-run the preview to see why, then resend with those acknowledgements.",
            status_code=422,
        )

    old_group_id = zone.group_id
    source_views = {
        v.id: v.name
        for v in (await db.execute(select(DNSView).where(DNSView.group_id == old_group_id)))
        .scalars()
        .all()
    }
    target_views = {
        v.name: v.id
        for v in (await db.execute(select(DNSView).where(DNSView.group_id == target_group.id)))
        .scalars()
        .all()
    }

    def _new_view_id(view_id: uuid.UUID | None) -> uuid.UUID | None:
        if view_id is None:
            return None
        name = source_views.get(view_id)
        return target_views.get(name) if name else None

    # ── Views ─────────────────────────────────────────────────────────
    zone.view_id = _new_view_id(zone.view_id)
    # ``include_deleted=True`` for the same reason the plan scan uses it:
    # DNSRecord is soft-deleted, and a deleted row left pointing at a
    # SOURCE-group view is a dangling reference the moment someone restores
    # it. The plan counts those rows, so the commit has to actually rewrite
    # them or the preview and the outcome disagree.
    records = (
        (
            await db.execute(
                select(DNSRecord)
                .where(DNSRecord.zone_id == zone.id, DNSRecord.view_id.isnot(None))
                .execution_options(include_deleted=True)
            )
        )
        .scalars()
        .all()
    )
    # Pending scheduled changes of the zone (#5923), locked so the sweep cannot
    # claim one against the half-moved zone. They keep their place on the
    # record: the base fingerprint follows the remap, and a ``view_id`` in the
    # payload (a scheduled create, or an update that moves the record to a view)
    # points at the target group's view, or at none where it has no such view,
    # as the records themselves do.
    pending = (
        (
            await db.execute(
                select(DNSScheduledChange)
                .where(
                    DNSScheduledChange.zone_id == zone.id,
                    DNSScheduledChange.state == "pending",
                )
                .with_for_update()
            )
        )
        .scalars()
        .all()
    )
    for r in records:
        old_fp = record_fingerprint(r)
        r.view_id = _new_view_id(r.view_id)
        new_fp = record_fingerprint(r)
        if new_fp != old_fp:
            # The move is the system's remap, not an edit: a pending change
            # is not failed at its time as "changed after scheduled".
            for change in pending:
                if change.record_id == r.id and change.base_fingerprint == old_fp:
                    change.base_fingerprint = new_fp
    for change in pending:
        payload = change.payload or {}
        if payload.get("view_id"):
            try:
                old_view = uuid.UUID(str(payload["view_id"]))
            except ValueError:
                continue
            new_view = _new_view_id(old_view)
            # Reassigned whole: the JSON column does not track in-place edits.
            change.payload = {**payload, "view_id": str(new_view) if new_view else None}

    # ── TSIG keys that travel with the zone (#7392) ───────────────────
    # The stored ciphertext is copied as it is: nothing is decrypted.
    if plan.keys_to_copy:
        source_rows = await _source_key_rows(db, old_group_id)
        for name in plan.keys_to_copy:
            src = source_rows[name]
            key = DNSTSIGKey(
                group_id=target_group.id,
                name=src.name,
                algorithm=src.algorithm,
                secret_encrypted=src.secret_encrypted,
                purpose=src.purpose,
                notes=src.notes,
                last_rotated_at=src.last_rotated_at,
            )
            db.add(key)
            await db.flush()
            plan.copied_keys.append((key.id, key.name, key.algorithm))

    # ── Dynamic-update grants ─────────────────────────────────────────
    # Remap by key name where possible; delete what cannot be expressed.
    # The CHECK constraint forbids a row with neither identity column, so
    # "clear the key" is not an option — and deleting a grant fails
    # CLOSED, which is the safe direction for an authorisation rule.
    acl_rows = (
        (
            await db.execute(
                select(DNSZoneUpdateAcl).where(
                    DNSZoneUpdateAcl.zone_id == zone.id,
                    DNSZoneUpdateAcl.tsig_key_id.isnot(None),
                )
            )
        )
        .scalars()
        .all()
    )
    if acl_rows:
        source_keys = {
            k.id: k.name
            for k in (
                await db.execute(select(DNSTSIGKey).where(DNSTSIGKey.group_id == old_group_id))
            )
            .scalars()
            .all()
        }
        target_keys = {
            normalize_tsig_name(k.name): k.id
            for k in (
                await db.execute(select(DNSTSIGKey).where(DNSTSIGKey.group_id == target_group.id))
            )
            .scalars()
            .all()
        }
        for row in acl_rows:
            name = source_keys.get(row.tsig_key_id) if row.tsig_key_id else None
            replacement = target_keys.get(normalize_tsig_name(name)) if name else None
            if replacement is not None:
                row.tsig_key_id = replacement
            else:
                await db.delete(row)

    # ── Pools follow the zone ─────────────────────────────────────────
    if plan.pools_repointed:
        await db.execute(
            sa_update(DNSPool).where(DNSPool.zone_id == zone.id).values(group_id=target_group.id)
        )

    # ── Purge state belonging to the old group ────────────────────────
    await db.execute(sa_delete(DNSServerZoneState).where(DNSServerZoneState.zone_id == zone.id))
    # #4732 — and the old group's secondaries' refresh / expiry state for it.
    await db.execute(
        sa_delete(DNSSecondaryZoneState).where(DNSSecondaryZoneState.zone_id == zone.id)
    )
    # #2654 — the old group's servers' DDNS ingest reports for this zone.
    await db.execute(sa_delete(DNSIngestSnapshot).where(DNSIngestSnapshot.zone_id == zone.id))
    await sweep_zone_ops(db, zone, old_group_id)
    # DNSSEC key state is a read-only mirror of what the OLD group's agents
    # reported. The target signs from scratch, so leaving it would show the
    # operator keys that no server holds — and, worse, a cached
    # ``dnssec_ds_records`` telling them to publish the OLD group's DS.
    # ``clear_dnssec_key_state`` is the one helper every other flag-off path
    # uses, and it clears both halves; deleting the DNSKey rows alone left
    # the stale DS behind.
    await clear_dnssec_key_state(db, zone)

    zone.group_id = target_group.id
    # #6157 — a stored refusal is the OLD group's server's. A target with no
    # agentless server is owed nothing; one whose servers are all enabled gets
    # the zone from the move itself (or the move fails); a paused one is left to
    # the retry sweep.
    if zone.agentless_create_due_at is not None:
        zone.agentless_create_error = None
        targets = await _agentless_zone_targets(db, target_group.id)
        if all(s.is_enabled and not s.maintenance_mode for s in targets):
            zone.agentless_create_due_at = None

    # A group created in the UI may never have been through agent
    # registration, where the legacy group TSIG key is generated. Same
    # reasoning as the #934 server move.
    plan.target_tsig_key_generated = ensure_group_tsig_key(target_group)

    collect_wake(dns_group_channel(old_group_id), dns_group_channel(target_group.id))

    return plan
