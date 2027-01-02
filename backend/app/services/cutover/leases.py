"""DHCP lease handover — Phase 3b of the Windows cutover (issue #756).

The DHCP importer (#129) deliberately carries scopes, pools, options and
*reservations* across and stops there: leases are ephemeral state, and an
importer that invents reservations out of them would be lying about operator
intent. A **cutover** is the one moment where that trade flips. At the instant
the managed scope starts answering, Kea's lease database is empty — so the
first client to renew is handed a fresh address out of the pool while it is
still using, and still answering on, the one Windows gave it. On a busy
subnet that is a wave of duplicate-address complaints during the exact window
an operator is least able to absorb them.

This module closes that gap: it reads the live leases of the item's Windows
scope and turns each one into a :class:`DHCPStaticAssignment` on the managed
scope, so a renewing client gets **the address it already holds**. The
reservations are stamped ``import_source="windows_cutover"`` so they are
trivially identifiable afterwards — an operator who wants the addresses back in
the dynamic pool can find and drop exactly this set once leases have naturally
churned.

A Windows or FortiGate member of the managed scope's group has no agent, so
the reservations are written to it here, with the rest of the scope (#7574).
The state the scope has there is left alone, and a server that did not have it
gets it switched off: the Windows source is still serving.

Three things are load-bearing here:

* **Only the item's own scope is read** (#6193): Windows is asked for the
  leases of the scope id on the item, never the whole server's. Every lease the
  driver reports for that scope gets an explicit disposition in the plan (it
  reports none whose client id is not a MAC, #6194). One that lies outside
  the managed scope's subnet (the Windows scope is wider than the subnet) gets
  no reservation and is named in a warning, on the preview and on the commit.
* **Nothing is created that would contradict an existing reservation.** The
  ``uq_dhcp_static_scope_mac`` / ``uq_dhcp_static_scope_ip`` partial unique
  indexes are on *live* rows, so a duplicate is an ``IntegrityError`` at flush
  and not a silent no-op. Duplicates are classified up front, and the commit
  re-checks against live DB state rather than trusting a stale preview.
* **Each create gets its own savepoint.** One reservation that cannot be
  written (a racing operator edit, an IPAM mirror collision) must never roll
  back the ones that already succeeded — same ledger idiom the importers use.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_wake import collect_wake, dhcp_group_channel
from app.core.dns_names import sanitize_hostname
from app.drivers.dhcp.windows import WindowsDHCPReadOnlyDriver
from app.models.auth import User
from app.models.cutover import CutoverItem
from app.models.dhcp import DHCPScope, DHCPServer, DHCPStaticAssignment
from app.models.ipam import Subnet
from app.services.cutover.canonical import LeaseHandoverEntry, LeaseHandoverPlan
from app.services.dhcp.server_write import direct_servers, write_scope
from app.services.dhcp.static_ipam import upsert_ipam_for_static
from app.services.dhcp.windows_writethrough import push_static_change
from app.services.dhcp_import.options import normalise_mac

logger = structlog.get_logger(__name__)

#: Provenance stamped on every reservation this module creates. 15 characters,
#: so it fits ``DHCPStaticAssignment.import_source`` (``String(20)``), and it is
#: distinct from the importer's ``windows_dhcp`` on purpose: these rows were
#: synthesised from *leases* at cutover, not read from the server's config.
CUTOVER_IMPORT_SOURCE = "windows_cutover"

_IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

__all__ = [
    "CUTOVER_IMPORT_SOURCE",
    "commit_lease_handover",
    "preview_lease_handover",
]


async def _scope_network(db: AsyncSession, scope: DHCPScope) -> tuple[Subnet, _IPNetwork]:
    """Resolve the managed scope's IPAM subnet and its parsed CIDR."""
    subnet = await db.get(Subnet, scope.subnet_id)
    if subnet is None:
        raise ValueError(
            f"DHCP scope {scope.id} points at IPAM subnet {scope.subnet_id}, which no longer "
            "exists — re-link the scope before handing leases over."
        )
    try:
        network = ipaddress.ip_network(str(subnet.network), strict=False)
    except ValueError as exc:
        raise ValueError(f"IPAM subnet {subnet.network!r} is not a parseable CIDR: {exc}") from exc
    return subnet, network


async def _live_reservation_maps(
    db: AsyncSession, scope_id: Any
) -> tuple[dict[str, str], dict[str, str]]:
    """Return ``(mac → ip, ip → mac)`` for the scope's **live** reservations.

    Soft-deleted rows are excluded by the global filter, which is exactly right:
    the unique indexes these maps guard against are themselves partial on
    ``deleted_at IS NULL``, so a trashed reservation holds no slot.
    """
    rows = (
        await db.execute(
            select(DHCPStaticAssignment.mac_address, DHCPStaticAssignment.ip_address).where(
                DHCPStaticAssignment.scope_id == scope_id
            )
        )
    ).all()
    mac_to_ip: dict[str, str] = {}
    ip_to_mac: dict[str, str] = {}
    for mac, ip in rows:
        if mac is None:  # DUID-only DHCPv6 reservation (#3900): not a MAC-keyed v4 handover
            continue
        mac_s = str(mac).lower()
        ip_s = str(ip)
        mac_to_ip[mac_s] = ip_s
        ip_to_mac[ip_s] = mac_s
    return mac_to_ip, ip_to_mac


def _in_network(ip: str, network: _IPNetwork) -> bool:
    try:
        return ipaddress.ip_address(ip) in network
    except ValueError:
        return False


def _outside_warning(count: int, network: _IPNetwork) -> str:
    return (
        f"{count} lease(s) are outside the managed scope's subnet {network} and get no "
        "reservation, so those clients will not keep their address. Make sure the managed "
        "subnet covers the whole Windows scope before cutting over."
    )


def _classify(
    *,
    ip: str,
    mac: str,
    network: _IPNetwork,
    mac_to_ip: dict[str, str],
    ip_to_mac: dict[str, str],
) -> tuple[str, str]:
    """Decide one lease's disposition. Returns ``(action, reason)``.

    ``mac_to_ip`` / ``ip_to_mac`` describe the reservations that already exist
    (or are already planned) on the managed scope, so the caller can feed
    planned rows back in and catch duplicates *within* one handover as well as
    against the database.
    """
    if not _in_network(ip, network):
        return "skip", f"{ip} is outside the managed scope's subnet {network}: no reservation"

    reserved_ip = mac_to_ip.get(mac)
    reserved_mac = ip_to_mac.get(ip)

    if reserved_ip == ip:
        # Same MAC, same IP: the reservation the handover would create is
        # already there (a re-run, or the importer brought it across).
        return "skip", "already reserved on the managed scope with this address"
    if reserved_ip is not None:
        return (
            "conflict",
            f"MAC is already reserved to {reserved_ip} on this scope; the Windows lease says {ip}",
        )
    if reserved_mac is not None:
        return (
            "conflict",
            f"{ip} is already reserved to MAC {reserved_mac} on this scope",
        )
    return "create", ""


async def preview_lease_handover(
    db: AsyncSession,
    *,
    source_server: DHCPServer,
    scope: DHCPScope,
    source_scope_id: str,
) -> LeaseHandoverPlan:
    """Build the handover plan without writing anything.

    Pulls the live leases of the Windows scope ``source_scope_id``
    (``get_scope_leases`` already filters to the states Windows considers
    live) and classifies every one against the managed scope: ``create`` for
    one that will become a reservation, ``skip`` for one that lies outside the
    managed subnet / is already reserved / has no usable MAC, ``conflict`` for
    one whose MAC or address is already spoken for by a *different*
    reservation.

    Raises ``ValueError`` when the item's scope id is not an IPv4 address or
    the leases cannot be read.
    """
    _subnet, network = await _scope_network(db, scope)
    plan = LeaseHandoverPlan(scope_cidr=str(network), source_scope_id=source_scope_id)

    declared = (source_scope_id or "").strip()
    try:
        ipaddress.IPv4Address(declared)
    except ValueError as exc:
        raise ValueError(
            f"The item's Windows scope id {declared!r} is not an IPv4 network address, so there "
            "is no scope to read leases from. Remove the item and add it again from Discover."
        ) from exc
    if declared != str(network.network_address):
        plan.warnings.append(
            f"The Windows scope id on this item is {declared}, but the managed scope's subnet is "
            f"{network}. Leases are read from Windows scope {declared}, so double-check the item "
            "is pointing at the right scope."
        )

    driver = WindowsDHCPReadOnlyDriver()
    try:
        leases = await driver.get_scope_leases(source_server, declared)
    except Exception as exc:  # noqa: BLE001 — WinRM / auth / PowerShell errors go to the operator
        raise ValueError(
            f"Could not read the leases of scope {declared} on {source_server.name}: {exc}"
        ) from exc
    if not leases:
        plan.warnings.append(
            f"{source_server.name} reported no active leases in scope {declared}. If the scope "
            "is busy, check the service account can read leases before treating this as a clean "
            "handover."
        )

    mac_to_ip, ip_to_mac = await _live_reservation_maps(db, scope.id)
    # Planned rows fold into the same maps so two leases in one pull can't both
    # claim a MAC or an address and then collide at flush time.
    planned_mac_to_ip: dict[str, str] = dict(mac_to_ip)
    planned_ip_to_mac: dict[str, str] = dict(ip_to_mac)

    outside = 0
    unusable_mac = 0
    for lease in leases:
        ip = str(lease.get("ip_address") or "").strip()
        mac = normalise_mac(lease.get("mac_address") or lease.get("client_id"))
        hostname = sanitize_hostname(lease.get("hostname"))
        if not ip:
            continue
        if mac is None:
            unusable_mac += 1
            plan.entries.append(
                LeaseHandoverEntry(
                    ip_address=ip,
                    mac_address=str(lease.get("mac_address") or lease.get("client_id") or ""),
                    hostname=hostname,
                    action="skip",
                    reason="no usable MAC address on the lease — nothing to key a reservation on",
                )
            )
            continue

        action, reason = _classify(
            ip=ip,
            mac=mac,
            network=network,
            mac_to_ip=planned_mac_to_ip,
            ip_to_mac=planned_ip_to_mac,
        )
        if action == "skip" and not _in_network(ip, network):
            outside += 1
        if action == "create":
            planned_mac_to_ip[mac] = ip
            planned_ip_to_mac[ip] = mac
        plan.entries.append(
            LeaseHandoverEntry(
                ip_address=ip,
                mac_address=mac,
                hostname=hostname,
                action=action,  # type: ignore[arg-type]  # narrowed by _classify
                reason=reason,
            )
        )

    if outside:
        plan.warnings.append(_outside_warning(outside, network))
    if unusable_mac:
        plan.warnings.append(
            f"{unusable_mac} lease(s) carry a client id that is not a MAC address and cannot "
            "become a reservation."
        )
    if plan.conflict_count:
        plan.warnings.append(
            f"{plan.conflict_count} lease(s) contradict a reservation that already exists on the "
            "managed scope. Resolve those by hand — the handover will not overwrite them."
        )
    return plan


def _row_failed(scope: DHCPScope, entry: LeaseHandoverEntry, error: object) -> None:
    entry.result = "failed"
    entry.error = str(error)
    logger.warning(
        "cutover_lease_handover_row_failed",
        scope_id=str(scope.id),
        ip=entry.ip_address,
        mac=entry.mac_address,
        error=str(error),
    )


async def commit_lease_handover(
    db: AsyncSession,
    *,
    source_server: DHCPServer,
    scope: DHCPScope,
    item: CutoverItem,
    plan: LeaseHandoverPlan,
    current_user: User,
) -> LeaseHandoverPlan:
    """Write the ``create`` entries of ``plan`` as reservations on ``scope``.

    Each row is written inside its own ``db.begin_nested()`` savepoint together
    with its IPAM mirror, so one failure fails exactly one entry and the rest of
    the batch still lands. The per-entry outcome is recorded back onto the
    ``LeaseHandoverEntry`` (``result`` / ``error``) and the rollup onto
    ``item.lease_handover``.

    The plan is re-validated against **live** DB state as it goes rather than
    trusted: an operator may have added a reservation between the preview and
    the commit, and the unique indexes would turn that into an
    ``IntegrityError`` at flush.

    On a group with a server SpatiumDDI writes itself, the scope is then written
    there. A reservation the server refuses is reported ``failed`` and not
    stored, so the next lease sync has nothing to delete.

    Does not commit — the calling router owns the transaction (and the audit
    row, and the timeline event).
    """
    _subnet, network = await _scope_network(db, scope)
    mac_to_ip, ip_to_mac = await _live_reservation_maps(db, scope.id)

    now = datetime.now(UTC)
    description = f"Carried over from {source_server.name} at cutover"
    created = skipped = failed = 0
    servers = await direct_servers(db, scope.group_id)
    # Added here, and mirrored into IPAM only once the servers took them.
    unwritten: list[tuple[LeaseHandoverEntry, DHCPStaticAssignment]] = []

    for entry in plan.entries:
        if entry.action != "create":
            entry.result = "skipped"
            skipped += 1
            continue

        action, reason = _classify(
            ip=entry.ip_address,
            mac=entry.mac_address,
            network=network,
            mac_to_ip=mac_to_ip,
            ip_to_mac=ip_to_mac,
        )
        if action != "create":
            # State moved under the preview — record why and move on.
            entry.action = action  # type: ignore[assignment]  # narrowed by _classify
            entry.reason = reason
            entry.result = "skipped"
            skipped += 1
            continue

        st = DHCPStaticAssignment(
            scope_id=scope.id,
            ip_address=entry.ip_address,
            mac_address=entry.mac_address,
            hostname=entry.hostname or "",
            description=description,
            # ``client_id`` deliberately left NULL. Windows' ClientId is just
            # the hardware address in dash form, which says nothing the MAC
            # does not, and Kea takes one identifier per reservation (#6199).
            import_source=CUTOVER_IMPORT_SOURCE,
            imported_at=now,
            created_by_user_id=current_user.id,
        )
        try:
            async with db.begin_nested():
                db.add(st)
                await db.flush()
                if not servers:
                    await upsert_ipam_for_static(db, scope, st, action="create")
        except Exception as exc:  # noqa: BLE001 — one bad row must not sink the batch
            _row_failed(scope, entry, exc)
            failed += 1
            continue

        if servers:
            unwritten.append((entry, st))
        else:
            entry.result = "created"
            created += 1
        mac_to_ip[entry.mac_address] = entry.ip_address
        ip_to_mac[entry.ip_address] = entry.mac_address

    written_error: str | None = None
    if servers:
        refused: dict[str, str] = {}
        try:
            await write_scope(
                db,
                scope,
                refused=refused,
                # Before the switch the scope stays as the server has it.
                keep_state=item.cut_over_at is None,
            )
        except Exception as exc:  # noqa: BLE001 — reported per entry, nothing stored
            written_error = str(getattr(exc, "detail", None) or exc)
            plan.warnings.append(
                f"The scope could not be written to {', '.join(s.name for s in servers)}, so "
                f"no reservation was created: {written_error}"
            )
            logger.warning("cutover_lease_handover_write_failed", error=written_error)
        new_ips = {entry.ip_address for entry, _ in unwritten}
        for entry, st in unwritten:
            error = written_error or refused.get(entry.ip_address)
            if error is None:
                try:
                    async with db.begin_nested():
                        await upsert_ipam_for_static(db, scope, st, action="create")
                except Exception as exc:  # noqa: BLE001 — as above
                    error = str(exc)
            if error is None:
                entry.result = "created"
                created += 1
                continue
            _row_failed(scope, entry, error)
            failed += 1
            if written_error is None:
                # Another member of the group may have taken it.
                try:
                    await push_static_change(db, st, action="delete")
                except Exception as exc:  # noqa: BLE001 — the entry says failed already
                    plan.warnings.append(
                        f"{entry.ip_address} could not be removed from the server again: "
                        f"{getattr(exc, 'detail', None) or exc}"
                    )
            await db.delete(st)
        await db.flush()
        for ip, error in sorted(refused.items()):
            if ip not in new_ips:
                plan.warnings.append(
                    f"The reservation {ip}, stored here already, was refused by {error}. A "
                    "lease sync of that server would delete it here."
                )

    # The commit's plan is rebuilt from the request body, so it has neither the
    # CIDR nor the preview's warnings; a lease left without a reservation has to
    # be said here too.
    plan.scope_cidr = str(network)
    outside = sum(1 for e in plan.entries if not _in_network(e.ip_address, network))
    if outside:
        plan.warnings.append(_outside_warning(outside, network))

    plan.created = created
    plan.skipped = skipped
    plan.failed = failed
    item.lease_handover = {
        "created": created,
        "skipped": skipped,
        "failed": failed,
        "at": now.isoformat(),
    }
    # A clean run is the DHCP half of "pre-flight done" — the managed scope now
    # knows every address currently in use. A run with failures leaves the stage
    # alone so the operator is not told the pre-flight finished.
    if failed == 0 and written_error is None and item.stage in {"pending", "parity_checked"}:
        item.stage = "preflight_done"

    if created:
        # New reservations change the rendered scope, so the group's parked
        # agents should re-read rather than wait out the safety tick. Advisory
        # only — the config-bundle ETag stays the source of truth.
        collect_wake(dhcp_group_channel(scope.group_id))

    logger.info(
        "cutover_lease_handover_committed",
        plan_id=str(item.plan_id),
        item_id=str(item.id),
        scope_id=str(scope.id),
        created=created,
        skipped=skipped,
        failed=failed,
    )
    return plan
