"""Helpers for writing ``DHCPLeaseHistory`` rows.

A lease's end is recorded by whichever path sees it first: the agent's
lease-events report (released / expired / declined, #6051), the
``dhcp_lease_cleanup`` expiry sweep, a teardown (``purge_lease``: a lease
pull's absence-delete, a lease / scope / server delete) and the
``pull_leases`` MAC-supersede branch (same IP, new MAC). Several of them can
see the same end: the agent replays its whole lease file after a restart, a
spool replays old events, and the sweep may run before or after the report.
So each asks :class:`RecordedLeaseEnds` first and writes only an end history
does not hold yet.
The option-82 circuit-id and remote-id (#54) are copied with the rest.

"The same lease" is one server's lease of one address to one client
(address + MAC, or for DHCPv6 address + DUID + IAID) with one start time. A
later grant to the same client has a later start and gets its own row.
History is per server, as ``dhcp_lease`` is: each member of a Kea HA pair
records its own copy's end.

No uniqueness constraint backs this. Every writer holds the lease row's lock
when it asks, which serialises the writers of one lease.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPLease, DHCPLeaseHistory
from app.services.dhcp.normalize import is_unidentified, norm_duid, norm_ip, norm_mac

# Addresses per history lookup. An expiry backlog can hold tens of thousands,
# and asyncpg refuses a statement with more than 32,767 parameters.
_LOOKUP_CHUNK = 1000


def _utc(value: datetime) -> datetime:
    """Treat a naive timestamp as UTC so two lease times always compare."""
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _key(server_id: Any, ip: Any, mac: Any, duid: str | None, iaid: int | None) -> tuple[Any, ...]:
    """The client's side of a lease's identity, as ``agents._lease_identity``."""
    head = (str(server_id), norm_ip(str(ip)))
    if duid:
        return (*head, "duid", norm_duid(duid), iaid)
    return (*head, "mac", norm_mac(str(mac or "")))


class RecordedLeaseEnds:
    """The lease ends history already holds for some servers' addresses.

    Loaded once for a whole batch (never a query per lease), then kept up to
    date by :meth:`record` so one batch cannot write the same end twice.

    Only the ends of the start times asked about are read: a short lease
    leaves hundreds of rows per address within the retention window, and a
    batch of 100 addresses would otherwise fetch all of them.
    """

    def __init__(self) -> None:
        self._starts: dict[tuple[Any, ...], set[datetime]] = {}
        self._latest_end: dict[tuple[Any, ...], datetime] = {}
        self._superseded: dict[tuple[Any, ...], set[datetime]] = {}

    @classmethod
    async def load(
        cls,
        db: AsyncSession,
        *,
        server_ids: Iterable[uuid.UUID],
        leases: Iterable[tuple[Any, datetime | None]],
    ) -> RecordedLeaseEnds:
        """Read the recorded ends of ``leases``, (address, start time) pairs.

        A lease with no start time is matched on when its address last ended,
        so every row of that address is read.
        """
        ends = cls()
        servers = list(set(server_ids))
        wanted: dict[str, set[datetime | None]] = {}
        for address, started_at in leases:
            wanted.setdefault(str(address), set()).add(
                None if started_at is None else _utc(started_at)
            )
        if not servers:
            return ends
        ips = sorted(wanted)
        for start in range(0, len(ips), _LOOKUP_CHUNK):
            chunk = ips[start : start + _LOOKUP_CHUNK]
            unstarted = [ip for ip in chunk if None in wanted[ip]]
            starts = sorted({s for ip in chunk for s in wanted[ip] if s is not None})
            res = await db.execute(
                select(
                    DHCPLeaseHistory.server_id,
                    DHCPLeaseHistory.ip_address,
                    DHCPLeaseHistory.mac_address,
                    DHCPLeaseHistory.duid,
                    DHCPLeaseHistory.iaid,
                    DHCPLeaseHistory.started_at,
                    DHCPLeaseHistory.expired_at,
                    DHCPLeaseHistory.lease_state,
                ).where(
                    DHCPLeaseHistory.server_id.in_(servers),
                    DHCPLeaseHistory.ip_address.in_(chunk),
                    or_(
                        DHCPLeaseHistory.started_at.in_(starts),
                        DHCPLeaseHistory.ip_address.in_(unstarted),
                    ),
                )
            )
            for server_id, ip, mac, duid, iaid, started_at, expired_at, state in res.all():
                ends._add(_key(server_id, ip, mac, duid, iaid), started_at, expired_at, state)
        return ends

    def _add(
        self,
        key: tuple[Any, ...],
        started_at: datetime | None,
        expired_at: datetime,
        lease_state: str,
    ) -> None:
        if started_at is not None:
            self._starts.setdefault(key, set()).add(_utc(started_at))
            if lease_state == "superseded":
                self._superseded.setdefault(key, set()).add(_utc(started_at))
        latest = self._latest_end.get(key)
        if latest is None or _utc(expired_at) > latest:
            self._latest_end[key] = _utc(expired_at)

    def holds_start(
        self,
        server_id: Any,
        ip: Any,
        mac: Any,
        duid: str | None,
        iaid: int | None,
        started_at: datetime,
    ) -> bool:
        """Is the end of the lease that started at ``started_at`` recorded?"""
        key = _key(server_id, ip, mac, duid, iaid)
        return _utc(started_at) in self._starts.get(key, ())

    def holds_superseded(
        self,
        server_id: Any,
        ip: Any,
        mac: Any,
        duid: str | None,
        iaid: int | None,
        started_at: datetime,
    ) -> bool:
        """Did another client's grant end the lease that started then?"""
        key = _key(server_id, ip, mac, duid, iaid)
        return _utc(started_at) in self._superseded.get(key, ())

    def holds(self, lease: DHCPLease, *, mac: str | None = None) -> bool:
        """Is the end of ``lease`` (as it stands) already recorded?"""
        key = _key(
            lease.server_id, lease.ip_address, mac or lease.mac_address, lease.duid, lease.iaid
        )
        if lease.starts_at is not None:
            return _utc(lease.starts_at) in self._starts.get(key, ())
        # No start time (a pulled lease): an end written after the row was
        # last seen is this lease's.
        latest = self._latest_end.get(key)
        return (
            latest is not None
            and lease.last_seen_at is not None
            and latest >= _utc(lease.last_seen_at)
        )

    def record(
        self,
        db: AsyncSession,
        lease: DHCPLease,
        *,
        lease_state: str,
        expired_at: datetime,
        mac_override: str | None = None,
    ) -> None:
        """:func:`record_lease_history`, unless history holds this end already.

        Nothing is written for a row that names no client (#6096): it says
        nobody held the address.
        """
        if is_unidentified(mac_override or lease.mac_address, lease.duid):
            return
        if self.holds(lease, mac=mac_override):
            return
        row = record_lease_history(
            db,
            lease,
            lease_state=lease_state,
            expired_at=expired_at,
            mac_override=mac_override,
        )
        self._add(
            _key(row.server_id, row.ip_address, row.mac_address, row.duid, row.iaid),
            row.started_at,
            row.expired_at,
            lease_state,
        )


def record_lease_history(
    db: AsyncSession,
    lease: DHCPLease,
    *,
    lease_state: str,
    expired_at: datetime | None = None,
    mac_override: str | None = None,
) -> DHCPLeaseHistory:
    """Stamp one ``DHCPLeaseHistory`` row from an active lease.

    ``lease_state`` is one of ``expired`` / ``released`` / ``declined`` /
    ``removed`` / ``superseded``. ``expired_at`` defaults to now (UTC).
    ``mac_override`` lets the supersede path preserve the OLD mac on the
    history row even though the in-memory ``lease.mac_address`` has
    already been mutated to the new MAC.
    """
    if expired_at is None:
        expired_at = datetime.now(UTC)
    mac = mac_override if mac_override is not None else lease.mac_address
    row = DHCPLeaseHistory(
        server_id=lease.server_id,
        scope_id=lease.scope_id,
        ip_address=str(lease.ip_address),
        # A DHCPv6 lease usually has no MAC (#1141). ``str(None)`` would be
        # the literal "None", which is not a MACADDR and fails the insert —
        # the expiry sweep and the purge path would both 500 on a v6 lease.
        mac_address=str(mac) if mac is not None else None,
        duid=lease.duid,
        iaid=lease.iaid,
        hostname=lease.hostname,
        client_id=lease.client_id,
        relay_circuit_id=lease.relay_circuit_id,
        relay_remote_id=lease.relay_remote_id,
        started_at=lease.starts_at or lease.last_seen_at,
        expired_at=expired_at,
        lease_state=lease_state,
    )
    db.add(row)
    return row


__all__ = ["RecordedLeaseEnds", "record_lease_history"]
