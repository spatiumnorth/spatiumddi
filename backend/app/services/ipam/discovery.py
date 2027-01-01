"""IP discovery — ping sweep + ARP scan + reconciliation (issue #23).

A scheduled, per-subnet-opt-in pass that finds live hosts and folds
them back into IPAM:

* **Ping sweep** — pure-Python asyncio ICMP echo via an *unprivileged*
  ``SOCK_DGRAM`` ICMP socket (Linux "ping group range"). When that
  socket can't be created (container running as a uid outside
  ``net.ipv4.ping_group_range``), we fall back to a TCP-connect probe
  across a small set of common ports — a connect success OR a
  ``ConnectionRefusedError`` both prove the host is up. No raw sockets,
  no CAP_NET_RAW required, so it works in an unprivileged worker. Both
  go through a subnet in steps, within a neighbour-table budget all
  sweeps share (``sweep_budget``, #6123).
* **ARP scan** — reads the worker's own ARP cache (``/proc/net/arp``).
  Only useful for subnets the worker is L2-adjacent to, but free and
  it catches hosts that drop ICMP. Also enriches ``mac_address``.

Reconciliation writes (``reconcile_subnet``):
* existing rows → ``last_seen_at`` / ``last_seen_method`` refreshed
  (and ``mac_address`` filled only when NULL — operator data is never
  overwritten);
* live IPs with no row → inserted ``status='discovered'`` — UNLESS the
  IP sits in a dynamic DHCP pool (owned by the DHCP server) or is the
  network / broadcast address;
* when it inserted any, the subnet's and its blocks' utilization
  counters are recounted in the same transaction.

Rows an operator has touched (``user_modified_at`` set) keep their
status; discovery only refreshes their ``last_seen_at`` timestamp.

The read side (``build_reconciliation_report``) is pure-query and powers
``GET /ipam/subnets/{id}/reconciliation`` — see docs/features/IPAM.md §8.
"""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import os
import socket
import struct
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import structlog
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.ipam import IPAddress, Subnet
from app.services.dhcp.pool_ranges import subnet_served_ranges
from app.services.ipam import sweep_budget
from app.services.ipam.new_device import (
    TYPED_SOURCES,
    MacObservationResult,
    classify_mac,
    is_locally_administered,
)
from app.services.ipam.renewal_blind import blind_address_ids
from app.services.ipam.utilization import recount_subnets_and_blocks
from app.services.lock_order import lock_address_rows

logger = structlog.get_logger(__name__)

# Namespace for the per-subnet discovery advisory lock (#515). The second key
# is hashtext(subnet_id); this int just separates the keyspace from any other
# two-int advisory lock in the app.
DISCOVERY_LOCK_NS = 0x1DA_D15C  # "IPAM DISC"

# Hard ceiling on hosts swept in one pass. A /20 (4094 hosts) is plenty
# for a LAN; anything bigger is almost certainly a mistake (or a routed
# supernet) and would hammer the network. Larger subnets are skipped
# with a logged warning rather than silently truncated.
MAX_SWEEP_HOSTS = 4096

# Ports probed by the TCP-connect fallback. A host that accepts a
# connection OR refuses it (RST) is alive; only a timeout / no-route is
# treated as down. Kept short + common so the fallback stays fast.
_TCP_PROBE_PORTS = (22, 80, 443, 445, 3389, 8006, 53, 8080)

_ICMP_TIMEOUT_S = 2.0
# Time given to a step's replies before the next one is booked.
_STEP_REPLY_S = 1.0
_TCP_TIMEOUT_S = 1.0
_TCP_CONCURRENCY = 128

# Send errors that say "not now" about our own socket or host, not anything
# about the target (#6038). A ping to an on-link address nobody holds sits in
# the kernel waiting for ARP (about 3 s) and keeps its share of the send
# buffer meanwhile, so a mostly empty subnet fills it.
_SEND_RETRY_ERRNOS = frozenset({errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS})
# Asked for on the ICMP socket; the kernel caps it at ``net.core.wmem_max``
# and then doubles it. Deliberately small (#6123): every ping to a silent
# on-link address holds its share of this buffer until ARP gives up, so it also
# limits how many neighbour entries one socket fills at once. ``wmem_max`` was
# 212992 up to Linux 6.17 and is 4 MiB from 6.18, where asking for more let a
# /22 go out in one burst and fill the node's table (1024 entries).
_ICMP_SNDBUF = 212992
# TCP connect errors that mean nothing left this host, so the target was never
# asked. ``EHOSTUNREACH`` is not one: there it is what a failed ARP looks like.
_TCP_NOT_SENT_ERRNOS = frozenset(
    {
        errno.ENETUNREACH,
        errno.ENETDOWN,
        errno.ENOBUFS,
        errno.ENOMEM,
        errno.EMFILE,
        errno.ENFILE,
        errno.EADDRNOTAVAIL,
        errno.EACCES,
        errno.EPERM,
    }
)
# Most time one step of a sweep may spend getting its pings out: a flat part
# plus a part per host, far above what a full ARP timeout per buffer-load needs.
_SEND_BUDGET_BASE_S = 30.0
_SEND_BUDGET_PER_HOST_S = 0.05


@dataclass
class SweepResult:
    """What a sweep observed on the wire for one subnet.

    ``ping_alive`` and ``arp`` are kept separate so reconciliation can
    label each IP's ``last_seen_method`` correctly — ``"ping"`` when it
    answered an echo / TCP probe, ``"arp"`` when the ARP cache is the
    only evidence. ``alive`` is the union of both.
    """

    ping_alive: set[str] = field(default_factory=set)  # answered ICMP / TCP
    arp: dict[str, str] = field(default_factory=dict)  # ip -> mac (ARP-complete)
    icmp_used: bool = False  # True when the real ICMP path ran (vs TCP fallback)
    # Hosts no ping could be sent to: nothing was learned about them (#6038).
    not_probed: set[str] = field(default_factory=set)

    @property
    def alive(self) -> set[str]:
        return self.ping_alive | set(self.arp)

    def method_for(self, ip: str) -> str:
        return "ping" if ip in self.ping_alive else "arp"


# ── Host enumeration ────────────────────────────────────────────────


def enumerate_hosts(cidr: str) -> list[str] | None:
    """Host addresses for an IPv4 subnet, or None if it's too big / v6.

    Uses ``ipaddress.ip_network(...).hosts()``, which per RFC 3021
    returns both addresses for a /31 and the single address for a /32
    (so those tiny subnets DO yield hosts, not an empty list). IPv6
    returns None — ARP + the /proc/net/arp read are IPv4-only and
    enumerating a v6 subnet is infeasible.
    """
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None
    if net.version != 4:
        return None
    if net.num_addresses > MAX_SWEEP_HOSTS:
        return None
    return [str(h) for h in net.hosts()]


# ── Ping sweep ──────────────────────────────────────────────────────


def _icmp_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def _icmp_echo(ident: int, seq: int) -> bytes:
    # Type 8 (echo request), code 0. The kernel rewrites id + checksum
    # for SOCK_DGRAM ICMP, but a well-formed packet is harmless.
    payload = b"spatiumddi-disco"
    header = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    chk = _icmp_checksum(header + payload)
    header = struct.pack("!BBHHH", 8, 0, chk, ident, seq)
    return header + payload


async def _wait_writable(loop: asyncio.AbstractEventLoop, fd: int, timeout: float) -> None:
    """Return once ``fd`` can take another send, or after ``timeout``."""
    ready = asyncio.Event()
    loop.add_writer(fd, ready.set)
    try:
        await asyncio.wait_for(ready.wait(), timeout)
    except TimeoutError:
        pass  # the caller re-checks its deadline
    finally:
        loop.remove_writer(fd)


async def _send_ping(
    sock: socket.socket, packet: bytes, host: str, deadline: float
) -> OSError | None:
    """Send one echo, waiting out a full send buffer. ``None`` once the kernel
    has taken it, else the error that stopped it."""
    loop = asyncio.get_running_loop()
    while True:
        try:
            sock.sendto(packet, (host, 0))
            return None
        except OSError as exc:
            remaining = deadline - loop.time()
            if exc.errno not in _SEND_RETRY_ERRNOS or remaining <= 0:
                return exc
            if exc.errno == errno.ENOBUFS:
                # A full neighbour table or device queue: the socket still
                # reads as writable, so only time helps.
                await asyncio.sleep(min(0.1, remaining))
            else:
                await _wait_writable(loop, sock.fileno(), remaining)


class SweepAborted(Exception):
    """The caller no longer wants this subnet probed."""


class _Pacer:
    """One sweep's draw on the shared neighbour budget."""

    def __init__(
        self,
        max_start_wait: float | None,
        on_step: Callable[[], None],
        first_in_line: bool,
        still_wanted: Callable[[], Awaitable[bool]] | None,
    ) -> None:
        self._budget = sweep_budget.get_budget()
        self._max_start_wait = max_start_wait
        self._on_step = on_step
        self._first_in_line = first_in_line
        self._still_wanted = still_wanted

    def close(self) -> None:
        self._budget.close()

    async def steps(
        self, hosts: list[str], alive: set[str], hold: Callable[[int], float]
    ) -> AsyncIterator[tuple[list[str], bool]]:
        """``(step, is_last)`` for the hosts in turn. The caller probes a step
        and adds whoever answered to ``alive`` before asking for the next."""
        offset = 0
        while offset < len(hosts):
            want = min(sweep_budget.STEP, len(hosts) - offset)
            booking = await sweep_budget.take(
                self._budget,
                want,
                hold(want),
                # Only before the first ping: a sweep under way is finished.
                self._max_start_wait if offset == 0 else None,
                self._first_in_line,
            )
            # Asked after the wait, right before the pings (#722): a long sweep
            # must stop when the subnet is flagged or deleted under it.
            if self._still_wanted is not None and not await self._still_wanted():
                raise SweepAborted
            step = hosts[offset : offset + booking.count]
            offset += len(step)
            yield step, offset >= len(hosts)
            self._budget.settle(booking, len(alive.intersection(step)))
            self._on_step()


async def _icmp_sweep(
    hosts: list[str], timeout: float, pacer: _Pacer
) -> tuple[set[str], set[str]] | None:
    """Unprivileged ICMP echo sweep. Returns ``(alive, not_probed)``, or None
    when an ICMP datagram socket can't be created (caller falls back to TCP)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except (PermissionError, OSError) as exc:
        logger.info("ipam.discovery.icmp_unavailable", error=str(exc))
        return None

    sock.setblocking(False)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, _ICMP_SNDBUF)
    except OSError:
        pass  # the default buffer only means more waiting
    alive: set[str] = set()
    not_probed: set[str] = set()
    send_error = ""
    loop = asyncio.get_running_loop()
    ident = os.getpid() & 0xFFFF

    def _on_readable() -> None:
        # Drain every queued reply; the kernel demuxes only our socket's
        # replies here, so any source address that shows up is alive.
        while True:
            try:
                _data, addr = sock.recvfrom(1024)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            alive.add(addr[0])

    try:
        loop.add_reader(sock.fileno(), _on_readable)
    except (OSError, ValueError):
        sock.close()
        return None

    try:
        sent = 0
        async for step, last in pacer.steps(hosts, alive, lambda _n: sweep_budget.SILENT_HOLD_S):
            deadline = loop.time() + _SEND_BUDGET_BASE_S + _SEND_BUDGET_PER_HOST_S * len(step)
            for i, host in enumerate(step):
                packet = _icmp_echo(ident, (sent + i) & 0xFFFF)
                error = await _send_ping(sock, packet, host, deadline)
                if error is not None:
                    # One unreachable host (e.g. EHOSTUNREACH / no route) must
                    # not abort the whole sweep — record it and keep blasting.
                    not_probed.add(host)
                    send_error = str(error)
                    continue
                if i % 128 == 0:
                    await asyncio.sleep(0)  # cooperative yield while blasting
            sent += len(step)
            await asyncio.sleep(timeout if last else min(timeout, _STEP_REPLY_S))
    finally:
        try:
            loop.remove_reader(sock.fileno())
        except (OSError, ValueError):
            # Best-effort cleanup — the reader may already be gone (e.g.
            # the loop is shutting down). The socket is closed next
            # regardless, so swallow and move on.
            pass
        sock.close()
    if not_probed:
        logger.warning(
            "ipam.discovery.hosts_not_pinged",
            not_pinged=len(not_probed),
            hosts=len(hosts),
            first=min(not_probed, key=ipaddress.ip_address),
            last=max(not_probed, key=ipaddress.ip_address),
            error=send_error,
        )
    return alive, not_probed


async def _tcp_alive(host: str, ports: tuple[int, ...], timeout: float) -> bool | None:
    """True / False for up / no answer, None when no connect could be sent."""
    not_sent = 0
    for port in ports:
        try:
            fut = asyncio.open_connection(host, port)
            _reader, writer = await asyncio.wait_for(fut, timeout=timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                # The connect already proved the host is up; a failure
                # tearing the probe socket down doesn't change that, so
                # ignore it and report alive.
                pass
            return True
        except ConnectionRefusedError:
            return True  # host up, port closed — still alive
        except TimeoutError:
            continue
        except OSError as exc:
            if exc.errno in _TCP_NOT_SENT_ERRNOS:
                not_sent += 1
    return None if not_sent == len(ports) else False


async def _tcp_sweep(
    hosts: list[str], timeout: float, concurrency: int, pacer: _Pacer
) -> tuple[set[str], set[str]]:
    """TCP-connect sweep. Returns ``(alive, not_probed)``."""
    sem = asyncio.Semaphore(concurrency)
    alive: set[str] = set()
    not_probed: set[str] = set()

    async def probe(host: str) -> None:
        async with sem:
            up = await _tcp_alive(host, _TCP_PROBE_PORTS, timeout)
            if up:
                alive.add(host)
            elif up is None:
                not_probed.add(host)

    def hold(count: int) -> float:
        # A silent address is retried port by port, and keeps its neighbour
        # entry for as long as that lasts.
        rounds = -(-count // concurrency)
        return rounds * len(_TCP_PROBE_PORTS) * timeout + sweep_budget.SILENT_HOLD_S

    async for step, _last in pacer.steps(hosts, alive, hold):
        await asyncio.gather(*(probe(h) for h in step))
    return alive, not_probed


def read_arp_table(path: str = "/proc/net/arp") -> dict[str, str]:
    """``/proc/net/arp`` → ``{ip: mac}`` for complete (flag 0x2) entries.

    ``path`` is overridable for tests. Best-effort: returns ``{}`` on any
    platform / permission issue."""
    out: dict[str, str] = {}
    try:
        with open(path) as fh:
            lines = fh.readlines()
    except OSError:
        return out
    for line in lines[1:]:  # skip header row
        parts = line.split()
        if len(parts) < 4:
            continue
        ip, _hwtype, flags, mac = parts[0], parts[1], parts[2], parts[3]
        try:
            complete = int(flags, 16) & 0x2
        except ValueError:
            complete = 0
        if complete and mac and mac != "00:00:00:00:00:00":
            out[ip] = mac
    return out


async def sweep_subnet(
    cidr: str,
    *,
    max_start_wait: float | None = None,
    first_in_line: bool = False,
    still_wanted: Callable[[], Awaitable[bool]] | None = None,
) -> SweepResult | None:
    """Run the ping sweep + ARP read for one subnet CIDR.

    Returns None when the subnet can't be swept (IPv6 or larger than
    ``MAX_SWEEP_HOSTS``). Raises ``SweepBusy``, having sent nothing, when other
    sweeps would keep this one waiting longer than ``max_start_wait``, and
    ``SweepAborted`` when ``still_wanted`` says no before a step.
    ``first_in_line`` is for a sweep an operator asked for."""
    hosts = enumerate_hosts(cidr)
    if hosts is None:
        return None
    net = ipaddress.ip_network(cidr, strict=False)

    result = SweepResult()

    def read_arp() -> None:
        # ARP cache — only keep entries that fall inside this subnet. An
        # ARP-complete entry means the host answered an ARP, so it's up even
        # if it dropped our ICMP/TCP probe. ``alive`` unions ping + arp.
        for ip, mac in read_arp_table().items():
            try:
                if ipaddress.ip_address(ip) in net:
                    result.arp[ip] = mac
            except ValueError:
                continue

    if hosts:
        # Read after every step: a long sweep's early entries can be gone again
        # by its end.
        pacer = _Pacer(max_start_wait, read_arp, first_in_line, still_wanted)
        try:
            icmp = await _icmp_sweep(hosts, _ICMP_TIMEOUT_S, pacer)
            if icmp is None:
                result.ping_alive, result.not_probed = await _tcp_sweep(
                    hosts, _TCP_TIMEOUT_S, _TCP_CONCURRENCY, pacer
                )
            else:
                result.ping_alive, result.not_probed = icmp
                result.icmp_used = True
        finally:
            pacer.close()

    read_arp()
    result.not_probed -= result.alive  # ARP vouched for it anyway
    return result


def pack_ranges(hosts: set[str]) -> list[str]:
    """Addresses as ``first-last`` runs, short enough for an audit row."""
    runs: list[list[ipaddress.IPv4Address]] = []
    for address in sorted(ipaddress.IPv4Address(h) for h in hosts):
        if runs and int(address) == int(runs[-1][1]) + 1:
            runs[-1][1] = address
        else:
            runs.append([address, address])
    return [f"{first}-{last}" for first, last in runs]


async def _last_sweep_not_probed(db: AsyncSession, subnet: Subnet) -> list[tuple[int, int]]:
    """The address runs the subnet's latest sweep could not ping."""
    value = await db.scalar(
        select(AuditLog.new_value)
        .where(
            AuditLog.resource_type == "subnet",
            AuditLog.resource_id == str(subnet.id),
            AuditLog.action == "discover",
            AuditLog.result == "success",
            # "Discover now" writes a ``discover`` row of its own when it
            # queues the sweep; only the sweep's row says what it reached.
            AuditLog.new_value.has_key("alive"),
        )
        .order_by(AuditLog.timestamp.desc())
        .limit(1)
    )
    runs: list[tuple[int, int]] = []
    for run in (value or {}).get("not_probed", []):
        first, _, last = run.partition("-")
        runs.append((int(ipaddress.ip_address(first)), int(ipaddress.ip_address(last))))
    return runs


async def _sweep_unfinished(db: AsyncSession, subnet: Subnet) -> str | None:
    """Why the subnet's latest sweep has not finished, or None if it did.

    ``running`` is what a sweep leaves behind from its first ping. If no worker
    holds the subnet's sweep lock any more, it ended without finishing (killed,
    or it failed): ``interrupted``."""
    reason = subnet.discovery_unfinished_reason
    if reason != "running":
        return reason
    held = await db.scalar(
        text(
            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND granted "
            "AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) "
            "AND objsubid = 2 AND classid::bigint = :ns "
            "AND objid::bigint = (hashtext(:sid)::bigint & 4294967295))"
        ),
        {"ns": DISCOVERY_LOCK_NS, "sid": str(subnet.id)},
    )
    if held:
        return "running"
    # It may have finished since the caller read the row, and another may have
    # started, so read the row again before calling it cut off.
    started = subnet.discovery_unfinished_at
    await db.refresh(
        subnet,
        ["last_discovery_at", "discovery_unfinished_at", "discovery_unfinished_reason"],
    )
    reason = subnet.discovery_unfinished_reason
    if reason == "running" and subnet.discovery_unfinished_at == started:
        return "interrupted"
    return reason


# ── Reconciliation writer ───────────────────────────────────────────


def _in_ranges(ip_int: int, ranges: list[tuple[int, int]]) -> bool:
    return any(s <= ip_int <= e for s, e in ranges)


async def reconcile_subnet(db: AsyncSession, subnet: Subnet, sweep: SweepResult) -> dict[str, int]:
    """Fold a sweep result into IPAM rows for one subnet.

    Idempotent: a second pass over the same wire data just refreshes
    ``last_seen_at``. Does not commit — the caller owns the transaction.
    """
    counts = {"updated": 0, "created": 0, "skipped_pool": 0, "arp_enriched": 0}
    if not sweep.alive:
        return counts

    now = datetime.now(UTC)
    try:
        net = ipaddress.ip_network(str(subnet.network), strict=False)
    except ValueError:
        return counts

    # Network / broadcast are real placeholders only for prefixes ≤ /30.
    # On /31 (RFC 3021) and /32 both endpoints are usable hosts, so don't
    # treat them as skip-able there — otherwise discovery could never
    # create a row for a point-to-point link or a single-host subnet
    # (matches the resize service's prefixlen ≤ 30 convention).
    skip_endpoints = net.version == 4 and net.prefixlen <= 30
    network_int = int(net.network_address) if skip_endpoints else None
    broadcast_int = int(net.broadcast_address) if skip_endpoints else None
    dynamic_ranges = await subnet_served_ranges(db, subnet.id)

    # #6290: the rows this pass stamps, locked ascending id before the first
    # write (``app.services.lock_order``). Each MAC observation below flushes
    # the row before it, so they were otherwise taken in the sweep's order.
    seen_ids = await db.execute(
        select(IPAddress.id).where(
            IPAddress.subnet_id == subnet.id, IPAddress.address.in_(list(sweep.alive))
        )
    )
    await lock_address_rows(db, seen_ids.scalars().all())

    existing_rows = list(
        (
            await db.execute(
                select(IPAddress)
                .where(IPAddress.subnet_id == subnet.id)
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    by_ip: dict[str, IPAddress] = {str(r.address): r for r in existing_rows}

    # New-device watch (issue #459): sightings for rows created in this pass,
    # recorded after the loop once the rows have ids (mirrors the SNMP path).
    newly_discovered: list[tuple[IPAddress, str]] = []

    for ip in sweep.alive:
        try:
            ip_int = int(ipaddress.ip_address(ip))
        except ValueError:
            continue

        method = sweep.method_for(ip)  # "ping" if it answered, else "arp"
        row = by_ip.get(ip)
        if row is not None:
            row.last_seen_at = now
            row.last_seen_method = method
            # Enrich MAC only when empty — operator data is never
            # overwritten (mirrors the SNMP cross-reference path).
            if ip in sweep.arp and row.mac_address is None:
                row.mac_address = sweep.arp[ip]
                counts["arp_enriched"] += 1
            # Always log the observed MAC to ip_mac_history so the
            # unknown-MAC-in-static-range hygiene alert (#369) can compare
            # the operator-recorded MAC against what actually answered.
            if ip in sweep.arp:
                await record_mac_observation(db, row.id, sweep.arp[ip])
            counts["updated"] += 1
            continue

        # No row yet — candidate for a ``discovered`` insert. Skip the
        # network / broadcast placeholders and anything inside a dynamic
        # DHCP pool (the DHCP server owns those slots).
        if ip_int == network_int or ip_int == broadcast_int:
            continue
        if _in_ranges(ip_int, dynamic_ranges):
            counts["skipped_pool"] += 1
            continue

        new_row = IPAddress(
            subnet_id=subnet.id,
            address=ip,
            status="discovered",
            mac_address=sweep.arp.get(ip),
            last_seen_at=now,
            last_seen_method=method,
        )
        db.add(new_row)
        counts["created"] += 1
        if ip in sweep.arp:
            newly_discovered.append((new_row, sweep.arp[ip]))

    # Log a MAC sighting for each newly-created discovered row too (#459), so a
    # never-before-tracked host found by the sweep classifies + surfaces in the
    # new-device review queue / new_mac_seen alert — not just existing rows.
    if newly_discovered:
        await db.flush()
        for new_row, mac in newly_discovered:
            if new_row.id is not None:
                await record_mac_observation(db, new_row.id, mac)

    # A ``discovered`` row counts toward utilization, so the subnet's and its
    # blocks' figures follow the inserts in this pass (#3320).
    if counts["created"]:
        await recount_subnets_and_blocks(db, [subnet.id])

    return counts


# ── Reconciliation report (read side) ───────────────────────────────


async def record_mac_observation(
    db: AsyncSession,
    ip_id: uuid.UUID,
    mac_address: str | None,
    *,
    source: str = "sweep",
    seen_at: datetime | None = None,
) -> MacObservationResult | None:
    """Upsert an observed ``(ip_id, mac)`` into ``ip_mac_history`` (issue #369).

    Called from the ping/ARP sweep + SNMP ARP cross-reference + DHCP lease
    events + L2 sniff for EVERY MAC observed on the wire — not just when the
    IPAddress row's canonical ``mac_address`` is empty. That's what lets the
    ``unknown_mac_in_static_range`` hygiene alert compare the operator-recorded
    MAC against what's actually answering: a differing recent history row is a
    squat.

    New-device watch (issue #459): on the *first-ever* sighting of a ``(ip, mac)``
    pair the row is stamped with a :func:`~app.services.ipam.new_device.classify_mac`
    classification (``new`` / ``known``), the ``source`` path, and an
    ``is_randomized`` flag. Subsequent sightings only bump ``last_seen`` + the
    ``source`` and never downgrade an operator-set ``acknowledged`` / ``known``
    classification; ``is_randomized`` is refreshed, since it derives from the
    MAC alone (#5957). A row that was only typed (``TYPED_SOURCES``) has not
    been seen until now, so ``first_seen`` restarts and it counts as a first
    sighting (#6037). Returns a :class:`MacObservationResult` describing the
    outcome (so the caller can fire a ``device.first_seen`` event), or ``None``
    on a missing MAC.

    ``seen_at`` is when the MAC was seen, for a caller reporting something older
    than now: a DHCP agent re-sends leases nobody has renewed (#6144).
    ``last_seen`` never moves back, and an older sighting leaves the ``source``
    of the newer one. A new row's ``first_seen`` is that time too, so it is
    never later than ``last_seen``. A row that was only typed takes all three
    from its first sighting, however old: the time it was typed is not one.

    ``source`` is one of ``sweep`` / ``snmp`` / ``dhcp_lease`` / ``l2_sniff``.
    :func:`~app.services.ipam.mac_history.record_mac_history` writes the same
    column for the paths that give an address a MAC.
    """
    if not mac_address:
        return None

    # Classify against the known fleet of the sighting's own IP space
    # (#2577) — a MAC allocated in another space says nothing about this one.
    # The row's space is resolved inside the fleet query, not looked up first.
    classification = await classify_mac(db, mac_address, same_space_as_ip=ip_id)
    is_randomized = is_locally_administered(mac_address)
    row = (
        await db.execute(
            text("""
                WITH prior AS (
                    SELECT source FROM ip_mac_history
                    WHERE ip_address_id = :ip_id AND mac_address = CAST(:mac AS macaddr)
                )
                INSERT INTO ip_mac_history
                    (id, ip_address_id, mac_address, first_seen, last_seen,
                     classification, source, is_randomized)
                VALUES (gen_random_uuid(), :ip_id, CAST(:mac AS macaddr),
                        LEAST(now(), CAST(:seen_at AS timestamptz)),
                        COALESCE(CAST(:seen_at AS timestamptz), now()),
                        :classification, :source, :is_randomized)
                ON CONFLICT (ip_address_id, mac_address)
                DO UPDATE SET last_seen = CASE
                                  WHEN ip_mac_history.source = ANY(:typed)
                                  THEN EXCLUDED.last_seen
                                  ELSE GREATEST(ip_mac_history.last_seen, EXCLUDED.last_seen) END,
                              source = CASE
                                  WHEN ip_mac_history.source = ANY(:typed)
                                      OR EXCLUDED.last_seen >= ip_mac_history.last_seen
                                  THEN EXCLUDED.source ELSE ip_mac_history.source END,
                              first_seen = CASE
                                  WHEN ip_mac_history.source = ANY(:typed)
                                  THEN EXCLUDED.first_seen ELSE ip_mac_history.first_seen END,
                              is_randomized = EXCLUDED.is_randomized
                RETURNING
                    (xmax = 0) OR EXISTS (SELECT 1 FROM prior WHERE source = ANY(:typed))
                    AS inserted,
                    classification
                """),
            {
                "ip_id": str(ip_id),
                "mac": mac_address,
                "classification": classification,
                "source": source,
                "typed": sorted(TYPED_SOURCES),
                "is_randomized": is_randomized,
                "seen_at": seen_at,
            },
        )
    ).one()
    return MacObservationResult(
        mac_address=mac_address,
        classification=row.classification,
        is_new_row=bool(row.inserted),
        is_randomized=is_randomized,
    )


async def build_reconciliation_report(
    db: AsyncSession, subnet: Subnet, stale_minutes: int = 1440
) -> dict:
    """Per-subnet reconciliation buckets for ``GET .../reconciliation``.

    Three subnet-scoped categories (see docs/features/IPAM.md §8):

    * ``in_ipam_not_seen`` — allocated / reserved / static rows with no
      recent liveness signal (never seen, or ``last_seen_at`` older than
      the stale window). "Allocated but nothing answered." A row the latest
      sweep could not ping is left out: nothing asked it (#6038).
    An address whose lease shows no renewals and that nothing else saw in the
    window is in neither seen nor unseen bucket (#6155).

    * ``discovered_not_allocated`` — ``status='discovered'`` rows: seen
      on the wire but never formally allocated by an operator.
    * ``status_mismatch`` — rows marked ``available`` that are answering
      right now (recent ``last_seen_at``). "IPAM says free, host is up."
    """
    now = datetime.now(UTC)
    stale_cutoff = now - timedelta(minutes=max(1, stale_minutes))

    # Before the addresses: a sweep that ends while they load would otherwise
    # read as cut off, or put its time on addresses read before it finished.
    unfinished = await _sweep_unfinished(db, subnet)

    rows = list(
        (await db.execute(select(IPAddress).where(IPAddress.subnet_id == subnet.id)))
        .scalars()
        .all()
    )

    def _entry(r: IPAddress) -> dict:
        return {
            "id": str(r.id),
            "address": str(r.address),
            "status": r.status,
            "hostname": r.hostname,
            "mac_address": r.mac_address,
            "last_seen_at": r.last_seen_at.isoformat() if r.last_seen_at else None,
            "last_seen_method": r.last_seen_method,
        }

    allocated_states = {"allocated", "reserved", "static_dhcp"}
    not_probed = await _last_sweep_not_probed(db, subnet)
    # #6155 — unknown, neither unseen nor answering.
    blind = await blind_address_ids(db, [r.id for r in rows])
    in_ipam_not_seen: list[dict] = []
    discovered_not_allocated: list[dict] = []
    status_mismatch: list[dict] = []

    for r in rows:
        seen_recent = r.last_seen_at is not None and r.last_seen_at >= stale_cutoff
        if r.id in blind and (not seen_recent or r.last_seen_method == "dhcp"):
            continue
        if r.status in allocated_states and not seen_recent:
            if not _in_ranges(int(ipaddress.ip_address(str(r.address))), not_probed):
                in_ipam_not_seen.append(_entry(r))
        elif r.status == "discovered":
            discovered_not_allocated.append(_entry(r))
        elif r.status == "available" and seen_recent:
            status_mismatch.append(_entry(r))

    return {
        "subnet_id": str(subnet.id),
        "network": str(subnet.network),
        "generated_at": now.isoformat(),
        "stale_minutes": stale_minutes,
        # Addresses of the subnet the latest sweep sent nothing to.
        "not_probed": sum(last - first + 1 for first, last in not_probed),
        "last_discovery_at": (
            subnet.last_discovery_at.isoformat() if subnet.last_discovery_at else None
        ),
        # The latest sweep when it did not finish; its results were discarded,
        # and the buckets rest on what was seen before it.
        "unfinished_sweep": (
            {
                "at": subnet.discovery_unfinished_at.isoformat(),
                "reason": unfinished,
            }
            if unfinished and subnet.discovery_unfinished_at
            else None
        ),
        "counts": {
            "in_ipam_not_seen": len(in_ipam_not_seen),
            "discovered_not_allocated": len(discovered_not_allocated),
            "status_mismatch": len(status_mismatch),
        },
        "in_ipam_not_seen": in_ipam_not_seen,
        "discovered_not_allocated": discovered_not_allocated,
        "status_mismatch": status_mismatch,
    }


__all__ = [
    "DISCOVERY_LOCK_NS",
    "MAX_SWEEP_HOSTS",
    "SweepResult",
    "build_reconciliation_report",
    "enumerate_hosts",
    "pack_ranges",
    "read_arp_table",
    "reconcile_subnet",
    "sweep_subnet",
]
