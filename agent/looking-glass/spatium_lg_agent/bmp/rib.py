"""What one router has told the station, and what the control plane still
has to hear.

The tables here are the source of truth for a BMP router's routes: the control
plane is brought up to date from them, so it can be unreachable for any length
of time without a spool. ``dirty`` holds the keys that changed since the last
accepted push; a key no longer in the table is a withdrawal.
"""

from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass, field
from typing import Any

from . import wire
from .wire import Attributes, Nlri

# Paths held across every router of the collector.
MAX_TOTAL_ROUTES = 2_000_000
MAX_NEIGHBOURS = 1000
# How long without a route before a table's initial dump counts as complete
# when the router sends no End-of-RIB for it.
QUIET_SECONDS = 60.0


class CapExceeded(Exception):
    pass


def over_router_limit(max_routes: int) -> str:
    return f"more than {max_routes} paths (the router's limit)"


def format_prefix(key: Nlri) -> str:
    afi, length, _path_id, address = key
    cls = ipaddress.IPv4Address if afi == wire.AFI_IPV4 else ipaddress.IPv6Address
    return f"{cls(address)}/{length}"


@dataclass
class Table:
    routes: dict[Nlri, Attributes] = field(default_factory=dict)
    dirty: set[Nlri] = field(default_factory=set)
    eor: set[int] = field(default_factory=set)
    last_rx: float = 0.0
    # A dump is being received: once complete and drained, tell the control
    # plane to drop what was not sent again since ``Neighbour.since``.
    sweep_pending: bool = True
    last_sweep: float = 0.0


@dataclass
class Neighbour:
    key: tuple[int, str, str]
    asn: int = 0
    local_asn: int = 0
    bgp_id: str | None = None
    vrf_name: str | None = None
    up: bool = True
    up_at: float = field(default_factory=time.monotonic)
    down_reason: str | None = None
    last_resync: float = float("-inf")
    deconfigured: bool = False
    address_families: list[str] = field(default_factory=list)
    add_path: frozenset[int] = frozenset()
    tables: dict[str, Table] = field(default_factory=dict)
    # Control-plane row id, and the server time its tables are current from.
    peer_id: str | None = None
    since: str | None = None
    # Bumped whenever the tables are thrown away, so a push in flight knows.
    epoch: int = 0

    def reset_tables(self) -> None:
        self.tables = {}
        self.since = None
        self.epoch += 1

    def resync(self) -> None:
        """Send every table again and sweep what is left over."""
        self.since = None
        self.epoch += 1
        for table in self.tables.values():
            table.dirty = set(table.routes)
            table.sweep_pending = True

    def dump_complete(self, view: str, now: float) -> bool:
        table = self.tables[view]
        wanted = {
            wire.AFI_IPV4 if f.startswith("ipv4") else wire.AFI_IPV6
            for f in self.address_families
        }
        if wanted and wanted <= table.eor:
            return True
        return now - max(table.last_rx, self.up_at) >= QUIET_SECONDS


class Budget:
    """Paths held by every router of the collector."""

    def __init__(self, limit: int = MAX_TOTAL_ROUTES) -> None:
        self.limit = limit
        self.used = 0


class RouterRib:
    """The neighbours of one BMP session."""

    def __init__(self, views: frozenset[str], max_routes: int, budget: Budget) -> None:
        self.views = views
        self.max_routes = max_routes
        self.budget = budget
        self.neighbours: dict[tuple[int, str, str], Neighbour] = {}
        self.route_count = 0
        self.stats: dict[str, int] = {}
        # Attribute sets are shared by many routes.
        self._attrs: dict[Attributes, Attributes] = {}

    def count(self, name: str, n: int = 1) -> None:
        self.stats[name] = self.stats.get(name, 0) + n

    def clear(self) -> None:
        # A push in flight holds these objects: mark them so it stops.
        for nb in self.neighbours.values():
            self._drop_tables(nb)
            nb.up = False
        self.neighbours = {}
        self._attrs = {}

    def _drop_tables(self, nb: Neighbour) -> None:
        held = sum(len(t.routes) for t in nb.tables.values())
        self.route_count -= held
        self.budget.used -= held
        nb.reset_tables()

    def _neighbour(self, peer: wire.PeerHeader) -> Neighbour | None:
        nb = self.neighbours.get(peer.key)
        if nb is None:
            if len(self.neighbours) >= MAX_NEIGHBOURS:
                self.count("too_many_neighbours")
                return None
            nb = self.neighbours[peer.key] = Neighbour(
                peer.key,
                asn=peer.asn,
                bgp_id=peer.bgp_id,
                address_families=[],
            )
        return nb

    def peer_up(self, peer: wire.PeerHeader, up: wire.PeerUp) -> None:
        nb = self._neighbour(peer)
        if nb is None:
            return
        # Loc-RIB may be announced once per address family (RFC 9069 section
        # 6.1.1): add to it rather than starting over.
        again = peer.peer_type == wire.PEER_LOC_RIB and nb.up and nb.address_families
        if again:
            nb.address_families = sorted(
                set(nb.address_families) | set(up.address_families())
            )
            nb.add_path |= up.add_path_families(peer.peer_type)
        else:
            self._drop_tables(nb)
            nb.address_families = up.address_families()
            nb.add_path = up.add_path_families(peer.peer_type)
            nb.up_at = time.monotonic()
        # Every table starts out, even if the router sends nothing for it: that
        # is what clears the routes it had before.
        for view in self.views:
            if (view == "loc_rib") == (peer.peer_type == wire.PEER_LOC_RIB):
                nb.tables.setdefault(view, Table())
        nb.up = True
        nb.deconfigured = False
        nb.down_reason = None
        nb.asn = peer.asn
        nb.bgp_id = peer.bgp_id
        nb.local_asn = up.sent.asn
        nb.vrf_name = up.vrf_name or nb.vrf_name

    def peer_down(self, peer: wire.PeerHeader, reason: int, words: str) -> None:
        nb = self._neighbour(peer)
        if nb is None:
            return
        # Peer Down withdraws everything the peer had (section 4.9).
        self._drop_tables(nb)
        nb.up = False
        nb.down_reason = words
        nb.deconfigured = reason == 5

    def route_monitoring(self, peer: wire.PeerHeader, body: bytes) -> None:
        if peer.adj_rib_out:
            self.count("adj_rib_out_ignored")
            return
        view = peer.view
        if view not in self.views:
            self.count("view_not_enabled")
            return
        nb = self._neighbour(peer)
        if nb is None:
            return
        if not nb.up:
            self.count("routes_for_down_peer")
            return
        if not nb.address_families:
            # Routes without a Peer Up: keep them, assume nothing.
            nb.address_families = ["ipv4-unicast"]
        update = wire.parse_route_monitoring(
            body, add_path=nb.add_path, two_byte_as=peer.two_byte_as
        )
        if update.unsupported_family:
            self.count("unsupported_family")
        if update.treat_as_withdraw:
            self.count("treat_as_withdraw")
        table = nb.tables.get(view)
        if table is None:
            table = nb.tables[view] = Table()
        table.last_rx = time.monotonic()
        if update.end_of_rib is not None:
            table.eor.add(update.end_of_rib)
        for key in update.withdrawn:
            if table.routes.pop(key, None) is not None:
                self.route_count -= 1
                self.budget.used -= 1
                table.dirty.add(key)
        for key, attrs in update.announced:
            attrs = self._attrs.setdefault(attrs, attrs)
            previous = table.routes.get(key)
            if previous is None:
                if self.route_count >= self.max_routes:
                    raise CapExceeded(over_router_limit(self.max_routes))
                if self.budget.used >= self.budget.limit:
                    raise CapExceeded(f"the collector holds {self.budget.limit} paths")
                self.route_count += 1
                self.budget.used += 1
            elif previous == attrs:
                continue
            table.routes[key] = attrs
            table.dirty.add(key)
        # A control plane that is away must not let churn grow the change set
        # without bound: past this, resend the tables instead.
        if len(table.dirty) > 2 * len(table.routes) + 10_000:
            nb.resync()
        if len(self._attrs) > 1000 and len(self._attrs) > 2 * self.route_count:
            self._prune_attributes()

    def _prune_attributes(self) -> None:
        live = {
            a: a
            for nb in self.neighbours.values()
            for t in nb.tables.values()
            for a in t.routes.values()
        }
        self._attrs = live

    def view_counts(self, nb: Neighbour) -> dict[str, int]:
        return {view: len(t.routes) for view, t in nb.tables.items()}


# The control plane's limit on each list of a route. A BGP attribute can carry
# more; refusing the whole batch for that would stall the sync.
_MAX_LIST = 4096


def route_entry(key: Nlri, attrs: Attributes) -> dict[str, Any]:
    """The control plane's ``BMPRouteEntry``."""
    return {
        "prefix": format_prefix(key),
        "path_id": key[2],
        "next_hop": attrs.next_hop,
        "origin_asn": attrs.as_path[-1] if attrs.as_path else None,
        "as_path": list(attrs.as_path),
        "local_pref": attrs.local_pref,
        "med": attrs.med,
        "communities": list(attrs.communities[:_MAX_LIST]),
        "large_communities": list(attrs.large_communities[:_MAX_LIST]),
        "ext_communities": list(attrs.ext_communities[:_MAX_LIST]),
    }
