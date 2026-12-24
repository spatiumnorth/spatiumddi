"""Scan a subnet with nmap a part at a time, within the neighbour budget (#6130).

The worker usually reaches a LAN through its node, so the node asks ARP (or
neighbour discovery) for every address nmap probes, and holds an entry for each:
1024 by default, shared by the node and its pods. nmap given a whole /20 fills
that table, and then reports live addresses as down. So a subnet is handed to
nmap in parts, each one booked in the budget the discovery sweeps share
(``services.ipam.sweep_budget``, #6123), and the results are put back together.

A scan of one address takes one entry and is not booked.
"""

from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET
from collections.abc import Sequence

from app.services.ipam import sweep_budget

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

# Where nothing answers, nmap has no round-trip time to go by and slows down:
# up to 100 s for an empty /24. Given a whole subnet it learns from whoever does
# answer, which a part with nobody in it cannot. So a scan in several parts gets
# a floor, in packets a second. It is low on purpose: nmap sends at the floor
# whether or not the link keeps up, and at 500 a 128 kbit/s link lost hosts and
# open ports that a scan without it found. At 100 it found them all.
_PART_MIN_RATE = 100
# An operator who set the pace keeps it.
_PACE_OPTIONS = ("--min-rate", "--max-rate", "--scan-delay", "--max-scan-delay")
_PACE_OPTIONS += ("--max-parallelism",)
_SLOW_TIMING = frozenset({"0", "1", "2", "paranoid", "sneaky", "polite"})

# How much longer than a ping sweep's an answering address of a part is charged.
# nmap frees a whole part's addresses at once, and at ``ANSWERED_HOLD_S`` some
# of their entries are not reclaimable yet: the kernel marks an entry stale up
# to 45 s after its reply, its timer can run 2 s late, and only an entry
# unchanged for 5 s is given up. Measured at the slow end of that: a full /22
# lost 3 addresses at 50 s and none at 55 s.
_PART_EXTRA_HOLD_S = 5.0

# Port states that only a reply from the host can produce.
_REPLY_PORT_STATES = frozenset({"open", "closed", "unfiltered"})


def paced_network(argv: Sequence[str]) -> Network | None:
    """The subnet an nmap command line (target last) has to scan in parts, or
    None for a single address, a name, or ``-sL`` (which sends nothing)."""
    if "-sL" in argv or "/" not in argv[-1]:
        return None
    net = ipaddress.ip_network(argv[-1], strict=False)
    return net if net.num_addresses > 1 else None


def answered_hold() -> float:
    return sweep_budget.ANSWERED_HOLD_S + _PART_EXTRA_HOLD_S


def part_size() -> int:
    """Most addresses to hand nmap at once: a /24, or a quarter of the budget
    where that is larger (the appliance), to start nmap less often."""
    return max(sweep_budget.STEP, sweep_budget.table_share() // 4)


def rate_floor(argv: Sequence[str], net: Network) -> list[str]:
    """Options to add for a subnet that takes several parts."""
    if net.num_addresses <= part_size():
        return []
    for token, following in zip(argv, [*argv[1:], ""], strict=True):
        if token.split("=", 1)[0] in _PACE_OPTIONS:
            return []
        if token.startswith("-T") and (token[2:] or following) in _SLOW_TIMING:
            return []
    return ["--min-rate", str(_PART_MIN_RATE)]


def part_targets(net: Network, offset: int, count: int) -> list[str]:
    """nmap targets for ``count`` addresses of ``net`` from ``offset``."""
    first = net.network_address + offset
    return [str(n) for n in ipaddress.summarize_address_range(first, first + (count - 1))]


def describe(net: Network, offset: int, count: int) -> str:
    first = net.network_address + offset
    return f"{first} - {first + (count - 1)}"


def _replied(host: ET.Element) -> bool:
    """Whether an ``<host>`` element shows the address answered anything."""
    status = host.find("status")
    if status is None or status.get("state") != "up":
        return False
    if status.get("reason") != "user-set":
        return True
    # ``-Pn`` calls every address up: look for a port that replied.
    states = [e.get("state") for e in host.findall("ports/port/state")]
    states += [e.get("state") for e in host.findall("ports/extraports")]
    return any(s in _REPLY_PORT_STATES for s in states)


def answered_count(xml_str: str | None, open_only: bool = False) -> int | None:
    """How many addresses of one part answered, None when nmap's XML cannot
    say (it was killed or crashed). With ``--open`` nmap leaves out every host
    that has no open port, so only its host count says who answered."""
    if not xml_str:
        return None
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return None
    listed = sum(1 for host in root.findall("host") if _replied(host))
    stats = root.find("runstats/hosts")
    if open_only and stats is not None:
        return max(listed, int(stats.get("up", "0")))
    return listed


class MergedXml:
    """The parts' ``-oX`` documents as one: the first one's header, every
    part's hosts and whole-scan script results, the host counts and run times
    added up, and the last one's end."""

    def __init__(self) -> None:
        self._root: ET.Element | None = None
        self._elapsed = 0.0

    def add(self, xml_str: str | None) -> None:
        if not xml_str:
            return
        try:
            root = ET.fromstring(xml_str)
        except ET.ParseError:
            return  # a part nmap did not finish writing
        finished = root.find("runstats/finished")
        if finished is not None:
            self._elapsed += float(finished.get("elapsed") or 0)
        if self._root is None:
            self._root = root
            return
        stats = self._root.find("runstats")
        at = list(self._root).index(stats) if stats is not None else len(self._root)
        for child in root:
            if child.tag in ("prescript", "host", "postscript"):
                self._root.insert(at, child)
                at += 1
        total, more = self._root.find("runstats/hosts"), root.find("runstats/hosts")
        if total is not None and more is not None:
            for key in ("up", "down", "total"):
                total.set(key, str(int(total.get(key, "0")) + int(more.get(key, "0"))))
        end = self._root.find("runstats/finished")
        if end is not None and finished is not None:
            end.attrib.clear()
            end.attrib.update(finished.attrib)

    def text(self, args: str, error: str | None = None) -> str | None:
        """The document. ``args`` is the command line of the whole scan and
        ``error`` says why it does not cover all of it."""
        if self._root is None:
            return None
        self._root.set("args", args)
        end = self._root.find("runstats/finished")
        hosts = self._root.find("runstats/hosts")
        if end is not None:
            elapsed = f"{self._elapsed:.2f}"
            end.set("elapsed", elapsed)
            if hosts is not None:
                end.set(
                    "summary",
                    f"Nmap done at {end.get('timestr', '')}; {hosts.get('total')} IP addresses "
                    f"({hosts.get('up')} hosts up) scanned in {elapsed} seconds",
                )
            if error is not None:
                end.set("exit", "error")
                end.set("errormsg", error)
        body = ET.tostring(self._root, encoding="unicode")
        return f'<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n{body}\n'

    def hosts_up(self) -> int:
        """nmap's own count: with ``--open`` not every host up is listed."""
        return self._hosts("up")

    def hosts_total(self) -> int:
        """The addresses nmap says it scanned: 0 when it could use no target."""
        return self._hosts("total")

    def _hosts(self, key: str) -> int:
        if self._root is None:
            return 0
        stats = self._root.find("runstats/hosts")
        return int(stats.get(key, "0")) if stats is not None else 0


__all__ = [
    "MergedXml",
    "answered_count",
    "answered_hold",
    "describe",
    "paced_network",
    "part_size",
    "part_targets",
    "rate_floor",
]
