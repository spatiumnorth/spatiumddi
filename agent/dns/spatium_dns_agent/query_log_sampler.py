"""1-in-N sampling of the query log with exact counters (#4730).

At high query rates shipping every line makes the control plane's query-log
table (and the outage spool) the largest thing in the install. The sampler
runs on the agent, in front of the shipper's buffer, so the volume cost is
cut where it is paid:

* Every query line is **counted** (total, qtype, rcode, client, name) whether
  or not it is shipped, so the control plane can still say how many queries
  there were. The counters travel in the same batch as the sampled rows, which
  makes them exactly as idempotent as the rows (one ``batch_id``, #1077).
* One query line in ``rate`` is shipped. The choice is a counter, not a random
  draw: deterministic, no RNG state, and an unbiased 1/N for any traffic mix.
* Some lines are **always kept**, whatever the rate: response-policy (RPZ)
  hits and any other line that is not a plain query or response, and the
  query/response pair of every SERVFAIL or REFUSED answer. A query that was
  sampled out is held briefly so an error that arrives on its response line
  can still bring the question with it.

``rate <= 1`` is a transparent pass-through that counts nothing, so a group
that never turns sampling on ships exactly what it shipped before.

BIND9 ``queries`` / ``responses`` lines and PowerDNS ``wants '<qname>|<qtype>'``
lines are understood; PowerDNS has no response line, so it has no rcode
counter and no error carve-out.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from typing import Any

#: RCODEs whose query is always shipped (the issue's "errors" rule).
ALWAYS_KEEP_RCODES = frozenset({"SERVFAIL", "REFUSED"})

#: Distinct keys held per dimension while an interval accumulates. A scan of
#: random names must not grow the agent's memory; keys past the cap are counted
#: under ``OTHER`` instead.
MAX_KEYS_PER_DIM = 5_000
#: Keys per dimension shipped each interval (the rest are summed into ``OTHER``).
SHIP_TOP_KEYS = 100
OTHER = "_other"

#: Sampled-out / kept queries remembered so a response line can find its query.
_PENDING_CAP = 4_096

_QUERY_SEP = re.compile(r":\s+query:\s+", re.IGNORECASE)
_RESPONSE_SEP = re.compile(r":\s+response:\s+", re.IGNORECASE)
_CLIENT = re.compile(r"client\s+(?:@0x[0-9a-fA-F]+\s+)?(?P<ip>[0-9A-Fa-f.:]+)#(?P<port>\d+)")
_PDNS = re.compile(
    r"\bRemote\s+(?P<ip>\S+)\s+wants\s+'(?P<qname>[^|']{1,255})\|(?P<qtype>[A-Za-z0-9\-]{1,16})'"
)

_Key = tuple[str, str, str, str]


def _norm_name(name: str) -> str:
    return name.rstrip(".").lower()[:255] or "."


def _pdns_addr(token: str) -> str:
    """The address of a pdns source token (``ip:port``, ``[v6]:port``, bare v6)."""
    if token.startswith("["):
        return token[1 : token.find("]")] if "]" in token else token
    if token.count(":") == 1:
        return token.partition(":")[0]
    return token


class QueryLogSampler:
    """Decides which lines ship and counts every query line."""

    def __init__(self, rate: int = 1) -> None:
        self.rate = max(1, int(rate))
        self._n = 0
        # key -> the query line, for queries sampled OUT (can still be rescued
        # by an error response) and the set of keys sampled IN (their response
        # ships with them).
        self._held: OrderedDict[_Key, str] = OrderedDict()
        self._kept: OrderedDict[_Key, None] = OrderedDict()
        self._reset_counters()

    # -- configuration ---------------------------------------------------

    def set_rate(self, rate: int) -> None:
        self.rate = max(1, int(rate))
        if self.rate <= 1:
            self._held.clear()
            self._kept.clear()

    @property
    def active(self) -> bool:
        return self.rate > 1

    # -- counters --------------------------------------------------------

    def _reset_counters(self) -> None:
        self._total = 0
        self._dims: dict[str, dict[str, int]] = {"qtype": {}, "rcode": {}, "client": {}, "name": {}}

    def _bump(self, dim: str, key: str) -> None:
        d = self._dims[dim]
        if key in d:
            d[key] += 1
        elif len(d) < MAX_KEYS_PER_DIM or dim in ("qtype", "rcode"):
            d[key] = 1
        else:
            d[OTHER] = d.get(OTHER, 0) + 1

    def has_counters(self) -> bool:
        return self._total > 0 or bool(self._dims["rcode"])

    def take_counters(self) -> dict[str, Any] | None:
        """Everything counted since the last call, or ``None`` if nothing was."""
        if not self.has_counters():
            return None
        out: dict[str, Any] = {"total": self._total}
        for dim, counts in self._dims.items():
            if not counts:
                continue
            if dim in ("qtype", "rcode"):
                out[dim] = dict(counts)
                continue
            ranked = sorted(
                ((k, v) for k, v in counts.items() if k != OTHER), key=lambda kv: kv[1], reverse=True
            )
            kept = dict(ranked[:SHIP_TOP_KEYS])
            rest = sum(v for _, v in ranked[SHIP_TOP_KEYS:]) + counts.get(OTHER, 0)
            if rest:
                kept[OTHER] = rest
            out[dim] = kept
        self._reset_counters()
        return out

    # -- the decision ----------------------------------------------------

    @staticmethod
    def _parse_bind_query(line: str) -> tuple[_Key, str, str, str] | None:
        parts = _QUERY_SEP.split(line, maxsplit=1)
        if len(parts) != 2:
            return None
        head, body = parts
        m = _CLIENT.search(head)
        fields = body.split()
        if m is None or len(fields) < 3:
            return None
        qname, qtype = fields[0], fields[2]
        return (m["ip"], m["port"], qname, qtype), m["ip"], qname, qtype

    @staticmethod
    def _parse_bind_response(line: str) -> tuple[_Key, str] | None:
        parts = _RESPONSE_SEP.split(line, maxsplit=1)
        if len(parts) != 2:
            return None
        head, body = parts
        m = _CLIENT.search(head)
        fields = body.split()
        if m is None or len(fields) < 4:
            return None
        return (m["ip"], m["port"], fields[0], fields[2]), fields[3].upper()

    def _remember(self, store: OrderedDict, key: _Key, value: Any) -> None:
        store[key] = value
        store.move_to_end(key)
        while len(store) > _PENDING_CAP:
            store.popitem(last=False)

    def process(self, line: str) -> list[tuple[str, bool]]:
        """Return the ``(line, exact)`` pairs to ship for ``line``.

        ``exact`` marks a line kept regardless of sampling (it stands for one
        query, not ``rate``). The list is empty when the line is sampled out,
        and may hold two entries when an error response rescues its query.
        """
        if not self.active:
            return [(line, False)]

        if "response:" in line:
            parsed = self._parse_bind_response(line)
            if parsed is not None:
                key, rcode = parsed
                self._bump("rcode", rcode)
                if key in self._kept:
                    del self._kept[key]
                    return [(line, False)]
                held = self._held.pop(key, None)
                if held is not None and rcode in ALWAYS_KEEP_RCODES:
                    return [(held, True), (line, True)]
                return []

        q = self._parse_bind_query(line)
        if q is not None:
            key, ip, qname, qtype = q
        else:
            m = _PDNS.search(line) if " wants '" in line else None
            if m is None:
                # RPZ hits, banners, anything that is not a plain query: not
                # sampled, not counted.
                return [(line, True)]
            ip = _pdns_addr(m["ip"])
            key, qname, qtype = (ip, "", m["qname"], m["qtype"]), m["qname"], m["qtype"]

        self._total += 1
        self._bump("qtype", qtype.upper())
        self._bump("client", ip)
        self._bump("name", _norm_name(qname))
        keep = self._n % self.rate == 0
        self._n += 1
        if keep:
            self._remember(self._kept, key, None)
            return [(line, False)]
        self._remember(self._held, key, line)
        return []


__all__ = ["QueryLogSampler", "ALWAYS_KEEP_RCODES", "OTHER"]
