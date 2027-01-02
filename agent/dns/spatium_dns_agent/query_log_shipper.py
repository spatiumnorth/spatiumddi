"""Tails BIND9's query log file and ships batches to the control plane.

BIND9 writes to the file we configure in ``options.query_log_file``
when ``query_log_enabled`` is on (rendered into ``named.conf`` by
the control-plane template, default ``/var/log/named/queries.log``).
This thread follows the file like ``tail -F``, batches up to
``MAX_BATCH`` lines or ``BATCH_INTERVAL`` seconds (whichever comes
first), and POSTs to ``/api/v1/dns/agents/query-log-entries``.

The same file carries BIND9's zone-transfer lines (``xfer-out`` and
``security`` categories, #4495), whether or not query logging is on: the
renderer always defines the channel. They ride this shipper, its batching
and its outage spool unchanged; the control plane tells the shapes apart.

Resilience:

* If the file doesn't exist yet (operator hasn't enabled query
  logging) we sleep and re-check; no error spam.
* On rotation (BIND's ``versions 5 size 50m`` rotates the file when
  it grows past 50 MB) we detect the inode change and re-open.
* A batch the control plane does not accept is spooled to disk
  (``<state_dir>/spool/query_log/``, see :mod:`.spool`) instead of
  dropped, and replayed oldest-first once it answers again — including
  across an agent restart (#1077). Each batch carries a ``batch_id`` the
  control plane dedupes on, so re-sending the batch that was in flight
  when the outage began is safe. Spooled batches older than the control
  plane's log retention (``AGENT_SPOOL_LOG_MAX_AGE_HOURS``, default 24)
  are dropped at drain time and counted, since they would be pruned on
  arrival. ``AGENT_SPOOL_ENABLED=false`` restores the old drop-on-failure
  behaviour.
* We never block the daemon: after a failed POST the shipper backs off
  for ``BATCH_INTERVAL`` and appends straight to the spool, so a
  black-holed control plane costs a local disk write per batch rather
  than a connect timeout.
* Memory cap: the in-memory buffer only holds lines read but not yet
  flushed (to the control plane or the spool). It still trims to the
  most-recent half at ``MAX_BUFFER_LINES`` as a last-resort OOM guard,
  and every full batch is flushed on each tick so it should not fill.
"""

from __future__ import annotations

import os
import re
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

import httpx
import structlog

from .cache import load_config
from .config import AgentConfig
from .query_log_sampler import QueryLogSampler
from .spool import RETRY, Shipper, Spool

log = structlog.get_logger(__name__)

# Default file path — must match the BIND9 template's
# ``query_log_file`` default. Operators can override at the
# DNSServerOptions level, but the agent doesn't read DB state, so
# we rely on the default + an env override for dev / non-standard
# deployments.
DEFAULT_QUERY_LOG_PATH = "/var/log/named/queries.log"

# Tuning. Conservative — busy resolvers will batch up more often,
# quiet ones flush every 5 s with ~empty batches.
MAX_BATCH = 200
BATCH_INTERVAL = 5.0
MAX_BUFFER_LINES = 5_000
TAIL_POLL_INTERVAL = 0.5
FILE_WAIT_INTERVAL = 5.0
# Upper bound on batches flushed in one loop tick, so a large burst can't
# starve rotation checks / stop() for long.
MAX_FLUSHES_PER_TICK = MAX_BUFFER_LINES // MAX_BATCH
# How often the sampling rate is re-read from the cached bundle (#4730).
RATE_REFRESH_INTERVAL = 30.0


# named's ``security`` category (routed to this file for zone-transfer refusals,
# #4495) also carries every DENIED QUERY, bad TSIG signature and refused update:
# on a resolver under scan, orders of magnitude more lines than transfers. The
# control plane would discard them, but only after they crossed the wire and
# the outage spool, so they are dropped here, before the buffer. BIND has no
# narrower category for a refused transfer; what it logs under ``security``
# that is not about a transfer is never wanted. The category word is looked for
# only where named writes it, after the date and the time: named prints a ``:``
# in a query name as it is, so further on it can be part of the name asked for.
_SECURITY_NOISE_RE = re.compile(
    r"'[^']*' denied\b|request has invalid signature|^(?:\S+ ){0,2}security:"
)


def is_security_noise(line: str) -> bool:
    """True for a ``security``-category line that is not a zone transfer."""
    return "transfer" not in line and _SECURITY_NOISE_RE.search(line) is not None


# #5596 — the readiness probe asks this name from loopback every few seconds.
# BIND cannot filter its query log by name or client, so the shipper drops the
# probe's own lines: the health name AND a loopback client, never either alone.
# ``drivers.bind9.HEALTH_ZONE`` is the zone it is rendered as.
HEALTH_QNAME = "health.spatium.invalid"
_LOOPBACK_CLIENTS = {"127.0.0.1", "::1"}
# BIND: ``client @0x7f.. 127.0.0.1#43210 (health.spatium.invalid): ...``
# With views the probe is TSIG-signed, and named then writes
# ``127.0.0.1#36448/key spatium-health-1 (health.spatium.invalid)``; only a
# health key is accepted there, so a loopback query signed with any other key
# is still shipped.
_BIND_CLIENT = re.compile(r"\bclient\s+(?:@\S+\s+)?(\S+?)#\d+(/key\s+\S+)?\s+\(([^)]*)\)")
# PowerDNS: ``Remote 127.0.0.1:43210 wants 'health.spatium.invalid|TXT', ...``
_PDNS_CLIENT = re.compile(r"Remote\s+(\S+?)(?::\d+)?\s+(?:\S+\s+)*?wants\s+'([^|']*)\|")


def is_health_probe_line(line: str) -> bool:
    """True for a query-log line that is the readiness probe's own query."""
    if HEALTH_QNAME not in line.lower():
        return False
    m = _BIND_CLIENT.search(line)
    if m:
        key = m.group(2)
        if key is not None and not key.split()[-1].startswith("spatium-health-"):
            return False
        return _is_loopback_probe(m.group(1), m.group(3))
    m = _PDNS_CLIENT.search(line)
    if m:
        return _is_loopback_probe(m.group(1), m.group(2))
    return False


def _is_loopback_probe(client: str, qname: str) -> bool:
    return (
        client.strip("[]").lower() in _LOOPBACK_CLIENTS
        and qname.rstrip(".").lower() == HEALTH_QNAME
    )


class QueryLogShipper:
    """Tail thread + batching POST loop, single-threaded.

    Spun up as a daemon thread by the agent supervisor; ``stop()``
    sets a thread-safe event the loop checks between iterations.
    """

    def __init__(
        self,
        cfg: AgentConfig,
        token_ref: list[str],
        path: str | None = None,
        *,
        spool: Spool | None = None,
    ) -> None:
        self.cfg = cfg
        self.token_ref = token_ref
        self.path = Path(path or os.environ.get("DNS_QUERY_LOG_PATH") or DEFAULT_QUERY_LOG_PATH)
        self._stop = threading.Event()
        # #1077 — no spool given (tests, ad-hoc callers) means a disabled one:
        # a failed batch is dropped, exactly the pre-spool behaviour.
        if spool is None:
            spool = Spool(cfg.state_dir, "query_log", 0, enabled=False)
        self.shipper = Shipper(
            spool,
            self._post,
            event_prefix="dns_query_log_ship",
            retry_backoff_seconds=BATCH_INTERVAL,
        )
        self._buffer: list[str] = []
        # Parallel to ``_buffer``: True for a line kept regardless of sampling
        # (#4730). Shorter than the buffer is fine — missing means False.
        self._exact: list[bool] = []
        self.sampler = QueryLogSampler(1)
        self._rate_checked = 0.0
        self._last_flush = time.monotonic()
        self._fh: TextIO | None = None
        self._inode: int | None = None

    def stop(self) -> None:
        self._stop.set()

    def _refresh_rate(self) -> None:
        """Pick up the group's ``query_log_sample_rate`` from the cached bundle.

        Read from ``current.json`` rather than passed in: the shipper runs
        in its own thread and the bundle is already the agent's one copy of
        the group's options (and survives a control-plane outage). A missing
        or unreadable bundle leaves the rate where it was.
        """
        now = time.monotonic()
        if now - self._rate_checked < RATE_REFRESH_INTERVAL:
            return
        self._rate_checked = now
        try:
            bundle, _ = load_config(self.cfg.state_dir, records=False)
            rate = int(((bundle or {}).get("options") or {}).get("query_log_sample_rate") or 1)
        except (OSError, ValueError, TypeError):
            return
        if rate != self.sampler.rate:
            log.info("dns_query_log_sample_rate", rate=rate)
            # Lines already buffered were sampled at the OLD rate, but a batch
            # carries one rate for all its lines: ship them (and the counters
            # for them) before the new rate applies, or their weight is wrong.
            while self._buffer or self.sampler.has_counters():
                if self._flush() == RETRY and not self.shipper.spool.enabled:
                    break
            self.sampler.set_rate(rate)

    def _cp_client(self) -> httpx.Client:
        verify = self.cfg.httpx_verify()
        return httpx.Client(base_url=self.cfg.control_plane_url, verify=verify, timeout=15.0)

    def _open(self) -> bool:
        """Open the log file. Return True on success."""
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return False
        try:
            self._fh = self.path.open("r", encoding="utf-8", errors="replace")
        except OSError as exc:
            log.debug("dns_query_log_open_failed", path=str(self.path), error=str(exc))
            return False
        # Start at end so we don't ship the entire historical file
        # on first attach (e.g. after agent restart). Operators get
        # whatever happens *after* the agent comes up, which matches
        # how `tail -f` behaves.
        self._fh.seek(0, os.SEEK_END)
        self._inode = st.st_ino
        log.info("dns_query_log_attached", path=str(self.path), inode=self._inode)
        return True

    def _close(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            except OSError:
                pass
        self._fh = None
        self._inode = None

    def _check_rotation(self) -> None:
        """Detect file rotation (inode change) and re-open."""
        try:
            st = self.path.stat()
        except FileNotFoundError:
            self._close()
            return
        if self._inode is not None and st.st_ino != self._inode:
            log.info("dns_query_log_rotated", path=str(self.path))
            self._close()
            self._open()

    def _read_available(self) -> None:
        if self._fh is None:
            return
        while True:
            try:
                line = self._fh.readline()
            except OSError as exc:
                log.warning("dns_query_log_read_failed", error=str(exc))
                self._close()
                return
            if not line:
                break
            line = line.rstrip("\n")
            # Dropped before the sampler, so neither is counted as a query. A
            # zone-transfer line passes both and the sampler always ships it.
            if is_health_probe_line(line) or is_security_noise(line):
                continue
            for text, exact in self.sampler.process(line):
                # Trim runaway buffers (control plane unreachable).
                if len(self._buffer) >= MAX_BUFFER_LINES:
                    # Keep the most recent half — old lines are less
                    # actionable than new ones.
                    drop = MAX_BUFFER_LINES // 2
                    self._buffer = self._buffer[drop:]
                    self._exact = self._exact[drop:]
                    log.warning("dns_query_log_buffer_trimmed", dropped=drop)
                self._pad_exact()
                self._buffer.append(text)
                self._exact.append(exact)

    def _pad_exact(self) -> None:
        if len(self._exact) < len(self._buffer):
            self._exact.extend([False] * (len(self._buffer) - len(self._exact)))

    def _should_flush(self) -> bool:
        if not self._buffer and not self.sampler.has_counters():
            return False
        if len(self._buffer) >= MAX_BATCH:
            return True
        return (time.monotonic() - self._last_flush) >= BATCH_INTERVAL

    def _post(self, payload: dict) -> int:
        with self._cp_client() as c:
            resp = c.post(
                "/api/v1/dns/agents/query-log-entries",
                json=payload,
                headers={"Authorization": f"Bearer {self.token_ref[0]}"},
            )
        return resp.status_code

    def _flush(self) -> str:
        self._pad_exact()
        batch = self._buffer[:MAX_BATCH]
        exact = [i for i, flag in enumerate(self._exact[:MAX_BATCH]) if flag]
        self._buffer = self._buffer[MAX_BATCH:]
        self._exact = self._exact[MAX_BATCH:]
        payload: dict = {"lines": batch}
        if self.sampler.active or self.sampler.has_counters():
            # #4730: the rate the lines were sampled at, which of them stood
            # for one query rather than ``rate``, and the exact counters for
            # every query seen since the last batch (sampled out or not). All
            # of it rides the one batch, so a spool replay is one idempotent
            # unit (#1077).
            payload["sample_rate"] = self.sampler.rate
            payload["exact"] = exact
            counters = self.sampler.take_counters()
            if counters is not None:
                counters["at"] = datetime.now(UTC).isoformat()
                payload["counters"] = counters
        try:
            return self.shipper.ship(payload)
        finally:
            self._last_flush = time.monotonic()

    def run(self) -> None:
        log.info("dns_query_log_shipper_starting", path=str(self.path))
        while not self._stop.is_set():
            if self._fh is None:
                if not self._open():
                    # No log file (query logging turned off, or not created
                    # yet) must not strand a backlog spooled before it went
                    # away — the DHCP LogShipper drains here too.
                    if len(self.shipper.spool):
                        self.shipper.drain()
                    self._stop.wait(timeout=FILE_WAIT_INTERVAL)
                    continue
            self._refresh_rate()
            self._read_available()
            self._check_rotation()
            if self._should_flush():
                flushes = 0
                while self._should_flush() and flushes < MAX_FLUSHES_PER_TICK:
                    self._flush()
                    flushes += 1
            elif len(self.shipper.spool):
                # Idle tick with a backlog: drain it even when there is no
                # live traffic to carry it. Throttled by the shipper's
                # retry backoff while the control plane is still away.
                self.shipper.drain()
            self._stop.wait(timeout=TAIL_POLL_INTERVAL)
        # Final flush on shutdown so buffered lines reach the control plane
        # or the spool rather than dying with the process. Without a spool a
        # failed POST drops the batch, so stop at the first one rather than
        # paying a connect timeout per remaining batch during shutdown.
        while self._buffer or self.sampler.has_counters():
            if self._flush() == RETRY and not self.shipper.spool.enabled:
                break
        self._close()
        log.info("dns_query_log_shipper_stopped")


__all__ = ["QueryLogShipper", "DEFAULT_QUERY_LOG_PATH"]
