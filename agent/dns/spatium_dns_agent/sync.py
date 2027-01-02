"""Config long-poll loop + op execution.

Hits GET /dns/agents/config with If-None-Match; on 200 applies the new
bundle (atomic disk swap, daemon-specific reload) and dispatches any
pending_record_ops through the active driver. On 304 it just loops back.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx
import structlog

from . import blocklist_stream, features
from .admin_pusher import push_rendered_config
from .apply_guard import (
    BOOT_HOLD_MAX_WAIT_SECONDS,
    SETTLE_SECONDS,
    SYNC_FIRST_AFTER_DEATHS,
    ApplyGuard,
)
from .bootstrap import reauth_generation, reauthenticate
from .cache import (
    commit_config,
    drop_held_bundle,
    hold_bundle,
    load_config,
    load_held_bundle,
    load_previous_config,
    save_config,
)
from .config import AgentConfig
from .config_apply import (
    PHASE_RELOAD,
    PHASE_VALIDATE,
    REASON_DAEMON_DIED,
    REASON_OOM,
    STATUS_NO_PREVIOUS,
    STATUS_OK,
    STATUS_REVERT_FAILED,
    STATUS_REVERTED,
    ApplyStatus,
    ConfigApplyError,
    Quarantine,
    truncate_error,
)
from .drivers.base import SERIAL_UNREAD, DriverBase, HeldZone, holds_render
from .fetch import OPS_ONLY_HEADER, get_config
from .instance import (
    AGENT_INSTANCE,
    AGENT_INSTANCE_HEADER,
    DUPLICATE_INSTANCE_BACKOFF,
    DUPLICATE_INSTANCE_HEADER,
)
from .oom_watch import OomWatch, is_oom_status

log = structlog.get_logger(__name__)

# #2042 / #2044 — ``AGENT_INSTANCE`` (imported from ``instance``) names this
# process on every config poll; re-exported here for older callers.

# #2044 — ``DUPLICATE_INSTANCE_HEADER`` / ``DUPLICATE_INSTANCE_BACKOFF``
# (imported from ``instance``, shared with registration since #2219).


#: #5596 — how long the first stamp of a boot waits for the daemon to serve
#: (BIND loading a large RPZ set). Past it the marker stays unstamped and the
#: next successful sync tries again; the pod simply stays not-Ready meanwhile.
READY_WAIT_SECONDS = float(os.environ.get("DNS_READY_WAIT_SECONDS", "300"))


def clear_ready_marker(state_dir: Path) -> None:
    """Remove ``<state_dir>/.ready`` at agent start (#5596).

    The marker is this boot's claim, not the previous run's: on a hostPath
    state dir a restarted pod used to inherit it and be Ready on any reply at
    all, before this boot had applied anything. Mirrors the DHCP agent's."""
    marker = state_dir / ".ready"
    try:
        marker.unlink()
    except FileNotFoundError:
        pass  # never stamped, or already gone: nothing to take back
    except OSError:
        log.exception("ready_marker_clear_failed", path=str(marker))


def _touch_ready_marker(
    state_dir: Path,
    driver: DriverBase | None = None,
    wait_s: float | None = None,
) -> bool:
    """Stamp ``<state_dir>/.ready`` after this boot's first successful apply.

    Returns True once the marker exists. The K8s readiness / startup probes
    exec ``spatium-dns-ready``, which needs the marker AND a correct answer
    from the daemon. Caller MUST only invoke after a successful
    fetch + persist + driver-apply; a failed sync must not flip readiness
    true. With a ``driver`` the stamp also waits (bounded, ``wait_s`` or
    ``READY_WAIT_SECONDS``) for ``driver.wait_until_serving`` — for BIND that
    is named having loaded its zones, RPZ policy zones included (#5596). When
    that times out the marker is withheld and False is returned; the caller
    keeps retrying (``SyncLoop.retry_ready_marker``), because a control plane
    that is down sends no further apply to retry on. Once stamped this is a
    no-op. A marker write that races a filesystem error is logged and reads
    as not stamped.
    """
    marker = state_dir / ".ready"
    if marker.exists():
        return True
    if driver is not None and not driver.wait_until_serving(
        READY_WAIT_SECONDS if wait_s is None else wait_s
    ):
        log.warning("ready_marker_withheld_daemon_not_serving")
        return False
    try:
        marker.touch(exist_ok=True)
    except OSError:
        log.exception("ready_marker_touch_failed", path=str(marker))
        return False
    return True


# #1854 — how often the DNSSEC state of signed zones is re-read between
# structural reloads. BIND's key-state transitions run on TTL-scale timers
# (an hour and up on the default policy), so minutes are plenty.
DNSSEC_REFRESH_SECONDS = 300.0
# #2835 — how often a driver that can read back what its daemon serves
# (``periodic_served_serials``) is asked between changes. Named also moves a
# zone's serial through updates this agent never sent (a third party's RFC
# 2136 client, a DNSSEC key event on a signed zone); nothing else reports
# those, and the zone would read in sync at a serial no longer served. A
# secondary's transfer is the same (#4065): named takes a newer serial, or a
# first one, with no apply here.
SERVED_REPORT_SECONDS = 60.0
# #4732 — how often a secondary's refresh / expiry state is re-read and posted.
# A full snapshot each time: the expiry moves on every refresh, and the control
# plane reads a report older than a few of these as a silent agent.
SECONDARY_REPORT_SECONDS = 120.0
# #5025 — while record ops are still being drained the sweep waits (it ran on
# the sync loop between pages and cost about 22 s of every page at 20,000
# zones), but never longer than this: a zone named moved some other way is
# still reported within this bound, drain or no drain. The sweep that does run
# leaves out the zones an op touched since the last one — their serial was read
# back and reported by the op itself.
SERVED_REPORT_MAX_DEFER_SECONDS = 600.0

# What ``_applied_in_batches`` yields for an op no batch covered.
_UNBATCHED = object()

# #4041 — between two tries for block list entries that could not be had, and
# how many in a row before the server row says so.
BLOCKLIST_RETRY_SECONDS = 5.0
BLOCKLIST_FAILURES_REPORTED = 3

# #2309 — how often the key directory is re-checked between structural
# applies, so a zone's key files go when its grace period ends.
DNSSEC_KEY_PRUNE_SECONDS = 3600.0

# #1934 — the re-read interval while a signed zone's key set is still
# settling: right after a structural reload or pod start (BIND generates the
# keys a few seconds AFTER it loads the zone, and a re-keyed zone — #1855 —
# serves its new key only then), after the keys changed, when BIND could not
# be asked yet, or when the control plane did not take the report. The slow
# cadence above is for a quiet zone; using it here left the control plane
# showing the old key (and a DS made from it) for a full interval.
DNSSEC_SETTLE_SECONDS = 20.0

# #1968 — how many polls a startup apply's served-serial report is retried on
# before it is dropped (see ``SyncLoop._flush_boot_report``).
BOOT_REPORT_MAX_ATTEMPTS = 10

# #2019 — the read timeout of the first fetch while a cached bundle is held
# back at startup. That fetch carries no If-None-Match, so the control plane
# answers at once; waiting the long-poll's minute would leave the server dark
# for a minute longer when it is unreachable.
BOOT_FETCH_TIMEOUT = 20.0

# #2241 — the clock a startup hold is timed on (``BOOT_HOLD_MAX_WAIT_SECONDS``).
# Its own name so a test can move it without moving every other monotonic
# reading in the process (the apply guard's settle window among them).
_hold_clock = time.monotonic


def _ack(op: dict[str, Any], result: str, message: str | None = None) -> dict[str, Any]:
    """One op ack. Echoes the page's ``dispatch`` stamp when it has one
    (#1232), so the control plane can tell a late ack for an earlier dispatch
    from this one and not charge a failure twice."""
    ack: dict[str, Any] = {"op_id": op["op_id"], "result": result}
    if message is not None:
        ack["message"] = message
    if "dispatch" in op:
        ack["dispatch"] = op["dispatch"]
    return ack


def _serial_later(new: int, old: int) -> bool:
    """RFC 1982 serial arithmetic: ``new`` is later than ``old``."""
    return 0 < (new - old) % 2**32 < 2**31


def _view_names(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    """The bundle's views reduced to their names (#4053)."""
    return [{"name": v.get("name")} for v in bundle.get("views") or [] if v.get("name")]


def _zone_key(name: Any) -> str:
    """A zone name as the zone-state bookkeeping keys it: the bundle names
    zones with the trailing dot, and nothing here depends on whether an op
    does."""
    return str(name or "").rstrip(".")


def _note_reached(reached: dict[str, int], op: dict[str, Any]) -> None:
    """Note the serial an applied op brought its zone to (#1373).

    Each op carries ``target_serial``, the zone's serial after the change it
    makes. Ops are paged oldest first; the latest serial wins either way."""
    zone, target = _zone_key(op.get("zone_name")), op.get("target_serial")
    if not zone or not isinstance(target, int) or isinstance(target, bool):
        return
    prev = reached.get(zone)
    if prev is None or _serial_later(target, prev):
        reached[zone] = target


# Starts the error of an apply that landed with zones left unserved: refused by
# the daemon (#1280) or held back by BIND9's zone check (#1403). The control
# plane has no "partial" status (it reports ``reverted``), so the chip, banner
# and ``agent_config_rejected`` alert read this prefix to say what really
# happened: nothing rolled back, every other zone served. Mirrored in
# backend/app/services/agents/config_apply.py and frontend/src/lib/configApply.ts.
PARTIAL_APPLY_PREFIX = "partial apply: "


def _partial_apply_error(held: Sequence[HeldZone], refused: Sequence[str]) -> str:
    """The operator-facing account of the zones an apply left unserved.

    ``held``: zones the BIND9 zone check held back (#1403). ``refused``: zones
    or records the daemon refused, one ``"<zone>: <reason>"`` each (#1280,
    and per record on Technitium, #1608).
    No driver produces both today; if one ever did, both are named here.
    """
    parts: list[str] = []
    # A zone held for its name (#3843) was never checked or refused by anything:
    # no change to its data will load it, so it is worded apart from the zones
    # named-checkzone refused (#1403).
    for group, lead in (
        ([h for h in held if not h.name_hold and not h.unsigned], "named-checkzone refused {count}, held back until the data loads"),
        ([h for h in held if h.name_hold], "the agent holds back {count} whose name is too long for its files"),
        ([h for h in held if h.unsigned], "BIND9 cannot sign {count} with a TTL over one day, served unsigned until every TTL is 86400 or less"),
    ):
        if not group:
            continue
        zones = "; ".join(
            f"{h.zone}{f' (view {h.view})' if h.view else ''}: {h.reason} ("
            + (
                "served unsigned"
                if h.unsigned
                else "still served from its last good copy"
                if h.served
                else "not served"
            )
            + ")"
            for h in group
        )
        noun = "zone file" if lead.startswith("named") else "zone"
        count = f"a {noun}" if len(group) == 1 else f"{len(group)} {noun}s"
        parts.append(
            lead.format(count=count)
            + f"; every other change in this config is live: {zones}"
        )
    if refused:
        parts.append(
            f"the daemon refused {len(refused)} item(s); everything else is served: "
            + "; ".join(refused)
        )
    return truncate_error(PARTIAL_APPLY_PREFIX + "; and ".join(parts))


def _freeze(obj: Any) -> bytes:
    """Keep ``obj`` as one compact JSON ``bytes`` object (#2223).

    State that outlives a poll but was derived from the bundle must not
    reference the bundle's own objects: the allocator returns memory to the
    system only an arena at a time, and an arena holding a single survivor
    stays resident. One large ``bytes`` is allocated outside those arenas.
    """
    return json.dumps(obj, separators=(",", ":")).encode()


def _thaw(frozen: bytes | None) -> Any:
    return None if frozen is None else json.loads(frozen)


class SyncLoop:
    # Class default so a loop built without __init__ (tests) reads "not known".
    _live_etag: str | None = None
    _retire_held = False
    # #7311 — see ``_bootstrap_apply``.
    _cache_etag: str | None = None
    # #5025 — see ``_report_served_serials``.
    _draining = False
    _served_deferred_since: float | None = None
    _ops_touched_zones: set[str] | None = None
    # #4041 — polls in a row whose block list entries could not be had.
    _blocklist_failures = 0
    #: #6011 — the BIND9 signature watch; None for every other driver.
    dnssec_guard: Any = None

    def __init__(
        self,
        cfg: AgentConfig,
        token_ref: list[str],
        driver: DriverBase,
        heartbeat: Any,
        oom_watch: OomWatch | None = None,
    ):
        self.cfg = cfg
        self.token_ref = token_ref
        self.driver = driver
        self._ready_pending = False
        self._fetch_lock = threading.Lock()
        self._fetching = False
        self.heartbeat = heartbeat
        self._stop = threading.Event()
        self._current_etag: str | None = None
        # Tracks the structural-only fingerprint of the last applied bundle.
        # We re-render config + reload the daemon only when this changes.
        # Record-only changes rotate the full etag (so we get 200 not 304)
        # but leave structural_etag alone — the agent then drains record ops
        # via RFC 2136 over loopback without bouncing the daemon.
        self._current_structural_etag: str | None = None
        # #4564 — full etag of the bundle whose structure the daemon runs, or
        # None when that is not known to be any one bundle (a failed apply, a
        # revert). ``_current_etag`` is not it: a quarantined bundle is parked
        # on its etag while the last-known-good serves. See
        # ``_confirm_live_bundle``.
        self._live_etag: str | None = None
        # #7311 — etag of the cached bundle the daemon was rendered from at
        # startup, until the control plane says it is current or another one is
        # rendered. The cache can be any age: an appliance engine switched back
        # in Fleet (the other engine's agent acked the ops meanwhile, for the
        # same server row), a rolled-back or restored state directory. A newer
        # bundle's records then reach the daemon by no op, and in a group
        # without views they move no structural etag, so it is rendered whole.
        self._cache_etag: str | None = None
        # structural_etag of the bundle _apply_with_revert is applying, so a
        # failure is quarantined by structure (#2647).
        self._applying_structural: str | None = None
        # #1373 — the serial last reported per zone (zone-state), so the late
        # retry of an older op can never report a zone backwards.
        # Frozen between polls (#2223), see ``_reported_serials`` below.
        self._reported_serials = {}
        # #1968 — a bundle applied at startup (the cached one, or the
        # last-known-good) whose served serials have not been reported yet.
        # A driver that can move a zone to a serial of its own (PowerDNS
        # floors it above the one it served) changes what is served on that
        # apply, and the control plane only adopts it from a report; with no
        # structural change pending, nothing else would send one. Reported at
        # the top of the next polls until it lands.
        self._boot_report_bundle = None
        self._boot_report_attempts = 0
        # #2835 — the next periodic served-serial read; the first one waits a
        # full interval, since startup and every apply report on their own.
        self._served_report_at = time.monotonic() + SERVED_REPORT_SECONDS
        self._secondary_report_at = time.monotonic() + SECONDARY_REPORT_SECONDS
        # #882 — last-known-good revert. ``quarantine`` remembers an etag
        # whose apply failed so we stop re-applying it every poll;
        # ``apply_status`` is what the heartbeat reports upward.
        self._quarantine = Quarantine(self.cfg.state_dir)
        self.apply_status = ApplyStatus()
        # True while the live bundle applied with zones the daemon refused or
        # the zone check held back (see ``_report_partial_apply``). Those zones
        # stay unserved until the next structural apply, so a record-op-only
        # poll must not read the degraded verdict as stale and clear it.
        self._zones_refused = False
        self.heartbeat.config_apply = self.apply_status
        # #6011 — the warning this loop raised for what the BIND9 signature
        # watch (set by the supervisor) could not repair.
        self._unsigned_status: ApplyStatus | None = None
        self._rerender_wanted = threading.Event()
        self._resign_wanted: set[tuple[str, str | None]] = set()
        self._resign_lock = threading.Lock()
        # #1854 — the bundle last applied structurally, so the DNSSEC state
        # (DS + per-key) can be re-read between reloads. BIND moves a key's
        # DS from not-submittable to submittable hours after signing, and
        # withdraws the old one at the end of a rollover, with no config
        # change in between; reading only after a reload would freeze both.
        self._dnssec_bundle = None
        self._dnssec_reported: list[dict[str, Any]] | None = None
        self._dnssec_refresh_at = 0.0
        # #1934 — consecutive reads that ended unsettled (a report, a refused
        # report, an unreadable zone); drives the settling backoff.
        self._dnssec_settle_streak = 0
        # #2309 — the signed zones of the last bundle that applied and was
        # committed; ``None`` until one has, and again after a failed apply.
        self._key_prune_bundle: dict[str, Any] | None = None
        self._key_prune_at = 0.0
        # #1725 — the supervisor's; ``None`` in tests that build a loop
        # directly. Only read on a failed apply, to name an OOM kill.
        self.oom_watch = oom_watch
        # #2052 — the re-registration this loop last caught up with.
        self._reauth_gen = reauth_generation()

        # #2019 — the death-during-apply marker. Read before anything is
        # applied: a process that died with it armed counts a death of the
        # bundle it names, whatever killed it.
        self._guard = ApplyGuard(self.cfg.state_dir)
        died = self._guard.startup()
        # #2019 — set while the cached bundle is held back at startup because
        # the daemon died on it: ``(bundle, etag, deaths)``. Resolved by the
        # first bundle that applies (fetched, cached or last-known-good).
        # #2223 — ``bundle`` is the path of an on-disk copy (``hold_bundle``),
        # read back only when the hold has to serve it: kept in memory, it sat
        # beside the control plane's bundle through the whole first fetch and
        # parse, two bundles at once, at exactly the moment a restarted agent
        # is most likely to be killed for its memory. The parsed bundle is
        # kept only when the copy could not be written.
        self._boot_hold: tuple[Path | dict[str, Any], str, int] | None = None
        # True once the hold put the last-known-good bundle live offline.
        self._boot_hold_on_previous = False
        # Whether the last ``_handle_apply_failure`` re-applied the previous
        # bundle (so something is live again), for the hold to read.
        self._revert_landed = False
        # #2241 — when the hold began (``_hold_clock``), and whether the
        # max-wait fallback has been announced. See ``_boot_hold_max_wait``.
        self._boot_hold_since: float | None = None
        self._boot_hold_max_wait_logged = False

        # Preload cached bundle (offline-operation guarantee)
        bundle, etag = load_config(self.cfg.state_dir)
        deaths = self._guard.deaths_for(etag) if bundle is not None else 0
        if bundle is not None and etag and deaths >= SYNC_FIRST_AFTER_DEATHS:
            # #2019 — the daemon died while this bundle was being applied, or
            # just after: re-applying it here, before the sync thread exists,
            # is what kept a server crash-looping after the operator removed
            # the cause. Ask the control plane first (the first poll). Only
            # deaths the agent WATCHED quarantine it (``apply_guard`` module
            # doc): an unexplained end of the process can be a power cut.
            if self._guard.condemned(etag) and (died == etag or self._quarantine.etag != etag):
                self._quarantine.record(etag, self._death_reason(etag, deaths))
            self._begin_boot_hold(bundle, etag, deaths)
            self._boot_hold_since = _hold_clock()
            return

        # #882 — a restart must not re-break the daemon with the same bundle
        # that failed before it. ``current.json`` is what the control plane
        # last SENT, which is not necessarily what worked; if that bundle is
        # quarantined, boot from the last-known-good instead.
        booting_from_previous = False
        if bundle is not None and self._quarantine.blocks(etag):
            prev_bundle, prev_etag = load_previous_config(self.cfg.state_dir)
            # #2019 — "the last-known-good" can be the very bundle that is
            # quarantined (it applied, was committed, and the daemon died a
            # moment later), and then it is no fallback at all.
            if prev_bundle is not None and self._previous_usable(prev_etag, etag, before_sync=True):
                log.warning(
                    "bootstrap_skipping_quarantined_bundle",
                    failed_etag=etag,
                    booting_etag=prev_etag,
                    reason=self._quarantine.reason,
                )
                self.apply_status = ApplyStatus(
                    status=STATUS_REVERTED,
                    etag=prev_etag,
                    failed_etag=etag,
                    error=self._quarantine.reason,
                )
                self.heartbeat.config_apply = self.apply_status
                bundle, etag = prev_bundle, prev_etag
                booting_from_previous = True
        if bundle is not None:
            self._bootstrap_apply(bundle, etag, booting_from_previous)

    def _bootstrap_apply(
        self,
        bundle: dict[str, Any],
        etag: str | None,
        booting_from_previous: bool,
        before_sync: bool = True,
    ) -> bool:
        """Apply a cached bundle with no control plane involved. True if live.

        The startup path, and (#2019) the offline end of a startup hold, where
        ``before_sync`` is False: the control plane has been asked already."""
        self._current_etag = etag
        self._live_etag = None
        try:
            self._guarded_apply(bundle, etag)
            self._live_etag = etag
            self._current_structural_etag = self._applied_fingerprint(bundle)
            self._cache_etag = etag or ""
            if not booting_from_previous:
                # Zones refused or held back are reported, not reverted —
                # see ``_report_partial_apply`` — and the bundle is still
                # committed: everything else in it is being served. Otherwise
                # ``ok``, which (#2019) also replaces a startup hold's verdict
                # when the held cache is applied after all.
                self._report_applied(etag)
                # #882 — ``current`` demonstrably works, so it becomes the
                # bundle we fall back TO. Skipped when we booted from
                # ``previous``: committing there would copy the still-bad
                # ``current.json`` over the only good config we have.
                commit_config(self.cfg.state_dir, etag or "")
                self._prune_dnssec_keys(bundle)
            self._note_running()
            # #296 A2 — warm-restart readiness. The hostPath cache carries
            # the bundle we just successfully re-applied; the marker tells
            # the K8s readinessProbe this pod is ready to serve without
            # waiting for the next control-plane long-poll round-trip.
            self._stamp_ready()
            self._dnssec_bundle = bundle
            self._arm_boot_report(bundle)
            log.info("dns_agent_bootstrap_from_cache", etag=etag)
            # #170 Wave C1 — fleet-upgrade / reboot / SNMP / NTP
            # trigger-file writes moved to the supervisor's
            # heartbeat loop. The DNS service container drops its
            # host bind mounts (``/etc/spatiumddi-host``,
            # ``/boot/efi-host``, ``/var/lib/spatiumddi-host/
            # release-state``, ``/run/udev``) in C1 so it can no
            # longer write the trigger surface anyway; the
            # supervisor's appliance-state module is the single
            # producer.
            # Push the rendered tree once at bootstrap so operators
            # get a Config-tab snapshot the moment the agent comes
            # up — without this, the snapshot only lands on the
            # next structural reload (could be hours away on a
            # quiet group).
            try:
                push_rendered_config(self.cfg, self.token_ref[0])
            except Exception:
                log.exception("rendered_config_bootstrap_push_failed")
            return True
        except Exception as e:
            # #882 — the cached bundle itself no longer applies. Quarantine
            # it and fall back, rather than leaving the daemon on whatever
            # half-state the failed apply produced.
            log.exception("bootstrap_cache_apply_failed")
            if booting_from_previous:
                # It was the last-known-GOOD bundle that just failed, not
                # ``current`` — ``etag`` was rebound to ``prev_etag`` above.
                # Do NOT quarantine it: that would overwrite the record
                # naming the bundle which actually broke us, un-quarantining
                # the poison pill so the next poll applies it again.
                self.apply_status = ApplyStatus(
                    status=STATUS_REVERT_FAILED,
                    etag=None,
                    failed_etag=self._quarantine.etag,
                    error=truncate_error(str(e)),
                )
                self.heartbeat.config_apply = self.apply_status
                log.error(
                    "bootstrap_last_known_good_apply_failed",
                    failed_etag=self._quarantine.etag,
                    previous_etag=etag,
                )
            else:
                if etag:
                    self._quarantine.record(
                        etag,
                        truncate_error(str(e)),
                        structural=bundle.get("structural_etag") if bundle else None,
                    )
                self._bootstrap_fallback(etag, e, before_sync=before_sync)
            self._note_running()
            return False

    def _confirm_live_bundle(self) -> None:
        """Tell the driver the control plane vouches for the live bundle (#4564).

        Reached only from an answer of the control plane's in this poll: a 304
        for the bundle that is live, or a 200 whose structure is live. Never
        from the cache at startup, a revert, or a boot-hold fallback, so what
        the driver does here (PowerDNS deletes the zones the bundle dropped)
        cannot happen while the control plane is unreachable."""
        try:
            self.driver.control_plane_confirmed()
        except Exception:
            log.exception("control_plane_confirmed_hook_failed")
        self._report_retire_hold()

    def _report_retire_hold(self) -> None:
        """Surface a held zone-retire pass (#4564) as a warning on the server row.

        Same channel as a partial apply (``reverted`` + the partial prefix, a
        degraded daemon echo), since nothing here is a failure to revert and
        the status vocabulary has no warning of its own. Cleared when a later
        pass no longer holds."""
        msg = getattr(self.driver, "retire_warning", None)
        if msg:
            error = truncate_error(PARTIAL_APPLY_PREFIX + msg)
            self._retire_held = True
            self._zones_refused = True
            self.apply_status = ApplyStatus(
                status=STATUS_REVERTED,
                etag=self._live_etag,
                failed_etag=self._live_etag,
                phase=PHASE_RELOAD,
                error=error,
            )
            self.heartbeat.config_apply = self.apply_status
            self.heartbeat.daemon_status = {
                **self.heartbeat.daemon_status,
                "status": "degraded",
                "reason": f"config_apply_{STATUS_REVERTED}: {error}",
            }
        elif self._retire_held:
            self._retire_held = False
            self._zones_refused = False
            self.apply_status = ApplyStatus(status=STATUS_OK, etag=self._live_etag)
            self.heartbeat.config_apply = self.apply_status
            reason = str(self.heartbeat.daemon_status.get("reason") or "")
            if reason.startswith("config_apply_"):
                self.heartbeat.daemon_status = {"status": "ok"}

    def _report_unsigned_zones(self) -> None:
        """Say on the server row that a signed zone is served unsigned (#6011).

        Same channel as a held retire pass (``reverted`` + the partial prefix),
        only for zones a re-sign did not repair, and never over a verdict about
        a config apply."""
        zones = tuple(getattr(self.dnssec_guard, "unsigned", ()) or ())
        ours = self._unsigned_status is not None and self.apply_status is self._unsigned_status
        if zones and (ours or self.apply_status.healthy):
            error = truncate_error(
                f"{PARTIAL_APPLY_PREFIX}{len(zones)} signed zone(s) served without DNSSEC "
                "signatures, and re-signing did not repair them (restart this DNS server): "
                + ", ".join(zones)
            )
            if ours and self.apply_status.error == error:
                return
            self.apply_status = self._unsigned_status = ApplyStatus(
                status=STATUS_REVERTED,
                etag=self._live_etag,
                failed_etag=self._live_etag,
                phase=PHASE_RELOAD,
                error=error,
            )
            self.heartbeat.config_apply = self.apply_status
            self.heartbeat.daemon_status = {
                **self.heartbeat.daemon_status,
                "status": "degraded",
                "reason": f"config_apply_{STATUS_REVERTED}: {error}",
            }
        elif not zones and ours:
            self.apply_status = ApplyStatus(status=STATUS_OK, etag=self._live_etag)
            self._unsigned_status = None
            self.heartbeat.config_apply = self.apply_status
            reason = str(self.heartbeat.daemon_status.get("reason") or "")
            if reason.startswith("config_apply_"):
                self.heartbeat.daemon_status = {"status": "ok"}

    def _running_etag(self) -> str:
        """The bundle the daemon runs, ``""`` when that is no one bundle."""
        if self._live_etag:
            return self._live_etag
        # A revert put the previous bundle back (or never left it).
        status = self.apply_status
        if status.status == STATUS_REVERTED and status.etag != status.failed_etag:
            return status.etag or ""
        return ""

    def _note_running(self) -> None:
        """Tell the heartbeat what the agent runs (#7660). Called only once an
        apply is over, so it never names a bundle still being loaded."""
        report = getattr(self.heartbeat, "report_running", None)
        if not callable(report):
            return
        report(
            {
                "running_etag": self._running_etag(),
                # Held back (#1403): the rest of the bundle runs, the zone's
                # copy in another view too. A zone only served unsigned (#6541)
                # does serve its records.
                "unserved_zones": [
                    {"zone": zone, "view": view or None}
                    for zone, view in sorted(
                        {
                            (h.zone, h.view or "")
                            for h in self.driver.held_back
                            if not h.unsigned
                        }
                    )
                ],
            }
        )

    def request_rerender(self) -> None:
        """Apply the next bundle in full though nothing in it changed (#6011):
        the render also depends on the keys on disk."""
        self._rerender_wanted.set()

    def request_resign(self, zones: list[tuple[str, str | None]]) -> None:
        """Have the next turn of this loop sign ``zones`` again from their raw
        copies (#6011). Done here, so it cannot run into an apply."""
        with self._resign_lock:
            self._resign_wanted.update(zones)

    def _take_resign(self) -> None:
        with self._resign_lock:
            zones, self._resign_wanted = self._resign_wanted, set()
        if not zones:
            return
        try:
            self.driver.resign_from_raw(sorted(zones, key=str))  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001 — the watch asks again
            log.exception("dnssec_resign_failed")
        finally:
            if self.dnssec_guard is not None:
                self.dnssec_guard.resigned(sorted(zones, key=str))

    def applied_zones(self) -> tuple[dict[str, Any] | None, list[str]]:
        """The zones last applied and the view names, for the signature watch."""
        return self._dnssec_bundle, [str(v["name"]) for v in self._applied_views]

    def _guarded_apply(self, bundle: dict[str, Any], etag: str | None) -> None:
        """``driver.apply_config`` under the #2019 death-during-apply marker.

        Armed (persisted) before the apply, so a process killed during it, or
        during the settle window after it, leaves a death for the next start
        to count. A failure the apply RAISES is #882's to handle and disarms."""
        self._guard.arm(etag)
        try:
            self.driver.apply_config(bundle)
        except BaseException:
            self._guard.disarm()
            raise
        self._guard.applied()

    def _previous_usable(
        self,
        prev_etag: str | None,
        failed_etag: str | None,
        *,
        before_sync: bool = False,
    ) -> bool:
        """Whether the last-known-good bundle is a fallback for ``failed_etag``.

        Not when it IS the failing bundle, and not when the daemon was seen to
        die on it (#2019): ``previous`` is committed as soon as an apply
        returns, so a bundle that is killed a moment later can be both.

        ``before_sync``: at startup, before the control plane has been asked,
        any death at all disqualifies it, the same rule that holds the cached
        bundle back (re-applying a bundle that preceded a kill before syncing
        is #2019 itself). After a sync attempt an unwatched death (it may have
        been a power cut) does not: a server serving its last-known-good beats
        a dark one, and if that bundle is the killer the next start holds it."""
        if prev_etag is not None and prev_etag == failed_etag:
            return False
        if self._guard.condemned(prev_etag):
            return False
        return not before_sync or self._guard.deaths_for(prev_etag) == 0

    def _death_reason(self, etag: str, deaths: int) -> str:
        times = "once" if deaths == 1 else f"{deaths} times"
        watched = self._guard.observed_for(etag)
        seen = ""
        if watched:
            seen = f" (the agent saw it exit {'once' if watched == 1 else f'{watched} times'})"
        oom = ""
        if self._guard.died_oom_killed or (self.oom_watch is not None and self.oom_watch.record):
            oom = (
                " (the container's OOM killer: the daemon ran out of memory under "
                "its limit; large RPZ blocklists are the usual cause, see "
                "docs/features/DNS.md 8.0)"
            )
        return truncate_error(
            f"the DNS daemon died {times} while this bundle was being applied or "
            f"within {int(SETTLE_SECONDS)} s of it{seen}{oom}"
        )

    def _death_cause(self) -> dict[str, Any]:
        """``reason`` / ``memory_limit_bytes`` for a verdict about the death
        the startup counted (#3552): ``oom`` when the agent has evidence the
        OOM killer did it, otherwise ``daemon_died`` (cause unknown here; the
        control plane names it OOM when the kubelet saw one)."""
        if self._guard.died_oom_killed:
            return {"reason": REASON_OOM, "memory_limit_bytes": self._guard.oom_limit_bytes}
        return {"reason": REASON_DAEMON_DIED}

    def _report_boot_hold(self, status: ApplyStatus) -> None:
        self.apply_status = status
        self.heartbeat.config_apply = status
        # The ``config_apply_`` prefix is load-bearing (#1067): see
        # ``_handle_apply_failure``.
        self.heartbeat.daemon_status = {
            **self.heartbeat.daemon_status,
            "status": "degraded",
            "reason": f"config_apply_{status.status}: {status.error}",
        }

    def _begin_boot_hold(self, bundle: dict[str, Any], etag: str, deaths: int) -> None:
        """Hold the cached bundle back at startup (#2019).

        The daemon must not come up on it either: ``start_daemon`` launches
        from the live rendered tree, which is that bundle's. It is set aside,
        so the start defers (#1056) until a bundle applies and launches it."""
        held = hold_bundle(self.cfg.state_dir, etag)
        self._boot_hold = (held if held is not None else bundle, etag, deaths)
        self._set_aside_live_tree()
        reason = self._death_reason(etag, deaths)
        self._report_boot_hold(
            ApplyStatus(
                status=STATUS_NO_PREVIOUS,
                etag=None,
                failed_etag=etag,
                phase=PHASE_RELOAD,
                **self._death_cause(),
                error=truncate_error(
                    f"{reason}; held back at startup, so the server is not serving "
                    "until the control plane sends a bundle"
                    + (
                        " (it is quarantined: re-applied only on the backoff)"
                        if self._guard.condemned(etag)
                        else " (re-applied from the cache if the control plane "
                        "cannot be reached, or sends no bundle within "
                        f"{int(BOOT_HOLD_MAX_WAIT_SECONDS)} s)"
                    )
                ),
            )
        )
        log.warning(
            "bootstrap_cache_held_after_daemon_death",
            etag=etag,
            deaths=deaths,
            quarantined=self._guard.condemned(etag),
        )

    def _set_aside_live_tree(self) -> None:
        live = self.cfg.state_dir / "rendered"
        # The empty one a start makes must not replace a tree already held: a
        # start killed during a hold left the zones' only copies there (#6147).
        if not holds_render(live):
            return
        held = self.cfg.state_dir / "rendered.held"
        try:
            if held.exists():
                shutil.rmtree(held)
            live.rename(held)
        except OSError:
            log.exception("bootstrap_set_aside_rendered_failed", path=str(live))

    def _end_boot_hold(self) -> None:
        if self._boot_hold is None:
            return
        log.info(
            "bootstrap_hold_resolved",
            held_etag=self._boot_hold[1],
            live_etag=self.apply_status.etag,
        )
        self._boot_hold = None
        self._boot_hold_on_previous = False
        shutil.rmtree(self.cfg.state_dir / "rendered.held", ignore_errors=True)
        drop_held_bundle(self.cfg.state_dir)

    def _held_bundle(self, held: Path | dict[str, Any]) -> dict[str, Any] | None:
        """The held bundle, read back from its on-disk copy (#2223)."""
        if isinstance(held, dict):
            return held
        bundle = load_held_bundle(held)
        if bundle is None:
            log.error("bootstrap_held_bundle_unreadable", path=str(held))
        return bundle

    def _boot_hold_fallback(self, failed_etag: str | None = None) -> None:
        """No usable bundle from the control plane while the cache is held.

        Reached offline (unreachable, or not answering 200 — a 401/404 too,
        while ``reauthenticate`` registers again, #2182), when the control
        plane is serving the held bundle itself and that bundle is
        quarantined, and (``failed_etag``) when the control plane's own bundle
        failed to apply: the hold set the live tree aside, so without this the
        server would sit dark on a failure the cache would have survived.
        Non-negotiable #5 decides what serves meanwhile:

        * not condemned (fewer than two deaths the agent watched, however many
          unexplained ones): the cached bundle. An unexplained death can be a
          power cut or a node lost mid-apply, and a healthy server must not
          stay dark over it.
        * condemned: the last-known-good one when it is a different bundle the
          daemon was not seen to die on; otherwise the cached bundle again,
          but only on the quarantine's backoff (60 s, 5 min, then 15 min), so a
          bundle that does not fit costs one crash per interval, not a
          crash loop, and the server is not left with no config forever.
        """
        hold = self._boot_hold
        if hold is None or self._boot_hold_on_previous:
            return
        held, etag, deaths = hold
        # Condemned by watched deaths, or quarantined by an apply of it that
        # failed and was caught since (not to be retried on every offline poll).
        if not self._guard.condemned(etag) and self._quarantine.etag != etag:
            bundle = self._held_bundle(held)
            if bundle is None:
                return
            if failed_etag is None:
                log.warning("bootstrap_hold_applying_cache_offline", etag=etag, deaths=deaths)
                if self._bootstrap_apply(
                    bundle, etag, booting_from_previous=False, before_sync=False
                ):
                    self._end_boot_hold()
                return
            # The control plane's bundle is what ``current.json`` holds now, so
            # the held one serves as a revert: not committed, not ``ok``.
            failure = self.apply_status
            status = ApplyStatus(
                status=STATUS_REVERTED,
                etag=etag,
                failed_etag=failed_etag,
                phase=failure.phase,
                error=failure.error,
            )
            log.warning(
                "bootstrap_hold_reverting_to_cache",
                held_etag=etag,
                failed_etag=failed_etag,
            )
            if self._bootstrap_apply(bundle, etag, booting_from_previous=True, before_sync=False):
                self._report_boot_hold(status)
                self._end_boot_hold()
            return
        prev_bundle, prev_etag = load_previous_config(self.cfg.state_dir)
        if (
            prev_bundle is not None
            and prev_etag != failed_etag
            and self._previous_usable(prev_etag, etag)
        ):
            status = ApplyStatus(
                status=STATUS_REVERTED,
                etag=prev_etag,
                failed_etag=etag,
                phase=PHASE_RELOAD,
                error=self._quarantine.reason or self._death_reason(etag, deaths),
            )
            self.apply_status = status
            self.heartbeat.config_apply = status
            if self._bootstrap_apply(
                prev_bundle, prev_etag, booting_from_previous=True, before_sync=False
            ):
                self._report_boot_hold(status)
                self._boot_hold_on_previous = True
                log.warning(
                    "bootstrap_hold_serving_last_known_good",
                    held_etag=etag,
                    live_etag=prev_etag,
                )
            return
        if self._quarantine.retry_due():
            log.warning(
                "bootstrap_hold_retrying_quarantined_cache",
                etag=etag,
                failures=self._quarantine.failures,
            )
            bundle = self._held_bundle(held)
            if bundle is not None and self._bootstrap_apply(
                bundle, etag, booting_from_previous=False, before_sync=False
            ):
                self._end_boot_hold()

    def _boot_hold_max_wait(self) -> None:
        """Serve the held cache once the control plane has had long enough (#2241).

        The hold asks the control plane first and serves the cache only when it
        cannot be reached. A control plane that answers but cannot produce a
        bundle (the renders OOM-killed or timed out at scale, a long-poll that
        only ever ends in 304, a re-registration backing off) never reads as
        unreachable, and kept the #2240 scale lab's servers dark for hours on a
        valid cache. Past ``BOOT_HOLD_MAX_WAIT_SECONDS`` it counts as
        unreachable: every poll from then on goes through the offline fallback,
        until something is live. Nothing is started here: the apply launches
        the deferred daemon (#1056), and a bundle that arrives later is applied
        by the normal path as a reload.

        A bundle the daemon was SEEN to die on twice is never re-applied by
        this path, not even on the quarantine's backoff: the control plane is
        reachable, so the operator's fix can still arrive, and a timer must not
        start a crash loop on the bundle that caused it. Only a different
        last-known-good may serve; with none the server stays down, and the
        backoff retry stays where #882 / #2019 put it (an unreachable control
        plane).
        """
        hold = self._boot_hold
        if hold is None or self._boot_hold_on_previous:
            return
        since = self._boot_hold_since
        if since is None:
            return
        waited = _hold_clock() - since
        if waited < BOOT_HOLD_MAX_WAIT_SECONDS:
            return
        etag = hold[1]
        condemned = self._guard.condemned(etag)
        usable_previous = not condemned or self._previous_serves_hold(etag)
        if not condemned:
            serving = "cache"
        elif usable_previous:
            serving = "last_known_good"
        else:
            serving = "nothing: the cache is condemned and there is no other last-known-good"
        if not self._boot_hold_max_wait_logged:
            self._boot_hold_max_wait_logged = True
            log.warning(
                "bootstrap_hold_max_wait_elapsed_applying_cache",
                etag=etag,
                waited_s=int(waited),
                max_wait_s=int(BOOT_HOLD_MAX_WAIT_SECONDS),
                serving=serving,
            )
        if not usable_previous:
            return
        self._boot_hold_fallback()
        if self._boot_hold is not None and self.apply_status.status == STATUS_REVERTED:
            # The held cache failed to apply and ``_bootstrap_fallback`` put the
            # last-known-good live instead: the hold is now served by it, as
            # after the fallback's own last-known-good branch. Without this the
            # next poll would apply (and reload) the same bundle again.
            self._boot_hold_on_previous = True

    def _previous_serves_hold(self, held_etag: str) -> bool:
        """Whether the last-known-good could serve in place of a condemned hold.

        Checked before ``_boot_hold_fallback`` is asked, because when it cannot
        that method retries the condemned bundle itself once its backoff is
        due, which the max-wait path must never do. The etag is read first so
        an unusable ``previous`` is not parsed on every poll.

        A ``previous`` with no etag (a missing or empty ``previous.etag``, as
        agents upgraded in the field can carry) does not serve: nothing says it
        is not the condemned bundle itself, and ``_boot_hold_fallback`` would
        not use it either (it compares the etag with ``failed_etag``, None
        here) but fall through to retrying the condemned bundle."""
        cfg_dir = self.cfg.state_dir / "config"
        etag_path = cfg_dir / "previous.etag"
        try:
            prev_etag = etag_path.read_text().strip() if etag_path.exists() else None
        except OSError:
            return False
        if not prev_etag or not self._previous_usable(prev_etag, held_etag):
            return False
        prev_bundle, _ = load_previous_config(self.cfg.state_dir)
        return prev_bundle is not None

    def _bootstrap_fallback(
        self, failed_etag: str | None, exc: BaseException, *, before_sync: bool = True
    ) -> None:
        """Boot from the last-known-good bundle after ``current`` failed (#882).

        Only reached at startup, where there is no running daemon to protect
        — so unlike the steady-state revert this is about getting the server
        answering at all, on the newest config that is known to work.
        """
        prev_bundle, prev_etag = load_previous_config(self.cfg.state_dir)
        if prev_bundle is None or not self._previous_usable(
            prev_etag, failed_etag, before_sync=before_sync
        ):
            self.apply_status = ApplyStatus(
                status=STATUS_NO_PREVIOUS,
                etag=None,
                failed_etag=failed_etag,
                error=truncate_error(str(exc)),
            )
            self.heartbeat.config_apply = self.apply_status
            log.error("bootstrap_no_last_known_good", failed_etag=failed_etag)
            return
        try:
            self._guarded_apply(prev_bundle, prev_etag)
        except Exception as revert_exc:
            self.apply_status = ApplyStatus(
                status=STATUS_REVERT_FAILED,
                etag=None,
                failed_etag=failed_etag,
                error=truncate_error(f"{exc} (revert also failed: {revert_exc})"),
            )
            self.heartbeat.config_apply = self.apply_status
            log.exception("bootstrap_last_known_good_apply_failed")
            return
        self._current_etag = prev_etag
        self._current_structural_etag = self._applied_fingerprint(prev_bundle)
        self._cache_etag = prev_etag or ""
        self._arm_boot_report(prev_bundle)
        self.apply_status = ApplyStatus(
            status=STATUS_REVERTED,
            etag=prev_etag,
            failed_etag=failed_etag,
            error=truncate_error(str(exc)),
        )
        self.heartbeat.config_apply = self.apply_status
        self._stamp_ready()
        log.warning(
            "bootstrap_from_last_known_good",
            failed_etag=failed_etag,
            booted_etag=prev_etag,
        )

    # #2029 — ``_dnssec_bundle`` keeps only what a DNSSEC re-read needs. It
    # used to hold the whole applied bundle until the next structural apply
    # replaced it, so every fetch parsed the new bundle while the old one —
    # blocklist entries and all, ~500 MB for 1.4M RPZ entries — was still
    # alive: the agent briefly held two bundles. The collectors read each
    # zone's name, type and DNSSEC flag; zone records and the blocklists are
    # dropped here, so the previous bundle is freed as soon as the poll that
    # applied it returns.
    #
    # #2223 — and it is kept frozen (``_freeze``), not as the zone dicts
    # themselves. Those dicts and their values were allocated by the parse,
    # in among the bundle's records, so the few that outlived the poll held
    # on to nearly every allocator arena the bundle had used: with 20,000
    # zones the agent's RSS stayed ~370 MB above its working set between
    # polls, though the bundle itself had been freed. Each read thaws a copy.
    @property
    def _dnssec_bundle(self) -> dict[str, Any] | None:
        return _thaw(self._dnssec_frozen)

    @_dnssec_bundle.setter
    def _dnssec_bundle(self, bundle: dict[str, Any] | None) -> None:
        if bundle is None:
            self._dnssec_frozen: bytes | None = None
            self._applied_views: list[dict[str, Any]] = []
            return
        self._dnssec_frozen = _freeze(
            {
                "zones": [
                    {k: v for k, v in zone.items() if k != "records"}
                    for zone in bundle.get("zones") or []
                ],
            }
        )
        # #4053 — the view names alone (a few short strings), for the startup
        # report's read-back after a re-registration.
        self._applied_views = _view_names(bundle)

    # #1373 / #2223 — the serial last reported per zone. One entry per zone,
    # created while the bundle that carried it is still alive, so it pins the
    # bundle's memory exactly as ``_dnssec_bundle`` did. Read and written a
    # few times a poll, never per record, so thawing a copy is cheap.
    @property
    def _reported_serials(self) -> dict[str, int]:
        return _thaw(self._reported_frozen) or {}

    @_reported_serials.setter
    def _reported_serials(self, serials: dict[str, int]) -> None:
        self._reported_frozen: bytes | None = _freeze(serials) if serials else None

    # #1968 / #2223 — the startup report needs each zone's name and serial
    # only, and may wait several polls for the control plane (a slow API is
    # exactly when a restarted agent has to wait). It kept the whole applied
    # bundle meanwhile, records included, so the next fetch parsed a second
    # one beside it. Frozen like ``_dnssec_bundle``, for the same reason.
    @property
    def _boot_report_bundle(self) -> dict[str, Any] | None:
        return _thaw(self._boot_report_frozen)

    @_boot_report_bundle.setter
    def _boot_report_bundle(self, bundle: dict[str, Any] | None) -> None:
        if bundle is None:
            self._boot_report_frozen: bytes | None = None
            return
        self._boot_report_frozen = _freeze(
            {
                # #4053 — ``served_zone_serials`` picks what to read back from
                # named by each zone's ``type`` and by the bundle's views; with
                # neither kept, a secondary was read as a primary and a group
                # with views as one without.
                "zones": [
                    {
                        "name": zone.get("name"),
                        "serial": zone.get("serial"),
                        # Absent stays absent: it reads as "primary".
                        **({"type": zone["type"]} if "type" in zone else {}),
                    }
                    for zone in bundle.get("zones") or []
                ],
                "views": _view_names(bundle),
            }
        )

    def stop(self) -> None:
        self._stop.set()

    def _begin_fetch(self) -> bool:
        """Mark the control-plane long-poll as started. False once a stop was
        requested: no new fetch begins, so nothing new starts after the stop."""
        with self._fetch_lock:
            if self._stop.is_set():
                return False
            self._fetching = True
            return True

    def _end_fetch(self) -> None:
        with self._fetch_lock:
            self._fetching = False

    def wait_quiescent(self, thread: threading.Thread, timeout_s: float) -> bool:
        """Wait for the sync thread to be idle: parked in the long-poll (it holds
        nothing), or gone. True when it is; False if ``timeout_s`` ran out while
        it was still working (an apply that overran). Used by the supervisor's
        exit so a SIGTERM never cuts a render, the directory swap or a cache
        write in half (#5596)."""
        deadline = time.monotonic() + timeout_s
        while True:
            with self._fetch_lock:
                if self._fetching:
                    return True
            if not thread.is_alive():
                return True
            if time.monotonic() >= deadline:
                log.warning("sync_still_applying_at_exit", waited_s=timeout_s)
                return False
            time.sleep(0.05)

    def _arm_boot_report(self, bundle: dict[str, Any]) -> None:
        """Queue the served-serial report for a bundle applied at startup.

        Only for a driver that reads back what it serves
        (``served_zone_serials``): its serials can differ from the bundle's.
        A driver without the hook serves the bundle's serials, which the
        control plane already has."""
        if callable(getattr(self.driver, "served_zone_serials", None)):
            self._boot_report_bundle = bundle
            self._boot_report_attempts = 0

    def _flush_boot_report(self) -> None:
        """Report the serials the startup apply left served (#1968).

        Retried at the top of each poll until a report lands: right after the
        apply the daemon may still be starting (an unreadable API reports
        nothing) and the control plane may not be reachable yet. Bounded, so a
        group whose zones the server never reports (forward zones only) does
        not read the API on every poll forever. Re-sending is harmless: the
        control plane's adoption only moves forward."""
        bundle = self._boot_report_bundle
        if bundle is None:
            return
        self._boot_report_attempts += 1
        done = self._report_zone_state(bundle, skip=self._unconverged_zone_keys())
        if done or self._boot_report_attempts >= BOOT_REPORT_MAX_ATTEMPTS:
            if not done:
                log.warning(
                    "zone_state_boot_report_gave_up",
                    attempts=self._boot_report_attempts,
                )
            self._boot_report_bundle = None

    def _client(self, timeout: float = 60.0) -> httpx.Client:
        verify = self.cfg.httpx_verify()
        # server holds for ~30s, give client a bit more
        return httpx.Client(
            base_url=self.cfg.control_plane_url,
            verify=verify,
            timeout=timeout,
            headers=features.headers(),
        )

    def _on_reregistered(self) -> None:
        """Resend what a fresh process sends at startup, to the new row (#2052).

        Re-registering after a 404 lands on a NEW server row. A container
        restart used to give it the cache apply's zone-state report, a DNSSEC
        state report and the rendered-config push; in process, none of them
        would be sent until the next structural change — the structural etag
        carries no server id, so the new row's bundle re-renders nothing, and
        its zone-state, Config tab and DS state would read empty until then.
        The serials already reported are forgotten: they were the old row's
        (a reset control plane may number its zones lower), and the report
        re-arms them. Nothing here touches the daemon.
        """
        self._current_etag = None
        applied = self._dnssec_bundle  # thawed once (#2223)
        if applied is not None:
            zones = []
            reported = self._reported_serials
            for zone in applied.get("zones") or []:
                served = reported.get(_zone_key(zone.get("name")))
                serial = zone.get("serial")
                if served is not None and (serial is None or _serial_later(served, int(serial))):
                    # Record ops moved it past the structural apply's serial.
                    zone = {**zone, "serial": served}
                zones.append(zone)
            self._boot_report_bundle = {"zones": zones, "views": self._applied_views}
            self._boot_report_attempts = 0
        self._reported_serials = {}
        self._dnssec_reported = None
        self._dnssec_settle_streak = 0
        self._dnssec_refresh_at = 0.0
        try:
            push_rendered_config(self.cfg, self.token_ref[0])
        except Exception:
            log.exception("rendered_config_reregister_push_failed")

    def _maybe_settle(self) -> None:
        """Disarm the #2019 marker once the daemon outlived the settle window.

        Checked from this thread, at the top of each poll (at most a long-poll,
        about 30 s, late). A daemon that died meanwhile has already taken the
        process with it (the supervisor exits on a daemon death), so it never
        gets here to be trusted."""
        if self._guard.settle_due() and self.driver.daemon_running():
            etag = self._guard.settled()
            # A quarantined bundle that was retried (a backoff retry, a boot
            # while its retry was due) and has now stayed up is trusted again:
            # nothing else clears it when its structural etag is unchanged, and
            # ``retry_due`` would then drop If-None-Match on every poll, turning
            # the long-poll into a busy loop against the control plane.
            if etag is not None and self._quarantine.etag == etag:
                self._quarantine.clear()

    def note_daemon_death(self, oom_killed: bool = False) -> None:
        """The supervisor watched the daemon exit while the agent lives: the
        evidence that lets a bundle be quarantined for it (#2019).
        ``oom_killed``: the cgroup's OOM killer fired (#3552)."""
        etag = self._guard.daemon_died(oom_killed=oom_killed)
        if etag is not None:
            log.error("dns_daemon_died_during_config_apply_watched", etag=etag)

    def note_orderly_exit(self) -> None:
        """The process is exiting by choice (SIGTERM, a critical thread
        ending): an apply still settling did not kill anything, so it is not a
        death. A 401/404 re-registration does not exit (#2052)."""
        self._guard.disarm()

    def _take_rerender(self) -> None:
        if self._rerender_wanted.is_set():
            self._rerender_wanted.clear()
            self._current_etag = None
            self._current_structural_etag = None

    def _poll_once(self) -> None:
        gen = reauth_generation()
        if gen != self._reauth_gen:
            self._reauth_gen = gen
            log.info("sync_reregistered_resending_reports")
            self._on_reregistered()
        self._maybe_settle()
        self._flush_boot_report()
        self._boot_hold_max_wait()
        headers = {
            "Authorization": f"Bearer {self.token_ref[0]}",
            AGENT_INSTANCE_HEADER: AGENT_INSTANCE,
        }
        # #882 — a quarantined bundle is parked on a 304 by the etag we sent
        # last time, so the only way to give it another attempt is to stop
        # sending that etag. Dropping If-None-Match makes the server answer
        # 200 with whatever it holds now: the corrected bundle if the operator
        # has saved one, otherwise the same bundle for one more try.
        # Not while the quarantined bundle is the one live and settling (it was
        # just retried): it is being given its attempt, and #2019's settle
        # clears the record above when it survives.
        if self._quarantine.retry_due() and self._guard.armed != self._quarantine.etag:
            log.info(
                "sync_quarantine_retry_due",
                etag=self._quarantine.etag,
                failures=self._quarantine.failures,
            )
            self._current_etag = None
        if self._current_etag:
            headers["If-None-Match"] = self._current_etag
        # #5025 — say so when the body for that ETag is already here: the
        # control plane then answers pending ops without it, and a control
        # plane that sends it anyway is read only as far as its head
        # (``get_config``). Withheld whenever what is held is not the live,
        # cleanly applied bundle, so every other poll is exactly as before.
        hold_etag = self._current_etag if self._holds_live_body() else None
        fetch_kw: dict[str, Any] = {}
        if hold_etag:
            headers[OPS_ONLY_HEADER] = "1"
            fetch_kw["hold_etag"] = hold_etag
        if not self._begin_fetch():
            return  # a stop was requested: start nothing new
        try:
            try:
                if self._boot_hold is not None and not self._current_etag:
                    # #2019 — nothing is serving while the cache is held, and with
                    # no If-None-Match the control plane answers at once rather
                    # than holding the long-poll, so a short timeout decides
                    # "unreachable" quickly and the fallback below can serve.
                    with self._client(timeout=BOOT_FETCH_TIMEOUT) as c:
                        resp = get_config(c, headers, self.cfg.state_dir, **fetch_kw)
                else:
                    with self._client() as c:
                        resp = get_config(c, headers, self.cfg.state_dir, **fetch_kw)
            # #2029 — OSError: the body is spooled to the state dir, and a full
            # disk there fails this fetch exactly as an unreachable control plane
            # does (the partial spool is already removed, the cache untouched)
            # rather than ending the sync thread.
            except (httpx.HTTPError, OSError) as e:
                log.warning("sync_http_error", error=str(e))
                # No longer in the long-poll: the fallback below applies a
                # cached bundle, which the exit must wait for.
                self._end_fetch()
                self._boot_hold_fallback()
                # Backing off holds nothing, like the long-poll: the exit need
                # not wait for it.
                with self._fetch_lock:
                    self._fetching = True
                time.sleep(5.0)
                return
        finally:
            self._end_fetch()
        if self._stop.is_set():
            # Stopped while the long-poll was out: apply nothing new on the way
            # out (the exit does not wait for it); drop a spooled body.
            spool = getattr(resp, "_spool", None)
            if spool is not None:
                spool.unlink(missing_ok=True)
            return

        if resp.status_code == 304:
            self._draining = False
            if self._live_etag is not None and self._live_etag == self._current_etag:
                # #7311 — only a 304 for the cache's own etag says it is current:
                # ops alone move the live etag past a render that failed.
                if self._current_etag == self._cache_etag:
                    self._cache_etag = None
                self._confirm_live_bundle()
            self._retry_released_zones()
            # A zone named held back or released since the apply.
            self._note_running()
            return
        if resp.status_code in (401, 404):
            # 401 = token expired/invalid. 404 = the server row was deleted
            # on the control plane (e.g. operator wiped it, or a fresh
            # control-plane install with cached creds). Both recover by
            # the same path: drop cached token and re-bootstrap from PSK.
            log.warning(
                "sync_will_rebootstrap",
                status=resp.status_code,
                reason="token_invalid" if resp.status_code == 401 else "server_missing",
            )
            # #2182 — during a #2019 boot hold nothing is serving, and
            # ``reauthenticate`` can back off for up to 5 min before it
            # registers. The control plane is unusable meanwhile, so the held
            # cache serves under the offline rules (#5), through the same
            # ``_boot_hold_fallback`` the unreachable path takes (it declines a
            # condemned bundle). Nothing was fetched, so ``current.json`` is
            # still the held bundle; the fresh 200 forced below then goes
            # through the normal path, re-rendering only if its structural
            # etag differs from what the fallback put live.
            self._boot_hold_fallback()
            # #2052 — re-register in this thread; do NOT stop it. Stopping
            # made the supervisor exit the container and take the daemon down.
            reauthenticate(self.cfg, self.token_ref, headers["Authorization"][7:])
            # Force a fresh 200. The next poll also sees the generation move
            # and resends the startup reports to the new row
            # (``_on_reregistered``), whichever thread registered.
            self._current_etag = None
            return
        if resp.status_code == 409 and resp.headers.get(DUPLICATE_INSTANCE_HEADER):
            # #2044 — not a re-registration case: a new token would not change
            # which process owns the row. Loud, because this agent now serves
            # a configuration that no longer changes.
            try:
                detail = resp.json().get("detail")
            except ValueError:
                detail = None
            log.error(
                "sync_duplicate_agent_instance",
                instance=AGENT_INSTANCE,
                detail=detail,
                retry_in_seconds=DUPLICATE_INSTANCE_BACKOFF,
            )
            self._boot_hold_fallback()
            # An Event wait, not a sleep: a stop request ends it at once.
            self._stop.wait(DUPLICATE_INSTANCE_BACKOFF)
            return
        if resp.status_code != 200:
            log.warning("sync_unexpected_status", status=resp.status_code)
            self._boot_hold_fallback()
            time.sleep(5.0)
            return

        bundle = resp.json()
        if bundle.get("pending_approval"):
            log.info("sync_pending_approval_waiting")
            time.sleep(10.0)
            return

        etag = bundle.get("etag") or resp.headers.get("ETag")
        if not etag:
            log.warning("sync_bundle_missing_etag")
            return

        # #5025 — a reply with no body: the ops page of the bundle this agent
        # holds. It means something only for the bundle it asked about; any
        # other is a reply nothing here can apply, and its ops go back.
        head_only = bool(bundle.get("head_only") or bundle.get("ops_only"))
        if head_only and (etag != self._current_etag or not self._holds_live_body()):
            log.warning("sync_head_only_reply_unusable", etag=etag, held=self._current_etag)
            self._return_unapplied_ops(bundle, "the reply carried no bundle to apply them to")
            self._current_etag = None
            return

        # #4041 — a bundle may name its block list entries instead of carrying
        # them: fill them in before anything reads, caches or applies it. One
        # whose entries cannot be had is not saved, applied or reported as
        # running; the daemon keeps what it serves and the next poll tries
        # again. (A head-only reply, #5025, has no body.)
        named: set[str] = set()
        if not head_only:
            attached = self._attach_blocklists(bundle)
            if attached is None:
                return
            named = attached

        # #882 — the quarantine names ONE bundle. If the control plane is no
        # longer serving it, the operator has saved something else and the
        # record is moot: drop it now rather than let ``retry_due`` keep
        # forcing If-None-Match off on every poll for a bundle that no
        # longer exists.
        # Keyed on the structure (#2647): a record-only change gives a new full
        # etag over the same broken structure and must not lift the quarantine.
        if self._quarantine.etag is not None and not self._quarantine.same_structure(
            etag, bundle.get("structural_etag")
        ):
            self._quarantine.clear()

        # Atomic-swap cache always (cache is the source of truth for restarts)
        # A reply that carried the body it already holds is not parsed and
        # saved again (#5025): ``current.json`` is that body.
        if not head_only:
            save_config(self.cfg.state_dir, bundle, etag)
            blocklist_stream.prune(self.cfg.state_dir, named)

        # #170 Wave C1 — fleet-upgrade / reboot / SNMP / NTP trigger
        # writes moved to the supervisor's heartbeat loop. The
        # ConfigBundle's ``fleet_upgrade`` / ``snmp_settings`` /
        # ``ntp_settings`` blocks are still emitted by the control
        # plane (the bundle shape is stable; pre-C1 agents in the
        # field still consume them) but the C1+ DNS service container
        # ignores them — the supervisor's appliance_state module is
        # the only producer of appliance-host trigger files now.

        # Re-render + reload daemon ONLY when structural fingerprint changes.
        # Record CRUD bumps the full etag but not structural_etag, so the
        # daemon stays running and ops are applied incrementally below.
        new_structural = bundle.get("structural_etag")
        # #7311 — a bundle that differs from the cache the daemon was started
        # from is rendered whatever its structure says, until one render
        # lands or the control plane confirms the cache, so a plain restart
        # with nothing changed renders nothing twice. A quarantined structure
        # keeps to its backoff.
        if etag == self._cache_etag:
            self._cache_etag = None
        cache_stale = self._cache_etag is not None and not self._quarantine.blocks(
            etag, new_structural
        )
        if not head_only and (new_structural != self._current_structural_etag or cache_stale):
            # #882 — a bundle that already failed is not retried on every
            # poll. Advancing ``_current_etag`` parks the long-poll on a 304
            # until either the operator saves something different or the
            # quarantine backoff expires, instead of re-rendering the same
            # broken config as fast as the wake tick fires.
            if self._quarantine.blocks(etag, new_structural):
                log.info("sync_skipping_quarantined_bundle", etag=etag)
                self._return_unapplied_ops(bundle, "the bundle carrying it is quarantined")
                # #2019 — the control plane still serves the bundle the daemon
                # died on: serve the last-known-good meanwhile, if there is one.
                # Before parking on the etag below: the fallback's apply sets
                # ``_current_etag`` to the bundle it put live.
                self._boot_hold_fallback()
                self._current_etag = etag
                return
            if not self._apply_with_revert(bundle, etag):
                if self._boot_hold is not None:
                    # #2019 — nothing is live while the cache is held. A revert
                    # that put the last-known-good back ends the hold; otherwise
                    # the held cache serves, under the same rules as offline.
                    if self._revert_landed:
                        self._end_boot_hold()
                    else:
                        self._boot_hold_fallback(failed_etag=etag)
                self._current_etag = etag
                self._return_unapplied_ops(bundle, "the structural apply failed")
                self._note_running()
                return
            self._current_structural_etag = self._applied_fingerprint(bundle)
            self._cache_etag = None
            log.info("structural_reload_applied", structural_etag=new_structural)

            # Post the serials we just rendered so the control plane can
            # show per-server drift. Best-effort — a failed POST doesn't
            # roll back the apply (we already serve the new config). A zone
            # held back (#1403) is not serving the serial it was rendered
            # with, so it is left out and keeps the serial it last reported.
            # This bundle replaces the one applied at startup, and its report
            # covers the same question.
            self._boot_report_bundle = None
            if not self._report_zone_state(bundle, skip=self._unconverged_zone_keys()):
                # #7319 — sent again at the next polls. After a restore the control
                # plane waits for this one, and PowerDNS has no other for a zone that
                # does not change.
                self._arm_boot_report(bundle)

            # DNSSEC (issue #49): BIND9 signs inline from the rendered
            # config, so after a structural reload we read each signed
            # zone's DS + per-key state and report it; Technitium does the
            # same through its API (#1767), and so does PowerDNS (#4566: the
            # reconcile signs a flagged zone that lost its keys, and this
            # carries the new DS). PowerDNS also reports from the sign op below.
            self._dnssec_bundle = bundle
            self._refresh_dnssec_state(force=True)

            # Push the on-disk rendered config snapshot so the Server
            # Detail modal's Config tab can show "what's actually live
            # right now" — operators no longer need to SSH in to verify.
            try:
                push_rendered_config(self.cfg, self.token_ref[0])
            except Exception:
                log.exception("rendered_config_push_failed")

        self._current_etag = etag
        # Either applied just above or structurally what was already live.
        self._live_etag = etag
        self._confirm_live_bundle()
        self._note_running()

        # Drain pending record ops via RFC 2136 (no daemon reload)
        dnssec_states: list[dict[str, Any]] = []
        # #1373 — per zone, the serial the ops applied below brought it to,
        # and the zones an op failed for in this pass.
        reached: dict[str, int] = {}
        failed_zones: set[str] = set()
        pending_ops = bundle.get("pending_record_ops", [])
        touched = self._ops_touched_zones
        if touched is None:
            touched = self._ops_touched_zones = set()
        for op, batched in self._applied_in_batches(pending_ops):
            try:
                result = (
                    self.driver.apply_record_op(op) if batched is _UNBATCHED else batched
                )
                # #2850 — what the op gave the control plane (or took from
                # it), so a later render tells its deletions from records a
                # third party wrote by RFC 2136.
                note = getattr(self.driver, "note_record_op_applied", None)
                if callable(note):
                    note(op)
                self.heartbeat.queue_ack(_ack(op, "ok"))
                log.info(
                    "record_op_applied",
                    op_id=op["op_id"],
                    op=op.get("op"),
                    zone=op.get("zone_name"),
                )
                _note_reached(reached, op)
                # A driver that can serve a zone at a serial of its own
                # (PowerDNS never goes backwards from the one it serves,
                # #1968; BIND9 numbers an update itself when the op's serial
                # is not later than the served one, #2835) reports THAT
                # serial, not the op's target.
                actual_hook = getattr(self.driver, "reached_serial", None)
                if callable(actual_hook):
                    actual = actual_hook(str(op.get("zone_name") or ""))
                    if actual is SERIAL_UNREAD:
                        # Applied, but what it serves is unknown: say nothing
                        # rather than claim the op's target (#2835).
                        reached.pop(_zone_key(op.get("zone_name")), None)
                    elif isinstance(actual, int) and not isinstance(actual, bool):
                        reached[_zone_key(op.get("zone_name"))] = actual
                # PowerDNS DNSSEC ops return the DS rrset so we can ship
                # it back to the control plane in one batched POST below.
                if isinstance(result, dict) and "dnssec_state" in result:
                    dnssec_states.append(result["dnssec_state"])
            except Exception as e:
                log.exception("op_apply_failed", op_id=op.get("op_id"))
                self.heartbeat.queue_ack(_ack(op, "error", str(e)))
                self.heartbeat.failed_ops_count += 1
                failed_zones.add(_zone_key(op.get("zone_name")))
        self._draining = bool(pending_ops) or int(bundle.get("pending_ops_remaining") or 0) > 0
        if dnssec_states:
            self._report_dnssec_state(dnssec_states)
            # #1934 — a manual rollover (``rndc dnssec -rollover``) makes BIND
            # generate the successor key AFTER the op returns, so the state
            # just reported is the pre-rollover set. Look again soon.
            self._dnssec_settle_streak = 0
            self._dnssec_recheck_soon()
        # A zone the structural apply left partly refused (#2060) is not
        # reported converged by an op that landed beside the refusal either.
        unconverged = self._unconverged_zone_keys()
        reportable = {
            zone: serial
            for zone, serial in reached.items()
            if zone not in failed_zones and zone.lower() not in unconverged
        }
        # #5025 — only a zone whose serial this pass reported is left out of
        # the next sweep: one the op could not read back (or a failed or
        # unconverged one) is still the sweep's to read.
        touched.update(reportable)
        self._report_reached_serials(reportable)

        # #882 — we got here with nothing quarantined and nothing to
        # re-render, so whatever the control plane is serving is what we are
        # running. Clear a stale ``reverted`` verdict: the operator's fix has
        # landed and leaving the chip up would report a divergence that no
        # longer exists. Not while zones are held back (#1403) or refused
        # (#1280): that verdict was set by this very apply, and is true until
        # they load.
        recovered = False
        if (
            self._quarantine.etag is None
            and not self.apply_status.healthy
            and not self.driver.held_back
            and not self._zones_refused
            and self.apply_status is not self._unsigned_status
        ):
            self.apply_status = ApplyStatus(status=STATUS_OK, etag=etag)
            recovered = True
            self.heartbeat.config_apply = self.apply_status
            # #3161 — the failed apply also set the daemon verdict (the
            # ``config_apply_`` echo). Only a structural apply clears it
            # otherwise, and none follows an undo, so clear it here — but only
            # that echo: any other degraded reason is not this path's to clear.
            reason = str(self.heartbeat.daemon_status.get("reason") or "")
            if (
                self.heartbeat.daemon_status.get("status") == "degraded"
                and reason.startswith("config_apply_")
                and not is_oom_status(self.heartbeat.daemon_status)
            ):
                self.heartbeat.daemon_status = {"status": "ok"}
            log.info("config_apply_recovered", etag=etag)

        # #882 — a poll that got all the way here had no apply failure, so
        # whatever is cached as ``current`` is known to work and becomes the
        # bundle we fall back TO.
        #
        # This is NOT redundant with the commit inside ``_apply_with_revert``.
        # A structural etag that is unchanged skips the apply entirely — which
        # is exactly what happens when an operator UNDOES the change that
        # broke the config: the rendered result is byte-identical to what is
        # already running, so nothing re-renders and the commit inside the
        # apply path never fires. Without this, ``previous`` would keep
        # pointing at an older etag indefinitely.
        commit_config(self.cfg.state_dir, etag)
        # #2309 — a failed apply cleared the prune set, and undoing the change
        # leaves the live structure as it was, so no structural apply follows
        # to set it again. The bundle just confirmed good IS what is live:
        # resume key cleanup from it, exactly as after a structural apply.
        # Only here, never on the revert path, and never while the newest
        # config is failing (this point is reached only with nothing
        # quarantined and nothing held back).
        if recovered:
            self._prune_dnssec_keys(bundle)
        # #2019 — a bundle from the control plane is live: the startup hold,
        # if there was one, is over.
        self._end_boot_hold()

        # #296 A2 — stamp readiness marker AFTER the bundle was fetched,
        # persisted to the hostPath cache, and the driver-apply path
        # completed (either structural reload, record-op dispatch, or
        # both — or neither if the bundle had no work, which is still a
        # confirmed-in-sync state). A failed apply returns early above
        # so we never reach this point on error.
        self._stamp_ready()

    def _stamp_ready(self) -> None:
        """Called after a successful apply: stamp, or remember to keep trying."""
        self._ready_pending = not _touch_ready_marker(self.cfg.state_dir, self.driver)

    def retry_ready_marker(self, wait_s: float = 1.0) -> None:
        """Re-run the serving check while an applied boot is still unstamped (#5596).

        Called from the supervisor's tick. The stamp used to be retried only by
        the next successful apply, which never comes while the control plane is
        down: a pod serving from its cache stayed NotReady for ever. Cheap when
        there is nothing pending."""
        if not self._ready_pending:
            return
        if _touch_ready_marker(self.cfg.state_dir, self.driver, wait_s):
            self._ready_pending = False

    def _holds_live_body(self) -> bool:
        """True when ``current.json`` is the bundle this agent is serving, whole
        and cleanly applied (#5025): the one case where a reply need not carry
        the body again. Anything short of that (a quarantine, a held-back or
        refused zone, an unhealthy verdict, a startup hold, a cache that is not
        the live etag) reads the body in full, as before."""
        etag = self._current_etag
        if (
            not etag
            or etag != self._live_etag
            or self._current_structural_etag is None
            or self._quarantine.etag is not None
            or not self.apply_status.healthy
            or self.driver.held_back
            or self._zones_refused
            or self._boot_hold is not None
        ):
            return False
        cfg_dir = self.cfg.state_dir / "config"
        try:
            return (cfg_dir / "current.json").is_file() and (
                (cfg_dir / "current.etag").read_text().strip() == etag
            )
        except OSError:
            return False

    def _applied_in_batches(self, ops: Sequence[dict[str, Any]]) -> Any:
        """Yield ``(op, result)`` for each op, in the driver's plan order (a
        zone's ops in their order, #5251), applying runs the driver says can
        share one message as one batch (#5025).

        ``result`` is what ``apply_record_op`` would have returned, or
        ``_UNBATCHED`` for an op to apply on its own. A batch that fails is not
        reported as failed: its ops are yielded unbatched, so each one is
        applied, acked and errored exactly as if there had been no batching,
        in the same order."""
        plan = getattr(self.driver, "plan_op_batches", None)
        batches: list[list[dict[str, Any]]] = [[op] for op in ops]
        if callable(plan) and len(ops) > 1:
            try:
                batches = plan(list(ops))
            except Exception:  # noqa: BLE001 — planning is an optimisation
                log.exception("op_batch_plan_failed")
        for batch in batches:
            results: Sequence[Any] | None = None
            if len(batch) > 1:
                try:
                    results = self.driver.apply_record_op_batch(batch)
                    if len(results) != len(batch):
                        raise RuntimeError("driver returned a result per op, not per batch")
                except Exception as e:  # noqa: BLE001 — fall back to one op at a time
                    log.warning(
                        "op_batch_failed_applying_singly",
                        zone=batch[0].get("zone_name"),
                        ops=len(batch),
                        error=str(e)[:200],
                    )
                    results = None
            for i, op in enumerate(batch):
                yield op, (_UNBATCHED if results is None else results[i])

    def _apply_with_revert(self, bundle: dict[str, Any], etag: str) -> bool:
        """Apply ``bundle``; on failure fall back to the last-known-good (#882).

        Returns True when ``bundle`` is live, False when it was rejected —
        in which case the daemon is either untouched (the failure happened
        while rendering or validating into the staging tree) or has been
        put back onto the previous bundle.

        The phase distinction is what keeps the revert honest. BIND renders
        and validates into ``rendered.new``, so a ``named-checkconf`` failure
        never reached ``named``: re-rendering the previous bundle there would
        bounce a healthy daemon to reach a state it is already in. Only a
        failure at swap/reload — where the live directory has been replaced —
        needs the previous config put back on disk.
        """
        self._applying_structural = bundle.get("structural_etag")
        self._live_etag = None
        try:
            self._guarded_apply(bundle, etag)
        except ConfigApplyError as e:
            self._handle_apply_failure(etag, e.phase, e.cause, e.daemon_disturbed)
            return False
        except Exception as e:
            # A driver that raised outside the phased wrapper. Unknown phase,
            # so assume the worst and treat the daemon as disturbed.
            self._handle_apply_failure(etag, None, e, True)
            return False

        self._quarantine.clear()
        # Committed even when some zones were refused: the bundle IS what is
        # being served, as far as the daemon allows, and the last-known-good
        # must not lag behind it.
        commit_config(self.cfg.state_dir, etag)
        self._prune_dnssec_keys(bundle)
        self._report_applied(etag)
        return True

    def _prune_dnssec_keys(self, bundle: dict[str, Any] | None = None) -> None:
        """#2309 — age out key files of zones no longer signed.

        Called with the bundle just applied and committed, which becomes the
        zone set the periodic call from ``run`` prunes against; called with
        none, it re-runs against that set so a zone's files go once its grace
        period ends even if no structural change follows. A failed apply
        clears the set (``_handle_apply_failure``) so nothing is pruned while
        the daemon is not on a bundle that applied.
        """
        prune = getattr(self.driver, "prune_dnssec_keys", None)
        if prune is None:
            return
        if bundle is not None:
            # Only what the driver reads: the names of the signed zones.
            self._key_prune_bundle = {
                "zones": [
                    {"name": z.get("name"), "dnssec_enabled": True}
                    for z in bundle.get("zones") or []
                    if z.get("dnssec_enabled")
                ]
            }
        self._key_prune_at = time.monotonic() + DNSSEC_KEY_PRUNE_SECONDS
        if self._key_prune_bundle is None:
            return
        try:
            prune(self._key_prune_bundle)
        except Exception as e:  # noqa: BLE001 — housekeeping must not fail an apply
            log.warning("dnssec_key_prune_failed", error=str(e))

    def _report_applied(self, etag: str | None) -> None:
        """The verdict on a bundle the daemon took: whole, or partially."""
        if self._report_partial_apply(etag):
            return
        self.apply_status = ApplyStatus(status=STATUS_OK, etag=etag)
        self.heartbeat.config_apply = self.apply_status
        if self.heartbeat.daemon_status.get("status") == "degraded" and not is_oom_status(
            self.heartbeat.daemon_status
        ):
            # Clear a degraded verdict this loop set on a previous cycle;
            # leaving it would make a recovered server look broken forever.
            # An OOM-kill verdict (#1725) is not this loop's to clear: an apply
            # succeeding says nothing about whether the daemon then survives
            # the config, so the supervisor clears it once the daemon has
            # stayed up (``oom_watch.STABLE_SECONDS``).
            self.heartbeat.daemon_status = {"status": "ok"}

    def _retry_released_zones(self) -> None:
        """Re-apply once a zone the driver refused is gone from the daemon (#5460).

        Technitium refuses a zone an operator made by hand and says to delete
        it; that delete moves nothing in the bundle, so no 200 would follow.
        Forgetting both etags makes the next poll fetch and apply it again.
        """
        hook = getattr(getattr(self, "driver", None), "released_foreign_zones", None)
        if not callable(hook):
            return
        try:
            released = hook()
        except Exception as exc:  # a failed probe must not end the poll loop
            log.warning("sync_released_zone_probe_failed", error=str(exc))
            return
        if released:
            log.info("sync_refused_zone_released", zones=list(released)[:10])
            self._current_etag = None
            self._current_structural_etag = None

    def _attach_blocklists(self, bundle: dict[str, Any]) -> set[str] | None:
        """``blocklist_stream.attach``; None when the entries could not be had."""
        try:
            named = blocklist_stream.attach(bundle, self.cfg.state_dir, self._client)
        except (
            blocklist_stream.BlocklistUnavailable,
            httpx.HTTPError,
            OSError,
            ValueError,
        ) as e:
            log.warning("sync_blocklist_entries_unavailable", error=str(e))
            self._return_unapplied_ops(bundle, "the block lists it goes with could not be fetched")
            self._blocklist_failures += 1
            if self._blocklist_failures >= BLOCKLIST_FAILURES_REPORTED:
                self.heartbeat.daemon_status = {
                    **self.heartbeat.daemon_status,
                    "status": "degraded",
                    "reason": f"blocklist_fetch_failed: {truncate_error(str(e))}",
                }
            self._boot_hold_fallback()
            self._stop.wait(BLOCKLIST_RETRY_SECONDS)
            return None
        self._blocklist_failures = 0
        reason = str(self.heartbeat.daemon_status.get("reason") or "")
        if reason.startswith("blocklist_fetch_failed"):
            self.heartbeat.daemon_status = {"status": "ok"}
        return named

    def _applied_fingerprint(self, bundle: dict[str, Any]) -> str | None:
        """The structural etag to record for a bundle the driver just applied.

        ``None`` while the apply held zones back (#1403): the daemon is not
        running that bundle whole, so the next bundle must re-render even
        when its structural etag is the same one. On a group without views,
        deleting the record that made a zone unloadable is a record-only
        change that moves no structural etag, and would otherwise leave the
        zone held, and reported held, until some unrelated structural edit.
        """
        if self.driver.held_back:
            return None
        return bundle.get("structural_etag")

    def _report_partial_apply(self, etag: str | None) -> bool:
        """Report an apply that landed with some zones unserved. True if so.

        Drivers get there two ways. PowerDNS takes zones one at a time, and
        Technitium records one at a time, so either can accept most of a
        bundle and refuse a few zones' data or individual records (see
        ``DriverBase.refused_zones``, #1280, #1608). BIND9's zone check holds back a
        zone ``named-checkzone`` refuses and applies the rest
        (``DriverBase.held_back``, #1403). Either way that is neither ``ok`` —
        those zones are not served as saved — nor a reason to revert:
        re-applying the last-known-good cannot make the data load, and it
        would undo the zones that did.

        #882's vocabulary has no "partial" status, and the control plane
        ignores one it does not know, so this reports ``reverted``: the
        status whose meaning — "the daemon is healthy and serving, but not
        everything the operator saved" — is the honest one here, and whose
        severity (warning) and ``agent_config_rejected`` alert fit. Unlike a
        real revert, ``etag`` is the NEW bundle (it is live) and so is
        ``failed_etag``; the error starts with :data:`PARTIAL_APPLY_PREFIX`,
        which is how the UI and the alert tell it from a rollback, and names
        each zone with the checker's or the daemon's own reason.
        """
        held = tuple(self.driver.held_back)
        fn = getattr(self.driver, "refused_zones", None)
        refused = [str(z) for z in (fn() if callable(fn) else [])]
        if not held and not refused:
            self._zones_refused = False
            return False
        error = _partial_apply_error(held, refused)
        self._zones_refused = True
        self.apply_status = ApplyStatus(
            status=STATUS_REVERTED,
            etag=etag,
            failed_etag=etag,
            # A held zone was stopped at validation; a refused one by the
            # daemon as it loaded the bundle.
            phase=PHASE_RELOAD if refused else PHASE_VALIDATE,
            error=error,
        )
        self.heartbeat.config_apply = self.apply_status
        # The ``config_apply_`` prefix is load-bearing (#1067): the control
        # plane reads it as an apply verdict, not as a daemon that is down.
        self.heartbeat.daemon_status = {
            **self.heartbeat.daemon_status,
            "status": "degraded",
            "reason": f"config_apply_{STATUS_REVERTED}: {error}",
        }
        log.warning(
            "sync_apply_partial",
            etag=etag,
            held_back=[f"{h.zone} ({h.view})" if h.view else h.zone for h in held][:5],
            refused=refused[:5],
            # The lists above are cut at five; the row's note names them all.
            held_back_count=len(held),
            refused_count=len(refused),
        )
        return True

    def _return_unapplied_ops(self, bundle: dict[str, Any], reason: str) -> None:
        """NACK every record op in ``bundle``: none of them was applied.

        The control plane marked them ``in_flight`` when it shipped this
        bundle, and an op that is never acked sits there until the 5-minute
        unacknowledged reset — and a delete that sits there is a name still
        answering. An error ack puts each op straight back on the retry path
        (``apply_acks`` → ``fail_attempts``), so it is re-sent once the apply
        works again. It costs one of the op's retry attempts, which is the
        truth: this attempt did not apply it.
        """
        ops = [op for op in bundle.get("pending_record_ops") or [] if op.get("op_id")]
        for op in ops:
            self.heartbeat.queue_ack(_ack(op, "error", f"not applied: {reason}"))
        if ops:
            log.warning("record_ops_returned_unapplied", count=len(ops), reason=reason)

    def _handle_apply_failure(
        self,
        etag: str,
        phase: str | None,
        cause: BaseException,
        daemon_disturbed: bool,
    ) -> None:
        # #2309 — what is live now is not a bundle that applied; stop ageing
        # key files out until one does.
        self._key_prune_bundle = None
        if self.oom_watch is not None and self.oom_watch.fired(consume=True):
            # #1725 — the error the daemon left (an rndc refusal, a dead
            # control channel) does not say why it died. Say it.
            cause = RuntimeError(
                f"{cause} (the container's OOM killer fired: the daemon ran out of "
                "memory under its limit; large RPZ blocklists are the usual cause, "
                "see docs/features/DNS.md 8.0)"
            )
        log.error(
            "sync_apply_failed",
            etag=etag,
            phase=phase,
            error=str(cause),
            daemon_disturbed=daemon_disturbed,
        )
        self._quarantine.record(
            etag,
            truncate_error(f"{phase or 'apply'}: {cause}"),
            structural=self._applying_structural,
        )
        self._revert_landed = False
        # The failure verdict below supersedes any partial-refusal one.
        self._zones_refused = False

        prev_bundle, prev_etag = load_previous_config(self.cfg.state_dir)
        if prev_bundle is not None and not self._previous_usable(prev_etag, etag):
            # #2019 — the last-known-good is the bundle the daemon died on (it
            # was committed the moment its apply returned). Reverting to it
            # would put the daemon back on the config that kills it.
            log.warning("sync_previous_unusable_daemon_died_on_it", previous_etag=prev_etag)
            prev_bundle = None
        if prev_bundle is None:
            if daemon_disturbed:
                # The live config directory was already replaced and we have
                # nothing to put back, so we no longer know what ``named`` is
                # running. Forget the structural fingerprint: leaving it would
                # let a LATER bundle whose structural etag happens to match it
                # (the operator undoing the change that broke this one) skip
                # the apply entirely, and the agent would then report ``ok``
                # for a daemon still sitting on the half-applied config.
                self._current_structural_etag = None
            status = ApplyStatus(
                status=STATUS_NO_PREVIOUS,
                etag=None,
                failed_etag=etag,
                phase=phase,
                error=truncate_error(str(cause)),
            )
            log.error("sync_no_last_known_good", failed_etag=etag)
        elif not daemon_disturbed:
            # The staging tree failed; the daemon is still serving the config
            # it was already serving, which IS the previous bundle. Nothing to
            # re-render — record what is live and leave the daemon alone.
            status = ApplyStatus(
                status=STATUS_REVERTED,
                etag=prev_etag,
                failed_etag=etag,
                phase=phase,
                error=truncate_error(str(cause)),
            )
            log.warning(
                "sync_reverted_without_reload",
                failed_etag=etag,
                live_etag=prev_etag,
                phase=phase,
            )
        else:
            try:
                self._guarded_apply(prev_bundle, prev_etag)
            except Exception as revert_exc:
                # Same reasoning as the no-previous branch above: the revert
                # did not land either, so the running config is unknown and
                # the structural fingerprint must not be trusted to skip the
                # next apply.
                self._current_structural_etag = None
                status = ApplyStatus(
                    status=STATUS_REVERT_FAILED,
                    etag=None,
                    failed_etag=etag,
                    phase=phase,
                    error=truncate_error(f"{cause} (revert also failed: {revert_exc})"),
                )
                log.exception("sync_revert_failed", failed_etag=etag)
            else:
                self._revert_landed = True
                self._current_structural_etag = self._applied_fingerprint(prev_bundle)
                status = ApplyStatus(
                    status=STATUS_REVERTED,
                    etag=prev_etag,
                    failed_etag=etag,
                    phase=phase,
                    error=truncate_error(str(cause)),
                )
                log.warning(
                    "sync_reverted_to_last_known_good",
                    failed_etag=etag,
                    live_etag=prev_etag,
                )

        self.apply_status = status
        self.heartbeat.config_apply = status
        self.heartbeat.daemon_status = {
            **self.heartbeat.daemon_status,
            "status": "degraded",
            "reason": f"config_apply_{status.status}: {status.error}",
        }

    def _unconverged_zone_keys(self) -> set[str]:
        """Zones (lowercase, no trailing dot) the live apply did not converge,
        whose serial is therefore not reported as served (#1403, #2060).

        A zone held back serves an older serial than it was rendered with. A
        zone whose data the daemon refused in part may serve the NEW serial —
        PowerDNS applies the rest of such a zone piecemeal, SOA last — with
        records missing, and reporting that serial would make per-server sync
        status read "in sync" beside the very refusal the apply status names.
        Left out, the zone keeps the serial it last reported and reads behind
        until an apply serves it whole.
        """
        keys = {h.zone.rstrip(".").lower() for h in self.driver.held_back}
        hook = getattr(self.driver, "unconverged_zones", None)
        if callable(hook):
            keys |= {str(z).rstrip(".").lower() for z in hook()}
        return keys

    def _report_zone_state(self, bundle: dict[str, Any], skip: set[str] | None = None) -> bool:
        """POST ``{zones: [{zone_name, serial}, ...]}`` after a successful apply.

        Best-effort. A dead control plane or transient 5xx never blocks
        the daemon — the next structural reload will try again. ``skip``:
        zone names (lowercase, no trailing dot) the apply held back (#1403).
        Returns whether the report landed (or there was nothing to report);
        False when the post failed or the driver could read nothing back.
        """
        entries: list[dict[str, Any]] = []
        # A driver that can read back what it actually serves (PowerDNS,
        # via its API) reports THOSE serials: the bundle's serial made
        # per-server sync status read "in sync" whatever the server
        # served, and reported zones the agent never served at all
        # (forward zones on PowerDNS, #1521 / #1522). Drivers without
        # the hook keep the bundle-serial behaviour.
        served: dict[str, int] | None = None
        hook = getattr(self.driver, "served_zone_serials", None)
        if callable(hook):
            try:
                served = hook(bundle)
            except Exception as e:  # noqa: BLE001 — reporting is best-effort
                log.warning("served_zone_serials_hook_failed", error=str(e))
                served = {}
        if served is not None and not served and bundle.get("zones"):
            # An unreadable API (the daemon still starting) reads back as an
            # empty map: nothing was reported, so it is not done.
            return False
        for z in bundle.get("zones") or []:
            name = z.get("name")
            serial = z.get("serial")
            if not name or serial is None:
                continue
            if skip and str(name).rstrip(".").lower() in skip:
                continue
            if served is not None:
                actual = served.get(str(name).rstrip(".").lower())
                if actual is None:
                    continue
                serial = actual
            entries.append({"zone_name": str(name), "serial": int(serial)})
        if not entries:
            return True
        return self._post_zone_state(entries)

    def _report_reached_serials(self, reached: dict[str, int]) -> None:
        """POST the serial each zone reached through the record ops this pass
        applied (#1373).

        In a group without views a record-only change no longer re-renders the
        zone (its serial is not part of the structural fingerprint), so the
        post-reload report above never sees it. The serial is reported here
        instead, once the op that carries it (``target_serial``) has applied.
        A zone moves only forward of what was last reported for it, so the late
        retry of an older op cannot report it backwards.
        """
        reported = self._reported_serials
        entries = [
            {"zone_name": zone, "serial": serial}
            for zone, serial in sorted(reached.items())
            if zone not in reported or _serial_later(serial, reported[zone])
        ]
        if entries:
            self._post_zone_state(entries)

    def _report_served_serials(self) -> None:
        """Report each zone whose served serial changed since it was last
        reported (#2835), from the driver's own read of its daemon.

        Only a change is posted, so a quiet estate costs the reads and no
        control-plane write. A zone the driver could not read is left out
        (never reported at a serial it was not seen serving), and so is a zone
        the last apply held back or left partly refused.
        """
        now = time.monotonic()
        self._served_report_at = now + SERVED_REPORT_SECONDS
        hook = getattr(self.driver, "periodic_served_serials", None)
        if not callable(hook):
            return
        if self._draining:
            # #5025 — the sweep reads every zone, and on the sync thread that
            # holds the next page back. Not while ops are being drained, until
            # the bound; the zones the ops touch report themselves.
            if self._served_deferred_since is None:
                self._served_deferred_since = now
            if now - self._served_deferred_since < SERVED_REPORT_MAX_DEFER_SECONDS:
                return
        self._served_deferred_since = None
        skip_zones = self._ops_touched_zones or set()
        self._ops_touched_zones = set()
        try:
            served = hook(exclude=skip_zones) if skip_zones else hook()
        except Exception as e:  # noqa: BLE001 — reporting is best-effort
            log.warning("served_serials_read_failed", error=str(e))
            return
        if not served:
            return
        reported = {k.lower(): v for k, v in self._reported_serials.items()}
        skip = self._unconverged_zone_keys()
        entries = [
            {"zone_name": zone, "serial": serial}
            for zone, serial in sorted(served.items())
            if zone not in skip and reported.get(zone) != serial
        ]
        if entries:
            log.info("zone_state_served_serial_changed", zones=len(entries))
            self._post_zone_state(entries)

    def _report_secondary_state(self) -> None:
        """Post every secondary / stub zone's refresh and expiry state (#4732)
        from the driver's own read of its daemon. Best-effort: a failed read
        or post is retried at the next interval."""
        self._secondary_report_at = time.monotonic() + SECONDARY_REPORT_SECONDS
        hook = getattr(self.driver, "periodic_secondary_state", None)
        if not callable(hook):
            return
        try:
            entries = hook()
        except Exception as e:  # noqa: BLE001 — reporting is best-effort
            log.warning("secondary_state_read_failed", error=str(e))
            return
        if not entries:
            return
        headers = {"Authorization": f"Bearer {self.token_ref[0]}"}
        try:
            with self._client() as c:
                resp = c.post(
                    "/api/v1/dns/agents/secondary-state",
                    headers=headers,
                    json={"zones": entries},
                )
            if resp.status_code != 200:
                log.warning(
                    "secondary_state_report_non200",
                    status=resp.status_code,
                    body=resp.text[:200],
                )
        except httpx.HTTPError as e:
            log.warning("secondary_state_report_failed", error=str(e))

    def _post_zone_state(self, entries: list[dict[str, Any]]) -> bool:
        headers = {"Authorization": f"Bearer {self.token_ref[0]}"}
        try:
            with self._client() as c:
                resp = c.post(
                    "/api/v1/dns/agents/zone-state",
                    headers=headers,
                    json={"zones": entries},
                )
            if resp.status_code != 200:
                log.warning(
                    "zone_state_report_non200",
                    status=resp.status_code,
                    body=resp.text[:200],
                )
                return False
        except httpx.HTTPError as e:
            log.warning("zone_state_report_failed", error=str(e))
            return False
        reported = self._reported_serials
        for entry in entries:
            reported[_zone_key(entry["zone_name"])] = int(entry["serial"])
        self._reported_serials = reported
        return True

    def _refresh_dnssec_state(self, force: bool = False) -> None:
        """Re-read the driver's DNSSEC state and POST it when it changed.

        ``force`` posts regardless (after a structural reload, as before
        #1854); the periodic call from ``run`` posts only a change, so an
        unchanged signed zone costs one ``rndc dnssec -status`` per zone
        every ``DNSSEC_REFRESH_SECONDS`` and no control-plane write.
        """
        # Re-arm for the slow cadence first; every path below that has not
        # reached a settled, accepted read pulls it back to the short one.
        self._dnssec_refresh_at = time.monotonic() + DNSSEC_REFRESH_SECONDS
        collect = getattr(self.driver, "collect_dnssec_state", None)
        if collect is None:
            return
        zones = self._dnssec_bundle  # thawed once (#2223)
        if zones is None:
            return
        try:
            states = collect(zones)
        except Exception:
            log.exception("dnssec_collect_failed")
            self._dnssec_recheck_soon()
            return
        # The driver could not read (or has not yet got) some zone's keys:
        # named still loading, or the zone not keyed yet. Retry soon.
        settling = bool(getattr(self.driver, "dnssec_incomplete", False))
        if not states or (not force and states == self._dnssec_reported):
            if settling:
                self._dnssec_recheck_soon()
            else:
                # Complete and unchanged: the key set has settled.
                self._dnssec_settle_streak = 0
            return
        if self._report_dnssec_state(states):
            self._dnssec_reported = states
            # The keys just moved (or this is the first look after a reload):
            # a new settling episode, so the next look is the short one again.
            self._dnssec_settle_streak = 0
        # Reported (BIND may still be mid-change) or refused (retry, backing
        # off while it keeps being refused): look again before a quiet-zone
        # interval.
        self._dnssec_recheck_soon()

    def _dnssec_recheck_soon(self) -> None:
        """Arm the next DNSSEC read on the settling cadence.

        ``DNSSEC_SETTLE_SECONDS`` the first time, doubling on each further
        unsettled read up to ``DNSSEC_REFRESH_SECONDS``. A key change settles
        in one or two short reads; a zone that stays unreadable (held back by
        the zone check until the next structural apply, a control plane that
        keeps refusing) must not cost one ``rndc`` per signed zone every 20 s
        for as long as it lasts.
        """
        delay = min(DNSSEC_SETTLE_SECONDS * (2**self._dnssec_settle_streak), DNSSEC_REFRESH_SECONDS)
        self._dnssec_settle_streak = min(self._dnssec_settle_streak + 1, 8)
        self._dnssec_refresh_at = time.monotonic() + delay

    def _report_dnssec_state(self, states: list[dict[str, Any]]) -> bool:
        """POST the DS rrset(s) the driver just produced after a sign /
        unsign op (issue #127, Phase 3c.fe).

        Best-effort. A failed POST never blocks the apply — operators
        re-trigger sign in the UI to retry.
        """
        if not states:
            return False
        headers = {"Authorization": f"Bearer {self.token_ref[0]}"}
        try:
            with self._client() as c:
                resp = c.post(
                    "/api/v1/dns/agents/dnssec-state",
                    headers=headers,
                    json={"zones": states},
                )
            if resp.status_code != 200:
                log.warning(
                    "dnssec_state_report_non200",
                    status=resp.status_code,
                    body=resp.text[:200],
                )
                return False
        except httpx.HTTPError as e:
            log.warning("dnssec_state_report_failed", error=str(e))
            return False
        return True

    def run(self) -> None:
        while not self._stop.is_set():
            self._take_rerender()
            self._take_resign()
            try:
                self.driver.send_due_notifies()
            except Exception:  # noqa: BLE001 — the daemon sends them later by itself
                log.exception("send_due_notifies_failed")
            self._poll_once()
            self._report_unsigned_zones()
            if time.monotonic() >= self._dnssec_refresh_at:
                self._refresh_dnssec_state()
            if time.monotonic() >= self._key_prune_at:
                self._prune_dnssec_keys()
            if time.monotonic() >= self._served_report_at:
                self._report_served_serials()
            if time.monotonic() >= self._secondary_report_at:
                self._report_secondary_state()
