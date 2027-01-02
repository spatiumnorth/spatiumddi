"""Config long-poll loop for the DHCP agent.

Hits ``GET /api/v1/dhcp/agents/config`` with ``If-None-Match``. On 200 the
agent:

1. atomically writes the new bundle to the on-disk cache,
2. renders the bundle into a combined Kea ``{"Dhcp4": ..., "Dhcp6": ...}``
   document,
3. SPLITS it and atomically writes ``{"Dhcp4": ...}`` to ``KEA_CONFIG_PATH``
   and ``{"Dhcp6": ...}`` to ``KEA_CONFIG_PATH_V6`` — they MUST be separate
   files because ``kea-dhcp4 -t`` rejects a stray ``Dhcp6`` key (and v.v.),
4. asks BOTH kea-dhcp4 and kea-dhcp6 to reload via their control sockets.

On 304 the loop just continues. The control plane holds the connection open
for ~LONGPOLL_TIMEOUT seconds, so this is cheap.

Non-negotiable #5: after three consecutive failed polls the agent switches
to "offline mode" — logs a single warning, backs off to one retry per 60s,
and keeps serving from cache.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import structlog

from .bootstrap import reauth_generation, reauthenticate
from .cache import (
    commit_config,
    load_config,
    load_previous_config,
    save_config,
    save_rendered_kea,
)
from .config import AgentConfig
from .config_apply import (
    PHASE_RELOAD,
    PHASE_RENDER,
    PHASE_VALIDATE,
    STATUS_NO_PREVIOUS,
    STATUS_OK,
    STATUS_REVERT_FAILED,
    STATUS_REVERTED,
    ApplyStatus,
    ConfigApplyError,
    Quarantine,
    truncate_error,
)
from .ha_peers import CACHE_FILE_NAME, PeerCache
from .ha_tls import materialise as materialise_ha_tls
from .iface_watch import unopened_interfaces
from .instance import (
    AGENT_INSTANCE,
    AGENT_INSTANCE_HEADER,
    DUPLICATE_INSTANCE_BACKOFF,
    DUPLICATE_INSTANCE_HEADER,
)
from . import incremental
from .kea_ctrl import (
    KeaCheckUnavailable,
    KeaCommandUnsupported,
    KeaConfigRejected,
    KeaCtrlError,
    config_check,
    config_hash_get,
    config_reload,
    lease4_del,
    send_command,
)
from .radvd_apply import apply_radvd
from .render_kea import render as render_kea
from .v6_unicast import global_ipv6_addresses

log = structlog.get_logger(__name__)


def _touch_ready_marker(state_dir: Path) -> None:
    """Stamp ``<state_dir>/.ready`` after the first successful sync (#296 A2).

    The K8s DaemonSet readinessProbe execs a marker-file check + a light
    daemon ping; the marker representing "I have synced at least once" plus
    the hostPath bundle cache lets a pod that restarts into warm state be
    Ready immediately. Idempotent — ``touch`` on an existing file is fine
    and a no-op once stamped. Caller MUST only invoke after a successful
    fetch + persist + driver-apply; a failed sync must not flip readiness
    true. Best-effort: a marker write that races a filesystem error never
    blocks the daemon — we just log and move on, and the next successful
    apply retries.
    """
    try:
        marker = state_dir / ".ready"
        marker.touch(exist_ok=True)
    except OSError:
        log.exception("ready_marker_touch_failed", path=str(state_dir / ".ready"))


def clear_ready_marker(state_dir: Path) -> None:
    """Remove ``<state_dir>/.ready`` so the readinessProbe starts failing (#1043).

    The marker means "I have synced at least once", and nothing ever took it
    back. When the agent's heartbeat thread died the container kept the marker,
    the probe (``test -f .ready && grep -q ':0043 ' /proc/net/udp``) kept
    passing on Kea's still-listening socket, and the pod stayed 1/1 Ready with
    no agent in it — every DHCP change accepted, rendered, and never delivered.

    The container exit is the primary cure; this is the half that makes a dead
    agent VISIBLE to the platform even if the process somehow outlives its
    threads. Best-effort for the same reason the touch is: a marker we cannot
    remove must not stop the shutdown path that is already running.
    """
    marker = state_dir / ".ready"
    try:
        marker.unlink()
    except FileNotFoundError:
        # Already gone — the agent died before its first successful sync, so
        # readiness was never claimed. Nothing to take back.
        pass
    except OSError:
        log.exception("ready_marker_clear_failed", path=str(marker))


_FAILURE_THRESHOLD = 3  # DHCP.md §6: offline after 3 consecutive failures
_OFFLINE_RETRY_SECONDS = 60.0
# Bootstrap reload races Kea's own startup — entrypoint launches kea-dhcp4
# in the background just before the agent, so the control socket may not
# exist for up to a second or two. Retry reload until the socket answers
# or we give up. After ``_BOOTSTRAP_RELOAD_TIMEOUT`` we let Kea keep
# running on its pre-boot config, which answers nobody (#6308); the run loop
# asks again until the daemon answers (``_retry_unreached``).
_BOOTSTRAP_RELOAD_TIMEOUT = 15.0
_BOOTSTRAP_RELOAD_INTERVAL = 1.0

# Outcomes of one daemon's reload attempt. Only REJECTED is a verdict about
# the config itself; UNREACHABLE means we never got to ask (#882); UNVALIDATED
# means the ``-T`` preflight could not run, so the config was not reloaded
# and is not known to be good either (#1447).
RELOAD_OK = "ok"
RELOAD_REJECTED = "rejected"
RELOAD_UNVALIDATED = "unvalidated"
RELOAD_UNREACHABLE = "unreachable"


def _doc_fingerprint(doc: dict[str, Any], extra: str) -> str:
    return hashlib.sha256(
        (json.dumps(doc, sort_keys=True) + "\0" + extra).encode()
    ).hexdigest()


class SyncLoop:
    def __init__(
        self,
        cfg: AgentConfig,
        token_ref: list[str],
        heartbeat: Any,
        ha_poller: Any | None = None,
        peer_watcher: Any | None = None,
        on_bundle: Callable[[dict[str, Any]], None] | None = None,
    ):
        self.cfg = cfg
        # #5704 — told every bundle the agent loads (the cached one at boot
        # included), so the DISCOVER watch follows the bundle's flag.
        self.on_bundle = on_bundle
        self.token_ref = token_ref
        self.heartbeat = heartbeat
        self.ha_poller = ha_poller
        self.peer_watcher = peer_watcher
        # #7209 — shared, through the state dir, with the peer watcher.
        self._peer_cache = PeerCache(cfg.state_dir / CACHE_FILE_NAME)
        self._stop = threading.Event()
        # #1247 — every apply goes through this. The sync loop is not the
        # only thread that applies: the HA peer-IP watcher re-renders from
        # its own thread, and without a lock the two could interleave —
        # writing Kea's files, reloading, reverting — and leave an OLDER
        # bundle live while ``_current_etag`` reports the newer one.
        # Re-entrant because a failed apply reverts from inside the lock.
        self._apply_lock = threading.RLock()
        # #1247 — the bundle Kea is actually RUNNING, which is not always
        # ``_current_etag``: after a revert (or a boot from previous) the loop
        # parks on the refused etag while Kea runs last-known-good. A
        # host-state re-render must re-render THIS, or it is dropped exactly
        # when the agent is already degraded.
        self._live: tuple[dict[str, Any], str] | None = None
        self._current_etag: str | None = None
        # #2052 — the re-registration this loop last caught up with.
        self._reauth_gen = reauth_generation()
        self._consecutive_failures = 0
        self._offline = False
        # #882 — last-known-good revert. ``quarantine`` remembers an etag
        # whose apply Kea refused so we stop re-applying it every poll;
        # ``apply_status`` is what the heartbeat reports upward.
        self._quarantine = Quarantine(self.cfg.state_dir)
        self.apply_status = ApplyStatus()
        self.heartbeat.config_apply = self.apply_status
        # Set by _reload_socket so the raised ConfigApplyError can carry
        # Kea's own words rather than a generic "rejected".
        self._last_reload_error: str | None = None
        # #3790 — the Dhcp4 document (and HA TLS fingerprint) the running
        # daemon last confirmed, i.e. the base an incremental apply diffs
        # against. None = unknown (start-up, or any apply the daemon did not
        # confirm), which forces a full reload.
        self._applied_doc4: tuple[dict[str, Any], str] | None = None
        # #882 — did a Kea daemon actually ACCEPT the config we just wrote?
        # An unreachable control socket is not a rejection (Kea may be
        # restarting) so it must not revert — but it is not an acceptance
        # either, and only an accepted bundle may be promoted to
        # ``previous.json``. Without this the "last-known-GOOD" fallback can
        # end up holding a document no daemon has ever loaded.
        self._reload_confirmed = False
        # #1140 — the host global IPv6 addresses the last render gave
        # kea-dhcp6 as unicast sockets, or None when the render served no v6
        # scope (then the addresses don't matter). ``run`` re-renders when
        # the live set drifts from this: an entry for an address the host
        # no longer holds makes kea-dhcp6 refuse its whole config the next
        # time it loads it.
        self._v6_unicast_applied: tuple[tuple[str, str], ...] | None = None
        # #1247 — each daemon's result from the last reload, so a refused
        # host-state re-render reloads back only a daemon that ACCEPTED the
        # new render (a Kea reload restarts the HA hook's state machine), and
        # the (live etag, addresses) the #1140 recheck saw refused, so it
        # does not retry the same refusal every loop.
        self._last_reload_results: dict[str, str] = {}
        self._v6_refused: tuple[str, tuple[tuple[str, str], ...]] | None = None
        # #3779 — per daemon, what it last CONFIRMED loading: (fingerprint of
        # its rendered document + the HA TLS files it references, the daemon's
        # own ``config-hash-get`` right after that reload). A reload restarts
        # the HA hook's state machine, so a daemon whose document did not
        # change is left alone. Dropped on any non-OK result.
        self._applied: dict[str, tuple[str, str]] = {}
        # Daemons this apply actually sent ``config-reload`` to, and that
        # accepted it. A daemon skipped as unchanged is in
        # ``_last_reload_results`` as OK but NOT here: it never loaded the
        # render, so restoring the documents must not reload it.
        self._reloaded: set[str] = set()

        # Preload cached bundle — offline-operation guarantee.
        #
        # Kea was just launched by the entrypoint with the Dockerfile-baked
        # config, which listens on no interface (#6308), and will not pick up
        # the rendered bundle unless we issue a config-reload. Retry the
        # reload for a few seconds to cover Kea's own startup (socket may not
        # exist yet). A daemon still not answering is asked again by the run
        # loop: with a 304 on /config nothing else would.
        bundle, etag = load_config(self.cfg.state_dir)
        # #882 — a restart must not re-break Kea with the bundle that broke
        # it. ``current.json`` is what the control plane last SENT, which is
        # not necessarily what loaded; if that bundle is quarantined, boot
        # from the last-known-good instead.
        booting_from_previous = False
        if bundle is not None and self._quarantine.blocks(etag):
            prev_bundle, prev_etag = load_previous_config(self.cfg.state_dir)
            if prev_bundle is not None:
                log.warning(
                    "bootstrap_skipping_quarantined_bundle",
                    failed_etag=etag,
                    booting_etag=prev_etag,
                    reason=self._quarantine.reason,
                )
                self._set_status(
                    ApplyStatus(
                        status=STATUS_REVERTED,
                        etag=prev_etag,
                        failed_etag=etag,
                        error=self._quarantine.reason,
                    )
                )
                bundle, etag = prev_bundle, prev_etag
                booting_from_previous = True
        if bundle is not None:
            self._notify_bundle(bundle)
            self._current_etag = etag
            on_disk = self._snapshot_kea_documents()
            try:
                self._apply_bundle(
                    bundle,
                    reload_kea=True,
                    reload_retry_timeout=_BOOTSTRAP_RELOAD_TIMEOUT,
                )
                self._live = (bundle, etag or "")
                if not booting_from_previous:
                    # #4139 — the cache boot reports its verdict like the DNS
                    # agent's does. Without it the heartbeats carry nothing, and
                    # on an unchanged bundle (every poll 304) the row a restart
                    # cleared to unknown never read ok again. Booting from
                    # ``previous`` keeps the REVERTED status set above.
                    self._set_status(ApplyStatus(status=STATUS_OK, etag=etag))
                if not booting_from_previous and self._reload_confirmed:
                    # #882 — ``current`` demonstrably loads, so it becomes the
                    # bundle we fall back TO. Skipped when we booted from
                    # ``previous``: committing there would copy the still-bad
                    # ``current.json`` over the only good config we have — and
                    # skipped when no daemon confirmed the config (every
                    # control socket unreachable), since an unverified bundle
                    # is not a safe revert target.
                    commit_config(self.cfg.state_dir, etag or "")
                # #296 A2 — warm-restart readiness. The hostPath cache carries
                # the bundle we just successfully re-applied; the marker tells
                # the K8s readinessProbe this pod is ready to serve without
                # waiting for the next control-plane long-poll round-trip.
                _touch_ready_marker(self.cfg.state_dir)
                log.info("dhcp_agent_bootstrap_from_cache", etag=etag)
                # #170 Wave C1 — fleet-upgrade / reboot / SNMP / NTP
                # trigger-file writes moved to the supervisor's
                # heartbeat loop. The DHCP service container drops its
                # host bind mounts (``/etc/spatiumddi-host``,
                # ``/boot/efi-host``, ``/var/lib/spatiumddi-host/
                # release-state``, ``/run/udev``) in C1 so it can no
                # longer write the trigger surface anyway; the
                # supervisor's appliance-state module is the single
                # producer of appliance-host trigger files now.
            except Exception as e:
                # #882 — the cached bundle no longer loads. Quarantine it and
                # fall back rather than leave Kea on the baked image config.
                log.exception("bootstrap_cache_apply_failed")
                if booting_from_previous:
                    self._put_back_unaccepted(on_disk)
                    # It was the last-known-GOOD bundle that just failed, not
                    # ``current`` — ``etag`` was rebound to ``prev_etag`` above.
                    # Do NOT quarantine it: that would overwrite the record
                    # naming the bundle which actually broke us, un-quarantining
                    # the poison pill so the next poll applies it again.
                    self._set_status(
                        ApplyStatus(
                            status=STATUS_REVERT_FAILED,
                            failed_etag=self._quarantine.etag,
                            error=truncate_error(str(e)),
                        )
                    )
                    log.error(
                        "bootstrap_last_known_good_apply_failed",
                        failed_etag=self._quarantine.etag,
                        previous_etag=etag,
                    )
                else:
                    if etag:
                        self._quarantine.record(etag, truncate_error(str(e)))
                    self._bootstrap_fallback(etag, e, on_disk)

    def _notify_bundle(self, bundle: dict[str, Any]) -> None:
        if self.on_bundle is None:
            return
        try:
            self.on_bundle(bundle)
        except Exception as exc:  # noqa: BLE001 -- a watch must never cost the apply
            log.warning("sync_bundle_hook_failed", error=str(exc))

    def _set_status(self, status: ApplyStatus) -> None:
        self.apply_status = status
        self.heartbeat.config_apply = status

    def _bootstrap_fallback(
        self, failed_etag: str | None, exc: BaseException, on_disk: dict[str, Any]
    ) -> None:
        """Boot from the last-known-good bundle after ``current`` failed (#882)."""
        prev_bundle, prev_etag = load_previous_config(self.cfg.state_dir)
        if prev_bundle is None or prev_etag == failed_etag:
            self._put_back_unaccepted(on_disk)
            self._set_status(
                ApplyStatus(
                    status=STATUS_NO_PREVIOUS,
                    failed_etag=failed_etag,
                    error=truncate_error(str(exc)),
                )
            )
            log.error("bootstrap_no_last_known_good", failed_etag=failed_etag)
            return
        try:
            self._apply_bundle(
                prev_bundle,
                reload_kea=True,
                reload_retry_timeout=_BOOTSTRAP_RELOAD_TIMEOUT,
            )
        except Exception as revert_exc:
            self._put_back_unaccepted(on_disk)
            self._set_status(
                ApplyStatus(
                    status=STATUS_REVERT_FAILED,
                    failed_etag=failed_etag,
                    error=truncate_error(f"{exc} (revert also failed: {revert_exc})"),
                )
            )
            log.exception("bootstrap_last_known_good_apply_failed")
            return
        self._live = (prev_bundle, prev_etag or "")
        self._current_etag = prev_etag
        self._set_status(
            ApplyStatus(
                status=STATUS_REVERTED,
                etag=prev_etag,
                failed_etag=failed_etag,
                error=truncate_error(str(exc)),
            )
        )
        _touch_ready_marker(self.cfg.state_dir)
        log.warning(
            "bootstrap_from_last_known_good",
            failed_etag=failed_etag,
            booted_etag=prev_etag,
        )

    def _apply_with_revert(self, bundle: dict[str, Any], etag: str) -> bool:
        """Apply ``bundle``; on failure fall back to the last-known-good (#882).

        Returns True when ``bundle`` is live, False when it was rejected.

        Unlike the DNS agent, a revert here always rewrites the on-disk Kea
        documents even when the running daemon was never disturbed. The
        ``-T`` preflight rejects without touching the running server, so the
        daemon is fine — but ``_apply_bundle`` has already written the
        refused document to ``kea_config_path``, and that file is what Kea
        reads on its next start. Leaving it would turn a rejected apply into
        a crash loop the next time the container restarts. With no good
        bundle to re-render, the document that was on disk is put back.
        """
        with self._apply_lock:
            on_disk = self._snapshot_kea_documents()
            try:
                self._apply_bundle(bundle, reload_kea=True, allow_incremental=True)
            except ConfigApplyError as e:
                self._handle_apply_failure(etag, e.phase, e.cause, on_disk)
                return False
            except Exception as e:
                self._handle_apply_failure(etag, None, e, on_disk)
                return False

            self._quarantine.clear()
            self._live = (bundle, etag)
            if self._reload_confirmed:
                commit_config(self.cfg.state_dir, etag)
            else:
                # Written, not confirmed — every control socket was unreachable,
                # so nothing has validated this document. Keep the previous
                # last-known-good rather than promoting a bundle Kea may refuse
                # the moment it comes back.
                log.info("config_not_committed_unconfirmed", etag=etag)
            self._set_status(ApplyStatus(status=STATUS_OK, etag=etag))
            return True

    def _handle_apply_failure(
        self,
        etag: str,
        phase: str | None,
        cause: BaseException,
        on_disk: dict[str, Any],
    ) -> None:
        log.error("sync_apply_failed", etag=etag, phase=phase, error=str(cause))
        self._quarantine.record(etag, truncate_error(f"{phase or 'apply'}: {cause}"))

        prev_bundle, prev_etag = load_previous_config(self.cfg.state_dir)
        if prev_bundle is None:
            self._put_back_unaccepted(on_disk)
            self._set_status(
                ApplyStatus(
                    status=STATUS_NO_PREVIOUS,
                    failed_etag=etag,
                    phase=phase,
                    error=truncate_error(str(cause)),
                )
            )
            log.error("sync_no_last_known_good", failed_etag=etag)
            return

        try:
            self._apply_bundle(prev_bundle, reload_kea=True)
        except Exception as revert_exc:
            self._put_back_unaccepted(on_disk)
            self._set_status(
                ApplyStatus(
                    status=STATUS_REVERT_FAILED,
                    failed_etag=etag,
                    phase=phase,
                    error=truncate_error(f"{cause} (revert also failed: {revert_exc})"),
                )
            )
            log.exception("sync_revert_failed", failed_etag=etag)
            return

        self._live = (prev_bundle, prev_etag or "")
        self._set_status(
            ApplyStatus(
                status=STATUS_REVERTED,
                etag=prev_etag,
                failed_etag=etag,
                phase=phase,
                error=truncate_error(str(cause)),
            )
        )
        self.heartbeat.daemon_status = {
            "status": "degraded",
            "reason": f"config_apply_reverted: {truncate_error(str(cause))}",
        }
        log.warning(
            "sync_reverted_to_last_known_good", failed_etag=etag, live_etag=prev_etag
        )

    def stop(self) -> None:
        self._stop.set()

    def _client(self) -> httpx.Client:
        # server holds for ~longpoll_timeout seconds, give client a bit more
        return httpx.Client(
            base_url=self.cfg.control_plane_url,
            verify=self.cfg.httpx_verify(),
            timeout=self.cfg.longpoll_timeout + 15.0,
        )

    @staticmethod
    def _atomic_write_json(path: Path, doc: dict[str, Any]) -> None:
        """Write ``doc`` to ``path`` via the temp-write-then-rename pattern.

        The rename is atomic on POSIX so a reader (or a crash mid-write)
        never sees a half-written Kea config.
        """
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.parent.mkdir(parents=True, exist_ok=True)
        # #6543 — the characters as they are: Kea's JSON reader takes no
        # ``\uXXXX`` above 00ff and refuses the whole configuration for one.
        tmp.write_text(
            json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False), encoding="utf-8"
        )
        tmp.replace(path)

    def _reload_socket(
        self,
        socket_path: Path,
        config_path: Path,
        daemon: str,
        reload_retry_timeout: float,
    ) -> str:
        """Preflight (``kea-dhcpX -T``) then reload one Kea daemon.

        Returns ``RELOAD_OK`` / ``RELOAD_REJECTED`` / ``RELOAD_UNVALIDATED``
        / ``RELOAD_UNREACHABLE``. Never raises, so a v6 failure can't abort
        the v4 apply (and vice-versa). The failure modes are distinguished
        (#477), and #882 makes that distinction load-bearing rather than only
        cosmetic: a REJECTED config is known-bad and triggers a revert to the
        last config Kea accepted, while an UNREACHABLE socket says nothing
        about the config — reverting there would discard a perfectly good
        bundle because Kea happened to be restarting.

        * **Config rejected** — ``-T`` exits 1, or the reload itself answers
          with a non-zero result. Terminal (retrying won't fix a bad render),
          so surface Kea's *actual* error text in ``daemon_status`` and skip
          the reload rather than disturb a running daemon with a config it
          will reject. This is what turns an opaque "degraded" into "pool
          10.0.0.0/24 is not part of the subnet …".
        * **Preflight could not run** — ``-T`` missing, timed out, crashed.
          No verdict either way, so fail closed: no reload, and the apply
          is not reported as OK (#1447).
        * **Socket not ready** — an ``OSError`` connecting to the control
          socket during Kea's startup window. Retry until the deadline.

        The preflight is a separate process on ``config_path`` — the file
        ``config-reload`` reads — and never the ``config-test`` command: on
        Kea 3.0.3 that leaves the running daemon unable to start the HA
        hook's HTTP listener (#1447).
        """
        try:
            config_check(daemon, config_path)
        except KeaConfigRejected as e:
            return self._report_rejected(daemon, e)
        except KeaCheckUnavailable as e:
            log.warning("kea_config_unvalidated", daemon=daemon, error=str(e))
            # ``config_apply_`` prefix: the daemon was not touched and is still
            # serving, so the control plane must read this as a failed apply
            # (#882), not as a daemon that is down (#1067).
            self.heartbeat.daemon_status = {
                "status": "degraded",
                "reason": f"config_apply_unvalidated: {daemon}: {e}",
            }
            self._last_reload_error = f"{daemon}: {e}"
            return RELOAD_UNVALIDATED
        deadline = time.monotonic() + reload_retry_timeout
        last_err: Exception | None = None
        while True:
            try:
                config_reload(socket_path)
                return RELOAD_OK
            except (KeaCtrlError, OSError) as e:
                # Retry BOTH classes through the deadline. An OSError is the
                # control socket not being up yet; and during Kea's startup
                # window the command channel can answer with a *transient*
                # KeaCtrlError (empty / non-JSON / not-ready) that a moment
                # later succeeds — so a rejection is only treated as terminal
                # once the retry window is exhausted. In the steady-state apply
                # path reload_retry_timeout is 0, so a failure reports at once.
                last_err = e
                if time.monotonic() >= deadline:
                    break
                log.debug(
                    "kea_reload_socket_retry",
                    daemon=daemon,
                    error=str(e),
                    wait=_BOOTSTRAP_RELOAD_INTERVAL,
                )
                if self._stop.wait(_BOOTSTRAP_RELOAD_INTERVAL):
                    break
        # Deadline exhausted — report the reason that fits the last error: a
        # config Kea rejected (surface its text) vs a socket we never reached.
        if isinstance(last_err, KeaCtrlError):
            return self._report_rejected(daemon, last_err)
        log.warning("kea_config_reload_failed", daemon=daemon, error=str(last_err))
        self.heartbeat.daemon_status = {
            "status": "degraded",
            "reason": f"{daemon}_socket_unreachable: {last_err}",
        }
        self._last_reload_error = f"{daemon}: {last_err}"
        return RELOAD_UNREACHABLE

    @staticmethod
    def _tls_fingerprint(tls_dir: Path) -> str:
        """Digest of the HA TLS credential files the dhcp4 document points at:
        a rotation rewrites them without touching the document."""
        h = hashlib.sha256()
        if tls_dir.is_dir():
            for f in sorted(tls_dir.iterdir()):
                if f.is_file():
                    h.update(f.name.encode() + b"\0" + f.read_bytes() + b"\0")
        return h.hexdigest()

    def _reload_if_changed(
        self,
        socket_path: Path,
        config_path: Path,
        daemon: str,
        reload_retry_timeout: float,
        fingerprint: str,
    ) -> str:
        """``_reload_socket``, skipped when this daemon already runs this
        document (#3779). Skipping needs proof: the fingerprint matches what
        the daemon last confirmed AND its live ``config-hash-get`` still
        equals the hash recorded then, so a restarted or unreachable daemon is
        reloaded. A skipped daemon counts as applied OK."""
        base = self._applied.get(daemon)
        if base is not None and base[0] == fingerprint:
            live = config_hash_get(socket_path)
            if live is not None and live == base[1]:
                log.info("kea_reload_skipped_unchanged", daemon=daemon)
                return RELOAD_OK
        result = self._reload_socket(
            socket_path, config_path, daemon, reload_retry_timeout
        )
        if result == RELOAD_OK:
            self._reloaded.add(daemon)
        live_hash = config_hash_get(socket_path) if result == RELOAD_OK else None
        if live_hash is not None:
            self._applied[daemon] = (fingerprint, live_hash)
        else:
            self._applied.pop(daemon, None)
        return result

    def _known_subnets_v4(self) -> list[dict[str, Any]]:
        """The subnet4 entries the daemon runs now: the confirmed document, or
        failing that the file on disk (written by the previous apply)."""
        if self._applied_doc4 is not None:
            return list(self._applied_doc4[0].get("subnet4") or [])
        try:
            doc = json.loads(self.cfg.kea_config_path.read_text(encoding="utf-8"))
            return list((doc.get("Dhcp4") or {}).get("subnet4") or [])
        except (OSError, ValueError):
            return []

    def _reload_dhcp4(
        self,
        dhcp4_doc: dict[str, Any],
        tls_fp: str,
        reload_retry_timeout: float,
        *,
        allow_incremental: bool,
        permission: dict[str, Any] | None,
    ) -> str:
        """Bring kea-dhcp4 onto ``dhcp4_doc`` (#3790).

        A change confined to ``subnet4`` is applied through the subnet_cmds /
        host_cmds hooks, which leaves the HA hook alone; anything else, or any
        failure on the way, is the full ``config-reload`` from the file this
        apply already wrote, so the daemon always ends on the whole document.
        """
        socket_path = self.cfg.kea_control_socket
        fingerprint = _doc_fingerprint(dhcp4_doc, tls_fp)
        base = self._applied.get("dhcp4")
        unchanged = base is not None and base[0] == fingerprint
        if allow_incremental and not unchanged:
            outcome = self._try_incremental(dhcp4_doc, tls_fp, permission)
            if outcome is not None:
                if outcome == RELOAD_OK:
                    live = config_hash_get(socket_path)
                    if live is not None:
                        self._applied["dhcp4"] = (fingerprint, live)
                    else:
                        self._applied.pop("dhcp4", None)
                    self._applied_doc4 = (dhcp4_doc["Dhcp4"], tls_fp)
                    self._publish_applied_ids(dhcp4_doc["Dhcp4"])
                return outcome
        result = self._reload_if_changed(
            socket_path,
            self.cfg.kea_config_path,
            "dhcp4",
            reload_retry_timeout,
            fingerprint,
        )
        if result == RELOAD_OK:
            self._applied_doc4 = (dhcp4_doc["Dhcp4"], tls_fp)
            self._publish_applied_ids(dhcp4_doc["Dhcp4"])
        else:
            self._applied_doc4 = None
        return result

    def _publish_applied_ids(self, doc: dict[str, Any]) -> None:
        if incremental.hooks_installed():
            self.heartbeat.applied_subnet_ids = incremental.subnet_ids(doc)

    def _try_incremental(
        self,
        dhcp4_doc: dict[str, Any],
        tls_fp: str,
        permission: dict[str, Any] | None,
    ) -> str | None:
        """Apply a subnet-only change in memory. Returns ``RELOAD_OK`` when it
        landed, ``RELOAD_REJECTED`` when ``kea-dhcp4 -T`` refused the document,
        and None for "not applicable or failed: reload in full"."""
        base = self._applied_doc4
        if (
            base is None
            or not permission
            or not permission.get("ok")
            or base[1] != tls_fp
            or not incremental.hooks_installed()
        ):
            return None
        try:
            plan = incremental.plan_subnet_diff(base[0], dhcp4_doc["Dhcp4"])
        except incremental.PlanError as e:
            log.info("kea_incremental_not_applicable", reason=str(e))
            return None
        if plan is None:
            return None
        # Same validation as a reload: the whole file, before the daemon is
        # touched. A refusal keeps the #882 meaning (quarantine + revert).
        try:
            config_check("dhcp4", self.cfg.kea_config_path)
        except KeaConfigRejected as e:
            return self._report_rejected("dhcp4", e)
        except KeaCheckUnavailable:
            return None

        socket_path = self.cfg.kea_control_socket

        def send(
            command: str, args: dict[str, Any] | None, accept: tuple[int, ...]
        ) -> dict[str, Any]:
            return send_command(socket_path, command, args, accept_results=accept)

        try:
            if not incremental.hooks_loaded(send):
                log.info("kea_incremental_hooks_not_loaded")
                return None
            if incremental.live_subnet_ids(send) != incremental.subnet_ids(base[0]):
                # The daemon is not where we think it is (restarted, or an
                # earlier apply half-landed): a reload resets it to the file.
                log.warning("kea_incremental_base_mismatch")
                return None
            incremental.execute(plan, send)
        except (KeaCtrlError, OSError, RuntimeError) as e:
            log.warning("kea_incremental_failed_reloading", error=str(e))
            self._applied_doc4 = None
            self._applied.pop("dhcp4", None)
            return None
        log.info("kea_incremental_applied", commands=len(plan.commands))
        return RELOAD_OK

    def _report_rejected(self, daemon: str, err: Exception) -> str:
        log.warning("kea_config_rejected", daemon=daemon, error=str(err))
        self.heartbeat.daemon_status = {
            "status": "degraded",
            "reason": f"{daemon}_config_rejected: {err}",
        }
        self._last_reload_error = f"{daemon}: {err}"
        return RELOAD_REJECTED

    def _apply_bundle(
        self,
        bundle: dict[str, Any],
        *,
        reload_kea: bool,
        reload_retry_timeout: float = 0.0,
        allow_incremental: bool = False,
    ) -> None:
        """Render bundle → write Kea config → reload daemon.

        ``allow_incremental`` lets a subnet-only change reach kea-dhcp4 through
        the subnet_cmds / host_cmds hooks instead of ``config-reload`` (#3790).
        Only the control plane's own bundle asks for it: a revert or a host
        re-render always reloads in full.

        The control-plane long-poll returns an envelope ``{server_id,
        etag, bundle: {...}, pending_ops}``. The render expects the
        inner dict. Fall back to the envelope if ``bundle`` isn't
        there so cached v0 responses (pre-envelope) still render.
        """
        # #882 — reset per apply; set below once a daemon accepts the doc.
        self._reload_confirmed = False
        self._reloaded = set()
        self._last_reload_results = {}
        # Issue #258 — explicit narrowing. Pre-#258 the inline
        # ternary fell through to ``bundle`` for ANY non-dict value
        # of ``bundle["bundle"]`` (list, str, None, …) and the
        # downstream ``render_kea`` would render against the
        # envelope shape, producing a blank ``subnet4: []`` config.
        # Now we narrow explicitly: only the dict shape becomes
        # ``inner``; anything else (including a v0 cached response
        # with no envelope wrapper) falls back to the outer bundle
        # only when it is itself a dict.
        inner_candidate = bundle.get("bundle")
        if isinstance(inner_candidate, dict):
            inner = inner_candidate
        elif isinstance(bundle, dict):
            inner = bundle
        else:
            log.warning(
                "dhcp_sync_unexpected_bundle_shape",
                outer_type=type(bundle).__name__,
                inner_type=type(inner_candidate).__name__,
            )
            return
        # ``leases6`` is a file beside the v4 one (``kea-leases4.csv`` →
        # ``kea-leases6.csv``, :mod:`.lease_files`) so the v6 daemon never
        # writes the v4 lease store.
        lease_file_v6 = str(self.cfg.kea_lease_file_v6)
        # #1140 — detected immediately before the write, so the document
        # names only addresses the host holds now. A stale one would not
        # just miss a socket: kea-dhcp6 refuses the whole config.
        v6_unicast = global_ipv6_addresses()
        ha_tls_dir = self.cfg.state_dir / "ha-tls"
        try:
            # The HA peer credential goes to disk first: the config written
            # below points Kea at these files, and Kea reads them at load.
            materialise_ha_tls(inner.get("failover"), ha_tls_dir)
            rendered = render_kea(
                inner,
                control_socket=str(self.cfg.kea_control_socket),
                lease_file=str(self.cfg.kea_lease_file),
                control_socket_v6=str(self.cfg.kea_control_socket_v6),
                lease_file_v6=lease_file_v6,
                v6_unicast=v6_unicast,
                ha_tls_dir=str(ha_tls_dir),
                extra_hooks=incremental.hook_libraries(),
                peer_cache=self._peer_cache,
            )
            if incremental.hooks_installed():
                # #3790 — an HA member never carries a subnet its partner lacks.
                rendered["Dhcp4"]["subnet4"] = incremental.apply_ordering(
                    rendered["Dhcp4"].get("subnet4") or [],
                    self._known_subnets_v4(),
                    inner.get("incremental"),
                )
        except Exception as e:
            # #882 — tag the phase. A render failure never reached Kea, so
            # the caller knows the running config is untouched.
            raise ConfigApplyError(PHASE_RENDER, e) from e
        # Keep the HA poller aligned with whether Kea is about to load
        # the HA hook — when the bundle has no failover block the hook
        # won't be loaded, so we don't want the poller spamming
        # ha-status-get (and logging errors) against a daemon that
        # won't answer.
        if self.ha_poller is not None:
            self.ha_poller.set_enabled(bool(inner.get("failover")))

        # Split the combined render into the two daemon-specific files.
        # kea-dhcp4 rejects a doc containing a stray ``Dhcp6`` key (and
        # kea-dhcp6 a stray ``Dhcp4``), so each file carries exactly one
        # top-level block. ``render_kea`` always emits both blocks (the
        # Dhcp6 one is an idle skeleton when there are no v6 scopes).
        dhcp4_doc = {"Dhcp4": rendered.get("Dhcp4", {})}
        dhcp6_doc = {"Dhcp6": rendered.get("Dhcp6", {})}
        self._v6_unicast_applied = (
            tuple(v6_unicast) if dhcp6_doc["Dhcp6"].get("subnet6") else None
        )

        # Write the combined render to rendered/ (for audit/debug) and
        # then atomically write each split doc to its live config path.
        save_rendered_kea(self.cfg.state_dir, rendered)
        self._atomic_write_json(self.cfg.kea_config_path, dhcp4_doc)
        self._atomic_write_json(self.cfg.kea_config_path_v6, dhcp6_doc)
        log.info(
            "dhcp_config_written",
            path=str(self.cfg.kea_config_path),
            path_v6=str(self.cfg.kea_config_path_v6),
            subnets=len(dhcp4_doc["Dhcp4"].get("subnet4", [])),
            subnets_v6=len(dhcp6_doc["Dhcp6"].get("subnet6", [])),
        )
        if reload_kea:
            # Reload both daemons independently. A v6 reload failure must
            # not abort the v4 apply (and vice-versa) — each is wrapped in
            # the same retry / tolerate-missing-socket logic, and the
            # heartbeat daemon_status reflects the worst of the two.
            self._last_reload_error = None
            tls_fp = self._tls_fingerprint(ha_tls_dir)
            r4 = self._reload_dhcp4(
                dhcp4_doc,
                tls_fp,
                reload_retry_timeout,
                allow_incremental=allow_incremental,
                permission=inner.get("incremental"),
            )
            r6 = self._reload_if_changed(
                self.cfg.kea_control_socket_v6,
                self.cfg.kea_config_path_v6,
                "dhcp6",
                reload_retry_timeout,
                _doc_fingerprint(dhcp6_doc, ""),
            )
            # At least one daemon checked this document and accepted it,
            # which is what makes it a legitimate revert target.
            self._last_reload_results = {"dhcp4": r4, "dhcp6": r6}
            self._reload_confirmed = RELOAD_OK in (r4, r6)
            if r4 == RELOAD_OK and r6 == RELOAD_OK:
                self.heartbeat.daemon_status = {"status": "ok"}
            elif RELOAD_REJECTED in (r4, r6):
                # #882 — Kea told us the config is wrong. Pre-#882 this fell
                # through: the caller advanced ``_current_etag``, called
                # ``_record_success()``, logged ``dhcp_config_applied`` and
                # stamped the readiness marker, all for a config that had
                # been refused. Worse, the refused document was left at
                # ``kea_config_path``, so the next container restart booted
                # Kea straight into it. Raise so the caller reverts the
                # files as well as the verdict.
                raise ConfigApplyError(
                    PHASE_RELOAD,
                    RuntimeError(self._last_reload_error or "Kea rejected the config"),
                )
            elif RELOAD_UNVALIDATED in (r4, r6):
                # #1447 — the ``-T`` preflight gave no verdict (missing,
                # timed out, crashed). Fail closed: the daemon was not
                # reloaded with this document, and it must not be committed
                # or reported as applied. Raised as a VALIDATE failure so the
                # caller quarantines (retried on backoff, which covers a
                # transient timeout) and puts the last-known-good document
                # back on disk.
                raise ConfigApplyError(
                    PHASE_VALIDATE,
                    RuntimeError(
                        self._last_reload_error or "Kea config check could not run"
                    ),
                )
            # An UNREACHABLE socket is NOT a verdict on the config — Kea may
            # simply be starting. daemon_status already says degraded; leave
            # the rendered files in place so the next reload picks them up.
        # IPv6 Router Advertisements (issue #524) — write + reload the
        # managed radvd.conf the control plane rendered. No-op unless
        # RADVD_MANAGED=1; best-effort so a radvd failure never disturbs
        # the Kea apply above.
        try:
            apply_radvd(inner.get("radvd_conf"))
        except Exception:  # noqa: BLE001 — defensive; never block apply
            log.exception("radvd_apply_failed")

        # Feed the peer-resolve watcher the bundle so it can track
        # hostname → IP drift and trigger a re-render if any peer's
        # IP changes. No-op when the bundle has no failover block.
        if self.peer_watcher is not None:
            try:
                self.peer_watcher.set_bundle(bundle)
            except Exception:  # noqa: BLE001 — defensive; never block apply
                log.exception("peer_watcher_set_bundle_failed")

    def _record_failure(self, reason: str) -> None:
        self._consecutive_failures += 1
        if not self._offline and self._consecutive_failures >= _FAILURE_THRESHOLD:
            self._offline = True
            log.warning(
                "control_plane_unreachable",
                reason=reason,
                action="operating_from_cached_config",
            )

    def _record_success(self) -> None:
        if self._offline:
            log.info("control_plane_reconnected")
        self._offline = False
        self._consecutive_failures = 0

    def _poll_once(self) -> None:
        gen = reauth_generation()
        if gen != self._reauth_gen:
            # #2052 — another thread re-registered: the row may be new, so
            # ask it for the whole bundle rather than a 304 on the old etag.
            self._reauth_gen = gen
            self._current_etag = None
        headers = {
            "Authorization": f"Bearer {self.token_ref[0]}",
            # #3143 — names this process, so a second live agent on the same
            # identity is refused rather than served alongside it.
            AGENT_INSTANCE_HEADER: AGENT_INSTANCE,
        }
        # #882 — a quarantined bundle is parked on a 304 by the etag we sent
        # last time, so the only way to give it another attempt is to stop
        # sending that etag. Dropping If-None-Match makes the server answer
        # 200 with whatever it holds now: the corrected bundle if the operator
        # has saved one, otherwise the same bundle for one more try.
        if self._quarantine.retry_due():
            log.info(
                "sync_quarantine_retry_due",
                etag=self._quarantine.etag,
                failures=self._quarantine.failures,
            )
            self._current_etag = None
        if self._current_etag:
            headers["If-None-Match"] = self._current_etag
        try:
            with self._client() as c:
                resp = c.get("/api/v1/dhcp/agents/config", headers=headers)
        except httpx.HTTPError as e:
            self._record_failure(f"http_error:{e}")
            log.warning("sync_http_error", error=str(e), offline=self._offline)
            self._stop.wait(_OFFLINE_RETRY_SECONDS if self._offline else 5.0)
            return

        if resp.status_code == 304:
            self._record_success()
            return
        if resp.status_code in (401, 404):
            # 401 = token expired/invalid. 404 = server row was deleted on the
            # control plane. #2052 — re-register in this thread and keep
            # polling; stopping it made the supervisor exit the container and
            # take Kea down with the agent.
            log.warning(
                "sync_will_rebootstrap",
                status=resp.status_code,
                reason="token_invalid" if resp.status_code == 401 else "server_missing",
            )
            reauthenticate(self.cfg, self.token_ref, headers["Authorization"][7:])
            # Force a fresh 200 for the new row (the apply is etag-gated).
            self._current_etag = None
            return
        if resp.status_code == 409 and resp.headers.get(DUPLICATE_INSTANCE_HEADER):
            # #3143 — another live agent process owns this server identity. Not
            # a re-registration case (a new token would not change which
            # process owns the row) and not an outage: Kea keeps serving the
            # config it has (non-negotiable #5). Loud, because this agent now
            # serves a configuration that no longer changes.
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
            # An Event wait, not a sleep: a stop request ends it at once.
            self._stop.wait(DUPLICATE_INSTANCE_BACKOFF)
            return
        if resp.status_code != 200:
            self._record_failure(f"status:{resp.status_code}")
            log.warning("sync_unexpected_status", status=resp.status_code)
            self._stop.wait(_OFFLINE_RETRY_SECONDS if self._offline else 5.0)
            return

        try:
            bundle = resp.json()
        except ValueError:
            self._record_failure("invalid_json")
            log.warning("sync_invalid_json")
            self._stop.wait(_OFFLINE_RETRY_SECONDS if self._offline else 5.0)
            return

        if bundle.get("pending_approval"):
            log.info("sync_pending_approval_waiting")
            self._stop.wait(10.0)
            self._record_success()
            return

        etag = bundle.get("etag") or resp.headers.get("ETag")
        if not etag:
            log.warning("sync_bundle_missing_etag")
            self._record_success()
            return

        # #1287 — lease ops act on the running daemon, not on the bundle, so
        # they run (and are acked with their real result) whether or not the
        # bundle below applies, is quarantined, or is refused.
        pending_ops = bundle.get("pending_ops") or []
        handled_ops = self._run_lease_ops(pending_ops)
        if (
            handled_ops
            and etag == self._current_etag
            and len(handled_ops) == len(pending_ops)
        ):
            # Only lease ops, on the bundle Kea already runs: nothing to
            # re-render, and a reload would only drop in-flight exchanges.
            self._record_success()
            return

        # #882 — the quarantine names ONE bundle. If the control plane is no
        # longer serving it, the operator has saved something else and the
        # record is moot: drop it now rather than let ``retry_due`` keep
        # forcing If-None-Match off on every poll for a bundle that no
        # longer exists.
        if self._quarantine.etag is not None and etag != self._quarantine.etag:
            self._quarantine.clear()

        save_config(self.cfg.state_dir, bundle, etag)
        # The watch is not part of Kea's config: follow the flag even for a
        # bundle that is then refused or quarantined.
        self._notify_bundle(bundle)

        # #170 Wave C1 — fleet-upgrade / reboot / SNMP / NTP trigger
        # writes moved to the supervisor's heartbeat loop. The
        # ConfigBundle's ``fleet_upgrade`` / ``snmp_settings`` /
        # ``ntp_settings`` blocks remain in the wire shape for
        # backwards compatibility with pre-C1 in-field agents; C1+
        # DHCP service containers ignore them because the supervisor's
        # appliance_state module is the only producer of appliance-
        # host trigger files now.

        if self._quarantine.blocks(etag):
            # Already known-bad. Park on this etag so the long-poll blocks
            # instead of re-rendering the same refused config every second.
            log.info("sync_skipping_quarantined_bundle", etag=etag)
            self._current_etag = etag
            self._record_success()
            return

        if not self._apply_with_revert(bundle, etag):
            # The bundle was refused. ``_current_etag`` still advances so the
            # loop parks on a 304 rather than spinning; the quarantine
            # decides when to try again. Deliberately no ``_record_success``
            # / readiness marker: the control plane is reachable, but this
            # server has NOT converged and must not look like it has.
            self._current_etag = etag
            return

        self._current_etag = etag
        self._record_success()
        log.info("dhcp_config_applied", etag=etag)

        # #296 A2 — stamp readiness marker AFTER the bundle was fetched,
        # persisted to the hostPath cache, and the Kea reload succeeded.
        # A failed apply returns early above so we never reach this point
        # on error.
        _touch_ready_marker(self.cfg.state_dir)

        # Ack any pending ops included in the bundle so the control plane
        # stops re-delivering them on the next long-poll. Acked directly (#5627):
        # the long-poll answers at once while an op is pending, and the
        # heartbeat that used to carry the ack is up to 30 s away, so each
        # unacked op made the loop fetch and re-apply this same bundle about
        # once a second until then.
        for op in bundle.get("pending_ops") or []:
            op_id = op.get("op_id")
            if op_id and op_id not in handled_ops:
                self._ack_op({"op_id": op_id, "result": "ok"})

    def _run_lease_ops(self, ops: list[dict[str, Any]]) -> set[str]:
        """Run ``lease4_del`` ops against Kea and queue their acks (#1287).

        The control plane purges a lease's rows when a device is re-provisioned
        to a static address; without deleting the lease in Kea too, the next
        lease snapshot (e.g. after an agent restart) brings it, its IPAM mirror
        and its DNS records back. A lease Kea no longer has is success: the op
        is redelivered until the ack lands, and an HA partner may have dropped
        it already. Returns the ids of the ops handled here.
        """
        handled: set[str] = set()
        for op in ops:
            if op.get("op_type") != "lease4_del":
                continue
            op_id = op.get("op_id")
            if not op_id:
                continue
            ip = str((op.get("payload") or {}).get("ip_address") or "")
            ack: dict[str, Any] = {"op_id": op_id, "result": "ok"}
            try:
                deleted = lease4_del(self.cfg.kea_control_socket, ip)
                log.info("kea_lease4_del", ip=ip, deleted=deleted)
            except (KeaCtrlError, OSError, ValueError) as e:
                log.warning("kea_lease4_del_failed", ip=ip, error=str(e))
                ack = {"op_id": op_id, "result": "error", "message": str(e)[:500]}
            self._ack_op(ack)
            handled.add(op_id)
        return handled

    def _ack_op(self, ack: dict[str, Any]) -> None:
        """Ack an op directly so the control plane stops re-serving it on every
        long-poll; the heartbeat carries it if the POST does not land."""
        op_id = ack["op_id"]
        try:
            with self._client() as c:
                resp = c.post(
                    f"/api/v1/dhcp/agents/ops/{op_id}/ack",
                    json=ack,
                    headers={"Authorization": f"Bearer {self.token_ref[0]}"},
                )
            if resp.status_code >= 400:
                self.heartbeat.pending_acks.append(ack)
        except httpx.HTTPError:
            self.heartbeat.pending_acks.append(ack)

    def peer_addresses_changed(self) -> bool | None:
        """An HA peer's name resolves differently from what Kea's file says, or
        from before (#1247, #7209). A refused bundle is tried again at once
        rather than at the end of its backoff, and the live one re-rendered."""
        with self._apply_lock:
            self._quarantine.retry_now()
            return self.reapply_current_bundle("ha_peer_ip_changed")

    def reapply_current_bundle(self, reason: str) -> bool | None:
        """Re-render the bundle Kea is running now, for a HOST change (#1247).

        For re-renders that host state forces rather than the control plane:
        an HA peer's hostname resolving to a new address, a host IPv6 address
        coming or going (#1140). What it deliberately does:

        * **It re-renders what is LIVE** (``_live``), read under the apply
          lock — never a caller's earlier snapshot, so it cannot put an older
          bundle back over a newer one; and not ``_current_etag`` either,
          which after a revert names a refused bundle while Kea runs
          last-known-good. So a peer that moves while the agent is already
          degraded is still followed.
        * **A refusal is not the bundle's fault.** The control plane changed
          nothing, so the etag is not quarantined (that would poison a
          known-good bundle) and there is nothing to "revert to" — the
          previous bundle re-rendered against the same host state is the
          same document. Instead the Kea documents written for the attempt
          are put back, and both daemons reloaded from them, so disk and
          daemon agree and the next container start does not boot into the
          refused render. The failure is reported as a reverted apply naming
          the reason.

        Returns True when the re-render is live, False when Kea refused it,
        None when nothing is live yet (Kea is still on its baked config).
        """
        with self._apply_lock:
            if self._live is None:
                log.info("reapply_skipped_nothing_live", reason=reason)
                return None
            bundle, etag = self._live
            snapshot = self._snapshot_kea_documents()
            self._last_reload_results = {}
            log.info("reapply_live_bundle", reason=reason, etag=etag)
            try:
                self._apply_bundle(bundle, reload_kea=True)
            except Exception as e:  # noqa: BLE001 — any failure restores the documents
                phase = e.phase if isinstance(e, ConfigApplyError) else None
                cause = e.cause if isinstance(e, ConfigApplyError) else e
                self._restore_kea_documents(snapshot)
                self._set_status(
                    ApplyStatus(
                        status=STATUS_REVERTED,
                        etag=etag,
                        failed_etag=etag,
                        phase=phase,
                        error=truncate_error(
                            f"re-render after {reason} refused: {cause}"
                        ),
                    )
                )
                log.error(
                    "reapply_refused_restored",
                    reason=reason,
                    etag=etag,
                    error=str(cause),
                )
                return False
            # Only claim OK when the live bundle IS the one the control plane
            # sent: after a revert, the status must keep saying so.
            if etag == self._current_etag:
                self._set_status(ApplyStatus(status=STATUS_OK, etag=etag))
            return True

    def reopen_sockets(self, reason: str) -> bool | None:
        """Make kea-dhcp4 re-open its sockets without changing its document (#4428).

        Kea binds a socket per interface address when it loads a config and
        never again, so an address that appeared or moved after the last
        reload needs a reload of the SAME document. ``_reload_if_changed``
        would skip that as unchanged, so this goes straight to
        ``_reload_socket`` (the ``-T`` preflight, then ``config-reload``),
        under the apply lock so it cannot interleave with a bundle apply.

        True when Kea took it, False when it did not, None when nothing is
        live yet (Kea is still on its baked config, which the first apply
        replaces anyway).
        """
        with self._apply_lock:
            if self._live is None:
                return None
            result = self._reload_socket(
                self.cfg.kea_control_socket, self.cfg.kea_config_path, "dhcp4", 0.0
            )
            log.info("kea_sockets_reopened", reason=reason, result=result)
            return result == RELOAD_OK

    def add_interface(self, daemon: str, name: str) -> bool | None:
        """Have the running ``daemon`` open the socket it skipped on ``name``
        (#6154), without a reload. Under the apply lock, so it cannot
        interleave with one. True when Kea then lists no fault for ``name``:
        ``interface-add`` answers success even when a socket did not open.
        None when nothing is live yet.

        ``interface-add`` retries every listed interface that has no socket,
        and ignores an entry it already has. It is sent the daemon's own list,
        never ``name``: that keeps the running config and its hash unchanged,
        and cannot widen an ``eth0/192.0.2.1`` entry to all of ``eth0`` (Kea
        refuses that outright, so the socket would never open).
        """
        socket_path = (
            self.cfg.kea_control_socket
            if daemon == "dhcp4"
            else self.cfg.kea_control_socket_v6
        )
        with self._apply_lock:
            if self._live is None:
                return None
            try:
                running = send_command(socket_path, "config-get")["arguments"]
                section = running["Dhcp4" if daemon == "dhcp4" else "Dhcp6"]
                listed = section["interfaces-config"]["interfaces"]
                send_command(socket_path, "interface-add", {"interfaces": listed})
                status = send_command(socket_path, "status-get")
            except KeaCommandUnsupported:
                raise
            except (KeaCtrlError, OSError, KeyError, TypeError) as e:
                log.warning(
                    "kea_interface_add_failed",
                    daemon=daemon,
                    iface=name,
                    error=str(e),
                )
                return False
            return name not in unopened_interfaces(status)

    def _snapshot_kea_documents(self) -> dict[str, Any]:
        """The Kea documents on disk now, so a refused re-render can put them
        back (#1247). ``None`` for a file that does not exist yet."""
        files: dict[Path, str | None] = {}
        for path in (self.cfg.kea_config_path, self.cfg.kea_config_path_v6):
            files[path] = path.read_text(encoding="utf-8") if path.exists() else None
        return {"files": files, "v6_unicast": self._v6_unicast_applied}

    def _put_back_unaccepted(self, snapshot: dict[str, Any]) -> None:
        """A bundle Kea refused and nothing to fall back to: put back the file
        of every daemon that did not accept the last render (#6308).

        Kea reads that file on its next start, and a refused one there makes it
        exit until the container gives up. What was there before is a document
        it ran, or the image's idle one, which answers nobody. No reload: the
        refusing daemon never left its old document, and one that accepted keeps
        both the new document and its file. So does one whose control socket did
        not answer: its document passed ``-T``, and the file is how that daemon
        gets it when it starts.
        """
        for daemon, path in (
            ("dhcp4", self.cfg.kea_config_path),
            ("dhcp6", self.cfg.kea_config_path_v6),
        ):
            text = snapshot["files"][path]
            result = self._last_reload_results.get(daemon)
            if text is None or result in (RELOAD_OK, RELOAD_UNREACHABLE):
                continue
            tmp = path.with_suffix(path.suffix + ".tmp")
            tmp.write_text(text, encoding="utf-8")
            tmp.replace(path)

    def _restore_kea_documents(self, snapshot: dict[str, Any]) -> None:
        """Put the snapshotted documents back, and reload from them only a
        daemon that ACCEPTED the refused render. The two daemons reload
        independently, so one can have taken it while the other refused;
        the refuser never left its old document and is not touched, since a
        Kea reload restarts the HA hook's state machine. ``_reload_socket``
        runs the ``-T`` preflight first and never raises."""
        self._v6_unicast_applied = snapshot["v6_unicast"]
        sockets = {
            self.cfg.kea_config_path: (self.cfg.kea_control_socket, "dhcp4"),
            self.cfg.kea_config_path_v6: (self.cfg.kea_control_socket_v6, "dhcp6"),
        }
        for path, text in snapshot["files"].items():
            if text is None:
                path.unlink(missing_ok=True)
                continue
            doc = json.loads(text)
            self._atomic_write_json(path, doc)
            socket_path, daemon = sockets[path]
            # #3779 — a daemon skipped as unchanged never loaded the refused
            # render (its document is the one being restored), so it is not
            # reloaded: that would reset its HA state for nothing.
            if daemon in self._reloaded:
                self._applied.pop(daemon, None)
                if daemon == "dhcp4":
                    self._applied_doc4 = None
                self._reload_socket(socket_path, path, daemon, 0.0)

    def _recheck_v6_unicast(self) -> None:
        """Re-render the current bundle when the host's global IPv6
        addresses no longer match the ones in kea-dhcp6's unicast list (#1140).

        The bundle's ETag cannot say this — the addresses are host state,
        not control-plane state — so nothing else would re-render. And it
        matters beyond a missing socket: an address that is gone from the
        interface makes kea-dhcp6 refuse the whole document the next time
        it loads it (a container restart), taking DHCPv6 down. Checked once
        per loop, which the long-poll paces at ~30 s; reading
        ``/proc/net/if_inet6`` is cheap.
        """
        applied = self._v6_unicast_applied
        if applied is None or self._live is None:
            return
        current = tuple(global_ipv6_addresses())
        if current == applied:
            return
        key = (self._live[1], current)
        if self._v6_refused == key:
            # Kea already refused the render for exactly this live bundle and
            # these addresses; retrying every loop would only reload the
            # daemons for the same answer. A new bundle or another address
            # change is a new question.
            return
        log.info(
            "dhcp6_unicast_addresses_changed",
            before=[f"{i}/{a}" for i, a in applied],
            after=[f"{i}/{a}" for i, a in current],
        )
        result = self.reapply_current_bundle("dhcp6_unicast_addresses_changed")
        self._v6_refused = key if result is False else None

    def _retry_unreached(self) -> None:
        """Ask again for a daemon whose control socket did not answer (#6308).

        It still runs what it started on, which for the image's config is
        nothing, and no one else would ask: the bundle's ETag has not moved,
        so every poll is a 304. A daemon that did take the bundle is skipped
        as unchanged by the re-apply.
        """
        unreached = RELOAD_UNREACHABLE in self._last_reload_results.values()
        if not unreached or self._live is None:
            return
        before = self.apply_status
        if not self.reapply_current_bundle("kea_unreachable"):
            return
        if before.status == STATUS_REVERTED:
            # Still not what the control plane saved.
            self._set_status(before)
        if self._reload_confirmed:
            # Accepted now, so it is what a later bad bundle falls back to.
            # ``commit_config`` skips a live bundle that is not ``current``.
            commit_config(self.cfg.state_dir, self._live[1])

    def run(self) -> None:
        while not self._stop.is_set():
            self._poll_once()
            self._recheck_v6_unicast()
            self._retry_unreached()
            # Safety net: cap poll rate even if the server returns 200s
            # back-to-back (bad bundle state, clock skew, etc.). The long-poll
            # blocks ~30s when etag matches, so this doesn't add latency in
            # the normal case.
            self._stop.wait(1.0)
