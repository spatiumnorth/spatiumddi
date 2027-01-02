"""Background watcher that keeps Kea HA peer URLs in sync with DNS.

Kea's HA hook takes address literals only, so the agent writes addresses into
Kea's file (``ha_peers``). They go stale when a peer container or pod gets a
new address (``docker compose --force-recreate``, a k8s restart, bridge-IP
churn), and a partner whose name did not resolve at render time stands there
with its last or a stand-in address (#7209).

Every ``CHECK_INTERVAL`` seconds this watcher resolves the peers of the
last-seen bundle again and, when what a render would write now is not what is
in Kea's file, re-renders and reloads Kea. It also reports a change of
addresses on its own, so that a configuration Kea refused is tried again.

A name that does not resolve keeps the last address it had, so a brief DNS
outage changes nothing.
"""

from __future__ import annotations

import ipaddress
import json
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import structlog

from .ha_peers import PeerCache, PeerURLs, resolve_peer_urls

log = structlog.get_logger(__name__)

# 30s balances responsiveness vs noise. Peer restarts typically settle
# in <5s on compose and <10s on k8s, so we'll pick up new IPs within
# the first half-minute.
CHECK_INTERVAL = 30.0

# A re-render Kea refused is not tried again for this long unless the
# addresses change: each attempt that reaches a reload restarts HA.
REFUSED_RETRY_SECONDS = 300.0


class PeerResolveWatcher:
    """Re-resolves HA peer hostnames and triggers reload on address change.

    ``apply_fn`` is called as ``apply_fn(bundle, reload_kea=True)``. The
    supervisor wires it to ``SyncLoop.peer_addresses_changed`` (#1247), which
    re-renders the bundle the sync loop has LIVE — the ``bundle`` argument only
    says which one this watcher saw — under the sync loop's apply lock and
    through its revert path, and lets a refused bundle be tried again. It used
    to be ``SyncLoop._apply_bundle`` itself, so a render Kea refused was only
    logged here and left on disk for the next container start to boot into,
    and this thread could race the sync loop's own apply.
    """

    def __init__(
        self,
        apply_fn: Callable[..., bool | None] | None = None,
        *,
        check_interval: float = CHECK_INTERVAL,
        config_path: Path | None = None,
        cache_path: Path | None = None,
    ):
        # ``apply_fn`` may be deferred so the supervisor can construct
        # the watcher before the SyncLoop (which the apply_fn closes
        # over) exists — see ``set_apply_fn`` (issue #265).
        self._apply_fn = apply_fn
        self._check_interval = check_interval
        self._config_path = config_path
        self._cache = PeerCache(cache_path)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._bundle: dict[str, Any] | None = None
        # What a render would have written at the last look, and which names
        # did not resolve then.
        #
        # These MUST be initialised in __init__, not in set_apply_fn: the #265
        # refactor made apply_fn deferrable, so set_apply_fn is called LATE (once
        # the SyncLoop exists) — but set_bundle() and _tick_once() both run before
        # that on the bootstrap-from-cache path and both touch them. Leaving
        # the state in set_apply_fn raised AttributeError on every set_bundle,
        # which sync.py swallowed as ``peer_watcher_set_bundle_failed`` — so the
        # HA peer-IP-drift self-healing this class exists to provide never ran.
        self._last: dict[str, str] | None = None
        self._unresolved: set[str] = set()
        # (addresses, monotonic time) of a re-render Kea refused.
        self._refused: tuple[dict[str, str], float] | None = None

    def set_apply_fn(self, apply_fn: Callable[..., bool | None]) -> None:
        """Arm the watcher with the SyncLoop's bundle-apply callback.

        Called by the supervisor after the SyncLoop is constructed so
        the watcher's apply path can never fire against a partially-
        wired chain (issue #265).
        """
        self._apply_fn = apply_fn

    def set_bundle(self, bundle: dict[str, Any]) -> None:
        """Called by the sync loop after each successful bundle apply.

        Remembers the addresses that apply had, so the first watcher tick
        doesn't spuriously fire "IP changed" on startup.
        """
        resolved = self._resolve(bundle)
        with self._lock:
            self._bundle = bundle
            self._last = None if resolved is None else resolved.urls

    def stop(self) -> None:
        self._stop.set()

    def run(self) -> None:
        while not self._stop.wait(self._check_interval):
            try:
                self._tick_once()
            except Exception:
                # Never let one bad look kill the watcher thread.
                log.exception("ha_peer_reresolve_failed")

    def _tick_once(self) -> None:
        with self._lock:
            bundle, last = self._bundle, self._last
        if bundle is None:
            return
        resolved = self._resolve(bundle)
        if resolved is None:
            return
        for host in sorted(set(resolved.unresolved) - self._unresolved):
            log.warning(
                "ha_peer_unresolved", hostname=host, using=resolved.unresolved[host]
            )
        for host in sorted(self._unresolved - set(resolved.unresolved)):
            log.info("ha_peer_resolved_again", hostname=host)
        self._unresolved = set(resolved.unresolved)
        with self._lock:
            self._last = resolved.urls

        moved = last is not None and resolved.urls != last
        # Compared with Kea's file, not only with the last look: the file can
        # hold an address this watcher never saw.
        in_file = self._addresses_in_file()
        stale = {
            name: (address, urlparse(resolved.urls[name]).hostname)
            for name, address in in_file.items()
            if name in resolved.urls
            and urlparse(resolved.urls[name]).hostname != address
        }
        if not (moved or stale):
            return
        if not moved and self._refused is not None:
            urls, since = self._refused
            if urls == resolved.urls and time.monotonic() - since < REFUSED_RETRY_SECONDS:
                return
        for name, (old, new) in stale.items():
            log.info("ha_peer_ip_changed", peer=name, old=old, new=new)
        if self._apply_fn is None:
            # Supervisor hasn't armed the watcher yet — log and bail. The
            # file still differs on the next tick.
            log.warning("ha_peer_reresolve_no_apply_fn", changes=len(stale))
            return
        try:
            result = self._apply_fn(bundle, reload_kea=True)
        except Exception:
            # Never let one failed reload kill the watcher thread.
            log.exception("ha_peer_reresolve_reload_failed")
            return
        # ``reapply_current_bundle`` answers True when the re-render is live,
        # False when Kea refused it (it has reverted and reported it) and None
        # when it re-applied nothing — nothing is live yet. None is not a
        # reload, so it must not be logged as one.
        self._refused = None
        if result is False:
            self._refused = (resolved.urls, time.monotonic())
            log.warning("ha_peer_reresolve_rejected_reverted", changes=len(stale))
        elif result is None:
            log.info("ha_peer_reresolve_not_applied", changes=len(stale))
        else:
            log.info("ha_peer_reresolve_reloaded", changes=len(stale))

    def _resolve(self, bundle: dict[str, Any]) -> PeerURLs | None:
        """The peer URLs a render would write now; ``None`` when no peer URL
        holds a name, so there is nothing that DNS could change."""
        hosts = self._peer_hosts(bundle)
        if all(_is_address(h) for h in hosts):
            return None
        inner = bundle.get("bundle")
        failover = (inner if isinstance(inner, dict) else bundle).get("failover")
        if not isinstance(failover, dict):
            return None
        return resolve_peer_urls(failover, self._cache)

    def _addresses_in_file(self) -> dict[str, str]:
        """``{peer name: address}`` of the HA hook in Kea's file, or ``{}``."""
        if self._config_path is None:
            return {}
        try:
            doc = json.loads(self._config_path.read_text())
            for hook in doc["Dhcp4"]["hooks-libraries"]:
                if not str(hook.get("library", "")).endswith("libdhcp_ha.so"):
                    continue
                peers = hook["parameters"]["high-availability"][0]["peers"]
                return {p["name"]: urlparse(p["url"]).hostname for p in peers}
        except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError):
            return {}
        return {}

    @staticmethod
    def _peer_hosts(bundle: dict[str, Any]) -> list[str]:
        """Extract peer hostnames from the bundle's failover block."""
        # Issue #260 — explicit narrowing matches sync._apply_bundle.
        # The inline-ternary form crashed on ``inner.get(...)`` when
        # ``bundle["bundle"]`` was a non-dict and the fallback was a
        # non-dict outer. New shape: only proceed if we land on a
        # dict; bail with an empty peer list otherwise.
        inner_candidate = bundle.get("bundle")
        if isinstance(inner_candidate, dict):
            inner = inner_candidate
        elif isinstance(bundle, dict):
            inner = bundle
        else:
            return []
        failover = inner.get("failover") or {}
        peers = failover.get("peers") or []
        hosts: list[str] = []
        for p in peers:
            try:
                host = urlparse(p.get("url", "")).hostname
            except Exception:  # noqa: BLE001 — malformed URL, skip quietly
                host = None
            if host:
                hosts.append(host)
        return hosts


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


__all__ = ["PeerResolveWatcher", "CHECK_INTERVAL"]
