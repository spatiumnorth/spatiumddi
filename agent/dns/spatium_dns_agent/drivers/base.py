"""Agent-side driver base class.

Mirrors the control-plane DNSDriverBase but on the container side — the agent
asks its driver to render configs, reload the daemon, and apply RFC 2136 /
RFC 2136 record ops over loopback.
"""

from __future__ import annotations

import os
import signal
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, NamedTuple

from ..config_apply import (
    PHASE_RELOAD,
    PHASE_RENDER,
    PHASE_VALIDATE,
    ConfigApplyError,
)

# Record-op kinds that describe an RRset, and so can carry the complete
# desired ``record["rrset"]`` the control plane stamps on them (#773).
# Everything else on the queue is zone-level (the ``dnssec_*`` ops) and
# branches off before any of the record machinery runs.
RRSET_OP_KINDS = frozenset({"create", "update", "delete"})

# #2835 — what a driver's ``reached_serial`` returns when an op applied but the
# serial the daemon now serves could not be read. The sync loop then reports
# nothing for the zone rather than the op's ``target_serial``: claiming the
# target is the unverified "in sync" this hook exists to replace. ``None``
# keeps its old meaning (the driver has nothing to say; report the target).
SERIAL_UNREAD: object = object()


def holds_render(tree: Path) -> bool:
    """Whether ``tree`` is a rendered tree, not the empty ``rendered`` that
    ``ensure_layout`` makes at every start (#6147)."""
    try:
        return any(tree.iterdir())
    except OSError:
        return False


class HeldZone(NamedTuple):
    """A zone the last apply left off the new config, and why (#1403)."""

    #: The zone's name as rendered, without the trailing dot.
    zone: str
    #: The view it was rendered into; ``None`` on a group without views.
    view: str | None
    #: The checker's own diagnostic, first line.
    reason: str
    #: True: the daemon keeps serving the zone's last good copy. False: the
    #: zone never loaded, so it is not served at all.
    served: bool
    #: True: held for its NAME (too long for the agent's files, #3843), not for
    #: anything in its data, so named-checkzone never saw it.
    name_hold: bool = False
    #: True: only the SIGNING is held (#6541). The zone is served from the new
    #: file, unsigned, because a signed zone may not hold its TTLs.
    unsigned: bool = False


class DriverBase(ABC):
    #: PID of the daemon this driver spawned or adopted; ``None`` until then.
    #: Every driver sets it at its spawn / adopt points (``start_daemon`` and
    #: the system-wide look-up in ``daemon_running``) and never clears it, so
    #: it is also the "has the daemon been launched at all" fact that
    #: :meth:`daemon_launched` reports.
    daemon_pid: int | None = None
    #: Zones the most recent :meth:`apply_config` left unserved because the
    #: daemon refused their data, each with the daemon's own reason. Reset at
    #: the start of every apply; read through :meth:`refused_zones`.
    _refused_zones: tuple[str, ...] = ()

    #: Zones the last successful :meth:`apply_config` held back rather than
    #: failing the whole apply for them (#1403): the rest of the bundle is
    #: live, these are not. Set by every apply of a driver that holds zones
    #: back (the BIND9 driver's zone check); always empty for the others. The
    #: sync loop reports them and re-renders the next bundle while any remain.
    held_back: tuple[HeldZone, ...] = ()

    def __init__(self, state_dir: Path):
        self.state_dir = state_dir

    @abstractmethod
    def render(self, bundle: dict[str, Any]) -> None:
        """Render config files (atomic to ``rendered.new``)."""

    @abstractmethod
    def validate(self) -> None:
        """Validate the rendered config. Raise on failure."""

    @abstractmethod
    def swap_and_reload(self) -> None:
        """Rename rendered.new → rendered, signal the daemon to reload."""

    @abstractmethod
    def apply_record_op(self, op: dict[str, Any]) -> dict[str, Any] | None:
        """Apply a RecordOp via loopback nsupdate via RFC 2136.

        Returns an optional dict carrying driver-specific result
        details — e.g. the PowerDNS driver returns DNSSEC state
        flags that ``sync.py`` propagates back to the control plane
        in the pending-op ACK. BIND9's driver returns ``None``
        (no extra signal to surface). Issue #251 — pre-fix the ABC
        declared ``-> None`` while powerdns.py already returned a
        dict; sync.py relied on the dict shape so the contract was
        already widened in practice.
        """

    def plan_op_batches(self, ops: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
        """Split ``ops`` into runs that :meth:`apply_record_op_batch` may apply
        together (#5025).

        Every op is in exactly one run, and the ops of one zone keep their
        order; a driver may move an op ahead of another ZONE's ops to join its
        zone's run (#5251). The default is one run per op, in order, so a
        driver that cannot batch keeps the per-op path."""
        return [[op] for op in ops]

    def apply_record_op_batch(self, ops: list[dict[str, Any]]) -> list[dict[str, Any] | None]:
        """Apply one run from :meth:`plan_op_batches` as a unit; one result per
        op, as :meth:`apply_record_op` returns it.

        Raises when the run could not be applied; the caller then applies each
        op on its own, so a driver must leave nothing half-applied that an op
        by op replay would not set right (ops are idempotent)."""
        return [self.apply_record_op(op) for op in ops]

    @abstractmethod
    def start_daemon(self) -> None:
        """Spawn the DNS daemon. Called once at startup."""

    @abstractmethod
    def daemon_running(self) -> bool:
        ...

    def wait_until_serving(self, timeout_s: float) -> bool:
        """Wait, bounded, until the daemon answers as a client would see it (#5596).

        The ready marker is stamped only once this is True. The default is
        True: PowerDNS and Technitium finish loading inside the apply itself,
        so the marker's own precondition (this boot's first successful apply)
        is the whole signal. BIND9 overrides it, since ``named`` keeps loading
        zones, RPZ policy zones included, after the apply has returned."""
        return True

    def stop_daemon(self, timeout_s: float = 30.0) -> bool:
        """Stop the daemon and wait for it (#5596). Returns True once it is gone,
        within ``timeout_s``. NOT called by the supervisor on SIGTERM: the daemon
        keeps answering until the container is torn down, because the pod stays
        the endpoint until then. Kept for any other caller.

        The default sends SIGTERM to ``daemon_pid`` and waits for it to exit
        (``pdns_server`` and ``dotnet`` both drain on it). BIND9 asks
        ``rndc halt`` first."""
        pid = self.daemon_pid
        if pid is None or not self.daemon_running():
            return True
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            return not self.daemon_running()
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if not self.daemon_running():
                return True
            time.sleep(0.2)
        return not self.daemon_running()

    def daemon_launched(self) -> bool:
        """True once this driver has spawned or adopted its daemon.

        ``start_daemon`` does not always start one: the BIND9 and PowerDNS
        drivers return WITHOUT a daemon when no config has been rendered yet
        (``named_conf_missing_startup_deferred`` /
        ``pdns_conf_missing_startup_deferred``) and leave the launch to
        ``swap_and_reload``, which the sync loop reaches once the control
        plane hands over the first bundle. A daemon that was never launched
        cannot have died, so the supervisor consults this before it reads
        ``daemon_running() == False`` as "exit and let the orchestrator
        restart us" (#1056).
        """
        return self.daemon_pid is not None

    def daemon_restarting(self) -> bool:
        """True while the driver is deliberately restarting its own daemon.

        An in-place restart (PowerDNS re-reading a changed ``pdns.conf``,
        #1353) runs on the sync thread and passes through moments the
        supervisor's 1 s liveness check would misread: the old daemon is
        stopping while ``daemon_pid`` still names it (read as a death, exit
        2), and ``daemon_pid`` is cleared before the new one is spawned (read
        as a deferred start). The supervisor gives no verdict while this is
        True. Drivers that never restart in place keep the default.
        """
        return False

    def daemon_version(self) -> str | None:
        """Version of the DNS daemon binary, e.g. ``"5.0.5"`` / ``"9.20.26"``.

        Reported on each heartbeat and persisted to ``dns_server.daemon_version``
        so the control plane can reason about what the fleet is actually
        running — the rolling-upgrade preflight needs it to tell an operator
        that crossing PowerDNS 4.x → 5.x performs a one-way LMDB schema
        migration (#638).

        ``None`` means "could not determine", which the control plane must
        treat as UNKNOWN — never as a specific version. Not abstract: a driver
        that has no cheap version probe simply doesn't report one.
        """
        return None

    def refused_zones(self) -> list[str]:
        """Zones the last successful :meth:`apply_config` could not serve.

        A non-empty list means the apply DID land — every other zone is
        served — but the daemon refused the data of the zones named here
        (one ``"<zone>: <daemon's reason>"`` string each; Technitium, which
        takes records one call at a time, reports one per refused record or
        setting). The sync loop
        reports that as a degraded apply and does NOT revert: re-applying
        the last-known-good bundle cannot make the daemon accept data it
        just refused, and would take the zones it did accept down with it.

        Drivers whose daemon loads all zones or none keep the empty default.
        BIND9 is one, but its zone check holds back a zone ``named-checkzone``
        refuses before the daemon sees it (:attr:`held_back`, #1403); the sync
        loop reports both kinds as the same partial apply.
        """
        return list(self._refused_zones)

    def control_plane_confirmed(self) -> None:
        """The control plane just answered that the live bundle is its current
        one: a 304 for it, or a 200 whose structure is the one applied.

        The hook for work that must never run off a cached bundle while the
        control plane is unreachable (non-negotiable #5); the PowerDNS driver
        deletes the zones the bundle dropped here (#4564). Called on the sync
        thread, possibly on every poll, so it must be cheap when idle.
        """
        return None

    def send_due_notifies(self) -> None:
        """Tell the secondaries of what was written since the last call (#7319).

        For a driver that has to ask its daemon for the NOTIFYs and may wait for the
        answer (PowerDNS). The sync loop calls this between two polls, when the last one
        is applied and reported. The other daemons send them by themselves."""
        return None

    def apply_config(self, bundle: dict[str, Any]) -> None:
        """Default orchestration: render → validate → swap+reload.

        Every failure is re-raised as :class:`ConfigApplyError` carrying the
        phase it happened in. The caller needs that to choose a recovery: a
        render or validate failure never reached the daemon, so nothing has
        to be undone beyond the staging tree, whereas a swap/reload failure
        means the live config directory has already been replaced and the
        previous bundle has to be re-rendered to get back to a known state
        (#882).
        """
        self._refused_zones = ()
        for phase, step in (
            (PHASE_RENDER, lambda: self.render(bundle)),
            (PHASE_VALIDATE, self.validate),
            (PHASE_RELOAD, self.swap_and_reload),
        ):
            try:
                step()
            except Exception as e:
                raise ConfigApplyError(phase, e) from e
