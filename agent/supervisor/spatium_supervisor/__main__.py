"""CLI entrypoint — ``spatium-supervisor``.

Wave A2 supervisor loop:

1. Configure logging + state-dir layout.
2. Load (or first-boot generate) the Ed25519 identity.
3. If we already have a cached ``appliance_id``, skip register and
   idle (Wave A3+ will replace idle with a real /poll loop).
4. Otherwise: if a pairing code is present in env, call
   /supervisor/register. On success persist the appliance_id + idle.
   On disabled (404) idle + retry next boot. On fatal idle forever.
5. Idle = log heartbeat every ``heartbeat_interval_seconds`` until
   SIGTERM / SIGINT.

Wave A2 still doesn't drive any service containers, render any
firewall rules, or poll the control plane for instructions — those
are Waves C / D. This is the identity + registration foundation.
"""

from __future__ import annotations

import os
import signal
import sys
import time
from collections.abc import Callable

import httpx
import structlog

import dataclasses

from . import appliance_state, approval_state, cp_tls, redis_order, self_bootstrap_token
from .cert_auth import clear_cert
from .config import SupervisorConfig
from .heartbeat import (
    ROLE_ENV_FILENAME,
    _effective_control_plane_url,
    delete_claimless_replica_job,
    drain_housekeeping,
    heartbeat_once,
    next_heartbeat_delay,
    read_lifecycle_state,
    repair_join_blocked_primary,
)
from .k8s_proxy import start_proxy_thread
from .identity import (
    clear_session_token,
    load_appliance_id,
    load_or_generate,
    load_session_token,
    save_appliance_id,
    save_session_token,
)
from .left_behind_supervisor import start_left_behind_supervisors
from .log import configure_logging
from .lost_agent_pods import remove_lost_agent_pods
from .nettools_proxy import start_nettool_thread
from .postgres_lost_copy import let_the_live_copies_start
from .register import (
    RegisterCodeRejected,
    RegisterDisabled,
    RegisterFatal,
    RegisterProofRefused,
    RegisterRevoked,
    RegisterThrottled,
    register,
)
from .role_orchestrator import last_assigned_roles
from .state import ensure_layout


def _self_bootstrap_or_skip(
    cfg: SupervisorConfig,
    variant: str,
    log: structlog.stdlib.BoundLogger,
) -> SupervisorConfig:
    """Mint a local pairing code via the in-cluster api Service and
    return a config carrying it.

    Only fires on the control-plane appliance where the
    installer wizard didn't capture a pairing code (the control plane
    IS local). The api gates the endpoint on (1) a one-time token this
    function writes to the host release-state directory and presents in
    the body — the proof that the caller is on this host, since the
    endpoint is also reachable through the frontend's ``/api/`` proxy —
    (2) the host bind-mounted ``role-config:ROLE`` matching this claim
    and (3) no live Appliance rows. The token file is removed again once
    the call returns, whatever its outcome.

    On success we return a frozen copy of ``cfg`` with the new code +
    control-plane URL stamped in. On any failure (api not reachable,
    403, 409 because we're already registered, ...) we log + return
    the original cfg so the caller's normal "skipped" log paths fire.
    Idempotent — a transient 409 just means the existing register
    flow will kick in once the supervisor's cached_appliance_id is
    populated on the next loop iteration.
    """
    # In-cluster Service URL. The api Service is named
    # ``<release>-spatiumddi-api`` in the spatium namespace; the
    # appliance helm-chart release is ``spatium-control``.
    # Hardcoded here so the supervisor doesn't need an extra env var
    # for the discovery URL — multi-node HA (#272 later phases) can
    # generalise this when we add real promotion-flow plumbing.
    # Trailing dot is load-bearing (#777). Without it the name has 4 dots, which
    # is under the pod's ``ndots:5``, so the resolver walks its search list first —
    # and kubelet appends the NODE's own DHCP search domain to every pod's list. If
    # that domain's zone answers NOERROR/NODATA (rather than NXDOMAIN) for a
    # nonexistent name — Cloudflare-hosted zones do, among others — musl stops the
    # walk there and returns EAI_NODATA without ever trying the bare name. The
    # supervisor then never registers, on a network it has no control over. The dot
    # makes the name absolute and skips the search list entirely.
    api_url = "http://spatium-control-spatiumddi-api.spatium.svc.cluster.local.:8000"
    log.info("supervisor.self_bootstrap.attempting", variant=variant, api_url=api_url)
    token = self_bootstrap_token.write()
    if token is None:
        # The api refuses a call without the token, so there is no point
        # sending one; the next register-loop tick tries again.
        log.warning(
            "supervisor.self_bootstrap.skipped",
            reason="could not write the self-bootstrap token",
        )
        return cfg
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(
                f"{api_url}/api/v1/appliance/self-register-bootstrap",
                json={"appliance_variant": variant, "bootstrap_token": token},
            )
    except httpx.HTTPError as exc:
        log.warning(
            "supervisor.self_bootstrap.transport_failed",
            error=str(exc),
            hint="will retry on next register-loop tick",
        )
        return cfg
    finally:
        self_bootstrap_token.remove()
    if resp.status_code == 409:
        log.info("supervisor.self_bootstrap.already_registered")
        return cfg
    if resp.status_code != 200:
        log.warning(
            "supervisor.self_bootstrap.refused",
            status=resp.status_code,
            body=resp.text[:200],
        )
        return cfg
    try:
        payload = resp.json()
        code = payload["code"]
        control_plane_url = payload["control_plane_url"]
    except (ValueError, KeyError) as exc:
        log.warning("supervisor.self_bootstrap.malformed_response", error=str(exc))
        return cfg
    log.info(
        "supervisor.self_bootstrap.minted",
        variant=variant,
        code_last_two=code[-2:],
        control_plane_url=control_plane_url,
    )
    return dataclasses.replace(
        cfg,
        bootstrap_pairing_code=code,
        control_plane_url=control_plane_url,
    )


# #2789: how long the revoke recovery waits after an attempt that brought no fresh
# pairing code back. The self-bootstrap refuses (409) while any live appliance row
# exists, and a node whose own row is still there (a row revoked but not deleted,
# or any node of a multi-node cluster) changes nothing by asking again a heartbeat later:
# each attempt writes and removes the self-bootstrap token file, holds the api
# through its failure delay and logs four lines. So the next attempt waits a minute,
# then two, then four, and every four minutes from then on. Four minutes caps the
# one delay this adds: a row revoked first and deleted minutes later is replaced at
# most four minutes and a heartbeat after the delete, instead of a heartbeat after.
REVOKED_RETRY_FIRST_S = 60.0
REVOKED_RETRY_MAX_S = 240.0

# The retry schedule's clock: a module name, so a test can move it.
_monotonic = time.monotonic


class RevokedReregisterRetry:
    """When the revoke recovery may ask the self-bootstrap again (#2789).

    Due at once until an attempt brings no code back; ``defer()`` then sets the
    wait: REVOKED_RETRY_FIRST_S, doubling up to REVOKED_RETRY_MAX_S. The main loop
    calls ``reset()`` on every tick the node is not revoked, so a node approved
    again starts over: its next revocation is handled at once, and the waits after
    it start from the first again.
    """

    def __init__(self, clock: Callable[[], float] | None = None) -> None:
        self._clock = clock or _monotonic
        self._wait = 0.0
        self._next_at: float | None = None
        # #6738: this process tried the pairing code it holds to recover (or had
        # it refused as revoked) and no registration has accepted it. Not part
        # of ``reset()``: only an accepted registration clears it.
        self.code_unaccepted = False

    def due(self) -> bool:
        return self._next_at is None or self._clock() >= self._next_at

    def defer(self) -> float:
        """An attempt brought no code back: wait before the next. Returns the
        wait, in seconds."""
        if self._wait:
            self._wait = min(self._wait * 2, REVOKED_RETRY_MAX_S)
        else:
            self._wait = REVOKED_RETRY_FIRST_S
        self._next_at = self._clock() + self._wait
        return self._wait

    def reset(self) -> None:
        self._wait = 0.0
        self._next_at = None


def _maybe_register(
    cfg: SupervisorConfig,
    log: structlog.stdlib.BoundLogger,
    *,
    retry: RevokedReregisterRetry | None = None,
    proof_retry: RevokedReregisterRetry | None = None,
) -> SupervisorConfig:
    """Run identity generation + register-if-needed in one shot. Logs
    its own status; never raises into the caller (the main loop
    falls back to idle on any failure).

    Returns the (possibly mutated) ``cfg`` — when the
    self-bootstrap path fires on the control-plane node,
    ``control_plane_url`` and ``bootstrap_pairing_code`` are
    refreshed in the returned config so the caller's heartbeat
    loop can use the new control-plane URL going forward.
    Otherwise returns the input verbatim.

    ``retry`` (#2789), when given, is told when the revoke recovery's
    self-bootstrap brings no code back, so the caller waits before asking again.
    ``proof_retry`` (#4433) is told when the control plane refuses the
    registration proof (clock skew, bad signature): the pairing code is kept
    and the caller waits, with backoff, before presenting it again.
    """
    identity, generated = load_or_generate(cfg.state_dir)
    if generated:
        log.info(
            "supervisor.identity.generated",
            fingerprint=identity.fingerprint,
        )
    else:
        log.info(
            "supervisor.identity.loaded",
            fingerprint=identity.fingerprint,
        )

    cached_appliance_id = load_appliance_id(cfg.state_dir)
    restore_roles: dict[str, object] | None = None
    recovering = False  # the revoke recovery: replacing a kept identity
    if cached_appliance_id is not None:
        # Issue #170 Wave E follow-up + #272 Phase 1 audit — revoke
        # recovery. If the supervisor flipped to
        # ``approval-state=revoked`` (control plane refusing our cached
        # identity) it registers again, and only an accepted registration
        # replaces the stale soft state (appliance_id / session_token /
        # cert.pem / approval-state / strikes). A refused one keeps it
        # (#6738): a re-authorized row is then accepted on the next
        # heartbeat. The Ed25519 keypair stays — it's stable across
        # re-pairs, and once the row is deleted for good the control plane
        # creates a new appliance row + cert against it.
        #
        # Re-pair sources, in order of precedence:
        #   1. ``cfg.bootstrap_pairing_code`` — operator handed us a
        #      fresh code via spatium-pair (#170 Wave E flow).
        #   2. Self-bootstrap variant (control-plane) —
        #      #272 Phase 1; the supervisor mints its own pairing
        #      code against the in-cluster api on the recovery path.
        #
        # Without case 2 the supervisor would stay locked in revoked
        # after the operator deleted its row from the Fleet UI on a
        # control-plane appliance (no pairing code env present, no
        # human-mediated recovery path) — verified live on .199.
        variant = appliance_state.detect_appliance_variant()
        can_self_bootstrap = variant == "control-plane"
        if approval_state.read_state(cfg.state_dir) == "revoked" and (
            cfg.bootstrap_pairing_code or can_self_bootstrap
        ):
            via_self_bootstrap = can_self_bootstrap and not cfg.bootstrap_pairing_code
            if via_self_bootstrap:
                # #2696: the self-bootstrap mints only while no live appliance
                # row exists (409 otherwise). This node's own row can still be
                # there: a revoked row stays until it is deleted. Without a
                # code the identity is kept, and the node is approved again on
                # its own row as soon as its heartbeats are accepted.
                minted = _self_bootstrap_or_skip(cfg, "control-plane", log)
                if not minted.bootstrap_pairing_code:
                    log.info(
                        "supervisor.register.revoked_reregister_deferred",
                        appliance_id=str(cached_appliance_id),
                        reason="no fresh pairing code; keeping this identity",
                        # #2789: the next attempt waits this long.
                        retry_in_seconds=retry.defer() if retry is not None else None,
                    )
                    return cfg
                cfg = minted
                # #2801 — the roles this node was serving, read back from its
                # role env before the new registration can overwrite it. The
                # lost row took the assignment with it; without this the node
                # came back approved and serving nothing.
                restore_roles = last_assigned_roles(
                    cfg.state_dir / ROLE_ENV_FILENAME,
                    read_lifecycle_state(cfg.state_dir)[0],
                )
            log.info(
                "supervisor.register.revoked_reregister",
                stale_appliance_id=str(cached_appliance_id),
                via_self_bootstrap=via_self_bootstrap,
                restore_roles=(restore_roles or {}).get("roles", []),
            )
            recovering = True
            # Fall through to the register call below.
        else:
            log.info(
                "supervisor.register.cached",
                appliance_id=str(cached_appliance_id),
            )
            return cfg

    # #272 — self-bootstrap on the control-plane node.
    # The installer wizard doesn't capture a pairing code for these
    # variants (the control plane is local), so on first boot both
    # control_plane_url and bootstrap_pairing_code are empty. Try
    # the in-cluster api's self-register-bootstrap endpoint first;
    # on success the resulting code is reused as a normal pairing
    # code through the standard register flow below.
    if not cfg.control_plane_url and not cfg.bootstrap_pairing_code:
        variant = appliance_state.detect_appliance_variant()
        if variant == "control-plane":
            cfg = _self_bootstrap_or_skip(cfg, variant, log)

    if not cfg.control_plane_url:
        log.warning("supervisor.register.skipped", reason="no control_plane_url")
        return cfg
    if not cfg.bootstrap_pairing_code:
        log.warning("supervisor.register.skipped", reason="no bootstrap_pairing_code")
        return cfg

    if recovering and retry is not None:
        retry.defer()  # reset below if the registration is accepted
        # Whatever stops this attempt, the loop may present the code again.
        retry.code_unaccepted = True
    try:
        # #1219 — verified against the control plane's pinned certificate;
        # on first contact this is where the pin is taken.
        with cp_tls.client(cfg.state_dir, cfg.control_plane_url) as client:
            result = register(
                control_plane_url=cfg.control_plane_url,
                pairing_code=cfg.bootstrap_pairing_code,
                identity=identity,
                hostname=cfg.hostname,
                supervisor_version=_supervisor_version(),
                client=client,
                # #272 Phase 1 — let the control plane stamp the variant
                # + auto-assign fixed roles at register time instead of
                # waiting for the first heartbeat. None on docker / k8s
                # supervisors (no role-config bind mount).
                appliance_variant=appliance_state.detect_appliance_variant(),
                restore_roles=restore_roles,
                # One try: the loop paces the next, and heartbeats go on.
                **({"max_attempts": 1} if recovering else {}),
            )
    except RegisterRevoked as exc:
        # #6738 — the code is kept: once the row is deleted for good it
        # registers this node, if it is still valid then.
        log.error("supervisor.register.revoked", reason=str(exc))
        approval_state.mark_revoked(cfg.state_dir, "revoked")
        if retry is not None:
            retry.code_unaccepted = True
        if not recovering and proof_retry is not None:
            proof_retry.defer()
        return cfg
    except RegisterDisabled as exc:
        log.warning("supervisor.register.disabled", reason=str(exc))
        return cfg
    except RegisterThrottled as exc:
        # #1356 — the main loop calls us again on its next tick.
        log.warning("supervisor.register.throttled", reason=str(exc))
        return cfg
    except RegisterProofRefused as exc:
        # #4433 — the proof was refused, not the code. Keep the code: a
        # clock that is corrected later registers by itself, with no
        # spatium-pair. Wait (a minute, doubling to four) between attempts.
        wait = proof_retry.defer() if proof_retry is not None else None
        log.warning(
            "supervisor.register.proof_refused",
            reason=exc.reason,
            retry_in_seconds=wait,
            hint=(
                "this appliance's clock differs from the control plane's by more "
                "than 5 minutes: check NTP / the system time"
                if exc.reason == "clock_skew"
                else None
            ),
            detail=str(exc),
        )
        return cfg
    except RegisterCodeRejected as exc:
        # #1356 — drop the dead code instead of re-presenting it every tick:
        # each retry spends one of this address's registration attempts, so
        # a box stuck on a dead code would keep the address throttled for
        # every appliance pairing from behind it. A remote appliance waits
        # for the operator to hand it a new code (spatium-pair restarts us);
        # the control-plane node clears the URL too, so the next tick mints a
        # fresh self-bootstrap code (e.g. its 10-minute one expired while the
        # control plane was refusing attempts).
        log.error("supervisor.register.code_rejected", reason=str(exc))
        if appliance_state.detect_appliance_variant() == "control-plane":
            return dataclasses.replace(
                cfg, bootstrap_pairing_code="", control_plane_url=""
            )
        return dataclasses.replace(cfg, bootstrap_pairing_code="")
    except RegisterFatal as exc:
        log.error("supervisor.register.fatal", reason=str(exc))
        # A certificate that changed before approval is re-pinned here, or
        # registration would retry against the old pin forever.
        if cp_tls.is_verification_failure(exc):
            cp_tls.try_repin(cfg.state_dir, cfg.control_plane_url)
        return cfg
    except OSError as exc:  # ssl.SSLError is an OSError
        # First contact could not reach the control plane to take a pin.
        log.warning("supervisor.register.unreachable", error=str(exc))
        return cfg

    import uuid

    if retry is not None:
        retry.code_unaccepted = False
    if recovering:
        clear_session_token(cfg.state_dir)
        clear_cert(cfg.state_dir)
        if retry is not None:
            retry.reset()
    approval_state.clear(cfg.state_dir)
    save_appliance_id(cfg.state_dir, uuid.UUID(result.appliance_id))
    # Stash the cleartext session token alongside the appliance_id
    # so the heartbeat loop can authenticate without a fresh register
    # call across supervisor restarts. Cleared when mTLS lands.
    save_session_token(cfg.state_dir, result.session_token)
    if proof_retry is not None:
        proof_retry.reset()
    log.info(
        "supervisor.register.persisted",
        appliance_id=result.appliance_id,
        state=result.state,
    )
    return cfg


def _supervisor_version() -> str:
    from . import __version__

    return __version__


def main() -> int:
    configure_logging(level=os.environ.get("LOG_LEVEL", "INFO"))
    log = structlog.get_logger()

    cfg = SupervisorConfig.from_env()
    ensure_layout(cfg.state_dir)

    log.info(
        "supervisor.start",
        phase="A2-identity-register",
        hostname=cfg.hostname,
        control_plane_url=cfg.control_plane_url or None,
        bootstrap_pairing_code_set=bool(cfg.bootstrap_pairing_code),
        state_dir=str(cfg.state_dir),
        heartbeat_interval_seconds=cfg.heartbeat_interval_seconds,
    )

    # #2789: paces the revoke recovery while the node stays revoked. An attempt here
    # that brings no code back counts too, so the loop's first tick does not ask
    # again at once.
    reregister_retry = RevokedReregisterRetry()
    proof_retry = RevokedReregisterRetry()
    cfg = _maybe_register(cfg, log, retry=reregister_retry, proof_retry=proof_retry)

    # Issue #183 Phase 4 — k3s proxy thread. Daemon thread that
    # long-polls the control plane for queued kubeapi requests +
    # forwards them to the local k3s apiserver. Self-resilient
    # (no cert / no registration / no k3s → sleep + retry); safe
    # to spawn even on legacy compose deployments. The proxy is
    # net-new for #183; pre-#183 control planes don't enqueue
    # anything so the loop just sees empty polls. On by default
    # (#3618); K8S_PROXY_ENABLED=false opts out.
    if cfg.k8s_proxy_enabled:
        identity_for_proxy, _ = load_or_generate(cfg.state_dir)
        start_proxy_thread(cfg, identity_for_proxy)
    else:
        log.info("supervisor.k8s_proxy.disabled_by_config")

    # dashboard-and-remote-nettools — agent-perspective network-tool
    # thread. Daemon thread that long-polls the control plane for queued
    # reachability-tool jobs (ping / traceroute / dig / port-test /
    # tls-cert) bound for this appliance + runs them against the local
    # vantage. Self-resilient (no cert / no registration → sleep +
    # retry; 404 against a pre-feature control plane → longer backoff),
    # so it's harmless + dormant on any appliance with no nettool work
    # queued — it just sees empty long-polls. Unlike the k8s-proxy
    # thread it isn't gated on the k3s runtime: a reachability tool runs
    # from ANY approved appliance vantage, remote DNS/DHCP agents
    # included.
    identity_for_nettool, _ = load_or_generate(cfg.state_dir)
    start_nettool_thread(cfg, identity_for_nettool)

    # #999 Part B — md / multipath management. Same shape as the nettool
    # thread (long-poll, act, reply) but the acting is delegated to the
    # host runner over the trigger-file plane, because every action needs
    # a root binary this container should not be executing directly.
    # Dormant on an appliance with no arrays: nothing is ever queued.
    from .storage_proxy import start_storage_thread  # noqa: PLC0415

    start_storage_thread(cfg, identity_for_nettool)

    # #59 Phase 2 — appliance-host packet capture. Daemon thread that
    # long-polls for queued appliance-vantage captures, drives the host
    # runner over the trigger-file pattern, and streams the finished
    # .pcap back. Self-resilient (no cert / registration / 404 → sleep +
    # retry); dormant when no capture is queued.
    from .pcap_proxy import start_pcap_thread  # noqa: PLC0415

    identity_for_pcap, _ = load_or_generate(cfg.state_dir)
    start_pcap_thread(cfg, identity_for_pcap)

    # #404 — tail /dev/kmsg for nftables drop logs so the firewall_logs
    # nettool can serve them to the Firewall → Logs viewer. Harmless if no
    # drops are ever logged (firewall logging off) — the buffer just stays
    # empty. Daemon thread; no-op if /dev/kmsg can't be opened.
    from .kmsg_reader import start as start_kmsg_reader  # noqa: PLC0415

    start_kmsg_reader()

    stop = False

    def _handle_signal(signum: int, _frame: object) -> None:
        nonlocal stop
        log.info("supervisor.signal", signal=signum)
        stop = True

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    # #170 Wave C1 — heartbeat loop replaces the A2 idle. Every
    # ``heartbeat_interval_seconds`` we POST appliance-host telemetry
    # to the control plane and read back the operator's desired state
    # (upgrade / reboot triggers). Only fires when register has
    # produced an appliance_id; otherwise we keep idling so a re-pair
    # from a fresh code can still land.
    # #170 Wave E — external watchdog liveness anchor. The host-side
    # ``spatiumddi-supervisor-watchdog.timer`` reads this file's
    # mtime every 2 min and force-restarts the supervisor container
    # if the loop hasn't ticked in >5 min. Stamped at the TOP of
    # every iteration (not just after a successful heartbeat) so a
    # transient control-plane outage doesn't trigger an unnecessary
    # restart — the loop is alive even when ``heartbeat_once`` fails.
    # ``touch`` semantics: open + close to update mtime; cheap on a
    # 1-CPU VM and a stuck loop simply stops doing it.
    liveness_path = cfg.state_dir / "last-loop-at"
    # #358 Phase 1b — floor between heartbeats when the control plane
    # long-poll-held the previous one. The hold already paced us
    # (~heartbeat_interval server-side); this only bounds the re-post rate
    # if a server ever returns held=True fast in a loop.
    held_rearm_floor_s = 2.0
    # #1805 — heartbeats in a row that never reached the control plane; the
    # next one goes sooner than the interval (``next_heartbeat_delay``).
    failures = 0

    while not stop:
        try:
            liveness_path.touch()
        except OSError as exc:
            log.warning("supervisor.liveness.touch_failed", error=str(exc))
        # #6516 — not from a heartbeat's answer either: without Redis the
        # control plane may give none.
        try:
            redis_order.give_waiting_copies_a_node(log)
        except Exception as exc:  # noqa: BLE001 — never fatal to the loop
            log.warning("supervisor.redis.copy_order_crashed", error=str(exc))
        # #6325 — before, and whatever becomes of, the heartbeat: when this is
        # needed the database is down and no heartbeat is answered.
        try:
            repair_join_blocked_primary(log)
        except Exception as exc:  # noqa: BLE001 — never fatal to the loop
            log.warning("supervisor.postgres_primary_repair_crashed", error=str(exc))
        # #6439: its counterpart while the primary is well.
        try:
            delete_claimless_replica_job(log)
        except Exception as exc:  # noqa: BLE001 (never fatal to the loop)
            log.warning("supervisor.postgres_claimless_job_crashed", error=str(exc))
        appliance_id = load_appliance_id(cfg.state_dir)
        # #6562: ahead of the heartbeat too, for the same reason.
        try:
            let_the_live_copies_start(log)
        except Exception as exc:  # noqa: BLE001 (never fatal to the loop)
            log.warning("supervisor.postgres_lost_copy_crashed", error=str(exc))
        # #272 Phase 1 — retry the register path each loop iteration
        # while we haven't successfully registered. Catches the
        # control-plane self-bootstrap case where the
        # in-cluster api Service wasn't reachable on the supervisor's
        # first attempt at startup (api pod still coming up). Cheap
        # for the steady-state — cached_appliance_id short-circuits
        # ``_maybe_register`` on its first line.
        if appliance_id is None:
            # #4433: not on every tick while the control plane refuses our proof.
            if proof_retry.due():
                cfg = _maybe_register(
                    cfg, log, retry=reregister_retry, proof_retry=proof_retry
                )
                appliance_id = load_appliance_id(cfg.state_dir)
        elif approval_state.read_state(cfg.state_dir) == "revoked":
            # #2696: the revoke recovery runs while the supervisor runs, not
            # only at start-up. A Fleet row that went away leaves the cached
            # appliance id in place, so the branch above never ran it, and
            # the node stayed revoked (role services torn down) until its pod
            # restarted. Control-plane nodes re-register through the
            # self-bootstrap, which mints a code only once no live row is
            # left. A code this process registered with earlier is spent, so
            # the recovery asks for a fresh one instead of presenting it again.
            # A data-plane appliance keeps its identity while the control plane
            # says ``revoked``, so Re-authorize restores it on the same row;
            # once it says ``unknown`` (deleted for good) it presents a code
            # it has tried to recover with and that is not accepted yet
            # (#6738). A code an accepted registration used is not presented
            # again: with a persistent one, a rejected or deleted node would be
            # back in the waiting list each time.
            control_plane = (
                appliance_state.detect_appliance_variant() == "control-plane"
            )
            held_code = (
                cfg.bootstrap_pairing_code
                and reregister_retry.code_unaccepted
                and approval_state.read_reason(cfg.state_dir) == "unknown"
            )
            # #2789: not on every tick. While a live row is left (this node's own,
            # revoked but not deleted, or a cluster peer's) the
            # self-bootstrap refuses, so an attempt that brought no code back
            # waits a minute, doubling to four, before the next.
            if (control_plane or held_code) and reregister_retry.due():
                cfg = _maybe_register(
                    (
                        dataclasses.replace(cfg, bootstrap_pairing_code="")
                        if control_plane
                        else cfg
                    ),
                    log,
                    retry=reregister_retry,
                )
                appliance_id = load_appliance_id(cfg.state_dir)
        else:
            # #2789: not revoked, so a later revocation is handled at once and
            # its waits start from the first again.
            reregister_retry.reset()
        # #272 — cluster members heartbeat the in-cluster api Service
        # (resolved here so the skip-gate matches what heartbeat_once
        # will actually POST to). A control-plane member always has a
        # target even if CONTROL_PLANE_URL was never set; a remote
        # agent only proceeds when its configured URL is present.
        effective_url = _effective_control_plane_url(cfg)
        # #358 Phase 1b — True when the control plane long-poll-held this
        # heartbeat (and thus already paced us ~heartbeat_interval); None when
        # it did not land: it never reached the control plane (#1805), or the
        # control plane answered 5xx (#3020).
        held: bool | None = False
        if appliance_id is not None and effective_url:
            session_token = load_session_token(cfg.state_dir)
            identity, _ = load_or_generate(cfg.state_dir)
            try:
                with cp_tls.client(
                    cfg.state_dir,
                    effective_url,
                    first_contact=not cp_tls.in_cluster_tls(effective_url),
                ) as client:
                    held = heartbeat_once(
                        cfg=cfg,
                        appliance_id=appliance_id,
                        session_token=session_token,
                        identity=identity,
                        client=client,
                        log=log,
                    )
            except Exception as exc:  # noqa: BLE001
                # Never let a heartbeat exception kill the supervisor —
                # the loop is the supervisor's sole liveness signal.
                log.warning("supervisor.heartbeat.crashed", error=str(exc))
            # #1219 — once approved (the CA has arrived), confirm the
            # certificate pinned at first contact is one the CA vouches for.
            try:
                cp_tls.check_pin_vouched_once(cfg.state_dir, effective_url)
            except Exception as exc:  # noqa: BLE001 — a diagnostic, never fatal
                log.warning("supervisor.tls.vouch_check_crashed", error=str(exc))
            # #4223 — a member on the node-local http path keeps its pin
            # current from the CA-signed list, so an https fallback after an
            # upgrade does not have to fail verification and repin first.
            try:
                cp_tls.refresh_pin_if_due(cfg.state_dir, effective_url)
            except Exception as exc:  # noqa: BLE001 — never fatal
                log.warning("supervisor.tls.pin_refresh_crashed", error=str(exc))
        else:
            log.info(
                "supervisor.heartbeat.skipped",
                reason=(
                    "no_appliance_id"
                    if appliance_id is None
                    else "no_control_plane_url"
                ),
                # effective_url is empty here only when this is a
                # remote agent with no configured CONTROL_PLANE_URL.
            )
        # #6563: whatever became of the heartbeat. While a lost node's agent is
        # still listed, Kubernetes replaces no agent on the others.
        try:
            remove_lost_agent_pods(log)
        except Exception as exc:  # noqa: BLE001 (never fatal to the loop)
            log.warning("supervisor.agents.lost_pod_check_crashed", error=str(exc))
        # #358 Phase 1b — when the control plane long-poll-held this
        # heartbeat it already blocked ~heartbeat_interval server-side, so
        # re-arm the hold after a short floor instead of sleeping the full
        # interval again (which would roughly halve hold coverage). Old
        # control planes and crashes (held=False) keep the full interval.
        # #1805 — a heartbeat that never reached the control plane (None) is
        # re-sent after 5 s, doubling while they keep failing, up to the
        # interval: a node loss's few seconds of unreachable api no longer cost
        # a whole interval each. #3020 — one answered 5xx (a database outage
        # behind the api) is None too, and is re-sent the same way.
        failures = failures + 1 if held is None else 0
        sleep_budget = next_heartbeat_delay(
            held,
            failures,
            float(cfg.heartbeat_interval_seconds),
            held_rearm_floor_s,
        )
        # #6607: a node that was off during an upgrade cannot start its supervisor.
        try:
            start_left_behind_supervisors(log)
        except Exception as exc:  # noqa: BLE001 (never fatal to the loop)
            log.warning("supervisor.left_behind.check_crashed", error=str(exc))
        waited = 0.0
        while waited < sleep_budget:
            if stop:
                break
            time.sleep(1)
            waited += 1.0

    # #3020 — housekeeping still running on its worker (a heartbeat stopped
    # waiting for it) gets a bounded chance to finish before the process ends.
    if not drain_housekeeping(20.0):
        log.warning("supervisor.stop.housekeeping_unfinished")
    log.info("supervisor.stop")
    return 0


if __name__ == "__main__":
    sys.exit(main())
