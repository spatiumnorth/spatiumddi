import contextvars
import functools
import importlib
import sys
from collections.abc import Mapping
from typing import Any

import structlog
from amqp.exceptions import RecoverableConnectionError
from celery import Celery, Task
from celery.backends.redis import RedisBackend
from celery.exceptions import Reject
from celery.schedules import crontab, schedule
from celery.signals import (
    beat_init,
    celeryd_after_setup,
    setup_logging,
    task_failure,
    task_postrun,
    task_prerun,
    worker_init,
    worker_process_shutdown,
    worker_ready,
    worker_shutdown,
)
from celery.worker import state as worker_state
from celery.worker.consumer import Consumer
from celery.worker.consumer.connection import Connection as ConnectionStep
from kombu import Producer
from kombu.transport.redis import QoS as RedisQoS
from redis.backoff import NoBackoff
from redis.retry import Retry

from app.config import settings

# Imported for its effect too: it shortens redis-py's Sentinel errors, which
# the worker's own broker connection logs.
from app.core import redis_client  # noqa: F401

# ── Broker connection pool bounds (GHSA-c58p-8cq9-g3gm) ─────────────────
#
# Every ``.delay()`` and every ``inspect`` broadcast checks a connection out
# of kombu's per-process pool, and both Celery and kombu acquire with
# ``block=True`` and NO timeout — there is no Celery setting for one. A
# broadcast holds one connection while it acquires a second for its
# producer, so enough concurrent holders exhaust the pool and every later
# acquire waits forever; in the api that wait ran on the event loop and hung
# the whole process until restart. The limit is pinned explicitly (it is
# kombu's default of 10, now a decision rather than an accident) and an
# exhausted pool raises ``kombu.exceptions.LimitExceeded`` after
# ``BROKER_POOL_ACQUIRE_TIMEOUT_S`` instead of blocking.
BROKER_POOL_LIMIT = 10
BROKER_POOL_ACQUIRE_TIMEOUT_S = 5.0


def _install_pool_acquire_timeout() -> None:
    """Give kombu's blocking pool acquires a default timeout.

    ``kombu.resource.Resource.acquire`` is the one method both the
    connection pool and the producer pool acquire through. Only a call that
    would block forever (``block=True, timeout=None``) is changed; an
    explicit timeout or a non-blocking acquire passes through untouched.
    Idempotent, so a re-import does not wrap twice.
    """
    from kombu.resource import Resource  # noqa: PLC0415

    original = Resource.acquire
    if getattr(original, "_spatium_acquire_timeout", False):
        return

    @functools.wraps(original)
    def acquire(self: Any, block: bool = False, timeout: float | None = None) -> Any:
        if block and timeout is None:
            # Read at call time so the bound stays a single module constant.
            timeout = BROKER_POOL_ACQUIRE_TIMEOUT_S
        return original(self, block=block, timeout=timeout)

    acquire._spatium_acquire_timeout = True  # type: ignore[attr-defined]
    Resource.acquire = acquire  # type: ignore[method-assign]


_install_pool_acquire_timeout()


# ── A connection lost while a queue is declared costs no job (#7146) ────
#
# The first job for a queue on each connection declares the queue. When
# Redis drops the connection at that moment, kombu 5.7.0 connects again and
# declares again, but ``Producer._publish`` took its channel before the
# declaration and goes on with that one, which is closed by then:
# ``AttributeError: 'NoneType' object has no attribute 'client'`` from
# ``kombu/transport/redis.py``. No retry covers that error, so the job was
# not sent.


def _install_lost_declaration_retry() -> None:
    """Tell kombu that its connection was lost when the declaration closed the
    channel.

    Its own retry of the publish knows that error: it connects, gives the
    producer the new channel and starts again. Nothing has been sent at this
    point, so the job goes out once. Every sender passes here: a request, a
    task, a retry, beat. kombu has fixed this after 5.7.0 (celery/kombu#2806).
    With that release the channel here is the new one, this does nothing, and
    it can go. Idempotent, so a re-import does not wrap twice.
    """
    original = Producer.maybe_declare
    if getattr(original, "_spatium_lost_declaration_retry", False):
        return

    @functools.wraps(original)
    def maybe_declare(self: Any, entity: Any, retry: bool = False, **retry_policy: Any) -> Any:
        declared = original(self, entity, retry, **retry_policy)
        if entity and self.channel.connection is None:
            raise RecoverableConnectionError("connection lost while the queue was declared")
        return declared

    maybe_declare._spatium_lost_declaration_retry = True  # type: ignore[attr-defined]
    Producer.maybe_declare = maybe_declare  # type: ignore[method-assign]


_install_lost_declaration_retry()


# ── A lost broker connection does not restore running tasks (#6150) ─────


def _keep_running_messages_unacked() -> None:
    """Leave the messages of running tasks out of the restore that closing a
    lost connection does (#6150).

    That restore puts every unacked message of the channel back on its queue.
    celery does not stop the tasks that are running
    (``worker_cancel_long_running_tasks_on_connection_loss`` is off), so when
    Redis was reachable at that moment (a dropped connection, a Sentinel
    switch) the same task started again beside itself: measured, one 30 s task
    ran three times at once. Their messages stay in the unacked set, and the
    task's own ack removes them. If the worker dies first, the visibility
    timeout redelivers them, as for any lost worker. A message whose task no
    child has accepted is still restored: celery discards that job from the
    pool (``pool.flush``).
    """
    for request in tuple(worker_state.active_requests):
        # ``getattr`` throughout: this runs where an AttributeError would end
        # the worker, and only kombu's virtual transports keep ``_delivered``.
        message = getattr(request, "message", None)
        qos = getattr(getattr(message, "channel", None), "qos", None)
        delivered = getattr(qos, "_delivered", None)
        if delivered is not None:
            delivered.pop(getattr(message, "delivery_tag", None), None)


# ── A failed acknowledgement does not cost a worker place (#7606) ───────

# Acknowledgements Redis did not take. For the process and not for a channel:
# the next read after such a silence usually finds the connection lost, and a
# new one replaces it. The tags are unique.
_ACKS_TO_SEND_AGAIN: set[str] = set()


def _install_ack_that_frees_its_place() -> None:
    """Give a job's place back when Redis does not take its acknowledgement.

    kombu 5.7.0 removes the message from Redis first and frees the place after
    it. When Redis is silent for longer than ``REDIS_SOCKET_TIMEOUT_S`` the
    first step raises, celery logs "Couldn't ack" and goes on, and the place
    stays taken for as long as the connection lasts. Once all are taken the
    worker runs nothing any more, while it answers every ping.

    So the place is freed at once, and what Redis did not take is sent again
    with the next acknowledgement that succeeds, on whatever connection;
    without it the message of a finished job would be delivered again after
    the visibility timeout. A
    requeue that failed stays in ``_delivered``, so that closing the connection
    still restores it, and is only left out of the count. Idempotent, so a
    re-import does not wrap twice.
    """
    if getattr(RedisQoS, "_spatium_frees_place", False):
        return
    original_ack, original_reject = RedisQoS.ack, RedisQoS.reject

    def requeues_of(self: Any) -> set[str]:
        tags: set[str] = self.__dict__.setdefault("_spatium_requeue_later", set())
        return tags

    def send_waiting(self: Any) -> None:
        requeues = requeues_of(self)
        if not _ACKS_TO_SEND_AGAIN and not requeues:
            return
        try:
            for tag in tuple(_ACKS_TO_SEND_AGAIN):
                self._remove_from_indices(tag).execute()
                _ACKS_TO_SEND_AGAIN.discard(tag)
            for tag in tuple(requeues):
                original_reject(self, tag, requeue=True)
                requeues.discard(tag)
        except Exception as exc:  # noqa: BLE001 — the ack this rides on has succeeded
            structlog.get_logger(__name__).warning("celery_late_ack_failed", error=repr(exc))

    @functools.wraps(original_ack)
    def ack(self: Any, delivery_tag: str) -> None:
        try:
            original_ack(self, delivery_tag)
        except Exception:
            self._quick_ack(delivery_tag)
            _ACKS_TO_SEND_AGAIN.add(delivery_tag)
            raise
        send_waiting(self)

    @functools.wraps(original_reject)
    def reject(self: Any, delivery_tag: str, requeue: bool = False) -> None:
        try:
            original_reject(self, delivery_tag, requeue=requeue)
        except Exception:
            if requeue:
                requeues_of(self).add(delivery_tag)
            else:
                self._quick_ack(delivery_tag)
                _ACKS_TO_SEND_AGAIN.add(delivery_tag)
            raise
        send_waiting(self)

    def can_consume(self: Any) -> bool:
        given_back = sum(tag in self._delivered for tag in requeues_of(self))
        taken = len(self._delivered) - len(self._dirty) - given_back
        return not self.prefetch_count or taken < self.prefetch_count

    RedisQoS.ack = ack
    RedisQoS.reject = reject
    RedisQoS.can_consume = can_consume
    RedisQoS._spatium_frees_place = True


_install_ack_that_frees_its_place()


# ── A retry the broker refused is requeued, not dropped (#1669) ─────────
#
# ``Task.retry`` publishes the retry and, if that publish raises anything,
# converts it into ``Reject(requeue=False)`` (celery 5.6.3
# ``app/task.py`` ``retry``). With ``task_acks_late`` that deletes the
# message: a retry attempted while the Redis master is unreachable is lost.
# One form was the ``AttributeError`` from ``kombu/transport/redis.py`` on a
# channel that the declaration had closed. A retry no longer meets it (#7146,
# above); the rule below still knows it. Here a reject caused by a broker
# failure is turned into a requeue: the message goes back to the queue (or, if
# Redis is still down, stays in kombu's unacked set until it is restored), and
# the task runs again — every task is idempotent (non-negotiable #9), so
# running it again early is the documented contract, where losing it is not.
# Any other publish failure (an unserialisable argument, say) keeps celery's
# drop, or it would loop.
def _is_broker_failure(exc: BaseException | None) -> bool:
    if exc is None:
        return False
    from kombu.exceptions import OperationalError
    from kombu.transport.redis import get_redis_error_classes

    if isinstance(exc, (OperationalError, *get_redis_error_classes().connection_errors)):
        return True
    if isinstance(exc, AttributeError):
        tb = exc.__traceback__
        last = None
        while tb is not None:
            last = tb
            tb = tb.tb_next
        return last is not None and last.tb_frame.f_code.co_filename.endswith(
            "kombu/transport/redis.py"
        )
    return False


class SpatiumTask(Task):
    """App-wide task base: see the comment block above."""

    def retry(self, *args: Any, **kwargs: Any) -> Any:  # type: ignore[override]
        try:
            return super().retry(*args, **kwargs)
        except Reject as rej:
            if rej.requeue is False and _is_broker_failure(rej.reason):
                structlog.get_logger(__name__).warning(
                    "celery_retry_publish_failed_requeued",
                    task=self.name,
                    task_id=getattr(self.request, "id", None),
                    error=repr(rej.reason),
                )
                raise Reject(rej.reason, requeue=True) from rej
            raise


def _skip_result_subscribe(producer: Any, task_id: str) -> None:
    """Stand-in for ``RedisBackend.on_task_call`` (#3704): subscribe nothing."""


class SpatiumCelery(Celery):
    """The app, with the Redis result backend's send-time SUBSCRIBE turned off
    (#3704).

    On every send, ``RedisBackend.on_task_call`` SUBSCRIBEs the task's result
    channel on a pub/sub connection, so a later ``result.get()`` can be woken
    by a publish; and every ``AsyncResult``'s ``__del__`` UNSUBSCRIBEs it
    again. Only a caller blocked in ``.get()`` ever reads that connection, and
    no process here calls ``.get()``: beat only enqueues, and the api reads a
    task's state with a plain GET (``AsyncResult.state``). So the replies were
    never read, and redis-py keeps every channel in ``PubSub.channels`` and
    ``pending_unsubscribe_channels`` until they are: about 250 bytes per send,
    for the life of the process. Beat sends ~96k tasks a day, which is how it
    grew ~40 MiB/day into its 256Mi limit; the api leaked the same way at its
    own dispatch rate. Workers were never affected (``task_join_will_block``
    already skips the subscribe inside a worker).

    Results a task stores (only those that opt in since #5068) are still
    stored by the worker and read the same way. A ``.get()``
    still works: it subscribes on demand (``add_pending_result``) and checks
    the stored meta first, so a result published before it subscribed is not
    missed. Only the Redis backend (and its Sentinel subclass) is changed; other
    backends (``rpc://`` needs its send-time hook) keep theirs."""

    def _get_backend(self) -> Any:
        backend = super()._get_backend()
        if isinstance(backend, RedisBackend):
            backend.on_task_call = _skip_result_subscribe
        return backend


celery_app = SpatiumCelery(
    "spatiumddi",
    task_cls=SpatiumTask,
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
    include=[
        "app.tasks.ipam_dns_sync",
        "app.tasks.ipam_utilization_recount",
        "app.tasks.dns",
        "app.tasks.blocklist_refresh_sweep",
        "app.tasks.content_filter_refresh",
        "app.tasks.dns_pull",
        "app.tasks.dns_scheduled_changes",
        "app.tasks.looking_glass",
        "app.tasks.dhcp_health",
        "app.tasks.dhcp_lease_cleanup",
        "app.tasks.dhcp_mac_blocks",
        "app.tasks.dhcp_mirror_sweep",
        "app.tasks.dhcp_pull_leases",
        "app.tasks.dhcp_server_removal",
        "app.tasks.alerts",
        "app.tasks.conformity",
        "app.tasks.heartbeat",
        "app.tasks.oui_update",
        "app.tasks.backup_sweep",
        "app.tasks.backup_drill",
        "app.tasks.dns_threat",
        "app.tasks.dns_server_removal",
        "app.tasks.dns_sync_job",
        "app.tasks.prune_internal_errors",
        "app.tasks.prune_logs",
        "app.tasks.prune_metrics",
        "app.tasks.influxdb_push",
        "app.tasks.prune_multicast_memberships",
        "app.tasks.prune_pairing_codes",
        "app.tasks.prune_e911_resolution_log",
        "app.tasks.firewall_lint_scan",
        "app.tasks.prune_revoked_appliances",
        "app.tasks.upgrade_image_reclaim",
        "app.tasks.trash_purge",
        "app.tasks.ipam_reservation_sweep",
        "app.tasks.ipam_discovery",
        "app.tasks.subnet_utilization_snapshot",
        "app.tasks.reverse_dns",
        "app.tasks.dhcp_lease_history_prune",
        "app.tasks.update_check",
        "app.tasks.kubernetes_sync",
        "app.tasks.docker_sync",
        "app.tasks.proxmox_sync",
        "app.tasks.opnsense_sync",
        "app.tasks.panos_sync",
        "app.tasks.ddi_mirror_sync",
        "app.tasks.fortinet_sync",
        "app.tasks.meraki_sync",
        "app.tasks.tailscale_sync",
        "app.tasks.netbird_sync",
        "app.tasks.vsphere_sync",
        "app.tasks.unifi_sync",
        "app.tasks.block_sync",
        "app.tasks.cloud_sync",
        "app.tasks.snmp_poll",
        "app.tasks.nmap",
        "app.tasks.pcap",
        "app.tasks.dns_pool_healthcheck",
        "app.tasks.dhcp_fingerprint",
        "app.tasks.event_outbox",
        "app.tasks.asn_whois_refresh",
        "app.tasks.rpki_roa_refresh",
        "app.tasks.bgp_hijack_poll",
        "app.tasks.domain_whois_refresh",
        "app.tasks.ai_digest",
        "app.tasks.ai_watch",
        "app.tasks.report_schedules",
        "app.tasks.audit_chain_verify",
        "app.tasks.upgrade_orchestrator",
        "app.tasks.time_bound_grant_sweep",
        "app.tasks.secret_rotation",
        "app.tasks.change_request_expiry",
        "app.tasks.acme",
        "app.tasks.tls_certs",
        "app.tasks.ct_watch",
        "app.tasks.dnsbl_sweep",
        "app.tasks.dns_delegation_check",
        "app.tasks.schema_check",
        "app.tasks.secrets_health",
        "app.tasks.wol_scheduler",
        "app.tasks.wol_calendar",
        "app.tasks.agent_bundles",
        "app.tasks.dhcp_agent_bundles",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    # #5068 — store no task result by default. Nothing reads a beat sweep's
    # return value, and a result-backend outage (Redis Sentinel with no master)
    # otherwise fails every no-op run with BackendStoreError. A task whose
    # result IS polled opts back in with ``ignore_result=False``
    # (``update_oui_database_now``, read by ``GET /settings/oui/refresh/{id}``).
    task_ignore_result=True,
    task_acks_late=True,  # Required for idempotency — task not acked until complete
    task_reject_on_worker_lost=True,
    # A lost broker connection does not stop the running tasks: cutting a long
    # sweep or the upgrade drive costs more than a late ack (#6150). Celery
    # says this default will change, so it is pinned; the consumer below
    # relies on it.
    worker_cancel_long_running_tasks_on_connection_loss=False,
    worker_prefetch_multiplier=1,
    # #4306 — replace a prefork child after N tasks / once it passes the
    # memory cap (KiB). 0 means off, which Celery spells None.
    worker_max_tasks_per_child=settings.worker_max_tasks_per_child or None,
    worker_max_memory_per_child=settings.worker_max_memory_per_child_kib or None,
    broker_pool_limit=BROKER_POOL_LIMIT,
    task_routes={
        "app.tasks.ipam_dns_sync.*": {"queue": "ipam"},
        "app.tasks.ipam_utilization_recount.*": {"queue": "ipam"},
        "app.tasks.dns.*": {"queue": "dns"},
        "app.tasks.blocklist_refresh_sweep.*": {"queue": "dns"},
        "app.tasks.content_filter_refresh.*": {"queue": "dns"},
        "app.tasks.dns_pull.*": {"queue": "dns"},
        "app.tasks.dns_scheduled_changes.*": {"queue": "dns"},
        "app.tasks.dhcp_health.*": {"queue": "dhcp"},
        "app.tasks.dhcp_lease_cleanup.*": {"queue": "dhcp"},
        "app.tasks.dhcp_mac_blocks.*": {"queue": "dhcp"},
        "app.tasks.dhcp_mirror_sweep.*": {"queue": "dhcp"},
        "app.tasks.dhcp_pull_leases.*": {"queue": "dhcp"},
        "app.tasks.dhcp_server_removal.*": {"queue": "dhcp"},
        "app.tasks.alerts.*": {"queue": "default"},
        "app.tasks.heartbeat.*": {"queue": "default"},
        "app.tasks.oui_update.*": {"queue": "default"},
        "app.tasks.backup_sweep.*": {"queue": "default"},
        "app.tasks.backup_drill.*": {"queue": "default"},
        "app.tasks.dns_threat.*": {"queue": "default"},
        "app.tasks.dns_server_removal.*": {"queue": "default"},
        "app.tasks.dns_sync_job.*": {"queue": "default"},
        "app.tasks.prune_internal_errors.*": {"queue": "default"},
        "app.tasks.prune_logs.*": {"queue": "default"},
        "app.tasks.prune_metrics.*": {"queue": "default"},
        "app.tasks.influxdb_push.*": {"queue": "default"},
        "app.tasks.subnet_utilization_snapshot.*": {"queue": "default"},
        "app.tasks.prune_multicast_memberships.*": {"queue": "default"},
        "app.tasks.prune_pairing_codes.*": {"queue": "default"},
        "app.tasks.prune_e911_resolution_log.*": {"queue": "default"},
        "app.tasks.firewall_lint_scan.*": {"queue": "default"},
        "app.tasks.trash_purge.*": {"queue": "default"},
        "app.tasks.ipam_reservation_sweep.*": {"queue": "ipam"},
        "app.tasks.ipam_discovery.*": {"queue": "ipam"},
        "app.tasks.reverse_dns.*": {"queue": "ipam"},
        "app.tasks.dhcp_lease_history_prune.*": {"queue": "dhcp"},
        "app.tasks.update_check.*": {"queue": "default"},
        "app.tasks.kubernetes_sync.*": {"queue": "default"},
        "app.tasks.docker_sync.*": {"queue": "default"},
        "app.tasks.proxmox_sync.*": {"queue": "default"},
        "app.tasks.opnsense_sync.*": {"queue": "default"},
        "app.tasks.panos_sync.*": {"queue": "default"},
        "app.tasks.ddi_mirror_sync.*": {"queue": "default"},
        "app.tasks.fortinet_sync.*": {"queue": "default"},
        "app.tasks.meraki_sync.*": {"queue": "default"},
        "app.tasks.block_sync.*": {"queue": "default"},
        "app.tasks.tailscale_sync.*": {"queue": "default"},
        "app.tasks.netbird_sync.*": {"queue": "default"},
        "app.tasks.vsphere_sync.*": {"queue": "default"},
        "app.tasks.unifi_sync.*": {"queue": "default"},
        "app.tasks.cloud_sync.*": {"queue": "default"},
        "app.tasks.snmp_poll.*": {"queue": "default"},
        "app.tasks.nmap.*": {"queue": "default"},
        "app.tasks.pcap.*": {"queue": "default"},
        "app.tasks.dns_pool_healthcheck.*": {"queue": "dns"},
        "app.tasks.dhcp_fingerprint.*": {"queue": "dhcp"},
        "app.tasks.event_outbox.*": {"queue": "default"},
        "app.tasks.asn_whois_refresh.*": {"queue": "default"},
        "app.tasks.rpki_roa_refresh.*": {"queue": "default"},
        "app.tasks.bgp_hijack_poll.*": {"queue": "default"},
        "app.tasks.domain_whois_refresh.*": {"queue": "default"},
        "app.tasks.ai_digest.*": {"queue": "default"},
        "app.tasks.ai_watch.*": {"queue": "default"},
        "app.tasks.report_schedules.*": {"queue": "default"},
        "app.tasks.audit_chain_verify.*": {"queue": "default"},
        "app.tasks.time_bound_grant_sweep.*": {"queue": "default"},
        "app.tasks.secret_rotation.*": {"queue": "default"},
        "app.tasks.change_request_expiry.*": {"queue": "default"},
        "app.tasks.acme.*": {"queue": "default"},
        "app.tasks.tls_certs.*": {"queue": "default"},
        "app.tasks.ct_watch.*": {"queue": "default"},
        "app.tasks.schema_check.*": {"queue": "default"},
        "app.tasks.secrets_health.*": {"queue": "default"},
        "app.tasks.wol_scheduler.*": {"queue": "default"},
        "app.tasks.wol_calendar.*": {"queue": "default"},
        # #1200 — these five had no route, and ``task_default_queue`` is
        # unset, so their tasks went to Celery's default queue ``celery``,
        # which no worker consumes (``-Q ipam,dns,dhcp,default,bundles``):
        # every beat send and every ``.delay()`` of them was published and
        # never run. tests/test_celery_worker_tasks.py fails when a task
        # routes to a queue the worker does not consume.
        "app.tasks.looking_glass.*": {"queue": "default"},
        "app.tasks.conformity.*": {"queue": "default"},
        "app.tasks.prune_revoked_appliances.*": {"queue": "default"},
        "app.tasks.upgrade_image_reclaim.*": {"queue": "default"},
        "app.tasks.upgrade_orchestrator.*": {"queue": "default"},
        "app.tasks.dnsbl_sweep.*": {"queue": "default"},
        "app.tasks.dns_delegation_check.*": {"queue": "default"},
        # #1111 — DNS agent bundle renders. Their own queue so a 30–60 s
        # render of a million-row group never sits in front of the
        # latency-bound ipam/dns/dhcp work, and so an operator can give
        # them a dedicated worker (concurrency 1, its own memory cap).
        "app.tasks.agent_bundles.*": {"queue": "bundles"},
        # #1111 — DHCP agent bundle renders share the bundles queue.
        "app.tasks.dhcp_agent_bundles.*": {"queue": "bundles"},
    },
    beat_schedule={
        # #7259 — every 10 min, find stored secrets this install's keys no
        # longer open, for the console warning.
        "stored-secrets-check": {
            "task": "app.tasks.secrets_health.check_stored_secrets",
            "schedule": schedule(run_every=600.0),
        },
        # #1111 — every 30 s, enqueue a render for any enabled agent-based
        # DNS server whose newest stored bundle is behind its dirty
        # sequence (or absent). The mutating transaction already enqueued
        # one after commit; this is the belt and braces for a lost broker
        # message or a worker restart mid-render, bounding staleness to
        # one tick — the class of the long-poll's own 12 s wake tick.
        # #1111 — DHCP: every 15 s, render any agent server whose stored
        # bundle is missing, behind its dirty sequence or older than
        # ``dhcp_agent_bundle_refresh_seconds``.
        "dhcp-agent-bundle-sweep": {
            "task": "app.tasks.dhcp_agent_bundles.render_stale_sweep",
            "schedule": schedule(run_every=15.0),
        },
        "dns-agent-bundle-sweep": {
            "task": "app.tasks.agent_bundles.render_missing_sweep",
            "schedule": schedule(run_every=30.0),
        },
        # Every 60 s, mark DNS agents as ``unreachable`` if their
        # heartbeat hasn't been seen within the staleness window
        # (issue #217 — this entry used to live in a separate
        # ``celery_app.conf.beat_schedule = {...}`` assignment that
        # was silently clobbered by this ``conf.update(beat_schedule
        # =...)`` call, so the sweep never fired and stale agents
        # stayed ``status='active'`` forever).
        "dns-agent-stale-sweep": {
            "task": "app.tasks.dns.agent_stale_sweep",
            "schedule": schedule(run_every=60.0),
        },
        # Every 30 s, run the DNS record changes an operator scheduled for a
        # set time (#4830).
        "dns-scheduled-changes": {
            "task": "app.tasks.dns_scheduled_changes.run_due",
            "schedule": schedule(run_every=30.0),
        },
        # Every 60 s, replay agentless DNS record ops a transient provider
        # error rescheduled (#1538) — agentless servers have no agent
        # heartbeat to drain their queue, so the retry budget the agent
        # path has had since #1232 needs this sweep to fire at all.
        "dns-agentless-op-retry-sweep": {
            "task": "app.tasks.dns.agentless_op_retry_sweep",
            "schedule": schedule(run_every=60.0),
        },
        # Every 60s, flip a Looking Glass collector to ``unreachable`` when its
        # heartbeat has gone silent past the staleness window (#566).
        "lg-collector-stale-sweep": {
            "task": "app.tasks.looking_glass.collector_stale_sweep",
            "schedule": schedule(run_every=60.0),
        },
        # Every 60 s, end the shared-tag hold of a rolling upgrade that
        # failed or was aborted once every cluster member reports one
        # version (#1710) — a roll finished node by node instead.
        "upgrade-shared-tag-hold-release": {
            "task": "app.tasks.upgrade_orchestrator.release_lingering_shared_tag_hold",
            "schedule": schedule(run_every=60.0),
        },
        # Every 60 s, take the MetalLB exclusion label off a node whose drain
        # never took it off itself, once its expiry has passed (#5764).
        "upgrade-lb-exclusion-release": {
            "task": "app.tasks.upgrade_orchestrator.release_expired_lb_exclusions",
            "schedule": schedule(run_every=60.0),
        },
        # Every 60 s, re-drive a `running` rolling upgrade whose drive is
        # gone (#1713): nothing else resumes one that exited early.
        "upgrade-orphaned-run-resume": {
            "task": "app.tasks.upgrade_orchestrator.resume_orphaned_runs",
            "schedule": schedule(run_every=60.0),
        },
        # Every 5 min, re-run the IPAM/ASN/VRF matcher over every active
        # Looking Glass route — catches IPAM edits made between RIB
        # pushes that a route's own re-announce wouldn't otherwise
        # trigger a fresh resolve for (#566 Phase 3).
        "lg-route-reresolve-sweep": {
            "task": "app.tasks.looking_glass.reresolve_route_links",
            "schedule": schedule(run_every=300.0),
        },
        # Every hour, queue a feed refresh for each enabled URL blocklist
        # whose ``update_interval_hours`` has elapsed since its last sync
        # (#1467). 0 = manual only. Hourly is the granularity, as for OUI.
        "dns-blocklist-refresh": {
            "task": "app.tasks.blocklist_refresh_sweep.dispatch_due_blocklists",
            "schedule": schedule(run_every=3600.0),
        },
        # Daily: re-fetch the content-filtering services catalog (#3298) and
        # re-sync the blocklists that use it. No-op until the operator
        # enables the feed.
        "dns-content-filter-refresh": {
            "task": "app.tasks.content_filter_refresh.refresh_content_filter_catalog",
            "schedule": crontab(hour=3, minute=35),
        },
        # Every 60s, fan-out health checks to every registered DNS server.
        "dns-health-sweep": {
            "task": "app.tasks.dns.check_all_dns_servers_health",
            "schedule": schedule(run_every=60.0),
        },
        # Every 60s tick, fan-out health checks to the DHCP servers. Agent-based
        # servers every tick; agentless ones (one WinRM / REST session each)
        # gate on ``PlatformSettings.dhcp_health_interval_seconds`` (#4759).
        "dhcp-health-sweep": {
            "task": "app.tasks.dhcp_health.check_all_dhcp_servers_health",
            "schedule": schedule(run_every=60.0),
        },
        # Every 5 min, sweep DHCP leases whose expires_at has passed the grace
        # window and remove their mirrored IPAM rows (auto_from_lease=True);
        # then hand any ``available`` row a live lease holds to it (#2580).
        "dhcp-lease-cleanup": {
            "task": "app.tasks.dhcp_lease_cleanup.sweep_expired_leases",
            "schedule": schedule(run_every=300.0),
        },
        # Hourly backstop for reservation mirrors no release path freed (#620).
        # A healthy install frees nothing here, so the cadence only bounds how
        # long a stranded address stays stuck — it is not on any hot path.
        "dhcp-mirror-sweep": {
            "task": "app.tasks.dhcp_mirror_sweep.sweep_orphaned_mirrors",
            "schedule": schedule(run_every=3600.0),
        },
        # Every 60 s, tick the IPAM↔DNS auto-sync task. The task itself
        # checks ``PlatformSettings.dns_auto_sync_enabled`` and the per-run
        # interval, so changing cadence in the UI takes effect without
        # restarting celery-beat.
        "ipam-dns-auto-sync": {
            "task": "app.tasks.ipam_dns_sync.auto_sync_ipam_dns",
            "schedule": schedule(run_every=60.0),
        },
        # Every hour, recount cached IPAM utilization counters
        # (``Subnet.allocated_ips`` / ``utilization_percent`` + the
        # recursive ``IPBlock`` rollups) against the live row counts,
        # correcting drift from the estimate-a-delta code paths (address
        # importer, bulk integration reconcilers). Issue #521. Idempotent
        # + always-safe — it only touches derived counters, so there's no
        # opt-out gate; a converged install writes (and audits) nothing.
        "ipam-utilization-recount": {
            "task": "app.tasks.ipam_utilization_recount.recount_ipam_utilization",
            "schedule": schedule(run_every=3600.0),
        },
        # Every 60 s, dispatch IP-discovery sweeps for subnets whose
        # per-subnet interval has elapsed (issue #23). Per-subnet gating
        # lives in the task (``discovery_enabled`` + ``last_discovery_at``
        # vs ``discovery_interval_minutes``) so cadence changes in the UI
        # take effect without restarting beat.
        "ipam-discovery-dispatch": {
            "task": "app.tasks.ipam_discovery.dispatch_due_subnets",
            "schedule": schedule(run_every=60.0),
        },
        # Every 60 s, tick the reverse-DNS (PTR) auto-population sweep
        # (issue #41). The task gates on ``PlatformSettings.reverse_dns_enabled``
        # and the per-run interval, so cadence changes in the UI take effect
        # without restarting celery-beat.
        "reverse-dns-sweep": {
            "task": "app.tasks.reverse_dns.sweep_reverse_dns",
            "schedule": schedule(run_every=60.0),
        },
        # Every 60 s, tick the DNS pull-from-server task. The task itself
        # checks ``PlatformSettings.dns_pull_from_server_enabled`` and the
        # per-run interval, so cadence changes in the UI take effect without
        # restarting celery-beat. Additive-only — never deletes existing
        # DB rows.
        "dns-pull-from-server": {
            "task": "app.tasks.dns_pull.auto_pull_dns_from_servers",
            "schedule": schedule(run_every=60.0),
        },
        # Every 10 s, tick the DHCP lease-pull task. The task itself checks
        # ``PlatformSettings.dhcp_pull_leases_enabled`` and the per-run
        # interval (in seconds, min 10), so cadence changes in the UI take
        # effect without restarting celery-beat. The 10-second tick caps the
        # fastest achievable cadence — enough for near-real-time IPAM
        # population from agentless DHCP servers while leaving the upstream
        # endpoint breathing room. Only applies to agentless drivers
        # (windows_dhcp, fortigate). Not additive: what the server no longer
        # lists is deleted (services/dhcp/pull_leases.py).
        "dhcp-pull-leases": {
            "task": "app.tasks.dhcp_pull_leases.auto_pull_dhcp_leases",
            "schedule": schedule(run_every=10.0),
        },
        # Every 60 s tick (task gates on ``dhcp_mac_blocks_sync_interval_seconds``,
        # #4759), reconcile the Windows DHCP server-level deny
        # filter list against each group's active MAC blocks. Kea is
        # driven by the ConfigBundle DROP class render and needs no
        # periodic push. Windows has no built-in expiry so this tick
        # handles the ``expires_at`` transitions uniformly.
        "dhcp-mac-blocks-sync": {
            "task": "app.tasks.dhcp_mac_blocks.sync_dhcp_mac_blocks",
            "schedule": schedule(run_every=60.0),
        },
        # Every 60 s, evaluate every enabled AlertRule. Idempotent —
        # opens events for fresh matches, resolves events whose
        # subject no longer matches. Delivery reuses the
        # audit-forward syslog + webhook targets.
        "alerts-evaluate": {
            "task": "app.tasks.alerts.evaluate_alerts",
            "schedule": schedule(run_every=60.0),
        },
        # Every 60 s, tick the conformity evaluator. Per-policy
        # gating via ``eval_interval_hours`` keeps the work cheap —
        # default policies run once a day, on-demand re-eval is the
        # immediate path for "did my fix turn this green?" workflows.
        "conformity-evaluate": {
            "task": "app.tasks.conformity.evaluate_conformity",
            "schedule": schedule(run_every=60.0),
        },
        # Every 10 s, drain the typed-event outbox (webhooks). Uses
        # ``SELECT … FOR UPDATE SKIP LOCKED`` so multiple workers can
        # cooperate without double-delivery; idempotent on its own.
        # Cadence is hardcoded — no operator knob — because the
        # outbox is per-event so a slow tick just defers individual
        # deliveries, it doesn't batch up the world.
        "event-outbox-drain": {
            "task": "app.tasks.event_outbox.process_event_outbox",
            "schedule": schedule(run_every=10.0),
        },
        # Every hour, tick the IEEE OUI refresh. Opt-in feature — the
        # task itself checks ``PlatformSettings.oui_lookup_enabled`` and
        # ``oui_update_interval_hours`` (default 24h) so the effective
        # cadence is UI-controlled. Hourly beat is the granularity knob;
        # anyone who wants "every 4 hours" sets interval_hours=4 and the
        # task self-skips the other 3 fires.
        "oui-refresh": {
            "task": "app.tasks.oui_update.auto_update_oui_database",
            "schedule": schedule(run_every=3600.0),
        },
        # Daily at 02:45 UTC (fixed time, #4174 — a 24 h interval restarts
        # with beat, so beat restarts inside a day starved it), prune dns/dhcp metric_sample rows older than the
        # configured retention window (default 7 d). Keeps the two
        # tables a bounded size without coarsening resolution. Cadence
        # is deliberately slow — the tables are already small and
        # pruning more often just burns cycles.
        "metric-samples-prune": {
            "task": "app.tasks.prune_metrics.prune_metric_samples",
            "schedule": crontab(hour=2, minute=45),
        },
        # #889 — InfluxDB push export. Coarse 30 s tick; each target is
        # gated on its own ``push_interval_seconds`` inside the task, so
        # cadence edits in the UI apply without restarting beat. A tick
        # with no enabled targets is one indexed SELECT and returns.
        "influxdb-push": {
            "task": "app.tasks.influxdb_push.push_influxdb_metrics",
            "schedule": schedule(run_every=30.0),
        },
        # #44 — daily at 02:15 UTC (#4174: fixed time) per-subnet utilization snapshot + 90-day prune,
        # powering the "% used over time" chart on the subnet detail.
        "subnet-utilization-snapshot": {
            "task": "app.tasks.subnet_utilization_snapshot.snapshot_subnet_utilization",
            "schedule": crontab(hour=2, minute=15),
        },
        # Hourly (:05 UTC) prune of agent-shipped query / activity log
        # entries older than the retention window (default 24 h), plus
        # terminal outbox / record-op / config-op rows (#1254). Query
        # logs are a firehose, so the table must hold ~retention rows,
        # not retention + a day. A crontab, not a 24 h interval: beat
        # keeps no state, so every restart reset that timer and the
        # prune went days unrun (#4174). The DELETE is idempotent.
        "log-entries-prune": {
            "task": "app.tasks.prune_logs.prune_log_entries",
            "schedule": crontab(minute=5),
        },
        # Daily at 03:45 UTC (offset from the other prunes), delete
        # terminal packet-capture rows past the retention window
        # (default 7 d) + unlink their .pcap files, and reap captures
        # stuck non-terminal past their deadline. Issue #59.
        "pcap-captures-prune": {
            "task": "app.tasks.pcap.prune_captures",
            "schedule": crontab(hour=3, minute=45),
        },
        # Hourly (:35 UTC), end nmap scans that have waited or run for two
        # days: their job is lost, and an automatic one holds a profiling
        # place of its subnet (#7253).
        "nmap-lost-scans": {
            "task": "app.tasks.nmap.end_lost_scans",
            "schedule": crontab(minute=35),
        },
        # Every 5 min, reap IGMP-snooping membership rows whose
        # ``last_seen_at`` is older than 30 min — see issue #126
        # Phase 4 Wave 2. Manual / sap_announce rows survive.
        "multicast-igmp-membership-reaper": {
            "task": ("app.tasks.prune_multicast_memberships." "prune_stale_igmp_memberships"),
            "schedule": schedule(run_every=5 * 60.0),
        },
        # Daily at 03:00 UTC, hard-delete soft-deleted rows older than the
        # configured retention window (default 30 d). Gated on
        # ``PlatformSettings.soft_delete_purge_days`` — set to 0 to
        # disable purge entirely.
        "trash-purge": {
            "task": "app.tasks.trash_purge.purge_expired_soft_deletes",
            "schedule": crontab(hour=3, minute=0),
        },
        # Every 5 min, release IPAM reservations whose reserved_until has
        # passed. Gated on ``PlatformSettings.reservation_sweep_enabled`` —
        # turn off to keep all reservations indefinitely.
        "reservation-sweep": {
            "task": "app.tasks.ipam_reservation_sweep.sweep_expired_reservations",
            "schedule": schedule(run_every=300.0),
        },
        # Daily at 03:15 UTC, prune DHCPLeaseHistory rows older than the
        # configured retention window (default 90 d). Offset from trash-purge
        # to avoid simultaneous heavy writes.
        "dhcp-lease-history-prune": {
            "task": "app.tasks.dhcp_lease_history_prune.prune_lease_history",
            "schedule": crontab(hour=3, minute=15),
        },
        # At 00:20 and 12:20 UTC, re-issue active Let's Encrypt Web-UI certs that are
        # within 30 d of expiry (issue #438 Phase 2). Idempotent +
        # advisory-locked; gated on acme_enabled + acme_auto_renew.
        "acme-renew-due": {
            "task": "app.tasks.acme.renew_due_certificates",
            "schedule": crontab(hour="0,12", minute=20),
        },
        # Hourly, sweep stale ACME TXT records older than 24 h — the
        # provider-path janitor plus the embedded client's stranded
        # ``_acme-challenge`` records (#1530). The sweep function had
        # no caller before this entry existed.
        "acme-stale-txt-sweep": {
            "task": "app.tasks.acme.sweep_stale_acme_txt_records",
            "schedule": schedule(run_every=3600.0),
        },
        # DNSBL / RBL reputation sweep of every public-facing
        # candidate IP against the enabled blocklists (issue #528). Gated
        # inside the task on the ``security.dnsbl`` module + the
        # ``dnsbl_monitoring_enabled`` master switch — no DNS queries fire
        # until the operator opts in and enables at least one list. Fired
        # hourly; the task runs when ``dnsbl_check_interval_hours`` has
        # passed since the last sweep (#7584), so a missed run catches up.
        "dnsbl-sweep": {
            "task": "app.tasks.dnsbl_sweep.sweep_dnsbl",
            "schedule": crontab(minute=30),
        },
        # DNS delegation health (#4736): compare each zone's parent NS / glue /
        # DS with what the zone serves. Gated inside the task on core.dns, the
        # ``dns_delegation_check_enabled`` switch (default off) and maintenance
        # mode; the public-DNS lookup has its own opt-in.
        "dns-delegation-check": {
            "task": "app.tasks.dns_delegation_check.sweep_delegation_checks",
            "schedule": crontab(hour="*/6", minute=17),
        },
        # Daily at 05:00 UTC (also once at beat start), check GitHub for the latest release tag. Gated
        # on ``PlatformSettings.github_release_check_enabled`` — so
        # operators can turn this off in air-gapped deployments
        # without restarting beat. Unauthenticated call; the 60/hour
        # rate limit is plenty for a daily tick.
        "update-check": {
            "task": "app.tasks.update_check.check_github_release",
            "schedule": crontab(hour=5, minute=0),
        },
        # Every 30 s, sweep every enabled KubernetesCluster. The per-
        # cluster ``sync_interval_seconds`` (min 30) gates the actual
        # reconciler pass, so a cluster configured with a 5-minute
        # interval sees 10 beat ticks between passes. Gated overall by
        # the ``integrations.kubernetes`` module — turn
        # the master toggle off and no cluster is polled.
        "kubernetes-sync-sweep": {
            "task": "app.tasks.kubernetes_sync.sweep_kubernetes_clusters",
            "schedule": schedule(run_every=30.0),
        },
        # Same pattern for Docker — 30 s beat, per-host interval gates
        # the actual reconcile pass. Gated overall by
        # the ``integrations.docker`` module.
        "docker-sync-sweep": {
            "task": "app.tasks.docker_sync.sweep_docker_hosts",
            "schedule": schedule(run_every=30.0),
        },
        # Proxmox VE — same 30 s beat, per-endpoint interval gate.
        # Gated overall by the ``integrations.proxmox`` module.
        "proxmox-sync-sweep": {
            "task": "app.tasks.proxmox_sync.sweep_proxmox_nodes",
            "schedule": schedule(run_every=30.0),
        },
        # OPNsense — same 30 s beat, per-firewall interval gate.
        # Gated overall by the ``integrations.opnsense`` module.
        "opnsense-sync-sweep": {
            "task": "app.tasks.opnsense_sync.sweep_opnsense_routers",
            "schedule": schedule(run_every=30.0),
        },
        # Palo Alto PAN-OS / Panorama (#605) — same 30 s beat, per-firewall
        # interval gate. Gated overall by
        # the ``integrations.paloalto`` module.
        "panos-sync-sweep": {
            "task": "app.tasks.panos_sync.sweep_panos_firewalls",
            "schedule": schedule(run_every=30.0),
        },
        # Commercial-DDI live mirror (#4729) — same 30 s beat, per-target
        # interval gate (default 15 min: it is bulk data). Gated overall by the
        # ``migration.ddi_mirror`` module.
        "ddi-mirror-sync-sweep": {
            "task": "app.tasks.ddi_mirror_sync.sweep_ddi_mirror_targets",
            "schedule": schedule(run_every=30.0),
        },
        # Fortinet FortiGate (#606) — same 30 s beat, per-firewall interval
        # gate. Gated overall by the ``integrations.fortinet`` module.
        "fortinet-sync-sweep": {
            "task": "app.tasks.fortinet_sync.sweep_fortinet_firewalls",
            "schedule": schedule(run_every=30.0),
        },
        # Cisco Meraki (#606) — same 30 s beat, per-org interval gate (Meraki's
        # slower cloud rate limit defaults to a 300 s per-org interval). Gated
        # overall by the ``integrations.meraki`` module.
        "meraki-sync-sweep": {
            "task": "app.tasks.meraki_sync.sweep_meraki_orgs",
            "schedule": schedule(run_every=30.0),
        },
        # Active block sync (#601) — converge SpatiumDDI-owned network
        # blocks onto every armed OPNsense/UniFi target. 60 s cadence
        # (enforcement, not discovery — the on-create/lift path handles
        # immediacy). Gated by the ``security.block_sync`` feature module
        # + each target's own ``block_sync_enabled`` master switch.
        "block-sync-sweep": {
            "task": "app.tasks.block_sync.sweep_block_sync",
            "schedule": schedule(run_every=60.0),
        },
        # Tailscale — same 30 s beat, per-tenant interval gate.
        # Gated overall by the ``integrations.tailscale`` module.
        "tailscale-sync-sweep": {
            "task": "app.tasks.tailscale_sync.sweep_tailscale_tenants",
            "schedule": schedule(run_every=30.0),
        },
        # #2138 — re-read each tenant's API access token expiry once a day
        # so ``secret_expiring`` warns before the 90-day token lapses.
        "tailscale-token-expiry-refresh": {
            "task": "app.tasks.tailscale_sync.refresh_tailscale_token_expiry",
            "schedule": crontab(hour=4, minute=40),
        },
        # NetBird — same 30 s beat, per-instance interval gate.
        # Gated overall by the ``integrations.netbird`` module.
        "netbird-sync-sweep": {
            "task": "app.tasks.netbird_sync.sweep_netbird_instances",
            "schedule": schedule(run_every=30.0),
        },
        # VMware vSphere (#4740) — same 30 s beat, per-vCenter interval gate.
        # Gated overall by the ``integrations.vsphere`` module.
        "vsphere-sync-sweep": {
            "task": "app.tasks.vsphere_sync.sweep_vsphere_targets",
            "schedule": schedule(run_every=30.0),
        },
        # UniFi — same 30 s beat, per-controller interval gate.
        # Gated overall by the ``integrations.unifi`` module.
        # Cloud-mode controllers floor at 60 s inside the task.
        "unifi-sync-sweep": {
            "task": "app.tasks.unifi_sync.sweep_unifi_controllers",
            "schedule": schedule(run_every=30.0),
        },
        # Cloud (AWS/Azure/GCP) — same 30 s beat, per-endpoint interval
        # gate (300 s default, cloud APIs are rate-limited). Gated overall
        # by the ``integrations.cloud`` module.
        "cloud-sync-sweep": {
            "task": "app.tasks.cloud_sync.sweep_cloud_endpoints",
            "schedule": schedule(run_every=30.0),
        },
        # Every 60 s, fan-out SNMP polls to network devices whose
        # ``next_poll_at`` has elapsed. The dispatcher itself respects
        # each device's ``poll_interval_seconds`` so a 5-minute poller
        # only fires every 5 ticks. Per-device tasks acquire SELECT
        # FOR UPDATE SKIP LOCKED so a manual "Poll Now" running in
        # parallel won't double-poll.
        "snmp-poll-dispatch": {
            "task": "app.tasks.snmp_poll.dispatch_due_devices",
            "schedule": schedule(run_every=60.0),
        },
        # Daily, purge ARP entries that have been stale for > 30 days.
        # FDB rows are absence-deleted on every poll so they don't
        # need a janitor.
        "snmp-arp-purge": {
            "task": "app.tasks.snmp_poll.purge_stale_arp_entries",
            "schedule": crontab(hour=3, minute=30),
        },
        # Beat self-heartbeat — writes a redis key every 30 s with a
        # 5-min TTL so the platform-health endpoint can tell a stalled
        # beat from a healthy one. Celery has no built-in beat-liveness
        # primitive, so a trivial heartbeat task is the cheapest signal.
        "platform-beat-heartbeat": {
            "task": "app.tasks.heartbeat.beat_tick",
            "schedule": schedule(run_every=30.0),
        },
        # Every 30 s, fan-out health-check tasks to enabled DNS pools
        # whose ``next_check_at`` has elapsed. The dispatcher itself
        # respects each pool's ``hc_interval_seconds`` by setting
        # ``next_check_at`` after each check, so a pool configured with
        # a 5-minute interval only fires every 10 ticks.
        "dns-pool-healthcheck-dispatch": {
            "task": "app.tasks.dns_pool_healthcheck.dispatch_due_pools",
            "schedule": schedule(run_every=30.0),
        },
        # Every 1 h, tick the ASN RDAP refresh task. The task itself
        # walks every ``asn`` row whose ``next_check_at`` has elapsed
        # (or is NULL) and bumps it forward by
        # ``PlatformSettings.asn_whois_interval_hours`` (default 24h,
        # min 1h). The hourly beat tick is just a cadence ceiling;
        # per-row gating is what actually paces refreshes.
        "asn-whois-refresh-tick": {
            "task": "app.tasks.asn_whois_refresh.refresh_due_asns",
            "schedule": schedule(run_every=3600.0),
        },
        # Every 1 h, tick the RPKI ROA refresh task.
        "rpki-roa-refresh-tick": {
            "task": "app.tasks.rpki_roa_refresh.refresh_due_roas",
            "schedule": schedule(run_every=3600.0),
        },
        # Hourly tick of the Domain WHOIS refresh sweep — same
        # per-row gating pattern as the ASN tick above.
        "domain-whois-refresh-tick": {
            "task": "app.tasks.domain_whois_refresh.refresh_due_domains",
            "schedule": schedule(run_every=3600.0),
        },
        # Hourly tick of the BGP prefix-hijack poll (issue #527). The
        # task no-ops unless ``PlatformSettings.bgp_monitoring_enabled``
        # is on; per-prefix ``next_check_at`` gates against
        # ``bgp_monitoring_interval_hours``.
        "bgp-hijack-poll-tick": {
            "task": "app.tasks.bgp_hijack_poll.poll_bgp_hijacks",
            "schedule": schedule(run_every=3600.0),
        },
        # Daily at 08:00 UTC, fire the Operator Copilot digest. The
        # task itself gates on ``PlatformSettings.ai_daily_digest_enabled``
        # so the cron is harmless on installs that haven't opted in.
        # 08:00 UTC = 03:00 EST / 04:00 EDT — lands in the inbox before
        # the start of the US business day; operators in other time
        # zones can adjust by editing this entry directly.
        "ai-daily-digest": {
            "task": "app.tasks.ai_digest.send_daily_digest",
            "schedule": crontab(hour=8, minute=0),
        },
        # Copilot Watch (#4405). Every 60 s; the task decides for itself
        # whether a run is due (Run now, a debounced alert change, or the
        # sweep interval) and returns at once when Watch is off, paused or
        # idle. Gated on the default-off ``ai.watch`` module.
        "ai-watch-tick": {
            "task": "app.tasks.ai_watch.tick",
            "schedule": schedule(run_every=60.0),
        },
        # Every 15 min, mail any scheduled report that has come due
        # (#4494). Each schedule is claimed atomically before it sends, so
        # a second beat or a retry never mails twice. A no-op until an
        # operator creates a schedule.
        "report-schedules-sweep": {
            "task": "app.tasks.report_schedules.send_due_reports",
            "schedule": crontab(minute="*/15"),
        },
        # Nightly at 02:00 UTC, walk the audit_log chain and verify
        # every row's hash. Issue #73. Read-only — never tries to
        # repair, opens an AlertEvent against the
        # ``audit-chain-broken`` rule when something doesn't line up.
        # 02:00 UTC is intentionally off-peak for most deployments;
        # the walk is O(rows) and we don't want it competing with
        # the morning digest at 08:00.
        "audit-chain-verify": {
            "task": "app.tasks.audit_chain_verify.verify_audit_chain",
            "schedule": crontab(hour=2, minute=0),
        },
        # Daily at 03:30 UTC, prune the diagnostics ``internal_error``
        # table — acked rows after 30 d, unacked after 90 d (issue
        # #123). Off-peak vs the morning AI digest at 08:00 and the
        # audit-chain verify at 02:00.
        "internal-errors-prune": {
            "task": "app.tasks.prune_internal_errors.prune_internal_errors",
            "schedule": crontab(hour=3, minute=30),
        },
        # Every 30 min, sweep stale appliance pairing codes — claimed
        # rows after 30 d, revoked after 7 d, expired after 24 h of
        # grace (issue #169). High-cadence vs. the nightly prunes
        # because the operator-facing list endpoint should reflect
        # the rolling-window state of recent codes without a long lag.
        # Daily at 04:10 UTC, drop E911 lookup-trail rows past retention (#3514).
        "e911-resolution-log-prune": {
            "task": "app.tasks.prune_e911_resolution_log.prune_e911_resolution_log",
            "schedule": crontab(hour=4, minute=10),
        },
        "pairing-codes-prune": {
            "task": "app.tasks.prune_pairing_codes.prune_pairing_codes",
            "schedule": schedule(run_every=1800.0),
        },
        # Every 30 min, advisory-lint every appliance's firewall_extra
        # (#285 Phase 5). Self-gates on an audit-log marker row so the
        # body runs exactly once per install; the beat cadence just means
        # a fresh install scans within 30 min of the worker coming up.
        "firewall-extra-lint-scan": {
            "task": "app.tasks.firewall_lint_scan.scan_firewall_extra",
            "schedule": schedule(run_every=1800.0),
        },
        # Hourly sweep of soft-deleted appliance rows past the
        # ``platform_settings.appliance_revoked_retention_days``
        # window (#170 Wave E follow-up). Hourly is plenty — the
        # retention default is 30 days; an hour of imprecision on
        # when the row finally drops is invisible to operators.
        "appliances-prune-revoked": {
            "task": "app.tasks.prune_revoked_appliances.prune_revoked_appliances",
            "schedule": schedule(run_every=3600.0),
        },
        # #2400 — delete stored upgrade images every node has committed to.
        # Every 10 min: the gate inside is an hour (a week for an image
        # nothing ever scheduled), so finer would only add idle passes.
        "appliances-reclaim-upgrade-images": {
            "task": "app.tasks.upgrade_image_reclaim.reclaim_upgrade_images",
            "schedule": schedule(run_every=600.0),
        },
        # Every 60 s, fire any backup target whose ``next_run_at``
        # is now in the past (issue #117 Phase 1b). The sweep + the
        # per-target ``last_run_status`` mutex keep the cost bounded
        # — a single in-progress target won't be re-fired by the
        # next tick.
        "backup-target-sweep": {
            "task": "app.tasks.backup_sweep.sweep_backup_targets",
            "schedule": schedule(run_every=60.0),
        },
        # Every 60 s, fire any restore-verification drill whose
        # ``drill_next_run_at`` is now in the past (issue #702).
        # Same sweep + per-target mutex shape as the backup sweep
        # above; drills carry their own cron because replaying a
        # full dump into a scratch database costs far more than
        # taking a backup does.
        "restore-drill-sweep": {
            "task": "app.tasks.backup_drill.sweep_restore_drills",
            "schedule": schedule(run_every=60.0),
        },
        # Every 15 min, roll DNS query-log lines into per-client hourly
        # windows and score them for tunneling (#699). Recomputes the
        # current + previous bucket by upsert, so running far more often
        # than the bucket width keeps the picture near-live without
        # adding rows. Self-gates on the default-off
        # ``security.dns_threat`` module, so this cron is a no-op on
        # installs that haven't opted in.
        "dns-threat-rollup": {
            "task": "app.tasks.dns_threat.aggregate_dns_client_windows",
            "schedule": schedule(run_every=900.0),
        },
        # Every 60 s, fire any Scheduled Wake-on-LAN schedule whose
        # ``next_run_at`` (denormalised UTC) is now in the past (issue #586
        # Phase 1). The sweep + the per-schedule ``last_run_status`` mutex +
        # the runner's ``next_run_at`` re-stamp keep a double-tick from
        # double-firing. The task self-gates on the ``tools.wake_scheduler``
        # feature module, so this cron is harmless when the module is off.
        "wol-schedule-sweep": {
            "task": "app.tasks.wol_scheduler.sweep_wol_schedules",
            "schedule": schedule(run_every=60.0),
        },
        # Every 60 s, refresh any enabled Wake-on-LAN calendar subscription
        # (iCal .ics URL / CalDAV) whose ``refresh_interval_minutes`` cadence
        # has elapsed (issue #586 Phase 2). Per-calendar interval gating lives
        # inside the task; it self-gates on the ``tools.wake_scheduler`` feature
        # module, so this cron is harmless when the module is off.
        "wol-calendar-sweep": {
            "task": "app.tasks.wol_calendar.sweep_wol_calendars",
            "schedule": schedule(run_every=60.0),
        },
        # Every 5 min, rotate API tokens / webhook signing secrets whose
        # per-secret rotation policy (#4738) says they are due, and close
        # finished overlap windows. Off for every secret until an operator
        # sets a policy; skipped during maintenance mode.
        "secret-rotation-sweep": {
            "task": "app.tasks.secret_rotation.rotate_due_secrets",
            "schedule": schedule(run_every=300.0),
        },
        # Every 60 s, soft-revoke time-bound RBAC grants whose
        # ``expires_at`` has passed (issue #65). Always-on — there is no
        # opt-out setting; the per-row ``expires_at`` is the only knob.
        # Enforcement is already immediate via the ``expires_at > now()``
        # filter at request time, so this sweep is the durable bookkeeping
        # layer (sets ``revoked_at`` + writes one permission_change audit
        # row per expired grant).
        "time-bound-grant-sweep": {
            "task": "app.tasks.time_bound_grant_sweep.sweep_expired_grants",
            "schedule": schedule(run_every=60.0),
        },
        # Every 60 s, flip pending change requests (#62) whose TTL has
        # elapsed to ``expired`` (terminal) + write the system-actor audit
        # row. Idempotent — only pending+past-expiry rows match. The approve
        # endpoint also lazily expires a stale row on read, so a request
        # never executes past its TTL regardless of this sweep's cadence.
        "change-request-expiry-sweep": {
            "task": "app.tasks.change_request_expiry.sweep_expired_change_requests",
            "schedule": schedule(run_every=60.0),
        },
        # Every 60 s, probe every enabled TLS cert target whose
        # ``next_check_at`` has elapsed (issue #118). Per-target cadence
        # default is ``PlatformSettings.tls_cert_check_interval_hours``
        # (6 h), read each run so UI changes take effect without a beat
        # restart. Idle when no targets are due.
        "tls-cert-probe-dispatch": {
            "task": "app.tasks.tls_certs.probe_due_certs",
            "schedule": schedule(run_every=60.0),
        },
        # Every 5 min, look up at most 3 due Certificate Transparency watch
        # domains (#4735). Off-prem (crt.sh); skipped unless the
        # ``security.ct_watch`` module is on, and idle when nothing is due.
        "ct-watch-check": {
            "task": "app.tasks.ct_watch.check_due_domains",
            "schedule": schedule(run_every=300.0),
        },
        # Every 5 min, project TLS cert probe targets from opted-in DNS
        # A/AAAA records + relink targets to zones/domains by SAN.
        "tls-cert-discovery": {
            "task": "app.tasks.tls_certs.reconcile_discovered",
            "schedule": schedule(run_every=300.0),
        },
        # Daily at 03:50 UTC, prune tls_cert_probe history older than the
        # retention window (90 d). Offset from the other 03:xx prunes.
        "tls-cert-probe-prune": {
            "task": "app.tasks.tls_certs.prune_probes",
            "schedule": crontab(hour=3, minute=50),
        },
        # Every 5 min, re-check that the DB schema is at the Alembic
        # head bundled in this image (issue #565). Opens/resolves the
        # ``schema-behind-head`` alert on drift. Complements the api's
        # /health/ready gate — the worker/beat had no equivalent, so a
        # "code deployed before migrate ran" window failed background
        # tasks silently. The startup check (worker_ready/beat_init)
        # catches the cold-boot case; this periodic tick catches a
        # later divergence (stale image / mid-rollout).
        "schema-at-head-check": {
            "task": "app.tasks.schema_check.check_schema_at_head",
            "schedule": schedule(run_every=300.0),
        },
    },
)


# ── Redis broker/backend transport (#272 Phase 3, #1669) ────────────────
#
# Sentinel: with ``sentinel://`` URLs (umbrella chart ``redis.kind=sentinel``)
# kombu needs the master name in transport options, and the Sentinel auth
# password (when set) rides in ``sentinel_kwargs``.
#
# Timeouts (#1669): kombu 5.6.2's Redis transport defaults ``socket_timeout``,
# ``socket_connect_timeout`` and ``socket_keepalive`` to None, and celery's
# sentinel result backend takes ``sentinel_kwargs`` from transport options
# verbatim (an absent key means NO timeouts on the Sentinel queries too). A
# peer that vanishes without closing its sockets (node power-off, partition)
# then never produces an error: the worker's idle BRPOP socket just stays
# silent, the worker is deaf after Sentinel promotes a replica, its liveness
# ``inspect ping`` fails and the pod is killed. Worse, ``Channel.close()`` does
# a blocking ``_brpop_read()`` on the dead socket while a BRPOP is
# outstanding, so a warm shutdown blocked until SIGKILL.
#
# Two mechanisms, because they cover different reads:
#  * ``socket_timeout`` bounds a synchronous request/response read (publish,
#    ack, health-check PING, Sentinel queries, shutdown's ``_brpop_read``).
#    It does NOT cover the worker's idle BRPOP wait: the event loop only
#    reads once epoll says the socket is readable, so silence is never timed.
#  * TCP keepalive (+ TCP_USER_TIMEOUT for unacked writes) makes the kernel
#    reset a dead connection, which makes the socket readable-with-error and
#    lets the worker's normal "Connection to broker lost" reconnect run.
# ``socket_timeout`` MUST stay well above kombu's BRPOP block time
# (``Transport.brpop_timeout`` = 1 s): the one place a BRPOP reply is read
# without waiting for the poller first is ``Channel.close()`` draining an
# outstanding BRPOP, which a live server answers within that 1 s; a smaller
# timeout would turn a clean close into a connection error. (Both the
# worker's event loop and the synchronous ``drain_events`` used by
# ``celery inspect`` poll before reading.) Unlike
# ``core/redis_client.py`` (whose pub/sub reads are meant to be slow, #925),
# nothing here parks a read on purpose: celery's result pub/sub consumer calls
# ``get_message(timeout=…)`` with an explicit timeout, and kombu's fanout
# LISTEN is only read after the poller reports readable.
REDIS_SOCKET_TIMEOUT_S = 10.0  # > BRPOP 1 s; < the 25 s keepalive detection; bounds shutdown I/O
REDIS_SOCKET_CONNECT_TIMEOUT_S = 5.0  # > a LAN SYN round trip; < Sentinel down-after + promotion
REDIS_KEEPALIVE_IDLE_S = 10  # first probe after 10 s idle
REDIS_KEEPALIVE_INTERVAL_S = 5  # then every 5 s
REDIS_KEEPALIVE_PROBES = 3  # dead after 10 + 3*5 = 25 s of silence
REDIS_TCP_USER_TIMEOUT_MS = 25_000  # unacked data (keepalive does not run) gives up in 25 s
# Sentinel queries: one small reply from memory; these bound each master lookup.
REDIS_SENTINEL_SOCKET_TIMEOUT_S = 3.0
REDIS_SENTINEL_CONNECT_TIMEOUT_S = 2.0  # in-cluster connects take milliseconds
# Result backend: small GET/SET replies, so shorter than the broker's.
REDIS_RESULT_SOCKET_TIMEOUT_S = 5.0
REDIS_RESULT_CONNECT_TIMEOUT_S = 2.0
# After a failover one fresh-connection retry is enough; 2 also covers a lookup
# that gets no answer, where the address names one Sentinel and not all of them.
REDIS_RESULT_STORE_RETRIES = 2
# The worker's broker reconnect waits 1 s, then 2 s every time (kombu's own
# default grows 2, 4, 6 ... up to 30 s). It is the longest wait itself: kombu
# caps every wait at ``interval_max`` (#6068).
CONSUMER_RECONNECT_INTERVAL_MAX_S = 2.0
# Name resolution is not bounded by any socket timeout (#1754). The worker
# pods run with ``dnsConfig`` options ``timeout:2 attempts:2``
# (charts/spatiumddi/templates/worker.yaml, k8s/base/worker.yaml; glibc, the
# image is python:3.12-slim). The pod has one nameserver, the cluster DNS
# Service, and glibc retries a query on the SAME socket, so kube-proxy's
# conntrack sends both attempts to the same CoreDNS endpoint: a dead one
# costs timeout x attempts = 4 s per query. A name that times out is tried
# against one more search-list candidate (a new socket, so a fresh endpoint
# pick) before glibc gives up, so a lookup stalls <= 2 x 4 = 8 s. The glibc
# default (5 s x 2 attempts x 2 candidates) is the ~20 s per lookup measured
# on the #1717 walk.
# A name with a dot at its end has no other candidate, so it stalls <= 4 s. The
# broker's and the result backend's address have their Sentinels' names so,
# because they name each of them (#7103). One lookup may stall on two of them
# and no more (``_give_up_when_dns_is_away`` in core/redis_client.py).
# Both the Sentinel names and the master's name resolve: Sentinel runs with
# ``announce-hostnames yes``, so the master address it returns is the pod's
# FQDN, not an IP. In a no-master window the master name is only connected to
# until Sentinel marks it s_down (down-after 5 s), which is before a result
# write's first retry (it follows the write's 5 s stale-socket read), so all
# that can stall in a retry is the Sentinels' names.
# Trade-off, kept deliberately small: CoreDNS's forward plugin gives up on an
# upstream after 5 s (2 s per exchange, so its last answer can land at ~6 s).
# A client that waits 4 s gives up on a cold external lookup the upstream
# takes 4-6 s to resolve, where the default 10 s would have heard the answer.
# A reply to the first attempt is still accepted during the second (same
# socket, same query id), so anything CoreDNS answers inside 4 s succeeds;
# and CoreDNS caches the late answer, so the task's next attempt hits it.
DNS_RESOLVER_TIMEOUT_S = 2
DNS_RESOLVER_ATTEMPTS = 2
DNS_SEARCH_CANDIDATES = 1  # 2 for a name without the dot at its end
DNS_LOOKUP_STALL_S = DNS_RESOLVER_TIMEOUT_S * DNS_RESOLVER_ATTEMPTS * DNS_SEARCH_CANDIDATES
# ``terminationGracePeriodSeconds`` of the worker pod (chart value
# ``worker.terminationGracePeriodSeconds`` and k8s/base/worker.yaml). The
# worst-case warm shutdown estimate in test_celery_redis_transport.py must
# stay under it, and it must stay under the upgrade orchestrator's drain
# timeout (DEFAULT_DRAIN_TIMEOUT_S, 120 s, services/upgrades/per_node.py),
# which waits for a terminating worker pod to be gone.
WORKER_TERMINATION_GRACE_S = 90


def _redis_keepalive_options() -> dict[int, int]:
    """Per-platform keepalive tuning. Only options the platform defines are
    returned (Linux has all four; macOS lacks TCP_USER_TIMEOUT)."""
    import socket

    opts: dict[int, int] = {}
    for name, value in (
        ("TCP_KEEPIDLE", REDIS_KEEPALIVE_IDLE_S),
        ("TCP_KEEPINTVL", REDIS_KEEPALIVE_INTERVAL_S),
        ("TCP_KEEPCNT", REDIS_KEEPALIVE_PROBES),
        ("TCP_USER_TIMEOUT", REDIS_TCP_USER_TIMEOUT_MS),
    ):
        const = getattr(socket, name, None)
        if const is not None:
            opts[const] = value
    return opts


def build_redis_transport_options(
    broker_url: str, sentinel_master: str, sentinel_password: str | None
) -> dict[str, Any]:
    """Broker transport options for ``broker_url`` (empty for ``socket://``)."""
    if broker_url.startswith(("unix://", "socket://")):
        return {}
    opts: dict[str, Any] = {
        "socket_timeout": REDIS_SOCKET_TIMEOUT_S,
        "socket_connect_timeout": REDIS_SOCKET_CONNECT_TIMEOUT_S,
        "socket_keepalive": True,
        "socket_keepalive_options": _redis_keepalive_options(),
    }
    if broker_url.startswith(("sentinel://", "redis+sentinel://")):
        opts["master_name"] = sentinel_master
        # A Sentinel query to a lost Sentinel must not hang either; redis-py
        # only copies socket_* into sentinel connections when this is None.
        #
        # ``retry``: a redis-py client built without a pool (which is what
        # ``Sentinel`` builds per Sentinel) defaults to 3 retries with
        # exponential backoff, applied BOTH around the command and around the
        # connect inside it. Against an unreachable Sentinel that nests to
        # 10 s + 3 x (4 x 5 s connects + backoff), about 100 s for ONE master
        # lookup — measured holding a warm shutdown past its grace on a
        # single ``srem``. With no retry a lookup costs one socket or connect
        # timeout, and the caller's own retry (kombu's reconnect loop, the
        # publish retry policy) asks again, on a fresh connection. The
        # timeouts are shorter than the data connections' because a Sentinel
        # answers ``SENTINEL MASTERS`` from memory: one that does not costs a
        # lookup at most 3 s (it took the connection and is silent) or 2 s
        # (its node is gone), and then the next one is asked (#7103). That is
        # what bounds the result-write retries and the consumer's reconnect
        # attempts while no master is available.
        sentinel_kwargs: dict[str, Any] = {
            "socket_timeout": REDIS_SENTINEL_SOCKET_TIMEOUT_S,
            "socket_connect_timeout": REDIS_SENTINEL_CONNECT_TIMEOUT_S,
            "socket_keepalive": True,
            "socket_keepalive_options": _redis_keepalive_options(),
            "retry": Retry(NoBackoff(), 0),
        }
        if sentinel_password:
            sentinel_kwargs["password"] = sentinel_password
        opts["sentinel_kwargs"] = sentinel_kwargs
    return opts


class SpatiumConnectionStep(ConnectionStep):
    """Consumer connection step whose ``inspect stats`` broker info is JSON-safe (#4330).

    ``stats`` replies carry ``connection.info()``, which includes
    ``transport_options``; on Sentinel that holds ``sentinel_kwargs`` with a
    ``redis.retry.Retry`` object (see ``build_redis_transport_options``) that
    kombu cannot JSON-encode, so the reply died with ``EncodeError`` and no
    node answered. ``sentinel_kwargs`` is connection configuration, not a
    statistic, and it can carry the Sentinel password, so it is left out of
    the report; the live connection keeps it.

    ``name`` is the stock step's, and ``SpatiumConsumer.Blueprint`` points the
    steps that require the stock ``Connection`` at this one, so it REPLACES the
    stock step: ``Events.requires`` names the stock class, and a blueprint that
    kept it ran both, two broker connections per consumer start (#4436).
    """

    name = "celery.worker.consumer.connection.Connection"

    def info(self, c: Any) -> dict[str, Any]:
        out = super().info(c)
        broker = out.get("broker")
        if isinstance(broker, dict) and isinstance(broker.get("transport_options"), dict):
            broker["transport_options"] = {
                k: v for k, v in broker["transport_options"].items() if k != "sentinel_kwargs"
            }
        return out


class SpatiumConsumer(Consumer):
    """Worker consumer whose broker reconnect retries every <= 2 s (#1669).

    celery 5.6.3's ``Consumer.ensure_connected`` calls kombu's
    ``ensure_connection`` with no intervals, so kombu's defaults apply
    (start 2 s, step 2 s, max 30 s): after a Redis master is lost the wait
    between attempts grows 2, 4, 6 ... s, and on the ddi-pg walk of #1717
    the attempt before Sentinel's switch missed it by 1.5 s and the next came
    10.5 s later. Celery has no setting for these intervals and kombu reads
    ``broker_transport_options`` intervals only on its ``default_channel``
    path, so the consumer class (the supported ``worker_consumer`` setting)
    binds them on the connection it is about to retry. A capped interval does
    not hammer Sentinel: each attempt is one master lookup, bounded by the
    Sentinel timeouts above. Where the address names three Sentinels, kombu
    makes three attempts between two waits (#7103), so a worker asks each of
    them about three times every 2 s while no master exists.

    The tries are not limited (``broker_connection_max_retries`` is None,
    #6068). celery's 100 are about 200 s of these waits, less than the k8s
    liveness probe allows a broker outage (``app.worker_liveness``), and a
    worker that spends them with a task running does not exit: it waits for
    the task, deaf, until the probe kills both. Exiting gains nothing either,
    a restarted process only connects again. So the probe decides where there
    is one, and on Docker Compose, where nothing restarts an unhealthy
    container, the worker is back as soon as the broker is.
    """

    class Blueprint(Consumer.Blueprint):
        default_steps = [
            "app.celery_app:SpatiumConnectionStep" if step.endswith(":Connection") else step
            for step in Consumer.Blueprint.default_steps
        ]

        def claim_steps(self) -> dict[str, Any]:
            # Dependents (``Events``) name the stock class in ``requires``;
            # the dependency graph keys on the class, so left alone it holds
            # the stock step next to ours (#4436).
            steps = super().claim_steps()
            for step in steps.values():
                step.requires = tuple(
                    SpatiumConnectionStep if req is ConnectionStep else req
                    for req in step.requires or ()
                )
            return steps

    def ensure_connected(self, conn: Any) -> Any:
        conn.ensure_connection = functools.partial(
            conn.ensure_connection,
            interval_start=1,
            interval_step=1,
            interval_max=CONSUMER_RECONNECT_INTERVAL_MAX_S,
        )
        return super().ensure_connected(conn)

    def on_connection_error_after_connected(self, exc: Exception) -> None:
        """Reconnect even when kombu cannot restore the unacked messages (#4159).

        celery's cleanup after a lost broker calls ``connection.collect()``,
        which drops the transport's ``client`` back-reference, and then
        ``connection.close()``. With a delivered-but-unacked message the
        channel's close restores it, which on
        a Sentinel broker whose old master now refuses needs a *new* pool, and
        kombu 5.7.0 builds that from ``self.connection.client.hostname``:
        ``AttributeError: 'NoneType' object has no attribute 'hostname'``.
        ``ignore_errors`` only swallows connection errors, so the
        AttributeError escaped the consumer loop as "Unrecoverable error" and
        the worker stopped answering pings until its liveness probe killed it,
        with a long task (the upgrade drive) still running in the pool.
        kombu 5.7.0 is the newest release and has no fix. The connection is
        being thrown away, so a failed restore is logged and the reconnect
        goes on; the message stays in kombu's unacked index and is
        redelivered by its visibility-timeout restore, as for a lost worker.

        A task that is still running is acknowledged later, when it ends, and
        celery sends that on the channel it was delivered on: the same
        AttributeError, out of the event loop this time, stopped the worker
        with exit code 1 (#6068). So the old channels' acknowledgements are
        sent over a new connection instead.

        The messages of those tasks are left out of the restore, so what it
        restores is what no child has accepted (#6150).
        """
        _keep_running_messages_unacked()
        connection = self.connection
        if connection is not None:
            self._settle_over_a_new_connection(connection)
            real_close = connection.close

            def close_tolerating_failed_restore() -> None:
                try:
                    real_close()
                except AttributeError as close_exc:
                    structlog.get_logger(__name__).warning(
                        "celery_broker_close_failed_restore",
                        error=repr(close_exc),
                    )

            connection.close = close_tolerating_failed_restore
        super().on_connection_error_after_connected(exc)

    def _settle_over_a_new_connection(self, connection: Any) -> None:
        """Re-point ``ack`` / ``reject`` of a lost Redis connection's channels.

        With Redis both are commands on two keys (``unacked`` and
        ``unacked_index``) by delivery tag, so any connection can send them.
        Without them a finished task stays unacknowledged and runs again after
        the visibility timeout.
        """
        transport = getattr(connection, "transport", None)
        for channel in list(getattr(transport, "channels", None) or ()):
            qos = getattr(channel, "_qos", None)
            if isinstance(qos, RedisQoS):
                qos.ack = functools.partial(self._settle, requeue=False)
                qos.reject = self._settle

    def _settle(self, delivery_tag: str, requeue: bool = False) -> None:
        """Remove a delivery from the unacked set, or put it back on its queue.

        Nothing may raise: this runs as an event loop callback, where any
        exception but a lost connection stops the worker. An acknowledgement
        that fails is sent again with the next one that succeeds (#7606). A
        failed requeue leaves the message unacknowledged, to be redelivered
        after the visibility timeout.
        """
        try:
            with self.app.connection_for_write() as connection:
                # ``channel()`` retries a lost broker once; ``default_channel``
                # would go on retrying and hold up the event loop.
                qos = connection.channel().qos
                if requeue:
                    qos.restore_by_tag(delivery_tag, leftmost=True)
                else:
                    qos._remove_from_indices(delivery_tag).execute()
        except Exception as exc:  # noqa: BLE001 — see above
            if not requeue:
                _ACKS_TO_SEND_AGAIN.add(delivery_tag)
            structlog.get_logger(__name__).warning(
                "celery_late_ack_failed",
                delivery_tag=delivery_tag,
                requeue=requeue,
                error=repr(exc),
            )


# None: never give up on the broker (#6068; SpatiumConsumer says why). celery
# reads it for beat's connection too, which then waits instead of failing.
celery_app.conf.broker_connection_max_retries = None
celery_app.conf.worker_consumer = f"{__name__}:SpatiumConsumer"


if settings.celery_broker_url.startswith(
    ("redis://", "rediss://", "sentinel://", "redis+sentinel://")
):
    _redis_opts = build_redis_transport_options(
        settings.celery_broker_url,
        settings.redis_sentinel_master,
        settings.redis_sentinel_password,
    )
    celery_app.conf.broker_transport_options = _redis_opts
    # The result backend reads sentinel_kwargs/master_name from these, but its
    # own connection timeouts from the ``redis_socket_*`` settings (celery
    # 5.6.3 backends/redis.py ``RedisBackend.__init__``), which forward
    # ``socket_keepalive`` as a bare flag with no tuning (kernel defaults).
    celery_app.conf.result_backend_transport_options = {
        k: v for k, v in _redis_opts.items() if k in ("master_name", "sentinel_kwargs")
    }
    if settings.celery_result_backend.startswith(
        ("redis://", "rediss://", "sentinel://", "redis+sentinel://")
    ):
        # Shorter than the broker's: a result write is a GET plus a pipelined
        # SET/PUBLISH of a small value, and nothing here parks a read (the
        # result consumer's pub/sub reads pass their own timeout). The
        # timeouts are what a write costs when the master is gone, and on a
        # warm shutdown a task that fails its write is written TWICE: by the
        # pool child, then by the parent's ``Request.on_failure``.
        celery_app.conf.redis_socket_timeout = REDIS_RESULT_SOCKET_TIMEOUT_S
        celery_app.conf.redis_socket_connect_timeout = REDIS_RESULT_CONNECT_TIMEOUT_S
        celery_app.conf.redis_socket_keepalive = True
        # A pool child's pooled backend socket can still point at a master
        # that died after a failover, and ``_store_result`` first does an
        # UNretried ``GET`` of the task's meta (backends/base.py
        # ``_store_result`` -> ``_get_task_meta_for``), so that first state
        # write per child failed the task. ``redis_retry_on_timeout`` does not
        # help on Sentinel: redis-py 6.4 reconnects a retried command to the
        # connection's cached host, the dead master. celery's own store retry
        # does: each attempt checks a connection out of the pool afresh, and
        # a dropped one reconnects through ``SentinelManagedConnection
        # .connect()``, which asks Sentinel for the current master. Bounded,
        # so a task finishing during an outage still fails rather than
        # holding its pool child (and a warm shutdown) indefinitely. Worst
        # case with no master and one Sentinel gone with it: the stale socket's
        # 5 s read, then per retry a lookup (<= 3 s, the others answer at once)
        # plus a connect to the master Sentinel still names (<= 2 s) plus
        # <= 0.5 s backoff: 5 + 2 x 5.5 = 16 s (it was ~40 s with 3 retries and
        # 10 s timeouts, ddi-pg walk of #1717).
        # Plus name resolution (#1754): each Sentinel's name can also stall in
        # getaddrinfo, ~20 s with the default resolver options, which took a
        # warm shutdown to 54.5 s / 59.2 s of a 60 s grace. With the worker
        # pod's ``timeout:2 attempts:2`` and the dot at the end of the names
        # (#7103) it is <= DNS_LOOKUP_STALL_S (4 s), and a lookup gives up after
        # two such names (core/redis_client.py): <= 8 s, for any number of
        # Sentinels. A worker that is told to stop and gets no answer from DNS
        # or Redis makes ten lookups after its last job: the result is written
        # three times (the pool child, then twice the parent's on_failure) in
        # three tries each, and the broker's channel is closed. That is 80 s,
        # inside WORKER_TERMINATION_GRACE_S (90 s).
        # A result write is a SET of the same value, so a retry is idempotent.
        celery_app.conf.result_backend_always_retry = True
        celery_app.conf.result_backend_max_retries = REDIS_RESULT_STORE_RETRIES
        celery_app.conf.result_backend_max_sleep_between_retries_ms = 500


# ── Diagnostics — Celery task_failure capture (issue #123) ──────────────
#
# Mirror of the FastAPI exception handler in ``app.main``. Every
# uncaught task exception lands in the ``internal_error`` table so
# operators can review crashes without tailing ``docker compose logs
# worker``. ``task_revoked`` and ``task_unknown`` are deliberately
# *not* hooked — those are operational signals, not bugs. The handler,
# ``_capture_task_failure``, is below the init-signal handlers.

# Schema-at-head signal registration (issue #565). ``app.tasks.
# schema_check`` connects ``worker_ready`` / ``beat_init`` /
# ``task_prerun`` handlers at import time. The ``include=[…]`` list only
# imports task modules in the *worker* bootstrap — beat loads the config
# (schedule) but not the task modules — so import it here explicitly to
# guarantee the startup check + strict gate register in every process.
# Use import_module (not a bound ``import … as _x``) so static analysis
# doesn't flag a side-effect-only import as unused.
importlib.import_module("app.tasks.schema_check")


@celeryd_after_setup.connect
def _note_pool_size(instance: Any = None, **_: object) -> None:
    """#6268 — how many processes this worker's pool has, for the bound on
    discovery sweeps (``services.ipam.sweep_queue``). Sent in the prefork main
    process before the pool forks, so every child inherits it."""
    size = getattr(instance, "max_concurrency", None) or getattr(instance, "concurrency", None)
    if isinstance(size, int):
        importlib.import_module("app.services.ipam.sweep_queue").set_pool_size(size)


@worker_init.connect
@beat_init.connect
def _install_session_listeners(**_: object) -> None:
    """Install the SQLAlchemy session listeners in the worker and beat: audit
    forwarding and the typed-event outbox (#1168), and the DNS bundle
    dirty-mark (#1111). They register on import, and nothing a worker imports
    reaches them otherwise (``app.main`` installs them for the api only).
    Without them a task's audit rows produce no typed webhook events, and a
    task's DNS writes commit unmarked, so agents never receive them.

    From the signals, not at import (#1189): the worker's liveness probe runs
    ``celery -A app.celery_app inspect ping``, which imports this module on
    every run, and the listeners pull in the models, the DNS drivers, httpx,
    cryptography and jinja2. ``worker_init`` runs in the prefork master before
    the pool forks, so every child inherits them."""
    importlib.import_module("app.services.session_listeners").install_session_listeners()


@worker_init.connect
@beat_init.connect
def _dispatch_after_commit_in_background(**_: object) -> None:
    """#1168 — in a Celery process, run the listeners' after-commit work on a
    per-process background loop. A task's own ``asyncio.run`` cancels
    whatever is still pending when it returns, and a task usually commits
    last: measured, 0 of 5 typed events reached the outbox that way. Wired
    to the Celery signals rather than done at import because the api imports
    this module too, and its request loop is fine as it is. ``worker_init``
    runs in the prefork master; the loop itself starts lazily per PID, so
    each forked child gets its own."""
    importlib.import_module("app.services.after_commit_dispatch").use_background_loop()


def _drain_after_commit_dispatch() -> None:
    """Drain this process's dispatch loop and dispose its engine. Never
    raises: a failure here must not hold up or break shutdown."""
    try:
        importlib.import_module("app.services.after_commit_dispatch").shutdown_background()
    except Exception:  # noqa: BLE001 — shutdown must never be blocked
        structlog.get_logger(__name__).warning(
            "after_commit_dispatch_shutdown_hook_failed", exc_info=True
        )


@worker_shutdown.connect
def _close_after_commit_dispatch(**_: object) -> None:
    """#2782 — main-process hook. The prefork main process never dispatches
    after-commit work itself (tasks run in the children), so it has no loop or
    engine and this is a harmless no-op there (``shutdown_background`` returns
    once it finds no loop owned by this PID). It still matters for the solo /
    threads pools, where the main process runs the tasks."""
    _drain_after_commit_dispatch()


@worker_process_shutdown.connect
def _close_after_commit_dispatch_in_child(**_: object) -> None:
    """#2782 — per-child hook. Each prefork child has its own background loop
    and ``dispatch_db`` engine, which ``worker_shutdown`` (main process only)
    never reaches. Drain the child's in-flight dispatches (bounded) and
    dispose its engine instead of leaving its sockets to the server's reaper."""
    _drain_after_commit_dispatch()


@worker_ready.connect
def _start_pcap_orphan_sweep(**_: object) -> None:
    """#2868 — sweep THIS worker's pcaps directory for capture files no
    ``packet_capture`` row names. Captures are written by the worker that
    ran them, onto its own node's hostPath (or its own container layer
    without one), and delete / prune unlink only where they run, so a file
    held elsewhere outlives its row. A thread in the main process rather
    than a beat task, because beat would run it on one worker on one node.
    ``worker_ready`` fires once, in the main process, after the pool has
    started. Never blocks or breaks worker start."""
    try:
        importlib.import_module("app.services.pcap.orphan_sweep").start_worker_sweep()
    except Exception:  # noqa: BLE001 — the sweep is housekeeping
        structlog.get_logger(__name__).warning("pcap_orphan_sweep_not_started", exc_info=True)


@worker_shutdown.connect
def _stop_pcap_orphan_sweep(**_: object) -> None:
    """Ask the sweep thread to exit, waiting briefly for a pass in flight.
    It is a daemon, and a pass cut short deletes nothing it should not."""
    try:
        importlib.import_module("app.services.pcap.orphan_sweep").stop_worker_sweep()
    except Exception:  # noqa: BLE001 — shutdown must never be blocked
        structlog.get_logger(__name__).warning("pcap_orphan_sweep_stop_failed", exc_info=True)


@beat_init.connect
def _queue_release_check_at_start(**_: object) -> None:
    """Run the release check once when beat starts.

    The check is otherwise daily, so a fresh install or a restart waited up
    to a day before the update pill (or a stored error) could appear. This
    queues the same task the daily schedule fires, onto a worker: the same
    already-documented connection (docs/PRIVACY.md §3.1) and the same
    ``github_release_check_enabled`` gate, which the task checks itself.
    Nothing new is opened here, and a broker that is not up yet never blocks
    beat from starting."""
    try:
        celery_app.send_task("app.tasks.update_check.check_github_release")
    except Exception:  # noqa: BLE001 - the daily schedule still covers it
        structlog.get_logger(__name__).warning(
            "release_check_at_beat_start_not_queued", exc_info=True
        )


@beat_init.connect
def _queue_orphan_sweep_at_start(**_: object) -> None:
    """Run the upgrade orphan sweep once when beat starts (#3851).

    A rolling upgrade's shared-tag flip recreates the beat Deployment
    mid hand-off, and a restarted beat waits a full interval (plus its own
    start-up) before its first scheduled sweep: measured, 190-230 s with no
    sweep at all, in the one window where a lost hop needs one. The sweep's
    first sighting lives in Redis (``orphan-seen``, 600 s), so one sweep at
    start can be the second sighting and re-drive at once. Idempotent as the
    scheduled task is (two sightings, SET NX cooldown, Lease acquire); a
    broker that is not up yet never blocks beat from starting."""
    try:
        celery_app.send_task("app.tasks.upgrade_orchestrator.resume_orphaned_runs")
    except Exception:  # noqa: BLE001 - the 60 s schedule still covers it
        structlog.get_logger(__name__).warning(
            "orphan_sweep_at_beat_start_not_queued", exc_info=True
        )


@task_failure.connect
def _capture_task_failure(
    sender: object | None = None,
    task_id: str | None = None,
    exception: BaseException | None = None,
    args: tuple | None = None,
    kwargs: dict | None = None,
    traceback: object | None = None,
    einfo: object | None = None,
    **_: object,
) -> None:
    if exception is None:
        return
    # Lazy import — keeps the celery_app module light and avoids any
    # accidental circular at import time (capture pulls in app.config
    # + app.models.diagnostics).
    from app.services.diagnostics import (  # noqa: PLC0415
        record_unhandled_exception,
    )

    task_name = getattr(sender, "name", None) if sender else None
    context = {
        "task_id": task_id,
        "task_args": args,
        "task_kwargs": kwargs,
    }
    record_unhandled_exception(
        service="worker",
        exc=exception,
        route_or_task=task_name,
        request_id=task_id,
        context=context,
    )


# ── Structured logging in the worker and beat (issue #1246) ─────────────
#
# ``configure_logging`` used to run only in the api's lifespan, so worker
# and beat output was Celery's plain text plus structlog's dev console
# renderer, with no ``service`` and no ``request_id`` — non-negotiable #7.

#: ``celery`` global options that take a value, so the token after them is
#: not the subcommand. Every other ``-x`` / ``--x`` / ``--x=v`` is a flag.
_CELERY_VALUE_OPTIONS = frozenset(
    {"-A", "--app", "-b", "--broker", "--result-backend", "--loader", "--config", "--workdir"}
)


def _celery_service(argv: list[str] | None = None) -> str:
    """``beat`` or ``worker``, from the ``celery -A app.celery_app <cmd>``
    command line. ``setup_logging`` fires in both before either's own init
    signal, and does not say which one it is.

    Decided by the SUBCOMMAND, not by any token equal to ``beat``: a queue
    named ``beat`` (``worker -Q beat``) is still a worker. A worker running
    an embedded scheduler (``worker -B``) is one process and logs as
    ``worker``; its scheduler lines are told apart by ``logger=celery.beat``.
    """
    tokens = (argv if argv is not None else sys.argv)[1:]
    skip = False
    for token in tokens:
        if skip:
            skip = False
            continue
        if token in _CELERY_VALUE_OPTIONS:
            skip = True
            continue
        if token.startswith("-"):
            continue
        return "beat" if token == "beat" else "worker"
    return "worker"


@setup_logging.connect
def _configure_structured_logging(
    loglevel: int | str | None = None, logfile: str | None = None, **_: object
) -> None:
    """Connecting ANY receiver to ``setup_logging`` stops Celery installing
    its own root handler and redirecting stdout into it — which is what
    would otherwise wrap every structlog JSON line in a second, plain-text
    Celery record.

    That also means Celery no longer applies ``--loglevel`` / ``--logfile``
    itself, so both are passed through: the level is the more verbose of
    ``--loglevel`` and ``LOG_LEVEL`` (so ``--loglevel=debug`` still turns
    debugging on), and ``--logfile`` receives the JSON lines.
    """
    importlib.import_module("app.log").configure_logging(
        service=_celery_service(), level=loglevel, logfile=logfile or None
    )


#: The context tokens each running task's ``request_id`` / ``task`` binding
#: replaced, keyed by task id, so postrun can restore rather than clear.
_TASK_CONTEXT_TOKENS: dict[str, Mapping[str, contextvars.Token[Any]]] = {}


@task_prerun.connect
def _bind_task_request_id(
    task_id: str | None = None, task: object | None = None, **_: object
) -> None:
    """The task id is the worker's ``request_id``: every line the task logs,
    and every audit row it writes (#1245), carries it, so a scheduled
    change can be traced from the audit log to the worker's output. The
    ``task_failure`` hook above already files diagnostics under it."""
    tokens = structlog.contextvars.bind_contextvars(
        request_id=task_id, task=getattr(task, "name", None)
    )
    if task_id is not None:
        _TASK_CONTEXT_TOKENS[task_id] = tokens


@task_postrun.connect
def _unbind_task_request_id(task_id: str | None = None, **_: object) -> None:
    """Put back what the task's binding replaced.

    Restored, not cleared: a task applied eagerly (``.apply()``, or
    ``task_always_eager``) runs inside an API request or another task, and
    clearing would leave the rest of that caller logging — and writing audit
    rows — with no ``request_id``. In a prefork child with nothing bound
    before, restoring IS clearing, so the next task still starts clean.
    """
    tokens = _TASK_CONTEXT_TOKENS.pop(task_id, None) if task_id is not None else None
    if tokens:
        structlog.contextvars.reset_contextvars(**tokens)
