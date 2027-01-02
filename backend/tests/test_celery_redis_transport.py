"""Celery's Redis transport must time out and keepalive dead peers (#1669).

kombu leaves socket_timeout / socket_connect_timeout / socket_keepalive unset,
so a Redis master lost with its node left every worker deaf until its liveness
probe killed it, and the warm shutdown blocked on the dead socket.
"""

from __future__ import annotations

import contextlib
import socket
import threading
import uuid
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
import redis
from celery.worker import state as worker_state
from kombu import Connection
from kombu.utils.imports import symbol_by_name

from app.celery_app import (
    DNS_LOOKUP_STALL_S,
    REDIS_RESULT_CONNECT_TIMEOUT_S,
    REDIS_RESULT_SOCKET_TIMEOUT_S,
    REDIS_RESULT_STORE_RETRIES,
    REDIS_SENTINEL_CONNECT_TIMEOUT_S,
    REDIS_SENTINEL_SOCKET_TIMEOUT_S,
    REDIS_SOCKET_CONNECT_TIMEOUT_S,
    REDIS_SOCKET_TIMEOUT_S,
    WORKER_TERMINATION_GRACE_S,
    SpatiumConsumer,
    _keep_running_messages_unacked,
    build_redis_transport_options,
    celery_app,
)
from app.config import settings
from app.services.upgrades.per_node import DEFAULT_DRAIN_TIMEOUT_S

# kombu 5.6.2 Transport.brpop_timeout: Channel.close() reads an outstanding
# BRPOP reply without polling, and a live server answers within this.
_KOMBU_BRPOP_TIMEOUT_S = 1


def test_socket_timeout_exceeds_brpop_block():
    assert REDIS_SOCKET_TIMEOUT_S > _KOMBU_BRPOP_TIMEOUT_S * 2
    assert REDIS_SOCKET_CONNECT_TIMEOUT_S < REDIS_SOCKET_TIMEOUT_S


def test_sentinel_options_cover_broker_and_sentinel_queries():
    o = build_redis_transport_options("sentinel://s:26379", "mymaster", "pw")
    assert o["master_name"] == "mymaster"
    assert o["socket_timeout"] == REDIS_SOCKET_TIMEOUT_S
    assert o["socket_connect_timeout"] == REDIS_SOCKET_CONNECT_TIMEOUT_S
    sk = o["sentinel_kwargs"]
    assert sk["socket_timeout"] == REDIS_SENTINEL_SOCKET_TIMEOUT_S
    assert sk["socket_connect_timeout"] == REDIS_SENTINEL_CONNECT_TIMEOUT_S
    for d in (o, sk):
        assert d["socket_keepalive"] is True
    assert sk["password"] == "pw"


def test_sentinel_without_password_still_gets_timeouts():
    o = build_redis_transport_options("sentinel://s:26379", "m", None)
    assert "password" not in o["sentinel_kwargs"]
    assert o["sentinel_kwargs"]["socket_timeout"] == REDIS_SENTINEL_SOCKET_TIMEOUT_S


def test_plain_redis_gets_timeouts_but_no_master():
    o = build_redis_transport_options("redis://r:6379/1", "m", None)
    assert o["socket_timeout"] == REDIS_SOCKET_TIMEOUT_S
    assert "master_name" not in o and "sentinel_kwargs" not in o


def test_keepalive_options_are_linux_constants_when_defined():
    o = build_redis_transport_options("redis://r:6379/1", "m", None)
    ka = o["socket_keepalive_options"]
    if hasattr(socket, "TCP_KEEPIDLE"):
        assert ka[socket.TCP_KEEPIDLE] == 10
        assert ka[socket.TCP_KEEPCNT] == 3


def test_unix_socket_broker_gets_nothing():
    assert build_redis_transport_options("unix:///x.sock", "m", None) == {}


def test_app_conf_carries_options_in_this_deployment():
    # The default test URL is redis://, so the broker carries timeouts and the
    # result backend inherits the redis_socket_* settings celery reads.
    assert celery_app.conf.broker_transport_options["socket_timeout"] == REDIS_SOCKET_TIMEOUT_S
    assert celery_app.conf.redis_socket_timeout == REDIS_RESULT_SOCKET_TIMEOUT_S
    assert celery_app.conf.redis_socket_keepalive is True


def test_redis_py_applies_the_keepalive_options_to_a_real_socket():
    # The options are only useful if redis-py accepts them in the form passed
    # and they land on the socket; ``_connect`` opens the TCP connection
    # without the RESP handshake, so a bare listener is enough.
    from redis.connection import Connection

    o = build_redis_transport_options("redis://r:6379/1", "m", None)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    conn = Connection(
        host="127.0.0.1",
        port=listener.getsockname()[1],
        socket_connect_timeout=o["socket_connect_timeout"],
        socket_keepalive=o["socket_keepalive"],
        socket_keepalive_options=o["socket_keepalive_options"],
    )
    sock = conn._connect()
    try:
        assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) == 1
        if hasattr(socket, "TCP_KEEPIDLE"):
            assert sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE) == 10
        if hasattr(socket, "TCP_USER_TIMEOUT"):
            assert sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT) == 25_000
    finally:
        sock.close()
        listener.close()


def test_sentinel_kwargs_reach_the_sentinel_clients():
    # redis-py builds one client per Sentinel from sentinel_kwargs verbatim,
    # so the timeouts must be IN sentinel_kwargs to bound a Sentinel query.
    from redis.sentinel import Sentinel

    o = build_redis_transport_options("sentinel://s:26379", "m", "pw")
    s = Sentinel([("s", 26379)], sentinel_kwargs=o["sentinel_kwargs"])
    kw = s.sentinels[0].connection_pool.connection_kwargs
    assert kw["socket_timeout"] == REDIS_SENTINEL_SOCKET_TIMEOUT_S
    assert kw["socket_connect_timeout"] == REDIS_SENTINEL_CONNECT_TIMEOUT_S
    assert kw["socket_keepalive"] is True
    assert kw["password"] == "pw"


def test_sentinel_lookups_are_not_retried_inside_redis_py():
    # redis-py's default for a pool-less client (3 retries, nested around the
    # command AND its connect) made one lookup against an unreachable Sentinel
    # take ~100 s, holding a warm shutdown past its grace period.
    from redis.sentinel import Sentinel

    o = build_redis_transport_options("sentinel://s:26379", "m", None)
    assert o["sentinel_kwargs"]["retry"].get_retries() == 0
    s = Sentinel([("s", 26379)], sentinel_kwargs=o["sentinel_kwargs"])
    assert s.sentinels[0].connection_pool.connection_kwargs["retry"].get_retries() == 0
    # the broker's own (master) connections are untouched by it
    assert "retry" not in o


def test_result_writes_retry_a_bounded_number_of_times():
    assert celery_app.conf.result_backend_always_retry is True
    assert celery_app.conf.result_backend_max_retries == REDIS_RESULT_STORE_RETRIES
    assert celery_app.conf.redis_socket_timeout == REDIS_RESULT_SOCKET_TIMEOUT_S
    assert celery_app.conf.redis_socket_connect_timeout == REDIS_RESULT_CONNECT_TIMEOUT_S


def test_worst_case_result_write_fits_a_warm_shutdown():
    # A worker that is told to stop, and gets no answer from Redis, makes ten
    # lookups of the master after its last job (measured on a cluster, #7103):
    # the result is written three times, by the pool child and twice by the
    # parent's on_failure, in 1 + REDIS_RESULT_STORE_RETRIES tries each, and
    # then the broker's channel is closed. All that inside the pod's grace.
    # A lookup asks each Sentinel in the address. One that is silent costs its
    # read. Or its name stalls in getaddrinfo (#1754), which no socket timeout
    # bounds: the worker pod's resolver options (timeout:2 attempts:2) and the
    # dot at the end of the name (no search candidates) do, and after two such
    # names the lookup gives up (core/redis_client.py).
    sentinels = 3
    backoff_s = celery_app.conf.result_backend_max_sleep_between_retries_ms / 1000

    def shutdown_s(name_stall_s: float) -> float:
        lookup = max(
            2 * name_stall_s,
            # the last one still names the master that is gone
            (sentinels - 1) * REDIS_SENTINEL_SOCKET_TIMEOUT_S + REDIS_RESULT_CONNECT_TIMEOUT_S,
        )
        write = (1 + REDIS_RESULT_STORE_RETRIES) * lookup + REDIS_RESULT_STORE_RETRIES * backoff_s
        return 3 * write + lookup

    assert DNS_LOOKUP_STALL_S == 4
    # margin for the rest of a warm shutdown (pool join, signal handling)
    assert shutdown_s(DNS_LOOKUP_STALL_S) + 5 < WORKER_TERMINATION_GRACE_S
    # Without the dot at the end of the names the resolver tries one more
    # candidate, and with glibc's default options (timeout:5 attempts:2) it
    # waits longer: neither fits. The dot and the pod's resolver options, not
    # the grace alone, are what make the number hold.
    assert shutdown_s(2 * 2 * 2) > WORKER_TERMINATION_GRACE_S
    assert shutdown_s(5 * 2) > WORKER_TERMINATION_GRACE_S
    # The upgrade orchestrator's drain waits for a terminating worker pod to
    # be gone, so the grace must leave it room.
    assert WORKER_TERMINATION_GRACE_S + 20 <= DEFAULT_DRAIN_TIMEOUT_S


@pytest.mark.parametrize("addresses", [1, 3])
def test_worker_retries_a_lost_broker_every_2s_and_never_gives_up(monkeypatch, addresses):
    """#6068: kombu does the waiting here, only the clock is patched.

    The waits used to be worked out in this test, so kombu 5.7.0 capping every
    wait at ``interval_max`` (1 s instead of 2 s) went unnoticed. With one
    address for each Sentinel (#7103) it tries all of them between two waits."""
    from celery.utils.imports import symbol_by_name
    from kombu import Connection
    from kombu.utils import functional

    assert symbol_by_name(celery_app.conf.worker_consumer) is SpatiumConsumer

    class Enough(BaseException):
        pass

    clock = [0.0]
    attempts: list[float] = []

    def refuse():
        attempts.append(clock[0])
        if len(attempts) > 200:  # well past celery's default of 100
            raise Enough
        raise ConnectionRefusedError("broker is away")

    def sleep(seconds: float) -> None:
        clock[0] += seconds

    monkeypatch.setattr(functional, "sleep", sleep)
    consumer = object.__new__(SpatiumConsumer)
    consumer.app = celery_app
    consumer.first_connection_attempt = False
    consumer.broker_connection_retry_attempt = 0
    conn = Connection(";".join(["redis://broker.invalid:6379/0"] * addresses))
    monkeypatch.setattr(conn, "_connection_factory", refuse)

    with pytest.raises(Enough):
        consumer.ensure_connected(conn)

    rounds = attempts[::addresses]
    assert attempts == [at for at in rounds for _ in range(addresses)][: len(attempts)]
    waits = [later - earlier for earlier, later in zip(rounds, rounds[1:], strict=False)]
    assert waits[:4] == [1, 2, 2, 2]
    assert set(waits[1:]) == {2}


class _Proxy:
    """A TCP forwarder to the test Redis that can take the broker away."""

    def __init__(self, host: str, port: int):
        self.target = (host, port)
        self.socks: list[socket.socket] = []
        self.port = 0
        self.up()

    def up(self) -> None:
        self.listener = socket.create_server(("127.0.0.1", self.port))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, args=(self.listener,), daemon=True).start()

    def down(self) -> None:
        for s in [self.listener, *self.socks]:
            # shutdown first: close alone does not stop a blocked accept/recv.
            with contextlib.suppress(OSError):
                s.shutdown(socket.SHUT_RDWR)
            s.close()
        self.socks.clear()

    def _accept(self, listener: socket.socket) -> None:
        with contextlib.suppress(OSError):
            while True:
                client, _ = listener.accept()
                server = socket.create_connection(self.target)
                self.socks += [client, server]
                for src, dst in ((client, server), (server, client)):
                    threading.Thread(target=self._pipe, args=(src, dst), daemon=True).start()

    @staticmethod
    def _pipe(src: socket.socket, dst: socket.socket) -> None:
        with contextlib.suppress(OSError):
            while data := src.recv(65536):
                dst.sendall(data)


@pytest.mark.parametrize("settle", ["ack", "drop", "requeue"])
def test_task_that_outlives_a_broker_outage_is_settled_afterwards(settle):
    """#6068: a delivery from the lost connection is acknowledged (or rejected)
    when its task ends. kombu raised AttributeError there, out of the worker's
    event loop, and left the message to run again."""
    import structlog
    from kombu import Connection, Queue
    from redis import Redis

    url = urlsplit(settings.celery_broker_url)
    if url.scheme != "redis":
        pytest.skip("needs a plain Redis broker")
    name = f"test-6068-{uuid.uuid4().hex}"
    queue = Queue(name, routing_key=name)
    store = Redis.from_url(settings.celery_broker_url)
    proxy = _Proxy(url.hostname, url.port or 6379)
    broker = f"redis://127.0.0.1:{proxy.port}{url.path}"
    connection = Connection(broker)
    delivered: list = []
    try:
        consumer_of_queue = connection.Consumer(queue, callbacks=[lambda b, m: delivered.append(m)])
        consumer_of_queue.consume()
        with connection.Producer() as producer:
            producer.publish({"n": 1}, routing_key=name, declare=[queue])
        while not delivered:
            connection.drain_events(timeout=5)
        message = delivered[0]
        assert store.hexists("unacked", message.delivery_tag)

        consumer = object.__new__(SpatiumConsumer)
        consumer.app = SimpleNamespace(
            conf=SimpleNamespace(
                worker_enable_prefetch_count_reduction=False,
                worker_cancel_long_running_tasks_on_connection_loss=False,
            ),
            connection_for_write=lambda: Connection(broker),
        )
        consumer.connection = connection

        # In a worker, ``collect()`` leaves the delivery's channel open with
        # ``transport.client`` already dropped (the #4159 traceback); that
        # takes a second channel's failing socket to happen by itself.
        def collect(socket_timeout=None):
            connection.transport.client = None

        connection.collect = collect
        proxy.down()
        consumer.on_connection_error_after_connected(ConnectionError("refused"))
        proxy.up()
        assert store.hexists("unacked", message.delivery_tag)  # the task still runs

        logger = structlog.get_logger()
        if settle == "ack":
            message.ack_log_error(logger, (ConnectionError,))
        else:
            message.reject_log_error(logger, (ConnectionError,), requeue=settle == "requeue")

        assert not store.hexists("unacked", message.delivery_tag)
        assert store.zscore("unacked_index", message.delivery_tag) is None
        assert store.llen(name) == (1 if settle == "requeue" else 0)
    finally:
        proxy.down()
        store.delete(name, f"_kombu.binding.{name}")
        store.close()


class _CuttingProxy(_Proxy):
    """Drops the connection on which a client declares a queue, once. Redis does
    not get to see that command."""

    cuts = 1

    def _pipe(self, src: socket.socket, dst: socket.socket) -> None:
        with contextlib.suppress(OSError):
            while data := src.recv(65536):
                if self.cuts and b"SADD" in data:
                    self.cuts -= 1
                    src.shutdown(socket.SHUT_RDWR)
                    return
                dst.sendall(data)


def _by_a_request(connection: Connection, queue: str) -> None:
    celery_app.send_task("test.nothing", queue=queue, ignore_result=True, connection=connection)


def _by_beat(connection: Connection, queue: str) -> None:
    from celery.beat import ScheduleEntry, Scheduler

    scheduler = Scheduler(app=celery_app, lazy=True)
    scheduler.connection = connection
    options = {"queue": queue}
    entry = ScheduleEntry("x", "test.nothing", schedule=60, options=options, app=celery_app)
    scheduler.apply_async(entry, producer=scheduler.producer, advance=False)


def _by_a_task_that_retries(connection: Connection, queue: str) -> None:
    from celery.exceptions import Retry

    import app.tasks.event_outbox  # noqa: F401 — registers the task

    task = celery_app.tasks["app.tasks.event_outbox.process_event_outbox"]
    task.push_request(id=uuid.uuid4().hex, args=(), kwargs={}, called_directly=False)
    try:
        with pytest.raises(Retry):
            task.retry(countdown=0, queue=queue, connection=connection)
    finally:
        task.pop_request()


@pytest.mark.parametrize("send", [_by_a_request, _by_beat, _by_a_task_that_retries])
def test_a_job_is_sent_once_when_redis_drops_the_connection_that_declares_its_queue_7146(send):
    """kombu connected again for the declaration alone and published on the
    channel that this had closed: the job was not sent."""
    url = urlsplit(settings.celery_broker_url)
    if url.scheme != "redis":
        pytest.skip("needs a plain Redis broker")
    queue = f"test-7146-{uuid.uuid4().hex}"
    store = redis.Redis.from_url(settings.celery_broker_url)
    proxy = _CuttingProxy(url.hostname, url.port or 6379)
    try:
        with celery_app.connection_for_write(f"redis://127.0.0.1:{proxy.port}{url.path}") as c:
            send(c, queue)
        assert proxy.cuts == 0
        assert store.llen(queue) == 1
    finally:
        proxy.down()
        store.delete(queue, f"_kombu.binding.{queue}", f"_kombu.binding_permanent.{queue}")
        store.close()


def _raise_from(filename: str) -> AttributeError:
    code = compile("def f():\n    None.client\n", filename, "exec")
    ns: dict = {}
    exec(code, ns)
    try:
        ns["f"]()
    except AttributeError as exc:
        return exc
    raise AssertionError("unreachable")


def test_broker_failure_classification():
    from kombu.exceptions import EncodeError, OperationalError
    from redis.exceptions import ConnectionError as RedisConnectionError
    from redis.exceptions import TimeoutError as RedisTimeoutError

    from app.celery_app import _is_broker_failure

    assert _is_broker_failure(OperationalError("No master found"))
    assert _is_broker_failure(RedisConnectionError("x"))
    assert _is_broker_failure(RedisTimeoutError("x"))
    # kombu's closed-channel publish bug, seen on the ddi-pg walk
    assert _is_broker_failure(_raise_from("/x/site-packages/kombu/transport/redis.py"))
    # anything else must keep celery's drop, or a bad message loops forever
    assert not _is_broker_failure(_raise_from("/app/app/tasks/foo.py"))
    assert not _is_broker_failure(EncodeError("unserialisable"))
    assert not _is_broker_failure(None)


def test_every_task_uses_the_requeueing_base():
    from app.celery_app import SpatiumTask

    celery_app.loader.import_default_modules()
    names = [n for n in celery_app.tasks if n.startswith("app.")]
    assert names
    assert all(isinstance(celery_app.tasks[n], SpatiumTask) for n in names)


def test_retry_rejected_by_the_broker_is_requeued(monkeypatch):
    import pytest
    from celery import Task
    from celery.exceptions import Reject
    from kombu.exceptions import EncodeError, OperationalError

    import app.tasks.event_outbox  # noqa: F401 — registers the task; don't rely on test order
    from app.celery_app import SpatiumTask

    task = celery_app.tasks["app.tasks.event_outbox.process_event_outbox"]

    def broker_down(self, *a, **kw):
        raise Reject(OperationalError("No master found"), requeue=False)

    monkeypatch.setattr(Task, "retry", broker_down)
    with pytest.raises(Reject) as info:
        SpatiumTask.retry(task)
    assert info.value.requeue is True

    def bad_payload(self, *a, **kw):
        raise Reject(EncodeError("nope"), requeue=False)

    monkeypatch.setattr(Task, "retry", bad_payload)
    with pytest.raises(Reject) as info:
        SpatiumTask.retry(task)
    assert info.value.requeue is False


# ── A lost broker connection under running tasks (#6150) ────────────────
#
# Real kombu channels against a port nothing listens on: only the ping that
# opens a channel is faked.

_DEAD_BROKERS = {
    "redis": ("redis://127.0.0.1:1/0", {}),
    "sentinel": ("sentinel://127.0.0.1:1/0", {"master_name": "mymaster"}),
}


@pytest.fixture(params=sorted(_DEAD_BROKERS))
def broker(request, monkeypatch):
    monkeypatch.setattr(redis.Redis, "ping", lambda self, **kw: True)
    url, options = _DEAD_BROKERS[request.param]
    conn = Connection(url, transport_options={**options, "socket_connect_timeout": 0.5})
    yield conn
    conn.release()


class _FakeRequest:
    def __init__(self, channel, tag):
        self.message = SimpleNamespace(channel=channel, delivery_tag=tag)
        channel.qos._delivered[tag] = self.message


def test_reconnect_does_not_restore_the_message_of_a_running_task(broker, monkeypatch):
    """Restoring it starts the same task beside itself: the running task is not
    cancelled. A message no child has accepted is still restored."""
    channel = broker.default_channel
    restored: list[str] = []
    monkeypatch.setattr(channel.qos, "restore_by_tag", lambda tag, **kw: restored.append(tag))
    running = _FakeRequest(channel, "running")
    waiting = _FakeRequest(channel, "waiting")
    monkeypatch.setattr(worker_state, "active_requests", {running})
    monkeypatch.setattr(worker_state, "reserved_requests", {running, waiting})

    consumer = object.__new__(SpatiumConsumer)
    consumer.app = SimpleNamespace(
        conf=SimpleNamespace(
            worker_enable_prefetch_count_reduction=False,
            worker_cancel_long_running_tasks_on_connection_loss=False,
        )
    )
    consumer.connection = broker
    consumer.on_connection_error_after_connected(redis.ConnectionError("refused"))

    assert restored == ["waiting"]
    assert consumer.connection is None


def test_kombu_and_celery_still_have_the_names_this_uses(broker):
    """Every lookup is a ``getattr``, so a rename would be silent: this says so."""
    from celery.worker.request import Request
    from kombu.message import Message

    assert isinstance(broker.default_channel.qos._delivered, dict)
    message = Message(body=([], {}, {}), delivery_tag="t", headers={"id": "i", "task": "x"})
    task = SimpleNamespace(
        name="x", backend=None, acks_late=True, ignore_result=True, time_limit=None,
        soft_time_limit=None, rate_limit=None,
    )  # fmt: skip
    assert Request(message, app=celery_app, decoded=True, task=task).message is message


def test_reconnect_survives_a_request_without_the_expected_attributes(monkeypatch):
    class Bare:
        pass

    bare = Bare()
    monkeypatch.setattr(worker_state, "active_requests", {bare})
    _keep_running_messages_unacked()


def test_running_tasks_are_not_cancelled_on_connection_loss():
    assert celery_app.conf.worker_cancel_long_running_tasks_on_connection_loss is False


def test_stats_broker_info_is_json_native_on_sentinel_4330():
    """``inspect stats`` replies carry the consumer connection's info(); a Sentinel
    broker's ``sentinel_kwargs`` holds a redis ``Retry`` kombu cannot encode, and
    the password, so the stats report must omit it (#4330)."""
    from kombu import Connection
    from kombu.utils.json import dumps
    from redis.retry import Retry

    opts = build_redis_transport_options("sentinel://s:26379", "mymaster", "secret-pw")
    conn = Connection("sentinel://s:26379", transport_options=opts)
    # The connection itself keeps the retry-free Sentinel client config.
    assert isinstance(conn.info()["transport_options"]["sentinel_kwargs"]["retry"], Retry)

    # The step the worker's consumer blueprint really runs for the stats reply.
    step_cls = symbol_by_name(SpatiumConsumer.Blueprint.default_steps[0])
    step = step_cls.__new__(step_cls)
    broker = step.info(SimpleNamespace(connection=conn))["broker"]
    payload = dumps(broker)  # raised EncodeError before the fix
    assert "secret-pw" not in payload
    assert "sentinel_kwargs" not in broker["transport_options"]
    assert broker["transport_options"]["master_name"] == "mymaster"
    assert conn.info()["transport_options"]["sentinel_kwargs"]["retry"]  # untouched


def test_consumer_blueprint_uses_spatium_connection_step_4330():
    from celery.worker.consumer import Consumer

    steps = SpatiumConsumer.Blueprint.default_steps
    assert "app.celery_app:SpatiumConnectionStep" in steps
    assert "celery.worker.consumer.connection:Connection" not in steps
    assert len(steps) == len(Consumer.Blueprint.default_steps)


def test_consumer_blueprint_holds_one_connection_step_4436():
    """The subclass replaces the stock Connection step; it does not join it."""
    from celery.worker.consumer.connection import Connection as StockConnection

    blueprint = SpatiumConsumer.Blueprint()
    steps = blueprint._finalize_steps(blueprint.claim_steps())
    # ``_finalize_steps`` yields step classes, in start order.
    connection_steps = [s for s in steps if issubclass(s, StockConnection)]
    assert [s.__name__ for s in connection_steps] == ["SpatiumConnectionStep"], steps


class _Sentinel:
    """A Sentinel that names one master, or one that takes the connection and
    never says a word, as redis-py sees it when its node hangs."""

    def __init__(self, *, silent: bool = False):
        self.silent, self.asked = silent, 0
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.held: list[socket.socket] = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        with contextlib.suppress(OSError):
            while True:
                client, _ = self.listener.accept()
                self.asked += 1
                self.held.append(client)
                if not self.silent:
                    threading.Thread(target=self._answer, args=(client,), daemon=True).start()

    @staticmethod
    def _answer(client: socket.socket) -> None:
        url = urlsplit(settings.celery_broker_url)
        state = ["name", "mymaster", "ip", url.hostname or "localhost", "port", url.port or 6379]
        state += ["flags", "master", "num-other-sentinels", 2]
        said = "".join(f"${len(str(word))}\r\n{word}\r\n" for word in state)
        masters = f"*1\r\n*{len(state)}\r\n{said}".encode()
        with contextlib.suppress(OSError, ValueError), client.makefile("rb") as lines:
            while head := lines.readline():
                words = [lines.readline() and lines.readline() for _ in range(int(head[1:]))]
                client.sendall(masters if b"MASTERS" in words[-1].upper() else b"+OK\r\n")

    def close(self) -> None:
        for s in [self.listener, *self.held]:
            s.close()


@pytest.fixture
def sentinels(monkeypatch):
    """``start(silent)``: the Sentinels of three nodes, the ones in ``silent``
    without an answer; gives them and the address the chart has for them."""
    from app.core import redis_client

    if urlsplit(settings.celery_broker_url).scheme != "redis":
        pytest.skip("needs a plain Redis broker to be the master")
    monkeypatch.setattr(redis_client, "_answered_last", None)
    running: list[_Sentinel] = []

    def start(silent: set[int], nodes: int = 3) -> tuple[list[_Sentinel], str]:
        running.extend(_Sentinel(silent=i in silent) for i in range(nodes))
        database = urlsplit(settings.celery_broker_url).path
        return running, ";".join(f"sentinel://127.0.0.1:{s.port}{database}" for s in running)

    yield start
    for sentinel in running:
        sentinel.close()


def _send(url: str, queue: str) -> None:
    """One job, sent as the app sends it, on a connection of its own."""
    options = build_redis_transport_options(url, "mymaster", None)
    options["sentinel_kwargs"]["socket_timeout"] = 0.3
    with celery_app.connection_for_write(url, transport_options=options) as connection:
        celery_app.send_task("test.nothing", queue=queue, ignore_result=True, connection=connection)


@pytest.mark.parametrize(
    "silent, nodes",
    [({0}, 3), ({2}, 3), ({0, 1}, 3), ({0, 1}, 5), ({0, 1, 2, 3}, 5)],
    ids=["first", "last", "two", "two of five", "four of five"],
)
def test_a_job_is_sent_while_a_sentinel_does_not_answer_7103(sentinels, silent, nodes):
    """With each Sentinel in the address one that answers is enough. The Service
    in front of them is one address, and a job that got the wrong one was lost."""
    asked, url = sentinels(silent, nodes)
    queue = f"test-7103-{uuid.uuid4().hex}"
    store = redis.Redis.from_url(settings.celery_broker_url)
    try:
        for sent in range(1, 4):
            _send(url, queue)
            assert store.llen(queue) == sent
        # kombu makes two Sentinel clients for a connection. Only the first of
        # them all waits for the silent ones, and only for those at the top.
        at_the_top = next(i for i, sentinel in enumerate(asked) if not sentinel.silent)
        assert sum(s.asked for s in asked if s.silent) == at_the_top
    finally:
        store.delete(queue, f"_kombu.binding.{queue}")


def test_the_result_backend_asks_the_next_sentinel_7103(sentinels, monkeypatch):
    from celery.backends.redis import SentinelBackend

    asked, url = sentinels({0})
    options = build_redis_transport_options(url, "mymaster", None)
    options["sentinel_kwargs"]["socket_timeout"] = 0.3
    keep = {k: options[k] for k in ("master_name", "sentinel_kwargs")}
    monkeypatch.setitem(celery_app.conf, "result_backend_transport_options", keep)
    backend = SentinelBackend(app=celery_app, url=url)
    key = f"test-7103-{uuid.uuid4().hex}"
    try:
        backend.set(key, "kept")
        assert backend.get(key) == b"kept"
        assert asked[0].asked == 1
    finally:
        backend.client.delete(key)


def test_no_text_about_the_broker_has_the_password_7103(monkeypatch):
    """The password stands in the address once for each Sentinel, and a mask for
    the first alone would let the others through."""
    from celery import Celery

    hosts = [f"redis-{i}.redis-headless.spatium.svc.cluster.local.:26379" for i in range(3)]
    broker, backend = (
        ";".join(f"sentinel://:s3cret-pw@{host}/{database}" for host in hosts)
        for database in (1, 2)
    )
    # Celery reads the two variables itself, and they win.
    monkeypatch.setenv("CELERY_BROKER_URL", broker)
    monkeypatch.setenv("CELERY_RESULT_BACKEND", backend)
    app = Celery("test-7103")
    app.conf.broker_transport_options = build_redis_transport_options(
        broker, "mymaster", "s3cret-pw"
    )
    app.conf.result_backend_transport_options = {"master_name": "mymaster"}
    connection = app.connection_for_write()
    step_cls = symbol_by_name(SpatiumConsumer.Blueprint.default_steps[0])
    said = {
        "the worker's and beat's first lines": f"{connection.as_uri()} {app.backend.as_uri()}",
        "repr": repr(connection),
        "celery report": app.bugreport(),
        "celery inspect conf": repr(app.conf.table(with_defaults=False)),
        "celery inspect stats": repr(
            step_cls.info(step_cls.__new__(step_cls), SimpleNamespace(connection=connection))
        ),
    }
    connection.maybe_switch_next()  # as after a failure
    said["the log after a failure"] = connection.as_uri()
    assert "redis-1" in said["the log after a failure"]
    for what, text in said.items():
        assert "sentinel" in text, what
        assert "s3cret-pw" not in text, what
