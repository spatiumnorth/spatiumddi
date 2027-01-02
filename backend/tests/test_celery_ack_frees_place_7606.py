"""A job whose acknowledgement Redis did not take still gives its place back (#7606)."""

from __future__ import annotations

import contextlib
from types import SimpleNamespace
from typing import Any

import pytest
from kombu.transport.redis import QoS
from redis.exceptions import TimeoutError as RedisTimeout

from app import celery_app as module


class _Redis:
    """Holds the unacked messages and the queue; silent while ``down``."""

    def __init__(self) -> None:
        self.down = False
        self.unacked: set[str] = set()
        self.queue: list[str] = []

    def pipeline(self) -> Any:
        todo: list[str] = []

        class Pipe:
            def zrem(self, _key: str, tag: str) -> Any:
                return self

            def hdel(self, _key: str, tag: str) -> Any:
                todo.append(tag)
                return self

            def execute(_self) -> None:  # noqa: N805
                if self.down:
                    raise RedisTimeout("Timeout reading from socket")
                self.unacked.difference_update(todo)

        return Pipe()


class _QoS(QoS):
    def restore_by_tag(self, tag: str, client: Any = None, leftmost: bool = False) -> None:
        redis = self.channel.redis
        if redis.down:
            raise RedisTimeout("Timeout reading from socket")
        if tag in redis.unacked:
            redis.unacked.discard(tag)
            redis.queue.append(tag)


@pytest.fixture(autouse=True)
def _nothing_waits() -> Any:
    module._ACKS_TO_SEND_AGAIN.clear()
    yield
    module._ACKS_TO_SEND_AGAIN.clear()


@pytest.fixture
def qos() -> Any:
    return _channel_qos(_Redis())


def _channel_qos(redis: _Redis) -> Any:
    channel = SimpleNamespace(
        redis=redis,
        conn_or_acquire=lambda client=None: contextlib.nullcontext(redis),
        unacked_key="unacked",
        unacked_index_key="unacked_index",
        do_restore=False,
    )
    return _QoS(channel, prefetch_count=2)


def _take(qos: Any, *tags: str) -> None:
    for tag in tags:
        if qos._dirty:
            qos._flush()
        qos._quick_append(tag, object())
        qos.channel.redis.unacked.add(tag)


def _silent(qos: Any, call: Any, *args: Any, **kwargs: Any) -> None:
    qos.channel.redis.down = True
    with pytest.raises(RedisTimeout):
        call(*args, **kwargs)
    qos.channel.redis.down = False


@pytest.mark.parametrize("how", ["ack", "reject"])
def test_the_place_is_free_and_the_ack_is_sent_later(qos: Any, how: str) -> None:
    _take(qos, "a", "b")
    assert not qos.can_consume()
    _silent(qos, getattr(qos, how), "a")
    _silent(qos, getattr(qos, how), "b")
    assert qos.can_consume()
    # Nothing was taken out of Redis yet; the next ack that succeeds does it, or
    # both finished jobs would run again after the visibility timeout.
    redis = qos.channel.redis
    assert redis.unacked == {"a", "b"}
    _take(qos, "c")
    qos.ack("c")
    assert redis.unacked == set()
    assert redis.queue == []


def test_a_place_is_freed_once(qos: Any) -> None:
    _take(qos, "a", "b")
    _silent(qos, qos.ack, "a")
    _take(qos, "c")
    assert not qos.can_consume()  # b and c
    qos.ack("b")
    assert qos.can_consume()
    _take(qos, "d")
    assert not qos.can_consume()  # c and d


def test_a_refused_requeue_frees_the_place_and_keeps_the_message(qos: Any) -> None:
    _take(qos, "a", "b")
    _silent(qos, qos.reject, "a", requeue=True)
    assert qos.can_consume()
    # Closing the connection restores what is in there.
    assert "a" in qos._delivered
    _take(qos, "c")
    assert not qos.can_consume()  # b and c
    qos.ack("b")
    redis = qos.channel.redis
    assert (redis.queue, redis.unacked) == (["a"], {"c"})
    _take(qos, "d")
    assert not qos.can_consume()  # c and d
    assert list(qos._delivered) == ["c", "d"]


def test_a_late_ack_that_fails_again_waits_on(qos: Any) -> None:
    _take(qos, "a", "b")
    _silent(qos, qos.ack, "a")
    real = qos._remove_from_indices

    def only_b(tag: str) -> Any:
        qos.channel.redis.down = tag != "b"
        return real(tag)

    qos._remove_from_indices = only_b
    qos.ack("b")  # its own has succeeded, so it does not raise
    qos._remove_from_indices = real
    qos.channel.redis.down = False
    assert qos.channel.redis.unacked == {"a"}
    _take(qos, "c")
    qos.ack("c")
    assert qos.channel.redis.unacked == set()


def test_the_late_ack_is_sent_on_a_new_connection(qos: Any) -> None:
    # The read after the silence finds the connection lost: a new channel comes,
    # and the old one never acknowledges again.
    redis = qos.channel.redis
    _take(qos, "a")
    _silent(qos, qos.ack, "a")
    new = _channel_qos(redis)
    _take(new, "b")
    new.ack("b")
    assert redis.unacked == set()


def test_an_ack_over_the_replacing_connection_that_fails_is_sent_later(qos: Any) -> None:
    # ``_settle`` acknowledges for the channels of a lost connection.
    def no_broker() -> Any:
        raise RedisTimeout("Timeout connecting to server")

    redis = qos.channel.redis
    _take(qos, "a")
    consumer = SimpleNamespace(app=SimpleNamespace(connection_for_write=no_broker))
    module.SpatiumConsumer._settle(consumer, "a")  # type: ignore[arg-type]
    new = _channel_qos(redis)
    _take(new, "b")
    new.ack("b")
    assert redis.unacked == set()
