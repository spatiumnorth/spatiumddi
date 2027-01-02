"""#6038: a full send buffer must not lose the rest of a ping sweep."""

from __future__ import annotations

import errno
import socket as real_socket

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.ipam import IPAddress
from app.services.ipam import discovery
from app.services.ipam.discovery import SweepResult, build_reconciliation_report
from tests.test_ipam_discovery import _make_subnet

CIDR = "192.0.2.0/24"


class _Socket:
    """An ICMP socket whose ``sendto`` fails the way ``fail`` says.

    The descriptor is one end of a socketpair, so the event loop can watch it:
    it always reads as writable and never as readable."""

    def __init__(self, fail) -> None:  # noqa: ANN001
        self._pair = real_socket.socketpair()
        self._fail = fail
        self.attempts = 0
        self.sent: list[str] = []
        self.options: dict[int, object] = {}

    def sendto(self, _packet: bytes, address: tuple[str, int]) -> None:
        self.attempts += 1
        number = self._fail(self, address[0])
        if number:
            raise OSError(number, "refused")
        self.sent.append(address[0])

    def fileno(self) -> int:
        return self._pair[0].fileno()

    def setblocking(self, _flag: bool) -> None:
        pass

    def setsockopt(self, _level: int, option: int, value: object) -> None:
        self.options[option] = value

    def close(self) -> None:
        for end in self._pair:
            end.close()


async def _sweep(
    monkeypatch: pytest.MonkeyPatch, fail
) -> tuple[_Socket, SweepResult]:  # noqa: ANN001
    fake = _Socket(fail)

    class _Module:
        def __getattr__(self, name: str) -> object:
            return getattr(real_socket, name)

        def socket(self, *_args: object) -> _Socket:
            return fake

    monkeypatch.setattr(discovery, "socket", _Module())
    monkeypatch.setattr(discovery, "_ICMP_TIMEOUT_S", 0.0)
    monkeypatch.setattr(discovery, "read_arp_table", dict)
    result = await discovery.sweep_subnet(CIDR)
    assert result is not None
    return fake, result


@pytest.mark.asyncio
@pytest.mark.parametrize("number", [errno.EAGAIN, errno.ENOBUFS])
async def test_a_refused_send_is_repeated_for_the_same_host(
    monkeypatch: pytest.MonkeyPatch, number: int
) -> None:
    refused: set[str] = set()

    def fail(_sock: _Socket, host: str) -> int:
        # From .100 on, every host is refused once before it is taken.
        if int(host.rsplit(".", 1)[1]) >= 100 and host not in refused:
            refused.add(host)
            return number
        return 0

    fake, result = await _sweep(monkeypatch, fail)
    assert fake.sent == [f"192.0.2.{i}" for i in range(1, 255)]
    assert result.not_probed == set()


@pytest.mark.asyncio
async def test_the_send_buffer_asked_for_stays_small(monkeypatch: pytest.MonkeyPatch) -> None:
    """A newer kernel would grant a large one, and the burst it allows fills
    the node's neighbour table (#6123)."""
    fake, _result = await _sweep(monkeypatch, lambda _sock, _host: 0)
    assert fake.options[real_socket.SO_SNDBUF] == 212992


@pytest.mark.asyncio
async def test_the_wait_is_bounded_and_the_hosts_left_are_named(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(discovery, "_SEND_BUDGET_BASE_S", 0.2)
    monkeypatch.setattr(discovery, "_SEND_BUDGET_PER_HOST_S", 0.0)

    fake, result = await _sweep(
        monkeypatch, lambda sock, _host: errno.EAGAIN if len(sock.sent) >= 200 else 0
    )
    assert len(fake.sent) == 200
    assert result.not_probed == {f"192.0.2.{i}" for i in range(201, 255)}


@pytest.mark.asyncio
async def test_an_unreachable_host_is_skipped_once_and_counted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake, result = await _sweep(
        monkeypatch, lambda _sock, host: errno.EHOSTUNREACH if host == "192.0.2.7" else 0
    )
    assert fake.attempts == 254
    assert result.not_probed == {"192.0.2.7"}


@pytest.mark.asyncio
async def test_a_host_that_was_not_pinged_is_not_reported_as_unseen(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.tasks import ipam_discovery as task

    subnet = await _make_subnet(db_session)
    db_session.add_all(
        IPAddress(subnet_id=subnet.id, address=a, status="allocated")
        for a in ("192.0.2.10", "192.0.2.250", "192.0.2.251")
    )
    await db_session.commit()
    left = {"192.0.2.250", "192.0.2.251", "192.0.2.253"}

    async def sweep(_network: str, **_kwargs: object) -> SweepResult:
        return SweepResult(not_probed=left, icmp_used=True)

    monkeypatch.setattr(task, "sweep_subnet", sweep)
    assert (await task._run_subnet_discovery_async(str(subnet.id)))["status"] == "ok"
    report = await build_reconciliation_report(db_session, subnet)
    assert [e["address"] for e in report["in_ipam_not_seen"]] == ["192.0.2.10"]
    assert report["not_probed"] == 3

    # "Discover now" writes its own ``discover`` row before the sweep has run.
    # It says nothing about what was reached, so it must not hide the last one.
    db_session.add(
        AuditLog(
            user_display_name="operator",
            action="discover",
            resource_type="subnet",
            resource_id=str(subnet.id),
            resource_display=str(subnet.network),
            result="success",
        )
    )
    await db_session.commit()
    report = await build_reconciliation_report(db_session, subnet)
    assert report["not_probed"] == 3

    # The next sweep reaches everything, so they are reported again.
    left = set()
    assert (await task._run_subnet_discovery_async(str(subnet.id)))["status"] == "ok"
    report = await build_reconciliation_report(db_session, subnet)
    assert len(report["in_ipam_not_seen"]) == 3
    assert report["not_probed"] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("number", "not_sent"), [(errno.ENETUNREACH, True), (errno.EHOSTUNREACH, False)]
)
async def test_the_tcp_fallback_tells_no_route_from_no_answer(
    monkeypatch: pytest.MonkeyPatch, number: int, not_sent: bool
) -> None:
    async def connect(_host: str, _port: int) -> None:
        raise OSError(number, "refused")

    async def no_icmp(*_args: object) -> None:
        return None

    monkeypatch.setattr(discovery.asyncio, "open_connection", connect)
    monkeypatch.setattr(discovery, "_icmp_sweep", no_icmp)
    monkeypatch.setattr(discovery, "read_arp_table", dict)
    result = await discovery.sweep_subnet(CIDR)

    assert result is not None
    assert result.alive == set()
    assert len(result.not_probed) == (254 if not_sent else 0)
