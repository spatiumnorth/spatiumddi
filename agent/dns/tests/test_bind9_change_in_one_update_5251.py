"""A zone's change reaches named in one UPDATE, so it is served at its target (#5251).

named numbers every UPDATE that carries no later SOA itself (``serial-update-
method increment``), and the agent sends the change's ``target_serial`` only
while it is later than the served one (#2835). A change that reached named in
two messages was therefore served one serial past the control plane's: the
batch bounds (200 ops, 40,000 bytes) cut a change of more than 200 ops, and a
lease's forward and reverse ops, interleaved in the page, were one message per
op. These run the sync loop against a stand-in for named that numbers updates
the way BIND does, and assert the serial it ends up serving.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import dns.query
import dns.rdata
import dns.rdatatype
import pytest

from spatium_dns_agent.drivers import bind9 as bind9_mod
from spatium_dns_agent.drivers.bind9 import Bind9Driver

from .test_ops_drain_5025 import STRUCTURAL, _bundle, _loop, _Reply, _rrset_op


class _Named:
    """Serves one serial per zone and numbers UPDATEs as BIND 9 does: a SOA
    whose serial is later than the served one is taken as it is; otherwise
    the serial goes up by one."""

    def __init__(self, serials: dict[str, int]) -> None:
        self.serials = dict(serials)
        self.messages: list[Any] = []

    def served_soa(self, zone: str) -> tuple[Any, int, int | None, bool]:
        serial = self.serials.get(zone.rstrip(".").lower())
        if serial is None:
            return None, 3600, None, False
        soa = dns.rdata.from_text("IN", "SOA", f"ns1.{zone} h.{zone} {serial} 3600 600 86400 300")
        return soa, 300, serial, False

    def tcp(self, q: Any, where: str, timeout: float | None = None, **kw: Any) -> Any:
        self.messages.append(q)
        key = q.origin.to_text().rstrip(".").lower()
        sent = [r[0].serial for r in q.update if r.rdtype == dns.rdatatype.SOA]
        current = self.serials[key]
        if sent and bind9_mod._serial_later(sent[0], current):
            self.serials[key] = sent[0]
        else:
            self.serials[key] = current + 1

        class _Ok:
            def rcode(self) -> int:
                return 0

        return _Ok()


@pytest.fixture
def named(monkeypatch: pytest.MonkeyPatch) -> _Named:
    fake = _Named({"a.test": 2026120301, "2.0.192.in-addr.arpa": 2026120301})
    monkeypatch.setattr(dns.query, "tcp", fake.tcp)
    return fake


def _drain(tmp_path: Path, named: _Named, ops: list[dict[str, Any]]) -> None:
    loop, _d, cp = _loop(tmp_path)
    drv = Bind9Driver(state_dir=tmp_path)
    drv._served_soa = named.served_soa  # type: ignore[method-assign]
    loop.driver = drv
    loop._current_structural_etag = STRUCTURAL  # the config is already live
    cp.replies = [_Reply(200, _bundle("e1", ops))]
    loop._poll_once()
    assert {a["result"] for a in loop.heartbeat.pending_acks} == {"ok"}
    assert sorted(a["op_id"] for a in loop.heartbeat.pending_acks) == sorted(
        o["op_id"] for o in ops
    )


def test_a_change_of_more_than_200_ops_is_served_at_its_target(
    tmp_path: Path, named: _Named
) -> None:
    ops = [
        _rrset_op(str(i), "a.test.", f"h{i}", "192.0.2.1", target=2026120302) for i in range(201)
    ]
    _drain(tmp_path, named, ops)
    assert len(named.messages) == 1
    assert named.serials["a.test"] == 2026120302


def test_interleaved_forward_and_reverse_ops_are_each_served_at_their_target(
    tmp_path: Path, named: _Named
) -> None:
    """A DHCP lease chunk: A then PTR per lease, one serial per zone."""
    ops: list[dict[str, Any]] = []
    for i in range(1, 31):
        ops.append(_rrset_op(f"f{i}", "a.test.", f"h{i}", f"192.0.2.{i}", target=2026120302))
        ptr = _rrset_op(
            f"r{i}", "2.0.192.in-addr.arpa.", str(i), f"h{i}.a.test.", target=2026120302
        )
        ptr["record"]["type"] = "PTR"
        ops.append(ptr)
    _drain(tmp_path, named, ops)
    assert len(named.messages) == 2
    assert named.serials == {"a.test": 2026120302, "2.0.192.in-addr.arpa": 2026120302}


def test_a_message_closes_between_changes_not_inside_one(tmp_path: Path) -> None:
    drv = Bind9Driver(state_dir=tmp_path)
    ops = [_rrset_op(f"a{i}", "a.test.", f"a{i}", "192.0.2.1", target=5) for i in range(150)]
    ops += [_rrset_op(f"b{i}", "a.test.", f"b{i}", "192.0.2.1", target=6) for i in range(300)]
    plan = drv.plan_op_batches(ops)
    assert [len(b) for b in plan] == [150, 300]


def test_a_change_too_large_for_one_message_is_cut_under_the_tcp_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Over 65,535 bytes a change cannot be one message; each part fits."""
    drv = Bind9Driver(state_dir=tmp_path)
    drv._served_soa = lambda zone: (None, 3600, None, False)  # type: ignore[method-assign]
    txt = '"' + "x" * 250 + '"'
    ops = [_rrset_op(str(i), "a.test.", f"h{i}", txt, target=9) for i in range(300)]
    for op in ops:
        op["record"]["type"] = "TXT"
    plan = drv.plan_op_batches(ops)
    assert len(plan) == 2
    assert [o["op_id"] for b in plan for o in b] == [o["op_id"] for o in ops]
    sent: list[Any] = []

    class _Ok:
        def rcode(self) -> int:
            return 0

    def tcp(q: Any, where: str, timeout: float | None = None, **kw: Any) -> _Ok:
        sent.append(q)
        return _Ok()

    monkeypatch.setattr(dns.query, "tcp", tcp)
    for batch in plan:
        drv.apply_record_op_batch(batch)
    assert len(sent) == 2
    assert max(len(q.to_wire()) for q in sent) < 65_535


def test_a_zone_run_never_crosses_its_own_barrier(tmp_path: Path) -> None:
    """Another zone's op is crossed; an op of the same zone that cannot batch
    is not, so a zone's ops keep their order."""
    drv = Bind9Driver(state_dir=tmp_path)
    rollover = {"op_id": "R", "zone_name": "a.test.", "op": "dnssec_rollover", "record": {}}
    ops = [
        _rrset_op("1", "a.test.", "h1", "192.0.2.1", target=5),
        _rrset_op("2", "b.test.", "h1", "192.0.2.2", target=5),
        rollover,
        _rrset_op("3", "a.test.", "h3", "192.0.2.3", target=5),
        _rrset_op("4", "b.test.", "h4", "192.0.2.4", target=5),
    ]
    plan = drv.plan_op_batches(ops)
    assert [[o["op_id"] for o in b] for b in plan] == [["1"], ["2", "4"], ["R"], ["3"]]
