"""dnstap and per-zone statistics for BIND9 (#5974)."""

from __future__ import annotations

import json
import socket
import struct
import time
from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent import dnstap, features, telemetry
from spatium_dns_agent.config import AgentConfig
from spatium_dns_agent.drivers.bind9 import Bind9Driver
from spatium_dns_agent.metrics import MetricsPoller, _parse_zones


def _bundle(**options: Any) -> dict[str, Any]:
    return {
        "options": {"recursion_enabled": True, **options},
        "zones": [
            {"name": "a.test.", "type": "primary", "ttl": 3600, "records": []},
            {"name": "b.test.", "type": "primary", "ttl": 3600, "records": []},
        ],
    }


def _render(tmp_path: Path, bundle: dict[str, Any]) -> tuple[str, Path]:
    driver = Bind9Driver(state_dir=tmp_path)
    driver._render(bundle)
    tree = tmp_path / "rendered.new"
    return (tree / "named.conf").read_text(), tree


def test_off_renders_neither_statement_nor_file(tmp_path: Path) -> None:
    conf, tree = _render(tmp_path, _bundle())
    assert "dnstap" not in conf
    assert "zone-statistics" not in conf
    assert not (tree / telemetry.TELEMETRY_FILE).exists()


def test_dnstap_renders_types_and_the_fixed_socket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(telemetry, "_support", True)
    monkeypatch.setenv("DNSTAP_SOCKET_PATH", "/run/x.sock")
    conf, tree = _render(
        tmp_path,
        _bundle(dnstap={"message_types": ["client-response", "auth", "nonsense; evil"]}),
    )
    assert "dnstap { auth; client response; };" in conf
    assert 'dnstap-output unix "/run/x.sock";' in conf
    assert "evil" not in conf
    saved = json.loads((tree / telemetry.TELEMETRY_FILE).read_text())
    assert saved["dnstap"]["message_types"] == ["client-response", "auth", "nonsense; evil"]


def test_a_build_without_dnstap_renders_without_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(telemetry, "_support", False)
    monkeypatch.setattr(telemetry.shutil, "which", lambda _: "/usr/sbin/named")
    conf, tree = _render(tmp_path, _bundle(dnstap={"message_types": ["auth"]}))
    # Not a bare "dnstap": pytest's tmp_path carries the test's name.
    assert "dnstap {" not in conf and "dnstap-output" not in conf
    assert not (tree / telemetry.TELEMETRY_FILE).exists()


def test_statistics_only_on_the_selected_zone(tmp_path: Path) -> None:
    bundle = _bundle()
    bundle["zones"][0]["statistics"] = True
    conf, tree = _render(tmp_path, bundle)
    assert "zone-statistics none;" in conf
    a = next(line for line in conf.splitlines() if line.startswith('zone "a.test.'))
    b = next(line for line in conf.splitlines() if line.startswith('zone "b.test.'))
    assert "zone-statistics full;" in a
    assert "zone-statistics" not in b
    assert telemetry.read(tree) == {"dnstap": None, "zone_statistics": True}


def test_a_forward_zone_keeps_no_statistics(tmp_path: Path) -> None:
    bundle = _bundle()
    bundle["zones"] = [
        {"name": "f.test.", "type": "forward", "forwarders": ["192.0.2.1"], "statistics": True}
    ]
    conf, _ = _render(tmp_path, bundle)
    assert "zone-statistics" not in conf


# ── dnstap decoding + the collector ─────────────────────────────────


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _field(number: int, value: int | bytes) -> bytes:
    if isinstance(value, int):
        return _varint(number << 3) + _varint(value)
    return _varint(number << 3 | 2) + _varint(len(value)) + value


def _query(name: str, ident: int = 7, rcode: int = 0) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack("!HHHHHH", ident, rcode, 1, 0, 0, 0) + labels + b"\0\0\x1c\0\x01"


def _frame(name: str, *, kind: int = 2, ident: int = 7, port: int = 4000) -> bytes:
    response = kind % 2 == 0
    message = _field(1, kind) + _field(3, 1) + _field(4, bytes([192, 0, 2, 9]))
    message += _field(6, port) + _field(8, 1_700_000_000)
    message += _field(14 if response else 10, _query(name, ident, 3 if response else 0))
    return _field(14, message) + _field(15, 1)


def test_decode() -> None:
    record = dnstap.decode(_frame("www.a.test"))
    assert record is not None
    assert record["type"] == "auth-response"
    assert record["qname"] == "www.a.test"
    assert record["qtype"] == "AAAA"
    assert record["rcode"] == "NXDOMAIN"
    assert record["client"] == "192.0.2.9"
    assert record["protocol"] == "udp"


@pytest.mark.parametrize("frame", [b"", b"\x72\xff\xff", b"garbage" * 20, b"\x72\x02\x08"])
def test_decode_refuses_junk(frame: bytes) -> None:
    dnstap.decode(frame)  # no exception


def test_zone_filter_and_sampling() -> None:
    settings = dnstap.Settings.from_bundle(
        {"message_types": ["auth"], "zones": ["A.test."], "sample_rate": 1}
    )
    assert settings is not None

    def wants(name: str) -> bool:
        return settings.wants(dnstap.decode(_frame(name)) or {})

    assert wants("www.a.test") and wants("a.test")
    assert not wants("www.b.test") and not wants("nota.test")

    sampled = dnstap.Settings.from_bundle({"message_types": ["auth"], "sample_rate": 10})
    assert sampled is not None
    kept = sum(
        sampled.wants(dnstap.decode(_frame("x.a.test", ident=i, port=1000 + i)) or {})
        for i in range(2000)
    )
    assert 140 < kept < 260
    # A query and its response are kept or dropped together.
    for i in range(200):
        query = dnstap.decode(_frame("x.a.test", kind=1, ident=i)) or {}
        answer = dnstap.decode(_frame("x.a.test", kind=2, ident=i)) or {}
        assert sampled.wants(query) == sampled.wants(answer)


def test_off_settings() -> None:
    assert dnstap.Settings.from_bundle(None) is None
    assert dnstap.Settings.from_bundle({"message_types": []}) is None


class _Named:
    """What named's fstrm writer does: READY, ACCEPT, START, data, STOP."""

    def __init__(self, path: Path) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5)
        self.sock.connect(str(path))
        self.sock.sendall(dnstap._control(4, dnstap.CONTENT_TYPE))
        accept = self.sock.recv(1024)
        assert accept[:4] == b"\0\0\0\0" and accept[8:12] == struct.pack("!I", 1)
        self.sock.sendall(dnstap._control(2, dnstap.CONTENT_TYPE))

    def send(self, *frames: bytes) -> None:
        for frame in frames:
            self.sock.sendall(struct.pack("!I", len(frame)) + frame)


def _wait(predicate: Any, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.02)


def _collector(tmp_path: Path) -> dnstap.DnstapCollector:
    return dnstap.DnstapCollector(str(tmp_path / "s"), str(tmp_path / "tap.log"))


def test_collector_writes_the_filtered_records_to_the_file(tmp_path: Path) -> None:
    collector = _collector(tmp_path)
    collector.configure({"message_types": ["auth"], "zones": ["a.test"]})
    try:
        _Named(tmp_path / "s").send(_frame("www.a.test"), _frame("www.b.test"))
        _wait(lambda: collector.counts["written"] == 1 and collector.counts["filtered"] == 1)
    finally:
        collector.configure(None)
    lines = (tmp_path / "tap.log").read_text().splitlines()
    assert [json.loads(line)["qname"] for line in lines] == ["www.a.test"]
    assert not (tmp_path / "s").exists()


def test_the_file_is_rotated_and_bounded(tmp_path: Path) -> None:
    settings = dnstap.Settings(max_bytes=2000, keep=3)
    target = dnstap._FileTarget(tmp_path / "tap.log", settings)
    for _ in range(200):
        target.write([b"x" * 99 + b"\n"])
    target.close()
    files = sorted(tmp_path.iterdir())
    assert [f.name for f in files] == ["tap.log", "tap.log.1", "tap.log.2"]
    assert all(f.stat().st_size <= 2000 for f in files)


def test_the_raw_file_is_a_frame_stream(tmp_path: Path) -> None:
    collector = _collector(tmp_path)
    collector.configure({"message_types": ["auth"], "format": "dnstap"})
    try:
        _Named(tmp_path / "s").send(_frame("www.a.test"), _frame("www.b.test"))
        _wait(lambda: collector.counts["written"] == 2)
    finally:
        collector.configure(None)
    with (tmp_path / "tap.log").open("rb") as fh:
        frames = list(dnstap.read_frames(fh))
    assert [(dnstap.decode(f) or {})["qname"] for f in frames] == ["www.a.test", "www.b.test"]


def test_a_settings_change_keeps_named_connected(tmp_path: Path) -> None:
    # A new socket would lose every query until named's writer reconnects.
    collector = _collector(tmp_path)
    collector.configure({"message_types": ["auth"]})
    try:
        named = _Named(tmp_path / "s")
        named.send(_frame("www.a.test"))
        _wait(lambda: collector.counts["written"] == 1)
        collector.configure({"message_types": ["auth"], "format": "dnstap"})
        named.send(_frame("www.b.test"))
        _wait(lambda: collector.counts["written"] == 2)
    finally:
        collector.configure(None)
    # The JSON moved aside holds JSON only, with no frame-stream STOP added.
    old = (tmp_path / "tap.log.1").read_bytes()
    assert [json.loads(line)["qname"] for line in old.splitlines()] == ["www.a.test"]
    with (tmp_path / "tap.log").open("rb") as fh:
        frames = list(dnstap.read_frames(fh))
    assert [(dnstap.decode(f) or {})["qname"] for f in frames] == ["www.b.test"]


def test_tcp_target_and_an_absent_collector(tmp_path: Path) -> None:
    server = socket.create_server(("127.0.0.1", 0))
    port = server.getsockname()[1]
    server.close()  # nothing listens: the reader keeps draining and counts drops
    collector = _collector(tmp_path)
    conf = {"message_types": ["auth"], "target": "tcp", "host": "127.0.0.1", "port": port}
    collector.configure(conf)
    try:
        named = _Named(tmp_path / "s")
        named.send(*[_frame("www.a.test")] * 20000)
        _wait(lambda: collector.counts["received"] == 20000, 30)
        assert collector._route[1].qsize() <= dnstap._QUEUE_MAX
        assert collector.counts["dropped"] > 0

        with socket.create_server(("127.0.0.1", port)) as server:
            server.settimeout(20)
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                named.send(_frame("later.a.test"))
                server.settimeout(0.5)
                try:
                    conn, _ = server.accept()
                    break
                except TimeoutError:
                    continue
            else:
                pytest.fail("the collector never reconnected")
            conn.settimeout(10)
            named.send(_frame("after.a.test"))
            data = b""
            while b"after.a.test" not in data:
                data += conn.recv(65536)
            conn.close()
    finally:
        collector.configure(None)


def test_watcher_follows_the_rendered_tree(tmp_path: Path) -> None:
    tree = tmp_path / "rendered"
    collector = _collector(tmp_path)
    watcher = telemetry.TelemetryWatcher(tree, collector)
    watcher.tick()
    assert collector.settings is None
    tree.mkdir()
    (tree / "named.conf").write_text("")
    (tree / telemetry.TELEMETRY_FILE).write_text(
        json.dumps({"dnstap": {"message_types": ["auth"]}})
    )
    watcher.tick()
    assert collector.settings is not None and (tmp_path / "s").exists()
    (tree / telemetry.TELEMETRY_FILE).unlink()
    watcher.tick()
    assert collector.settings is None
    collector.stop()


# ── per-zone counters ───────────────────────────────────────────────


def _xml(udp: int, nx: int) -> bytes:
    return f"""<statistics><views><view name="_default"><zones>
<zone name="a.test"><counters type="rcode">
<counter name="QryUDP">{udp}</counter><counter name="QryTCP">1</counter>
<counter name="QrySuccess">{udp - nx}</counter><counter name="QryNXDOMAIN">{nx}</counter>
</counters></zone>
<zone name="other.test"/>
</zones></view><view name="_bind"><zones/></view></views></statistics>""".encode()


def _client_answering(answers: Any) -> type:
    class _Client:
        def __init__(self, **_: Any) -> None: ...
        def __enter__(self) -> _Client:
            return self

        def __exit__(self, *_: Any) -> None: ...
        def get(self, _url: str) -> Any:
            body = next(answers)
            return type("R", (), {"status_code": 200, "content": body})()

    return _Client


def test_parse_zones() -> None:
    parsed = _parse_zones(_xml(10, 2))
    assert parsed == {
        ("_default", "a.test"): {"queries": 11, "noerror": 8, "nxdomain": 2, "servfail": 0}
    }
    assert _parse_zones(b"<broken") == {}


def test_zone_deltas_only_while_selected(
    agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    selected = [False]
    poller = MetricsPoller(agent_cfg, ["t"], zones_selected=lambda: selected[0])
    answers = iter([_xml(10, 2), _xml(16, 3), _xml(2, 0)])
    monkeypatch.setattr(
        "spatium_dns_agent.metrics.httpx.Client", _client_answering(answers)
    )
    assert poller._zone_deltas() == []  # not selected: not even polled
    selected[0] = True
    assert poller._zone_deltas() == []  # baseline
    assert poller._zone_deltas() == [
        {"view": "_default", "zone": "a.test", "queries": 6, "noerror": 5, "nxdomain": 1,
         "servfail": 0}
    ]
    assert poller._zone_deltas() == []  # counters fell: a restart, rebaseline


# ── review follow-ups ───────────────────────────────────────────────


@pytest.mark.parametrize(
    "message",
    [
        _field(1, b"\x02"),  # type sent as bytes
        _field(1, 2) + _field(14, 5),  # message sent as an integer
        _field(1, 1) + _field(8, b"soon"),
        _field(1, 1) + _field(9, b"x"),
        _field(1, 1) + _field(3, b"udp") + _field(6, b"port"),
    ],
    ids=["type", "wire", "sec", "nsec", "port"],
)
def test_a_field_of_the_wrong_wire_type_is_not_an_error(message: bytes) -> None:
    record = dnstap.decode(_field(14, message))
    assert record is not None
    json.dumps(record)


def test_a_name_longer_than_a_dns_name_is_not_kept() -> None:
    wire = struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\x3f" + b"a" * 63
    wire += (b"\x3f" + b"b" * 63) * 1000 + b"\0\0\x01\0\x01"
    record = dnstap.decode(_field(14, _field(1, 1) + _field(10, wire)))
    assert record is not None and record["qname"] == ""


def test_lowering_file_keep_removes_the_extra_files(tmp_path: Path) -> None:
    for keep in (6, 2):
        target = dnstap._FileTarget(
            tmp_path / "tap.log", dnstap.Settings(max_bytes=500, keep=keep)
        )
        for _ in range(60):
            target.write([b"x" * 99 + b"\n"])
        target.close()
    assert sorted(f.name for f in tmp_path.iterdir()) == ["tap.log", "tap.log.1"]
    assert (tmp_path / "tap.log").stat().st_mode & 0o007 == 0


def test_a_swap_under_the_watcher_does_not_switch_dnstap_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tree = tmp_path / "rendered"
    tree.mkdir()
    (tree / "named.conf").write_text("")
    (tree / telemetry.TELEMETRY_FILE).write_text(
        json.dumps({"dnstap": {"message_types": ["auth"]}})
    )
    real_stat = telemetry.os.stat

    def swapped_after_the_look(path: Any, *args: Any, **kwargs: Any) -> Any:
        result = real_stat(path, *args, **kwargs)
        if str(path).endswith("named.conf") and tree.exists():
            tree.rename(tmp_path / "rendered.prev")
        return result

    monkeypatch.setattr(telemetry.os, "stat", swapped_after_the_look)
    data = telemetry.snapshot(tree)
    assert data == {"dnstap": {"message_types": ["auth"]}}


def test_a_shared_zone_is_counted_once(
    agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    # named lists an ``in-view`` zone under both views, with the same counters.
    def xml(udp: int) -> bytes:
        zone = (
            '<zones><zone name="a.test"><counters type="rcode">'
            f'<counter name="QryUDP">{udp}</counter></counters></zone></zones>'
        )
        return (
            f'<statistics><views><view name="a">{zone}</view>'
            f'<view name="b">{zone}</view></views></statistics>'
        ).encode()

    answers = iter([xml(1), xml(9)])
    monkeypatch.setattr(
        "spatium_dns_agent.metrics.httpx.Client", _client_answering(answers)
    )
    poller = MetricsPoller(
        agent_cfg,
        ["t"],
        zones_selected=lambda: True,
        shared_zones=lambda: {("b", "a.test")},
    )
    poller._zone_deltas()
    assert [(z["view"], z["queries"]) for z in poller._zone_deltas()] == [("a", 8)]


def test_a_large_selection_is_sent_in_several_reports(
    agent_cfg: AgentConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    poller = MetricsPoller(agent_cfg, ["t"], zones_selected=lambda: True)
    zones = [{"view": "_default", "zone": f"z{i}", "queries": 1} for i in range(4500)]
    sent: list[dict[str, Any]] = []
    monkeypatch.setattr(poller, "_poll_named", dict)
    monkeypatch.setattr(poller, "_compute_delta", lambda _: {"queries_total": 7})
    monkeypatch.setattr(poller, "_zone_deltas", lambda: zones)
    monkeypatch.setattr(poller, "_report", lambda _, body: sent.append(dict(body)))
    poller.tick()
    assert [len(b["zones"]) for b in sent] == [2000, 2000, 500]
    assert [b.get("queries_total") for b in sent] == [7, None, None]
    assert all(len(json.dumps(b)) < 1024 * 1024 for b in sent)


def test_the_agent_says_when_named_has_no_dnstap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(telemetry, "_support", True)
    assert "no-dnstap" not in features.headers()[features.FEATURES_HEADER]
    monkeypatch.setattr(telemetry, "_support", False)
    monkeypatch.setattr(telemetry.shutil, "which", lambda _: "/usr/sbin/named")
    assert features.headers()[features.FEATURES_HEADER].split(",")[-1] == "no-dnstap"
