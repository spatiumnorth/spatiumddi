"""dnstap reader for ``named`` (#5974).

``named`` writes a binary query / response feed (dnstap: protobuf messages in
Frame Streams) to a fixed unix socket. BIND sends nothing while no reader
listens, so a group with dnstap off costs nothing; while it is on, this module
listens, does what BIND cannot (filter by zone, sample) and writes each kept
message to the one target the operator chose: a local rotated file, or a
collector over TCP or syslog. Nothing is sent off the host unless a network
target is set.

Bounded by construction:

* ``named`` queues frames in a fixed ring and drops when a reader is slow; it
  never blocks a query on us.
* Between the socket and the target there is one bounded queue. A target that
  is slow or away makes it drop (and count) the newest messages, never grow.
* The file target rotates at ``max_bytes`` and keeps ``keep`` files, so it
  holds at most ``max_bytes * keep`` on disk. A read-only or full filesystem
  drops messages; it does not stop the reader.

No protobuf or Frame Streams library: the schema used here is a dozen fields,
so both are decoded by hand.
"""

from __future__ import annotations

import ipaddress
import json
import os
import queue
import socket
import struct
import threading
import time
import zlib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import structlog

log = structlog.get_logger(__name__)

DEFAULT_SOCKET_PATH = "/var/run/named/dnstap.sock"
DEFAULT_FILE_PATH = "/var/log/named/dnstap.log"
CONTENT_TYPE = b"protobuf:dnstap.Dnstap"

_CTRL_ACCEPT, _CTRL_START, _CTRL_STOP, _CTRL_READY, _CTRL_FINISH = 1, 2, 3, 4, 5
# A dnstap frame carries at most two DNS messages of 64 KiB each.
_MAX_FRAME = 256 * 1024
_QUEUE_MAX = 5000
_QUEUE_MAX_BYTES = 8 * 1024 * 1024
_STATS_EVERY = 300.0

_TYPES = {
    1: "auth-query",
    2: "auth-response",
    3: "resolver-query",
    4: "resolver-response",
    5: "client-query",
    6: "client-response",
    7: "forwarder-query",
    8: "forwarder-response",
    9: "stub-query",
    10: "stub-response",
    11: "tool-query",
    12: "tool-response",
    13: "update-query",
    14: "update-response",
}
_PROTOCOLS = {1: "udp", 2: "tcp", 3: "dot", 4: "doh", 7: "doq"}
_QTYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    35: "NAPTR",
    43: "DS",
    46: "RRSIG",
    48: "DNSKEY",
    64: "SVCB",
    65: "HTTPS",
    251: "IXFR",
    252: "AXFR",
    255: "ANY",
    257: "CAA",
}
_RCODES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
    9: "NOTAUTH",
}


# ── Decoding ─────────────────────────────────────────────────────────


def _varint(buf: bytes, pos: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")


def _fields(buf: bytes) -> dict[int, Any]:
    """One protobuf message as {field number: int | bytes}."""
    out: dict[int, Any] = {}
    pos, end = 0, len(buf)
    while pos < end:
        key, pos = _varint(buf, pos)
        number, wire = key >> 3, key & 7
        if wire == 0:
            out[number], pos = _varint(buf, pos)
        elif wire == 2:
            size, pos = _varint(buf, pos)
            if pos + size > end:
                raise ValueError("truncated field")
            out[number] = buf[pos : pos + size]
            pos += size
        elif wire == 5:
            out[number] = struct.unpack_from("<I", buf, pos)[0]
            pos += 4
        elif wire == 1:
            out[number] = struct.unpack_from("<Q", buf, pos)[0]
            pos += 8
        else:
            raise ValueError(f"unsupported wire type {wire}")
    return out


def _uint(message: dict[int, Any], number: int) -> int:
    """A varint / fixed field, or 0 when it is absent or sent as bytes."""
    value = message.get(number)
    return value if isinstance(value, int) else 0


def _blob(message: dict[int, Any], number: int) -> bytes:
    value = message.get(number)
    return value if isinstance(value, bytes) else b""


def _question(wire: bytes) -> tuple[str, str]:
    """``(qname, qtype)`` of a DNS message's first question, or ``("", "")``."""
    if len(wire) < 12 or not wire[4] and not wire[5]:
        return "", ""
    labels: list[str] = []
    pos = 12
    try:
        while True:
            size = wire[pos]
            pos += 1
            if not size:
                break
            # A pointer cannot appear in the first question, and a name is
            # at most 255 octets.
            if size > 63 or pos - 12 + size > 254:
                return "", ""
            label = wire[pos : pos + size]
            if len(label) != size:
                return "", ""
            labels.append(
                "".join(
                    chr(b) if 32 < b < 127 and b not in (46, 92) else f"\\{b:03d}"
                    for b in label
                )
            )
            pos += size
        qtype = (wire[pos] << 8) | wire[pos + 1]
    except IndexError:
        return "", ""
    return ".".join(labels) or ".", _QTYPES.get(qtype, f"TYPE{qtype}")


def _address(raw: Any) -> str | None:
    if not isinstance(raw, bytes) or len(raw) not in (4, 16):
        return None
    return str(ipaddress.ip_address(raw))


def decode(frame: bytes) -> dict[str, Any] | None:
    """One dnstap data frame as a flat record, or None if it is not one."""
    try:
        outer = _fields(frame)
        raw = outer.get(14)
        if not isinstance(raw, bytes):
            return None
        msg = _fields(raw)
        kind = _uint(msg, 1)
        response = bool(kind) and kind % 2 == 0
        wire = (
            _blob(msg, 14 if response else 10) or _blob(msg, 10) or _blob(msg, 14)
        )
        sec = _uint(msg, 12 if response else 8) or _uint(msg, 8)
        nsec = _uint(msg, 13 if response else 9)
        ts = datetime.fromtimestamp(sec + nsec / 1e9, UTC)
        qname, qtype = _question(wire)
        record: dict[str, Any] = {
            "ts": ts.isoformat(timespec="microseconds"),
            "type": _TYPES.get(kind, f"type-{kind}"),
            "client": _address(msg.get(4)),
            "client_port": _uint(msg, 6) or None,
            "server": _address(msg.get(5)),
            "protocol": _PROTOCOLS.get(_uint(msg, 3)),
            "id": int.from_bytes(wire[:2], "big") if len(wire) >= 2 else None,
            "qname": qname,
            "qtype": qtype,
            "size": len(wire),
        }
        if response and len(wire) >= 4:
            record["rcode"] = _RCODES.get(wire[3] & 0x0F, str(wire[3] & 0x0F))
        return record
    except (ValueError, IndexError, struct.error, OverflowError, OSError):
        return None


# ── Settings ─────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Settings:
    """What the group asked for, as the bundle's ``options.dnstap`` carries it."""

    target: str = "file"  # file | tcp | syslog
    host: str = ""
    port: int = 0
    format: str = "json"  # json | dnstap (file only)
    sample: int = 1
    zones: tuple[str, ...] = ()
    max_bytes: int = 10 * 1024 * 1024
    keep: int = 5

    @classmethod
    def from_bundle(cls, raw: Any) -> Settings | None:
        """None when the group has dnstap off."""
        if not isinstance(raw, dict) or not raw.get("message_types"):
            return None

        def num(key: str, default: int, low: int, high: int) -> int:
            try:
                return min(high, max(low, int(raw.get(key) or default)))
            except (TypeError, ValueError):
                return default

        target = str(raw.get("target") or "file")
        if target not in ("file", "tcp", "syslog"):
            target = "file"
        fmt = str(raw.get("format") or "json")
        return cls(
            target=target,
            host=str(raw.get("host") or ""),
            port=num("port", 514 if target == "syslog" else 0, 0, 65535),
            format=fmt if fmt == "dnstap" and target == "file" else "json",
            sample=num("sample_rate", 1, 1, 1_000_000),
            zones=tuple(
                sorted(
                    {
                        str(z).strip().rstrip(".").lower()
                        for z in raw.get("zones") or []
                        if str(z).strip().rstrip(".")
                    }
                )
            ),
            max_bytes=num("file_max_mb", 10, 1, 100) * 1024 * 1024,
            keep=num("file_keep", 5, 1, 10),
        )

    def wants(self, record: dict[str, Any]) -> bool:
        if self.zones:
            qname = record["qname"].lower()
            if not any(qname == z or qname.endswith("." + z) for z in self.zones):
                return False
        if self.sample > 1:
            # Keyed on what a query and its response share, so a sampled
            # exchange is kept or dropped whole.
            key = f"{record['client']}|{record['client_port']}|{record['id']}"
            return zlib.crc32(key.encode()) % self.sample == 0
        return True


# ── Frame Streams ────────────────────────────────────────────────────


def _control(kind: int, content_type: bytes | None = None) -> bytes:
    body = struct.pack("!I", kind)
    if content_type is not None:
        body += struct.pack("!II", 1, len(content_type)) + content_type
    return struct.pack("!II", 0, len(body)) + body


def _read_exact(stream: Any, size: int) -> bytes:
    data = stream.read(size)
    if data is None or len(data) != size:
        raise EOFError
    return data


def read_frames(stream: Any, reply: Any = None) -> Any:
    """Yield the data frames of a Frame Streams stream. ``reply`` writes the
    handshake answers of a two-way stream (``named``'s unix socket)."""
    while True:
        (size,) = struct.unpack("!I", _read_exact(stream, 4))
        if size:
            if size > _MAX_FRAME:
                raise ValueError(f"frame of {size} bytes")
            yield _read_exact(stream, size)
            continue
        (length,) = struct.unpack("!I", _read_exact(stream, 4))
        if not 4 <= length <= 512:
            raise ValueError(f"control frame of {length} bytes")
        kind = struct.unpack("!I", _read_exact(stream, length)[:4])[0]
        if kind == _CTRL_READY and reply is not None:
            reply(_control(_CTRL_ACCEPT, CONTENT_TYPE))
        elif kind == _CTRL_STOP:
            if reply is not None:
                reply(_control(_CTRL_FINISH))
            return


# ── Targets ──────────────────────────────────────────────────────────


class _FileTarget:
    def __init__(self, path: Path, settings: Settings) -> None:
        self.path = path
        self.settings = settings
        self._fh: Any = None
        self._size = 0

    def _header(self) -> bytes:
        return _control(_CTRL_START, CONTENT_TYPE) if self.settings.format == "dnstap" else b""

    def _create(self, mode: str) -> Any:
        # Query data: not readable by other users.
        return open(  # noqa: SIM115 — held for the target's life
            self.path, mode, opener=lambda p, flags: os.open(p, flags, 0o640)
        )

    def _open(self) -> None:
        self._fh = self._create("ab")
        self._size = self._fh.tell()
        if self._size == 0:
            self._size = self._fh.write(self._header())
        elif self.settings.format == "dnstap" or self._starts_binary():
            # Never append one format to the other, nor a second stream to
            # one a previous process left without its STOP frame. Closed here
            # so the rotation does not add a STOP frame to what it moves away.
            self._fh.close()
            self._fh = None
            self._rotate()

    def _starts_binary(self) -> bool:
        with self.path.open("rb") as fh:
            return fh.read(4) == b"\0\0\0\0"

    def _rotate(self) -> None:
        self.close()
        # A lowered ``file_keep`` leaves files the shift below never reaches.
        for n in range(self.settings.keep, 10):
            self.path.with_name(f"{self.path.name}.{n}").unlink(missing_ok=True)
        for n in range(self.settings.keep - 1, 0, -1):
            src = self.path if n == 1 else self.path.with_name(f"{self.path.name}.{n - 1}")
            if src.exists():
                os.replace(src, self.path.with_name(f"{self.path.name}.{n}"))
        if self.settings.keep == 1:
            self.path.unlink(missing_ok=True)
        self._fh = self._create("wb")
        self._size = self._fh.write(self._header())

    def write(self, items: list[bytes]) -> None:
        if self._fh is None:
            self._open()
        for item in items:
            if self._size and self._size + len(item) > self.settings.max_bytes:
                self._rotate()
            self._size += self._fh.write(item)
        self._fh.flush()

    def close(self) -> None:
        fh, self._fh = self._fh, None
        if fh is not None:
            try:
                with fh:  # closed even when the last write fails (disk full)
                    if self.settings.format == "dnstap":
                        fh.write(_control(_CTRL_STOP))
            except OSError:
                pass


class _TcpTarget:
    """Newline-delimited JSON over one TCP connection."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._sock: socket.socket | None = None
        self._retry_at = 0.0

    def write(self, items: list[bytes]) -> None:
        if self._sock is None:
            if time.monotonic() < self._retry_at:
                raise OSError("waiting before the next connection attempt")
            try:
                self._sock = socket.create_connection(
                    (self.settings.host, self.settings.port), timeout=5.0
                )
            except OSError:
                self._retry_at = time.monotonic() + 5.0
                raise
        try:
            self._sock.sendall(b"".join(items))
        except OSError:
            self.close()
            self._retry_at = time.monotonic() + 5.0
            raise

    def close(self) -> None:
        sock, self._sock = self._sock, None
        if sock is not None:
            sock.close()


class _SyslogTarget:
    """One RFC 5424 datagram per message (local0.info)."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._sock: socket.socket | None = None
        self._addr: Any = None
        self._host = socket.gethostname() or "-"

    def write(self, items: list[bytes]) -> None:
        if self._sock is None:
            family, _, _, _, addr = socket.getaddrinfo(
                self.settings.host, self.settings.port, type=socket.SOCK_DGRAM
            )[0]
            self._sock, self._addr = socket.socket(family, socket.SOCK_DGRAM), addr
        for item in items:
            head = f"<134>1 {datetime.now(UTC).isoformat()} {self._host} named-dnstap - - - "
            self._sock.sendto(head.encode() + item.rstrip(b"\n"), self._addr)

    def close(self) -> None:
        sock, self._sock = self._sock, None
        if sock is not None:
            sock.close()


# ── Collector ────────────────────────────────────────────────────────


class DnstapCollector:
    """Listens on ``named``'s dnstap socket while the group has dnstap on."""

    def __init__(
        self, socket_path: str | None = None, file_path: str | None = None
    ) -> None:
        self.socket_path = Path(
            socket_path or os.environ.get("DNSTAP_SOCKET_PATH") or DEFAULT_SOCKET_PATH
        )
        self.file_path = Path(
            file_path or os.environ.get("DNSTAP_FILE_PATH") or DEFAULT_FILE_PATH
        )
        self._lock = threading.Lock()
        # What a frame is judged by and where it goes. Replaced as one value,
        # so a settings change never closes named's connection.
        self._route: tuple[Settings, queue.Queue[bytes]] | None = None
        self._queued_bytes = 0
        self._bytes_lock = threading.Lock()
        self._server: socket.socket | None = None
        self._conns: set[socket.socket] = set()
        self._writer: threading.Thread | None = None
        self._writer_stop = threading.Event()
        self.counts = {"received": 0, "written": 0, "filtered": 0, "dropped": 0}

    @property
    def settings(self) -> Settings | None:
        route = self._route
        return route[0] if route else None

    def configure(self, raw: Any) -> None:
        """Start, retarget or stop, from the bundle's ``options.dnstap``."""
        settings = Settings.from_bundle(raw)
        with self._lock:
            if settings == self.settings:
                return
            if settings is None:
                self._shutdown()
                log.info("dnstap_off")
                return
            self._stop_writer()
            self._start_writer(settings)
            if self._server is None:
                try:
                    self._listen()
                except OSError as e:
                    log.warning(
                        "dnstap_listen_failed", path=str(self.socket_path), error=str(e)
                    )
                    self._shutdown()
                    return
            log.info(
                "dnstap_listening",
                target=settings.target,
                sample=settings.sample,
                zones=len(settings.zones),
            )

    def stop(self) -> None:
        with self._lock:
            self._shutdown()

    def _listen(self) -> None:
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        self.socket_path.unlink(missing_ok=True)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.bind(str(self.socket_path))
            os.chmod(self.socket_path, 0o660)
            server.listen(4)
        except OSError:
            server.close()
            raise
        self._server = server
        threading.Thread(
            target=self._accept, args=(server,), name="dnstap-accept", daemon=True
        ).start()

    def _start_writer(self, settings: Settings) -> None:
        source: queue.Queue[bytes] = queue.Queue(maxsize=_QUEUE_MAX)
        with self._bytes_lock:
            self._route = (settings, source)
            self._queued_bytes = 0
        self._writer_stop = threading.Event()
        self._writer = threading.Thread(
            target=self._write_loop,
            args=(settings, self._writer_stop, source),
            name="dnstap-write",
            daemon=True,
        )
        self._writer.start()

    def _stop_writer(self) -> None:
        self._writer_stop.set()
        if self._writer is not None:
            self._writer.join(timeout=6.0)
            self._writer = None

    def _shutdown(self) -> None:
        self._route = None
        server, self._server = self._server, None
        for sock in [server, *list(self._conns)]:
            if sock is None:
                continue
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        self._conns.clear()
        if server is not None:
            self.socket_path.unlink(missing_ok=True)
        self._stop_writer()

    def _accept(self, server: socket.socket) -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            self._conns.add(conn)
            threading.Thread(
                target=self._read, args=(conn,), name="dnstap-read", daemon=True
            ).start()

    def _read(self, conn: socket.socket) -> None:
        try:
            with conn.makefile("rb") as stream:
                for frame in read_frames(stream, conn.sendall):
                    self._accept_frame(frame)
        except (EOFError, OSError):
            pass
        except (ValueError, struct.error) as e:
            log.warning("dnstap_stream_error", error=str(e))
        finally:
            self._conns.discard(conn)
            conn.close()

    def _accept_frame(self, frame: bytes) -> None:
        route = self._route
        if route is None:
            return
        settings, out = route
        self.counts["received"] += 1
        raw = settings.format == "dnstap"
        # A raw file with no filter needs no decode at all.
        if not raw or settings.zones or settings.sample > 1:
            record = decode(frame)
            if record is None or not settings.wants(record):
                self.counts["filtered"] += 1
                return
        item = (
            struct.pack("!I", len(frame)) + frame
            if raw
            else json.dumps(record, separators=(",", ":")).encode() + b"\n"
        )
        with self._bytes_lock:
            # Reconfigured while this one was decoded: its queue is gone.
            if route is not self._route:
                return
            if self._queued_bytes + len(item) > _QUEUE_MAX_BYTES:
                self.counts["dropped"] += 1
                return
            try:
                out.put_nowait(item)
            except queue.Full:
                self.counts["dropped"] += 1
                return
            self._queued_bytes += len(item)

    def _write_loop(
        self, settings: Settings, stop: threading.Event, source: queue.Queue[bytes]
    ) -> None:
        target: _FileTarget | _TcpTarget | _SyslogTarget
        if settings.target == "tcp":
            target = _TcpTarget(settings)
        elif settings.target == "syslog":
            target = _SyslogTarget(settings)
        else:
            target = _FileTarget(self.file_path, settings)
        failing = False
        reported = time.monotonic()
        last_dropped = 0
        while not stop.is_set():
            if time.monotonic() - reported >= _STATS_EVERY:
                reported = time.monotonic()
                if self.counts["dropped"] != last_dropped:
                    log.warning("dnstap_dropping", **self.counts)
                    last_dropped = self.counts["dropped"]
            try:
                batch = [source.get(timeout=0.5)]
            except queue.Empty:
                continue
            while len(batch) < 500:
                try:
                    batch.append(source.get_nowait())
                except queue.Empty:
                    break
            with self._bytes_lock:
                self._queued_bytes -= sum(len(i) for i in batch)
            try:
                target.write(batch)
                self.counts["written"] += len(batch)
                failing = False
            except Exception as e:  # noqa: BLE001 — a dead writer drops all
                self.counts["dropped"] += len(batch)
                if not failing:
                    log.warning(
                        "dnstap_target_failed", target=settings.target, error=str(e)
                    )
                    failing = True
                # Away or broken: do not spin on it while named keeps sending.
                stop.wait(1.0)
        target.close()


__all__ = ["DnstapCollector", "Settings", "decode", "read_frames"]
