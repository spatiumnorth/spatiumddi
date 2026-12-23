"""dnstap and per-zone statistics: what the BIND9 render says about them (#5974).

The render writes ``telemetry.json`` beside ``named.conf`` in the rendered
tree, so it moves with the tree: a swap, a revert to the last good config and
an agent restart all carry the settings that belong to the config ``named`` is
running. :class:`TelemetryWatcher` follows that file and starts or stops the
dnstap collector; the metrics poller reads it to decide whether to poll the
per-zone counters.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any

import structlog

from .dnstap import DnstapCollector, Settings

log = structlog.get_logger(__name__)

TELEMETRY_FILE = "telemetry.json"

# ``named.conf`` takes these; the bundle spells them with a hyphen.
_MESSAGE_TYPES = frozenset(
    f"{kind}{suffix}"
    for kind in ("auth", "client", "forwarder", "resolver", "update")
    for suffix in ("", "-query", "-response")
)

_support: bool | None = None


def named_supports_dnstap() -> bool:
    """Whether this image's ``named`` was built with dnstap (the UBI image is
    not). A ``named.conf`` naming dnstap on a build without it is refused
    whole, so the render leaves it out instead. No ``named`` to ask (unit
    tests) counts as supported."""
    global _support
    if _support is None:
        if not shutil.which("named"):
            return True
        try:
            out = subprocess.run(
                ["named", "-V"], capture_output=True, text=True, timeout=20
            ).stdout
        except (OSError, subprocess.SubprocessError):
            return True
        _support = "--enable-dnstap" in out
    return _support


def message_types(raw: Any) -> list[str]:
    """The bundle's dnstap message types that BIND knows, in a stable order."""
    values = raw.get("message_types") if isinstance(raw, dict) else None
    if not isinstance(values, list):
        return []
    return sorted({str(v) for v in values if str(v) in _MESSAGE_TYPES})


def render_dnstap_options(dnstap: Any, socket_path: Path) -> str:
    """The ``options`` lines for dnstap, or "" when the group has it off."""
    types = message_types(dnstap)
    if not types:
        return ""
    if not named_supports_dnstap():
        log.warning("dnstap_not_in_this_build")
        return ""
    body = " ".join(f"{t.replace('-', ' ')};" for t in types)
    return (
        f"    dnstap {{ {body} }};\n"
        f'    dnstap-output unix "{socket_path}";\n'
        "    dnstap-version none;\n"
    )


def statistics_enabled(zone: dict[str, Any]) -> bool:
    """Whether this zone's counters were asked for. Only a zone ``named``
    holds keeps any; a forward or stub zone has none."""
    return bool(zone.get("statistics")) and zone.get("type", "primary") in (
        "primary",
        "secondary",
        "slave",
    )


def write(tree: Path, bundle: dict[str, Any]) -> None:
    dnstap = (bundle.get("options") or {}).get("dnstap")
    zones = any(statistics_enabled(z) for z in bundle.get("zones") or [])
    if not message_types(dnstap) or not named_supports_dnstap():
        dnstap = None
    if dnstap is None and not zones:
        return
    (tree / TELEMETRY_FILE).write_text(
        json.dumps({"dnstap": dnstap, "zone_statistics": zones})
    )


def _parse(text: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def read(tree: Path) -> dict[str, Any]:
    try:
        return _parse((tree / TELEMETRY_FILE).read_text())
    except (OSError, ValueError):
        return {}


def snapshot(tree: Path) -> dict[str, Any] | None:
    """What the live tree says, or None when there is no tree to read.

    Both files are read through one directory handle: a swap renames the tree
    away between two path lookups, which would read as "switched off".
    """
    try:
        fd = os.open(tree, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return None
    try:

        def open_in_tree(name: str, flags: int) -> int:
            return os.open(name, flags, dir_fd=fd)

        os.stat("named.conf", dir_fd=fd)
        try:
            with open(TELEMETRY_FILE, opener=open_in_tree) as fh:
                return _parse(fh.read())
        except FileNotFoundError:
            return {}
    except (OSError, ValueError):
        return None
    finally:
        os.close(fd)


class TelemetryWatcher:
    """Keeps the dnstap collector matching the live rendered tree."""

    def __init__(
        self,
        tree: Path,
        collector: DnstapCollector | None = None,
        interval: float = 2.0,
    ) -> None:
        self.tree = tree
        self.collector = collector or DnstapCollector()
        self.interval = interval
        self._stop = threading.Event()

    def tick(self) -> None:
        # A swap renames the tree away and the new one in; a tick that lands
        # between the two must not read as "switched off".
        data = snapshot(self.tree)
        if data is not None:
            self.collector.configure(data.get("dnstap"))

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:  # noqa: BLE001 — the watcher must outlive one bad read
                log.exception("telemetry_watch_failed")
            self._stop.wait(self.interval)
        self.collector.stop()

    def stop(self) -> None:
        self._stop.set()


__all__ = [
    "TELEMETRY_FILE",
    "Settings",
    "TelemetryWatcher",
    "message_types",
    "named_supports_dnstap",
    "read",
    "render_dnstap_options",
    "snapshot",
    "statistics_enabled",
    "write",
]
