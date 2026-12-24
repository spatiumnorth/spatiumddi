"""Say so when a Kea daemon keeps dying (#6295).

Kea is supervised by the entrypoint's shell loop, not by this agent, and when a
daemon gives up the whole container restarts. The agent then lives for a few
seconds per round: long enough to heartbeat, too short to find out for itself
that Kea is down, so the server read healthy for ever.

The loop therefore leaves a record in the state dir each time a daemon exits
again within 30 s::

    python3 -m spatium_dhcp_agent.kea_down --family 4 --exit-code 1

The heartbeat reports the record as a ``degraded`` daemon, from the first beat
of the next container on, and removes it once the daemon answers on its control
socket and has been up :data:`STABLE_SECONDS`.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import structlog

from .kea_ctrl import KeaCtrlError, send_command
from .log import configure_logging

log = structlog.get_logger(__name__)

#: The entrypoint's own idea of a daemon that stayed up.
STABLE_SECONDS = 30
#: Deliberately not ``config_apply_``: the control plane reads that prefix as a
#: config verdict and would not call the daemon "not serving".
REASON_PREFIX = "kea_crash_loop:"


def _record_path(state_dir: Path, family: int) -> Path:
    return state_dir / f"kea_down_dhcp{family}.json"


def record_exit(state_dir: Path, family: int, exit_code: int) -> None:
    path = _record_path(state_dir, family)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps({"exit_code": exit_code, "last_at": time.time()}))
    tmp.replace(path)


class KeaDownWatch:
    """The heartbeat's view of the records."""

    def __init__(self, state_dir: Path, sockets: dict[int, Path]) -> None:
        self._state_dir = state_dir
        self._sockets = sockets

    def _answers(self, family: int) -> bool:
        try:
            resp = send_command(self._sockets[family], "status-get", timeout=3.0)
            return int(resp["arguments"]["uptime"]) >= STABLE_SECONDS
        except (KeaCtrlError, OSError, KeyError, TypeError, ValueError):
            return False

    def daemon_status(self) -> dict[str, str] | None:
        """The heartbeat ``daemon`` field while a record stands, else None."""
        down: list[str] = []
        for family in sorted(self._sockets):
            path = _record_path(self._state_dir, family)
            try:
                record = json.loads(path.read_text())
                code = int(record["exit_code"])
            except (OSError, ValueError, KeyError, TypeError):
                continue
            if self._answers(family):
                log.info("kea_crash_loop_cleared", daemon=f"kea-dhcp{family}")
                path.unlink(missing_ok=True)
                continue
            down.append(f"kea-dhcp{family} (exit code {code})")
        if not down:
            return None
        return {
            "status": "degraded",
            "reason": (
                f"{REASON_PREFIX} {' and '.join(down)} keeps exiting right after it "
                "starts, so the DHCP container restarts over and over. The container "
                "log has Kea's error; see docs/TROUBLESHOOTING.md."
            ),
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--family", type=int, choices=(4, 6), required=True)
    parser.add_argument("--exit-code", type=int, required=True)
    args = parser.parse_args(argv)
    configure_logging(os.environ.get("LOG_LEVEL", "INFO"))
    state_dir = Path(os.environ.get("CACHE_DIR", "/var/lib/spatium-dhcp-agent"))
    try:
        record_exit(state_dir, args.family, args.exit_code)
    except OSError as exc:
        log.warning("kea_down_record_write_failed", error=str(exc))
    return 0


if __name__ == "__main__":
    sys.exit(main())
