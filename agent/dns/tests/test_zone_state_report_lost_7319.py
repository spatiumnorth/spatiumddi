"""#7319 — the report after a full write is sent again when it did not land.

After a restore the control plane waits for each server to say that it serves the
restored zones. PowerDNS says so in this report and in no other: it has no periodic
one, and a zone that does not change again is never in a report about a change.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .test_zone_state_after_ops import _bundle, _ControlPlane, _Driver, _loop, _Resp

SERVED = [
    {"zone_name": "a.test.", "serial": 2026100105},
    {"zone_name": "b.test.", "serial": 2026100107},
]


class _Writes(_Driver):
    def render(self, bundle: dict[str, Any]) -> None:
        return None

    def swap_and_reload(self) -> None:
        return None


class _ReadsBack(_Writes):
    """Says what the daemon serves, as every driver we ship does."""

    readable = True

    def served_zone_serials(self, bundle: dict[str, Any]) -> dict[str, int]:
        return {z["name"].rstrip("."): z["serial"] for z in bundle["zones"] if self.readable}


class _Refuses(_ControlPlane):
    """Answers 503 to the first ``refusals`` reports."""

    refusals = 1

    def post(self, path: str, headers: Any = None, json: Any = None) -> _Resp:
        landed = super().post(path, headers=headers, json=json)
        if path != "/api/v1/dns/agents/zone-state" or self.refusals == 0:
            return landed
        self.refusals -= 1
        return _Resp(503)


def _write(tmp_path: Path, driver: type[_Writes]) -> tuple[Any, _Writes, _Refuses]:
    loop, _driver, _cp = _loop(tmp_path)
    loop.driver, cp = driver(tmp_path), _Refuses()
    loop._client = lambda: cp
    cp.bundle = {**_bundle("e1", []), "structural_etag": "s-2"}
    return loop, loop.driver, cp


def test_a_report_that_was_refused_is_sent_again(tmp_path: Path) -> None:
    loop, _driver, cp = _write(tmp_path, _ReadsBack)

    loop._poll_once()
    assert cp.zone_state == [SERVED]
    loop._poll_once()
    assert cp.zone_state == [SERVED, SERVED]
    # It landed: no more of them.
    loop._poll_once()
    assert cp.zone_state == [SERVED, SERVED]


def test_so_is_one_that_could_not_be_made(tmp_path: Path) -> None:
    """PowerDNS may still be starting when its zones are read back."""
    loop, driver, cp = _write(tmp_path, _ReadsBack)
    cp.refusals, driver.readable = 0, False  # type: ignore[attr-defined]

    loop._poll_once()
    assert cp.zone_state == []
    driver.readable = True  # type: ignore[attr-defined]
    loop._poll_once()
    assert cp.zone_state == [SERVED]
