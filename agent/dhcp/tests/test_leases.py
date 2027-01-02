"""#428 — Kea lease shipper emits the server's LeaseEventBatch shape.

The shipper previously posted ``{"events":[{"ip","mac","ends_at",…}]}``,
which the control plane's Pydantic ``LeaseEventBatch`` silently dropped
(``leases`` defaulted to ``[]`` → HTTP 200 → every Kea lease lost). These
tests lock the wire contract: the batch envelope key is ``leases`` and
each event carries ``ip_address`` / ``mac_address`` / ``expires_at``.
"""

from __future__ import annotations

import csv
from datetime import UTC, datetime

from spatium_dhcp_agent.lease_snapshot import kea_lease_to_event
from spatium_dhcp_agent.leases import _parse_row


def _row(ip="10.0.0.50", mac="aa:bb:cc:dd:ee:ff", expire="2000000000"):
    # Kea memfile CSV: address,hwaddr,client_id,valid_lifetime,expire,
    # subnet_id,fqdn_fwd,fqdn_rev,hostname,state,...
    return [ip, mac, "", "3600", expire, "1", "0", "0", "host1", "0"]


def test_parse_row_uses_server_field_names() -> None:
    ev = _parse_row(_row())
    assert ev is not None
    # Server LeaseEvent field names — NOT the old ip/mac.
    assert ev["ip_address"] == "10.0.0.50"
    assert ev["mac_address"] == "aa:bb:cc:dd:ee:ff"
    assert "ip" not in ev and "mac" not in ev


def test_parse_row_sets_expires_at() -> None:
    # expires_at must be non-null (== ends_at) so the server stores a
    # reapable lease (sweep_expired_leases filters expires_at IS NOT NULL).
    ev = _parse_row(_row())
    assert ev is not None
    assert ev["expires_at"] is not None
    assert ev["expires_at"] == ev["ends_at"]


def test_parse_row_skips_macless_lease() -> None:
    # mac_address is required server-side; a MAC-less row can't be mirrored
    # and must be dropped (not 422 the whole batch).
    assert _parse_row(_row(mac="")) is None


def test_parse_row_skips_header_and_short_rows() -> None:
    assert _parse_row(["address", "hwaddr"]) is None
    assert _parse_row(["10.0.0.1"]) is None


def test_flush_body_uses_leases_key(monkeypatch) -> None:
    # The POST envelope key must be ``leases`` (not ``events``).
    import types
    from datetime import datetime

    from spatium_dhcp_agent import leases as leases_mod

    captured: dict = {}

    class _Resp:
        status_code = 200

    class _Client:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, path, json, headers):
            import copy

            captured["path"] = path
            captured["headers"] = headers
            # Snapshot — _flush clears _pending after the post, and the body
            # holds a live reference to that same list.
            captured["json"] = copy.deepcopy(json)
            return _Resp()

    cfg = types.SimpleNamespace(
        control_plane_url="http://cp",
        httpx_verify=lambda: True,
        kea_lease_file="/tmp/x",
        kea_control_socket="/tmp/x-sock",
        kea_control_socket_v6="/tmp/x6-sock",
    )
    hb = types.SimpleNamespace(lease_count_since_start=0)
    w = leases_mod.LeaseWatcher(cfg, ["tok"], hb)
    w._client = lambda: _Client()  # type: ignore[method-assign]
    w._pending = [_parse_row(_row())]
    w._flush()

    assert captured["path"] == "/api/v1/dhcp/agents/lease-events"
    # #6144 — the control plane reads Kea's clock off this.
    assert datetime.fromisoformat(captured["headers"]["X-Agent-Time"]).tzinfo is not None
    assert "leases" in captured["json"] and "events" not in captured["json"]
    assert captured["json"]["leases"][0]["ip_address"] == "10.0.0.50"
    # #1077 — every lease batch carries a batch_id the server dedupes on.
    assert len(captured["json"]["batch_id"]) == 32
    assert hb.lease_count_since_start == 1


def test_lease_client_waits_out_a_slow_batch_but_not_a_dead_connect() -> None:
    # #3773 — a batch a busy control plane is still committing must not be
    # given up on at 15 s and resent (the resend only waits on the original's
    # receipt, holding a server connection); an unreachable control plane
    # must still fail fast so the batch spools.
    import types

    from spatium_dhcp_agent import leases as leases_mod

    cfg = types.SimpleNamespace(
        control_plane_url="http://cp",
        httpx_verify=lambda: True,
        kea_lease_file="/tmp/x",
        kea_control_socket="/tmp/x-sock",
        kea_control_socket_v6="/tmp/x6-sock",
    )
    w = leases_mod.LeaseWatcher(cfg, ["tok"], types.SimpleNamespace(lease_count_since_start=0))
    with w._client() as client:
        assert client.timeout.read == 60.0
        assert client.timeout.connect == 5.0


def test_deletion_row_is_flagged_and_carries_its_start() -> None:
    # #1287: lease4-del appends the lease with valid_lifetime 0 and expire =
    # the lease's START. It must be flagged so the server neither re-creates
    # the lease nor treats that start as an end. The start is sent as one
    # (#6251), so the server can tell an old release from a new one.
    row = _row()
    row[3] = "0"
    ev = _parse_row(row)
    assert ev is not None
    assert ev["deleted"] is True
    assert ev["state"] == "expired"
    assert ev["ends_at"] is None and ev["expires_at"] is None
    assert ev["starts_at"] == datetime.fromtimestamp(int(row[4]), tz=UTC).isoformat()
    live = _parse_row(_row())
    assert live is not None and live["deleted"] is False


def test_release_row_is_a_deletion_that_says_released() -> None:
    """#6051: a client's release, as Kea 3.2.1 with lease affinity writes it."""
    line = "172.31.51.100,02:00:00:00:51:01,,0,1797927544,1,0,0,rel,3,,0"
    ev = _parse_row(next(csv.reader([line])))
    assert ev is not None
    assert (ev["state"], ev["deleted"]) == ("released", True)


def test_a_declined_row_is_sent_without_a_client() -> None:
    """#6096: kea-dhcp4 3.2.1 clears the hardware address on a decline."""
    line = "10.51.0.100,,,30,1797931081,1,0,0,,1,,0"
    ev = _parse_row(next(csv.reader([line])))
    assert ev is not None
    assert (ev["mac_address"], ev["state"], ev["deleted"]) == (
        "00:00:00:00:00:00",
        "declined",
        False,
    )
    assert ev["starts_at"] and ev["ends_at"]


def test_the_end_of_probation_is_a_declined_deletion() -> None:
    line = "10.51.0.100,,,0,1797931051,1,0,0,,1,,0"
    ev = _parse_row(next(csv.reader([line])))
    assert ev is not None
    assert (ev["state"], ev["deleted"], ev["ends_at"]) == ("declined", True, None)
    assert ev["starts_at"] == datetime.fromtimestamp(1797931051, tz=UTC).isoformat()


def test_the_snapshot_sends_a_declined_lease() -> None:
    """The ``lease4-get-page`` entry: an empty hardware address, state 1."""
    entry = {
        "ip-address": "10.51.0.100",
        "hw-address": "",
        "cltt": 1797927546,
        "valid-lft": 86400,
        "state": 1,
    }
    ev = kea_lease_to_event(entry)
    assert ev is not None
    assert (ev["mac_address"], ev["state"]) == ("00:00:00:00:00:00", "declined")
    assert kea_lease_to_event({**entry, "state": 0}) is None
