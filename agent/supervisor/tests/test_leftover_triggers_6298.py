"""#6298 — a trigger an earlier boot left does not block later changes.

A trigger its watch missed (#6253), then rebooted over, stays for good:
``PathChanged=`` does not fire for a file already there, the re-arm timer
leaves it alone, and the supervisor skipped every write while it existed.

The host side is files: the trigger, the applied sidecar, and the boot record
the supervisor writes beside each trigger. A trigger without a record is one an
older supervisor wrote, so from before the upgrade's reboot.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
import structlog

from spatium_supervisor import appliance_state
from spatium_supervisor import heartbeat as hb

from . import test_join_waits_for_firewall_6252 as joins

SERVER_HASH, Host = joins.SERVER_HASH, joins.Host
_beat, _promote = joins._beat, joins._promote
host = joins.host  # the fixture

OLD_BOOT = "0a0a0a0a-1111-4111-8111-aaaaaaaaaaaa"
BOOT = "0b0b0b0b-2222-4222-8222-bbbbbbbbbbbb"
HASH = "cd" * 32


def _tz() -> bool:
    return appliance_state.maybe_fire_timezone("Europe/Madrid")


def _bundle(fire: Callable[[object], bool], **extra: object) -> Callable[[], bool]:
    return lambda: fire({"config_hash": HASH, "enabled": True, **extra})


#: name -> (trigger path constant, applied sidecar constant, fire the wanted
#: value, the applied value that means "nothing to do", text the trigger holds)
PLANES: dict[str, tuple[str, str, Callable[[], bool], str, str]] = {
    "timezone": (
        "_TZ_TRIGGER_FILE",
        "_TZ_APPLIED_HASH_FILE",
        _tz,
        "Europe/Madrid",
        "Europe/Madrid",
    ),
    "console_mode": (
        "_VERBOSE_TRIGGER_FILE",
        "_VERBOSE_APPLIED_FILE",
        lambda: appliance_state.maybe_fire_console_mode("text_console"),
        "1",
        "1",
    ),
    "snmp": (
        "_SNMP_TRIGGER_FILE",
        "_SNMP_HASH_SIDECAR",
        _bundle(appliance_state.maybe_fire_snmp_reload, snmpd_conf="x\n"),
        HASH,
        HASH,
    ),
    "ntp": (
        "_NTP_TRIGGER_FILE",
        "_NTP_HASH_SIDECAR",
        _bundle(appliance_state.maybe_fire_ntp_reload, chrony_conf="x\n"),
        HASH,
        HASH,
    ),
    "lldp": (
        "_LLDP_TRIGGER_FILE",
        "_LLDP_HASH_SIDECAR",
        _bundle(appliance_state.maybe_fire_lldp_reload),
        HASH,
        HASH,
    ),
    "syslog": (
        "_SYSLOG_TRIGGER_FILE",
        "_SYSLOG_HASH_SIDECAR",
        _bundle(appliance_state.maybe_fire_syslog_reload),
        HASH,
        HASH,
    ),
    "ssh": (
        "_SSH_TRIGGER_FILE",
        "_SSH_HASH_SIDECAR",
        _bundle(appliance_state.maybe_fire_ssh_reload, password_auth=True),
        HASH,
        HASH,
    ),
    "resolver": (
        "_RESOLVER_TRIGGER_FILE",
        "_RESOLVER_HASH_SIDECAR",
        _bundle(appliance_state.maybe_fire_resolver_reload),
        HASH,
        HASH,
    ),
    "apt": (
        "_APT_TRIGGER_FILE",
        "_APT_HASH_SIDECAR",
        _bundle(appliance_state.maybe_fire_apt_reload),
        HASH,
        HASH,
    ),
    "removable": (
        "_REMOVABLE_TRIGGER_FILE",
        "_REMOVABLE_HASH_SIDECAR",
        _bundle(appliance_state.maybe_fire_removable_reload, mounts=[]),
        HASH,
        HASH,
    ),
    "netif": (
        "_NETIF_TRIGGER_FILE",
        "_NETIF_HASH_SIDECAR",
        _bundle(appliance_state.maybe_fire_netif_reload, interfaces=[]),
        HASH,
        HASH,
    ),
    "firewall": (
        "_FIREWALL_TRIGGER_FILE",
        "_FIREWALL_APPLIED_HASH_SIDECAR",
        _bundle(appliance_state.maybe_fire_firewall_reload, firewall_conf="x\n"),
        HASH,
        HASH,
    ),
}


class Plane:
    def __init__(self, name: str, root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        trigger, applied, self.fire, self.wanted_applied, self.marker = PLANES[name]
        self.trigger = root / f"{name}-pending"
        self.applied = root / f"{name}-applied"
        monkeypatch.setattr(appliance_state, trigger, self.trigger)
        monkeypatch.setattr(appliance_state, applied, self.applied)
        monkeypatch.setattr(
            appliance_state, "_FIREWALL_APPLIED_STATUS_SIDECAR", root / "fw-status"
        )
        monkeypatch.setattr(
            appliance_state, "detect_deployment_kind", lambda: "appliance"
        )
        self.boot: str | None = BOOT
        monkeypatch.setattr(appliance_state, "read_boot_id", lambda: self.boot)

    def left(self, boot: str | None) -> None:
        """A trigger holding an old value, written in ``boot`` (None: by a
        supervisor that records no boot)."""
        self.trigger.write_text("old\n")
        if boot:
            self.trigger.with_name(self.trigger.name + ".boot").write_text(boot + "\n")


@pytest.fixture(params=sorted(PLANES))
def plane(
    request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Plane:
    return Plane(request.param, tmp_path, monkeypatch)


@pytest.mark.parametrize("written_in", [None, OLD_BOOT, "\0\0\0"])
def test_a_later_change_replaces_an_earlier_boots_trigger(
    plane: Plane, written_in: str | None
) -> None:
    plane.left(written_in)
    assert plane.fire() is True
    assert plane.marker in plane.trigger.read_text()
    # Now it is this boot's: not written again.
    assert plane.fire() is False


def test_a_trigger_of_this_boot_is_left_alone(plane: Plane) -> None:
    """Control: waiting for its runner, before or after a supervisor restart
    (the record is on disk)."""
    plane.left(BOOT)
    assert plane.fire() is False
    assert plane.trigger.read_text() == "old\n"


def test_without_a_boot_id_nothing_is_replaced_or_removed(plane: Plane) -> None:
    plane.left(None)
    plane.boot = None
    assert plane.fire() is False
    plane.applied.write_text(plane.wanted_applied + "\n")
    plane.fire()
    assert plane.trigger.read_text() == "old\n"


@pytest.mark.parametrize("written_in", [None, OLD_BOOT])
def test_a_leftover_is_removed_when_the_wanted_value_is_applied(
    plane: Plane, written_in: str | None
) -> None:
    plane.left(written_in)
    plane.applied.write_text(plane.wanted_applied + "\n")
    assert plane.fire() is False
    assert not plane.trigger.exists()


def test_this_boots_trigger_stays_when_the_value_is_applied(plane: Plane) -> None:
    plane.left(BOOT)
    plane.applied.write_text(plane.wanted_applied + "\n")
    assert plane.fire() is False
    assert plane.trigger.read_text() == "old\n"


def test_a_write_that_fails_keeps_the_leftover_for_the_next_pass(
    plane: Plane, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A full or read-only disk: no record, so it is still a leftover."""
    plane.left(None)
    real_replace = Path.replace

    def full(self: Path, target: Path) -> Path:
        if Path(target) == plane.trigger:
            raise OSError(28, "No space left on device")
        return real_replace(self, target)

    monkeypatch.setattr(Path, "replace", full)
    assert plane.fire() is False
    assert plane.trigger.read_text() == "old\n"
    monkeypatch.setattr(Path, "replace", real_replace)
    assert plane.fire() is True


def test_no_timezone_override_removes_a_leftover(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plane = Plane("timezone", tmp_path, monkeypatch)
    plane.left(None)
    assert appliance_state.maybe_fire_timezone(None) is False
    assert not plane.trigger.exists()


# -- the in-pod firewall writer (fleet firewall off) --------------------------


def test_the_in_pod_firewall_removes_a_leftover_once_its_body_is_applied(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(appliance_state, "read_boot_id", lambda: BOOT)
    log = structlog.get_logger("t")
    body_hash = hb._maybe_apply_firewall({"roles": []}, log, [])
    record = host.root / "firewall-pending.boot"
    assert record.read_text() == BOOT + "\n"
    host.load_firewall()
    record.unlink()
    host.firewall.write_text("old\n")
    assert hb._maybe_apply_firewall({"roles": []}, log, []) == body_hash
    assert not host.firewall.exists()


def test_the_in_pod_refire_survives_a_boot_record_that_cannot_be_written(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Full disk: the trigger lands, its record does not. It must not be
    removed in the same pass as a leftover."""
    monkeypatch.setattr(appliance_state, "read_boot_id", lambda: BOOT)
    log = structlog.get_logger("t")
    hb._maybe_apply_firewall({"roles": []}, log, [])
    host.load_firewall()
    (host.root / "firewall-applied-status").write_text("error:apply\n")
    monkeypatch.setattr(appliance_state, "record_trigger_boot", lambda _f: None)
    (host.root / "firewall-pending.boot").write_text(OLD_BOOT + "\n")
    hb._maybe_apply_firewall({"roles": []}, log, [])
    assert host.firewall.exists()


# -- cluster join and leave, over whole heartbeats ----------------------------


@pytest.fixture()
def node(host: Host, monkeypatch: pytest.MonkeyPatch) -> Host:
    monkeypatch.setattr(appliance_state, "read_boot_id", lambda: BOOT)
    (host.root / "firewall-applied-hash").write_text(SERVER_HASH + "\n")
    (host.root / "firewall-applied-status").write_text("ok\n")
    return host


def _old_join(node: Host) -> None:
    node.join.write_text(
        f"{appliance_state._CLUSTER_JOIN_CONFIRM}\nhttps://192.0.2.9:6443\nold-token\n"
    )


def _old_leave(node: Host) -> Path:
    leave = node.root / "cluster-leave-pending"
    leave.write_text(
        f"{appliance_state._CLUSTER_LEAVE_CONFIRM}\n2026-01-01T00:00:00Z\n"
    )
    return leave


def test_a_wanted_join_replaces_a_leftover_with_the_fresh_token(node: Host) -> None:
    _old_join(node)
    _beat(node, _promote())
    assert node.join.read_text().splitlines()[1:] == ["https://192.0.2.1:6443", "tok"]
    assert (node.root / "cluster-join-pending.boot").read_text() == BOOT + "\n"


@pytest.mark.parametrize("role", [None, "none"])
def test_an_unwanted_leftover_join_is_removed(node: Host, role: str | None) -> None:
    _old_join(node)
    _beat(node, {"desired_cluster_role": role})
    assert not node.join.exists()


@pytest.mark.parametrize(
    "state", ["ready\thttps://192.0.2.1:6443\n", "joining\thttps://192.0.2.1:6443\n"]
)
def test_a_leftover_join_is_removed_and_not_redone_after_it_ran(
    node: Host, state: str
) -> None:
    (node.root / "cluster-join.state").write_text(state)
    _old_join(node)
    _beat(node, _promote(desired_cluster_transition_age_s=None))
    assert not node.join.exists()


def test_a_leftover_join_is_removed_while_the_firewall_holds_the_join(
    node: Host,
) -> None:
    (node.root / "firewall-applied-hash").unlink()
    _old_join(node)
    _beat(node, _promote())
    assert not node.join.exists()


def test_a_join_of_this_boot_is_left_alone(node: Host) -> None:
    _old_join(node)
    (node.root / "cluster-join-pending.boot").write_text(BOOT + "\n")
    _beat(node, {"desired_cluster_role": None})
    assert "old-token" in node.join.read_text()


@pytest.mark.parametrize("role", [None, "member"])
def test_an_unwanted_leftover_leave_is_removed(node: Host, role: str | None) -> None:
    leave = _old_leave(node)
    _beat(node, _promote() if role else {"desired_cluster_role": None})
    assert not leave.exists()


def test_a_wanted_leave_is_written_anew_after_its_gates(
    node: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    leave = _old_leave(node)
    held: list[bool] = [True]
    monkeypatch.setattr(hb._leave_sync_gate, "hold", lambda *a, **k: held[0])
    monkeypatch.setattr(hb._leave_primary_gate, "hold", lambda *a, **k: False)
    _beat(node, {"desired_cluster_role": "none"})
    assert not leave.exists()  # held: nothing to run by hand either
    held[0] = False
    _beat(node, {"desired_cluster_role": "none"})
    assert "2026-01-01" not in leave.read_text()


@pytest.mark.parametrize("what", ["join", "leave"])
def test_a_wanted_change_is_renamed_over_a_leftover_never_removed_first(
    node: Host, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    """An unlink starts the runner, and the path unit does not see a file
    written while that skipped run is ending."""
    if what == "join":
        _old_join(node)
        trigger, response = node.join, _promote()
    else:
        trigger, response = _old_leave(node), {"desired_cluster_role": "none"}
        monkeypatch.setattr(hb._leave_sync_gate, "hold", lambda *a, **k: False)
        monkeypatch.setattr(hb._leave_primary_gate, "hold", lambda *a, **k: False)
    old = trigger.read_text()
    removed: list[Path] = []
    real_unlink = Path.unlink

    def unlink(self: Path, missing_ok: bool = False) -> None:
        removed.append(self)
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", unlink)
    _beat(node, response)
    assert trigger.read_text() != old
    assert trigger not in removed


def test_a_leave_of_this_boot_is_left_alone(node: Host) -> None:
    leave = _old_leave(node)
    (node.root / "cluster-leave-pending.boot").write_text(BOOT + "\n")
    _beat(node, {"desired_cluster_role": None})
    assert leave.exists()
