"""#6252 — a promoted node's join waits for the firewall that opens etcd.

One heartbeat carries both the join order and the new peers. The join stops k3s,
and the supervisor's pod with it; started first, it could leave tcp/2379-2380
closed for the whole join, which then timed out after 15 minutes and left a
learner behind in the seed's etcd.

Each test drives whole heartbeats against a fake control plane. The host side is
two files: the firewall runner's applied-hash and status sidecars.
"""

from __future__ import annotations

import json
import types
import uuid
from pathlib import Path

import httpx
import pytest
import structlog

from spatium_supervisor import appliance_state, firewall_peer_audit
from spatium_supervisor import heartbeat as hb

PEERS = ["192.0.2.1/32"]
BODY = 'ip saddr { 192.0.2.1/32 } tcp dport { 2379, 2380, 10250 } accept comment "k3s-peer-v4"\n'
SERVER_HASH = "ab" * 32


class Host:
    """The node: its release-state dir, and a clock the waits run on."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.now = 1000.0
        self.sleeps = 0
        #: called on each sleep, to let the host runner act mid-pass
        self.on_sleep = lambda: None
        self.sent: list[dict] = []
        self.order: list[str] = []

    @property
    def join(self) -> Path:
        return self.root / "cluster-join-pending"

    @property
    def firewall(self) -> Path:
        return self.root / "firewall-pending"

    def load_firewall(self, status: str = "ok") -> None:
        """What spatium-firewall-reload does with the waiting trigger."""
        body_hash = self.firewall.read_text().split("\n", 1)[0]
        if status == "ok":
            (self.root / "firewall-applied-hash").write_text(body_hash + "\n")
        (self.root / "firewall-applied-status").write_text(status + "\n")
        self.firewall.unlink()

    def sleep(self, seconds: float) -> None:
        self.sleeps += 1
        self.now += seconds
        self.on_sleep()


@pytest.fixture()
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Host:
    h = Host(tmp_path)
    for name, filename in {
        "_CLUSTER_JOIN_TRIGGER_FILE": "cluster-join-pending",
        "_CLUSTER_LEAVE_TRIGGER_FILE": "cluster-leave-pending",
        "_CLUSTER_JOIN_STATE_SIDECAR": "cluster-join.state",
        "_CLUSTER_JOIN_STATE_CONSUMED": "cluster-join.state.consumed",
        "_CLUSTER_JOIN_TRANSITION": "cluster-join.transition",
        "_FIREWALL_TRIGGER_FILE": "firewall-pending",
        "_FIREWALL_APPLIED_HASH_SIDECAR": "firewall-applied-hash",
        "_FIREWALL_APPLIED_STATUS_SIDECAR": "firewall-applied-status",
        "_FIREWALL_REFUSAL_SIDECAR": "firewall-refusal",
    }.items():
        monkeypatch.setattr(appliance_state, name, tmp_path / filename)
    monkeypatch.setattr(hb, "_NFT_TRIGGER_PATH", tmp_path / "firewall-pending")
    monkeypatch.setattr(hb, "_NFT_APPLIED_HASH_PATH", tmp_path / "firewall-applied-hash")
    monkeypatch.setattr(appliance_state, "detect_deployment_kind", lambda: "appliance")
    monkeypatch.setattr(appliance_state, "detect_appliance_variant", lambda: "appliance")
    monkeypatch.setattr(appliance_state, "collect", dict)
    monkeypatch.setattr(appliance_state, "host_network_interfaces", list)
    monkeypatch.setattr(appliance_state, "read_node_ips", list)
    monkeypatch.setattr(appliance_state, "read_cluster_restore_state", lambda: (None, None))
    monkeypatch.setattr(firewall_peer_audit, "warn_on_peer_drift", lambda *a: None)
    monkeypatch.setattr(hb, "_watchdog_check_due", lambda: False)
    monkeypatch.setattr(hb, "_cached_role_health", None)
    monkeypatch.setattr(hb, "_run_role_lifecycle", lambda *a, **k: None)
    monkeypatch.setattr(hb, "record_shared_chart_hold", lambda *a: None)
    monkeypatch.setattr(hb, "probe_port_conflicts", dict)
    monkeypatch.setattr(hb, "_capabilities_payload", dict)
    monkeypatch.setattr(hb, "_effective_control_plane_url", lambda cfg: "http://cp.invalid")
    monkeypatch.setattr(hb, "load_cert", lambda d: None)
    monkeypatch.setattr(
        hb,
        "time",
        types.SimpleNamespace(monotonic=lambda: h.now, sleep=h.sleep, time=lambda: h.now),
    )
    # Which of the two triggers is written first.
    real_replace = Path.replace

    def replace(self: Path, target: Path) -> Path:
        h.order.append(Path(target).name)
        return real_replace(self, target)

    monkeypatch.setattr(Path, "replace", replace)
    gate = getattr(hb, "_join_firewall_gate", None)
    if gate is not None:
        gate.clear()
    return h


def _promote(**over: object) -> dict[str, object]:
    response: dict[str, object] = {
        "desired_cluster_role": "member",
        "desired_k3s_server_url": "https://192.0.2.1:6443",
        "desired_k3s_join_token": "tok",
        "desired_cluster_transition_id": "promote-1",
        "desired_cluster_transition_age_s": 1.0,
        "cluster_peer_cidrs": PEERS,
        "firewall_settings": {"config_hash": SERVER_HASH, "firewall_conf": BODY},
    }
    response.update(over)
    return response


def _beat(host: Host, response: dict[str, object]) -> dict:
    """One heartbeat answered with ``response``; returns what the node sent."""

    def handler(request: httpx.Request) -> httpx.Response:
        host.sent.append(json.loads(request.content))
        return httpx.Response(200, json=response)

    state_dir = host.root / "state"
    state_dir.mkdir(exist_ok=True)
    cfg = types.SimpleNamespace(heartbeat_interval_seconds=30, state_dir=state_dir)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        hb.heartbeat_once(cfg, uuid.uuid4(), "tok", None, client, structlog.get_logger())  # type: ignore[arg-type]
    return host.sent[-1]


def test_the_join_is_not_started_before_the_firewall_is_loaded(host: Host) -> None:
    """REGRESSION: the join trigger went out first, in the same pass."""
    _beat(host, _promote())
    assert host.firewall.exists()
    assert not host.join.exists()
    # Held, not attempted: the retry budget is untouched.
    assert not (host.root / "cluster-join-pending.fire-state").exists()


def test_a_ruleset_loaded_during_the_pass_joins_in_the_same_pass(host: Host) -> None:
    def runner() -> None:
        if host.sleeps == 8 and host.firewall.exists():  # 4 s, as on a busy host
            host.load_firewall()

    host.on_sleep = runner
    _beat(host, _promote())
    assert host.join.exists()
    assert host.sleeps == 8
    assert host.order.index("firewall-pending") < host.order.index("cluster-join-pending")


def test_a_ruleset_already_loaded_joins_without_waiting(host: Host) -> None:
    (host.root / "firewall-applied-hash").write_text(SERVER_HASH + "\n")
    (host.root / "firewall-applied-status").write_text("ok\n")
    _beat(host, _promote())
    assert host.join.exists()
    assert host.sleeps == 0


def test_the_next_heartbeat_joins_once_it_is_loaded(host: Host) -> None:
    _beat(host, _promote())
    assert not host.join.exists()
    host.load_firewall()
    _beat(host, _promote())
    assert host.join.exists()


def test_a_ruleset_that_did_not_load_holds_the_join(host: Host) -> None:
    host.on_sleep = lambda: host.load_firewall("error:dry-run-post") if host.sleeps == 1 else None
    _beat(host, _promote())
    assert not host.join.exists()


def test_the_in_pod_renderer_is_waited_for_too(host: Host) -> None:
    """A control plane with the fleet firewall off sends peers and no body."""
    _beat(host, _promote(firewall_settings={}))
    assert firewall_peer_audit.body_opens_etcd_peers(host.firewall.read_text())
    assert not host.join.exists()
    host.load_firewall()
    _beat(host, _promote(firewall_settings={}))
    assert host.join.exists()


def test_no_peers_and_no_firewall_block_holds_nothing(host: Host) -> None:
    """An old control plane: there is no ruleset to wait for."""
    _beat(host, _promote(cluster_peer_cidrs=[], firewall_settings={}))
    assert host.join.exists()
    assert host.sleeps == 0


def test_a_refused_body_holds_the_join(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    """The #593 guard wrote nothing: nothing says the ports are open."""
    monkeypatch.setattr(firewall_peer_audit, "would_self_partition", lambda *a, **k: True)
    monkeypatch.setattr(firewall_peer_audit, "local_node_is_etcd_member", lambda: None)
    _beat(host, _promote(cluster_peer_cidrs=["not-a-cidr"], firewall_settings={}))
    assert not host.firewall.exists()
    assert not host.join.exists()


def test_only_the_first_held_pass_waits(host: Host) -> None:
    _beat(host, _promote())
    first = host.sleeps
    _beat(host, _promote())
    assert first > 0 and host.sleeps == first


def test_a_firewall_that_never_loads_is_reported_and_never_joined_over(host: Host) -> None:
    _beat(host, _promote())
    host.load_firewall("error:dry-run-post")
    host.now += 240
    assert _beat(host, _promote()).get("cluster_join_state") is None
    host.now += 120
    _beat(host, _promote())  # past the limit: decided here, reported next
    sent = _beat(host, _promote())
    assert sent["cluster_join_state"] == "failed"
    assert "firewall" in sent["cluster_join_reason"]
    assert "error:dry-run-post" in sent["cluster_join_reason"]
    assert sent["cluster_transition_id"] == "promote-1"
    # An age would let this verdict stand for a later promote (#1903).
    assert sent["cluster_join_state_age_s"] is None
    assert not host.join.exists()

    # Loaded after all, while the control plane still asks: join, and stop
    # reporting the failure.
    if not host.firewall.exists():
        host.firewall.write_text(f"{SERVER_HASH}\n{BODY}")
    host.load_firewall()
    _beat(host, _promote())
    assert host.join.exists()
    assert _beat(host, _promote()).get("cluster_join_state") is None


def test_an_earlier_rulesets_ok_is_not_reported_as_this_ones(host: Host) -> None:
    (host.root / "firewall-applied-hash").write_text("cd" * 32 + "\n")
    (host.root / "firewall-applied-status").write_text("ok\n")
    _beat(host, _promote())
    host.now += 600
    _beat(host, _promote())
    sent = _beat(host, _promote())
    assert "status: ok, for an earlier ruleset" in sent["cluster_join_reason"]


def test_a_withdrawn_promote_drops_the_wait_and_its_report(host: Host) -> None:
    _beat(host, _promote())
    host.now += 600
    _beat(host, _promote())
    _beat(host, {"desired_cluster_role": None})
    assert _beat(host, {"desired_cluster_role": None}).get("cluster_join_state") is None
