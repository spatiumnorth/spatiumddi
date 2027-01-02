"""A control-plane node follows its cluster when the appliance CA cannot vouch (#7255).

With the CA key unreadable, or the CA regenerated or restored, the signed list
does not verify for a supervisor that holds the old CA, and the new CA only
arrives in a heartbeat answer. A node of the control plane's cluster takes the
served certificates from its own Kubernetes API instead. Nothing else may:
these drive ``try_repin`` against real TLS servers and check who is refused.
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import structlog

from spatium_supervisor import appliance_state, cp_tls, k8s_api

sys.path.insert(0, str(Path(__file__).parent))
from test_cp_tls import _approve, _ca, _leaf, _state, server  # noqa: F401


@pytest.fixture(autouse=True)
def _reset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SPATIUM_INSECURE_SKIP_TLS_VERIFY", raising=False)
    monkeypatch.setattr(
        cp_tls, "_state", {"vouch_checked": False, "skip_warned": False}
    )


class Cluster:
    """What this node's own Kubernetes API answers."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *, member: bool) -> None:
        self.data: dict[str, str] | None = None
        self.reads: list[str] = []
        monkeypatch.setattr(appliance_state, "is_control_plane_member", lambda: member)
        monkeypatch.setattr(k8s_api, "read_configmap", self._read)

    def _read(self, name: str, namespace: str = "spatium") -> dict[str, str] | None:
        self.reads.append(name)
        return self.data

    def serves(self, pem: str, *, age: timedelta = timedelta()) -> None:
        self.data = {
            "served.pem": pem,
            "issued_at": (datetime.now(UTC) - age).isoformat(),
        }


def _heartbeat(state: Path, url: str) -> bool:
    """Two heartbeats: a verification failure tries a re-pin in between."""
    for _ in range(2):
        try:
            with cp_tls.client(state, url, first_contact=False) as c:
                c.get(url + "/x")
            return True
        except httpx.HTTPError as exc:
            if not cp_tls.is_verification_failure(exc):
                raise
            cp_tls.try_repin(state, url)
    return False


def _broken(server, tmp_path: Path, pin: str, signer: str) -> Path:  # noqa: F811
    """An approved supervisor holding the OLD CA, in one of the three states
    the issue names, against a control plane the CA cannot vouch for."""
    state = _state(tmp_path)
    old_ca = _ca("old")
    _approve(state, old_ca)
    if pin == "stale":
        (state / "tls" / "control-plane.pem").write_text(_leaf("old-web").pem)
    served = server.current_pem()
    if signer == "unreadable":
        server.pin_set = None  # the api answers no usable list (503)
    else:
        server.pin_set = _ca("new").sign_list(
            [cp_tls.cert_sha256(served)], pems=[served]
        )
    return state


@pytest.mark.parametrize("pin", ["none", "stale"])
@pytest.mark.parametrize("signer", ["unreadable", "regenerated"])
def test_a_control_plane_node_follows_its_own_cluster(
    server, tmp_path: Path, monkeypatch, pin: str, signer: str  # noqa: F811
) -> None:
    state = _broken(server, tmp_path, pin, signer)
    cluster = Cluster(monkeypatch, member=True)
    cluster.serves(server.current_pem())

    assert _heartbeat(state, server.url)
    assert cluster.reads == ["spatium-appliance-served-certs"]
    assert cp_tls.cert_sha256(cp_tls.load_pins(state)) == cp_tls.cert_sha256(
        server.current_pem()
    )


@pytest.mark.parametrize("pin", ["none", "stale"])
@pytest.mark.parametrize("signer", ["unreadable", "regenerated"])
def test_a_remote_appliance_is_never_offered_the_cluster_path(
    server, tmp_path: Path, monkeypatch, pin: str, signer: str  # noqa: F811
) -> None:
    state = _broken(server, tmp_path, pin, signer)
    cluster = Cluster(monkeypatch, member=False)
    cluster.serves(server.current_pem())  # even if its cluster somehow had one

    assert not _heartbeat(state, server.url)
    assert cluster.reads == []


@pytest.mark.parametrize(
    "copy", ["absent", "lists-another", "too-old", "garbled", "no-stamp"]
)
def test_an_impostor_stays_refused_on_a_control_plane_node(
    server, tmp_path: Path, monkeypatch, copy: str  # noqa: F811
) -> None:
    """The presented certificate is not one the cluster lists, or the copy
    cannot be relied on: keep the old pin."""
    state = _state(tmp_path)
    ca = _ca("held")
    _approve(state, ca)
    real = _leaf("real").pem
    (state / "tls" / "control-plane.pem").write_text(real)
    presented = server.current_pem()
    # A list forged under a CA the supervisor does not hold.
    server.pin_set = _ca("foreign").sign_list(
        [cp_tls.cert_sha256(presented)], pems=[presented]
    )
    cluster = Cluster(monkeypatch, member=True)
    if copy == "lists-another":
        cluster.serves(real)
    elif copy == "too-old":
        cluster.serves(presented, age=timedelta(days=2))
    elif copy == "garbled":
        cluster.data = {
            "served.pem": "nonsense",
            "issued_at": datetime.now(UTC).isoformat(),
        }
    elif copy == "no-stamp":
        cluster.data = {"served.pem": presented}

    assert not _heartbeat(state, server.url)
    assert cp_tls.load_pins(state) == real


def test_an_old_list_is_not_replayed_to_a_remote_appliance(
    server, tmp_path: Path, monkeypatch  # noqa: F811
) -> None:
    state = _state(tmp_path)
    ca = _ca("held")
    _approve(state, ca)
    (state / "tls" / "control-plane.pem").write_text(_leaf("real").pem)
    presented = server.current_pem()
    server.pin_set = ca.sign_list(
        [cp_tls.cert_sha256(presented)],
        issued_at=datetime.now(UTC) - timedelta(days=2),
        pems=[presented],
    )
    Cluster(monkeypatch, member=False)

    with structlog.testing.capture_logs() as logs:
        assert not _heartbeat(state, server.url)
    refused = [e for e in logs if e["event"] == "supervisor.tls.repin_refused"]
    assert "Check the clock" in refused[0]["reason"]
    assert "spatium-pair" in refused[0]["hint"]


@pytest.mark.parametrize(
    ("shift", "says"),
    [(timedelta(days=-2), "the clock is behind"), (timedelta(days=60), "it expired")],
)
def test_a_wrong_clock_is_not_reported_as_a_bad_certificate(
    shift: timedelta, says: str
) -> None:
    pem = _leaf("web").pem
    assert says in cp_tls._rejected_pin_reason(pem, datetime.now(UTC) + shift)


def test_the_configmap_is_read_from_the_spatium_namespace(monkeypatch) -> None:
    seen: list[str] = []

    def fake(method: str, path: str, **_kw):
        seen.append(f"{method} {path}")
        return 200, b'{"data": {"served.pem": "x"}}'

    monkeypatch.setattr(k8s_api, "_request", fake)
    assert k8s_api.read_configmap("n") == {"served.pem": "x"}
    assert seen == ["GET /api/v1/namespaces/spatium/configmaps/n"]
    monkeypatch.setattr(k8s_api, "_request", lambda *a, **k: (404, b""))
    assert k8s_api.read_configmap("n") is None
