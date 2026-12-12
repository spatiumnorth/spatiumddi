"""The k3s certificate expiry a node reports is the host helper's file (#5368),
not what port 6443 serves (one shared, self-renewing certificate)."""

from __future__ import annotations

import json
import socket
import threading
from pathlib import Path

import pytest

from spatium_supervisor import appliance_state


@pytest.fixture(autouse=True)
def _k3s(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setattr(appliance_state, "detect_runtime", lambda: "k3s")
    sidecar = tmp_path / "k3s-cert-expiry.json"
    monkeypatch.setattr(appliance_state, "_K3S_CERT_EXPIRY_SIDECAR", sidecar)
    return sidecar


def _write(path: Path, expires_at: str) -> None:
    path.write_text(
        json.dumps(
            {
                "expires_at": expires_at,
                "cert": "agent/serving-kubelet.crt",
                "count": 12,
                "computed_at": "2026-12-12T00:00:00Z",
            }
        )
    )


def test_reports_the_helpers_date(_k3s: Path) -> None:
    _write(_k3s, "2027-12-12T01:53:20Z")
    assert appliance_state.read_k3s_api_cert_expiry() == "2027-12-12T01:53:20+00:00"


def test_a_renewal_shows_on_the_next_read(_k3s: Path) -> None:
    """No cache: the helper rewrote the file after the rotation and the very
    next heartbeat carries the new date."""
    _write(_k3s, "2027-12-12T01:53:20Z")
    assert appliance_state.read_k3s_api_cert_expiry() == "2027-12-12T01:53:20+00:00"
    _write(_k3s, "2028-10-22T01:15:49Z")
    assert appliance_state.read_k3s_api_cert_expiry() == "2028-10-22T01:15:49+00:00"


@pytest.mark.parametrize(
    "body",
    ["", "not json", "[]", "{}", '{"expires_at": 5}', '{"expires_at": "soon"}', '{"expires_at": null}'],
)
def test_garbled_file_reports_nothing(_k3s: Path, body: str) -> None:
    _k3s.write_text(body)
    assert appliance_state.read_k3s_api_cert_expiry() is None


def test_missing_file_reports_nothing(_k3s: Path) -> None:
    assert not _k3s.exists()
    assert appliance_state.read_k3s_api_cert_expiry() is None


def test_not_k3s_reports_nothing(_k3s: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(_k3s, "2027-12-12T01:53:20Z")
    monkeypatch.setattr(appliance_state, "detect_runtime", lambda: "docker")
    assert appliance_state.read_k3s_api_cert_expiry() is None


def test_never_falls_back_to_what_port_6443_serves(
    _k3s: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no file the reader must not open a socket to the apiserver: that
    certificate is shared by the cluster and would drive the wrong grant."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    srv.settimeout(0.5)
    accepted: list[int] = []

    def serve() -> None:
        try:
            srv.accept()
            accepted.append(1)
        except OSError:
            pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    monkeypatch.setenv("HOST_IP", "127.0.0.1")
    assert appliance_state.read_k3s_api_cert_expiry() is None
    t.join()
    srv.close()
    assert accepted == []
