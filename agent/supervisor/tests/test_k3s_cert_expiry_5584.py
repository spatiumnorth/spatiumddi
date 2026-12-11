"""The k3s API certificate expiry is read from what this node's apiserver
serves (#5584), because the serving-cert file is unreadable from the pod."""

from __future__ import annotations

import datetime as dt
import socket
import ssl
import threading
import time
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from spatium_supervisor import appliance_state

NOT_AFTER = dt.datetime(2027, 12, 11, 12, 58, 22, tzinfo=dt.timezone.utc)


def _make_cert(not_after: dt.datetime = NOT_AFTER) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kube-apiserver")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_after - dt.timedelta(days=365))
        .not_valid_after(not_after)
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(appliance_state, "_k3s_cert_probe_cache", None)
    monkeypatch.setattr(appliance_state, "_K3S_SERVING_CERT_CANDIDATES", ())


@pytest.fixture()
def apiserver(tmp_path: Path):
    cert_pem, key_pem = _make_cert()
    (tmp_path / "c.pem").write_bytes(cert_pem)
    (tmp_path / "k.pem").write_bytes(key_pem)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    current = [ctx]
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    stop = threading.Event()
    accepted: list[int] = []

    def serve() -> None:
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            accepted.append(1)
            try:
                with current[0].wrap_socket(conn, server_side=True):
                    pass
            except OSError:
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    def renew(not_after: dt.datetime) -> None:
        """Serve a different certificate from now on (what k3s does after a
        ``certificate rotate`` + restart)."""
        pem, key = _make_cert(not_after)
        (tmp_path / "c2.pem").write_bytes(pem)
        (tmp_path / "k2.pem").write_bytes(key)
        new = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        new.load_cert_chain(tmp_path / "c2.pem", tmp_path / "k2.pem")
        current[0] = new

    accepted_renew = renew
    yield srv.getsockname()[1], accepted, accepted_renew
    stop.set()
    t.join()
    srv.close()


def _closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_probe_returns_the_served_certificates_not_after(apiserver) -> None:
    port, _, _ = apiserver
    assert (
        appliance_state._probe_k3s_apiserver_cert_expiry("127.0.0.1", port) == NOT_AFTER.isoformat()
    )


def test_reader_uses_this_nodes_host_ip_and_caches(
    apiserver, monkeypatch: pytest.MonkeyPatch
) -> None:
    port, accepted, _ = apiserver
    monkeypatch.setenv("HOST_IP", "127.0.0.1")
    monkeypatch.setattr(appliance_state, "_K3S_APISERVER_PORT", port)
    assert appliance_state.read_k3s_api_cert_expiry() == NOT_AFTER.isoformat()
    assert appliance_state.read_k3s_api_cert_expiry() == NOT_AFTER.isoformat()
    assert len(accepted) == 1  # the second heartbeat opened no socket


def test_refused_connection_falls_back_to_none_quickly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOST_IP", "127.0.0.1")
    monkeypatch.setattr(appliance_state, "_K3S_APISERVER_PORT", _closed_port())
    t0 = time.monotonic()
    assert appliance_state.read_k3s_api_cert_expiry() is None
    assert time.monotonic() - t0 < 2


def test_no_host_ip_means_no_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HOST_IP", raising=False)
    assert appliance_state._probe_k3s_apiserver_cert_expiry() is None
    assert appliance_state.read_k3s_api_cert_expiry() is None


def test_unreachable_apiserver_falls_back_to_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cert_pem, _ = _make_cert()
    f = tmp_path / "serving-kube-apiserver.crt"
    f.write_bytes(cert_pem)
    monkeypatch.setattr(appliance_state, "_K3S_SERVING_CERT_CANDIDATES", (f,))
    monkeypatch.setenv("HOST_IP", "127.0.0.1")
    monkeypatch.setattr(appliance_state, "_K3S_APISERVER_PORT", _closed_port())
    assert appliance_state.read_k3s_api_cert_expiry() == NOT_AFTER.isoformat()


def test_a_renewal_shows_after_the_cache_expires(
    apiserver, monkeypatch: pytest.MonkeyPatch
) -> None:
    port, _, renew = apiserver
    monkeypatch.setenv("HOST_IP", "127.0.0.1")
    monkeypatch.setattr(appliance_state, "_K3S_APISERVER_PORT", port)
    assert appliance_state.read_k3s_api_cert_expiry() == NOT_AFTER.isoformat()
    renewed = NOT_AFTER + dt.timedelta(days=300)
    renew(renewed)
    # Inside the TTL the old value is still served from the cache...
    assert appliance_state.read_k3s_api_cert_expiry() == NOT_AFTER.isoformat()
    # ...and once it lapses the next probe reports the renewed expiry.
    monkeypatch.setattr(appliance_state, "_K3S_CERT_PROBE_TTL_S", 0.0)
    assert appliance_state.read_k3s_api_cert_expiry() == renewed.isoformat()


def test_a_failed_probe_is_remembered_longer_than_a_good_one(
    apiserver, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unreachable apiserver (DROPped SYN) must not cost the connect
    timeout on every 30-second cache lapse."""
    port, accepted, _ = apiserver
    monkeypatch.setenv("HOST_IP", "127.0.0.1")
    monkeypatch.setattr(appliance_state, "_K3S_APISERVER_PORT", _closed_port())
    assert appliance_state.read_k3s_api_cert_expiry() is None
    # The apiserver comes up, and the good-value TTL lapses: still remembered
    # as unreachable, so no socket is opened.
    monkeypatch.setattr(appliance_state, "_K3S_APISERVER_PORT", port)
    cached_at, value = appliance_state._k3s_cert_probe_cache
    monkeypatch.setattr(
        appliance_state,
        "_k3s_cert_probe_cache",
        (cached_at - appliance_state._K3S_CERT_PROBE_TTL_S - 1, value),
    )
    assert appliance_state.read_k3s_api_cert_expiry() is None
    assert accepted == []
    # After the failure TTL it probes again.
    monkeypatch.setattr(
        appliance_state,
        "_k3s_cert_probe_cache",
        (cached_at - appliance_state._K3S_CERT_PROBE_FAILURE_TTL_S - 1, value),
    )
    assert appliance_state.read_k3s_api_cert_expiry() == NOT_AFTER.isoformat()
