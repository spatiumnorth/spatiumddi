"""spatiumddi-k3s-cert-expiry (#5368): the earliest expiry among a node's own
k3s leaf certificates, never the CA or the shared 6443 listener certificate.

Runs the shipped script against a temp k3s data dir of real openssl-made
certificates. Unprivileged.

HOW TO RUN:  python3 -m pytest appliance/tests/test_k3s_cert_expiry_helper_5368.py -v
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "appliance/mkosi.extra/usr/local/bin/spatiumddi-k3s-cert-expiry"
ROTATE = REPO / "appliance/mkosi.extra/usr/local/bin/spatiumddi-k3s-cert-rotate"
UNITS = REPO / "appliance/mkosi.extra/etc/systemd/system"

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("openssl") is None,
    reason="bash and openssl required",
)


def _mkcert(path: Path, days: int) -> datetime:
    path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", os.devnull, "-out", str(path), "-subj", "/CN=t",
            "-days", str(days),
        ],
        check=True,
        capture_output=True,
    )
    out = subprocess.run(
        ["openssl", "x509", "-noout", "-enddate", "-in", str(path)],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    return datetime.strptime(out.removeprefix("notAfter="), "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=timezone.utc
    )


def _run(data: Path, state: Path):
    env = {
        **os.environ,
        "SPATIUM_RELEASE_STATE": str(state),
        "SPATIUM_K3S_DATA_DIR": str(data),
    }
    return subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)


def test_picks_the_earliest_leaf_and_ignores_ca_and_dynamic_cert(tmp_path: Path) -> None:
    data, state = tmp_path / "k3s", tmp_path / "state"
    tls = data / "server/tls"
    _mkcert(tls / "serving-kube-apiserver.crt", 365)
    _mkcert(tls / "client-admin.crt", 360)
    earliest = _mkcert(data / "agent/serving-kubelet.crt", 300)
    _mkcert(tls / "etcd/peer-server-client.crt", 330)
    # Must be ignored although they are EARLIER (or later) than every leaf:
    _mkcert(tls / "server-ca.crt", 10)
    _mkcert(tls / "etcd/peer-ca.crt", 20)
    (tls / "dynamic-cert.json").write_text('{"expires": "soon"}')
    _mkcert(tls / "dynamic-listener.crt", 5)
    proc = _run(data, state)
    assert proc.returncode == 0, proc.stderr
    got = json.loads((state / "k3s-cert-expiry.json").read_text())
    assert got["expires_at"] == earliest.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert got["cert"] == "agent/serving-kubelet.crt"
    assert got["count"] == 4
    assert datetime.fromisoformat(got["computed_at"].replace("Z", "+00:00")) > datetime.now(
        timezone.utc
    ) - timedelta(minutes=5)
    assert oct((state / "k3s-cert-expiry.json").stat().st_mode & 0o777) == "0o644"


def test_no_certificates_removes_a_stale_file_and_fails(tmp_path: Path) -> None:
    data, state = tmp_path / "k3s", tmp_path / "state"
    state.mkdir()
    (state / "k3s-cert-expiry.json").write_text("{}")
    proc = _run(data, state)
    assert proc.returncode == 1
    assert not (state / "k3s-cert-expiry.json").exists()


def test_unparseable_certificate_is_skipped(tmp_path: Path) -> None:
    data, state = tmp_path / "k3s", tmp_path / "state"
    good = _mkcert(data / "server/tls/client-admin.crt", 200)
    (data / "agent").mkdir(parents=True)
    (data / "agent/serving-kubelet.crt").write_text("garbage")
    assert _run(data, state).returncode == 0
    got = json.loads((state / "k3s-cert-expiry.json").read_text())
    assert got["expires_at"] == good.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert got["count"] == 1


def test_set_matches_what_k3s_rotate_deletes() -> None:
    """The helper reads leaf certificates only; every CA and the dynamic
    listener certificate are named nowhere in its list."""
    text = SCRIPT.read_text()
    listed = [ln.strip() for ln in text.split("CERTS=(")[1].split(")")[0].splitlines() if ln.strip()]
    assert listed and all(x.endswith(".crt") for x in listed)
    assert not any("-ca" in x or "dynamic" in x for x in listed)


def test_rotate_runner_republishes_before_the_verdict(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    calls = tmp_path / "calls"
    (state / "k3s-cert-rotate-pending").write_text("1700000000\n")
    for name, body in (
        ("systemctl", "#!/bin/sh\nexit 0\n"),
        ("k3s", "#!/bin/sh\nexit 0\n"),
        ("expiry", f'#!/bin/sh\necho "expiry saw status: $(cat {state}/k3s-cert-rotate-status 2>/dev/null)" >> {calls}\n'),
    ):
        p = tmp_path / name
        p.write_text(body)
        p.chmod(0o755)
    env = {
        **os.environ,
        "SPATIUM_RELEASE_STATE": str(state),
        "SPATIUM_LOG_DIR": str(tmp_path / "log"),
        "SPATIUM_K3S_ROTATE_LOCK": str(tmp_path / "lock"),
        "SPATIUM_K3S_BIN": str(tmp_path / "k3s"),
        "SPATIUM_SYSTEMCTL": str(tmp_path / "systemctl"),
        "SPATIUM_K3S_EXPIRY_BIN": str(tmp_path / "expiry"),
    }
    proc = subprocess.run(["bash", str(ROTATE)], env=env, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    # Ran once, and before the status sidecar existed.
    assert calls.read_text().strip() == "expiry saw status:"
    assert "state=ok" in (state / "k3s-cert-rotate-status").read_text()


def test_units_and_postinst_wire_the_helper() -> None:
    assert "spatiumddi-k3s-cert-expiry" in (UNITS / "spatiumddi-k3s-cert-expiry.service").read_text()
    timer = (UNITS / "spatiumddi-k3s-cert-expiry.timer").read_text()
    assert "OnBootSec=" in timer and "OnUnitActiveSec=6h" in timer
    post = (REPO / "appliance/mkosi.postinst").read_text()
    assert "spatiumddi-k3s-cert-expiry.timer \\" in post
    assert 'chmod 0755 "$BUILDROOT/usr/local/bin/spatiumddi-k3s-cert-expiry"' in post
    assert os.access(SCRIPT, os.X_OK)


def test_k3s_start_refreshes_the_expiry_without_delaying_k3s():
    """A join rewrites every leaf certificate at a k3s start; the date must
    follow at once, not at the next 6 h timer run, and the helper must never
    fail or delay k3s itself."""
    unit = (UNITS / "k3s.service").read_text()
    assert "Type=notify" in unit  # ExecStartPost therefore runs after READY
    posts = [
        ln for ln in unit.splitlines()
        if ln.startswith("ExecStartPost=") and "spatiumddi-k3s-cert-expiry.service" in ln
    ]
    assert len(posts) == 2, posts
    for ln in posts:
        assert ln.startswith("ExecStartPost=-"), ln  # a failure never fails k3s
        assert "--no-block" in ln, ln  # never waits for the helper
    assert any("systemctl start" in ln and "systemd-run" not in ln for ln in posts)
    # the second run, after the embedded agent has written its kubelet certs
    assert any("systemd-run" in ln and "--on-active=" in ln for ln in posts)
    # the 6 h timer stays as the backstop
    assert "OnUnitActiveSec=6h" in (UNITS / "spatiumddi-k3s-cert-expiry.timer").read_text()
