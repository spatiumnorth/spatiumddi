"""An appliance CA that cannot vouch must not lock appliances out (#7255, #7261).

#7255: with the CA key unreadable, or the CA regenerated, a control-plane
node's supervisor could not verify the control plane's certificate and never
heartbeated again. The api now publishes what it serves into its own cluster.

#7261: restoring a backup onto a rebuilt control plane put the new install's
CA back, which no remote appliance of the restored fleet trusts. The backup's
CA is now kept when that is what they need.

Where the two halves meet, the supervisor's real code (``cp_tls``) is run
against what the backend produces.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding
from cryptography.x509.oid import NameOID
from httpx import AsyncClient
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.crypto import encrypt_str
from app.models.appliance import Appliance, ApplianceCA, ApplianceCertificate
from app.services.appliance import bootstrap, ca_regenerate, tls_pins
from app.services.appliance.ca import ensure_ca, mint_ca_fields, sign_supervisor_cert
from app.services.backup import appliance_identity as ident

_SUPERVISOR = Path(__file__).resolve().parents[2] / "agent/supervisor"


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    tls_pins.clear_cache()
    monkeypatch.setattr(tls_pins, "read_deployed_cert", lambda: None)


@pytest.fixture
def supervisor(monkeypatch: pytest.MonkeyPatch):
    """The supervisor's own modules, as this checkout has them."""
    monkeypatch.syspath_prepend(str(_SUPERVISOR))
    from spatium_supervisor import appliance_state, cp_tls, k8s_api  # noqa: PLC0415

    return appliance_state, cp_tls, k8s_api


@pytest.fixture
def configmap(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """The cluster object the chart renders: one ConfigMap, patched in place."""
    data: dict[str, str] = {}
    writes: list[str] = []

    def patch(name: str, new: dict[str, str], namespace: str | None = None):
        writes.append(name)
        data.update(new)
        return True, None

    monkeypatch.setattr(tls_pins.k8s, "get_configmap", lambda _n: (200, dict(data)))
    monkeypatch.setattr(tls_pins.k8s, "patch_configmap", patch)
    return data


def _web_cert(cn: str = "ddi.test") -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


async def _activate(db: AsyncSession, pem: str) -> None:
    db.add(
        ApplianceCertificate(
            name=f"c-{uuid.uuid4().hex[:6]}",
            source="self-signed",
            cert_pem=pem,
            key_encrypted=encrypt_str("-----BEGIN PRIVATE KEY-----"),
            is_active=True,
            subject_cn="ddi.test",
            sans_json=[],
        )
    )
    await db.commit()


def _appliance(host: str, *, ca: ApplianceCA | None = None, remote: bool = False, **kw):
    key = ed25519.Ed25519PrivateKey.generate().public_key()
    der = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    aid = uuid.uuid4()
    base = dict(
        id=aid,
        hostname=host,
        public_key_der=der,
        public_key_fingerprint=hashlib.sha256(der).hexdigest(),
        state="approved",
        last_seen_at=datetime.now(UTC),
        appliance_variant="application" if remote else "control-plane",
        cluster_role=None if remote else "primary",
        session_token_hash=hashlib.sha256(f"token-{host}".encode()).hexdigest(),
    )
    base.update(kw)
    if ca is not None:
        cert, serial, issued, expires = sign_supervisor_cert(
            ca=ca,
            appliance_id=aid,
            public_key_der=der,
            public_key_fingerprint=base["public_key_fingerprint"],
            hostname=host,
        )
        base.update(cert_pem=cert, cert_serial=serial, cert_issued_at=issued)
        base.update(cert_expires_at=expires)
    return Appliance(**base)


def _unreadable(ca: ApplianceCA) -> None:
    ca.key_encrypted = b"written-under-another-key"


def _chains_to(cert_pem: str, ca_pem: str) -> bool:
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    ca = x509.load_pem_x509_certificate(ca_pem.encode())
    try:
        ca.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    except Exception:  # noqa: BLE001
        return False
    return True


# ── #7255: the control plane publishes, its own nodes read ──────────────────


async def test_a_node_of_the_cluster_can_adopt_what_is_served_with_an_unreadable_ca_key(
    client: AsyncClient,
    db_session: AsyncSession,
    configmap: dict[str, str],
    supervisor,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    appliance_state, cp_tls, k8s_api = supervisor
    ca = await ensure_ca(db_session)
    _unreadable(ca)
    served = _web_cert()
    await _activate(db_session, served)

    assert (await client.get("/api/v1/appliance/supervisor/tls-pins")).status_code == 503
    assert await tls_pins.publish_served_certs(db_session) == "published"

    assert "PRIVATE KEY" not in "".join(configmap.values())
    assert cp_tls.SERVED_CERTS_CONFIGMAP == tls_pins.SERVED_CERTS_CONFIGMAP
    monkeypatch.setattr(appliance_state, "is_control_plane_member", lambda: True)
    monkeypatch.setattr(k8s_api, "read_configmap", lambda _n: dict(configmap))
    assert cp_tls._cluster_serves(cp_tls.cert_sha256(served))
    assert not cp_tls._cluster_serves(cp_tls.cert_sha256(_web_cert("impostor")))


async def test_the_published_copy_is_rewritten_only_when_needed(
    db_session: AsyncSession, configmap: dict[str, str]
) -> None:
    await _activate(db_session, _web_cert())
    assert await tls_pins.publish_served_certs(db_session) == "published"
    assert await tls_pins.publish_served_certs(db_session) == "current"
    configmap["issued_at"] = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
    assert await tls_pins.publish_served_certs(db_session) == "published"


# ── #7255: regenerate and re-mint ───────────────────────────────────────────


async def test_offline_names_the_remote_appliances_only(db_session: AsyncSession) -> None:
    ca = await ensure_ca(db_session)
    old = datetime.now(UTC) - timedelta(minutes=10)
    db_session.add_all(
        [
            _appliance("seed", ca=ca, last_seen_at=old),
            _appliance("member", ca=ca, last_seen_at=old, cluster_role="member"),
            _appliance("remote-gone", ca=ca, remote=True, last_seen_at=old),
            _appliance("remote-here", ca=ca, remote=True),
        ]
    )
    _unreadable(ca)
    await db_session.commit()

    result = await ca_regenerate.regenerate_ca(db_session)

    assert result.resigned == 4
    assert result.offline == ["remote-gone"]


async def test_a_certificate_is_not_reminted_under_appliances_that_could_not_verify_it(
    db_session: AsyncSession,
) -> None:
    lose = bootstrap._appliances_a_new_cert_would_lose
    ca = await ensure_ca(db_session)
    remote = _appliance("branch", ca=ca, remote=True)
    db_session.add_all([_appliance("seed", ca=ca), remote])
    await db_session.commit()
    assert await lose(db_session) == []  # a healthy CA vouches for the new one

    _unreadable(ca)
    await db_session.commit()
    assert await lose(db_session) == ["branch"]

    # Regenerated: held back until that appliance has heartbeated since.
    for name, value in mint_ca_fields().items():
        setattr(ca, name, value)
    await db_session.commit()
    assert await lose(db_session) == ["branch"]
    remote.last_seen_at = datetime.now(UTC)
    await db_session.commit()
    assert await lose(db_session) == []

    # ... but not for ever.
    remote.last_seen_at = datetime.now(UTC) - timedelta(days=20)
    ca.created_at = datetime.now(UTC) - timedelta(days=8)
    await db_session.commit()
    assert await lose(db_session) == []


async def test_the_reconcile_keeps_the_certificate_while_a_remote_would_be_lost(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "appliance_mode", True)
    ca = await ensure_ca(db_session)
    db_session.add(_appliance("branch", ca=ca, remote=True))
    _unreadable(ca)
    served = _web_cert()
    await _activate(db_session, served)

    result = await bootstrap.reconcile_cluster_cert_sans()

    assert result == {"status": "deferred", "appliances": ["branch"]}
    db_session.expire_all()
    rows = (await db_session.execute(select(ApplianceCertificate))).scalars().all()
    assert [(r.cert_pem, r.is_active) for r in rows] == [(served, True)]


# ── #7261: restoring onto a rebuilt control plane ───────────────────────────


class Rebuild:
    """A new install (its own CA and seed), then the replay of the old fleet's
    backup, as ``test_restore_keeps_appliance_identity_4677`` simulates it."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.old_ca = ApplianceCA(id=1, **mint_ca_fields())
        self.old_pem = self.old_ca.cert_pem

    async def run(
        self,
        *,
        live: list[Appliance] | None = None,
        archive: list[Appliance] | None = None,
        archive_has_ca: bool = True,
        session_token: bool = True,
        archive_key_unreadable: bool = False,
    ) -> ident.AdoptionOutcome:
        new_ca = await ensure_ca(self.db)
        self.new_pem = new_ca.cert_pem
        self.seed = _appliance(
            "new-seed", ca=new_ca, **({} if session_token else {"session_token_hash": None})
        )
        self.seed_id = self.seed.id
        self.db.add_all([self.seed, *(live or [])])
        await self.db.commit()
        snap = await ident.snapshot(str(settings.database_url))
        assert snap is not None

        rows = (
            archive
            if archive is not None
            else [
                _appliance("old-seed", ca=self.old_ca),
                _appliance("branch-dns", ca=self.old_ca, remote=True),
            ]
        )
        await self.db.execute(delete(Appliance))
        await self.db.execute(delete(ApplianceCA))
        await self.db.commit()
        self.db.add_all(rows)
        if archive_key_unreadable:
            _unreadable(self.old_ca)
        if archive_has_ca:
            self.db.add(self.old_ca)
        await self.db.commit()
        out = await ident.adopt(str(settings.database_url), snap)
        self.db.expire_all()
        self.ca_after = (await self.db.execute(select(ApplianceCA))).scalar_one().cert_pem
        return out


async def test_a_rebuild_keeps_the_backups_ca_and_both_kinds_of_appliance_get_in(
    client: AsyncClient, db_session: AsyncSession, supervisor
) -> None:
    _, cp_tls, _ = supervisor
    world = Rebuild(db_session)

    out = await world.run()

    assert world.ca_after == world.old_pem and not out.ca_replaced
    assert any("branch-dns" in w and "spatium-pair" in w for w in out.warnings)
    seed = await db_session.get(Appliance, world.seed_id)
    assert _chains_to(seed.cert_pem, world.old_pem)

    # The remote appliance: the CA it has held all along vouches for what the
    # restored control plane serves, in the response format every release reads.
    await _activate(db_session, _web_cert("restored"))
    listed = (await client.get("/api/v1/appliance/supervisor/tls-pins")).json()
    assert cp_tls.verify_pin_set(listed, world.old_pem)
    with pytest.raises(cp_tls.PinSetError):
        cp_tls.verify_pin_set(listed, world.new_pem)

    # This install's node: still holds the new install's certificate, gets in
    # on its session token and is handed the re-signed one with the CA.
    beat = await client.post(
        "/api/v1/appliance/supervisor/heartbeat",
        json={"appliance_id": str(world.seed_id), "session_token": "token-new-seed"},
    )
    assert beat.status_code == 200, beat.text
    assert beat.json()["ca_chain_pem"] == world.old_pem
    assert _chains_to(beat.json()["cert_pem"], world.old_pem)


@pytest.mark.parametrize(
    ("case", "why"),
    [
        ("exclude-secrets", "does not carry"),
        ("key-unreadable", "cannot be decrypted"),
        ("remote-already-here", "cut off instead: new-remote"),
        ("no-session-token", "session token"),
        ("same-fleet", "taken from this fleet"),
    ],
)
async def test_the_installs_ca_is_kept_and_the_appliances_to_visit_are_named(
    db_session: AsyncSession, case: str, why: str
) -> None:
    world = Rebuild(db_session)
    kwargs: dict = {}
    if case == "exclude-secrets":
        kwargs["archive_has_ca"] = False
    elif case == "key-unreadable":
        kwargs["archive_key_unreadable"] = True
    elif case == "remote-already-here":
        here = await ensure_ca(db_session)
        kwargs["live"] = [_appliance("new-remote", ca=here, remote=True)]
    elif case == "no-session-token":
        kwargs["session_token"] = False
    elif case == "same-fleet":
        here = await ensure_ca(db_session)
        mine = _appliance("kept", ca=here)
        kwargs["live"] = [mine]
        kwargs["archive"] = [
            Appliance(
                **{
                    c.name: getattr(mine, c.name)
                    for c in Appliance.__table__.columns
                    if getattr(mine, c.name) is not None
                }
            ),
            _appliance("branch-dns", ca=world.old_ca, remote=True),
        ]

    out = await world.run(**kwargs)

    assert world.ca_after == world.new_pem
    assert out.ca_replaced
    assert any(
        "branch-dns" in w and why in w and "spatium-pair" in w for w in out.warnings
    ), out.warnings


async def test_a_rebuild_with_no_remote_appliance_keeps_the_installs_ca(
    db_session: AsyncSession,
) -> None:
    world = Rebuild(db_session)
    out = await world.run(archive=[_appliance("old-seed", ca=world.old_ca)])
    assert world.ca_after == world.new_pem and out.ca_replaced
    assert not any("spatium-pair" in w for w in out.warnings)
