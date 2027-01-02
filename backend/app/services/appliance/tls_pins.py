"""A CA-signed statement of which TLS certificates the control plane serves (#1219).

Supervisors on remote appliances pin the control plane's TLS certificate on
first contact and verify every later connection against that pin. The Web UI
certificate is not static, though: a self-signed one is re-minted when a
control-plane member joins or the VIP changes (``bootstrap.py``), and an
operator can upload a new one or have ACME renew it. A supervisor that saw a
new certificate cannot tell a rotation from an interception on its own.

This is how it tells: the appliance CA, whose certificate every approved
supervisor already holds (it rides the first heartbeat after approval), signs
the list of certificates the control plane currently serves. A supervisor
that meets an unfamiliar certificate fetches this list over a connection to
THAT certificate, checks the signature against the CA it already trusts, and
re-pins only if the certificate is on the list.

The list is not a secret, so the endpoint serving it is unauthenticated: an
interceptor gains nothing by reading it, and cannot forge one without the CA
key.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import time
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import Encoding
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import ApplianceCA, ApplianceCertificate
from app.services.appliance import k8s
from app.services.appliance.ca import _load_ca_private_key
from app.services.appliance.deployment import read_deployed_cert

#: RSA-PSS over SHA-256, MGF1 SHA-256, salt the length of the digest. Fixed
#: parameters on purpose: the supervisor verifies with exactly these, and a
#: negotiable algorithm is one more thing an interceptor could downgrade.
PIN_SET_ALGORITHM = "rsa-pss-sha256"
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)

#: Rendered empty by the chart next to the api's TLS listener; the supervisor
#: reads it by this name (``cp_tls.SERVED_CERTS_CONFIGMAP``).
SERVED_CERTS_CONFIGMAP = "spatium-appliance-served-certs"
# The supervisor refuses a copy older than a day, like the signed list, so an
# unchanged one is re-stamped this often -- and so is one stamped this far in
# the FUTURE (written while the clock was ahead, #7305), which the supervisor
# refuses once it is more than a day off either way.
_PUBLISH_REFRESH = timedelta(hours=1)

# The endpoint is unauthenticated and building the list reads the TLS Secret
# through the Kubernetes API and signs with the CA key, so a signed list is
# reused for this long rather than letting an anonymous caller turn requests
# into apiserver calls. The cache is keyed on the CA and on the ACTIVE
# ``ApplianceCertificate`` rows (two cheap DB reads per request), so a new
# certificate activated anywhere -- the api, the Celery worker running an ACME
# renewal, the startup bootstrap re-minting a self-signed one -- is listed on
# the very next request. Only a change to the Secret alone (#1215) waits out
# the TTL.
_CACHE_TTL_S = 30.0
# (built_at, key, signed list); a dict entry rather than a rebound global.
_cache: dict[str, tuple[float, tuple[str, frozenset[str]], dict[str, str]]] = {}


def leaf_pem(cert_pem: str) -> str:
    """The FIRST certificate in ``cert_pem`` re-encoded as its own PEM: the
    leaf a supervisor pins, without the chain an uploaded certificate carries."""
    leaf = x509.load_pem_x509_certificates(cert_pem.encode("ascii"))[0]
    return leaf.public_bytes(Encoding.PEM).decode("ascii")


def cert_sha256(cert_pem: str) -> str:
    """SHA-256 of the DER of the FIRST certificate in ``cert_pem`` (the leaf;
    an uploaded or ACME certificate is stored with its chain after it)."""
    leaf = x509.load_pem_x509_certificates(cert_pem.encode("ascii"))[0]
    return hashlib.sha256(leaf.public_bytes(Encoding.DER)).hexdigest()


async def _active_row_certs(db: AsyncSession) -> dict[str, str]:
    """fingerprint -> leaf PEM for every active certificate row."""
    rows = (
        (
            await db.execute(
                select(ApplianceCertificate).where(ApplianceCertificate.is_active.is_(True))
            )
        )
        .scalars()
        .all()
    )
    certs: dict[str, str] = {}
    for row in rows:
        if not row.cert_pem:
            continue
        try:
            certs[cert_sha256(row.cert_pem)] = leaf_pem(row.cert_pem)
        except ValueError:
            # An unparseable row vouches for nothing. It must not 500 the
            # endpoint, or every supervisor loses the ability to re-pin.
            continue
    return certs


async def _deployed_cert() -> tuple[str, str] | None:
    """The certificate in the TLS Secret, listed ALONGSIDE the active row.

    The active ``ApplianceCertificate`` is what the api deploys into the
    cluster-wide TLS Secret; the Secret is what every node's frontend actually
    serves. They differ when something other than the api rewrites the Secret,
    which #1215 does: a k3s restart puts the first-boot certificate back.
    Listing only the row would make a supervisor refuse the certificate every
    node is really serving. Both are written only by the control plane itself,
    so both are safe to vouch for.
    """
    try:
        deployed = await asyncio.to_thread(read_deployed_cert)
    except Exception:  # noqa: BLE001 — the rows still answer without it
        return None
    if deployed is None:
        return None
    try:
        return cert_sha256(deployed[0]), leaf_pem(deployed[0])
    except ValueError:
        return None  # an unparseable Secret vouches for nothing; the rows still count


async def publish_served_certs(db: AsyncSession) -> str:
    """Put the served certificates into the ``spatium-appliance-served-certs``
    ConfigMap, for the supervisors of this cluster's own nodes (#7255).

    The signed list needs the CA key, and a CA the supervisor already holds.
    With the key unreadable (#5169), the CA regenerated, or a backup's CA put
    back, a control-plane node has neither, and before this it was locked out.
    Its supervisor can read its own cluster's Kubernetes API, which it already
    trusts, and takes the certificate from there. Public certificates only.
    A remote appliance runs its own cluster and never sees this object.

    Returns ``published``, ``current`` or why nothing was written.
    """
    certs = await _active_row_certs(db)
    deployed = await _deployed_cert()
    if deployed is not None:
        certs[deployed[0]] = deployed[1]
    if not certs:
        return "no-certs"
    served = "".join(certs[fp] for fp in sorted(certs))
    status, data = await asyncio.to_thread(k8s.get_configmap, SERVED_CERTS_CONFIGMAP)
    if status != 200 or data is None:
        return f"unreadable ({status})"
    now = datetime.now(UTC)
    if data.get("served.pem") == served:
        try:
            if abs(now - datetime.fromisoformat(data["issued_at"])) < _PUBLISH_REFRESH:
                return "current"
        except (KeyError, ValueError, TypeError):
            pass  # no usable stamp: write one
    ok, err = await asyncio.to_thread(
        k8s.patch_configmap,
        SERVED_CERTS_CONFIGMAP,
        {"served.pem": served, "issued_at": now.isoformat()},
    )
    return "published" if ok else f"not written: {err}"


async def signed_pin_set(db: AsyncSession) -> dict[str, str] | None:
    """The served-certificate list, signed by the appliance CA, or None when
    there is no CA yet (nothing has been approved, so no supervisor holds a
    CA to verify with)."""
    ca = await db.get(ApplianceCA, 1)
    if ca is None:
        return None
    certs = await _active_row_certs(db)
    key = (ca.cert_pem, frozenset(certs))
    hit = _cache.get("pin_set")
    if hit is not None and hit[1] == key and time.monotonic() - hit[0] < _CACHE_TTL_S:
        return hit[2]
    deployed = await _deployed_cert()
    if deployed is not None:
        certs[deployed[0]] = deployed[1]
    payload = json.dumps(
        {
            "version": 1,
            "certs_sha256": sorted(certs),
            # #4223: the certificates themselves, so a supervisor whose pin
            # went stale can adopt a vouched one without an https call that
            # fails first. Inside the signed payload, so it is exactly as
            # trustworthy as the fingerprints; an older supervisor ignores it.
            "certs_pem": [certs[fp] for fp in sorted(certs)],
            "issued_at": datetime.now(UTC).isoformat(),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    signature = _load_ca_private_key(ca).sign(payload, _PSS, hashes.SHA256())
    ca_der = x509.load_pem_x509_certificate(ca.cert_pem.encode("ascii")).public_bytes(Encoding.DER)
    signed = {
        "payload": base64.b64encode(payload).decode("ascii"),
        "signature": base64.b64encode(signature).decode("ascii"),
        "algorithm": PIN_SET_ALGORITHM,
        "ca_cert_sha256": hashlib.sha256(ca_der).hexdigest(),
    }
    _cache["pin_set"] = (time.monotonic(), key, signed)
    return signed


def clear_cache() -> None:
    """Forget the cached list (tests). Activation needs no call: the cache is
    keyed on the active rows, so a newly activated certificate misses it."""
    _cache.clear()
