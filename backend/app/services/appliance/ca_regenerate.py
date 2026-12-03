"""Regenerate the appliance CA and re-sign every approved appliance (#5169).

For the case where the stored CA key cannot be decrypted (the original keys are
gone) and nothing can sign: a new CA replaces the old row and every approved
appliance's certificate is re-signed from its stored public key, in ONE commit.
Supervisors adopt the new certificate and ``ca-chain.pem`` on their next
heartbeat (rig-tested: under one heartbeat, no re-pairing). A two-phase swap was
tried and is worse: supervisors take the new cert as soon as it exists, but the
chain only follows ``appliance_ca``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance, ApplianceCA
from app.services.appliance import ca as ca_mod


@dataclass
class RegenerateResult:
    old_fingerprint: str | None
    new_fingerprint: str
    resigned: int
    skipped: int


def ca_fingerprint(cert_pem: str) -> str:
    der = x509.load_pem_x509_certificate(cert_pem.encode("ascii")).public_bytes(Encoding.DER)
    return hashlib.sha256(der).hexdigest()


async def regenerate_ca(db: AsyncSession) -> RegenerateResult:
    """Replace the CA and re-sign approved appliances. Caller commits."""
    old = await db.get(ApplianceCA, 1)
    old_fp = ca_fingerprint(old.cert_pem) if old is not None else None
    if old is not None:
        await db.delete(old)
        await db.flush()
    new = await ca_mod.ensure_ca(db)
    rows = (
        (await db.execute(select(Appliance).where(Appliance.state == APPLIANCE_STATE_APPROVED)))
        .scalars()
        .all()
    )
    resigned = skipped = 0
    for r in rows:
        if not r.public_key_der:
            skipped += 1
            continue
        r.cert_pem, r.cert_serial, r.cert_issued_at, r.cert_expires_at = (
            ca_mod.sign_supervisor_cert(
                ca=new,
                appliance_id=r.id,
                public_key_der=r.public_key_der,
                public_key_fingerprint=r.public_key_fingerprint,
                hostname=r.hostname,
            )
        )
        resigned += 1
    return RegenerateResult(old_fp, ca_fingerprint(new.cert_pem), resigned, skipped)
