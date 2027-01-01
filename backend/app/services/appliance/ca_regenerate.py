"""Regenerate the appliance CA and re-sign every approved appliance (#5169).

For the case where the stored CA key cannot be decrypted (the original keys are
gone) and nothing can sign: row 1 of ``appliance_ca`` is rewritten in place
with a new CA and every approved appliance's certificate is re-signed from its
stored public key, in ONE commit (the caller's). Supervisors adopt the new
certificate and ``ca-chain.pem`` on their next heartbeat (rig-tested: under one
heartbeat, no re-pairing). A two-phase swap was tried and is worse: supervisors
take the new cert as soon as it exists, but the chain only follows
``appliance_ca``.

Refused while the current CA key still decrypts, unless forced: regenerating a
healthy CA gains nothing and puts every appliance that misses the swap at risk
of needing re-pairing.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance, ApplianceCA
from app.services.appliance import ca as ca_mod
from app.services.appliance.agent_cmd import ONLINE_STALE_SECONDS


class CAKeyStillReadable(Exception):
    """The current CA key decrypts; regenerating needs ``force``."""

    code = "appliance_ca_key_readable"
    message = (
        "The appliance CA private key is readable, so there is nothing to "
        "recover. Regenerating anyway replaces the CA for every appliance; "
        "send force=true only if that is what you intend."
    )

    def detail(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


@dataclass
class RegenerateResult:
    old_fingerprint: str | None
    new_fingerprint: str
    resigned: int
    skipped: int
    # Hostnames of re-signed REMOTE appliances not heard from within
    # ONLINE_STALE_SECONDS. A heartbeat is the only way the new CA reaches
    # them, and they may be unable to verify the connection that carries it.
    # Control-plane nodes are not listed: they follow through their cluster.
    offline: list[str] = field(default_factory=list)
    # Approved rows with no stored public key: nothing to re-sign.
    skipped_hostnames: list[str] = field(default_factory=list)


_CONTROL_PLANE_VARIANTS = ("control-plane", "full-stack", "frontend-core")


def is_control_plane_node(cluster_role: str | None, variant: str | None) -> bool:
    """Whether an appliance row is a node of the control plane's cluster."""
    return cluster_role is not None or variant in _CONTROL_PLANE_VARIANTS


def ca_fingerprint(cert_pem: str) -> str:
    der = x509.load_pem_x509_certificate(cert_pem.encode("ascii")).public_bytes(Encoding.DER)
    return hashlib.sha256(der).hexdigest()


def ca_key_readable(row: ApplianceCA) -> bool:
    try:
        ca_mod._load_ca_private_key(row)
    except ca_mod.ApplianceCAKeyUnreadable:
        return False
    return True


async def regenerate_ca(db: AsyncSession, *, force: bool = False) -> RegenerateResult:
    """Replace the CA and re-sign approved appliances. Caller commits; on any
    exception nothing is committed and the old CA stays.

    Raises :class:`CAKeyStillReadable` when the current key decrypts and
    ``force`` is false."""
    # Row lock: two concurrent regenerates serialize, and the second then sees
    # a readable key and is refused instead of replacing the CA twice.
    old = (
        await db.execute(
            select(ApplianceCA)
            .where(ApplianceCA.id == 1)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if old is not None and not force and ca_key_readable(old):
        raise CAKeyStillReadable()
    old_fp = ca_fingerprint(old.cert_pem) if old is not None else None
    fields = ca_mod.mint_ca_fields()
    if old is None:
        new = ApplianceCA(id=1, **fields)
        db.add(new)
    else:
        new = old
        for name, value in fields.items():
            setattr(new, name, value)
    await db.flush()

    rows = (
        (
            await db.execute(
                select(Appliance)
                .where(Appliance.state == APPLIANCE_STATE_APPROVED)
                .order_by(Appliance.hostname)
            )
        )
        .scalars()
        .all()
    )
    stale_before = datetime.now(UTC) - timedelta(seconds=ONLINE_STALE_SECONDS)
    result = RegenerateResult(old_fp, ca_fingerprint(new.cert_pem), 0, 0)
    for r in rows:
        if not r.public_key_der:
            result.skipped += 1
            result.skipped_hostnames.append(r.hostname)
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
        result.resigned += 1
        if not is_control_plane_node(r.cluster_role, r.appliance_variant) and (
            r.last_seen_at is None or r.last_seen_at < stale_before
        ):
            result.offline.append(r.hostname)
    return result
