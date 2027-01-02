"""Validation for an operator-supplied CA bundle on a destination (#5701).

A bundle is public material and is stored and shown in the clear, so anything
that is not a certificate is refused, above all a private key pasted by
mistake. Error messages never repeat the value.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from cryptography import x509

from app.services.backup.targets.base import DestinationConfigError
from app.services.backup.targets.scp import _pem_lost_its_line_breaks

MAX_CA_BUNDLE_CHARS = 64 * 1024

_BLOCK_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----\s.*?-----END \1-----", re.DOTALL)


def parse_ca_bundle(
    value: str, *, field: str = "ca_bundle", now: datetime | None = None
) -> list[x509.Certificate]:
    """The certificates in ``value``, or :class:`DestinationConfigError`.

    At least one must be valid now. A bundle that also carries an expired one
    is accepted: that is what a CA rotation looks like.
    """
    now = now or datetime.now(UTC)
    if len(value) > MAX_CA_BUNDLE_CHARS:
        raise DestinationConfigError(f"'{field}' is larger than {MAX_CA_BUNDLE_CHARS // 1024} KiB")
    if "PRIVATE KEY" in value:
        raise DestinationConfigError(
            f"'{field}' contains a private key: paste the CA certificate only, and treat "
            "that key as exposed if it left your machine"
        )
    text = value.replace("\r\n", "\n").strip()
    if _pem_lost_its_line_breaks(text):
        raise DestinationConfigError(
            f"'{field}' lost its line breaks: paste the certificate file as it is, one line "
            "per line"
        )
    blocks = list(_BLOCK_RE.finditer(text))
    if not blocks or _BLOCK_RE.sub("", text).strip():
        raise DestinationConfigError(
            f"'{field}' must hold PEM certificates only (-----BEGIN CERTIFICATE----- … "
            "-----END CERTIFICATE-----), with nothing else between them"
        )
    certs: list[x509.Certificate] = []
    for number, block in enumerate(blocks, start=1):
        if block.group(1) != "CERTIFICATE":
            raise DestinationConfigError(
                f"'{field}' block {number} is a {block.group(1)!r}, not a certificate"
            )
        try:
            certs.append(x509.load_pem_x509_certificate(block.group(0).encode("ascii")))
        except (ValueError, UnicodeEncodeError) as exc:
            raise DestinationConfigError(
                f"'{field}' certificate {number} could not be read: check that it was "
                "copied whole, with its line breaks"
            ) from exc
    if not any(c.not_valid_before_utc <= now <= c.not_valid_after_utc for c in certs):
        latest = max(c.not_valid_after_utc for c in certs)
        if latest < now:
            raise DestinationConfigError(
                f"'{field}': every certificate has expired (the latest on {latest:%Y-%m-%d})"
            )
        earliest = min(c.not_valid_before_utc for c in certs)
        raise DestinationConfigError(
            f"'{field}': no certificate is valid yet (the earliest from {earliest:%Y-%m-%d})"
        )
    return certs


def valid_until(certs: list[x509.Certificate], *, now: datetime | None = None) -> datetime:
    """When the first of the currently valid certificates expires."""
    now = now or datetime.now(UTC)
    return min(
        c.not_valid_after_utc
        for c in certs
        if c.not_valid_before_utc <= now <= c.not_valid_after_utc
    )
