"""Which stored secrets cannot be decrypted with this install's keys (#5169).

Walks the backup rewrap catalogue (``ENCRYPTED_COLUMNS`` and
``JSONB_ENCRYPTED_FIELDS``) and finds the values ``decrypt_str`` refuses.
What leaves this module: counts per ``table.column``, and for each value its
kind, the name of the row holding it and what to do about it (#7259). Never a
value, never ciphertext, never a key.

Each column is checked on at most ``SAMPLE_LIMIT`` rows per call, so the cost
stays bounded on an install with many encrypted rows; a column cut short says
so (``truncated``), and its counts are then a lower bound.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import decrypt_str
from app.services.backup.rewrap import ENCRYPTED_COLUMNS, JSONB_ENCRYPTED_FIELDS, JsonbSecret

SAMPLE_LIMIT = 2000

# How many values are named per column. The counts stay complete past it.
_NAMED_PER_COLUMN = 50

# Columns whose unreadable values raise no warning (#7259): an old password
# history only means a reused password is not recognised.
_NO_WARNING = frozenset({("user", "password_history_encrypted")})

CA_COLUMN = ("appliance_ca", "key_encrypted")


@dataclass(frozen=True)
class _Table:
    """How to name a row of one table in plain words."""

    kind: str
    name_sql: str = "name"
    # Rows nothing will ever read again are not worth a warning.
    where: str = ""


_TABLES: dict[str, _Table] = {
    "acme_client_account": _Table("ACME account", "coalesce(email, directory_url)"),
    "ai_provider": _Table("AI provider"),
    "appliance": _Table("Appliance", "hostname", "state <> 'revoked'"),
    "appliance_ca": _Table("Appliance CA", "''"),
    "appliance_certificate": _Table("Web UI certificate"),
    "audit_forward_target": _Table("Alert and audit forwarding target"),
    "auth_provider": _Table("Authentication provider"),
    "backup_target": _Table("Backup target"),
    "bgp_lg_peer": _Table("BGP Looking Glass peer"),
    "cloud_endpoint": _Table("Cloud connection"),
    "dhcp_server": _Table("DHCP server"),
    "dhcp_server_group": _Table("DHCP server group"),
    "dns_server": _Table("DNS server"),
    "ddi_mirror_target": _Table("DDI mirror connection"),
    "dns_server_group": _Table("DNS server group"),
    "dns_tsig_key": _Table("TSIG key"),
    "docker_host": _Table("Docker connection"),
    "event_subscription": _Table("Webhook"),
    "firewall_feed": _Table("Firewall feed"),
    "fortinet_firewall": _Table("Fortinet connection"),
    "influxdb_target": _Table("InfluxDB target"),
    "kubernetes_cluster": _Table("Kubernetes connection"),
    "meraki_org": _Table("Meraki connection"),
    "netbird_instance": _Table("NetBird connection"),
    "network_device": _Table("Network device"),
    "opnsense_router": _Table("OPNsense connection"),
    "pairing_code": _Table(
        "Pairing code",
        "coalesce(nullif(note, ''), 'ending ' || code_last_two)",
        "revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())",
    ),
    "panos_firewall": _Table("Palo Alto connection"),
    "platform_settings": _Table("Platform settings", "''"),
    "proxmox_node": _Table("Proxmox connection"),
    "tailscale_tenant": _Table("Tailscale connection"),
    "unifi_controller": _Table("UniFi connection"),
    "vsphere_target": _Table("vSphere connection"),
    "user": _Table("User", "username"),
    "wol_calendar": _Table("Wake-on-LAN calendar"),
}

_ENTER_AGAIN = "Edit it and enter the value again."
# These edits merge what was typed into the stored credentials, which fails
# while those cannot be read (#7296), so clear them first.
# The form cannot show the transport, port, HTTPS or VDOM kept with them either.
_CLEAR_THEN_ENTER = (
    "Edit it, choose Clear and Save, then edit it again and enter the credentials. "
    "Check the connection settings beside them too: the form shows its defaults, "
    "not what was stored."
)

# column -> (what the value is called, what to do about it)
_FIELDS: dict[tuple[str, str], tuple[str, str]] = {
    ("acme_client_account", "account_key_encrypted"): (
        "account key",
        "Delete the ACME account on the Certificates page and set it up again. "
        "Saving it again keeps the unreadable key.",
    ),
    ("dns_server", "credentials_encrypted"): ("credentials", _CLEAR_THEN_ENTER),
    ("dhcp_server", "credentials_encrypted"): ("credentials", _CLEAR_THEN_ENTER),
    ("platform_settings", "audit_forward_webhook_url_encrypted"): (
        "older audit webhook address",
        "Settings has no field for it any more. Add a forwarding target for this "
        "webhook, then remove the old value: PUT /api/v1/settings with "
        '{"audit_forward_webhook_url": "", "audit_forward_webhook_auth_header": ""}.',
    ),
    ("platform_settings", "audit_forward_webhook_auth_header_encrypted"): (
        "older audit webhook header",
        "Settings has no field for it any more. Add a forwarding target for this "
        "webhook, then remove the old value: PUT /api/v1/settings with "
        '{"audit_forward_webhook_auth_header": ""}.',
    ),
    ("acme_client_account", "eab_hmac_encrypted"): (
        "external account binding key",
        "Edit the ACME account and enter the binding key from your CA again.",
    ),
    ("appliance", "desired_k3s_join_token_encrypted"): (
        "cluster join token waiting to be sent",
        "Once the node has been joining for 10 minutes, use Clear stuck state on "
        "its row in Fleet, then promote it again.",
    ),
    ("appliance", "k3s_join_token_encrypted"): (
        "cluster join token",
        "Nothing to type: the node sends it again with its next heartbeat.",
    ),
    ("appliance", "kubeconfig_encrypted"): (
        "kubeconfig",
        "Nothing to type: the node sends it again with its next heartbeat.",
    ),
    CA_COLUMN: (
        "private key",
        "Regenerate the appliance CA (Regenerate appliance CA). Appliances cannot "
        "be approved, re-keyed or have their certificates renewed until then.",
    ),
    ("appliance_certificate", "key_encrypted"): (
        "private key",
        "Upload the certificate and its key again, or request a new one, and "
        "activate it. Then delete this one: it stays listed until you do.",
    ),
    ("backup_target", "passphrase_encrypted"): (
        "archive passphrase",
        "Edit the target and enter the passphrase again. Older archives still "
        "need the passphrase they were written with.",
    ),
    ("dhcp_server_group", "ha_peer_credential_encrypted"): (
        "HA peer credential",
        "Make a new one: POST /api/v1/dhcp/server-groups/{id}/ha-peer-credential/rotate "
        "as a superadmin.",
    ),
    ("dns_server_group", "tsig_key_secret_encrypted"): (
        "group transfer key",
        "Edit the server group and, under Group TSIG key, use Rotate. "
        "SpatiumDDI's own servers get the new key by themselves. Its secret is not "
        "shown, so give a server outside SpatiumDDI that used the old one a key of "
        "its own (TSIG Keys).",
    ),
    ("dns_tsig_key", "secret_encrypted"): (
        "secret",
        "Rotate the key and give the new secret to whatever uses it. A key's "
        "secret cannot be edited.",
    ),
    ("firewall_feed", "token_encrypted"): (
        "feed token",
        "Make a new token and put the new feed URL on the firewall.",
    ),
    ("pairing_code", "code_encrypted"): (
        "stored code",
        "Revoke it and create a new pairing code.",
    ),
    ("user", "totp_secret_encrypted"): (
        "two-factor secret",
        "On the Users page, use Reset second factor. The user can then set it "
        "up again. For your own account, ask another superadmin.",
    ),
    ("user", "recovery_codes_encrypted"): (
        "two-factor recovery codes",
        "The user creates new recovery codes under Account. If the two-factor secret "
        "cannot be read either, a superadmin uses Reset second factor on the Users "
        "page.",
    ),
    ("user", "password_history_encrypted"): (
        "password history",
        "Nothing to do; the next password change writes a new one.",
    ),
}

# (table, JSONB column) -> the key that names one entry of a "list" column
_JSONB_ENTRY_NAME: dict[tuple[str, str], tuple[str, str]] = {
    ("platform_settings", "snmp_v3_users"): ("SNMP v3 user", "username"),
    ("platform_settings", "syslog_targets"): ("Syslog target", "host"),
    ("platform_settings", "apt_gpg_keys"): ("APT signing key", "key_id"),
    ("platform_settings", "apt_auth"): ("APT mirror sign-in", "machine"),
}

_JSONB_FIELD_WORDS = {
    "auth_pass_enc": "authentication passphrase",
    "priv_pass_enc": "privacy passphrase",
    "ca_cert_pem": "TLS CA certificate",
    "armoured_text_enc": "key text",
    "password_enc": "password",
}


@dataclass(frozen=True)
class Unreadable:
    """One stored value no configured key opens. Carries no value."""

    kind: str
    name: str
    field: str
    remedy: str
    appliance_ca: bool = False


@dataclass
class Scan:
    # ``[{"column", "unreadable", "total", "truncated"}]``, only columns with
    # at least one unreadable value.
    columns: list[dict[str, object]] = field(default_factory=list)
    # The values that raise a warning, at most ``_NAMED_PER_COLUMN`` a column.
    items: list[Unreadable] = field(default_factory=list)
    # How many values raise a warning (not capped).
    affected: int = 0
    # Columns with more rows than were checked.
    truncated: list[str] = field(default_factory=list)


def _opens(token: bytes) -> bool:
    try:
        decrypt_str(token)
    except ValueError:
        return False
    return True


def _column_label(column: str) -> str:
    return column.removesuffix("_encrypted").replace("_", " ")


def _record(scan: Scan, column: str, total: int, truncated: bool, found: list[Unreadable]) -> None:
    if truncated:
        scan.truncated.append(column)
    if found:
        scan.columns.append(
            {"column": column, "unreadable": len(found), "total": total, "truncated": truncated}
        )


async def _scan_column(db: AsyncSession, scan: Scan, table: str, col: str, limit: int) -> None:
    bare = table.strip(chr(34))
    spec = _TABLES.get(bare) or _Table(bare.replace("_", " "), "id::text")
    label, remedy = _FIELDS.get((bare, col), (_column_label(col), _ENTER_AGAIN))
    where = f" AND {spec.where}" if spec.where else ""
    result = await db.execute(
        text(
            f"SELECT {spec.name_sql}, {col} FROM {table} "  # noqa: S608
            f"WHERE {col} IS NOT NULL{where} LIMIT :n"
        ),
        {"n": limit + 1},
    )
    rows = result.all()
    total = 0
    found: list[Unreadable] = []
    for name, value in rows[:limit]:
        raw = bytes(value)
        if not raw:
            continue  # blanked by the diagnostic scrub, not a key problem
        total += 1
        if not _opens(raw):
            found.append(
                Unreadable(spec.kind, str(name or ""), label, remedy, (bare, col) == CA_COLUMN)
            )
    _record(scan, f"{bare}.{col}", total, len(rows) > limit, found)
    if (bare, col) not in _NO_WARNING:
        scan.affected += len(found)
        scan.items.extend(found[:_NAMED_PER_COLUMN])


async def _scan_jsonb(db: AsyncSession, scan: Scan, spec: JsonbSecret, limit: int) -> None:
    table = _TABLES[spec.table]
    result = await db.execute(
        text(
            f"SELECT {table.name_sql}, {spec.column} FROM {spec.table} "  # noqa: S608
            f"WHERE {spec.column} IS NOT NULL LIMIT :n"
        ),
        {"n": limit + 1},
    )
    rows = result.all()
    total = 0
    found: list[Unreadable] = []
    for row_name, blob in rows[:limit]:
        # (kind, name, field, stored string)
        values: list[tuple[str, str, str, object]] = []
        if spec.shape == "dict" and isinstance(blob, dict):
            values = [
                (table.kind, str(row_name), key.replace("_", " "), value)
                for key, value in blob.items()
                if isinstance(value, str) and value.startswith(spec.prefix)
            ]
        elif spec.shape == "list" and isinstance(blob, list):
            kind, name_key = _JSONB_ENTRY_NAME.get((spec.table, spec.column), (table.kind, "name"))
            values = [
                (kind, str(entry.get(name_key) or ""), _JSONB_FIELD_WORDS.get(key, key), entry[key])
                for entry in blob
                if isinstance(entry, dict)
                for key in spec.keys
                if entry.get(key)
            ]
        for kind, name, label, value in values:
            if not isinstance(value, str) or not value.removeprefix(spec.prefix):
                continue
            total += 1
            if not _opens(value.removeprefix(spec.prefix).encode()):
                found.append(Unreadable(kind, name, label, _ENTER_AGAIN))
    _record(scan, f"{spec.table}.{spec.column}", total, len(rows) > limit, found)
    scan.affected += len(found)
    scan.items.extend(found[:_NAMED_PER_COLUMN])


async def scan_encrypted(db: AsyncSession, *, limit: int = SAMPLE_LIMIT) -> Scan:
    """Check every encrypted column and JSONB field. A query that fails
    raises: a check that did not finish must not read as a clean one."""
    scan = Scan()
    for table, _pk, col in ENCRYPTED_COLUMNS:
        await _scan_column(db, scan, table, col, limit)
        await asyncio.sleep(0)  # decrypting is CPU work; let requests in
    for spec in JSONB_ENCRYPTED_FIELDS:
        await _scan_jsonb(db, scan, spec, limit)
    # The CA first: it is the one that stops appliances being managed.
    scan.items.sort(key=lambda i: not i.appliance_ca)
    return scan


async def undecryptable_secrets(
    db: AsyncSession, *, limit: int = SAMPLE_LIMIT
) -> list[dict[str, object]]:
    """``[{"column": "table.column", "unreadable": n, "total": m, "truncated":
    bool}]``, only for columns with at least one unreadable value. ``total`` is
    the number of values checked (at most ``limit`` rows' worth)."""
    return (await scan_encrypted(db, limit=limit)).columns
