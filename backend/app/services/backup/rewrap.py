"""Cross-install secret rewrap for restore (issue #117 Phase 2).

When an operator restores an archive on an install whose
``SECRET_KEY`` differs from the one in ``secrets.enc``, every
Fernet-encrypted column in the database still carries the source
install's ciphertext — readable only with the source key, which
isn't on disk anywhere. Without rewrap, the operator has to
manually copy the recovered ``SECRET_KEY`` into the destination's
``.env`` and restart everything; otherwise integration creds /
auth-provider secrets / TSIG keys / etc. all fail to decrypt.

This module runs after the data-replay phase of restore. It:

1. Builds two ``Fernet`` instances using the same derivation
   logic as :mod:`app.core.crypto` — one from the source install's
   key (recovered from ``secrets.enc``), one from the local
   install's key.
2. Bails early when the keys are identical (same-install
   restore — no rewrap needed).
3. For every (table, column) in :data:`ENCRYPTED_COLUMNS`,
   walks every non-null row, decrypts with the source key,
   re-encrypts with the destination key, UPDATEs the row.
4. Walks every JSONB-embedded Fernet string listed in
   :data:`JSONB_ENCRYPTED_FIELDS` — the ``__enc__:`` fields inside
   ``backup_target.config`` plus the SNMPv3 passphrases, syslog TLS
   CAs, APT GPG keys and private-mirror passwords on
   ``platform_settings``. Those are JSON strings rather than
   ``LargeBinary`` columns, so the column sweep cannot see them.

Idempotency: if a row is already encrypted with the destination
key (rewrap re-run, or a row created post-restore via the API),
``InvalidToken`` from the source-key attempt is swallowed and we
verify against the dest key — already-rewrapped rows count as
``skipped_idempotent``, not failures. Rows that decrypt with
neither key are logged as ``failed`` and left untouched; the
restore still succeeds, the operator gets a count.

The rewrap opens its own asyncpg connection rather than reusing
the SQLAlchemy engine — the restore phase disposes that engine
on purpose (so psql / pg_restore can run unobstructed), and this
runs immediately after that disposal. A short-lived asyncpg
connection avoids reviving the pool prematurely.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import asyncpg
import structlog
from cryptography.fernet import Fernet, InvalidToken

from app.core.safe_fetch import CREDENTIAL_MASK, mask_url_credentials
from app.services.appliance.apt import mask_proxy_url, mask_source_uris
from app.services.forward_secrets import url_display

logger = structlog.get_logger(__name__)

# All (table, primary_key_column, encrypted_bytes_column) triples in the
# schema. Sorted alphabetically by table for diffability.
#
# Kept explicit rather than auto-discovered, so that adding a
# Fernet-encrypted column is a deliberate review decision — but
# ``test_rewrap_covers_every_encrypted_column`` asserts this list matches
# the mapped metadata exactly, because "explicit" only works if drift is
# caught. It wasn't: this list covered 21 of 47 columns and named one
# table that does not exist, so a cross-install restore silently left
# every other credential encrypted under the SOURCE key (#781). On an
# appliance that is every restore, since firstboot mints fresh keys.
ENCRYPTED_COLUMNS: tuple[tuple[str, str, str], ...] = (
    ("acme_client_account", "id", "account_key_encrypted"),
    ("acme_client_account", "id", "eab_hmac_encrypted"),
    ("ai_provider", "id", "api_key_encrypted"),
    ("api_token", "id", "successor_secret_encrypted"),
    ("appliance", "id", "desired_k3s_join_token_encrypted"),
    ("appliance", "id", "k3s_join_token_encrypted"),
    ("appliance", "id", "kubeconfig_encrypted"),
    ("appliance_ca", "id", "key_encrypted"),
    ("appliance_certificate", "id", "key_encrypted"),
    ("audit_forward_target", "id", "auth_header_encrypted"),
    ("audit_forward_target", "id", "smtp_password_encrypted"),
    ("audit_forward_target", "id", "url_encrypted"),
    ("auth_provider", "id", "secrets_encrypted"),
    ("backup_target", "id", "passphrase_encrypted"),
    ("bgp_lg_peer", "id", "md5_password_encrypted"),
    ("cloud_endpoint", "id", "credentials_encrypted"),
    ("dhcp_server", "id", "credentials_encrypted"),
    ("dhcp_server_group", "id", "ha_peer_credential_encrypted"),
    ("dns_server", "id", "api_key_encrypted"),
    ("dns_server", "id", "credentials_encrypted"),
    ("ddi_mirror_target", "id", "password_encrypted"),
    ("dns_server_group", "id", "tsig_key_secret_encrypted"),
    ("dns_tsig_key", "id", "secret_encrypted"),
    ("docker_host", "id", "client_key_encrypted"),
    ("event_subscription", "id", "headers_encrypted"),
    ("event_subscription", "id", "previous_secret_encrypted"),
    ("event_subscription", "id", "secret_encrypted"),
    ("firewall_feed", "id", "token_encrypted"),
    ("fortinet_firewall", "id", "api_token_encrypted"),
    ("influxdb_target", "id", "password_encrypted"),
    ("influxdb_target", "id", "token_encrypted"),
    ("kubernetes_cluster", "id", "token_encrypted"),
    ("meraki_org", "id", "api_key_encrypted"),
    ("meraki_org", "id", "block_sync_api_key_encrypted"),
    ("netbird_instance", "id", "api_key_encrypted"),
    ("network_device", "id", "community_encrypted"),
    ("network_device", "id", "v3_auth_key_encrypted"),
    ("network_device", "id", "v3_priv_key_encrypted"),
    ("opnsense_router", "id", "api_secret_encrypted"),
    ("opnsense_router", "id", "block_sync_api_secret_encrypted"),
    ("pairing_code", "id", "code_encrypted"),
    ("panos_firewall", "id", "api_key_encrypted"),
    ("panos_firewall", "id", "block_sync_api_key_encrypted"),
    ("platform_settings", "id", "audit_forward_webhook_auth_header_encrypted"),
    ("platform_settings", "id", "audit_forward_webhook_url_encrypted"),
    ("platform_settings", "id", "fingerbank_api_key_encrypted"),
    ("platform_settings", "id", "snmp_community_encrypted"),
    ("proxmox_node", "id", "token_secret_encrypted"),
    ("tailscale_tenant", "id", "api_key_encrypted"),
    ("unifi_controller", "id", "api_key_encrypted"),
    ("unifi_controller", "id", "block_sync_api_key_encrypted"),
    ("unifi_controller", "id", "block_sync_password_encrypted"),
    ("unifi_controller", "id", "block_sync_username_encrypted"),
    ("vsphere_target", "id", "password_encrypted"),
    ("unifi_controller", "id", "password_encrypted"),
    ("unifi_controller", "id", "username_encrypted"),
    ('"user"', "id", "password_history_encrypted"),
    ('"user"', "id", "recovery_codes_encrypted"),
    ('"user"', "id", "totp_secret_encrypted"),
    ("wol_calendar", "id", "password_encrypted"),
)

# The same prefix the ``backup_target.config`` JSONB serializer
# stamps on every Fernet-wrapped field (see
# :mod:`app.services.backup.targets.secrets_config`). Anything
# else inside the config blob is plaintext and stays put.
_ENC_PREFIX = "__enc__:"


@dataclass(frozen=True)
class JsonbSecret:
    """One JSONB location holding Fernet ciphertext as a STRING.

    The second storage convention for secrets in this schema, and the
    one #781's first pass was structurally blind to: these are not
    ``LargeBinary`` columns and their names do not end in
    ``_encrypted``, so a sweep of the mapped metadata cannot see them.
    They still fail exactly the same way — a cross-install restore
    leaves them readable only with the source key, which on an
    appliance is gone the moment the box is reimaged.

    ``shape``:

    * ``"list"``  — the column is a JSON array of objects, and each
      key in ``keys`` on each object may hold ciphertext.
    * ``"dict"``  — the column is a single JSON object, and EVERY
      string value carrying ``prefix`` is ciphertext (``keys`` unused).

    ``prefix`` is stripped before decrypt and restored after encrypt.
    Empty means the value is bare Fernet output, which is what the
    ``platform_settings`` writers emit (``encrypt_str(...).decode()``).
    """

    table: str
    pk_col: str
    column: str
    shape: str
    keys: tuple[str, ...] = ()
    prefix: str = ""


# Every JSONB-embedded secret in the schema. Hand-maintained like
# ENCRYPTED_COLUMNS, and guarded the same way — ``test_rewrap_jsonb.py``
# fails when a new ``encrypt_str(...).decode(...)`` call site appears
# anywhere in the app without being registered here, because that idiom
# IS the act of embedding Fernet ciphertext in a JSON-friendly field.
JSONB_ENCRYPTED_FIELDS: tuple[JsonbSecret, ...] = (
    # Driver credentials (S3 secret_access_key, SCP private_key, Azure
    # account_key, …). The row's own ``passphrase_encrypted`` column is
    # covered by ENCRYPTED_COLUMNS; these are separate.
    JsonbSecret("backup_target", "id", "config", shape="dict", prefix=_ENC_PREFIX),
    # SNMPv3 auth/priv passphrases (#153).
    JsonbSecret(
        "platform_settings",
        "id",
        "snmp_v3_users",
        shape="list",
        keys=("auth_pass_enc", "priv_pass_enc"),
    ),
    # Syslog-forwarder TLS CA bundles (#159).
    JsonbSecret("platform_settings", "id", "syslog_targets", shape="list", keys=("ca_cert_pem",)),
    # APT armoured GPG key text + private-mirror passwords (#155).
    JsonbSecret(
        "platform_settings", "id", "apt_gpg_keys", shape="list", keys=("armoured_text_enc",)
    ),
    JsonbSecret("platform_settings", "id", "apt_auth", shape="list", keys=("password_enc",)),
)


@dataclass
class RewrapOutcome:
    """Per-restore counters surfaced to the operator + audit row."""

    same_install: bool = False
    rewrapped_rows: int = 0
    skipped_idempotent_rows: int = 0
    failed_rows: int = 0
    rewrapped_jsonb_fields: int = 0
    columns_visited: int = 0
    failures: list[dict[str, Any]] = field(default_factory=list)
    # True when the walk stopped early. The counters above then describe
    # what DID get rewrapped before the abort — the credential store is
    # half-migrated, which is materially different from "nothing happened"
    # and is the state the operator has to act on (#781).
    aborted: bool = False


class _KeyRing:
    """Fernet-compatible view of a key pair, in :func:`app.core.crypto._fernet`
    order: ``encrypt`` uses the first key, ``decrypt`` tries each."""

    def __init__(self, *fernets: Fernet) -> None:
        self._fernets = fernets

    def encrypt(self, data: bytes) -> bytes:
        return self._fernets[0].encrypt(data)

    def decrypt(self, token: bytes) -> bytes:
        for f in self._fernets:
            try:
                return f.decrypt(token)
            except InvalidToken:
                continue
        raise InvalidToken


def _fernet_from_keys(
    secret_key: str, credential_encryption_key: str, *, defer_dedicated_writes: bool = False
) -> _KeyRing:
    """Build a key ring using the same precedence rules as
    :func:`app.core.crypto._fernet`: a dedicated ``credential_encryption_key``
    encrypts and is tried first, and the key derived from ``secret_key``
    (SHA-256) is always a read fallback (#1358: values written before the
    dedicated key was configured are still under it). With no usable
    dedicated key the derived one does both. ``defer_dedicated_writes``
    mirrors crypto.py during the rollout that introduced the dedicated key:
    the derived key encrypts and the dedicated one is only read.
    """
    digest = hashlib.sha256((secret_key or "").encode()).digest()
    derived = Fernet(base64.urlsafe_b64encode(digest))
    raw = (credential_encryption_key or "").strip()
    if raw:
        try:
            dedicated = Fernet(raw.encode())
            if defer_dedicated_writes:
                return _KeyRing(derived, dedicated)
            return _KeyRing(dedicated, derived)
        except (ValueError, Exception):  # noqa: BLE001
            # Mirrors crypto.py: malformed explicit key → fall back
            # to the derived key so the install still functions.
            pass
    return _KeyRing(derived)


def _keys_identical(
    source_secret: str,
    source_cred: str,
    dest_secret: str,
    dest_cred: str,
) -> bool:
    """Return True when the source + destination key rings would produce
    identical decryption results, so there is nothing to rewrap.

    The dedicated key takes precedence over the derived one (as in
    crypto.py), but the derived key is also a read fallback whenever a
    dedicated one is set (#1358), so two installs sharing a dedicated key but
    not ``SECRET_KEY`` are NOT identical: values still under the old derived
    key would be orphaned.
    """
    src_cred = (source_cred or "").strip()
    dst_cred = (dest_cred or "").strip()
    if src_cred or dst_cred:
        return src_cred == dst_cred and _derived_b64(source_secret) == _derived_b64(dest_secret)
    return _derived_b64(source_secret) == _derived_b64(dest_secret)


def _derived_b64(secret_key: str) -> str:
    digest = hashlib.sha256((secret_key or "").encode()).digest()
    return base64.urlsafe_b64encode(digest).decode()


def _rewrap_value(source: _KeyRing, dest: _KeyRing, ciphertext: bytes) -> tuple[bytes | None, str]:
    """Decrypt ``ciphertext`` with the source key and re-encrypt
    with the destination key. Returns:

    * ``(new_ciphertext, "rewrapped")`` on success.
    * ``(None, "idempotent")`` when the source key fails but the
      destination key already decrypts the value — this row is
      already rewrapped (a re-run, or it was created post-restore).
    * ``(None, "failed:<short reason>")`` when neither key works —
      the row is left untouched and the failure is counted.
    """
    try:
        plaintext = source.decrypt(ciphertext)
    except InvalidToken:
        # Maybe already rewrapped — confirm by trying the dest key.
        try:
            dest.decrypt(ciphertext)
            return None, "idempotent"
        except InvalidToken:
            return None, "failed:not-decryptable-with-either-key"
    try:
        return dest.encrypt(plaintext), "rewrapped"
    except Exception as exc:  # noqa: BLE001
        return None, f"failed:re-encrypt:{exc}"


# Machine identity in the exclude-secrets diagnostic scrub.
#
# These are scrubbed like every other secret, but NOT to an empty bytea:
# that satisfies NOT NULL, so the restore succeeds and the install is then
# broken for good — ``ensure_ca`` returns the existing row without
# regenerating, and every approval fails on ``decrypt_str(b"")`` (#781).
# Each is instead written in the shape its reader already treats as
# "absent, regenerate":
#
# * ``appliance_ca`` rows are left out of the archive entirely. The CA is a
#   lazily-created singleton, so ``ensure_ca`` mints a fresh one on the next
#   approval; supervisors approved against the old CA re-key against it.
# * The k3s join tokens, the cluster kubeconfig and a persistent pairing
#   code's reveal are written as NULL — every reader tests ``is None``, the
#   supervisor re-reports the kubeconfig and join token on its heartbeat,
#   and a code with no reveal is simply not revealable.
# * ``acme_client_account.account_key_encrypted`` is NOT NULL and keeps the
#   empty-bytea placeholder; the ACME orchestrator mints a new account key
#   (and re-registers) when it finds one empty.
SCRUB_OMITTED_TABLES: frozenset[str] = frozenset(
    {
        "appliance_ca",
        # #4738 — digests of a previous agent key; a restore drops them anyway.
        "agent_psk_overlap",
    }
)

SCRUB_NULLED_ENCRYPTED_COLUMNS: frozenset[tuple[str, str]] = frozenset(
    {
        ("appliance", "k3s_join_token_encrypted"),
        ("appliance", "desired_k3s_join_token_encrypted"),
        ("appliance", "kubeconfig_encrypted"),
        ("pairing_code", "code_encrypted"),
        # #4738 — optional rotation state; readers test for None.
        ("api_token", "successor_secret_encrypted"),
        ("event_subscription", "previous_secret_encrypted"),
    }
)


# Stored digests of a credential. Not Fernet, so nothing above covers them,
# and a digest of a low-entropy secret (a password, an 8-digit pairing code)
# is as good as the secret to anyone holding the archive. ``"null"`` writes
# NULL — what the reader treats as "no credential set". ``"unmatchable"``
# writes a fresh value no credential hashes to, for NOT NULL / UNIQUE
# columns: the token, session or code simply stops working (agents
# re-bootstrap from their PSK on the resulting 401).
SCRUB_CREDENTIAL_DIGEST_COLUMNS: dict[tuple[str, str], str] = {
    ("user", "hashed_password"): "null",
    ("appliance", "session_token_hash"): "null",
    ("api_token", "token_hash"): "unmatchable",
    # #4738 — a fingerprint of the agent's pre-shared key; NULL reads as "not
    # reported" until the next heartbeat.
    ("dns_server", "agent_key_id"): "null",
    ("dhcp_server", "agent_key_id"): "null",
    ("looking_glass_collector", "agent_key_id"): "null",
    ("user_session", "refresh_token_hash"): "unmatchable",
    ("pairing_code", "code_hash"): "unmatchable",
    ("acme_account", "password_hash"): "unmatchable",
    ("dns_server", "agent_jwt_hash"): "unmatchable",
    ("dhcp_server", "agent_token_hash"): "unmatchable",
    ("looking_glass_collector", "agent_token_hash"): "unmatchable",
}


# Plaintext copies of a secret that an expand/contract migration has moved
# into an ``*_encrypted`` column but not yet dropped (#296): unmapped, unread
# by the application, and still holding the pre-upgrade value. They are not
# Fernet tokens, so nothing above covers them, and an "exclude secrets"
# diagnostic archive must still not carry them. The scrubber writes NULL.
# Remove an entry in the release whose contract migration drops the column.
LEGACY_PLAINTEXT_SECRET_COLUMNS: frozenset[tuple[str, str]] = frozenset(
    {
        # #1364 — moved to ``tsig_key_secret_encrypted``.
        ("dns_server_group", "tsig_key_secret"),
        # #1579 — moved to ``headers_encrypted``. JSONB, not text, but
        # the scrubber writes NULL for these columns either way, which
        # a nullable JSONB column accepts.
        ("event_subscription", "headers"),
    }
)


# Credentials an operator types INSIDE a value that is kept in clear: an
# address (login, token in the path or query) or a header line, in a plain
# column or a JSON config. Nothing above covers them, so the "exclude secrets"
# scrub writes each through the mask its own reads use, or one like it: the
# host stays readable, the credential part does not. A full archive is not
# touched.
#
# A restored masked value is not the real address. What fetches or posts to the
# five kinds an install authenticates by the address itself (blocklist feed,
# webhook, calendar, ``https_put`` target, APT proxy / source) refuses it, see
# :func:`app.services.forward_secrets.is_masked_address`.
#
# A new URL-like or header-like column goes here or into
# :data:`HARMLESS_ADDRESS_COLUMNS`; ``test_backup_plain_values.py`` fails on one
# that is in neither.

# ``(value, row) -> masked``. ``value`` is the column's text, or the decoded
# document when ``is_json``. ``row`` is the COPY row as column name -> raw text.
# A ``None`` result is written as NULL.
PlainMask = Callable[[Any, Mapping[str, str]], Any]


@dataclass(frozen=True)
class PlainCredential:
    table: str
    column: str
    mask: PlainMask
    is_json: bool = False


def _mask_address(value: str, _row: Mapping[str, str]) -> str:
    """Userinfo and credential-named query values; an address without them is
    returned as written."""
    return mask_url_credentials(value)


def _host_only(value: str, _row: Mapping[str, str]) -> str:
    """For an address whose path or query IS the credential."""
    return url_display(value)


def _mask_proxy(value: str, _row: Mapping[str, str]) -> str:
    return mask_proxy_url(value)


def _mask_apt_sources(value: Any, _row: Mapping[str, str]) -> Any:
    return mask_source_uris(value) if isinstance(value, list) else value


def _drop_if_credentialed(value: str, _row: Mapping[str, str]) -> str | None:
    """A pending image download: with its credential masked it could only
    fail, and the request is made again by scheduling it."""
    return value if mask_url_credentials(value) == value else None


def _mask_header_lines(value: str) -> str:
    """``Name: value`` lines with every value masked, the names kept."""
    out = []
    for line in value.splitlines():
        name, sep, rest = line.partition(":")
        if not line.strip():
            out.append(line)
        elif sep:
            out.append(f"{name}: {CREDENTIAL_MASK}" if rest.strip() else line)
        else:
            out.append(CREDENTIAL_MASK)
    return "\n".join(out)


# The keys of ``backup_target.config`` this masks; every other non-secret
# field of a backup driver is a name, a path or a flag.
BACKUP_CONFIG_ADDRESS_KEYS: frozenset[str] = frozenset({"url", "endpoint_url", "extra_headers"})


def _mask_backup_config(value: Any, row: Mapping[str, str]) -> Any:
    if not isinstance(value, dict):
        return value
    kind = row.get("kind")
    out = dict(value)
    for key in BACKUP_CONFIG_ADDRESS_KEYS:
        text = out.get(key)
        if not isinstance(text, str) or not text:
            continue
        if key == "extra_headers":
            out[key] = _mask_header_lines(text)
        elif kind == "https_put" and key == "url":
            # A presigned or per-repository URL: path and query are the access.
            out[key] = url_display(text)
        elif kind == "git_repo" and not (
            text.startswith(("http://", "https://")) or urlsplit(text).password
        ):
            # ``ssh://git@host/repo``: the user name is not a credential.
            continue
        else:
            out[key] = mask_url_credentials(text)
    return out


PLAIN_CREDENTIAL_VALUES: tuple[PlainCredential, ...] = (
    PlainCredential("acme_client_account", "directory_url", _mask_address),
    PlainCredential("acme_order", "directory_url", _mask_address),
    PlainCredential("ai_provider", "base_url", _mask_address),
    PlainCredential("appliance", "desired_slot_image_url", _drop_if_credentialed),
    PlainCredential("backup_target", "config", _mask_backup_config, is_json=True),
    PlainCredential("dhcp_server", "desired_slot_image_url", _drop_if_credentialed),
    PlainCredential("dhcp_server", "ha_peer_url", _mask_address),
    PlainCredential("dns_blocklist", "feed_url", _mask_address),
    PlainCredential("dns_server", "desired_slot_image_url", _drop_if_credentialed),
    PlainCredential("docker_host", "endpoint", _mask_address),
    PlainCredential("event_subscription", "url", _host_only),
    PlainCredential("influxdb_target", "url", _mask_address),
    PlainCredential("kubernetes_cluster", "api_server_url", _mask_address),
    PlainCredential("meraki_org", "base_url", _mask_address),
    PlainCredential("netbird_instance", "api_url", _mask_address),
    PlainCredential("platform_settings", "app_base_url", _mask_address),
    PlainCredential("platform_settings", "apt_proxy_http", _mask_proxy),
    PlainCredential("platform_settings", "apt_proxy_https", _mask_proxy),
    PlainCredential("platform_settings", "apt_sources", _mask_apt_sources, is_json=True),
    PlainCredential("wol_calendar", "url", _host_only),
)


# URL-like or header-like by NAME, with why the value carries no credential.
# Encrypted and legacy-plaintext columns are on their own lists above.
HARMLESS_ADDRESS_COLUMNS: dict[tuple[str, str], str] = {
    ("acme_client_account", "account_url"): "issued by the CA, not a credential",
    ("acme_order", "order_url"): "issued by the CA, not a credential",
    ("acme_order", "finalize_url"): "issued by the CA, not a credential",
    ("alert_event", "delivered_webhook"): "a flag",
    ("alert_rule", "notify_webhook"): "a flag",
    ("appliance", "desired_k3s_server_url"): "the cluster address the control plane writes",
    ("audit_forward_target", "webhook_flavor"): "an enum",
    ("audit_forward_target", "smtp_security"): "an enum",
    ("ddi_mirror_target", "base_url"): "the API refuses a credential, path or query in it",
    ("dhcp_pxe_arch_match", "boot_file_url_v6"): "handed to every DHCP client that asks",
    ("dns_blocklist", "feed_format"): "an enum",
    ("dns_blocklist", "feed_wildcard_mode"): "an enum",
    ("dns_blocklist", "feed_entries_are_wildcard"): "a flag",
    ("dns_blocklist", "feed_parse_skipped"): "counters",
    ("dnsbl_list", "homepage_url"): "a public home page",
    ("network_device", "v3_security_name"): "an SNMPv3 user name",
    ("network_device", "v3_security_level"): "an enum",
    ("platform_settings", "latest_release_url"): "the public release page",
    ("platform_settings", "audit_forward_webhook_enabled"): "a flag",
    ("platform_settings", "apt_proxy_no_proxy"): "a list of host names",
    ("platform_settings", "snmp_allowed_sources"): "a list of networks",
    ("platform_settings", "trusted_proxy_cidrs"): "a list of networks",
}


def redactable_columns() -> tuple[tuple[str, str, str], ...]:
    """ENCRYPTED_COLUMNS the diagnostic scrub blanks to an empty bytea.

    Every encrypted column is scrubbed; this is all of them except the
    machine identity written as NULL or left out (see above), which takes
    a different shape so the restored install regenerates it.
    """
    return tuple(
        (table, pk, column)
        for table, pk, column in ENCRYPTED_COLUMNS
        if (table.strip('"'), column) not in SCRUB_NULLED_ENCRYPTED_COLUMNS
        and table.strip('"') not in SCRUB_OMITTED_TABLES
    )


async def rewrap_secrets(
    *,
    db_url: str,
    source_secret_key: str,
    source_credential_key: str,
    dest_secret_key: str,
    dest_credential_key: str,
    dest_defer_dedicated_writes: bool = False,
) -> RewrapOutcome:
    """Walk every Fernet-encrypted column + every JSONB-embedded Fernet
    string, rewrapping each value from ``source`` to ``dest``.

    No-ops cleanly when the source + destination keys are identical
    (same-install restore — counters return zero, ``same_install``
    flag set).
    """
    outcome = RewrapOutcome()
    if _keys_identical(
        source_secret_key,
        source_credential_key,
        dest_secret_key,
        dest_credential_key,
    ):
        outcome.same_install = True
        return outcome

    source_fernet = _fernet_from_keys(source_secret_key, source_credential_key)
    dest_fernet = _fernet_from_keys(
        dest_secret_key,
        dest_credential_key,
        defer_dedicated_writes=dest_defer_dedicated_writes,
    )

    # asyncpg uses ``postgresql://`` (or ``postgres://``) URLs —
    # SQLAlchemy's ``postgresql+asyncpg://`` is unparseable. Strip
    # the dialect suffix.
    pg_url = db_url.replace("postgresql+asyncpg://", "postgresql://", 1)

    # Every per-column rewrap commits on its own, so an abort part-way
    # through leaves the credential store HALF-migrated: the columns
    # already walked are under the destination key, the rest are still
    # under the source key. Returning the partial outcome rather than
    # raising is what makes that state reportable — the caller used to
    # discard the accumulated counters and substitute a fresh
    # ``RewrapOutcome()``, so the audit row claimed ``rewrapped_rows=0``
    # on a database where dozens of columns had in fact been rewrapped
    # (#781). ``aborted=True`` plus real counters is the honest answer.
    try:
        conn = await asyncpg.connect(dsn=pg_url)
    except Exception as exc:  # noqa: BLE001
        outcome.aborted = True
        outcome.failures.append({"reason": f"rewrap-aborted: connect failed: {exc}"})
        logger.error("backup_rewrap_connect_failed", error=str(exc))
        return outcome

    try:
        for table, pk_col, enc_col in ENCRYPTED_COLUMNS:
            outcome.columns_visited += 1
            await _rewrap_column(
                conn=conn,
                table=table,
                pk_col=pk_col,
                enc_col=enc_col,
                source=source_fernet,
                dest=dest_fernet,
                outcome=outcome,
            )
        # Then the JSONB-embedded secrets. These are a SECOND storage
        # convention — Fernet ciphertext as a JSON string rather than a
        # LargeBinary column — so nothing that sweeps the mapped metadata
        # can find them, and the first pass at #781 missed all of them.
        for spec in JSONB_ENCRYPTED_FIELDS:
            outcome.columns_visited += 1
            await _rewrap_jsonb_field(
                conn=conn,
                spec=spec,
                source=source_fernet,
                dest=dest_fernet,
                outcome=outcome,
            )
    except Exception as exc:  # noqa: BLE001
        outcome.aborted = True
        outcome.failures.append(
            {
                "reason": f"rewrap-aborted: {exc}",
                "columns_visited": outcome.columns_visited,
                "columns_total": len(ENCRYPTED_COLUMNS) + len(JSONB_ENCRYPTED_FIELDS),
            }
        )
        logger.error(
            "backup_rewrap_aborted",
            error=str(exc),
            columns_visited=outcome.columns_visited,
            rewrapped_rows=outcome.rewrapped_rows,
        )
    finally:
        await conn.close()

    return outcome


async def _rewrap_column(
    *,
    conn: asyncpg.Connection,
    table: str,
    pk_col: str,
    enc_col: str,
    source: _KeyRing,
    dest: _KeyRing,
    outcome: RewrapOutcome,
) -> None:
    """Rewrap every non-null value in one column. The whole
    column's batch runs inside a transaction so a mid-table crash
    leaves a consistent set of rewrapped + untouched rows rather
    than a half-rewrapped table.
    """
    # ``length`` filter skips the empty-bytes default columns
    # (Docker / Tailscale / UniFi / Proxmox carry empty bytea
    # defaults instead of NULL for newly-added rows).
    query = (
        f"SELECT {pk_col}, {enc_col} FROM {table} "
        f"WHERE {enc_col} IS NOT NULL AND length({enc_col}) > 0"
    )
    try:
        rows = await conn.fetch(query)
    except asyncpg.UndefinedTableError:
        # Table doesn't exist on this install — possible if the
        # operator restored from a feature module they don't have
        # enabled. Skip cleanly.
        logger.info("rewrap_table_missing", table=table, column=enc_col)
        return
    except asyncpg.UndefinedColumnError:
        # Column doesn't exist on this install — same reason.
        logger.info("rewrap_column_missing", table=table, column=enc_col)
        return

    if not rows:
        return

    async with conn.transaction():
        for row in rows:
            pk = row[pk_col.strip('"')]
            ciphertext = bytes(row[enc_col])
            new_value, status = _rewrap_value(source, dest, ciphertext)
            if status == "rewrapped":
                # Compare-and-swap on the value read (#1358): the rotation
                # runs with the stack up, so the app may have written a new
                # credential since the SELECT. Overwriting it would silently
                # put the OLD secret back; a value the app wrote is already
                # under a key every reader has, so leaving it is correct.
                updated = await conn.execute(
                    f"UPDATE {table} SET {enc_col} = $1 WHERE {pk_col} = $2 AND {enc_col} = $3",
                    new_value,
                    pk,
                    ciphertext,
                )
                if updated.endswith(" 0"):
                    outcome.skipped_idempotent_rows += 1
                    continue
                outcome.rewrapped_rows += 1
            elif status == "idempotent":
                outcome.skipped_idempotent_rows += 1
            else:
                outcome.failed_rows += 1
                # Track the first ten so the audit row has a
                # debuggable shape without ballooning to thousands
                # of entries on a pathological install.
                if len(outcome.failures) < 10:
                    outcome.failures.append(
                        {
                            "table": table.strip('"'),
                            "column": enc_col,
                            "pk": str(pk),
                            "reason": status,
                        }
                    )
                logger.warning(
                    "rewrap_row_failed",
                    table=table.strip('"'),
                    column=enc_col,
                    pk=str(pk),
                    reason=status,
                )


async def _rewrap_jsonb_field(
    *,
    conn: asyncpg.Connection,
    spec: JsonbSecret,
    source: _KeyRing,
    dest: _KeyRing,
    outcome: RewrapOutcome,
) -> None:
    """Rewrap every Fernet string inside one JSONB column.

    Rows are read, mutated in memory, then UPDATEd whole — there is no
    UPDATE-by-jsonb-key shortcut that plays nicely with rewrapping
    several fields of one document at once.

    A missing table or column is not an error: this list spans the whole
    schema and a restore can legitimately land on an install whose
    migrations predate one of them.
    """
    try:
        rows = await conn.fetch(
            f"SELECT {spec.pk_col} AS pk, {spec.column} AS doc FROM {spec.table}"  # noqa: S608
        )
    except (asyncpg.UndefinedTableError, asyncpg.UndefinedColumnError):
        return
    if not rows:
        return

    async with conn.transaction():
        for row in rows:
            doc = _decode_jsonb(row["doc"])
            if doc is None:
                continue
            mutated = 0
            for holder, key, ciphertext in _jsonb_secret_sites(spec, doc):
                new_value, status = _rewrap_value(source, dest, ciphertext)
                if status == "rewrapped":
                    # ``status == "rewrapped"`` ⇒ new_value is bytes (see
                    # _rewrap_value), but mypy can't narrow through the
                    # string literal.
                    assert new_value is not None
                    holder[key] = spec.prefix + new_value.decode("utf-8")
                    mutated += 1
                elif status == "idempotent":
                    outcome.skipped_idempotent_rows += 1
                else:
                    outcome.failed_rows += 1
                    if len(outcome.failures) < 10:
                        outcome.failures.append(
                            {
                                "table": spec.table,
                                "column": f"{spec.column}.{key}",
                                "pk": str(row["pk"]),
                                "reason": status,
                            }
                        )
                    logger.warning(
                        "rewrap_jsonb_field_failed",
                        table=spec.table,
                        column=spec.column,
                        field=key,
                        pk=str(row["pk"]),
                        reason=status,
                    )
            if mutated:
                # Compare-and-swap on the document read (#1358): the whole
                # document is rewritten, so a concurrent edit to ANY field of
                # it (not just the secret) would otherwise be reverted.
                original = row["doc"]
                updated = await conn.execute(
                    f"UPDATE {spec.table} SET {spec.column} = $1::jsonb "  # noqa: S608
                    f"WHERE {spec.pk_col} = $2 AND {spec.column}::jsonb = $3::jsonb",
                    json.dumps(doc),
                    row["pk"],
                    original if isinstance(original, str) else json.dumps(original),
                )
                if updated.endswith(" 0"):
                    outcome.skipped_idempotent_rows += mutated
                else:
                    outcome.rewrapped_jsonb_fields += mutated


def _decode_jsonb(raw: Any) -> Any:
    """asyncpg usually hands back decoded Python types; a driver or codec
    change could hand back the raw text instead, so accept both. Returns
    ``None`` for a NULL or unusable document."""
    if raw is None:
        return None
    if isinstance(raw, str):
        return json.loads(raw)
    if isinstance(raw, bytes):
        return json.loads(raw.decode("utf-8"))
    return raw


def _jsonb_secret_sites(spec: JsonbSecret, doc: Any) -> list[tuple[dict[str, Any], str, bytes]]:
    """Every ``(containing_dict, key, ciphertext_bytes)`` in ``doc``.

    Returning the containing dict rather than a path lets the caller write
    the new value straight back, which keeps discovery and mutation in one
    shape for both document layouts.
    """
    out: list[tuple[dict[str, Any], str, bytes]] = []

    def _consider(holder: dict[str, Any], key: str) -> None:
        value = holder.get(key)
        if not isinstance(value, str) or not value:
            return
        if spec.prefix and not value.startswith(spec.prefix):
            return
        out.append((holder, key, value[len(spec.prefix) :].encode("utf-8")))

    if spec.shape == "dict":
        if isinstance(doc, dict):
            # Prefix-marked: every marked value is ciphertext whatever the
            # key. Everything else in the blob is plaintext config.
            for key in list(doc):
                _consider(doc, key)
        return out

    if isinstance(doc, list):
        for entry in doc:
            if isinstance(entry, dict):
                for key in spec.keys:
                    _consider(entry, key)
    return out
