"""What on an auth provider decides who signs in through it (#1412, #1476).

Pointing a provider somewhere else, or changing how its answer is read,
changes who the accounts and group mappings behind it belong to. Where those
reach superadmin, such an edit needs the operator step-up.

Every config key that ``app.core.auth`` reads is listed here, in
:data:`SIGN_IN_FIELDS` or in :data:`OTHER_FIELDS`; a test fails for one that
is in neither. A key listed nowhere (one a client made up) counts.
"""

from __future__ import annotations

from typing import Any

from app.core.auth.backup_list import split_backup_list

#: Per provider type: the keys that decide who signs in and which groups they
#: get, each with the value sign-in uses when the key is absent or empty.
SIGN_IN_FIELDS: dict[str, dict[str, Any]] = {
    "ldap": {
        "host": "",
        "port": None,
        "backup_hosts": [],
        "use_ssl": True,
        "start_tls": False,
        "tls_insecure": False,
        "tls_ca_cert_file": "",
        "bind_dn": "",
        "user_base_dn": "",
        "user_filter": "",
        "group_base_dn": "",
        "attr_username": "sAMAccountName",
        "attr_member_of": "memberOf",
    },
    "oidc": {
        "discovery_url": "",
        "client_id": "",
        "scopes": ["openid", "profile", "email"],
        "claim_username": "preferred_username",
        "claim_groups": "groups",
    },
    "saml": {
        "sp_entity_id": "",
        "idp_metadata_url": "",
        "idp_entity_id": "",
        "idp_sso_url": "",
        "idp_x509_cert": "",
        "sp_x509_cert": "",
        "attr_username": "NameID",
        "attr_groups": "groups",
    },
    "radius": {
        "server": "",
        "port": None,
        "backup_servers": [],
        "nas_identifier": "spatiumddi",
        "attr_groups": "Filter-Id",
        "dictionary_path": "",
    },
    "tacacs": {
        "server": "",
        "port": None,
        "backup_servers": [],
        "attr_groups": "priv-lvl",
    },
}

#: Keys that change neither: how long to wait, what an account is shown as,
#: and where sign-out goes.
OTHER_FIELDS = frozenset(
    {
        "timeout",
        "retries",
        "attr_email",
        "attr_display_name",
        "claim_email",
        "claim_display_name",
        "idp_slo_url",
    }
)


def _port(provider_type: str, value: Any, config: dict[str, Any]) -> Any:
    if value is None or value == "":
        if provider_type == "ldap":
            return 636 if config.get("use_ssl", True) else 389
        return {"radius": 1812, "tacacs": 49}.get(provider_type)
    try:
        return int(value)
    except (TypeError, ValueError):
        return value


def sign_in_settings(provider_type: str, config: dict[str, Any]) -> dict[str, Any]:
    """The part of ``config`` that decides who signs in, as sign-in reads it,
    so that an absent key and its default compare equal."""
    defaults = SIGN_IN_FIELDS.get(provider_type, {})
    out: dict[str, Any] = {}
    for key in set(defaults) | (set(config) - OTHER_FIELDS):
        default = defaults.get(key)
        value = config.get(key)
        if key == "port" and key in defaults:
            value = _port(provider_type, value, config)
        elif isinstance(default, bool):
            value = bool(value) if key in config else default
        elif key in ("backup_hosts", "backup_servers") and isinstance(value, str | list):
            value = split_backup_list(value) if value else default
        else:
            if isinstance(value, str):
                value = value.strip()
            if value is None or value == "" or value == []:
                value = default
        if key in defaults or value is not None:
            out[key] = value
    return out


__all__ = ["OTHER_FIELDS", "SIGN_IN_FIELDS", "sign_in_settings"]
