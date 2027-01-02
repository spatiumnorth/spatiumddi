"""Every encrypted column of a row with an editable destination is counted by
that row's stored-credential guard, or is here with why it need not be."""

from __future__ import annotations

import ast
import pathlib

import app.models  # noqa: F401 — register every model on the metadata
from app.models.base import Base

_API = pathlib.Path(__file__).resolve().parents[1] / "app" / "api"
_GUARDS = {
    "require_secret_with_destination_change",
    "require_secret_for_changed_connection",
    "release_block_sync_credentials",
}

_BLOCK_SYNC = "the connection test never reads the block-sync write credential"
_BLOB = "counted by its key inside the decrypted blob, which names no column"


def _block_sync(*names: str) -> dict[str, str]:
    return {f"block_sync_{n}_encrypted": _BLOCK_SYNC for n in names}


# (module under app/api, function) -> (table, {column it need not count: why})
_GUARDED: dict[tuple[str, str], tuple[str, dict[str, str]]] = {
    ("v1/ai/providers.py", "update_provider"): ("ai_provider", {}),
    ("v1/auth_providers/router.py", "_require_secret_for_new_address"): ("auth_provider", {}),
    ("v1/ddi_mirror/router.py", "update_target"): ("ddi_mirror_target", {}),
    ("v1/ddi_mirror/router.py", "test_connection"): ("ddi_mirror_target", {}),
    ("v1/dhcp/servers.py", "update_server"): ("dhcp_server", {}),
    ("v1/dhcp/servers.py", "test_windows_credentials_endpoint"): (
        "dhcp_server",
        {"credentials_encrypted": _BLOB},
    ),
    ("v1/dhcp/servers.py", "test_fortigate_credentials_endpoint"): (
        "dhcp_server",
        {"credentials_encrypted": _BLOB},
    ),
    ("v1/dns/router.py", "update_server"): ("dns_server", {}),
    ("v1/dns/router.py", "test_windows_credentials_endpoint"): (
        "dns_server",
        {"credentials_encrypted": _BLOB, "api_key_encrypted": "a Windows test sends no API key"},
    ),
    ("v1/docker/router.py", "update_host"): ("docker_host", {}),
    ("v1/docker/router.py", "test_connection"): ("docker_host", {}),
    ("v1/fortinet/router.py", "update_firewall"): ("fortinet_firewall", {}),
    ("v1/fortinet/router.py", "test_connection"): ("fortinet_firewall", {}),
    ("v1/kubernetes/router.py", "update_cluster"): ("kubernetes_cluster", {}),
    ("v1/kubernetes/router.py", "test_connection"): ("kubernetes_cluster", {}),
    ("v1/kubernetes/router.py", "detect_cidrs"): ("kubernetes_cluster", {}),
    ("v1/looking_glass/router.py", "update_peer"): ("bgp_lg_peer", {}),
    ("v1/meraki/router.py", "update_org"): ("meraki_org", {}),
    ("v1/meraki/router.py", "test_connection"): ("meraki_org", _block_sync("api_key")),
    ("v1/netbird/router.py", "update_instance"): ("netbird_instance", {}),
    ("v1/netbird/router.py", "test_connection"): ("netbird_instance", {}),
    ("v1/network/router.py", "update_device"): ("network_device", {}),
    ("v1/opnsense/router.py", "update_router"): ("opnsense_router", {}),
    ("v1/opnsense/router.py", "test_connection"): ("opnsense_router", _block_sync("api_secret")),
    ("v1/panos/router.py", "update_firewall"): ("panos_firewall", {}),
    ("v1/panos/router.py", "test_connection"): ("panos_firewall", _block_sync("api_key")),
    ("v1/proxmox/router.py", "update_node"): ("proxmox_node", {}),
    ("v1/proxmox/router.py", "test_connection"): ("proxmox_node", {}),
    ("v1/settings/router.py", "update_settings"): (
        "platform_settings",
        {
            "audit_forward_webhook_url_encrypted": "the destination itself",
            "fingerbank_api_key_encrypted": "goes to a fixed address",
            "snmp_community_encrypted": "served by the appliance, sent nowhere",
        },
    ),
    ("v1/settings/router.py", "_check_merged_target"): (
        "audit_forward_target",
        {"url_encrypted": "the destination itself"},
    ),
    ("v1/settings/router.py", "update_influxdb_target"): ("influxdb_target", {}),
    ("v1/unifi/router.py", "update_controller"): ("unifi_controller", {}),
    ("v1/unifi/router.py", "test_connection"): (
        "unifi_controller",
        _block_sync("api_key", "username", "password"),
    ),
    ("v1/vsphere/router.py", "update_target"): ("vsphere_target", {}),
    ("v1/vsphere/router.py", "test_connection"): ("vsphere_target", {}),
    ("v1/webhooks/router.py", "update_subscription"): (
        "event_subscription",
        {
            "secret_encrypted": "only signs the body; never sent",
            "previous_secret_encrypted": "only signs the body; never sent",
        },
    ),
    ("v1/wol_schedules/router.py", "update_calendar"): ("wol_calendar", {}),
}

# Guarded without naming columns: the fields are the backup driver's own.
_DRIVER_DECLARED = {("v1/backup/targets.py", "_require_secrets_with_new_destination")}

# Tables with an encrypted column and no guard at all.
_NO_GUARD: dict[str, str] = {
    "api_token": "a rotated successor held for its owner to collect; sent nowhere",
    "acme_client_account": "key and HMAC sign requests; never sent",
    "appliance": "cluster material the control plane manages",
    "appliance_ca": "signs certificates; never sent",
    "appliance_certificate": "served by the appliance itself",
    "backup_target": "destination and secrets are in its config, see _DRIVER_DECLARED",
    "cloud_endpoint": "the provider SDKs dial fixed addresses",
    "dhcp_server_group": "HA peer credential the control plane generates itself",
    "dns_server_group": "TSIG key: signs requests, never sent",
    "dns_tsig_key": "TSIG key: signs requests, never sent",
    "firewall_feed": "inbound token",
    "pairing_code": "shown to the operator, sent nowhere",
    "tailscale_tenant": "the API address is fixed",
    "user": "sign-in data, sent nowhere",
}


def _counted() -> dict[tuple[str, str], set[str]]:
    """Per function with a guard call, the encrypted columns its calls name."""
    out: dict[tuple[str, str], set[str]] = {}
    for path in _API.rglob("*.py"):
        for fn in ast.walk(ast.parse(path.read_text())):
            if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for call in ast.walk(fn):
                if not (isinstance(call, ast.Call) and getattr(call.func, "id", None) in _GUARDS):
                    continue
                names = out.setdefault((path.relative_to(_API).as_posix(), fn.name), set())
                for kw in call.keywords:
                    if kw.arg not in ("secrets", "credentials"):
                        continue
                    for node in ast.walk(kw.value):
                        if isinstance(node, ast.Attribute):
                            names.add(node.attr)
                        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                            names.add(node.value)
    return {k: {n for n in v if n.endswith("_encrypted")} for k, v in out.items()}


def _encrypted(table: str) -> set[str]:
    return {c.name for c in Base.metadata.tables[table].columns if c.name.endswith("_encrypted")}


def test_every_guard_call_is_declared() -> None:
    assert set(_counted()) == set(_GUARDED) | _DRIVER_DECLARED


def test_each_guard_counts_every_encrypted_column_of_its_row() -> None:
    counted = _counted()
    missing = {
        where: sorted(left)
        for where, (table, exempt) in _GUARDED.items()
        if (left := _encrypted(table) - counted.get(where, set()) - set(exempt))
    }
    assert not missing, (
        "encrypted columns a stored-credential guard does not count: the API never "
        f"returns them, so a moved destination must ask for them again: {missing}"
    )


def test_every_table_with_an_encrypted_column_is_accounted_for() -> None:
    guarded = {table for table, _ in _GUARDED.values()}
    with_secrets = {name for name in Base.metadata.tables if _encrypted(name)}
    assert with_secrets - guarded - set(_NO_GUARD) == set()
