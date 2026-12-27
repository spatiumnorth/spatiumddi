"""A Copilot / MCP tool that reads rows of a type its gate does not name must
be on a reviewed list.

A tool's ``permission`` names the type it was written for. When its body also
reads another type's rows (a join, a name lookup, a second table), the gate
says nothing about them, and REST may refuse the same caller. This walks each
typed tool's own body, the helpers and tables of its module included, and
compares the models it names with the gate.

What it cannot see: rows read by a service the tool calls, rows reached
through a relationship attribute, and tools gated on ``authenticated``,
``self`` or ``superadmin`` rather than a type. Those are for review.

When it fails:

* a model missing from ``MODEL_TYPES``: add it, with the type(s) its REST
  routes ask for, or ``()`` if no permission type covers it;
* a new any-of gate missing from ``ANY_OF_REVIEWED``: narrow the rows by type
  inside (see ``find_firewall_objects``), then add it;
* a tool missing from ``REVIEWED``: test the joined type inside the tool (see
  ``find_switchport``), or check that its REST equivalent answers the same
  under the same gate, then add the entry with that reason.
"""

from __future__ import annotations

import ast
import inspect
import textwrap
from types import ModuleType
from typing import Any

from app.models.base import Base
from app.services.ai.tools import REGISTRY

_MODELS = {mapper.class_.__name__: mapper.class_ for mapper in Base.registry.mappers}

# Permission type(s) -> the models whose rows their REST routes hand out.
_BY_TYPE: dict[tuple[str, ...], str] = {
    ("ip_space",): "IPSpace",
    ("ip_block",): "IPBlock",
    ("subnet",): "Subnet SubnetHold SubnetUtilizationHistory",
    ("ip_address",): "IPAddress IpMacHistory MACAllowlist",
    ("address_set",): "AddressSet",
    ("vrf",): "VRF",
    ("manage_asns",): "ASN ASNRpkiRoa BGPPeering BGPHijackDetection BGPTrackedPrefix",
    ("circuit",): "Circuit",
    ("site",): "Site",
    ("provider",): "Provider",
    ("customer",): "Customer",
    ("network_service",): "NetworkService NetworkServiceResource",
    ("overlay_network",): "OverlayNetwork OverlaySite",
    ("overlay_network", "routing_policy"): "RoutingPolicy",
    ("application_category",): "ApplicationCategory",
    ("manage_domains",): "Domain",
    ("manage_network_devices",): "NetworkDevice NetworkArpEntry NetworkFdbEntry NetworkInterface",
    ("manage_nmap_scans",): "NmapScan",
    ("manage_packet_capture",): "PacketCapture",
    ("multicast",): "MulticastDomain MulticastGroup MulticastMembership",
    ("av_flow",): "AVFlowProfile AVReservedRange",
    ("bacnet_device",): "BACnetDevice",
    ("dicom_ae",): "DICOMApplicationEntity DICOMPeer",
    ("ot_device",): "OTDevice OTZone",
    ("e911_location",): "ERLBinding EmergencyResponseLocation",
    ("dns_group",): (
        "DNSServerGroup DNSServer DNSServerOptions DNSView DNSTrustAnchor DNSSECPolicy "
        "DNSTSIGKey DNSMetricSample"
    ),
    ("dns_zone",): "DNSZone DNSKey DNSZoneUpdateAcl",
    ("dns_record",): "DNSRecord DNSScheduledChange",
    ("dns_blocklist",): "DNSBlockList",
    ("manage_dns_pools",): "DNSPool",
    ("dhcp_server",): (
        "DHCPServer DHCPServerGroup DHCPLease DHCPLeaseHistory DHCPFingerprint "
        "DHCPObservedResponder RAObservedRouter DHCPMetricSample"
    ),
    ("dhcp_scope",): "DHCPScope DHCPPXEProfile DHCPPhoneProfile DHCPPhoneProfileScope",
    ("dhcp_pool",): "DHCPPool",
    ("dhcp_static",): "DHCPStaticAssignment",
    ("dhcp_client_class",): "DHCPClientClass DHCPDevicePolicy",
    ("dhcp_option_template",): "DHCPOptionTemplate",
    ("dhcp_mac_block",): "DHCPMACBlock",
    ("server",): "DNSClientWindow DNSThreatMute DNSQueryLogEntry DHCPLogEntry",
    ("certificate_store", "appliance"): "ApplianceCertificate ACMEClientAccount",
    ("appliance",): "Appliance ApplianceLldpNeighbour",
    ("settings",): "PlatformSettings",
    ("audit_log",): "AuditLog",
    ("alert",): "AlertEvent AlertRule",
    ("conformity",): "ConformityPolicy ConformityResult",
    ("tls_cert",): "TLSCertTarget TLSCertProbe",
    ("dnsbl",): "DNSBLList DNSBLListing",
    ("bgp_lg_peer",): "BGPLGPeer BGPLGRoute LookingGlassCollector",
    ("manage_block_sync",): "NetworkBlock NetworkBlockPush",
    ("ddi_mirror_target",): "DDIMirrorTarget DDIMirrorObject",
    ("firewall_feed",): "FirewallFeed",
    ("panos_firewall", "fortinet_firewall", "meraki_org"): "FirewallObject",
    ("panos_firewall",): "PANOSFirewall",
    ("fortinet_firewall",): "FortinetFirewall",
    ("meraki_org",): "MerakiOrg",
    ("kubernetes_cluster",): "KubernetesCluster",
    ("docker_host",): "DockerHost",
    ("proxmox_node",): "ProxmoxNode",
    ("vsphere_target",): "VSphereTarget",
    ("tailscale_tenant",): "TailscaleTenant",
    ("netbird_instance",): "NetbirdInstance",
    ("unifi_controller",): "UnifiController",
    ("opnsense_router",): "OPNsenseRouter",
    ("cloud_endpoint",): "CloudEndpoint",
    ("wol_schedule", "use_network_tools"): "WolSchedule WolRun",
    ("wol_calendar", "use_network_tools"): "WolCalendar WolCalendarEvent",
    # No permission type hands these out: a tool reads them for its own use.
    (): "User Group",
}
MODEL_TYPES: dict[str, tuple[str, ...]] = {
    model: types for types, names in _BY_TYPE.items() for model in names.split()
}

# Tool -> the types it reads beyond its gate, each entry reviewed.
_DNS_ZONE_NAME = {"dns_zone"}  # the name of the zone the rows belong to
REVIEWED: dict[str, set[str]] = {
    # The joined type is tested inside the tool.
    "count_e911_unbound_voice_subnets": {"subnet"},
    "count_multicast_groups_by_vrf": {"vrf"},
    "export_dns_zone_records": _DNS_ZONE_NAME,
    "find_dns_encrypted_transports": {"certificate_store"},
    "find_agents_with_config_failures": {"bgp_lg_peer"},
    "find_by_tag": {
        "circuit",
        "dhcp_scope",
        "dhcp_static",
        "dns_record",
        "dns_zone",
        "manage_asns",
        "manage_domains",
        "manage_network_devices",
        "network_service",
        "overlay_network",
        "vrf",
    },
    "find_dns_zone_drift": _DNS_ZONE_NAME,
    "find_switchport": {"ip_address", "subnet"},
    "find_zone_update_acls": {"dns_group"},
    "trace_circuit_impact": {"overlay_network", "site"},
    # Only the caller's readable rows, or nothing of the joined row, go out.
    "list_vrfs": {"manage_asns"},  # resolves an AS number given as a filter
    "lookup_mac_vendor": {"settings"},  # whether the vendor lookup is on
    "preview_wol_schedule_targets": {"subnet"},  # hosts narrowed to the caller's
    # The registry row's own anchor, as its REST list answers it.
    "count_av_flows": {"multicast"},
    "find_av_flows": {"multicast"},
    "find_bacnet_devices": {"ip_address"},
    "find_bbmds": {"ip_address"},
    "find_dicom_aes": {"ip_address"},
    "find_ot_devices": {"ip_address"},
    # Where a row sits: the parent's range or name, or what a subnet holds.
    "find_dhcp_pool_expansion": {"dhcp_scope", "subnet"},
    "find_dhcp_pool_occupancy": {"dhcp_scope"},
    "find_ip": {"subnet"},
    "find_ip_addresses": {"ip_space", "subnet"},
    "find_new_devices": {"subnet"},
    "find_ra_subnets": {"dhcp_scope", "subnet"},
    "find_scheduled_dns_changes": _DNS_ZONE_NAME,
    "get_subnet_summary": {"ip_address"},
    "list_dhcp_scopes": {"subnet"},
    "list_dns_records": _DNS_ZONE_NAME,
    "list_ip_blocks": {"ip_space", "subnet"},
    "list_ip_spaces": {"subnet"},
    "list_subnets": {"ip_block", "ip_space"},
    "preview_zone_template": _DNS_ZONE_NAME,
}

# Reviewed and meant, where the walk below cannot see the joined rows.
REVIEWED_UNSEEN = {
    "get_customer_summary": "counts of the customer's resources, by a service",
    "find_multicast_bgp_reachability": "multicast domains and groups, by a service",
    "get_overlay_topology": "site ids and routing policies are the overlay's own",
}


# Read tools whose gate takes ANY one of several types. Each must narrow its
# rows by type inside, unless its REST routes admit the same any-of.
ANY_OF_REVIEWED = {
    "count_certificates_expiring",  # REST admits either type
    "find_certificates",
    "get_acme_account",
    "count_firewall_objects",  # narrows by vendor
    "find_firewall_objects",
    "count_ipam_resources",  # answers per readable type
    "find_by_tag",
    "current_state",  # omits the sections
    "find_agents_with_config_failures",  # skips the kinds
    "find_agents_with_spool_backlog",
    # The wake routes admit the dedicated type OR use_network_tools.
    "count_wol_schedules",
    "count_wol_wake_failures",
    "find_wol_calendar_events",
    "find_wol_calendars",
    "find_wol_runs",
    "find_wol_schedules",
    "find_wol_wake_failures",
    "get_wol_calendar",
    "get_wol_schedule",
    "preview_wol_schedule_targets",
}


def _models_in(value: Any, depth: int = 0) -> set[str]:
    """Model names held by a module-level table (``_TAG_KIND_TABLE`` shape)."""
    if isinstance(value, type):
        return {value.__name__} if _MODELS.get(value.__name__) is value else set()
    if depth < 3 and isinstance(value, dict | tuple | list | set | frozenset):
        items = value.values() if isinstance(value, dict) else value
        return set().union(*(_models_in(v, depth + 1) for v in items), set())
    return set()


def _models_read(executor: Any) -> set[str]:
    module: ModuleType = inspect.getmodule(executor)  # type: ignore[assignment]
    seen: set[Any] = set()
    todo = [executor]
    found: set[str] = set()
    while todo:
        fn = todo.pop()
        if fn in seen:
            continue
        seen.add(fn)
        node = ast.parse(textwrap.dedent(inspect.getsource(fn))).body[0]
        assert isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        for statement in node.body:  # the body only: not the annotations
            # A model imported here under another name is still that model.
            for imported in (n for n in ast.walk(statement) if isinstance(n, ast.ImportFrom)):
                found |= {a.name for a in imported.names if a.name in _MODELS}
            for name in (n.id for n in ast.walk(statement) if isinstance(n, ast.Name)):
                if name in _MODELS:
                    found.add(name)
                    continue
                value = getattr(module, name, None)
                if inspect.isfunction(value) and value.__module__ == module.__name__:
                    todo.append(value)
                else:
                    found |= _models_in(value)
    return found


def _typed_tools() -> list[tuple[str, set[str], set[str]]]:
    """(name, gate types, models read) of each read tool gated on a type."""
    out = []
    for tool in REGISTRY.all():
        if (
            tool.writes
            or tool.name.startswith("propose_")
            or not isinstance(tool.permission, tuple)
        ):
            continue
        rtypes = tool.permission[1]
        gate = set(rtypes if isinstance(rtypes, tuple) else (rtypes,))
        out.append((tool.name, gate, _models_read(tool.executor)))
    return out


def test_every_model_a_tool_reads_has_a_type() -> None:
    read = set().union(*(models for _, _, models in _typed_tools()))
    assert sorted(read - set(MODEL_TYPES)) == []


def test_tools_reading_beyond_their_gate_are_reviewed() -> None:
    beyond: dict[str, set[str]] = {}
    for name, gate, models in _typed_tools():
        for model in models:
            types = MODEL_TYPES.get(model, ())
            if types and not gate & set(types):
                beyond.setdefault(name, set()).add(types[0])
    assert beyond == REVIEWED


def test_any_of_gates_are_reviewed() -> None:
    any_of = {name for name, gate, _ in _typed_tools() if len(gate) > 1}
    assert any_of == ANY_OF_REVIEWED


def test_the_unseen_entries_are_still_tools_the_walk_does_not_flag() -> None:
    assert all(REGISTRY.get(name) for name in REVIEWED_UNSEEN)
    assert not set(REVIEWED_UNSEEN) & set(REVIEWED)


def test_the_walk_sees_a_join_and_a_module_table() -> None:
    models = {name: found for name, _, found in _typed_tools()}
    assert {"IPAddress", "Subnet", "NetworkDevice"} <= models["find_switchport"]
    assert {"DNSZone", "IPAddress"} <= models["find_by_tag"]


async def _reads_under_another_name() -> object:
    from app.models.ipam import IPAddress as Row

    return Row


def test_the_walk_sees_a_model_imported_under_another_name() -> None:
    assert _models_read(_reads_under_another_name) == {"IPAddress"}
