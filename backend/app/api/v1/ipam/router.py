"""IPAM API — IP spaces, blocks, subnets, and addresses."""

import contextlib
import contextvars
import csv
import hashlib
import heapq
import io
import ipaddress
import itertools
import json
import re
import secrets
import string
import uuid
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Annotated, Any, Literal, NamedTuple, cast

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    Field,
    field_validator,
    model_validator,
)
from sqlalchemy import ColumnElement, String, and_, asc, desc, func, not_, or_, select, text, tuple_
from sqlalchemy import cast as sa_cast
from sqlalchemy import delete as sa_delete
from sqlalchemy import update as sa_update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.deps import DB, CurrentUser
from app.api.tenant_binding import TENANT_REFUSED_DETAIL
from app.api.token_binding import checks_bound_rows
from app.api.token_path_scope import owner_may_know_address
from app.api.v1.ipam.io_router import router as io_router
from app.core.agent_wake import collect_wake
from app.core.content_disposition import content_disposition
from app.core.db_transient import BROKEN_TRANSACTION_ERRORS
from app.core.dns_names import (
    MAX_NAME_LEN,
    bind_check_names_error,
    host_in_zone_error,
    host_in_zone_error_for_user,
    publishable_host_owner_error,
    same_dns_name,
    validate_fqdn,
    validate_host_label,
    validate_hostname,
    validate_record_owner,
)
from app.core.permissions import (
    InstanceRoutes,
    effective_grants,
    is_effective_superadmin,
    require_any_resource_or_scoped,
    scoped_grant_refusal,
    token_scope_allows,
    token_scoped_resource_ids,
    type_level_allows,
    user_has_permission,
)
from app.core.update_nulls import (
    AUDIT_INCOMPLETE_KEY,
    apply_clear_list,
    audit_deleted_row,
    audit_row_diff,
    lock_stored_values,
    stored_values,
)
from app.models.address_set import AddressSet
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dhcp import DHCPStaticAssignment
from app.models.dns import DNS_TTL_MAX, DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import (
    IP_ROLES,
    IP_ROLES_SHARED,
    IP_STATUSES,
    IP_STATUSES_CREATE_SETTABLE,
    SUBNET_ROLES,
    IPAddress,
    IPBlock,
    IpMacHistory,
    IPSpace,
    Subnet,
    SubnetDomain,
    SubnetUtilizationHistory,
)
from app.models.settings import PlatformSettings
from app.models.tenant import Tenant
from app.models.vlans import VLAN
from app.services.ai.operations import get_operation
from app.services.ai.operations_risky import (
    BulkDeleteAddressesArgs,
    DeleteBlockArgs,
    DeleteSpaceArgs,
    DeleteSubnetArgs,
)
from app.services.api_token_scopes import read_only_post
from app.services.approvals.gate import gate_or_execute
from app.services.audit_chain import lock_audit_chain
from app.services.dhcp.agent_wake_targets import dhcp_group_channels_for_subnets
from app.services.dhcp.normalize import canonical_duid
from app.services.dhcp.pool_ranges import subnet_served_ranges
from app.services.dhcp.static_ipam import (
    audit_static_removed,
    settle_refused_reservation,
    sync_static_for_ipam_row,
)
from app.services.dhcp.sync_notes import address_state
from app.services.dhcp.windows_writethrough import (
    push_statics_bulk_delete,
)
from app.services.dns.alias_targets import (
    cname_alias_target,
    fqdn_key,
    hand_edited_values,
    host_names,
)
from app.services.dns.bundle_dirty import mark_bundles_dirty
from app.services.dns.ddns import (
    EffectiveDDNS,
    resolve_effective_ddns,
    resolve_effective_ddns_for_block,
)
from app.services.dns.record_limits import record_limit_error
from app.services.dns.record_ops import (
    DELETE_BATCH,
    purge_trashed_address_records,
    zone_not_on_server_messages,
    zone_provision_warnings,
)
from app.services.dns.signed_zone_ttl import capped_ttl
from app.services.dns.sync_check import (
    NO_DNS_STATUSES,
    address_own_forward_zone_id,
    forward_zone_ids_in_order,
    ipam_authors_zone,
    is_held_back,
    is_released_address,
    load_reverse_candidates,
    pick_reverse_zone,
    resolve_reverse_zone,
)
from app.services.e911.delete_guard import (
    e911_bindings_blocking,
    e911_refusal_detail,
    refuse_if_e911_bound,
)
from app.services.feature_modules import is_module_enabled, require_module
from app.services.icons import resolve_ip_icon, validate_icon
from app.services.integration_ownership import defer_audit
from app.services.ipam import timeline as ip_timeline
from app.services.ipam.address_create_rules import (
    assert_address_unallocated,
    assert_not_boundary_address,
    assert_static_dhcp_has_mac,
    assert_subnet_takes_addresses,
    holds_address,
    reserved_addresses,
    take_address_row,
)
from app.services.ipam.address_set_gate import (
    ADDRESS_SETS_MODULE,
    WritableSetRanges,
    load_writable_set_ranges,
)
from app.services.ipam.address_set_gate import (
    user_can_write_ip as _user_can_write_ip,
)
from app.services.ipam.custom_field_rules import (
    enforce_required_custom_fields,
    inherited_block_custom_fields,
    is_empty_value,
    validate_custom_field_values,
)
from app.services.ipam.free_space import free_networks as _free_networks
from app.services.ipam.gateway_rules import gateway_problem
from app.services.ipam.host_name import current_fqdn, fqdn_matches
from app.services.ipam.hung_records import kept_through_trash_clause
from app.services.ipam.hygiene import (
    DEFAULT_FREE_RESPONDING_DAYS,
    DEFAULT_SQUAT_DAYS,
    DEFAULT_STALE_RESERVATION_DAYS,
    build_hygiene_report,
)
from app.services.ipam.live_address import get_live_address, live_subnet_clause
from app.services.ipam.mac_history import record_mac_history
from app.services.ipam.name_collisions import (
    PlannedName,
    host_records_named,
    name_holders,
    planned_name_warnings,
    taken_record_keys,
)
from app.services.ipam.operator_edit import (
    edit_snapshot,
    freed_while_mirrored,
    stamp_operator_edit,
)
from app.services.ipam.orphan_aliases import (
    orphan_alias_batch_id,
    waiting_alias_batch_ids,
    zone_none_alias_batch_id,
)
from app.services.ipam.probe_policy import resolve_probe_policy
from app.services.ipam.renewal_blind import blind_address_ids, mark_unknown_presence
from app.services.ipam.search_plan import plan_for_the_search_term, space_names_by_id
from app.services.ipam.subnet_boundary import boundary_addresses
from app.services.ipam.subnet_placeholders import (
    add_gateway_row,
    address_delete_audit,
    create_placeholder_rows,
    find_untouched_gateway_row,
    gateway_target_problem,
    has_boundary_rows,
    holds_placeholder_rows,
    lock_if_still_there,
)
from app.services.ipam.utilization import (
    block_allocated,
    block_subnet_contribution_sql,
    block_utilization_percent,
    counts_toward_utilization,
    disable_jit_for_transaction,
)
from app.services.ipam.vendor_rollup import count_by_vendor, find_devices
from app.services.ipam.zone_binding import (
    assert_zones_exist,
    check_group_uuid_list,
    check_zone_uuid,
    check_zone_uuid_list,
    stored_uuid_list,
    stored_zone_uuid,
)
from app.services.ipam_io.export import sanitize_cell
from app.services.lock_order import (
    lock_address_rows,
    lock_ipam_restructure,
    lock_ipam_spaces,
    lock_subnet_allocation,
    lock_zone_rows,
    lock_zones_for_addresses,
    require_live_target,
    share_address_write,
    share_address_write_of_addresses,
    share_ipam_tree_of_subnets,
    zone_ids_for_subnets,
)
from app.services.oui import bulk_lookup_vendors, is_voip_phone_vendor, normalize_mac_key
from app.services.search.providers import IP_MAC_NORMALIZED_SQL
from app.services.search.ranking import escape_like, like_pattern
from app.services.search.schemas import shape_of
from app.services.tags import apply_tag_filter
from app.services.tenancy import every_tenant, session_scope

logger = structlog.get_logger(__name__)


def _validate_opt_ddns_domain(v: Any) -> Any:
    """Reusable validator for the optional ``ddns_domain_override`` FQDN.

    ``None`` / empty pass through (the field is clearable); a supplied
    value must be a valid FQDN (issue #597).
    """
    if v is None or (isinstance(v, str) and v.strip() == ""):
        return v
    return validate_fqdn(str(v), field="ddns_domain_override")


# Shared field type so every IPSpace / IPBlock / Subnet create+update schema
# validates the DDNS domain suffix without repeating a per-class validator.
DDNSDomainOverride = Annotated[str | None, BeforeValidator(_validate_opt_ddns_domain)]

# Router-level permission gate: GET → `read`, POST/PUT/PATCH → `write`,
# DELETE → `delete`, and the multi-row delete POSTs (`/addresses/bulk-delete`,
# `/subnets/{id}/orphans/purge`) → `delete` too. Each route needs that action on
# the type(s) ``_IPAM_ROUTE_TYPES`` maps it to (#3058) — a grant on some other
# IPAM type (``nat_mapping``, ``custom_field``, …) no longer opens it.
# ``address_set`` is admitted separately, on ``_ADDRESS_SET_ROUTES`` only, so
# the "Address Set Editor" role (admin on address_set only, #103) reaches the
# per-IP delegation gate (``_user_can_write_ip``) and nothing else. Per-row
# scoping happens inline in the handlers via `user_has_permission`.
_IPAM_GATE_TYPES = (
    "ip_space",
    "ip_block",
    "subnet",
    "ip_address",
    "custom_field",
    "nat_mapping",
    "manage_ipam_templates",
)

_SUBNET_INSTANCE_ROUTES: InstanceRoutes = (
    "subnet",
    # Collections: each handler narrows its rows to the granted subnets.
    frozenset({"GET /subnets", "GET /subnets/capacity-forecast"}),
    frozenset(
        {
            "GET /subnets/{subnet_id}",
            "GET /subnets/{subnet_id}/addresses",
            "GET /subnets/{subnet_id}/aliases",
            "GET /subnets/{subnet_id}/domains",
            "GET /subnets/{subnet_id}/effective-ddns",
            "GET /subnets/{subnet_id}/effective-dhcp",
            "GET /subnets/{subnet_id}/effective-dns",
            "GET /subnets/{subnet_id}/effective-fields",
            "GET /subnets/{subnet_id}/network-context",
            "GET /subnets/{subnet_id}/next-ip-preview",
            "GET /subnets/{subnet_id}/probe-policy",
            "GET /subnets/{subnet_id}/reconciliation",
            "GET /subnets/{subnet_id}/utilization-history",
            "GET /subnets/{subnet_id}/writable-zones",
        }
    ),
    frozenset({"PUT /subnets/{subnet_id}", "POST /subnets/{subnet_id}/addresses"}),
)

# A grant scoped to ONE space or ONE block (#3039) reaches that item's own
# detail and edit and the collection (narrowed by its handler). The grant names
# the item itself: it does not inherit down to the blocks or subnets inside it.
_SPACE_INSTANCE_ROUTES = (
    "ip_space",
    "GET /spaces",
    frozenset({"GET /spaces/{space_id}"}),
    frozenset({"PUT /spaces/{space_id}"}),
)
_BLOCK_INSTANCE_ROUTES = (
    "ip_block",
    "GET /blocks",
    frozenset({"GET /blocks/{block_id}"}),
    frozenset({"PUT /blocks/{block_id}"}),
)

# The mutating routes an address-set delegate may reach (#103). Each handler
# here resolves the caller's writable set ranges (``_load_writable_set_ranges``)
# and checks every address it touches with ``_user_can_write_ip``, which is the
# real boundary of the delegation; the coarse gate ignores the grant's
# ``resource_id``. Every other mutating IPAM route refuses such a delegate at
# the gate, including routes added later, until they are listed here.
# ``tests/test_ipam_address_set_route_allowlist.py`` fails when a listed route
# stops doing the per-row check.
_ADDRESS_SET_ROUTES = frozenset(
    {
        "POST /subnets/{subnet_id}/addresses",
        "POST /subnets/{subnet_id}/next",
        "POST /subnets/{subnet_id}/bulk-allocate/preview",
        "POST /subnets/{subnet_id}/bulk-allocate",
        "PUT /addresses/{address_id}",
        "DELETE /addresses/{address_id}",
        "POST /addresses/{address_id}/aliases",
        "DELETE /addresses/{address_id}/aliases/{record_id}",
        "POST /addresses/bulk-edit",
        "POST /addresses/bulk-edit/preview",
        "POST /addresses/bulk-delete",
        "POST /reports/stale-ips/deprecate",
        "POST /import/addresses/preview",
        "POST /import/addresses/commit",
    }
)

# The address routes a grant scoped to ONE subnet may reach (#5338). They name
# the address by its own id (or a list of them), so the subnet is not in the
# path and ``instance_routes`` cannot match it. Each handler checks every
# address it touches against the caller's ``write`` / ``delete`` on that
# address's subnet (``_user_can_write_ip`` / ``_require_ip_deletable``), which
# is the real boundary; the coarse gate only lets a holder of ANY such grant
# reach it. ``POST /addresses/{id}/profile`` and ``/wake`` are left off: they
# act on a host and have no per-subnet check of their own.
_SUBNET_ADDRESS_ROUTES = frozenset(
    {
        "PUT /addresses/{address_id}",
        "DELETE /addresses/{address_id}",
        "POST /addresses/{address_id}/aliases",
        "DELETE /addresses/{address_id}/aliases/{record_id}",
        "POST /addresses/bulk-edit",
        "POST /addresses/bulk-edit/preview",
        "POST /addresses/bulk-delete",
    }
)

# What each route under /ipam needs (#3058): the method's action on EVERY type
# listed. A route reads or writes the type it serves; a route whose answer
# carries several types (an address list with its subnet, the free space of a
# block, an export) needs each of them, so it never shows more than the types'
# own routes would. Writes name the type their handler re-checks inline
# (``_require_type_write``, or ``write`` on the subnet for an address write —
# the subnet owns its addresses, #103), so the gate and the handler agree.
# The nested routers (NAT, templates, plans) keep their own gate as well.
# A route missing here admits no type-level grant at all: a route added later
# stays closed until it is classified, and
# ``tests/test_ipam_route_types.py`` fails until it is.
_SPACE = ("ip_space",)
_BLOCK = ("ip_block",)
_SUBNET = ("subnet",)
_ADDR = ("ip_address",)
_SUBNET_ADDR = ("subnet", "ip_address")
_BLOCK_OCCUPANCY = ("ip_block", "subnet")
_NAT = ("nat_mapping",)
_TEMPLATES = ("manage_ipam_templates",)
_IPAM_ROUTE_TYPES: dict[str, tuple[str, ...]] = {
    # ── spaces ──
    "GET /spaces": _SPACE,
    "POST /spaces": _SPACE,
    "GET /spaces/{space_id}": _SPACE,
    "PUT /spaces/{space_id}": _SPACE,
    "DELETE /spaces/{space_id}": _SPACE,
    "GET /spaces/{space_id}/effective-dns": _SPACE,
    "GET /spaces/{space_id}/effective-dhcp": _SPACE,
    # Free CIDRs in a space are its blocks' and subnets' occupancy inverted.
    "POST /spaces/{space_id}/find-free": _BLOCK_OCCUPANCY,
    # The preview lists the DNS records the space's addresses would get.
    "GET /spaces/{space_id}/dns-sync/preview": ("ip_space", "ip_address"),
    "POST /spaces/{space_id}/dns-sync/commit": _SPACE,
    "POST /spaces/{space_id}/reverse-zones/backfill": _SPACE,
    # ── blocks ──
    "GET /blocks": _BLOCK,
    "POST /blocks": _BLOCK,
    "GET /blocks/{block_id}": _BLOCK,
    "PUT /blocks/{block_id}": _BLOCK,
    "DELETE /blocks/{block_id}": _BLOCK,
    "GET /blocks/{block_id}/effective-dns": _BLOCK,
    "GET /blocks/{block_id}/effective-ddns": _BLOCK,
    "GET /blocks/{block_id}/effective-dhcp": _BLOCK,
    "GET /blocks/{block_id}/effective-fields": _BLOCK,
    "GET /blocks/{block_id}/available-subnets": _BLOCK_OCCUPANCY,
    "GET /blocks/{block_id}/free-space": _BLOCK_OCCUPANCY,
    "GET /blocks/{block_id}/aggregation-suggestions": _BLOCK_OCCUPANCY,
    "POST /blocks/{block_id}/plan-allocation": _BLOCK_OCCUPANCY,
    "POST /blocks/{block_id}/allocate-subnet": _SUBNET,
    "POST /blocks/{block_id}/resize/preview": _BLOCK,
    "POST /blocks/{block_id}/resize": _BLOCK,
    "POST /blocks/{block_id}/move/preview": _BLOCK,
    "POST /blocks/{block_id}/move/commit": _BLOCK,
    "GET /blocks/{block_id}/dns-sync/preview": ("ip_block", "ip_address"),
    "POST /blocks/{block_id}/dns-sync/commit": _BLOCK,
    "POST /blocks/{block_id}/reverse-zones/backfill": _BLOCK,
    "POST /aggregation-snoozes/snooze": _BLOCK,
    "POST /aggregation-snoozes/dismiss": _BLOCK,
    "POST /aggregation-snoozes/clear": _BLOCK,
    # ── subnets ──
    "GET /subnets": _SUBNET,
    "POST /subnets": _SUBNET,
    "POST /subnets/bulk-edit": _SUBNET,
    "GET /subnets/{subnet_id}": _SUBNET,
    "PUT /subnets/{subnet_id}": _SUBNET,
    "DELETE /subnets/{subnet_id}": _SUBNET,
    "GET /subnets/{subnet_id}/utilization-history": _SUBNET,
    "GET /subnets/capacity-forecast": _SUBNET,
    "GET /subnets/{subnet_id}/probe-policy": _SUBNET,
    "GET /subnets/{subnet_id}/effective-dns": _SUBNET,
    "GET /subnets/{subnet_id}/writable-zones": _SUBNET,
    "GET /subnets/{subnet_id}/effective-ddns": _SUBNET,
    "GET /subnets/{subnet_id}/effective-dhcp": _SUBNET,
    "GET /subnets/{subnet_id}/effective-fields": _SUBNET,
    "GET /subnets/{subnet_id}/next-ip-preview": _SUBNET,
    "GET /subnets/{subnet_id}/domains": _SUBNET,
    "POST /subnets/{subnet_id}/domains": _SUBNET,
    "DELETE /subnets/{subnet_id}/domains/{domain_id}": _SUBNET,
    "POST /subnets/{subnet_id}/discover": _SUBNET,
    "POST /subnets/{subnet_id}/resize/preview": _SUBNET,
    "POST /subnets/{subnet_id}/resize": _SUBNET,
    "POST /subnets/{subnet_id}/split/preview": _SUBNET,
    "POST /subnets/{subnet_id}/split/commit": _SUBNET,
    "POST /subnets/{subnet_id}/merge/preview": _SUBNET,
    "POST /subnets/{subnet_id}/merge/commit": _SUBNET,
    "POST /subnets/{subnet_id}/dns-sync/commit": _SUBNET,
    "POST /subnets/{subnet_id}/reverse-zones/backfill": _SUBNET,
    # The subnet's own addresses: a read on the subnet reaches them, as a grant
    # scoped to the subnet does (#2438) — these are on its instance allow-list,
    # which admits a type-level subnet read too.
    "GET /subnets/{subnet_id}/addresses": _SUBNET,
    "GET /subnets/{subnet_id}/aliases": _SUBNET,
    "GET /subnets/{subnet_id}/network-context": _SUBNET,
    "GET /subnets/{subnet_id}/reconciliation": _SUBNET,
    # The DNS drift of the subnet's addresses (not on the instance allow-list:
    # it lists orphan records of other subnets sharing the zone).
    "GET /subnets/{subnet_id}/dns-sync/summary": _SUBNET_ADDR,
    "GET /subnets/{subnet_id}/dns-sync/preview": _SUBNET_ADDR,
    # Address writes: the handler checks ``write`` on the subnet (or an
    # address set covering the address, admitted via _ADDRESS_SET_ROUTES).
    "POST /subnets/{subnet_id}/addresses": _SUBNET,
    "POST /subnets/{subnet_id}/next": _SUBNET,
    "POST /subnets/{subnet_id}/bulk-allocate/preview": _SUBNET,
    "POST /subnets/{subnet_id}/bulk-allocate": _SUBNET,
    "POST /subnets/{subnet_id}/orphans/purge": _SUBNET,
    # ── addresses ──
    "GET /addresses/search": _ADDR,
    "GET /addresses/search/ids": _ADDR,
    "GET /addresses/{address_id}": _ADDR,
    "GET /addresses/{address_id}/mac-history": _ADDR,
    "GET /addresses/{address_id}/timeline": _ADDR,
    "GET /addresses/{address_id}/timeline/export": _ADDR,
    "GET /addresses/{address_id}/aliases": _ADDR,
    "GET /addresses/{address_id}/dhcp-fingerprint": _ADDR,
    "GET /addresses/{address_id}/network-context": _ADDR,
    "PUT /addresses/{address_id}": _SUBNET,
    "DELETE /addresses/{address_id}": _SUBNET,
    "POST /addresses/{address_id}/aliases": _SUBNET,
    "DELETE /addresses/{address_id}/aliases/{record_id}": _SUBNET,
    "POST /addresses/{address_id}/profile": _SUBNET,
    "POST /addresses/{address_id}/wake": _SUBNET,
    # #4493 — the preview reads the host's addresses; the commit deletes them
    # (its path ends in a MULTI_ROW_DELETE_SUFFIXES entry, so it needs ``delete``).
    "GET /host-footprint": _SUBNET,
    "POST /host-footprint/decommission": _SUBNET,
    "POST /addresses/bulk-edit": _SUBNET,
    "POST /addresses/bulk-edit/preview": _SUBNET,
    "POST /addresses/bulk-delete": _SUBNET,
    # ── reports (address rows; the subnet CIDR on a row is the address's own
    # context, as on the address search) ──
    "GET /reports/stale-ips": _ADDR,
    "POST /reports/stale-ips/deprecate": _SUBNET,
    "GET /reports/hygiene": _ADDR,
    "GET /reports/vendors": _ADDR,
    "GET /reports/vendors/devices": _ADDR,
    # ── import / export ──
    # The whole-space import commit checks write on ip_block and subnet.
    "POST /import/preview": _BLOCK_OCCUPANCY,
    "POST /import/preview-json": _BLOCK_OCCUPANCY,
    "POST /import/commit": _BLOCK_OCCUPANCY,
    "POST /import/addresses/preview": _SUBNET,
    "POST /import/addresses/commit": _SUBNET,
    # #2251 — Populate from DNS: IPAM rows only, so the subnet owns the write.
    "POST /import/dns/preview": _SUBNET,
    "POST /import/dns/commit": _SUBNET,
    # An export or report carries the space, its blocks, subnets and addresses.
    "GET /export": ("ip_space", "ip_block", "subnet", "ip_address"),
    "GET /export.pdf": ("ip_space", "ip_block", "subnet", "ip_address"),
    # ── nested routers (each keeps its own gate too) ──
    "GET /nat-mappings": _NAT,
    "POST /nat-mappings": _NAT,
    "GET /nat-mappings/{mapping_id}": _NAT,
    "PATCH /nat-mappings/{mapping_id}": _NAT,
    "DELETE /nat-mappings/{mapping_id}": _NAT,
    "GET /nat-mappings/by-ip/{ip_address_id}": _NAT,
    "GET /nat-mappings/by-subnet/{subnet_id}": _NAT,
    "GET /templates": _TEMPLATES,
    "POST /templates": _TEMPLATES,
    "GET /templates/{template_id}": _TEMPLATES,
    "PUT /templates/{template_id}": _TEMPLATES,
    "DELETE /templates/{template_id}": _TEMPLATES,
    "POST /templates/{template_id}/apply": _TEMPLATES,
    "POST /templates/{template_id}/reapply-all": _TEMPLATES,
    "GET /plans": _BLOCK,
    "POST /plans": _BLOCK,
    "POST /plans/validate-tree": _BLOCK,
    "GET /plans/{plan_id}": _BLOCK,
    "PATCH /plans/{plan_id}": _BLOCK,
    "DELETE /plans/{plan_id}": _BLOCK,
    "POST /plans/{plan_id}/validate": _BLOCK,
    "POST /plans/{plan_id}/reopen": _BLOCK,
    "POST /plans/{plan_id}/apply": _BLOCK,
}

# The plan routes are gated on ``ip_block`` but audit as ``subnet_plan``; the
# parent gate refuses first, so it writes the refusal under the audited type
# (#4718). The plans router's own gate is only reached by a caller this one admits.
_IPAM_AUDIT_TYPES = {k: "subnet_plan" for k in _IPAM_ROUTE_TYPES if " /plans" in k}

_IPAM_GATE = require_any_resource_or_scoped(
    # Recorded for the route walkers only: ``route_types`` below decides which
    # type-level grant a route takes.
    _IPAM_GATE_TYPES,
    # Scoped admit (write/delete only): a delegate holding only an
    # instance-scoped ``{write, address_set, <id>}`` grant clears this coarse
    # gate on the routes listed in ``_ADDRESS_SET_ROUTES`` and reaches their
    # per-IP gate (``_user_can_write_ip``), which enforces the real range
    # boundary (#103). require_any_resource_permission's unscoped check would
    # 403 such a delegate before delegation ever runs.
    # A write/delete grant scoped to ONE subnet (#5338) reaches the address
    # routes that name the address by its own id, where the subnet is not in
    # the path: the handler re-checks the grant against the address's subnet.
    {"address_set": _ADDRESS_SET_ROUTES, "subnet": _SUBNET_ADDRESS_ROUTES},
    # A grant scoped to ONE subnet (#2438) reaches that subnet's own routes,
    # named here one by one: a route added later stays closed to it until it
    # is listed. Left off on purpose: the DNS drift report (lists orphan
    # records of other subnets sharing the zone), NAT by-subnet (a separate
    # resource type), and every structural / bulk / DNS-sync / delete write.
    # Likewise one space (#3039) and one block (#3039): detail + edit only.
    instance_routes={
        "subnet_id": _SUBNET_INSTANCE_ROUTES,
        "space_id": _SPACE_INSTANCE_ROUTES,
        "block_id": _BLOCK_INSTANCE_ROUTES,
    },
    # Type-level grants: the route's own type(s), never "any IPAM type" (#3058).
    route_types=_IPAM_ROUTE_TYPES,
    audit_types=_IPAM_AUDIT_TYPES,
    # An address is read by its own id, so the subnet is not in the path (#5206):
    # a read scoped to one subnet reaches the gate, and ``get_address`` checks
    # it against the address's subnet.
    scoped_read_routes={"subnet": frozenset({"GET /addresses/{address_id}"})},
)

router = APIRouter(dependencies=[Depends(_IPAM_GATE)])


def _require_type_write(
    current_user: User,
    resource_type: str,
    action: str = "write",
    resource_id: uuid.UUID | None = None,
) -> None:
    """Per-type inline gate for the structural IPAM handlers (space/block/subnet
    create, update, resize, split, merge, move, purge, DNS sync, delete). The
    router-level gate takes the route's own type since #3058; this check
    predates it (#508, when the gate admitted a grant on any IPAM type) and
    stays as the handler's own statement of what it needs, including for a
    resource-scoped grant the gate admits through an instance allow-list. (An
    ``address_set`` grant reaches none of these routes: the gate admits it on
    ``_ADDRESS_SET_ROUTES`` only.)
    ``action`` is ``write`` (the default) or ``delete`` for the delete routes.
    Superadmin and wildcard grants pass via ``user_has_permission``."""
    if not user_has_permission(current_user, action, resource_type, resource_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Permission denied: need '{action}' on '{resource_type}'",
        )


def require_target_block_write(current_user: User, block: IPBlock) -> None:
    """Placing a child under ``block`` (create a subnet / block in it, or move
    one into it) needs ``write`` on THAT block, resource-scoped (#3425), in
    addition to the check on the thing being created or moved. A type-level
    ``subnet`` / ``ip_block`` grant says nothing about the destination, so
    without this a subnet-writer could drop a subnet into a block they cannot
    write, or even read. A grant scoped to the block (or unscoped / wildcard)
    passes; a grant scoped to the block's SPACE does not, exactly as it does
    not for ``PUT /blocks/{id}`` — the resolver matches ids, not ancestry."""
    if not user_has_permission(current_user, "write", "ip_block", block.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=target_block_write_refusal(current_user, block),
        )


def target_block_write_refusal(current_user: User, block: IPBlock) -> str:
    """The 403 words for :func:`require_target_block_write`. The block's CIDR
    and name only for a caller who may read it; otherwise just the id the
    caller sent, so the refusal is no way to learn what a block holds."""
    if user_has_permission(current_user, "read", "ip_block", block.id):
        return (
            f"Permission denied: need 'write' on target block "
            f"{block.network} ({block.name}, {block.id})"
        )
    return f"Permission denied: need 'write' on target block {block.id}"


async def _resize_parent_refusal(
    db: AsyncSession, current_user: User, parent_block_id: uuid.UUID | None
) -> str | None:
    """A resize is grow-only, so it always takes address space from the
    parent block; that is the parent owner's to allocate (#3439). Returns the
    refusal words when ``current_user`` may not write the parent, else None.
    A top-level block has no parent block (the space bounds it)."""
    if parent_block_id is None:
        return None
    parent = await db.get(IPBlock, parent_block_id)
    if parent is None or user_has_permission(current_user, "write", "ip_block", parent.id):
        return None
    return target_block_write_refusal(current_user, parent)


async def _require_resize_parent_write(
    db: AsyncSession, current_user: User, parent_block_id: uuid.UUID | None
) -> None:
    refusal = await _resize_parent_refusal(db, current_user, parent_block_id)
    if refusal is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=refusal)


router.include_router(io_router)

# NAT mappings — operator-curated metadata cross-referenced from IPAM
# rows. Lives under /api/v1/ipam/nat-mappings. Imported here to avoid
# touching the top-level api/v1/router.py — natural home is alongside
# the other IPAM tools.
#
# Behind the ``ipam.nat`` feature module (#2100): 404 while it is off, the
# same "not installed" answer every other module gives. The rows are not
# touched — the firewall mirrors keep writing them regardless.
from app.api.v1.ipam.nat import router as nat_router  # noqa: E402

router.include_router(nat_router, dependencies=[Depends(require_module("ipam.nat"))])

# IPAM templates (issue #26) — reusable stamp templates that pre-fill
# tags / CFs / DNS / DHCP / DDNS settings on block or subnet create.
# Lives under /api/v1/ipam/templates with its own ``manage_ipam_templates``
# permission gate.
from app.api.v1.ipam.templates_router import router as templates_router  # noqa: E402

router.include_router(templates_router)

# Subnet plans — multi-level CIDR designs applied transactionally.
# Lives under /api/v1/ipam/plans, parallel to /nat-mappings.
from app.api.v1.ipam.plans import router as plans_router  # noqa: E402

router.include_router(plans_router)

# Wake-on-LAN (issue #533) — POST /api/v1/ipam/addresses/{id}/wake sends a
# magic packet to the IP's MAC from the server or an appliance vantage.
from app.api.v1.ipam.wake import router as wake_router  # noqa: E402

router.include_router(wake_router)

# Decommission host (#4493) — preview a host's footprint across IPAM / DNS /
# DHCP, then remove the ticked rows through the normal delete paths.
from app.api.v1.ipam.host_footprint import router as host_footprint_router  # noqa: E402

router.include_router(host_footprint_router)

# ── Internal helpers ───────────────────────────────────────────────────────────


def _parse_network(network: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Parse and validate a CIDR string. Raises ValueError on bad input."""
    try:
        return ipaddress.ip_network(network, strict=False)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid CIDR notation: {network}",
        )


_BIGINT_MAX = 2**63 - 1


def _int64_count(n: int) -> int:
    """Saturate an address count at int64 for an ``int`` response field.

    The published schema types these as ``integer``, which a generated client
    (Swift ``Int``, Go ``int64``) decodes as 64-bit: a /64's 2^64 would fail
    to decode the whole response. The true figure rides in the sibling
    ``*_exact`` string field instead (#3322).
    """
    return min(n, _BIGINT_MAX)


_COUNT_DESC = (
    "Address count, saturating at 2^63-1 so it always fits int64. "
    "An IPv6 /64 or wider reads the cap here; see the *_exact field."
)
_EXACT_DESC = "The exact address count as a decimal string (IPv6 sizes exceed int64)."


def _total_ips(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> int:
    """Usable host count (excludes network/broadcast for IPv4 prefixlen < 31).

    IPv6 subnets can be up to 2^64 addresses (a /64), which overflows the
    BIGINT column backing ``Subnet.total_ips``. We clamp at BIGINT max —
    utilization_percent is effectively always 0 for a /64 regardless.
    """
    if isinstance(net, ipaddress.IPv6Network):
        # IPv6 has no broadcast. The network address is conventionally reserved
        # in many stacks (anycast subnet-router) but still addressable, so we
        # keep the full count and clamp to BIGINT.
        return min(net.num_addresses, _BIGINT_MAX)
    if net.prefixlen >= 31:
        return net.num_addresses
    return net.num_addresses - 2


async def _assert_no_overlap(
    db: AsyncSession,
    space_id: uuid.UUID,
    network: str,
    exclude_id: uuid.UUID | None = None,
) -> None:
    """Raise 409 if the given network overlaps with any existing subnet in the space."""
    # deleted_at IS NULL: this is raw SQL, so the ORM soft-delete filter
    # (do_orm_execute in app.db) does NOT apply — a trashed subnet must free
    # its CIDR for recreate/resize, matching the DHCP-scope fix b67286f (#490).
    q = (
        "SELECT network FROM subnet "
        "WHERE space_id = CAST(:space_id AS uuid) AND network && CAST(:network AS cidr) "
        "AND deleted_at IS NULL"
    )
    params: dict[str, Any] = {"space_id": str(space_id), "network": network}
    if exclude_id:
        q += " AND id != CAST(:exclude_id AS uuid)"
        params["exclude_id"] = str(exclude_id)
    result = await db.execute(text(q), params)
    row = result.fetchone()
    if row:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Network {network} overlaps with existing subnet {row[0]}",
        )
    # A CIDR held for a future project (#4492) is not allocatable either.
    from app.services.ipam.holds import assert_not_held  # noqa: PLC0415

    await assert_not_held(db, space_id, network)


async def _assert_no_block_overlap(
    db: AsyncSession,
    space_id: uuid.UUID,
    network: str,
    parent_block_id: uuid.UUID | None,
    exclude_id: uuid.UUID | None = None,
    for_restore: bool = False,
) -> list[uuid.UUID]:
    """Validate the new/updated block against its siblings.

    Siblings at the same level (top-level, or sharing
    ``parent_block_id``) cannot overlap — with one deliberate
    exception: when the new block is a **strict supernet** of an
    existing sibling, the sibling is returned in a "reparent
    candidates" list and the caller reparents it under the new block
    after insertion. This lets operators organise a flat top-level
    of `/16`s under a new `/12` without tripping the overlap check.

    Raises 409 on: exact duplicate, strict subset of a sibling
    (operator should set ``parent_block_id`` to that sibling
    instead), or any partial overlap. ``for_restore`` words the strict-subset
    refusal for the Trash's Restore, which takes no parent (#4228).
    """
    # deleted_at IS NULL: raw SQL bypasses the ORM soft-delete filter, so a
    # trashed block must free its CIDR for recreate/reparent (#490).
    q = (
        "SELECT id, network FROM ip_block "
        "WHERE space_id = CAST(:space_id AS uuid) "
        "AND network && CAST(:network AS cidr) "
        "AND deleted_at IS NULL"
    )
    params: dict[str, Any] = {"space_id": str(space_id), "network": network}
    if parent_block_id is None:
        q += " AND parent_block_id IS NULL"
    else:
        q += " AND parent_block_id = CAST(:parent_id AS uuid)"
        params["parent_id"] = str(parent_block_id)
    if exclude_id:
        q += " AND id != CAST(:exclude_id AS uuid)"
        params["exclude_id"] = str(exclude_id)
    rows = (await db.execute(text(q), params)).fetchall()
    if not rows:
        return []

    new_net = ipaddress.ip_network(network, strict=False)
    reparent: list[uuid.UUID] = []
    for row in rows:
        sibling_id = row[0]
        sibling_net = ipaddress.ip_network(str(row[1]), strict=False)
        if sibling_net == new_net:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Block {network} already exists at this level",
            )
        if sibling_net.subnet_of(new_net):  # type: ignore[arg-type]
            # New block is a strict supernet of this sibling. Reparent.
            reparent.append(sibling_id)
            continue
        if new_net.subnet_of(sibling_net):  # type: ignore[arg-type]
            if for_restore:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        f"Block {network} cannot be restored at the top level: its range is "
                        f"now inside live block {sibling_net}, and a restore does not "
                        f"re-parent a block. Move block {sibling_net} to another IP space, "
                        "or delete it (which takes everything in it to the Trash), "
                        "then restore this one."
                    ),
                )
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Block {network} is contained in existing block "
                    f"{sibling_net}; set parent_block_id to that block "
                    "instead of placing it at the same level."
                ),
            )
        # Neither contains the other → true partial overlap.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Block {network} overlaps with existing block {sibling_net}",
        )
    return reparent


async def _block_would_reparent(db: AsyncSession, space_id: uuid.UUID, network: str) -> bool:
    """Whether a new block at ``network`` has live blocks or subnets inside it."""
    return bool(
        await db.scalar(
            text(
                "SELECT EXISTS (SELECT 1 FROM ip_block WHERE space_id = CAST(:space_id AS uuid) "
                "AND deleted_at IS NULL AND network << CAST(:network AS cidr)) OR EXISTS ("
                "SELECT 1 FROM subnet WHERE space_id = CAST(:space_id AS uuid) "
                "AND deleted_at IS NULL AND network <<= CAST(:network AS cidr))"
            ),
            {"space_id": str(space_id), "network": network},
        )
    )


async def _lock_for_recount(db: AsyncSession, audit_lock: bool) -> None:
    """The first step of every recount (#3345): the audit-chain lock.

    Recounts lock subnet and block rows, and nearly every caller also writes
    an audit row, whose flush takes the global audit-chain advisory lock.
    Two transactions that take those two in opposite orders deadlock: one
    holds the audit lock and waits for a row, the other holds the row and
    waits for the audit lock. So the order is fixed here: audit lock, then
    subnet rows in id order, then block rows in id order. A caller that has
    staged its audit row already gets it from the autoflush; one that audits
    after the recount gets it now instead of after taking the rows.

    ``audit_lock=False`` is for a transaction that writes no audit row after
    this point (a lease-event batch, the expiry and orphan sweeps): it never
    waits for the audit lock, so it cannot close that cycle, and taking it
    would only serialise those batches behind every audited write.
    """
    if audit_lock:
        await lock_audit_chain(db)


def _expire_counters(db: AsyncSession) -> None:
    """Forget the subnet and block counters this session read earlier, so a
    recount writes its figures even when they equal that stale reading. For a
    request that works for long between the two (#6334)."""
    for obj in list(db.identity_map.values()):
        if isinstance(obj, Subnet):
            db.expire(obj, ["allocated_ips", "utilization_percent"])
        elif isinstance(obj, IPBlock):
            db.expire(obj, ["allocated_ips", "total_ips", "utilization_percent"])


async def _update_utilization(
    db: AsyncSession, subnet_id: uuid.UUID, *, audit_lock: bool = True
) -> None:
    """Recompute and persist allocated_ips and utilization_percent for a subnet."""
    await _lock_for_recount(db, audit_lock)
    allocated = (
        await db.scalar(
            select(func.count())
            .select_from(IPAddress)
            .where(IPAddress.subnet_id == subnet_id)
            .where(counts_toward_utilization())
        )
        or 0
    )

    subnet = await db.get(Subnet, subnet_id)
    if subnet:
        subnet.allocated_ips = allocated
        subnet.utilization_percent = (
            round(allocated / subnet.total_ips * 100, 2) if subnet.total_ips > 0 else 0.0
        )


async def _update_block_utilization(
    db: AsyncSession, block_id: uuid.UUID, *, audit_lock: bool = True
) -> None:
    """Recompute utilization_percent for a block by summing allocated IPs across all
    descendant subnets (recursive), expressed as a fraction of the block's CIDR size.
    Each subnet's network/broadcast addresses count as used here (#2982), so a
    block fully carved into full subnets reads 100%; the subnet's own counter
    still leaves them out (#2411). Also updates all ancestor blocks up the tree.
    """
    await _update_blocks_utilization(db, [block_id], audit_lock=audit_lock)


async def _update_blocks_utilization(
    db: AsyncSession, block_ids: Iterable[uuid.UUID], *, audit_lock: bool = True
) -> None:
    """``_update_block_utilization`` for many blocks at once (#2981): every
    block on the union of their chains is recounted exactly once, rather than
    once per block below it. A block's sum reads its descendant SUBNETS, not
    its child blocks, so the order does not matter for the result.

    It does matter for locking (#3345): two transactions recounting chains
    that share an ancestor (a Kea HA pair reports every lease twice, and the
    lease paths, the router and the hourly recount all write these rows)
    deadlock if they lock the rows in different orders. So the whole chain
    is locked up front, in id order, before anything is written, after the
    audit-chain lock (``_lock_for_recount``).

    The rows are taken FOR NO KEY UPDATE, the strength the UPDATE of the
    counts takes anyway, never FOR UPDATE: every insert of a child row holds
    FOR KEY SHARE on its parent block through the foreign key, FOR UPDATE
    waits on that, and two concurrent creates under one block then deadlock
    with the audit lock (ddi-pg walk of #3353)."""
    blocks: dict[uuid.UUID, IPBlock] = {}
    for start in block_ids:
        block = await db.get(IPBlock, start)
        while block is not None and block.id not in blocks:
            blocks[block.id] = block
            block = await db.get(IPBlock, block.parent_block_id) if block.parent_block_id else None
    if not blocks:
        return
    order = sorted(blocks)
    await _lock_for_recount(db, audit_lock)
    await db.execute(
        select(IPBlock.id)
        .where(IPBlock.id.in_(order))
        .order_by(IPBlock.id)
        .with_for_update(key_share=True)
    )
    await disable_jit_for_transaction(db)
    for block_id in order:
        await _recount_block(db, blocks[block_id])


async def _recount_block(db: AsyncSession, block: IPBlock) -> None:
    """Recount one block's cached counters from its descendant subnets."""
    # Sum each subnet's contribution (allocated_ips + its network/broadcast)
    # over this block and all descendant blocks.
    # deleted_at IS NULL guards: raw SQL bypasses the ORM soft-delete filter,
    # so trashed blocks/subnets would otherwise inflate the rollup (#490).
    contribution = block_subnet_contribution_sql("s")
    result = await db.execute(
        text(f"""
            WITH RECURSIVE descendants AS (
                SELECT id FROM ip_block
                WHERE id = CAST(:block_id AS uuid)
                  AND (deleted_at IS NULL OR deleted_at = :batch_at)
                UNION ALL
                SELECT b.id FROM ip_block b
                    INNER JOIN descendants d ON b.parent_block_id = d.id
                WHERE b.deleted_at IS NULL OR b.deleted_at = :batch_at
            )
            SELECT COALESCE(SUM({contribution}), 0)
            FROM subnet s
            WHERE s.block_id IN (SELECT id FROM descendants)
              AND (s.deleted_at IS NULL OR s.deleted_at = :batch_at)
        """),  # the fragment is a constant: no request input reaches it
        # A block trashed in this transaction counts its own batch (the rows
        # stamped with its deleted_at), so it matches the rows it holds
        # (#3354); a live block has no batch and counts live rows only.
        {"block_id": str(block.id), "batch_at": block.deleted_at},
    )
    net = ipaddress.ip_network(str(block.network), strict=False)
    block_total = net.num_addresses
    allocated = block_allocated(int(result.scalar() or 0), net)
    block.utilization_percent = block_utilization_percent(allocated, net)
    # Cache the raw counts too so block rows can render Used IPs (not just a
    # utilization bar). total_ips clamps to BIGINT for huge IPv6 blocks.
    block.allocated_ips = int(allocated)
    block.total_ips = min(block_total, _BIGINT_MAX)


async def _update_subnets_utilization(
    db: AsyncSession,
    subnet_ids: Iterable[uuid.UUID],
    *,
    audit_lock: bool = True,
    include_deleted: bool = False,
) -> None:
    """``_update_utilization`` for many subnets in one grouped count (#2981).

    ``include_deleted`` reads the rows a soft-delete stamped earlier in this
    transaction (#3354): the global soft-delete filter would hide them, and a
    trashed subnet's counter would keep what it held before its scopes'
    mirrors were freed."""
    opts: dict[str, bool] = {"include_deleted": True} if include_deleted else {}
    ids = list(dict.fromkeys(subnet_ids))
    if not ids:
        return
    # Locked in id order before counting, after the audit-chain lock, the
    # order every recount takes: two batches over overlapping subnets cannot
    # deadlock, and the second counts only after the first commits (#3345).
    # FOR NO KEY UPDATE, so an address insert's KEY SHARE on the subnet does
    # not block it (see ``_update_blocks_utilization``).
    await _lock_for_recount(db, audit_lock)
    await db.execute(
        select(Subnet.id)
        .where(Subnet.id.in_(ids))
        .order_by(Subnet.id)
        .with_for_update(key_share=True)
        .execution_options(**opts)
    )
    counts: dict[uuid.UUID, int] = {
        sid: int(n)
        for sid, n in (
            await db.execute(
                select(IPAddress.subnet_id, func.count())
                .where(IPAddress.subnet_id.in_(ids))
                .where(counts_toward_utilization())
                .group_by(IPAddress.subnet_id)
                .execution_options(**opts)
            )
        ).all()
    }
    for subnet in (
        await db.execute(select(Subnet).where(Subnet.id.in_(ids)).execution_options(**opts))
    ).scalars():
        allocated = counts.get(subnet.id, 0)
        subnet.allocated_ips = allocated
        subnet.utilization_percent = (
            round(allocated / subnet.total_ips * 100, 2) if subnet.total_ips > 0 else 0.0
        )


async def _resolve_effective_dns(
    db: AsyncSession, subnet: Subnet
) -> tuple[list[str], uuid.UUID | None, list[str]]:
    """Return ``(dns_group_ids, dns_zone_id, dns_additional_zone_ids)`` for a
    subnet, walking subnet → block ancestors → space.

    Every caller that needs to route DNS ops for a subnet MUST go through
    this helper — reading ``subnet.dns_group_ids`` / ``subnet.dns_zone_id``
    directly ignores the ``dns_inherit_settings`` toggle and will keep
    pushing to the previously-assigned server after the operator has
    flipped the subnet back to inherit (real bug, not hypothetical).

    Semantics mirror ``GET /subnets/{id}/effective-dns`` — that HTTP
    endpoint is the UI's source of truth; the two used to drift when
    this was a per-level ad-hoc walk.
    """
    # Subnet override wins if inherit is off.
    if not subnet.dns_inherit_settings:
        zone_id = stored_zone_uuid(subnet.dns_zone_id)
        return (
            list(subnet.dns_group_ids or []),
            zone_id,
            list(subnet.dns_additional_zone_ids or []),
        )
    # Walk up the block chain.
    current = await db.get(IPBlock, subnet.block_id) if subnet.block_id else None
    while current is not None:
        if not current.dns_inherit_settings:
            zone_id = stored_zone_uuid(current.dns_zone_id)
            return (
                list(current.dns_group_ids or []),
                zone_id,
                list(current.dns_additional_zone_ids or []),
            )
        if current.parent_block_id:
            current = await db.get(IPBlock, current.parent_block_id)
        else:
            # Reached the root block — fall through to the space. The
            # space has no ``inherit`` flag; it's always the root.
            space = await db.get(IPSpace, current.space_id)
            if space is None:
                break
            zone_id = stored_zone_uuid(space.dns_zone_id)
            return (
                list(space.dns_group_ids or []),
                zone_id,
                list(space.dns_additional_zone_ids or []),
            )
    return ([], None, [])


async def _resolve_effective_zone(db: AsyncSession, subnet: Subnet) -> uuid.UUID | None:
    """Return the effective forward DNS zone UUID for a subnet."""
    _, zone_id, _ = await _resolve_effective_dns(db, subnet)
    return zone_id


# ── Assignment collision warnings ─────────────────────────────────────────────
#
# Non-fatal guardrails on IP create / update. Two kinds of collision:
#
#   1. FQDN  — same ``(lower(hostname), forward_zone_id)`` on another IP.
#              Often accidental (two people naming a host "web"); occasionally
#              deliberate (round-robin A records). Warn + let user confirm.
#   2. MAC   — same MAC address on another IP in any subnet. Usually means
#              the MAC was cloned / moved; the old row should be decommissioned
#              before re-use.
#
# Both are *warnings*, not errors. If the client re-submits with ``force=True``
# the write proceeds.

_MAC_DELIMS = re.compile(r"[:\-.\s]")


def _normalize_mac(raw: str | None) -> str | None:
    """Canonicalize a user-entered MAC to 12 lowercase hex chars, or None.

    Accepts ``aa:bb:cc:dd:ee:ff``, ``aa-bb-cc-dd-ee-ff``,
    ``aabb.ccdd.eeff``, or bare ``aabbccddeeff``. Returns ``None`` when the
    input is missing or not 12 hex chars — the caller skips the MAC check
    and lets the DB layer surface any hard error at insert time.
    """
    if not raw:
        return None
    cleaned = _MAC_DELIMS.sub("", raw.strip()).lower()
    if len(cleaned) != 12 or not all(c in "0123456789abcdef" for c in cleaned):
        return None
    return cleaned


async def _names_of_other_tenants(
    db: AsyncSession, names: Collection[str], zone_ids: Collection[uuid.UUID]
) -> set[tuple[str, uuid.UUID]]:
    """``(lower-cased name, zone id)`` pairs of ``names`` in ``zone_ids`` that an
    address of another tenant holds, in IPAM or by a record in DNS. Empty for a
    caller with no tenant scope.

    DNS zones are shared between tenants and a tenant user's reads are narrowed
    to their own, so this reads every tenant's rows. Nothing it finds may be
    told to the caller beyond that the name is in use.
    """
    scope = session_scope(db)
    wanted = {n.strip().lower() for n in names if n and n != "gateway"}  # never published
    if scope is None or not wanted or not zone_ids:
        return set()
    others = and_(IPSpace.tenant_id.is_not(None), IPSpace.tenant_id.not_in(list(scope)))
    in_ipam = (
        select(func.lower(IPAddress.hostname), IPAddress.forward_zone_id)
        .join(Subnet, Subnet.id == IPAddress.subnet_id)
        .join(IPSpace, IPSpace.id == Subnet.space_id)
        .where(
            others,
            func.lower(IPAddress.hostname).in_(wanted),
            IPAddress.forward_zone_id.in_(zone_ids),
            holds_address(),
        )
    )
    in_dns = (
        select(func.lower(DNSRecord.name), DNSRecord.zone_id)
        .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
        .join(Subnet, Subnet.id == IPAddress.subnet_id)
        .join(IPSpace, IPSpace.id == Subnet.space_id)
        .where(
            others,
            func.lower(DNSRecord.name).in_(wanted),
            DNSRecord.zone_id.in_(zone_ids),
            DNSRecord.record_type.in_(["A", "AAAA", "CNAME"]),
        )
    )
    # A row given no zone takes its subnet's at the next DNS sync.
    unzoned = (
        select(func.lower(IPAddress.hostname), Subnet.id)
        .join(Subnet, Subnet.id == IPAddress.subnet_id)
        .join(IPSpace, IPSpace.id == Subnet.space_id)
        .where(
            others,
            func.lower(IPAddress.hostname).in_(wanted),
            IPAddress.forward_zone_id.is_(None),
            IPAddress.status.not_in(["network", "broadcast"]),
            holds_address(),
        )
    )
    found: set[tuple[str, uuid.UUID]] = set()
    with every_tenant(db):
        for query in (in_ipam, in_dns):
            found |= {(name, zone_id) for name, zone_id in (await db.execute(query)).all()}
        zone_of: dict[uuid.UUID, uuid.UUID | None] = {}
        for name, subnet_id in (await db.execute(unzoned)).all():
            if subnet_id not in zone_of:
                other = await db.get(Subnet, subnet_id)
                zone_of[subnet_id] = await _resolve_effective_zone(db, other) if other else None
            zone_id = zone_of[subnet_id]
            if zone_id is not None and zone_id in zone_ids:
                found.add((name, zone_id))
    return found


async def other_tenant_name_refusal(
    db: AsyncSession,
    hostname: str | None,
    zone_ids: Collection[uuid.UUID],
    *,
    ip: IPAddress | None = None,
) -> str | None:
    """Why a tenant user may not publish ``hostname`` into ``zone_ids``, or
    None. ``force`` does not lift it, and the words name no tenant, address,
    subnet or owner. A zone ``ip`` already has a host record in at that name is
    not asked about, so a row that shares a name stays editable."""
    if session_scope(db) is None or not hostname:
        return None
    zones = set(zone_ids)
    if ip is not None and zones:
        zones -= set(
            await db.scalars(
                select(DNSRecord.zone_id).where(
                    DNSRecord.ip_address_id == ip.id,
                    DNSRecord.ip_alias.is_(False),
                    DNSRecord.record_type.in_(["A", "AAAA"]),
                    func.lower(DNSRecord.name) == hostname.strip().lower(),
                )
            )
        )
    if not await _names_of_other_tenants(db, [hostname], zones):
        return None
    return f"The name {hostname.strip()} is already in use."


async def _refuse_name_of_another_tenant(
    db: AsyncSession,
    subnet: Subnet,
    hostname: str,
    zone_id: uuid.UUID | None,
    extra_zone_ids: Collection[object] | None,
) -> None:
    """409 when a tenant user's new row would hold another tenant's name.
    ``zone_id`` None (no zone chosen, or "None (no DNS record)") is asked about
    the subnet's zone, which the next DNS sync would publish the row into."""
    if session_scope(db) is None:
        return
    zone_id = zone_id or await _resolve_effective_zone(db, subnet)
    taken = await other_tenant_name_refusal(
        db, hostname, forward_zone_ids_in_order(zone_id, extra_zone_ids)
    )
    if taken is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, taken)


async def _check_ip_collisions(
    db: AsyncSession,
    *,
    hostname: str | None,
    forward_zone_id: uuid.UUID | None,
    mac_address: str | None,
    exclude_ip_id: uuid.UUID | None = None,
    role: str | None = None,
    subnet: Subnet | None = None,
    address: str | None = None,
    space_id: uuid.UUID | None = None,
) -> list[dict[str, Any]]:
    """Return FQDN + MAC + PTR collision warnings for a pending IP assignment.

    - FQDN check runs only when both ``hostname`` and ``forward_zone_id``
      resolve — nothing to collide on otherwise. What "taken" means is
      ``name_collisions.name_holders``.
    - MAC check runs only when a well-formed MAC is supplied; Postgres's
      MACADDR comparison normalizes canonical forms automatically, but we
      still prefilter malformed input so the query doesn't error out.
    - ``exclude_ip_id`` is set on update so the IP doesn't collide with
      its own current state.
    - ``role`` carries the pending row's role. When the role is in
      ``IP_ROLES_SHARED`` (``anycast`` / ``vip`` / ``vrrp``) the IP is
      intentionally shared across multiple devices — same MAC on two
      rows is the *correct* configuration for an HA pair using a
      common virtual MAC, so the MAC-collision warning is suppressed.
      The FQDN check still runs (a duplicate hostname on a VIP isn't a
      shared-by-design pattern, just an operator typo).
    - PTR check (#844) runs when ``subnet`` + ``address`` are supplied AND
      the pending row would actually publish DNS (hostname + forward zone —
      ``_sync_dns_record`` only writes a PTR alongside a forward record): if
      the reverse zone this IP would land in already holds a PTR at the same
      name from a *different* IP row (a manual PTR, or pre-existing
      cross-space data from before the #844 space guards), warn rather than
      silently stacking a second value onto the RRset.
    - The MAC check is confined to the pending row's IP space (#2577):
      spaces are independent networks, so the same MAC in another space is
      not a collision. The space comes from ``space_id``, else ``subnet``,
      else the row being updated (``exclude_ip_id``); with none of those
      the check stays platform-wide.
    """
    warnings: list[dict[str, Any]] = []

    if hostname and forward_zone_id:
        host_lower = hostname.strip().lower()
        key = (forward_zone_id, host_lower)
        holders = await name_holders(
            db, [key], exclude_ip_ids=[exclude_ip_id] if exclude_ip_id else []
        )
        for holder in holders.get(key, []):
            warnings.append(
                {
                    "kind": "fqdn_collision",
                    "fqdn": f"{holder.hostname}.{holder.zone_name.rstrip('.')}",
                    "existing_ip": str(holder.ip.address),
                    "existing_subnet": holder.subnet_network,
                    "existing_ip_id": str(holder.ip.id),
                }
            )

    mac_norm = _normalize_mac(mac_address)
    skip_mac_check = role in IP_ROLES_SHARED
    if mac_norm and mac_address is not None and not skip_mac_check:
        mac_space_id = space_id
        if mac_space_id is None and subnet is not None:
            mac_space_id = subnet.space_id
        if mac_space_id is None and exclude_ip_id is not None:
            mac_space_id = (
                await db.execute(
                    select(Subnet.space_id)
                    .join(IPAddress, IPAddress.subnet_id == Subnet.id)
                    .where(IPAddress.id == exclude_ip_id)
                )
            ).scalar_one_or_none()
        q = (
            select(IPAddress, Subnet.network)
            .join(Subnet, Subnet.id == IPAddress.subnet_id)
            .where(IPAddress.mac_address == mac_address)
        )
        if mac_space_id is not None:
            q = q.where(Subnet.space_id == mac_space_id)
        if exclude_ip_id is not None:
            q = q.where(IPAddress.id != exclude_ip_id)
        for ip, subnet_network in (await db.execute(q)).all():
            warnings.append(
                {
                    "kind": "mac_collision",
                    "mac_address": str(ip.mac_address),
                    "existing_ip": str(ip.address),
                    "existing_hostname": ip.hostname,
                    "existing_subnet": str(subnet_network),
                    "existing_ip_id": str(ip.id),
                }
            )

    if subnet is not None and address and hostname and forward_zone_id:
        try:
            ip_obj = ipaddress.ip_address(address)
        except ValueError:
            ip_obj = None
        if ip_obj is not None:
            fwd_zone = await db.get(DNSZone, forward_zone_id)
            rev_zone = await _resolve_reverse_zone(
                db, subnet, ip_obj, fwd_zone.view_id if fwd_zone else None
            )
            if rev_zone is not None:
                rev_pointer_full = ip_obj.reverse_pointer + "."
                rev_zone_name = rev_zone.name.rstrip(".") + "."
                if rev_pointer_full == rev_zone_name:
                    ptr_name = "@"
                else:
                    ptr_name = rev_pointer_full[: -(len(rev_zone_name) + 1)]
                q = select(DNSRecord).where(
                    DNSRecord.zone_id == rev_zone.id,
                    DNSRecord.record_type == "PTR",
                    DNSRecord.name == ptr_name,
                )
                if exclude_ip_id is not None:
                    q = q.where(
                        or_(
                            DNSRecord.ip_address_id.is_(None),
                            DNSRecord.ip_address_id != exclude_ip_id,
                        )
                    )
                for rec in (await db.execute(q)).scalars().all():
                    warnings.append(
                        {
                            "kind": "ptr_collision",
                            "zone": rev_zone.name,
                            "ptr_name": ptr_name,
                            "existing_value": rec.value,
                            "existing_record_id": str(rec.id),
                        }
                    )

    return warnings


def _collision_http_exc(warnings: list[dict[str, Any]]) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail={"warnings": warnings, "requires_confirmation": True},
    )


def _dynamic_pool_warning(
    address: str, ip_int: int, ranges: list[tuple[int, int]]
) -> dict[str, Any]:
    """Build the 'inside a dynamic DHCP pool' soft-collision warning (#631).

    In-pool allocation is allowed but flagged: the DHCP server owns the range
    and will lease it on ``DISCOVER``. A bare IPAM row at
    ``status="static_dhcp"`` now creates its ``DHCPStaticAssignment``
    server-side when the subnet has exactly one matching DHCP scope
    (#1628), but an ordinary in-pool row has no reservation behind it, so
    nothing tells the server to stop handing the address out. The operator
    confirms via ``force=True`` and is reminded to also pin a matching
    static reservation on the scope.
    """
    pool_start = pool_end = None
    for start, end in ranges:
        if start <= ip_int <= end:
            pool_start = str(ipaddress.ip_address(start))
            pool_end = str(ipaddress.ip_address(end))
            break
    return {
        "kind": "dynamic_pool",
        "address": address,
        "pool_start": pool_start,
        "pool_end": pool_end,
    }


async def _check_public_facing_warnings(
    db: AsyncSession,
    *,
    address: str,
    forward_zone_id: uuid.UUID | None,
    extra_zone_ids: list[str] | None,
    user: Any | None = None,
) -> list[dict[str, Any]]:
    """Issue #25 safety guard. Return warnings when a private IP is
    being published into a zone whose group is flagged
    ``is_public_facing=True``. Public IPs and non-public-facing
    groups produce no warning.

    The warnings flow through the same ``_collision_http_exc`` shape
    as MAC / FQDN collisions so the frontend's existing
    ``requires_confirmation`` path lights up automatically — operator
    types the CIDR to confirm and re-submits with ``force=True``.

    The warning names only what ``user`` can read: the zone needs ``read`` on
    that ``dns_zone``, the server group ``read`` on that ``dns_group``. For
    anything unreadable the wording is generic and the ``zone`` / ``group``
    key is left out, as ``_redact_foreign_collisions`` leaves out what a
    caller may not see. ``user=None`` is for a caller that never returns the
    warning as-is but words it for its own reader (the request portal's
    ``_describe_address_warnings``): it gets both names.
    """
    from app.services.ipam.classify import is_private_ip

    if not is_private_ip(address):
        return []
    zone_ids: list[uuid.UUID] = []
    if forward_zone_id is not None:
        zone_ids.append(forward_zone_id)
    for raw in extra_zone_ids or []:
        try:
            zone_ids.append(uuid.UUID(str(raw)))
        except (ValueError, TypeError):
            continue
    if not zone_ids:
        return []

    rows = (
        await db.execute(
            select(DNSZone.id, DNSZone.name, DNSServerGroup.id, DNSServerGroup.name)
            .join(DNSServerGroup, DNSServerGroup.id == DNSZone.group_id)
            .where(DNSZone.id.in_(zone_ids))
            .where(DNSServerGroup.is_public_facing.is_(True))
        )
    ).all()

    warnings: list[dict[str, Any]] = []
    for zone_id, zone_name, group_id, group_name in rows:
        zone_shown = user is None or user_has_permission(user, "read", "dns_zone", str(zone_id))
        group_shown = user is None or user_has_permission(user, "read", "dns_group", str(group_id))
        if zone_shown and group_shown:
            message = (
                f"{address} is a private (RFC 1918 / CGNAT / ULA / "
                f"link-local) address; publishing it into zone "
                f"'{zone_name}' in group '{group_name}' (marked "
                f"public-facing) would expose internal IPs through a "
                f"publicly reachable resolver."
            )
        else:
            where = f"its DNS zone '{zone_name}'" if zone_shown else "its DNS zone"
            message = (
                f"{address} is a private (RFC 1918 / CGNAT / ULA / "
                f"link-local) address but {where} is served by a "
                f"public-facing server group."
            )
        warning: dict[str, Any] = {
            "type": "public_facing_private_ip",
            "field": "extra_zone_ids",
            "message": message,
        }
        if zone_shown:
            warning["zone"] = zone_name
        if group_shown:
            warning["group"] = group_name
        warnings.append(warning)
    return warnings


async def _record_mac_history(db: AsyncSession, ip_id: uuid.UUID, mac_address: str | None) -> None:
    """Thin alias of :func:`app.services.ipam.mac_history.record_mac_history`."""
    await record_mac_history(db, ip_id, mac_address, source="ipam")


def _enforce_token_scope(
    user: Any, resource_type: str, resource_id: uuid.UUID, action: str
) -> None:
    """403 when a resource-scoped API token (#374) isn't granted ``action`` on
    this resource.

    No-op for sessions / unscoped tokens (``token_scope_allows`` returns True),
    so normal callers are unaffected — only a resource-bound token is
    constrained. Centralised so every by-id read/write handler gates the same
    way and the check can't silently drift out of lockstep with
    ``services.api_token_scopes.TOKEN_GRANT_RESOURCE_TYPES`` (#484 / #400 L4).
    """
    if not token_scope_allows(user, resource_type, resource_id, action):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"API token is not scoped to this {resource_type.replace('_', ' ')}",
        )


def _enforce_subnet_token_scope(user: Any, subnet_id: uuid.UUID, action: str) -> None:
    """403 when a resource-scoped API token (#374) isn't granted ``action`` on
    this subnet.

    Thin wrapper over :func:`_enforce_token_scope` — only a subnet-bound token
    is constrained to its subnet for IP create / edit / delete / next-IP / list.
    The "subnet" wording keeps the existing error message stable.
    """
    _enforce_token_scope(user, "subnet", subnet_id, action)


def _refuse_bound_token_new_subnet(user: Any) -> None:
    """403 when an API token bound to specific subnets (#374) asks for a write
    that replaces rows with new ones (split, merge). The new subnets are under
    no grant, and the rows it names are removed with only ``write`` on them."""
    if not token_scope_allows(user, "subnet", None, "write"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="API token is bound to a specific subnet and cannot split or merge subnets",
        )


def _token_subnet_scope_uuids(user: Any) -> set[uuid.UUID] | None:
    """Subnet UUIDs a subnet-scoped token may enumerate, or ``None`` for none.

    The list-endpoint counterpart to :func:`_enforce_subnet_token_scope` (#523):
    ``GET /subnets`` / ``/blocks`` / ``/spaces`` narrow to only the subnet(s) a
    resource-scoped token (#374) is bound to — plus their parent block / space —
    so a subnet-bound token can't read the whole tree via list even though the
    by-id reads are already gated. ``None`` = no filtering (session / plain
    token / subnet-wildcard grant); an empty set = a token scoped only to other
    resource types (e.g. ``dns_zone``), which sees no subnets at all.
    """
    scoped = token_scoped_resource_ids(user, "subnet")
    if scoped is None:
        return None
    out: set[uuid.UUID] = set()
    for rid in scoped:
        try:
            out.add(uuid.UUID(str(rid)))
        except (ValueError, TypeError):
            continue
    return out


def _refuse_container_scan_for_bound_token(user: Any) -> None:
    """403 for a subnet-bound token on a route whose answer is a fact about
    every subnet in a block or space (free space, an allocation plan).

    Rows can be narrowed to a token's subnets; free space cannot — the free
    ranges of a block are its whole occupancy seen from the other side, and a
    plan computed from only the token's own subnets would offer ranges that
    are already allocated. ``ip_block`` / ``ip_space`` are not grantable, so
    a token bound to subnets has no instance these answers could be scoped to.
    Sessions, unbound tokens and wildcard ``subnet`` grants are unaffected.
    """
    if _token_subnet_scope_uuids(user) is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "API token is bound to specific subnets; free-space queries over a "
                "block or space need a credential that is not"
            ),
        )


async def _assert_dns_groups_exist(
    db: AsyncSession,
    group_ids: Iterable[Any] | None,
    *,
    already: Iterable[Any] | None = None,
) -> None:
    """422 when ``dns_group_ids`` names a DNS server group that does not exist
    (#3433).

    The column is a JSONB id list with no foreign key, so nothing in the
    database refuses an id that names no group: it would be stored, counted as
    an inherited group by every subnet underneath and returned by
    effective-dns, while the group picker shows none. The validators already
    refuse a non-UUID; this refuses a UUID that names nothing.

    ``already`` is what the row stores now. Those ids pass whatever they name:
    the edit dialogs send the row's groups on every Save, so a row that carries
    a dead id (a selective IPAM restore from a backup whose groups are gone)
    must still take an unrelated edit. Only a NEW dead id is refused."""
    stored = set(stored_uuid_list(already))
    wanted = {uuid.UUID(str(g)) for g in group_ids or [] if g} - stored
    if not wanted:
        return
    found = set(
        (await db.execute(select(DNSServerGroup.id).where(DNSServerGroup.id.in_(wanted))))
        .scalars()
        .all()
    )
    missing = sorted(str(g) for g in wanted - found)
    if missing:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"dns_group_ids names DNS server group(s) that do not exist: "
            f"{', '.join(missing)}",
        )


async def _enforce_zone_token_scope(
    db: AsyncSession,
    user: Any,
    subnet: Subnet | None,
    zone_ids: Iterable[Any],
    *,
    already: Iterable[Any] = (),
    action: str = "write",
) -> None:
    """403 when a resource-scoped token names a DNS zone it holds no grant on
    for ``action`` (GHSA-875w-8f2h-9mw6): ``write`` to publish into it, the
    default, or ``read`` to take records from it.

    IPAM writes take the zone to publish into from the request body
    (``dns_zone_id``, ``extra_zone_ids``, a subnet's own zone bindings). The
    router gate only sees the path, and ``ipam:write`` never evaluates the DNS
    write it causes, so a token bound to one subnet could publish into any zone
    whose id it knew. A zone passes when it is one of ``subnet``'s effective
    zones (what that subnet publishes into anyway), one already in ``already``
    (the row's current binding, so a re-save is not refused), or a zone the
    token holds a ``dns_zone`` grant on. Sessions, unscoped tokens and tokens
    with a wildcard ``dns_zone`` grant are not checked.
    """
    wanted = {str(z) for z in zone_ids if z}
    if not wanted or token_scoped_resource_ids(user, "dns_zone") is None:
        return
    allowed = {str(z) for z in already if z}
    if subnet is not None:
        _, primary, additional = await _resolve_effective_dns(db, subnet)
        allowed |= {str(z) for z in (additional or []) if z}
        if primary is not None:
            allowed.add(str(primary))
    for zid in sorted(wanted - allowed):
        if not token_scope_allows(user, "dns_zone", zid, action):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"API token is not scoped to DNS zone {zid}",
            )


# Subnet fields that point the subnet at ANOTHER resource. A caller who writes
# the subnet only through a grant scoped to it (#2438) may not change them:
# the grant names this subnet, not the customer, site, VLAN, DHCP server group
# or DNS servers it would be attached to. The inherit switches count too:
# flipping one re-points the subnet at the parent's servers and zones.
# (DNS zones are checked separately by ``_assert_scoped_zones``, which also
# lets the subnet's own zones through.)
_SUBNET_BINDING_FIELDS = (
    "block_id",
    "customer_id",
    "site_id",
    "vlan_ref_id",
    "dhcp_server_group_id",
    "dns_group_ids",
    "ddns_domain_override",
    "dns_inherit_settings",
    "dhcp_inherit_settings",
    "ddns_inherit_settings",
)


# The same rule for a grant scoped to one space or one block (#3039): the grant
# names that item, not the DNS / DHCP servers, zones, customer, site, VRF, ASN
# or parent it would be attached to. Nor does it name the subnets underneath,
# so the settings those subnets INHERIT from the item (DDNS, the DNS / DHCP
# inherit switches, split-horizon, do-not-probe) are refused too: flipping one
# re-points or re-enables every descendant, none of which the grant reaches
# (clearing a space's do-not-probe would open every fragile subnet in it to
# sweeps, #722).
_SPACE_BINDING_FIELDS = (
    "dns_group_ids",
    "dns_zone_id",
    "dns_additional_zone_ids",
    "dhcp_server_group_id",
    "ddns_domain_override",
    "vrf_id",
    "asn_id",
    "customer_id",
    "ddns_enabled",
    "ddns_hostname_policy",
    "ddns_ttl",
    "do_not_probe",
    # Install-wide: which space is the default is not a property of one space.
    "is_default",
)
_BLOCK_BINDING_FIELDS = _SPACE_BINDING_FIELDS + (
    "parent_block_id",
    "site_id",
    "dns_inherit_settings",
    "dhcp_inherit_settings",
    "dns_split_horizon",
    "ddns_inherit_settings",
)
# Fields whose handler treats an explicit null as "leave unchanged" (the
# ``exclude_none`` dump), so a null there changes nothing and must not be
# refused as a change.
_SPACE_NULL_IS_NOOP = frozenset(
    {
        "is_default",
        "dns_group_ids",
        "dns_additional_zone_ids",
        "ddns_enabled",
        "ddns_hostname_policy",
        "do_not_probe",
    }
)
_BLOCK_NULL_IS_NOOP = frozenset(
    {
        "ddns_enabled",
        "ddns_hostname_policy",
        "ddns_inherit_settings",
        "do_not_probe",
        "dns_split_horizon",
    }
)


def _sent_fields(body: BaseModel) -> dict[str, Any]:
    """The fields a request body set, with their values."""
    return {name: getattr(body, name) for name in body.model_fields_set}


def _assert_scoped_item_bindings(
    user: Any,
    rtype: str,
    changes: Mapping[str, Any],
    row: Any,
    fields: tuple[str, ...],
    null_is_noop: frozenset[str] = frozenset(),
) -> None:
    """403 when a holder of a grant scoped to one ``rtype`` row changes a field
    that points it at another resource, or that its descendants inherit
    (#3039). Re-sending the current value passes, and so does a caller holding
    the type-level write. ``changes`` is what the write would set: a request's
    sent fields, or the columns a template apply would stamp."""
    if user_has_permission(user, "write", rtype):
        return
    for field in fields:
        if field not in changes:
            continue
        value = changes[field]
        if value is None and field in null_is_noop:
            continue
        if _binding_value(value) != _binding_value(getattr(row, field, None)):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=scoped_grant_refusal(field, rtype),
            )


def _subnet_write_is_scoped(user: Any) -> bool:
    """True when ``user`` writes subnets only through grants scoped to
    individual subnets (#2438): a role holding no type-level subnet write, or
    an API token bound to specific subnets (#374), whatever its owner holds.
    The type-level question alone answers yes for such a token, since it asks
    for no row."""
    if token_scoped_resource_ids(user, "subnet") is not None:
        return True
    return not user_has_permission(user, "write", "subnet")


def _binding_value(value: Any) -> Any:
    # null, an empty list and an empty string are all "no binding": the Edit
    # dialog sends null for a subnet whose stored default is [] (#2438).
    if value is None or value == [] or value == "":
        return None
    if isinstance(value, list):
        return sorted(str(v) for v in value)
    return str(value)


async def _assert_scoped_zones(
    db: AsyncSession,
    user: Any,
    subnet: Subnet,
    zone_ids: Iterable[Any],
    *,
    already: Iterable[Any] = (),
) -> None:
    """403 when a caller without type-level subnet write (#2438) names a DNS
    zone the subnet does not already publish into and the caller holds no
    write on. That is a holder of a grant scoped to one subnet, or one admitted
    to the address routes through an address set.

    The zone in an IPAM body decides where records are written, so without
    this a grant on one subnet or set would publish into any zone whose id the
    holder knew. A scoped grant must not reach a zone it never named. A zone in
    ``already`` (a row's current binding) passes, so a re-save is not refused.
    A caller holding the type-level subnet write is not checked.

    A tenant user (#4263) is always checked, and no grant lets them past: DNS
    zones stay install-wide in multi-tenancy phase 1, so a tenant publishes
    only into the zones its subnet was given by a global operator."""
    tenant_user = session_scope(db) is not None
    if not tenant_user and not _subnet_write_is_scoped(user):
        return
    wanted = {str(z) for z in zone_ids if z}
    if not wanted:
        return
    _, primary, additional = await _resolve_effective_dns(db, subnet)
    allowed = {str(z) for z in (additional or []) if z}
    allowed |= {str(z) for z in already if z}
    if primary is not None:
        allowed.add(str(primary))
    for zid in sorted(wanted - allowed):
        if tenant_user:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "A tenant user can publish only into the DNS zones the subnet already "
                    "uses (DNS zones are shared across tenants)"
                ),
            )
        if not token_scope_allows(user, "dns_zone", zid, "write"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"API token is not scoped to DNS zone {zid}",
            )
        if not user_has_permission(user, "write", "dns_zone", zid):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: need 'write' on 'dns_zone' {zid}",
            )


def _refuse_tenant_probing(db: AsyncSession, detail: str = TENANT_REFUSED_DETAIL) -> None:
    """Scheduled discovery and device profiling probe the customer's network,
    so a tenant user may not turn them on, or up: the rule Discover now and
    Profile follow (#6027)."""
    if session_scope(db) is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=detail)


def _refuse_beside_no_dns(
    dns_zone_id: str | None, extra_zone_ids: Iterable[str] | None, aliases: list[Any]
) -> None:
    """422 for a create with DNS zone "None" (``""``) that also asks for an
    extra zone or an alias (#6879): neither has anything to go with, and both
    were dropped without a word."""
    if dns_zone_id != "":
        return
    if extra_zone_ids:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            'extra_zone_ids cannot be combined with DNS zone "None": an address '
            "with no zone is published nowhere. Pick a DNS zone, or leave out the extra zones.",
        )
    if aliases:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            'aliases cannot be combined with DNS zone "None". Pick a DNS zone, or add '
            "the aliases to the address afterwards: they wait until it has a zone.",
        )


def _refuse_tenant_aliases(db: AsyncSession, aliases: list[Any]) -> None:
    """Aliases are DNS records, and a tenant user is refused the alias endpoints
    (``tenant_policy``), so an address create or Next available may not carry
    any either."""
    if aliases and session_scope(db) is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=TENANT_REFUSED_DETAIL)


# Body fields that name an object of a list shared by the whole install, whose
# own routes are refused to tenant users.
_TENANT_SHARED_REF_FIELDS = (
    "vlan_ref_id",
    "vrf_id",
    "asn_id",
    "customer_id",
    "site_id",
    "owner_user_id",
)


def _refuse_tenant_shared_refs(db: AsyncSession, body: BaseModel, row: Any = None) -> None:
    """A tenant user does not point an IPAM row at a VLAN, VRF, ASN, customer,
    site or owner (#6531). As with the DNS / DHCP columns, the value ``row``
    already holds may be sent back, and the field may be cleared."""
    if session_scope(db) is None:
        return
    for field in _TENANT_SHARED_REF_FIELDS:
        value = getattr(body, field, None)
        if value is not None and (row is None or getattr(row, field) != value):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "A tenant user cannot assign VLANs, VRFs, ASNs, customers, sites or "
                    "owners to IPAM rows (they are shared across tenants)"
                ),
            )


def _refuse_tenant_template(db: AsyncSession, template_id: uuid.UUID | None) -> None:
    """The template catalogue is shared by the whole install and a tenant user
    is refused its routes (``tenant_policy``), so a create may not apply one
    either (#6529)."""
    if template_id is not None and session_scope(db) is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=TENANT_REFUSED_DETAIL)


_TENANT_PROBE_TUNING_DETAIL = (
    "A tenant user cannot make discovery or profiling run more often or change the scan preset"
)


def _guard_tenant_probe_update(db: AsyncSession, subnet: Subnet, body: "SubnetUpdate") -> None:
    """Re-sending a stored setting, turning a probe off and running it less
    often are not turning it on or up. The settings of a probe that is off
    send nothing, so they are not held."""
    for flag in ("discovery_enabled", "auto_profile_on_dhcp_lease"):
        if getattr(body, flag) and not getattr(subnet, flag):
            _refuse_tenant_probing(db)
    interval = body.discovery_interval_minutes
    refresh = body.auto_profile_refresh_days
    preset = body.auto_profile_preset
    discovering = subnet.discovery_enabled and body.discovery_enabled is not False
    profiling = subnet.auto_profile_on_dhcp_lease and body.auto_profile_on_dhcp_lease is not False
    if (discovering and interval is not None and interval < subnet.discovery_interval_minutes) or (
        profiling
        and (
            (refresh is not None and refresh < subnet.auto_profile_refresh_days)
            or (preset is not None and preset != subnet.auto_profile_preset)
        )
    ):
        _refuse_tenant_probing(db, _TENANT_PROBE_TUNING_DETAIL)


async def _assert_scoped_subnet_changes(
    db: AsyncSession, user: Any, subnet: Subnet, changes: Mapping[str, Any]
) -> None:
    """403 when a caller without type-level subnet write (#2438) makes a change
    to ``subnet`` that a grant scoped to it does not reach. ``changes`` is what
    the write would set: a request's sent fields, or the columns a template
    apply would stamp. ``subnet`` still holds the stored values."""
    if not _subnet_write_is_scoped(user):
        return
    for field in _SUBNET_BINDING_FIELDS:
        if field not in changes or (field == "block_id" and changes[field] is None):
            continue  # a null block_id leaves the parent alone
        if _binding_value(changes[field]) != _binding_value(getattr(subnet, field)):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=scoped_grant_refusal(field, "subnet"),
            )
    # The switches are judged on the value the write will STORE, not only on
    # what it names: ``ddns_enabled: true`` and a primary ``dns_zone_id`` clear
    # DDNS / DNS inheritance in ``update_subnet``, whatever the request says
    # about the switch itself.
    for field, flips in (
        ("dns_inherit_settings", bool(changes.get("dns_zone_id"))),
        ("ddns_inherit_settings", changes.get("ddns_enabled") is True),
    ):
        stored = getattr(subnet, field)
        if changes.get(field) is not None:
            stored = changes[field]
        if flips:
            stored = False
        if stored != getattr(subnet, field):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=scoped_grant_refusal(field, "subnet"),
            )
    await _assert_scoped_zones(
        db,
        user,
        subnet,
        [changes.get("dns_zone_id"), *(changes.get("dns_additional_zone_ids") or [])],
    )


async def _redact_foreign_collisions(
    db: AsyncSession, user: Any, subnet_id: uuid.UUID, warnings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Strip the details of a collision with a row in another subnet that the
    caller cannot read, and of a PTR already at the name that the caller may
    not be told about.

    A scoped subnet holder (#2438), an address-set delegate or a token bound to
    specific subnets (#374) still learns that a hostname or MAC is in use,
    which is what the warning is for, but not where: otherwise every address
    create is an oracle for the rest of the estate. Each row is asked about by
    its own subnet and id, so a caller granted that subnet keeps the details.

    A tenant user (#4263) is checked whatever its grants: DNS zones are shared
    between tenants, so a PTR's value and id are shown only when the record
    belongs to an address the caller can read (a scoped caller that may read
    the zone sees them too; DNS is closed to a tenant user)."""
    tenant_user = session_scope(db) is not None
    if not tenant_user and not _subnet_write_is_scoped(user):
        return warnings  # type-level subnet write, as before (#2438)
    ptr_ids = {w["existing_record_id"] for w in warnings if w.get("existing_record_id")}
    records: dict[str, tuple[uuid.UUID, uuid.UUID | None]] = {}
    if ptr_ids:
        for rec_id, zone_id, ip_id in (
            await db.execute(
                select(DNSRecord.id, DNSRecord.zone_id, DNSRecord.ip_address_id).where(
                    DNSRecord.id.in_([uuid.UUID(r) for r in ptr_ids])
                )
            )
        ).all():
            records[str(rec_id)] = (zone_id, ip_id)
    row_ids = {w["existing_ip_id"] for w in warnings if w.get("existing_ip_id")}
    row_ids |= {str(ip_id) for _, ip_id in records.values() if ip_id is not None}
    if not row_ids and not ptr_ids:
        return warnings
    rows = await db.execute(
        select(IPAddress.id, IPAddress.subnet_id).where(
            IPAddress.id.in_([uuid.UUID(r) for r in row_ids])
        )
    )
    shown = {
        str(row_id)
        for row_id, other in rows.all()
        if other == subnet_id
        or user_has_permission(user, "read", "subnet", other)
        or user_has_permission(user, "read", "ip_address", row_id)
    }
    hidden = ("existing_ip", "existing_hostname", "existing_subnet", "existing_ip_id")

    def _cut(w: dict[str, Any]) -> dict[str, Any]:
        if w.get("existing_ip_id") and w["existing_ip_id"] not in shown:
            return {k: v for k, v in w.items() if k not in hidden}
        if w.get("existing_record_id"):
            zone_id, ip_id = records.get(w["existing_record_id"], (None, None))
            readable = str(ip_id) in shown or (
                not tenant_user
                and zone_id is not None
                and user_has_permission(user, "read", "dns_zone", str(zone_id))
            )
            if not readable:
                return {
                    k: v for k, v in w.items() if k not in ("existing_value", "existing_record_id")
                }
        return w

    return [_cut(w) for w in warnings]


def _static_delete_refusal(user: Any, statics: list[DHCPStaticAssignment], what: str) -> str | None:
    """The refusal text when an IPAM delete would remove DHCP reservations
    the caller may not delete, else ``None`` (GHSA-hxpx-gjqf-6p4f).

    One rule for every IPAM path that removes reservations — the single
    delete and the orphan purge raise it as a 403 (``_require_static_delete``),
    the bulk delete reports it per skipped row (#1714) — so the paths cannot
    drift apart.
    """
    if statics and not user_has_permission(user, "delete", "dhcp_static"):
        return (
            f"{what} is linked to {len(statics)} DHCP reservation(s); removing "
            "them needs 'delete' permission on DHCP reservations (dhcp_static)."
        )
    return None


def _require_static_delete(user: Any, statics: list[DHCPStaticAssignment], what: str) -> None:
    """403 when an IPAM delete would remove DHCP reservations the caller may
    not delete (GHSA-hxpx-gjqf-6p4f).

    Deleting an address (or purging orphans) removes the reservations linked
    to it, on the DHCP server too. The statics endpoints require ``delete`` on
    ``dhcp_static`` for that, and #1629's IPAM sync applies the same rule, so
    this path must as well, or subnet write alone removes a reservation. The
    delete is refused rather than half-done: the reservation must not outlive
    a row the caller asked to remove, and a 204 has nowhere to put a warning.
    """
    refusal = _static_delete_refusal(user, statics, what)
    if refusal is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=refusal)


async def _linked_statics_by_ip(
    db: AsyncSession, rows: list[IPAddress]
) -> dict[uuid.UUID, list[DHCPStaticAssignment]]:
    """The DHCP reservations linked to each IPAM row, in one query.

    A reservation is linked by its ``ip_address_id`` or, for one created from
    the IPAM side (#1628), by the row's ``static_assignment_id`` even when the
    forward link was never stamped. Shared by the single and bulk delete so
    both remove (or refuse on) exactly the same reservations (#1714).
    """
    if not rows:
        return {}
    back_ids: dict[uuid.UUID, uuid.UUID] = {}
    for ip in rows:
        if ip.static_assignment_id:
            with contextlib.suppress(ValueError, TypeError):
                back_ids[ip.id] = uuid.UUID(str(ip.static_assignment_id))
    conds: list[Any] = [DHCPStaticAssignment.ip_address_id.in_([ip.id for ip in rows])]
    if back_ids:
        conds.append(DHCPStaticAssignment.id.in_(list(back_ids.values())))
    # A reservation in the Trash counts (#5651): a scope's delete keeps an
    # address something hangs off, and the scope's Restore would otherwise
    # re-create the address the operator deleted.
    statics = list(
        (
            await db.execute(
                select(DHCPStaticAssignment)
                .where(or_(*conds))
                .execution_options(include_deleted=True)
            )
        )
        .scalars()
        .all()
    )
    out: dict[uuid.UUID, list[DHCPStaticAssignment]] = {}
    for ip in rows:
        back = back_ids.get(ip.id)
        linked = [st for st in statics if st.ip_address_id == ip.id or st.id == back]
        if linked:
            out[ip.id] = linked
    return out


async def _lock_live_addresses(db: AsyncSession, rows: list[IPAddress]) -> list[IPAddress]:
    """Lock ``rows`` in id order (step 2 of ``app.services.lock_order``) and
    read them again, keeping their order. A row another request deleted while
    this one waited for it is left out (#6208)."""
    ids = await lock_address_rows(db, [ip.id for ip in rows])
    res = await db.execute(
        select(IPAddress)
        .where(IPAddress.id.in_(ids), live_subnet_clause())
        .execution_options(populate_existing=True)
    )
    live = {ip.id: ip for ip in res.scalars().all()}
    return [live[ip.id] for ip in rows if ip.id in live]


async def _lock_live_address(db: AsyncSession, ip: IPAddress) -> IPAddress:
    """:func:`_lock_live_addresses` for one row: 404 when it is gone."""
    rows = await _lock_live_addresses(db, [ip])
    if not rows:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP address not found")
    return rows[0]


async def _push_statics_removal(db: AsyncSession, statics: list[DHCPStaticAssignment]) -> None:
    """Push the removal of these reservations to their servers, batched per
    server; a refusal raises 502 before anything commits."""
    # A reservation in the Trash (#5651) is not rendered or pushed anywhere:
    # its scope's delete already retracted it.
    await push_statics_bulk_delete(db, [st for st in statics if st.deleted_at is None])


async def _remove_linked_statics(
    db: AsyncSession, user: Any, statics: list[DHCPStaticAssignment]
) -> None:
    """Remove reservations an IPAM delete takes with it: push the removal to
    the servers first, then audit and delete the rows."""
    await _push_statics_removal(db, statics)
    await _audit_and_delete_statics(db, user, statics)


async def _audit_and_delete_statics(
    db: AsyncSession, user: Any, statics: list[DHCPStaticAssignment]
) -> None:
    for i, static in enumerate(statics):
        if i and i % DELETE_BATCH == 0:
            await db.flush()  # #6208 — see ``DELETE_BATCH``
        await audit_static_removed(db, user, static)
        await db.delete(static)


# ── DHCP pool awareness ───────────────────────────────────────────────────────
#
# An IP that falls inside a ``dynamic`` DHCP pool is handed out by the DHCP
# server itself (first-come-first-served). IPAM must not hand it to somebody
# else or the two will race on lease grants. ``excluded`` / ``reserved``
# pool types are informational — allocation there is fine.


async def _load_dynamic_pool_ranges(
    db: AsyncSession, subnet_id: uuid.UUID
) -> list[tuple[int, int]]:
    """Return ``[(start_int, end_int)]`` for what the dynamic pools on this
    subnet serve: ``excluded`` / ``reserved`` ranges inside them are cut out
    (#6198).

    Returned as packed int tuples for cheap ``ip_int in range`` checks in
    the hot loop of ``allocate_next_ip`` / preview. IPv6 pools are
    represented the same way (``int(IPv6Address)`` fits in Python ints).
    """
    return await subnet_served_ranges(db, subnet_id)


def _ip_int_in_dynamic_pool(ip_int: int, ranges: list[tuple[int, int]]) -> bool:
    return any(s <= ip_int <= e for s, e in ranges)


# ── Address-set write delegation (#103) ───────────────────────────────────
#
# A caller without subnet-wide ``write`` may still mutate an IP if it falls
# inside an AddressSet they hold ``write``/``admin`` on. The gate helpers live
# in ``app.services.ipam.address_set_gate`` (shared with the import path, #12);
# ``_load_writable_set_ranges`` is a thin local alias preserving the original
# call-site name.


async def _load_writable_set_ranges(
    db: AsyncSession, user: Any, subnet_id: uuid.UUID, action: str = "write"
) -> WritableSetRanges:
    """Resolve the caller's address-set-delegated writable ranges on this subnet
    (alias for :func:`app.services.ipam.address_set_gate.load_writable_set_ranges`).
    ``action="delete"`` resolves the sets the caller may delete addresses in."""
    return await load_writable_set_ranges(db, user, subnet_id, action)


async def _caller_sees_ip(
    db: AsyncSession,
    user: Any,
    ip: IPAddress,
    cache: dict[tuple[uuid.UUID, str], WritableSetRanges] | None = None,
) -> bool:
    """True when ``user`` may know this address exists: it can read it (type-level
    ``ip_address`` read, ``read`` on its subnet, or a ``read`` grant on an
    address set covering it) or it can write it (``write`` on its subnet or a
    covering set — a write grant scoped to the subnet reaches the address
    routes without a read grant, #5338).

    A write route answers a caller for whom this is False exactly as it
    answers an unknown id (404), so a one-subnet writer cannot probe another
    subnet's ids, nor read an address out of a refusal. ``cache`` memoises the
    per-subnet set ranges across a bulk request."""
    sid = ip.subnet_id
    # The owner's grants, not narrowed by a resource-scoped token: a token
    # bound to another subnet whose owner can see this row keeps its own
    # refusal (403 on a single route, ``skipped`` in a bulk one), as before.
    if owner_may_know_address(user, ip):
        return True
    ip_int = int(ipaddress.ip_address(str(ip.address)))
    for action in ("read", "write"):
        key = (sid, action)
        if cache is None or key not in cache:
            ranges = await _load_writable_set_ranges(db, user, sid, action)
            if cache is not None:
                cache[key] = ranges
        else:
            ranges = cache[key]
        if ranges.contains(ip_int):
            return True
    return False


async def _may_be_told_address(
    db: AsyncSession,
    user: Any,
    ip: IPAddress,
    cache: dict[tuple[uuid.UUID, str], WritableSetRanges] | None = None,
) -> bool:
    """True when a shared-name warning may name ``ip`` to ``user`` (#6229).

    ``_caller_sees_ip`` answers for the token's owner; a token bound to other
    subnets is not told this one's addresses.
    """
    return token_scope_allows(user, "subnet", ip.subnet_id, "read") and await _caller_sees_ip(
        db, user, ip, cache
    )


async def _require_ip_writable(db: AsyncSession, user: Any, ip: IPAddress) -> None:
    """404 when ``user`` cannot see this address at all, else 403 unless it may
    write it: subnet-wide ``write``, or an address set on its subnet whose
    range covers it (#103)."""
    if not await _caller_sees_ip(db, user, ip):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP address not found")
    subnet_writable = user_has_permission(user, "write", "subnet", ip.subnet_id)
    set_ranges = await _load_writable_set_ranges(db, user, ip.subnet_id)
    ip_int = int(ipaddress.ip_address(str(ip.address)))
    if not _user_can_write_ip(user, ip_int, subnet_writable, set_ranges):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"No write permission on subnet or any address set covering {ip.address}",
        )


async def _require_ip_deletable(db: AsyncSession, user: Any, ip: IPAddress) -> None:
    """403 unless ``user`` holds a ``delete`` grant covering this one address:
    ``delete`` on its subnet, or on an address set whose range holds it.

    The coarse gate of the delete routes admits any address-set delete grant
    whatever its set, so a set-scoped grant is matched against the address
    here (#3636)."""
    ip_int = int(ipaddress.ip_address(str(ip.address)))
    if not _user_can_write_ip(
        user,
        ip_int,
        user_has_permission(user, "delete", "subnet", ip.subnet_id),
        await _load_writable_set_ranges(db, user, ip.subnet_id, action="delete"),
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"No delete permission on subnet or any address set covering {ip.address}",
        )


async def _writable_subnet_ids(db: AsyncSession, user: Any) -> set[uuid.UUID] | None:
    """Subnets on which the caller can write at least one address, or ``None``
    when they hold type-level subnet write (every subnet).

    Used by filter-driven bulk actions to narrow their row selection before a
    cap is applied, so a caller whose write grants cover a few subnets or
    address sets gets the rows they may change rather than a capped page of
    rows the per-row check then skips. The per-row check
    (``_user_can_write_ip``) still runs on every row; this only narrows.
    """
    if user_has_permission(user, "write", "subnet"):
        return None
    out: set[uuid.UUID] = set()
    set_ids: set[uuid.UUID] = set()
    any_set = False
    for grant in effective_grants(user):
        rtype = grant.get("resource_type")
        rid = grant.get("resource_id")
        if rtype in ("subnet", "*") and rid is not None:
            try:
                sid = uuid.UUID(str(rid))
            except (ValueError, TypeError):
                continue
            if user_has_permission(user, "write", "subnet", sid):
                out.add(sid)
        if rtype in ("address_set", "*"):
            if rid is None:
                any_set = True
            else:
                try:
                    set_ids.add(uuid.UUID(str(rid)))
                except (ValueError, TypeError):
                    continue
    # Grants on a disabled address-sets module widen nothing (#3762).
    if (any_set or set_ids) and await is_module_enabled(db, ADDRESS_SETS_MODULE):
        stmt = select(AddressSet.id, AddressSet.subnet_id)
        if not any_set:
            stmt = stmt.where(AddressSet.id.in_(set_ids))
        for set_id, sid in (await db.execute(stmt)).all():
            if user_has_permission(user, "write", "address_set", set_id):
                out.add(sid)
    return out


def _eui64_from_mac(net: ipaddress.IPv6Network, mac: str) -> ipaddress.IPv6Address | None:
    """Derive the RFC 4291 §2.5.1 EUI-64 address for a MAC in this /64.

    Returns ``None`` if the MAC is malformed or the prefix isn't /64 —
    EUI-64 is only defined for 64-bit host parts.
    """
    if net.prefixlen != 64:
        return None
    # Normalise to 12 lowercase hex chars: "aa:bb:cc:dd:ee:ff" → "aabbccddeeff".
    cleaned = "".join(ch for ch in mac.lower() if ch in "0123456789abcdef")
    if len(cleaned) != 12:
        return None
    try:
        mac_bytes = bytes.fromhex(cleaned)
    except ValueError:
        return None
    # Modified EUI-64: flip universal/local bit on the first octet,
    # insert FF:FE between byte 3 and byte 4.
    first = mac_bytes[0] ^ 0x02
    iid = bytes([first, mac_bytes[1], mac_bytes[2], 0xFF, 0xFE]) + mac_bytes[3:]
    host_int = int.from_bytes(iid, "big")
    return ipaddress.IPv6Address(int(net.network_address) | host_int)


class _NextIPPick(NamedTuple):
    """What ``_pick_next_available_ip`` chose (``None`` when nothing is
    free), and the strategy that chose it. For IPv6 that is the subnet's
    policy rather than the one asked for, and only a ``random`` pick differs
    from call to call (#1307)."""

    address: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    strategy: str


# Most candidates the delegate walk looks at before it gives up (#4279). Bounds
# the work done under the subnet lock when the caller's ranges are huge and
# nearly all of them are taken or inside a dynamic pool.
_MAX_DELEGATE_CANDIDATES: int = 1_000_000


def _host_bounds(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> tuple[int, int]:
    """First and last host of ``net``, as ``net.hosts()`` yields them."""
    first = int(net.network_address)
    last = int(net.broadcast_address)
    if net.prefixlen < net.max_prefixlen:
        first += 1
        if isinstance(net, ipaddress.IPv4Network) and net.prefixlen < 31:
            last -= 1
    return first, last


def _delegate_candidates(
    net: ipaddress.IPv4Network | ipaddress.IPv6Network,
    allowed: WritableSetRanges,
) -> Iterator[int]:
    """Yield, in ascending order, the hosts of ``net`` the caller's
    address-set ranges cover (#4279): what ``net.hosts()`` offers, narrowed to
    ``allowed`` without walking the rest of the subnet."""
    first, last = _host_bounds(net)

    def spans() -> Iterator[int]:
        for lo, hi in allowed.intervals:
            yield from range(max(lo, first), min(hi, last) + 1)

    yield from heapq.merge(spans(), sorted(h for h in allowed.hosts if first <= h <= last))


def _random_delegate_candidate(
    net: ipaddress.IPv4Network | ipaddress.IPv6Network,
    allowed: WritableSetRanges,
) -> int | None:
    """One uniformly drawn host inside the caller's ranges, or ``None`` when
    they hold no host of ``net`` (#4279)."""
    first, last = _host_bounds(net)
    spans = [
        (max(lo, first), min(hi, last))
        for lo, hi in allowed.intervals
        if max(lo, first) <= min(hi, last)
    ]
    spans += [(h, h) for h in allowed.hosts if first <= h <= last]
    total = sum(hi - lo + 1 for lo, hi in spans)
    if total == 0:
        return None
    pick = secrets.randbelow(total)
    for lo, hi in spans:
        if pick <= hi - lo:
            return lo + pick
        pick -= hi - lo + 1
    return None  # pragma: no cover - pick < total always lands in a span


async def _pick_next_available_ip(
    db: AsyncSession,
    subnet: Subnet,
    *,
    strategy: str = "sequential",
    mac_address: str | None = None,
    allowed_ranges: WritableSetRanges | None = None,
) -> _NextIPPick:
    """Return the first free host in ``subnet`` that isn't in a dynamic pool,
    with the strategy that picked it.

    Shared by ``allocate_next_ip`` (which commits) and the read-only
    preview endpoint.

    ``allowed_ranges`` (#8): when set, candidate IPs are constrained to the
    caller's address-set-delegated writable space (intersected with the
    subnet). A caller who lacks subnet-wide write but holds writable sets must
    pass their resolved ranges here so the picker never hands out an address
    the per-IP gate would then 403 (and reports "no available IP" only when no
    free host inside *their* ranges exists). ``None`` = unconstrained (the
    subnet-write-holder path). A constrained pick draws (``random``) or walks
    (everything else) inside the ranges themselves, not the whole subnet, so a
    small set in a /64, or one past the subnet's first 65,536 hosts, is found
    (#4279).

    For IPv6 the ``strategy`` argument is honoured but also falls back
    to ``Subnet.ipv6_allocation_policy`` when the caller doesn't know
    which v6 mode to pick. Three v6 modes:

      * ``random`` (default) — CSPRNG suffix with collision-retry
        against the DB + dynamic-pool ranges. Right for /64 LANs.
      * ``eui64`` — derives from ``mac_address``; requires a /64 and a
        well-formed MAC. Falls back to ``random`` if either is missing.
      * ``sequential`` — first-free linear scan. Same 65k-host cap as
        v4 — only useful for small v6 subnets (>= /112).

    IPv4 keeps the existing ``sequential`` / ``random`` behaviour.
    """
    net = _parse_network(str(subnet.network))
    used_result = await db.execute(
        select(IPAddress.address).where(
            IPAddress.subnet_id == subnet.id,
            # An ``available`` row is free (#2980): the counters say so and the
            # create takes it over in place.
            holds_address(),
        )
    )
    used: set[str] = {str(row[0]) for row in used_result}
    # A live reservation holds its address with no IPAM row too (#6078).
    used.update(str(ip) for ip in await db.scalars(reserved_addresses(subnet.id)))
    # The router's address is never offered, whatever its row says (an install
    # that already freed it keeps an ``available`` row there, #6489) and with
    # no row at all (a subnet made without placeholder rows, #6663).
    if subnet.gateway is not None:
        used.add(str(subnet.gateway).split("/")[0])

    dynamic_ranges = await _load_dynamic_pool_ranges(db, subnet.id)

    def _allowed(ip_int: int) -> bool:
        """#8: when the caller is address-set-delegated, the candidate must
        fall inside their writable ranges. ``None`` = unconstrained."""
        return allowed_ranges is None or allowed_ranges.contains(ip_int)

    # ── Address-set delegate (#4279) ──────────────────────────────────
    # A caller confined to its sets' ranges draws or walks INSIDE them. The
    # whole-subnet walks below cap at 65,536 hosts and the v6 random draw
    # tries 32 addresses of the whole subnet, so a set that is a small part
    # of a /64 (or sits past the first 65,536 hosts) was answered "none free"
    # while it held free hosts.
    if allowed_ranges is not None:
        is_v6 = isinstance(net, ipaddress.IPv6Network)
        effective = strategy
        if (
            is_v6
            and effective == "sequential"
            and subnet.ipv6_allocation_policy in ("random", "eui64")
        ):
            effective = subnet.ipv6_allocation_policy
        if effective == "eui64" and isinstance(net, ipaddress.IPv6Network):
            candidate = _eui64_from_mac(net, mac_address or "")
            if candidate is not None and str(candidate) not in used and _allowed(int(candidate)):
                return _NextIPPick(candidate, "eui64")
            effective = "random"
        if not is_v6 and effective != "random":
            effective = "sequential"
        make = ipaddress.IPv6Address if is_v6 else ipaddress.IPv4Address

        def _free(ip_int: int) -> bool:
            return not (
                str(make(ip_int)) in used
                or (dynamic_ranges and _ip_int_in_dynamic_pool(ip_int, dynamic_ranges))
            )

        if effective == "random":
            for _ in range(32):
                drawn = _random_delegate_candidate(net, allowed_ranges)
                if drawn is None:
                    break
                if _free(drawn):
                    return _NextIPPick(make(drawn), "random")
        for ip_int in itertools.islice(
            _delegate_candidates(net, allowed_ranges), _MAX_DELEGATE_CANDIDATES
        ):
            if _free(ip_int):
                return _NextIPPick(make(ip_int), effective)
        return _NextIPPick(None, effective)

    # ── IPv6 ──────────────────────────────────────────────────────────
    if isinstance(net, ipaddress.IPv6Network):
        effective = strategy
        # Callers outside the "next-IP" endpoint pass strategy="sequential"
        # as a default — upgrade that to the subnet's configured policy
        # so bulk-create flows honour the v6 setting automatically.
        if effective == "sequential" and subnet.ipv6_allocation_policy in (
            "random",
            "eui64",
        ):
            effective = subnet.ipv6_allocation_policy

        if effective == "eui64":
            candidate = _eui64_from_mac(net, mac_address or "")
            if candidate is not None and str(candidate) not in used and _allowed(int(candidate)):
                return _NextIPPick(candidate, "eui64")
            # Fall through to random if EUI-64 can't be honoured (bad
            # MAC, non-/64, or collision with an existing row).
            effective = "random"

        if effective == "sequential":
            # Same 65k cap as v4 — safe for /112+ subnets, essentially
            # useless for /64 but surface the result so the UI can tell
            # the user "no free hosts" rather than spin forever.
            max_search = 65536
            # islice, not list(...)[:cap]: a /64 has 2**64 hosts, so
            # materializing the full iterator before slicing OOMs/hangs the
            # worker while it holds the subnet FOR UPDATE lock (#489).
            for host in itertools.islice(net.hosts(), max_search):
                if str(host) in used:
                    continue
                if dynamic_ranges and _ip_int_in_dynamic_pool(int(host), dynamic_ranges):
                    continue
                if not _allowed(int(host)):
                    continue
                return _NextIPPick(host, "sequential")
            return _NextIPPick(None, "sequential")

        # random — CSPRNG with up to 32 retries against the used set.
        # At /64 the birthday collision probability is astronomical;
        # the loop exists to be correct under degenerate cases (tiny v6
        # subnets) rather than because we expect it to iterate.
        host_bits = net.max_prefixlen - net.prefixlen
        if host_bits <= 0:
            return _NextIPPick(None, "random")  # /128 — network IS the address
        network_int = int(net.network_address)
        mask = (1 << host_bits) - 1
        for _ in range(32):
            suffix = secrets.randbits(host_bits)
            # Skip the all-zero suffix — convention reserves it for the
            # subnet-router anycast address (RFC 4291 §2.6.1).
            if suffix == 0:
                continue
            candidate_int = network_int | (suffix & mask)
            candidate = ipaddress.IPv6Address(candidate_int)
            if str(candidate) in used:
                continue
            if dynamic_ranges and _ip_int_in_dynamic_pool(candidate_int, dynamic_ranges):
                continue
            if not _allowed(candidate_int):
                continue
            return _NextIPPick(candidate, "random")
        return _NextIPPick(None, "random")

    # ── IPv4 ──────────────────────────────────────────────────────────
    # Cap the linear search at 65k hosts for very large IPv4 subnets.
    # islice, not list(...)[:cap]: a /8 has ~16.7M hosts and the old
    # ``list(net.hosts())[:max_search]`` materialized the whole iterator
    # before slicing, stalling the worker under the subnet lock (#489).
    # A /16 (65534 hosts) still materializes fully — under the cap — so the
    # common case is unchanged; only oversized subnets are bounded.
    max_search = 65536
    hosts = list(itertools.islice(net.hosts(), max_search))

    # IPv4 has no EUI-64; anything but "random" scans in order.
    v4_strategy = "random" if strategy == "random" else "sequential"
    if v4_strategy == "random":
        import random  # noqa: PLC0415 — local import mirrors the legacy site

        random.shuffle(hosts)

    for host in hosts:
        if str(host) in used:
            continue
        if dynamic_ranges and _ip_int_in_dynamic_pool(int(host), dynamic_ranges):
            continue
        if not _allowed(int(host)):
            continue
        return _NextIPPick(host, v4_strategy)
    return _NextIPPick(None, v4_strategy)


async def _resolve_reverse_zone(
    db: AsyncSession,
    subnet: Subnet,
    ip_addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    view_id: uuid.UUID | None = None,
) -> DNSZone | None:
    """Find the reverse zone covering this IP: a zone linked to the subnet
    that covers it, else the most specific reverse zone in the subnet's
    *effective* DNS group whose name is a suffix of the IP's reverse_pointer.

    "Effective" is load-bearing here — see ``_resolve_effective_dns``. The
    mapping itself (IPAM authors the zone, the #844 cross-space refusal, the
    most-specific-zone rule of #1419) is ``pick_reverse_zone``, shared with
    the drift check so the two cannot disagree about an address's zone. It is
    per ADDRESS: a subnet wider than a /24 spans more than one (#1840).

    ``view_id`` is the view of the forward zone the A record goes into: the
    PTR stays in that view's reverse zone, and no PTR is written when only
    another view holds one (#4797).
    """
    effective_group_ids, _, _ = await _resolve_effective_dns(db, subnet)
    return await resolve_reverse_zone(db, subnet, ip_addr, effective_group_ids, view_id)


# When set (inside a ``_batched_dns_ops`` block), ``_enqueue_dns_op`` defers
# every op into this collector instead of enqueuing it inline. The bulk
# IPAM→DNS paths (sync / bulk-allocate / bulk-edit) then flush the collector
# grouped by zone so an agentless Windows-DNS primary takes ONE WinRM round
# trip per zone instead of one per record (issue #341). A contextvar avoids
# threading a parameter through ``_sync_dns_record``'s dozen enqueue calls;
# it is task-local so concurrent requests never share a collector.
_dns_op_collector: contextvars.ContextVar[list[dict[str, Any]] | None] = contextvars.ContextVar(
    "_dns_op_collector", default=None
)


# Agentless drivers that still refuse an illegal owner name, so a record
# carrying one never landed there either. ``technitium_api`` is the same
# daemon the agent drives. Windows DNS can be set to accept UTF-8 names, and
# the cloud providers have their own rules, so those keep the delete.
_AGENTLESS_REFUSING_ILLEGAL_NAMES: frozenset[str] = frozenset({"technitium_api"})


def _never_publishable(name: str, rtype: str, value: str) -> bool:
    """Whether a record could never have been accepted by a DNS server.

    Before #1459 an integration's free-text name ("Vitrinen Schalter") was
    published verbatim. BIND9, PowerDNS and Technitium refuse such a record,
    so a delete of it fails on every retry and stays ``failed`` forever. Once
    the name is folded into a legal one, the rename retracts the old name,
    and on those servers that retraction has nothing to remove on the wire.
    """
    try:
        validate_record_owner(name)
        if rtype == "PTR":
            validate_fqdn(value)
    except ValueError:
        return True
    return False


async def _enqueue_dns_op(
    db: AsyncSession,
    zone: DNSZone,
    op: str,
    name: str,
    rtype: str,
    value: str,
    ttl: int | None,
    record_id: uuid.UUID | None = None,
    *,
    ip: IPAddress | None = None,
    stamped_record_id: uuid.UUID | None = None,
) -> Any:
    """Wrapper to enqueue a record op against the zone's primary server.
    Imported lazily to avoid circular import.

    Returns the ``DNSRecordOp`` (or None in batch mode / when nothing was
    enqueued). For an agentless primary (Windows DNS) the op is applied
    synchronously and its ``state`` is ``applied`` / ``failed`` on return —
    callers use that to avoid stamping a record that didn't land (#428).

    In batch mode the return is always None, so a caller that stamped
    ``ip.dns_record_id`` for the record this op creates passes ``ip`` +
    ``stamped_record_id``: the flush then applies the #428 un-stamp itself
    when the batched op comes back ``failed`` (#1536)."""
    from app.drivers.dns import is_agentless
    from app.services.dns.record_ops import enqueue_record_op, resolve_primary_server
    from app.services.dns.serial import bump_zone_serial_once

    if op == "delete" and _never_publishable(name, rtype, value):
        # Only where the primary could never have taken the name: a Windows
        # server with UTF-8 names enabled may really hold it, and skipping
        # the retraction there would orphan the record.
        primary = await resolve_primary_server(db, zone)
        if primary is not None and (
            not is_agentless(primary.driver) or primary.driver in _AGENTLESS_REFUSING_ILLEGAL_NAMES
        ):
            logger.info(
                "ipam_dns_delete_skipped_invalid_name",
                zone=zone.name,
                name=name,
                record_type=rtype,
                driver=primary.driver,
                detail="the primary refuses this name, so it never held the record",
            )
            return None

    target_serial = bump_zone_serial_once(zone)
    record: dict[str, Any] = {"name": name, "type": rtype, "value": value, "ttl": ttl}
    if record_id is not None:
        # #1230 — names the row being retracted, so a delete drops exactly it
        # from the RRset and an identical row that stays (an operator's manual
        # copy of an IPAM record, say) keeps the value on the wire.
        record["record_id"] = str(record_id)

    collector = _dns_op_collector.get()
    if collector is not None:
        # Batch mode — defer; the enclosing ``_batched_dns_ops`` flushes per
        # zone. The serial bump above still happens per op exactly as the
        # inline path does, so ``target_serial`` snapshots match.
        collector.append(
            {
                "zone": zone,
                "op": {"op": op, "record": record, "target_serial": target_serial},
                "ip": ip,
                "stamped_record_id": stamped_record_id,
            }
        )
        return None

    return await enqueue_record_op(db, zone, op, record, target_serial=target_serial)


async def _flush_dns_op_collector(
    db: AsyncSession, collector: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Flush deferred record ops, one batched driver call per zone.

    ``enqueue_record_ops_batch`` already does the right thing per driver: an
    agentless primary gets a single batched apply; an agent-based primary
    falls through to per-op DB rows (identical to the inline path), so this
    is safe for every group shape — no ``is_agentless`` gate needed here.
    Zone order is preserved so a delete-then-recreate (address-family swap)
    applies in the same order it was collected.

    Returns one result per collected op — ``{ip, op, op_row, zone}`` — so
    callers can do error accounting the inline path does via the returned
    op's ``state`` (#1536). A collected op that carried ``ip`` +
    ``stamped_record_id`` and came back ``failed`` gets the #428 un-stamp
    here: ``ip.dns_record_id`` is cleared (only while it still points at
    the record this op was creating) so DDNS idempotency retries it.
    """
    results: list[dict[str, Any]] = []
    if not collector:
        return results
    from app.services.dns.record_ops import enqueue_record_ops_batch

    by_zone: dict[uuid.UUID, tuple[DNSZone, list[dict[str, Any]]]] = {}
    order: list[uuid.UUID] = []
    for entry in collector:
        zone = entry["zone"]
        if zone.id not in by_zone:
            by_zone[zone.id] = (zone, [])
            order.append(zone.id)
        by_zone[zone.id][1].append(entry)
    for zid in order:
        zone, entries = by_zone[zid]
        op_rows = await enqueue_record_ops_batch(db, zone, [e["op"] for e in entries])
        for entry, op_row in zip(entries, op_rows, strict=True):
            ip = entry.get("ip")
            stamped = entry.get("stamped_record_id")
            if (
                ip is not None
                and stamped is not None
                and getattr(op_row, "state", None) == "failed"
                and ip.dns_record_id == stamped
            ):
                # #428 / #1536 — the batched twin of the singular-path guard
                # in ``_sync_dns_record``: the provider rejected the create,
                # so the stamp must not stand or nothing will ever retry it.
                ip.dns_record_id = None
            results.append({"ip": ip, "op": entry["op"], "op_row": op_row, "zone": zone})
    return results


@contextlib.asynccontextmanager
async def _batched_dns_ops(db: AsyncSession) -> Any:
    """Collect every ``_enqueue_dns_op`` fired inside the block and flush it
    grouped by zone on a clean exit. On an exception the partial collector is
    dropped unflushed — the flush sits on the success path inside ``try`` so
    an aborting body never half-applies a batch (callers also handle per-row
    failures inside the loop so the happy path stays exception-free).

    Yields the flush results (see :func:`_flush_dns_op_collector`) so a
    caller that counts outcomes can fold failed batched ops into its error
    accounting after the block (#1536); callers that don't need them just
    don't bind the ``as`` target."""
    collector: list[dict[str, Any]] = []
    token = _dns_op_collector.set(collector)
    results: list[dict[str, Any]] = []
    try:
        yield results
        # Reached only when the block body completed without raising.
        results.extend(await _flush_dns_op_collector(db, collector))
    finally:
        _dns_op_collector.reset(token)


def _alias_written_type(requested: str, *, is_v6: bool) -> str:
    """The record type an alias of the REQUESTED type is stored as (#2081).

    An alias of type ``A`` on an IPv6 address is an AAAA: the alias follows
    the address family. The writer, the CNAME-rule check and the endpoint's
    follow-up lookup all go through here, so they cannot disagree about the
    type that lands in the zone.
    """
    rtype = requested.upper()
    return "AAAA" if rtype == "A" and is_v6 else rtype


async def _alias_record_at(
    db: AsyncSession, zone_id: uuid.UUID, name: str, rtype: str
) -> DNSRecord | None:
    """A live record already at ``(zone, name, type)``, an alias's own slot.

    Names compare case-insensitively, as DNS does. Rows in every view count,
    since an alias is a no-view row and renders into all of them.
    """
    return (
        (
            await db.execute(
                select(DNSRecord)
                .where(
                    DNSRecord.zone_id == zone_id,
                    func.lower(DNSRecord.name) == name.strip().lower(),
                    DNSRecord.record_type == rtype,
                )
                .order_by(DNSRecord.created_at)
                .limit(1)
            )
        )
        .scalars()
        .first()
    )


def _is_own_alias(rec: DNSRecord, ip_id: uuid.UUID) -> bool:
    """Whether ``rec`` is an alias the address ``ip_id`` already has."""
    return bool(rec.ip_alias) and rec.ip_address_id == ip_id


def _reads_zone(db: AsyncSession, user: Any, zone_id: uuid.UUID) -> bool:
    """Whether a refusal may describe another record of ``zone_id`` to ``user``.
    DNS is closed to a tenant user (#4263), whatever its roles say."""
    if user is None or session_scope(db) is not None:
        return False
    return user_has_permission(user, "read", "dns_zone", str(zone_id))


async def _alias_duplicate_detail(
    db: AsyncSession, rec: DNSRecord, rtype: str, fqdn: str, *, user: Any
) -> str:
    """The 409 detail for an alias whose record something else holds (#2122).
    The address holding it is named only to a ``user`` who may read it."""
    article = "an" if rtype.startswith("A") else "a"
    holder = f"{article} {rtype} record"
    if rec.ip_address_id is not None:
        other_ip = await db.get(IPAddress, rec.ip_address_id)
        if (
            other_ip is not None
            and user is not None
            and (
                user_has_permission(user, "read", "subnet", other_ip.subnet_id)
                or user_has_permission(user, "read", "ip_address", other_ip.id)
            )
        ):
            role = "an alias of" if rec.ip_alias else "the host record of"
            holder = f"{article} {rtype} record, {role} address {other_ip.address}"
    return (
        f"{fqdn} already holds {holder}, so {article} {rtype} alias there would "
        "not be created. Pick another alias name, or remove that record first."
    )


async def _assert_alias_cname_rules(
    db: AsyncSession,
    subnet: Subnet,
    aliases: list[Any],
    *,
    hostname: str | None,
    address: Any,
    zone_id: uuid.UUID | None,
    user: Any,
    own_ip_id: uuid.UUID | None = None,
) -> None:
    """Refuse an alias set that would put a CNAME beside other data (#2080),
    or that repeats a record something else already holds (#2122).

    A name that holds a CNAME holds nothing else (RFC 1034 section 3.6.2,
    RFC 2181 section 10.1); BIND refuses the whole zone otherwise and the
    agent stays on its last good config. This is the check the DNS record
    API runs (``app.services.dns.cname_conflict``, status and message shape
    included: 422 for a CNAME at the apex, 409 for a clash), applied to
    every alias before anything is written, in both directions: a CNAME
    alias onto a name that holds data, and an A / AAAA alias onto a name that
    is a CNAME. It also covers the IP's own host name and the aliases of the
    same request, which are not in the database yet. Rows are matched in
    every view, since an alias is a no-view row and renders into all of them.

    A ``user`` who cannot read the zone is told the rule, not the other
    record, and names the alias without the zone, as
    :func:`hostname_cname_refusal` does.

    #2122 — an alias whose ``(zone, name, type)`` is already held by another
    record is refused here too (409, naming the alias and its holder), where
    the writer used to skip it and report success. An alias the address
    ``own_ip_id`` already has is not a clash: re-adding it is a no-op. The
    same alias twice in one request is collapsed to one, since both entries
    ask for the one record the zone can hold.
    """
    from app.services.dns.cname_conflict import (  # noqa: PLC0415
        APEX_CNAME_DETAIL,
        describe_cname_conflict,
        find_cname_conflict,
        is_apex,
    )

    if not aliases or not hostname:
        return
    effective_zone_id = zone_id or await _resolve_effective_zone(db, subnet)
    if not effective_zone_id:
        return
    zone = await db.get(DNSZone, effective_zone_id)
    if zone is None or not ipam_authors_zone(zone):
        return
    zone_domain = zone.name.rstrip(".")
    readable = _reads_zone(db, user, effective_zone_id)
    try:
        is_v6 = isinstance(ipaddress.ip_address(str(address)), ipaddress.IPv6Address)
    except ValueError:
        is_v6 = False
    host_rtype = "AAAA" if is_v6 else "A"
    # name (lower-cased) -> what the request itself will put there, as
    # (is_cname, label) pairs; the label names it in the refusal.
    pending: dict[str, list[tuple[bool, str]]] = {
        hostname.strip().lower(): [(False, f"the address's own {host_rtype} record")]
    }
    seen: set[tuple[str, str]] = set()
    for al in aliases:
        rtype = (getattr(al, "record_type", None) or al.get("record_type") or "CNAME").upper()
        rtype = _alias_written_type(rtype, is_v6=is_v6)
        name = (getattr(al, "name", None) or al.get("name") or "").strip().rstrip(".")
        if not name or rtype not in {"CNAME", "A", "AAAA"}:
            continue
        # #2122 — the same alias twice in one request is one record.
        if (name.lower(), rtype) in seen:
            continue
        seen.add((name.lower(), rtype))
        fqdn = f"{name}.{zone_domain}" if readable else name
        if rtype == "CNAME" and is_apex(name):
            raise HTTPException(status_code=422, detail=APEX_CNAME_DETAIL)
        held = await _alias_record_at(db, effective_zone_id, name, rtype)
        if held is not None and own_ip_id is not None and _is_own_alias(held, own_ip_id):
            # The address already has this alias: nothing to write, nothing
            # to refuse. It still occupies its name for the rest of the request.
            pending.setdefault(name.lower(), []).append(
                (rtype == "CNAME", f"{'an' if rtype.startswith('A') else 'a'} {rtype} alias")
            )
            continue
        other = await find_cname_conflict(
            db, effective_zone_id, view_id=None, name=name, record_type=rtype
        )
        if other is not None:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                describe_cname_conflict(rtype, fqdn, other, requester_safe=not readable),
            )
        if rtype == host_rtype and name.lower() == hostname.strip().rstrip(".").lower():
            if hostname.strip() != "gateway":
                # #2106 — the same row as the host's own, written twice.
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    f"{fqdn} is the address's own {host_rtype} record already; "
                    f"{'an' if rtype.startswith('A') else 'a'} {rtype} alias at the same "
                    "name would duplicate it, and deleting the alias later would "
                    "remove the host's record too. Pick another alias name.",
                )
        if held is not None:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                await _alias_duplicate_detail(db, held, rtype, fqdn, user=user),
            )
        is_cname = rtype == "CNAME"
        what = f"{'an' if rtype.startswith('A') else 'a'} {rtype} alias"
        siblings = pending.setdefault(name.lower(), [])
        clash = next((lbl for c, lbl in siblings if is_cname or c), None)
        if clash is not None:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"{fqdn} would hold both {clash} and {what} from this "
                "request. A CNAME must be the only record at its name (RFC 1034 "
                "section 3.6.2, RFC 2181 section 10.1); PowerDNS and BIND both "
                "refuse a zone that breaks this, and the server stops applying it.",
            )
        siblings.append((is_cname, what))


async def _assert_alias_names_fit(
    db: AsyncSession,
    aliases: list[Any],
    zone_id: uuid.UUID | None,
) -> None:
    """422 an alias whose name inside its zone passes 253 characters, or
    whose full owner the record API's check-names rule refuses (#2918: an
    A alias under a zone whose own name carries an underscore label).

    ``AliasInput`` checks the alias on its own; only here is the zone known.
    A name longer than a DNS name can carry makes BIND refuse the whole zone
    ("ran out of space"), so it is refused before anything is written —
    ``_create_alias_records`` runs after the host record, which an agentless
    primary has already applied by then. Mirrors that function's skips: no
    zone, or a zone IPAM does not author, writes no alias, so refuses none.
    """
    if not aliases or zone_id is None:
        return
    zone = await db.get(DNSZone, zone_id)
    if zone is None or not ipam_authors_zone(zone):
        return
    zone_domain = zone.name.rstrip(".")
    for al in aliases:
        fqdn = f"{al.name}.{zone_domain}"
        if len(fqdn) > MAX_NAME_LEN:
            raise HTTPException(
                status_code=422,
                detail=(
                    f"alias '{al.name}': its name in zone {zone_domain} is "
                    f"{len(fqdn)} characters, over the {MAX_NAME_LEN} a DNS name "
                    "can carry. BIND refuses a zone that holds it, which stops "
                    "the server applying its configuration."
                ),
            )
        names_err = bind_check_names_error(
            al.record_type, f"{fqdn}.", None, origin=zone_domain, check_target=False
        )
        if names_err is not None:
            raise HTTPException(status_code=422, detail=f"alias '{al.name}': {names_err}")


async def _create_alias_records(
    db: AsyncSession,
    ip: IPAddress,
    subnet: Subnet,
    aliases: list[Any],
    zone_id: uuid.UUID | None = None,
    *,
    user: Any,
    waiting: bool = False,
) -> None:
    """Create user-specified alias DNS records tied to this IP.

    ``waiting`` stores them withdrawn, for an address that is out of DNS
    (:func:`_waits_for_a_zone`, #6880): no op is queued, and publishing the
    address brings them in.

    Aliases are marked ``auto_generated=True`` + ``ip_address_id=ip.id`` so
    the existing delete-path in ``_sync_dns_record(action='delete')`` cleans
    them up automatically when the IP is purged.

    Value inference:
      - CNAME → points to the IP's FQDN (<hostname>.<zone>).
      - A     → points to the IP itself (secondary name → same IP).
    """
    if not aliases or not ip.hostname:
        return
    effective_zone_id = zone_id or await _resolve_effective_zone(db, subnet)
    if not effective_zone_id:
        return
    zone = await db.get(DNSZone, effective_zone_id)
    if zone is None or not ipam_authors_zone(zone):
        # #1633 — a forwarder, a secondary or a stub: another server owns its
        # names, so IPAM writes no alias into it.
        return
    zone_domain = zone.name.rstrip(".")
    # Lower-cased like every DNS name derived from the hostname (#5335).
    primary_fqdn = f"{ip.hostname.strip().lower()}.{zone_domain}."
    # #6090 — while a CNAME holds the address's name, its records are still at
    # the old one: an alias of the new name would lead to the CNAME's target.
    host = await db.get(DNSRecord, ip.dns_record_id) if ip.dns_record_id else None
    if (
        host is not None
        and host.record_type in ("A", "AAAA")
        and (host.name.lower() != ip.hostname.strip().lower() or host.zone_id != effective_zone_id)
        and await _cname_at(db, zone, ip, "A")
    ):
        primary_fqdn = fqdn_key(host.fqdn)
    # Pick the correct default for secondary-A aliases based on the IP family.
    try:
        addr_obj = ipaddress.ip_address(str(ip.address))
    except ValueError:
        addr_obj = None
    is_v6 = isinstance(addr_obj, ipaddress.IPv6Address)
    for al in aliases:
        rtype = (getattr(al, "record_type", None) or al.get("record_type") or "CNAME").upper()
        # Callers using "A" on an IPv6 primary really mean AAAA; normalise.
        rtype = _alias_written_type(rtype, is_v6=is_v6)
        name = (getattr(al, "name", None) or al.get("name") or "").strip().rstrip(".")
        if not name or rtype not in {"CNAME", "A", "AAAA"}:
            continue
        # A record already at (zone, name, type): the address's own alias
        # (re-added, or the same alias twice in one request) is a no-op.
        # Anything else was refused by ``_assert_alias_cname_rules`` before
        # any write (#2122); this catches one that appeared since, so the
        # alias is never dropped while the request reports success.
        dup = await _alias_record_at(db, effective_zone_id, name, rtype)
        if dup is not None:
            if _is_own_alias(dup, ip.id):
                continue
            fqdn = name
            if _reads_zone(db, user, effective_zone_id):
                fqdn = f"{name}.{zone_domain}"
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                await _alias_duplicate_detail(db, dup, rtype, fqdn, user=user),
            )
        value = primary_fqdn if rtype == "CNAME" else str(ip.address)
        if limit_err := await record_limit_error(db, zone, rtype, name):
            raise HTTPException(status_code=422, detail=f"alias '{name}': {limit_err}")
        rec = DNSRecord(
            zone_id=effective_zone_id,
            name=name,
            fqdn=f"{name}.{zone_domain}",
            record_type=rtype,
            value=value,
            auto_generated=True,
            ip_alias=True,  # #2084 — the marker every alias reader keys on
            ip_address_id=ip.id,
            created_by_user_id=ip.created_by_user_id,
        )
        if waiting:
            rec.deleted_at = datetime.now(UTC)
            rec.deleted_by_user_id = user.id
            rec.deletion_batch_id = zone_none_alias_batch_id(ip.id)
        db.add(rec)
        await db.flush()
        if not waiting:
            await _enqueue_dns_op(db, zone, "create", name, rtype, value, None)


async def _withdraw_aliases(
    db: AsyncSession,
    user: Any,
    ip: IPAddress,
    *,
    only: Collection[uuid.UUID] | None = None,
    batch_id: uuid.UUID | None = None,
    detach: bool = False,
) -> int:
    """Take the address's aliases out of DNS without losing them (#2604).

    Mark as Orphan is reversible, and so is clearing a hostname (#6028), so
    the aliases are soft-deleted under the address's orphan batch
    (:func:`orphan_alias_batch_id`) instead of being deleted with its host
    record: the served zone loses them now, and naming or restoring the row
    brings them back (:func:`_aliases_to_restore`).
    Must run BEFORE ``_sync_dns_record(action="delete")``, which would
    otherwise delete them for good. ``only`` limits it to those record IDs.
    ``user`` is None for a background sync. Returns how many were withdrawn.

    A deleted DHCP reservation (#6135) passes its own ``batch_id``, which no
    restore of the address brings back, and ``detach``, which unlinks the
    trashed records from the row (``orphan_aliases.freed_alias_batch_id``).
    DNS Zone "None" passes its own too (#6880), and ``detach`` takes the
    aliases waiting there along.
    """
    query = select(DNSRecord).where(
        DNSRecord.ip_address_id == ip.id,
        DNSRecord.auto_generated.is_(True),
        DNSRecord.ip_alias.is_(True),
    )
    if only is not None:
        query = query.where(DNSRecord.id.in_(only))
    rows = (await db.execute(query.options(selectinload(DNSRecord.zone)))).scalars().all()
    if detach:
        # The host leaves the row: what waits for its zone must not be
        # published for whoever is named here next (#6880).
        await _rebatch_aliases(
            db,
            ip.id,
            zone_none_alias_batch_id(ip.id),
            deletion_batch_id=batch_id,
            ip_address_id=None,
        )
    if not rows:
        return 0
    now = datetime.now(UTC)
    batch_id = batch_id or orphan_alias_batch_id(ip.id)
    for rec in rows:
        zone = rec.zone
        if zone is not None and ipam_authors_zone(zone):
            await _enqueue_dns_op(
                db,
                zone,
                "delete",
                rec.name,
                rec.record_type,
                rec.value,
                rec.ttl,
                record_id=rec.id,
            )
        rec.deleted_at = now
        rec.deleted_by_user_id = user.id if user else None
        rec.deletion_batch_id = batch_id
        if detach:
            rec.ip_address_id = None
        # Held to commit: this runs between DNS writes, and an audit row flushed
        # here would take the audit-chain lock ahead of them (#3503).
        defer_audit(
            db,
            AuditLog(
                user_id=user.id if user else None,
                user_display_name=user.display_name if user else "system",
                auth_source=user.auth_source if user else "system",
                action="soft_delete",
                resource_type="dns_record",
                resource_id=str(rec.id),
                resource_display=rec.fqdn,
                old_value={"deletion_batch_id": str(batch_id), "alias_of": str(ip.id)},
                result="success",
            ),
        )
    await db.flush()
    if detach:
        # The same host reserved, deleted and reserved again shares one batch.
        # Keep the latest copy of each name, or one Restore brings back two.
        await db.execute(
            sa_delete(DNSRecord)
            .where(
                DNSRecord.deletion_batch_id == batch_id,
                DNSRecord.deleted_at.is_not(None),
                DNSRecord.id.not_in([rec.id for rec in rows]),
                tuple_(DNSRecord.zone_id, func.lower(DNSRecord.name)).in_(
                    {(rec.zone_id, rec.name.lower()) for rec in rows}
                ),
            )
            .execution_options(include_deleted=True, synchronize_session=False)
        )
    return len(rows)


async def _rebatch_aliases(
    db: AsyncSession, ip_id: uuid.UUID, from_batch: uuid.UUID, **values: Any
) -> None:
    """Move an address's already-withdrawn aliases out of ``from_batch``."""
    await db.execute(
        sa_update(DNSRecord)
        .where(
            DNSRecord.ip_address_id == ip_id,
            DNSRecord.ip_alias.is_(True),
            DNSRecord.deleted_at.is_not(None),
            DNSRecord.deletion_batch_id == from_batch,
        )
        .values(**values)
        .execution_options(include_deleted=True, synchronize_session=False)
    )


async def _has_host_records(db: AsyncSession, ip: IPAddress) -> bool:
    """Does the address have a generated A / AAAA / PTR of its own published?"""
    res = await db.execute(
        select(DNSRecord.id)
        .where(
            DNSRecord.ip_address_id == ip.id,
            DNSRecord.auto_generated.is_(True),
            DNSRecord.ip_alias.is_(False),
            DNSRecord.record_type.in_(("A", "AAAA", "PTR")),
        )
        .limit(1)
    )
    return res.first() is not None


async def _waits_for_a_zone(db: AsyncSession, ip: IPAddress) -> bool:
    """Is this named address out of DNS, so that an alias typed now waits (#6880)?

    Publishing no forward record and bound to no zone: "None", or not published
    yet. A nameless row, the gateway placeholder and a lease mirror never wait.
    """
    if not (ip.hostname or "").strip() or ip.hostname == "gateway" or ip.auto_from_lease:
        return False
    if ip.forward_zone_id is not None or ip.extra_zone_ids or ip.dns_record_id is not None:
        return False
    return not await _has_host_records(db, ip)


async def _aliases_to_restore(
    db: AsyncSession,
    ip: IPAddress,
    subnet: Subnet,
    *,
    user: Any,
    batch_id: uuid.UUID | None = None,
    zones_allowed: Collection[uuid.UUID] = (),
    skip_refused: bool = False,
) -> list[tuple[DNSZone, list[DNSRecord]]]:
    """The aliases withdrawn with the address (Mark as Orphan, or a cleared
    hostname) that naming or restoring it brings back (#2604, #6028).

    Checked here, before anything is written, as a new alias would be
    (``_assert_alias_cname_rules``): a record that took an alias's name
    while the address was an orphan is a 409 naming it, not an alias
    silently left behind. With no hostname there is nothing for a CNAME to
    name, and an alias whose zone is gone (or no longer IPAM-authored) has
    nowhere to go; those stay in the trash.

    ``batch_id`` picks the aliases waiting at DNS Zone "None" instead (#6880).
    Those in a zone outside ``zones_allowed`` come back only if ``user`` may
    publish into it, and stay waiting otherwise. ``skip_refused`` leaves a
    clashing one waiting instead of raising, for a sync with nobody to tell.
    """
    if not ip.hostname:
        return []
    rows = (
        (
            await db.execute(
                select(DNSRecord)
                .where(
                    DNSRecord.ip_address_id == ip.id,
                    DNSRecord.ip_alias.is_(True),
                    DNSRecord.deleted_at.is_not(None),
                    DNSRecord.deletion_batch_id == (batch_id or orphan_alias_batch_id(ip.id)),
                )
                .order_by(DNSRecord.created_at)
                .execution_options(include_deleted=True)
            )
        )
        .scalars()
        .all()
    )
    by_zone: dict[uuid.UUID, list[DNSRecord]] = {}
    for rec in rows:
        by_zone.setdefault(rec.zone_id, []).append(rec)
    out: list[tuple[DNSZone, list[DNSRecord]]] = []
    for zone_id, recs in by_zone.items():
        zone = await db.get(DNSZone, zone_id)
        if zone is None or zone.deleted_at is not None or not ipam_authors_zone(zone):
            continue
        if batch_id is not None and zone_id not in zones_allowed:
            if user is None or not await _may_publish_into(db, user, subnet, zone_id):
                continue
        accepted: list[DNSRecord] = []
        for group in [[r] for r in recs] if skip_refused else [recs]:
            try:
                await _assert_alias_cname_rules(
                    db,
                    subnet,
                    [*accepted, *group] if skip_refused else group,
                    hostname=ip.hostname,
                    address=ip.address,
                    zone_id=zone_id,
                    user=user,
                    own_ip_id=ip.id,
                )
            except HTTPException as exc:
                if not skip_refused:
                    raise
                logger.warning("ipam_dns_alias_left_waiting", ip=str(ip.address), reason=exc.detail)
                continue
            accepted.extend(group)
        if accepted:
            out.append((zone, accepted))
    return out


async def _may_publish_into(
    db: AsyncSession, user: Any, subnet: Subnet, zone_id: uuid.UUID
) -> bool:
    """The zone checks an IPAM write naming ``zone_id`` runs, as a yes / no."""
    try:
        await _assert_scoped_zones(db, user, subnet, [zone_id])
        await _enforce_zone_token_scope(db, user, subnet, [zone_id])
    except HTTPException:
        return False
    return True


async def _publish_waiting_aliases(
    db: AsyncSession,
    ip: IPAddress,
    subnet: Subnet,
    *,
    user: Any,
    host_zone_ids: Collection[uuid.UUID],
) -> None:
    """The address is published again: bring in what waited for it (#6880)."""
    _, primary, additional = await _resolve_effective_dns(db, subnet)
    allowed = {*host_zone_ids, *forward_zone_ids_in_order(primary, additional)}
    waiting = await _aliases_to_restore(
        db,
        ip,
        subnet,
        user=user,
        batch_id=zone_none_alias_batch_id(ip.id),
        zones_allowed=allowed,
        skip_refused=True,
    )
    if waiting:
        await _restore_aliases_after_orphan(db, user, ip, waiting)


async def _restore_aliases_after_orphan(
    db: AsyncSession,
    user: Any,
    ip: IPAddress,
    restore: list[tuple[DNSZone, list[DNSRecord]]],
) -> None:
    """Publish again the aliases :func:`_aliases_to_restore` cleared (#2604).

    A CNAME is re-pointed at the address's current name, so a restore that
    also renames the address does not publish a CNAME to the old one. One an
    operator pointed elsewhere keeps their value.
    """
    edited = await hand_edited_values(db, [rec.id for _, recs in restore for rec in recs])
    host_zones = await _address_host_zone_names(db, ip)
    owner = (ip.hostname or "").strip().lower()
    for zone, recs in restore:
        zone_domain = zone.name.rstrip(".")
        for rec in recs:
            if rec.record_type != "CNAME":
                rec.value = str(ip.address)
            elif rec.id not in edited:
                rec.value = cname_alias_target(owner, zone_domain, host_zones)
            rec.deleted_at = None
            rec.deleted_by_user_id = None
            rec.deletion_batch_id = None
            await db.flush()
            await _enqueue_dns_op(db, zone, "create", rec.name, rec.record_type, rec.value, rec.ttl)
            # Held to commit, as in _withdraw_aliases (#3503): an import has
            # later rows' zones still to write.
            defer_audit(
                db,
                AuditLog(
                    user_id=user.id if user else None,
                    user_display_name=user.display_name if user else "system",
                    auth_source=user.auth_source if user else "system",
                    action="restore",
                    resource_type="dns_record",
                    resource_id=str(rec.id),
                    resource_display=rec.fqdn,
                    new_value={"value": rec.value, "alias_of": str(ip.id)},
                    result="success",
                ),
            )


async def _address_host_zone_names(db: AsyncSession, ip: IPAddress) -> list[str]:
    """The names of the zones the address is in, its primary first."""
    primary = await address_own_forward_zone_id(db, ip)
    if primary is None:
        subnet = await db.get(Subnet, ip.subnet_id)
        primary = await _resolve_effective_zone(db, subnet) if subnet else None
    names: list[str] = []
    for zone_id in forward_zone_ids_in_order(primary, ip.extra_zone_ids):
        zone = await db.get(DNSZone, zone_id)
        if zone is not None and zone.deleted_at is None:
            names.append(zone.name.rstrip("."))
    return names


async def _following_cname_aliases(
    db: AsyncSession,
    ip: IPAddress,
    former_names: set[str],
    *,
    current_names: set[str] | None = None,
    skip_existing: Collection[uuid.UUID] = (),
) -> list[DNSRecord]:
    """The address's CNAME aliases that follow its name (#6028): every one not
    already at a current name, except one an operator pointed elsewhere.

    ``former_names`` are the names the address is leaving: an alias at one of
    them follows even if an operator once typed that value.
    """
    rows = (
        (
            await db.execute(
                select(DNSRecord).where(
                    DNSRecord.ip_address_id == ip.id,
                    DNSRecord.auto_generated.is_(True),
                    DNSRecord.ip_alias.is_(True),
                    DNSRecord.record_type == "CNAME",
                )
            )
        )
        .scalars()
        .all()
    )
    rows = [
        r
        for r in rows
        if r.id not in skip_existing and fqdn_key(r.value) not in (current_names or set())
    ]
    edited = await hand_edited_values(
        db, [r.id for r in rows if fqdn_key(r.value) not in former_names]
    )
    return [r for r in rows if r.id not in edited]


async def _repoint_cname_aliases(
    db: AsyncSession,
    ip: IPAddress,
    host_zones: list[str],
    former_names: set[str],
    *,
    skip_existing: Collection[uuid.UUID] = (),
    kept_names: Collection[str] = (),
) -> None:
    """Point the address's CNAME aliases at its name as it is now (#6028), in
    whatever zone each lives, and queue the record updates. One on a name the
    address is still published at (``kept_names``, #6090) stays."""
    owner = (ip.hostname or "").strip().lower()
    for rec in await _following_cname_aliases(
        db,
        ip,
        former_names,
        current_names=host_names(owner, host_zones) | set(kept_names),
        skip_existing=skip_existing,
    ):
        zone = await db.get(DNSZone, rec.zone_id)
        if zone is None or zone.deleted_at is not None or not ipam_authors_zone(zone):
            continue
        zone_domain = zone.name.rstrip(".")
        target = cname_alias_target(owner, zone_domain, host_zones)
        if target == fqdn_key(f"{rec.name}.{zone_domain}"):
            # The address took the alias's own name: never a CNAME to itself.
            continue
        rec.value = target
        await db.flush()
        await _enqueue_dns_op(
            db, zone, "update", rec.name, "CNAME", target, rec.ttl, record_id=rec.id
        )


async def _purge_withdrawn_aliases(db: AsyncSession, ip_ids: list[uuid.UUID]) -> None:
    """Delete for good the aliases these addresses withdrew (#2604, #6880).

    Called where an address is deleted permanently: the aliases left DNS when
    it became an orphan, and without the address there is nothing to restore
    them to. Without this they would sit in the trash until its retention
    purge, restorable as aliases of nothing.
    """
    if not ip_ids:
        return
    withdrawn = (
        DNSRecord.ip_address_id.in_(ip_ids),
        DNSRecord.ip_alias.is_(True),
        DNSRecord.deleted_at.is_not(None),
        DNSRecord.deletion_batch_id.in_(
            [batch for i in ip_ids for batch in waiting_alias_batch_ids(i)]
        ),
    )
    found = list(
        (
            await db.execute(
                select(DNSRecord.id).where(*withdrawn).execution_options(include_deleted=True)
            )
        ).scalars()
    )
    # #6208 — one statement over them all is one command: see ``DELETE_BATCH``.
    for i in range(0, len(found), DELETE_BATCH):
        await db.execute(
            sa_delete(DNSRecord)
            .where(DNSRecord.id.in_(found[i : i + DELETE_BATCH]), *withdrawn)
            .execution_options(include_deleted=True, synchronize_session=False)
        )


async def _delete_in_batches(
    db: AsyncSession,
    model: type[DNSRecord] | type[IPAddress],
    rows: Sequence[DNSRecord | IPAddress],
) -> None:
    """Delete the rows, one statement for each ``DELETE_BATCH`` of them, in id
    order.

    A statement per batch and not ``db.delete``, which sends a row at a time:
    the zones of a large delete stay locked until its commit, and a write
    waiting for one has ``command_timeout`` to get it. A Core delete, so the
    bundle-dirty listener does not see it: a caller deleting records marks
    their zones (``mark_bundles_dirty``).
    """
    ids = sorted(r.id for r in rows)
    for i in range(0, len(ids), DELETE_BATCH):
        await db.execute(
            sa_delete(model).where(model.id.in_(ids[i : i + DELETE_BATCH]))
            # "fetch" drops the returned rows from the session by key; the
            # default checks every loaded object against each statement.
            .execution_options(synchronize_session="fetch")
        )


async def _delete_address_rows(db: AsyncSession, rows: list[IPAddress]) -> None:
    """Delete locked address rows for good, with their DNS, in statements over
    the whole set (#6259), then the deletes in batches (#6208). Writes no audit
    row."""
    ids = [ip.id for ip in rows]
    # Aliases an orphan among them withdrew go with it (#2604).
    await _purge_withdrawn_aliases(db, ids)
    await purge_trashed_address_records(db, ids)
    await _retract_address_records_dns(db, ids)
    await _delete_in_batches(db, IPAddress, rows)


async def _orphan_address_rows(db: AsyncSession, user: Any, rows: list[IPAddress]) -> None:
    """Mark locked address rows as orphan and take their DNS down, in
    statements over the whole set (#6334). Writes no audit row for the
    addresses."""
    ids = [ip.id for ip in rows]
    aliased_ids: set[uuid.UUID] = set()
    for i in range(0, len(ids), 5000):
        res = await db.execute(
            select(DNSRecord.ip_address_id).where(
                DNSRecord.ip_address_id.in_(ids[i : i + 5000]),
                DNSRecord.auto_generated.is_(True),
                DNSRecord.ip_alias.is_(True),
            )
        )
        aliased_ids.update(i for i in res.scalars() if i is not None)
    for ip in rows:
        if ip.id in aliased_ids:
            # Withdrawn, not deleted, so the row's Restore brings them back (#2604).
            await _withdraw_aliases(db, user, ip)
    await _retract_address_records_dns(db, ids)
    # What the delete action of ``_sync_dns_record`` keeps for a row that
    # stays: the withdrawn aliases, and records the operator trashed (#3189).
    # In slices: every kept batch id is a bound parameter of the query.
    for i in range(0, len(ids), 5000):
        part = ids[i : i + 5000]
        await purge_trashed_address_records(
            db,
            part,
            keep_batch_ids=[batch for j in part for batch in waiting_alias_batch_ids(j)],
            keep_record_deletes=True,
        )
    for ip in rows:
        ip.dns_record_id = None
        before_edit = edit_snapshot(ip)
        ip.status = "orphan"
        stamp_operator_edit(ip, before_edit)
    await db.flush()


async def _retract_address_records_dns(db: AsyncSession, ids: list[uuid.UUID]) -> None:
    """Delete the live auto-generated records of these addresses and queue
    their removal, as ``_sync_dns_record(action="delete")`` does for one: one
    read of the records and one batch of record ops per zone."""
    records: list[DNSRecord] = []
    for i in range(0, len(ids), 5000):
        res = await db.execute(
            select(DNSRecord)
            .where(
                DNSRecord.ip_address_id.in_(ids[i : i + 5000]),
                DNSRecord.auto_generated.is_(True),
            )
            .options(selectinload(DNSRecord.zone))
        )
        records.extend(res.scalars().all())
    records.sort(key=lambda r: r.record_type != "PTR")  # #1800 — PTRs first
    # Queued while the records are still rows: each op's RRset is read from them.
    async with _batched_dns_ops(db):
        for record in records:
            zone = record.zone
            # #1419 — a zone IPAM does not author never took the record.
            if zone is not None and ipam_authors_zone(zone):
                await _enqueue_dns_op(
                    db,
                    zone,
                    "delete",
                    record.name,
                    record.record_type,
                    record.value,
                    record.ttl,
                    record_id=record.id,
                )
    zone_ids = {record.zone_id for record in records}
    await _delete_in_batches(db, DNSRecord, records)
    await mark_bundles_dirty(db, zone_ids=zone_ids)


def _invalidate_ip_dns_cache(rec: DNSRecord, ip: IPAddress | None) -> None:
    """Clear the IP's cached DNS-linkage fields when a record is deleted
    by the sync-reconcile stale-delete path.

    ``ip.fqdn`` and ``ip.forward_zone_id`` / ``ip.reverse_zone_id``
    behave as a cache of "what this IP is currently published as in
    DNS." They're set at publish time by :func:`_sync_dns_record`. When
    Sync DNS removes a stale record we also own the cache on the other
    side — if we don't clear it, the UI keeps showing the old FQDN
    (with the old domain suffix) even after the subnet's zone
    assignment has been removed.

    Only clears the side that matches the deleted record (forward vs
    reverse), so deleting a stale PTR doesn't wipe the forward FQDN if
    it still resolves.
    """
    if ip is None:
        return
    if rec.record_type == "PTR":
        if ip.reverse_zone_id == rec.zone_id:
            ip.reverse_zone_id = None
    else:  # A / AAAA / CNAME
        if ip.forward_zone_id == rec.zone_id or ip.dns_record_id == rec.id:
            ip.fqdn = None
            ip.forward_zone_id = None
            ip.dns_record_id = None


async def _rrset_full(
    db: AsyncSession, zone: DNSZone, ip: IPAddress, owner: str, rtype: str
) -> str | None:
    """Why ``ip``'s host record cannot be added at ``owner`` without passing the
    zone's max-records-per-type, else None (#3582)."""
    own = await db.execute(
        select(DNSRecord.id)
        .where(
            DNSRecord.zone_id == zone.id,
            DNSRecord.ip_address_id == ip.id,
            func.lower(DNSRecord.name) == owner,
            DNSRecord.record_type == rtype,
        )
        .limit(1)
    )
    if own.first() is not None:
        return None
    return await record_limit_error(db, zone, rtype, owner)


async def _cname_at(
    db: AsyncSession,
    zone: DNSZone,
    ip: IPAddress,
    rtype: str,
    *,
    exclude_id: uuid.UUID | None = None,
    name: str | None = None,
) -> bool:
    """Whether a CNAME (or, for a CNAME, anything) already holds the name an
    IP's record would be written at (#1441).

    ``name`` defaults to the host name (the forward record); the PTR passes
    its owner name in the reverse zone (#4796: RFC 2317's classless
    delegation puts a CNAME at an address's label there).

    A name that holds a CNAME holds nothing else (RFC 1034 section 3.6.2,
    RFC 2181 section 10.1). #1381 made the record API refuse such a pair,
    but IPAM's auto-generated records do not go through it, so an address
    or a DDNS lease whose hostname matched an operator's CNAME wrote an A
    beside it. BIND then refuses the whole zone and the agent quarantines
    the server's config, stopping every record change on that server
    (#1378); PowerDNS refuses the patch. The caller skips the record
    instead: a DNS naming clash must not fail an IP allocation or a lease.
    """
    from app.services.dns.cname_conflict import find_cname_conflict  # noqa: PLC0415

    owner = name if name is not None else ip.hostname
    if not owner:
        return False
    other = await find_cname_conflict(
        db, zone.id, view_id=None, name=owner, record_type=rtype, exclude_id=exclude_id
    )
    if other is None:
        return False
    # #1493 — every DHCP renewal re-runs the sync for such a name, so the
    # warning is logged once per (address, hostname, zone) in this process
    # and at debug after that.
    key = (str(ip.address), owner, zone.name)
    log = logger.debug if key in _cname_skip_logged else logger.warning
    _cname_skip_logged[key] = None
    while len(_cname_skip_logged) > _CNAME_SKIP_LOG_MAX:
        _cname_skip_logged.pop(next(iter(_cname_skip_logged)))
    log(
        "ipam_dns_record_skipped_cname",
        address=str(ip.address),
        hostname=ip.hostname,
        zone=zone.name,
        conflicting_record_id=str(other.id),
        conflicting_type=other.record_type,
        detail=f"{owner} already holds a {other.record_type}; no {rtype} written",
    )
    return True


# #1493 — the (address, hostname, zone) triples whose CNAME skip was already
# logged at warning in this process. Insertion-ordered, oldest dropped first.
_cname_skip_logged: dict[tuple[str, str, str], None] = {}
_CNAME_SKIP_LOG_MAX = 4096


async def _operator_record_twin(
    db: AsyncSession,
    zone_id: uuid.UUID,
    *,
    name: str,
    rtype: str,
    value: str,
) -> DNSRecord | None:
    """An operator-written record IPAM's own would duplicate (#1867).

    The record API refuses a second identical record with a 409 (#1230), but
    IPAM's generated records do not pass through it, so an address allocated
    at a name a person had already written into the zone got a twin beside it
    (PowerDNS refused the whole zone for such a pair until #1379). The caller adopts
    the operator's record instead of writing one: IPAM links the address to it
    and creates nothing. Only a record with ``auto_generated`` false counts: a
    generated record belongs to another address, and adopting it would let
    that address's deletion retract the name from under this one. The adopted
    row is never flagged ``auto_generated`` and never takes ``ip_address_id``,
    so every IPAM delete path (which selects on both) leaves it served.
    """
    from app.services.dns.record_identity import find_identical_record  # noqa: PLC0415

    if rtype.upper() == "PTR":
        return await _operator_ptr_twin(db, zone_id, name=name, value=value)
    found = await find_identical_record(
        db,
        zone_id,
        view_id=None,
        name=name,
        record_type=rtype,
        value=value,
        priority=None,
        weight=None,
        port=None,
    )
    if found is not None and not found.auto_generated:
        return found
    return None


async def _linked_operator_record(
    db: AsyncSession, ip: IPAddress, zone_id: uuid.UUID, *, name: str, rtype: str
) -> DNSRecord | None:
    """The operator record ``ip`` is already linked to, when it is the one IPAM
    would write (#5826). Populate from DNS links an address to a record that may
    be scoped to a DNS view or spell its AAAA another way, which the exact,
    view-less match of ``_operator_record_twin`` misses; the sync would then
    write a record of no view beside it and move the link. A record in the Trash
    does not count (the lookup skips it)."""
    from app.services.dns.record_identity import linked_record_represents  # noqa: PLC0415

    if ip.dns_record_id is None:
        return None
    rec = (
        await db.execute(select(DNSRecord).where(DNSRecord.id == ip.dns_record_id))
    ).scalar_one_or_none()
    if rec is not None and linked_record_represents(
        rec, zone_id=zone_id, name=name, rtype=rtype, value=str(ip.address)
    ):
        return rec
    return None


async def _operator_ptr_twin(
    db: AsyncSession, zone_id: uuid.UUID, *, name: str, value: str
) -> DNSRecord | None:
    """The operator-written PTR IPAM's own would duplicate, or None (#2045).

    A PTR is the same record when the servers SERVE the same target: compared
    case-insensitively, and with a target written without its trailing dot
    read the way the zone's servers read it. On BIND9, Technitium and Windows
    Path A ``db1.example.com`` is relative to the reverse zone, so it names
    ``db1.example.com.<zone>.`` and is not ours: IPAM writes its own PTR
    beside it, and the operator's wrong one is logged so it can be found. On
    the cloud providers and Windows Path B the same spelling is the absolute
    name, and adopting it is what stops a duplicate the provider refuses.
    """
    from app.services.dns.record_identity import (  # noqa: PLC0415
        ptr_target_key,
        zone_target_readings,
    )

    readings = await zone_target_readings(db, [zone_id])
    if zone_id not in readings:
        return None
    zone_name, relative = readings[zone_id]
    want = ptr_target_key(value, zone_name, relative=relative)
    rows = (
        (
            await db.execute(
                select(DNSRecord).where(
                    DNSRecord.zone_id == zone_id,
                    DNSRecord.view_id.is_(None),
                    func.lower(DNSRecord.name) == name.lower(),
                    func.upper(DNSRecord.record_type) == "PTR",
                    DNSRecord.auto_generated.is_(False),
                    DNSRecord.priority.is_(None),
                    DNSRecord.weight.is_(None),
                    DNSRecord.port.is_(None),
                )
            )
        )
        .scalars()
        .all()
    )
    for row in rows:
        if ptr_target_key(row.value, zone_name, relative=relative) == want:
            return row
    for row in rows:
        if relative and ptr_target_key(row.value, zone_name, relative=False) == want:
            # The operator meant our target and left off the trailing dot, so
            # the servers answer a name under the reverse zone. Not adopted;
            # IPAM's PTR now stands beside it and the reverse lookup answers
            # both until the operator fixes or deletes theirs.
            logger.warning(
                "ipam_ptr_relative_operator_record",
                zone=zone_name,
                name=name,
                operator_record_id=str(row.id),
                operator_value=row.value,
                detail=(
                    f"PTR {row.value!r} has no trailing dot, so it is served as "
                    f"{ptr_target_key(row.value, zone_name, relative=True)}; "
                    f"IPAM wrote {value} beside it"
                ),
            )
    return None


def _cname_hold_reason(
    ip: IPAddress,
    zone: DNSZone,
    rtype: str,
    user: User | None,
    *,
    kept: str | None = None,
) -> str:
    """What a door that cannot refuse reports for a name a CNAME holds (#6090).
    The zone is named only to a ``user`` who can read it."""
    readable = user is None or user_has_permission(user, "read", "dns_zone", str(zone.id))
    owner = (ip.hostname or "").strip().lower()
    name = f"{owner}.{zone.name.rstrip('.')}" if readable else owner
    reason = f"{name} holds a CNAME, so no {rtype} record can be published there"
    if kept:
        old = kept.rstrip(".") if readable else kept.split(".")[0]
        reason += f"; {old} keeps its DNS records until the CNAME is gone"
    return reason


def _name_too_long_for_zone(
    ip: IPAddress,
    zone_domain: str,
    strict: bool,
    *,
    user: User | None = None,
    zone_id: uuid.UUID | None = None,
) -> bool:
    """True when ``<hostname>.<zone>`` is not a publishable DNS name (#2072, #2918).

    Past 253 characters, or an owner the record API's check-names rule refuses
    in that zone (an underscore label in the zone's own name).

    ``strict`` raises the 422 instead (the request paths); otherwise the
    caller skips the zone, and this logs why. The 422 names the zone only to a
    ``user`` who can read it.
    """
    err = host_in_zone_error(ip.hostname or "", zone_domain, field="hostname")
    if err is None:
        return False
    # What the caller is told (the 422, and the reason an importer reports,
    # #2921) names the zone only if ``user`` can read it. ``err`` keeps the
    # full text for the server log below.
    told = err
    if user is not None and zone_id is not None:
        told = (
            host_in_zone_error_for_user(
                ip.hostname or "",
                zone_domain,
                name_zone=user_has_permission(user, "read", "dns_zone", str(zone_id)),
            )
            or err
        )
    # Not a mapped column, lives for this request.
    ip._dns_skip_reason = told  # type: ignore[attr-defined]
    if strict:
        raise HTTPException(status_code=422, detail=told)
    logger.warning(
        "ipam_dns_name_too_long",
        ip=str(ip.address),
        zone=zone_domain,
        hostname_length=len(ip.hostname or ""),
        reason=err,
    )
    return True


async def _own_alias_clashes(
    db: AsyncSession,
    ip: IPAddress,
    zone_ids: list[uuid.UUID],
    forward_rtype: str,
    *,
    hostname: str | None = None,
) -> dict[uuid.UUID, DNSRecord]:
    """The address's own aliases that sit where its host record would go (#2106).

    An alias is a row of the address too, but not its host record
    (``ip_alias``, #2084). Naming the address after one of its A / AAAA
    aliases leaves two identical rows at the name, and deleting the alias
    then queues a delete for an RR the host record still claims, so the host
    vanishes from the served zone. A CNAME alias there is a CNAME beside the
    host's address record. Keyed by zone; a zone whose host record already
    carries this name is left to the existing row (a duplicate that predates
    this check is not a reason to retract the host).

    ``hostname`` asks about a name the row does not carry yet.
    """
    hostname = ip.hostname if hostname is None else hostname
    if not zone_ids or not hostname or ip.id is None:
        return {}
    name = hostname.strip().rstrip(".").lower()
    res = await db.execute(
        select(DNSRecord).where(
            DNSRecord.ip_address_id == ip.id,
            DNSRecord.auto_generated.is_(True),
            DNSRecord.ip_alias.is_(True),
            DNSRecord.zone_id.in_(zone_ids),
            func.lower(DNSRecord.name) == name,
            DNSRecord.record_type.in_(["CNAME", forward_rtype]),
        )
    )
    clashes: dict[uuid.UUID, DNSRecord] = {}
    for alias in res.scalars().all():
        clashes.setdefault(alias.zone_id, alias)
    if not clashes:
        return {}
    held = await db.execute(
        select(DNSRecord.zone_id).where(
            DNSRecord.ip_address_id == ip.id,
            DNSRecord.auto_generated.is_(True),
            DNSRecord.ip_alias.is_(False),
            DNSRecord.record_type.in_(["A", "AAAA"]),
            DNSRecord.zone_id.in_(list(clashes)),
            func.lower(DNSRecord.name) == name,
        )
    )
    for zid in held.scalars().all():
        clashes.pop(zid, None)
    return clashes


def _own_alias_clash_detail(
    ip: IPAddress, zone: DNSZone, alias: DNSRecord, *, hostname: str | None = None
) -> str:
    """The 409 for naming an address after its own alias, in the #2080 voice."""
    fqdn = f"{ip.hostname if hostname is None else hostname}.{zone.name.rstrip('.')}"
    host_rtype = "AAAA" if ":" in str(ip.address) else "A"
    if alias.record_type == "CNAME":
        what = (
            f"{fqdn} is already a CNAME alias of this address (to {alias.value}, "
            f"id {alias.id}), so it can hold no {host_rtype} record"
        )
    else:
        what = (
            f"{fqdn} is already {'an' if alias.record_type.startswith('A') else 'a'} "
            f"{alias.record_type} alias of this address (id {alias.id}), so the "
            f"address's own {host_rtype} record would duplicate it, and deleting the "
            "alias later would remove the host's record too"
        )
    return (
        f"{what}. Delete the alias first, or pick another hostname. A CNAME must be "
        "the only record at its name (RFC 1034 section 3.6.2, RFC 2181 section 10.1)."
    )


async def hostname_cname_refusal(
    db: AsyncSession,
    subnet: Subnet,
    hostname: str,
    *,
    user: User,
    address: str,
    ip: IPAddress | None = None,
    zone_id: uuid.UUID | None = None,
    extra_zone_ids: list[str] | None = None,
    skip_zone_ids: Collection[uuid.UUID] = (),
) -> str | None:
    """Why an address may not be named ``hostname`` in DNS (#6028, #6090), or
    None.

    A name that holds a CNAME holds nothing else, so the address's host record
    could not be written there. Every door that has somebody to tell asks this
    before it writes anything: its own aliases first (in the words the strict
    sync uses), then anyone else's CNAME, naming the record. A ``user`` who
    cannot read the zone is told the rule, not the record.

    ``ip`` is the address's row when it has one. ``zone_id`` and
    ``extra_zone_ids`` are the zones asked for, else the row's and the subnet's;
    ``skip_zone_ids`` are those the address is already named in. A zone the
    address already holds a host record in at that name is not asked about.
    """
    from app.services.dns.cname_conflict import (  # noqa: PLC0415
        describe_cname_conflict,
        find_cname_conflict,
    )

    hostname = hostname.strip()
    if not hostname or hostname == "gateway":
        return None
    primary = zone_id or (await address_own_forward_zone_id(db, ip) if ip is not None else None)
    primary = primary or await _resolve_effective_zone(db, subnet)
    if extra_zone_ids is None:
        extra_zone_ids = list(ip.extra_zone_ids or []) if ip is not None else []
    zones: dict[uuid.UUID, DNSZone] = {}
    for zid in forward_zone_ids_in_order(primary, extra_zone_ids):
        if zid in skip_zone_ids:
            continue
        zone = await db.get(DNSZone, zid)
        if zone is not None and zone.deleted_at is None and ipam_authors_zone(zone):
            zones[zid] = zone
    rtype = "AAAA" if ":" in str(address) else "A"
    own = (
        await _own_alias_clashes(db, ip, list(zones), rtype, hostname=hostname)
        if ip is not None
        else {}
    )
    for zid, zone in zones.items():
        readable = _reads_zone(db, user, zid)
        alias = own.get(zid)
        if alias is not None and ip is not None:
            if not readable:
                return (
                    f"{hostname} is already an alias of the address {ip.address}. Delete the "
                    "alias first, or pick another hostname."
                )
            return _own_alias_clash_detail(ip, zone, alias, hostname=hostname)
        if ip is not None and ip.id is not None:
            published = await db.scalar(
                select(DNSRecord.id)
                .where(
                    DNSRecord.ip_address_id == ip.id,
                    DNSRecord.auto_generated.is_(True),
                    DNSRecord.ip_alias.is_(False),
                    DNSRecord.zone_id == zid,
                    func.lower(DNSRecord.name) == hostname.lower(),
                    DNSRecord.record_type.in_(["A", "AAAA"]),
                )
                .limit(1)
            )
            if published is not None:
                continue
        clash = await find_cname_conflict(db, zid, view_id=None, name=hostname, record_type=rtype)
        if clash is not None:
            fqdn = hostname.lower()
            if readable:
                fqdn = f"{fqdn}.{zone.name.rstrip('.')}"
            return describe_cname_conflict(rtype, fqdn, clash, requester_safe=not readable)
    return None


async def _has_own_ptr(db: AsyncSession, ip: IPAddress) -> bool:
    """Whether IPAM has a PTR published for the address."""
    return (
        await db.scalar(
            select(DNSRecord.id)
            .where(
                DNSRecord.ip_address_id == ip.id,
                DNSRecord.auto_generated.is_(True),
                DNSRecord.record_type == "PTR",
            )
            .limit(1)
        )
    ) is not None


async def _retract_host_records(db: AsyncSession, ip: IPAddress) -> bool:
    """Retract the address's own auto-generated host records (A / AAAA + PTR).

    For an address whose name is blank: it publishes nothing, so the host
    record and the PTR an earlier name published are withdrawn through the
    record-op queue (agents and agentless drivers alike). Aliases are left
    alone, as the unpublishable-owner branch of :func:`_sync_dns_record`
    leaves them. ``forward_zone_id`` is kept so a later name returns to the
    same zone (#493). Returns whether anything was retracted.
    """
    result = await db.execute(
        select(DNSRecord).where(
            DNSRecord.ip_address_id == ip.id,
            DNSRecord.auto_generated.is_(True),
            DNSRecord.ip_alias.is_(False),
            DNSRecord.record_type.in_(["A", "AAAA", "PTR"]),
        )
    )
    # #1800 — PTRs first, as the delete action orders them.
    records = sorted(result.scalars().all(), key=lambda r: r.record_type != "PTR")
    # #3186 — and a trashed copy (riding a deleted zone's batch) goes for
    # good, or that zone's restore would serve the name the row dropped.
    await purge_trashed_address_records(db, [ip.id], host_records_only=True)
    for record in records:
        zone = await db.get(DNSZone, record.zone_id)
        # #1633 — a zone IPAM does not author never took the record: drop the
        # row, queue no op it would refuse.
        if zone is not None and ipam_authors_zone(zone):
            await _enqueue_dns_op(
                db,
                zone,
                "delete",
                record.name,
                record.record_type,
                record.value,
                record.ttl,
                record_id=record.id,
            )
        await db.delete(record)
    if not records:
        return False
    ip.dns_record_id = None
    ip.fqdn = None
    if any(r.record_type == "PTR" for r in records):
        ip.reverse_zone_id = None
    logger.info(
        "ipam_dns_blank_hostname_retracted",
        ip=str(ip.address),
        records=len(records),
    )
    return True


def _ptr_owner(ip_addr: ipaddress.IPv4Address | ipaddress.IPv6Address, rev_zone: DNSZone) -> str:
    """The PTR's owner name: the address's reverse name without the zone."""
    pointer = ip_addr.reverse_pointer + "."
    zone_name = rev_zone.name.rstrip(".") + "."
    if pointer == zone_name:
        return "@"
    return pointer[: -(len(zone_name) + 1)]


@dataclass
class _NewAddressZones:
    """Where ``_publish_new_addresses`` writes: the forward zone, and each
    address's reverse zone."""

    forward: DNSZone | None
    reverse: dict[str, tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, DNSZone]]


async def _lock_zones_for_new_addresses(
    db: AsyncSession,
    subnet: Subnet,
    addresses: list[str],
    *,
    explicit_zone: uuid.UUID | None,
    publish: bool,
    reclaimed: list[IPAddress],
) -> _NewAddressZones:
    """Lock, in one id-ordered pass, every zone a bulk create in ``subnet`` may
    write: those of ``publish``-ing ``addresses``, and those holding records of
    the ``available`` rows it takes over. Resolved once for the whole set.
    Missing reverse zones are made first; their audit rows go in at the commit.
    """
    found = _NewAddressZones(forward=None, reverse={})
    if publish and addresses:
        zone_id = explicit_zone or await _resolve_effective_zone(db, subnet)
        zone = await db.get(DNSZone, zone_id) if zone_id else None
        if zone is not None and zone.deleted_at is None:
            found.forward = zone
    if found.forward is not None:
        from app.services.dns.reverse_zone import (  # noqa: PLC0415
            ensure_reverse_zones_for_subnet,
        )

        zone = found.forward
        try:
            await ensure_reverse_zones_for_subnet(db, subnet, None, defer_audits=True)
            if zone.view_id is not None:
                await ensure_reverse_zones_for_subnet(
                    db, subnet, None, view_zone_id=zone.id, defer_audits=True
                )
        except BROKEN_TRANSACTION_ERRORS:
            raise
        except Exception:  # noqa: BLE001 — best-effort, as in _sync_dns_record
            pass
        group_ids, _, _ = await _resolve_effective_dns(db, subnet)
        candidates = await load_reverse_candidates(db, subnet, group_ids)
        for address in addresses:
            addr = ipaddress.ip_address(address)
            rev = pick_reverse_zone(subnet, addr, candidates, zone.view_id)
            if rev is not None:
                found.reverse[address] = (addr, rev)
    await lock_zones_for_addresses(
        db,
        retracting=reclaimed,
        extra_zone_ids=[
            found.forward.id if found.forward else None,
            *(rev.id for _, rev in found.reverse.values()),
        ],
    )
    return found


async def _publish_new_addresses(
    db: AsyncSession,
    subnet: Subnet,
    created: list[IPAddress],
    reclaimed: list[IPAddress],
    zones: _NewAddressZones,
    *,
    explicit_zone: uuid.UUID | None,
    user: User,
) -> None:
    """``_sync_dns_record(action="create", strict=True)`` for many addresses of
    one subnet, without its dozens of statements per address (#6334).

    ``created`` are rows this transaction inserted, so they have no record, no
    alias and no zone of their own. For such a row whose names nothing holds,
    the sync only has one A / AAAA and one PTR to write, and those are written
    here in one flush. Every other row (a ``reclaimed`` one, a name that
    already has a record in the zone, the gateway placeholder, a name that
    cannot be published) goes through ``_sync_dns_record`` itself. Call inside
    ``_batched_dns_ops``, after ``_lock_zones_for_new_addresses``.
    """
    zone, reverse = zones.forward, zones.reverse
    plain: list[tuple[IPAddress, str]] = []
    # With no forward zone a new row has nothing to publish.
    slow: list[IPAddress] = list(reclaimed)
    if zone is not None:
        domain = zone.name.rstrip(".")
        wanted: dict[uuid.UUID, set[str]] = {}
        owners = {ip.id: (ip.hostname or "").strip().lower() for ip in created}
        for ip in created:
            wanted.setdefault(zone.id, set()).add(owners[ip.id])
            if str(ip.address) in reverse:
                addr, rev = reverse[str(ip.address)]
                wanted.setdefault(rev.id, set()).add(_ptr_owner(addr, rev).lower())
        # Any record at a name sends its address the long way: a CNAME, an
        # operator's own A / PTR to adopt, a round-robin neighbour.
        held: set[tuple[uuid.UUID, str]] = set()
        for held_zone, names in wanted.items():
            found = await db.execute(
                select(func.lower(DNSRecord.name)).where(
                    DNSRecord.zone_id == held_zone, func.lower(DNSRecord.name).in_(names)
                )
            )
            held.update((held_zone, name) for name in found.scalars())
        for ip in created:
            owner = owners[ip.id]
            ptr_held = False
            if str(ip.address) in reverse:
                addr, rev = reverse[str(ip.address)]
                ptr_held = (rev.id, _ptr_owner(addr, rev).lower()) in held
            if (
                not owner
                or ip.hostname == "gateway"
                or ip.extra_zone_ids
                or publishable_host_owner_error(ip.hostname) is not None
                or host_in_zone_error(ip.hostname or "", domain, field="hostname") is not None
                or (zone.id, owner) in held
                or ptr_held
            ):
                slow.append(ip)
            else:
                plain.append((ip, owner))

    if plain and zone is not None:
        domain = zone.name.rstrip(".")
        authored = ipam_authors_zone(zone)
        writes: list[tuple[IPAddress, DNSRecord | None, DNSZone | None, DNSRecord | None]] = []
        for ip, owner in plain:
            fqdn = f"{owner}.{domain}"
            forward = ptr = None
            rev_zone = None
            if authored:
                forward = DNSRecord(
                    id=uuid.uuid4(),
                    zone_id=zone.id,
                    name=owner,
                    fqdn=fqdn,
                    record_type="AAAA" if ":" in str(ip.address) else "A",
                    value=str(ip.address),
                    auto_generated=True,
                    ip_address_id=ip.id,
                    created_by_user_id=ip.created_by_user_id,
                )
                db.add(forward)
            if str(ip.address) in reverse:
                addr, rev_zone = reverse[str(ip.address)]
                ptr = DNSRecord(
                    # Ids set here so the flush inserts the rows together.
                    id=uuid.uuid4(),
                    zone_id=rev_zone.id,
                    name=_ptr_owner(addr, rev_zone),
                    fqdn=addr.reverse_pointer + ".",
                    record_type="PTR",
                    value=fqdn + ".",
                    auto_generated=True,
                    ip_address_id=ip.id,
                    created_by_user_id=ip.created_by_user_id,
                )
                db.add(ptr)
            ip.fqdn = fqdn
            writes.append((ip, forward, rev_zone, ptr))
        # The records before the rows that point at them.
        await db.flush()
        for ip, forward, rev_zone, ptr in writes:
            # #1633 — a zone IPAM does not author still names the host.
            ip.forward_zone_id = zone.id
            if forward is not None:
                ip.dns_record_id = forward.id
                await _enqueue_dns_op(
                    db,
                    zone,
                    "create",
                    forward.name,
                    forward.record_type,
                    forward.value,
                    None,
                    ip=ip,
                    stamped_record_id=forward.id,
                )
            if ptr is not None and rev_zone is not None:
                ip.reverse_zone_id = rev_zone.id
                await _enqueue_dns_op(db, rev_zone, "create", ptr.name, "PTR", ptr.value, None)

    for ip in slow:
        await _sync_dns_record(
            db,
            ip,
            subnet,
            zone_id=explicit_zone,
            action="create",
            strict=True,
            refusal_user=user,
            backfill_reverse_zone=False,
        )


async def _adoptable_host_record(
    db: AsyncSession, ip: IPAddress, zone_id: uuid.UUID, owner: str, rtype: str
) -> DNSRecord | None:
    """The operator's record that is this address's host record in ``zone_id``,
    so IPAM writes none beside it (#1867, #5826)."""
    return await _linked_operator_record(
        db, ip, zone_id, name=owner, rtype=rtype
    ) or await _operator_record_twin(db, zone_id, name=owner, rtype=rtype, value=str(ip.address))


async def _publish_host_record(
    db: AsyncSession,
    ip: IPAddress,
    zone: DNSZone,
    owner: str,
    rtype: str,
    ttl: int | None,
) -> tuple[DNSRecord, Any]:
    """Write one IPAM-authored host record and queue its create op."""
    # #6541 — a signed zone takes a TTL only up to what named loads.
    ttl = await capped_ttl(db, zone, ttl)
    record = DNSRecord(
        zone_id=zone.id,
        name=owner,
        fqdn=f"{owner}.{zone.name.rstrip('.')}",
        record_type=rtype,
        value=str(ip.address),
        ttl=ttl,
        auto_generated=True,
        ip_address_id=ip.id,
        created_by_user_id=ip.created_by_user_id,
    )
    db.add(record)
    await db.flush()
    op = await _enqueue_dns_op(
        db,
        zone,
        "create",
        owner,
        rtype,
        str(ip.address),
        ttl,
        ip=ip,
        stamped_record_id=record.id,
    )
    return record, op


async def _sync_dns_record(
    db: AsyncSession,
    ip: IPAddress,
    subnet: Subnet,
    zone_id: uuid.UUID | None = None,
    action: str = "create",  # create | update | delete
    ttl: int | None = None,
    *,
    backfill_reverse_zone: bool = True,
    strict: bool = False,
    refusal_user: User | None = None,
    skip_own_alias: bool = False,
    skip_create: frozenset[tuple[str, uuid.UUID | None]] = frozenset(),
    skip_existing: frozenset[uuid.UUID] = frozenset(),
    marking_orphan: bool = False,
    enforce_ttl: bool = False,
) -> bool:
    """Create, update, or delete the auto-generated A + PTR records for this IP.

    Forward A goes in the subnet's DNS zone (or explicitly passed zone_id);
    reverse PTR goes in the matching `kind=reverse` zone. Both records are
    pushed to the agent via RFC 2136 dynamic update through the record_op queue.
    Each is written only into a zone SpatiumDDI serves as primary (#1419 for
    the PTR, #1633 for the forward records): a forwarder, a secondary or a stub
    still names the host, but takes no record and no op.

    ``ttl`` sets the record TTL on **newly created** records (the DDNS path
    passes the subnet's effective ``ddns_ttl`` — #428); None inherits the
    zone default. Updates preserve the existing TTL so a rename doesn't
    churn it, unless ``enforce_ttl=True``: the DDNS path passes it, since it
    owns the TTL of the records it generates, so an existing record takes
    the current ``ttl`` too, on a rename or as a TTL-only update op (#3776).
    Only the generated (``auto_generated``) records are touched; an operator
    record the address adopted (#1867) keeps its own TTL.

    ``backfill_reverse_zone=False`` skips the reverse-zone catch-up below. A
    caller that has just made that decision itself passes it — subnet create
    ran (or, with ``skip_reverse_zone``, deliberately did not run) the
    reverse-zone step, and the gateway placeholder's sync must not undo the
    opt-out (spatiumddi#1150).

    ``strict=True`` (the request paths) answers a 422 naming ``hostname`` when
    ``<hostname>.<zone>`` passes the 253-character DNS name limit (#2072);
    otherwise (DDNS, importers, DHCP statics) the over-long name is skipped
    and logged, because those paths must not fail a lease or a batch over one
    row, and the name must not reach a zone BIND would then refuse whole.

    ``skip_own_alias=True`` keeps ``strict`` but skips, rather than refuses,
    a zone where one of the address's own A / AAAA aliases already holds the
    hostname, as a background path does (#2106). Sync DNS passes it (#2118):
    the alias already serves the name, so refusing there would block the rest
    of the address's sync (a missing PTR) on every apply. A CNAME alias at
    the name is still refused.

    ``skip_create`` holds ``(record_type, zone_id)`` keys whose record is NOT
    to be newly written, however missing: the Sync DNS rows the operator
    unticked (#2471). Records that already exist are still updated.
    ``("PTR", None)`` stands for a PTR in whichever reverse zone (#6306).

    ``skip_existing`` holds the IDs of the address's EXISTING records to leave
    exactly as they are: the Sync DNS rows the operator left unticked under
    Mismatched, and any Stale row, which only the commit's delete list
    removes (#3081). The address is still synced for the records not named
    here; a listed one is neither rewritten, moved nor retracted, and a
    listed host record outside every desired zone is not replaced by a new
    one in the primary zone.

    A blank or whitespace-only hostname publishes nothing: the address's own
    auto-generated host record and PTR are retracted, on strict and
    background paths alike, and the sync returns False.

    Returns whether the sync had anything to do: False when the row carries
    no hostname, when there is no primary zone and no extra zone to publish
    into, or when a delete found no auto-generated record; True once it ran
    against a zone (including retractions). Callers that report on the
    outcome — the DDNS path logs ``ddns_applied`` — must not claim more than
    this says (spatiumddi#1065).

    Every zone the sync may write is row-locked first, in id order (#3617):
    a retraction takes the PTR's reverse zone before the forward zone
    (#1800) and a publish the forward zone first, so two syncs of different
    addresses in one zone pair deadlocked. See ``app.services.lock_order``.
    """
    from app.services.lock_order import lock_zones_for_sync  # noqa: PLC0415

    await lock_zones_for_sync(db, ip, subnet, zone_id=zone_id, action=action)
    if action == "delete":
        result = await db.execute(
            select(DNSRecord)
            .where(
                DNSRecord.ip_address_id == ip.id,
                DNSRecord.auto_generated.is_(True),
            )
            .options(selectinload(DNSRecord.zone))
        )
        # #1800 — PTRs first. Technitium deletes the matching PTR with an
        # A/AAAA, and the control plane re-asserts a PTR whose row is still
        # live and whose delete is not yet queued; retracting the PTR first
        # spares the wire a create the PTR's own delete then undoes.
        records = sorted(result.scalars().all(), key=lambda r: r.record_type != "PTR")
        for record in records:
            zone = record.zone
            # #1419 — a zone IPAM does not author (a release before the fix
            # wrote PTRs into forwarders, secondaries and stubs) never took
            # the record: drop the row, queue no op it would refuse.
            if zone is not None and ipam_authors_zone(zone):
                await _enqueue_dns_op(
                    db,
                    zone,
                    "delete",
                    record.name,
                    record.record_type,
                    record.value,
                    record.ttl,
                    record_id=record.id,
                )
            await db.delete(record)
        # #3186 — the select above cannot see a record in the trash (one
        # riding the batch of a zone deleted earlier), so it is purged here:
        # left behind, that zone's restore would publish it again for a row
        # that no longer publishes one. Every path that retracts an address's
        # DNS while keeping the row (reservation removed, hostname / zone
        # cleared, DDNS revoked, Mark as Orphan) comes through here. The
        # aliases withdrawn into the row's own batches stay: Mark as Orphan's
        # for its Restore (#2604), and those waiting at DNS Zone "None" for
        # the address to be published again (#6880). Mark as Orphan also leaves the records the
        # operator trashed through the record API (#3189): they are Trash
        # rows of their own, and the Trash refuses their restore while the
        # address is an orphan.
        await purge_trashed_address_records(
            db,
            [ip.id],
            keep_batch_ids=waiting_alias_batch_ids(ip.id),
            keep_record_deletes=marking_orphan,
        )
        ip.dns_record_id = None
        # Preserve ``ip.fqdn`` and ``forward_zone_id`` / ``reverse_zone_id`` so
        # the orphan row keeps showing what was published before the delete
        # (greyed out in the UI), and so a later restore knows which zones to
        # put the records back into.
        return bool(records)

    effective_zone_id = zone_id or await _resolve_effective_zone(db, subnet)
    # Fallback: when the subnet hierarchy resolves to no zone (operator
    # detached the dns_zone configuration), prefer the IP's existing
    # ``forward_zone_id`` so previously-published records can still be
    # tracked through update / cleanup. Without this, an update that
    # only changes ``extra_zone_ids`` would early-return and leak the
    # old records (issue #25).
    if effective_zone_id is None:
        effective_zone_id = ip.forward_zone_id
    if ip.hostname is None or not ip.hostname.strip():
        # A blank or whitespace-only name publishes nothing. Whatever host
        # record an earlier name published is retracted here, on every path
        # (strict or not), rather than refused or skipped: the request models
        # refuse a blank name at input, so a row only arrives here blank by a
        # path that stored it (a reservation whose name was cleared, a lease,
        # an importer, a row from before the validator), and leaving its old
        # A / PTR served would answer for a name the row no longer carries.
        # A CNAME to the name being given up would later answer with whatever
        # takes that name (#6028): it goes to the Trash, not left served.
        former = {fqdn_key(ip.fqdn)} if ip.fqdn else set()
        following = await _following_cname_aliases(db, ip, former)
        if following:
            await _withdraw_aliases(db, None, ip, only=[r.id for r in following])
        await _retract_host_records(db, ip)
        return False
    if effective_zone_id is None and not ip.extra_zone_ids:
        # Nothing to publish to — no primary zone, no extras.
        return False
    # IPAM keeps the hostname's case as typed (#5335); DNS names are
    # case-insensitive, so every record owner, FQDN and PTR target derived
    # from it is the lower-cased form. That keeps the served zone, the drift
    # check and DDNS matching on one spelling.
    owner = ip.hostname.strip().lower()
    # The hostname becomes the record owner (in ``owner`` form). The request models
    # validate it, but a row reaches this sync by other paths too (DHCP
    # reservations, importers, rows stored before a validator existed). A
    # whitespace-bearing or control-character owner renders a zone line BIND
    # reads as another owner's record, or as two records, so such a name is
    # published nowhere: strict paths answer 422, others skip every zone,
    # which also retracts what an earlier name published there. (A blank name
    # was handled above: it always retracts.)
    owner_err = publishable_host_owner_error(ip.hostname)
    if owner_err is not None:
        if strict:
            raise HTTPException(status_code=422, detail=owner_err)
        ip._dns_skip_reason = owner_err  # type: ignore[attr-defined]
        logger.warning(
            "ipam_dns_hostname_unpublishable",
            ip=str(ip.address),
            reason=owner_err,
        )

    zone = await db.get(DNSZone, effective_zone_id) if effective_zone_id else None
    if zone is not None and zone.deleted_at is not None:
        # ``db.get`` answers from the identity map without the soft-delete
        # filter, so a zone trashed earlier in this session comes back (#2104).
        zone = None
    if effective_zone_id and not zone:
        # Stale FK — primary zone deleted out from under us. Treat as
        # no-primary so the cleanup path still runs against extras.
        effective_zone_id = None

    zone_domain = zone.name.rstrip(".") if zone else ""
    # #2072 — ``<hostname>.<zone>`` past 253 characters is no DNS name, and
    # BIND refuses the zone holding it and the reverse zone whose PTR names
    # it. Strict paths 422 here, before anything is written. Otherwise the
    # primary zone drops out of the desired set below, so a record an earlier
    # name published there is retracted (as is its PTR, ``fqdn`` being None)
    # rather than left naming a host the row no longer carries.
    primary_unpublishable = bool(zone_domain) and owner_err is not None
    primary_too_long = (
        bool(zone_domain)
        and not primary_unpublishable
        and _name_too_long_for_zone(
            ip, zone_domain, strict, user=refusal_user, zone_id=effective_zone_id
        )
    )
    fqdn = (
        f"{owner}.{zone_domain}"
        if zone_domain and not primary_too_long and not primary_unpublishable
        else None
    )
    # #6028 — the names the address is leaving, read before anything moves.
    old_fqdn = ip.fqdn
    former_names = {fqdn_key(old_fqdn)} if old_fqdn else set()
    # Not a mapped column; set below when a CNAME keeps the name unpublished.
    ip._dns_cname_hold = None  # type: ignore[attr-defined]
    if fqdn:
        ip.fqdn = fqdn
    elif primary_too_long or primary_unpublishable:
        ip.fqdn = None

    # Forward record type depends on the address family: AAAA for IPv6, A for IPv4.
    try:
        addr_obj = ipaddress.ip_address(str(ip.address))
    except ValueError:
        addr_obj = None
    forward_rtype = "AAAA" if isinstance(addr_obj, ipaddress.IPv6Address) else "A"

    # ── Forward A/AAAA — fanout across primary + extra zones (issue #25) ──
    # Skip forward DNS for the default gateway placeholder hostname.
    # Every subnet has one, so syncing them all would create N copies of
    # `gateway.example.com` that resolve to different IPs — useless and noisy.
    # When a user renames the gateway IP to something specific (e.g.
    # "core-rtr1"), normal A-record sync resumes. Reverse PTR is still
    # created below since reverse lookups for the gateway IP are useful.
    # Exact match on the stored name, as before #5335: only the placeholder
    # IPAM writes is skipped. A row an integration (or, since #5335, an
    # operator) stored as "Gateway" is a real name and keeps its A record.
    is_default_gateway_name = ip.hostname == "gateway"

    # Desired set of forward zones: primary + extras, deduped, with
    # the primary always first. ``extra_zone_ids`` is JSONB list[str];
    # each entry is a UUID stored as string.
    # #1493 — whether the primary zone's forward record was skipped for a
    # CNAME at the hostname, and whether any forward record was published.
    primary_cname_skip = False
    forward_published = False
    # #6090 — additional zones whose record stays on the old name, and the name.
    kept_zone_ids: set[uuid.UUID] = set()
    kept_names: set[str] = set()
    cname_extra: list[tuple[DNSZone, str | None]] = []
    # One ordering for this and the drift check (#2107).
    desired_zone_ids = forward_zone_ids_in_order(effective_zone_id, ip.extra_zone_ids)

    # #1633 — IPAM writes a forward record only into a zone it serves as
    # primary, the rule #1419 set for PTRs. A forwarder, a secondary or a stub,
    # whether bound to the subnet, chosen for this address or listed in
    # ``extra_zone_ids``, is not a target: another server owns its names and
    # refuses the record op. Such a zone still names the host (``fqdn`` above,
    # the PTR below). A record a release before the fix wrote into one is
    # dropped in Phase 1, with no op.
    authored_zone_ids: list[uuid.UUID] = []
    for desired_zone_id in desired_zone_ids:
        target = (
            zone if desired_zone_id == effective_zone_id else await db.get(DNSZone, desired_zone_id)
        )
        if target is not None and ipam_authors_zone(target):
            if desired_zone_id == effective_zone_id:
                if primary_too_long or primary_unpublishable:
                    continue  # #2072 / unpublishable owner — logged above
            elif owner_err is not None:
                continue  # unpublishable owner — logged above
            elif _name_too_long_for_zone(
                ip, target.name.rstrip("."), strict, user=refusal_user, zone_id=desired_zone_id
            ):
                continue  # #2072 — an extra zone the name does not fit in
            authored_zone_ids.append(desired_zone_id)
    desired_zone_ids = authored_zone_ids

    # #2106 — a hostname that lands on one of the address's own aliases.
    # Strict paths refuse it (409, before anything is written). A background
    # path cannot ask: it skips the zone of an A / AAAA alias, so no duplicate
    # row is written and no lease or batch fails over it, and withdraws a
    # CNAME alias that followed this address, so the host record can be
    # written at its name (#6028).
    if ip.hostname != "gateway":
        alias_clashes = await _own_alias_clashes(db, ip, desired_zone_ids, forward_rtype)
        if alias_clashes:
            # #2118 — Sync DNS skips an A / AAAA alias clash like a background
            # path, and refuses only a CNAME one.
            refused = (
                {z: a for z, a in alias_clashes.items() if a.record_type == "CNAME"}
                if skip_own_alias
                else alias_clashes
            )
            if strict and refused:
                first_zone_id, first_alias = next(iter(refused.items()))
                clash_zone = (
                    zone
                    if first_zone_id == effective_zone_id
                    else await db.get(DNSZone, first_zone_id)
                )
                if clash_zone is not None:
                    raise HTTPException(
                        status.HTTP_409_CONFLICT,
                        _own_alias_clash_detail(ip, clash_zone, first_alias),
                    )
            # A CNAME alias still there (a Sync DNS refusal it was skipped for,
            # one a background sync would rename onto, or one an operator
            # pointed elsewhere) is treated as anyone else's CNAME: a published
            # address keeps what it has (the #6090 hold below), an unpublished
            # one gets no record and no PTR (#1441, #1493), and the DDNS path is
            # told. An A / AAAA alias already answers
            # ``<hostname> -> address``, so dropping the zone retracts only
            # the old name: DNS ends up as a correct rename would leave it.
            dup_zones = {z for z, a in alias_clashes.items() if a.record_type != "CNAME"}
            if dup_zones:
                logger.warning(
                    "ipam_dns_record_skipped_own_alias",
                    address=str(ip.address),
                    hostname=owner,
                    zones=[str(z) for z in dup_zones],
                )
                desired_zone_ids = [z for z in desired_zone_ids if z not in dup_zones]

    # #3582 — a zone whose name already holds as many records of this type as
    # named loads takes no more: hundreds of hosts under one hostname (DHCP
    # clients all called the same) would otherwise stop the zone being served.
    # Request paths refuse; Sync DNS and background paths skip that zone and
    # log. An address that already has its record there is left alone.
    if ip.hostname != "gateway":
        for full_id in list(desired_zone_ids):
            full_zone = zone if full_id == effective_zone_id else await db.get(DNSZone, full_id)
            if full_zone is None:
                continue
            full = await _rrset_full(db, full_zone, ip, owner, forward_rtype)
            if full is None:
                continue
            # Sync DNS (``skip_own_alias``) writes many addresses at once, so
            # one full name is skipped there, not the whole apply refused.
            if strict and not skip_own_alias:
                raise HTTPException(status_code=422, detail=f"hostname: {full}")
            logger.warning(
                "ipam_dns_record_skipped_rrset_full",
                address=str(ip.address),
                hostname=owner,
                zone=full_zone.name,
                detail=full,
            )
            desired_zone_ids.remove(full_id)

    # Fetch any pre-existing auto-generated A/AAAA for this IP across
    # ALL zones — fanout cleanup needs the full picture. The address
    # family swap (v4↔v6) is handled by the rewrite branch below.
    result = await db.execute(
        select(DNSRecord).where(
            DNSRecord.ip_address_id == ip.id,
            DNSRecord.auto_generated.is_(True),
            # #2084 — the host record(s) only: an alias is also an A / AAAA
            # tied to this address, and must be neither renamed into the host
            # nor retracted as a zone the host does not publish to.
            DNSRecord.ip_alias.is_(False),
            DNSRecord.record_type.in_(["A", "AAAA"]),
        )
    )
    existing_records = list(result.scalars().all())
    former_names |= {fqdn_key(rec.fqdn) for rec in existing_records}

    # #6090 — the name in the address's zone holds a CNAME (anyone's), so its
    # host record cannot be written there. An address that is published keeps
    # what it has, all of it: the records, the PTR and the aliases stay on the
    # old name until the CNAME is gone, and the next sync moves them. (An
    # address with nothing published publishes nothing, #1441.) The doors with
    # somebody to tell refuse before they get here (``hostname_cname_refusal``).
    # An additional zone with no record yet is not part of the hold (#6230).
    if (
        not is_default_gateway_name
        and zone is not None
        and effective_zone_id in desired_zone_ids
        and (existing_records or ip.dns_record_id is not None or ip.reverse_zone_id is not None)
        and not any(
            r.zone_id == effective_zone_id and r.name.lower() == owner for r in existing_records
        )
        and await _cname_at(db, zone, ip, forward_rtype)
        # A PTR alone is published too: an A alias may serve the host's name.
        and (existing_records or ip.dns_record_id is not None or await _has_own_ptr(db, ip))
    ):
        # An additional zone the address is being taken out of still loses its
        # record; the published host record itself stays wherever it is.
        # ``dns_record_id`` is None when nothing is published in the address's
        # own zone, and then every record is an additional zone's (#6205).
        dropped = [
            r
            for r in existing_records
            if r.id != ip.dns_record_id
            and r.id not in skip_existing
            and r.zone_id not in desired_zone_ids
        ]
        for record in dropped:
            old_zone = await db.get(DNSZone, record.zone_id)
            if old_zone is not None and ipam_authors_zone(old_zone):
                await _enqueue_dns_op(
                    db,
                    old_zone,
                    "delete",
                    record.name,
                    record.record_type,
                    record.value,
                    record.ttl,
                    record_id=record.id,
                )
            await db.delete(record)
        kept = sorted(
            (r for r in existing_records if r not in dropped),
            key=lambda r: r.zone_id != effective_zone_id,
        )
        # #6230 — the hold is the old name's. An additional zone with no record
        # of this address has nothing to keep, so it takes the new one, unless a
        # CNAME holds it there too.
        published_zones = {r.zone_id for r in kept}
        for extra_id in desired_zone_ids:
            if extra_id == effective_zone_id or extra_id in published_zones:
                continue
            extra = await db.get(DNSZone, extra_id)
            if (
                extra is None
                or (forward_rtype, extra_id) in skip_create
                or await _cname_at(db, extra, ip, forward_rtype)
                or await _adoptable_host_record(db, ip, extra_id, owner, forward_rtype) is not None
            ):
                continue
            await _publish_host_record(db, ip, extra, owner, forward_rtype, ttl)
        # With the last record gone and no PTR, nothing is left on a former name.
        published = bool(kept) or await _has_own_ptr(db, ip)
        if kept:
            ip.fqdn = kept[0].fqdn
        elif published:
            ip.fqdn = old_fqdn
        # The zone asked for, so the next sync moves the records into it.
        ip.forward_zone_id = effective_zone_id
        reason = _cname_hold_reason(
            ip, zone, forward_rtype, refusal_user, kept=ip.fqdn if published else None
        )
        ip._dns_cname_hold = reason  # type: ignore[attr-defined]
        ip._dns_skip_reason = reason  # type: ignore[attr-defined]
        ip._dns_skipped_cname = True  # type: ignore[attr-defined]
        return False

    if is_default_gateway_name:
        # Tear down any A/AAAA record that may have been published before the
        # user renamed the IP back to the default. PTR continues below. A
        # zone IPAM does not author never took the record (#1633): no op.
        for record in existing_records:
            if record.id in skip_existing:
                continue  # #3081 — the operator unticked this stale record
            old_zone = await db.get(DNSZone, record.zone_id)
            if old_zone is not None and ipam_authors_zone(old_zone):
                await _enqueue_dns_op(
                    db,
                    old_zone,
                    "delete",
                    record.name,
                    record.record_type,
                    record.value,
                    record.ttl,
                    record_id=record.id,
                )
            await db.delete(record)
        ip.dns_record_id = None
    else:
        # Build a (zone_id → record) map of what exists today.
        existing_by_zone: dict[uuid.UUID, DNSRecord] = {
            rec.zone_id: rec for rec in existing_records
        }
        # #3081 — a held-back host record outside every desired zone is the
        # one Sync DNS offered to MOVE into the primary zone (a single
        # Mismatched row). Unticked, it stays where it is, and no second host
        # record is written in the primary zone beside it.
        held_outside = any(
            rec.id in skip_existing and rec.zone_id not in desired_zone_ids
            for rec in existing_records
        )

        # Phase 1: cleanup zones that are no longer desired. Delete the
        # record + enqueue the agent op so the live nameserver drops it.
        # This is the "shrink" path — operator removed a zone from
        # ``extra_zone_ids`` and we need to retract the record.
        for rec in list(existing_records):
            if rec.zone_id in desired_zone_ids or rec.id in skip_existing:
                continue
            old_zone = await db.get(DNSZone, rec.zone_id)
            # #1633 — a zone IPAM does not author never took the record (a
            # release before the fix wrote it there): drop the row, queue no
            # op it would refuse.
            if old_zone is not None and ipam_authors_zone(old_zone):
                await _enqueue_dns_op(
                    db,
                    old_zone,
                    "delete",
                    rec.name,
                    rec.record_type,
                    rec.value,
                    rec.ttl,
                    record_id=rec.id,
                )
            await db.delete(rec)
            existing_by_zone.pop(rec.zone_id, None)
            if ip.dns_record_id == rec.id:
                ip.dns_record_id = None  # Phase 2 stamps the new record, if any

        if zone is not None and not ipam_authors_zone(zone):
            # #1633 — no record for the zone the host is named in, but the
            # address keeps it as its forward zone, so a later edit stays in
            # it rather than re-homing the host into the subnet's zone (#493).
            ip.forward_zone_id = effective_zone_id

        # Phase 2: walk each desired zone, create or update.
        for desired_zone_id in desired_zone_ids:
            is_primary_zone = desired_zone_id == effective_zone_id
            target_zone = (
                zone
                if desired_zone_id == effective_zone_id
                else await db.get(DNSZone, desired_zone_id)
            )
            if target_zone is None:
                continue
            target_zone_domain = target_zone.name.rstrip(".")
            target_fqdn = f"{owner}.{target_zone_domain}"

            # #6541 — a signed zone takes the subnet's ddns_ttl only up to
            # what named loads.
            zone_ttl = await capped_ttl(db, target_zone, ttl)

            existing = existing_by_zone.get(desired_zone_id)
            if existing is not None and existing.id in skip_existing:
                forward_published = True
                continue  # #3081 — the operator unticked this record
            if existing is None and is_primary_zone and held_outside:
                forward_published = True
                continue  # #3081 — the unticked move of the host record
            if existing is None:
                if await _cname_at(db, target_zone, ip, forward_rtype):
                    primary_cname_skip = primary_cname_skip or is_primary_zone
                    if not is_primary_zone:
                        cname_extra.append((target_zone, None))
                    continue
                twin = await _adoptable_host_record(db, ip, desired_zone_id, owner, forward_rtype)
                if twin is not None:
                    # #1867 — the operator already wrote this record: link
                    # it, write no twin. #5826 — and when the address is
                    # already linked to it (Populate from DNS), whatever view
                    # it is scoped to or however its address is spelled.
                    if is_primary_zone:
                        ip.dns_record_id = twin.id
                        ip.forward_zone_id = effective_zone_id
                    forward_published = True
                    continue
                if (forward_rtype, desired_zone_id) in skip_create:
                    continue  # #2471 — the operator unticked this record
                new_rec, op = await _publish_host_record(
                    db, ip, target_zone, owner, forward_rtype, ttl
                )
                if is_primary_zone:
                    ip.dns_record_id = new_rec.id
                    ip.forward_zone_id = effective_zone_id
                # #428 — for an agentless (Windows DNS) primary the op
                # applies synchronously; if it failed, don't leave
                # dns_record_id stamped or DDNS idempotency never retries.
                # Agent-based ops are 'pending' and self-heal via the bundle.
                if is_primary_zone and getattr(op, "state", None) == "failed":
                    ip.dns_record_id = None
            elif existing.record_type != forward_rtype:
                # Address family swap (v4↔v6) — delete the stale record
                # in this zone and recreate with the new rtype.
                await _enqueue_dns_op(
                    db,
                    target_zone,
                    "delete",
                    existing.name,
                    existing.record_type,
                    existing.value,
                    existing.ttl,
                    record_id=existing.id,
                )
                await db.delete(existing)
                if await _cname_at(db, target_zone, ip, forward_rtype, exclude_id=existing.id):
                    if desired_zone_id == effective_zone_id:
                        ip.dns_record_id = None
                    primary_cname_skip = primary_cname_skip or is_primary_zone
                    continue
                twin = await _operator_record_twin(
                    db,
                    desired_zone_id,
                    name=owner,
                    rtype=forward_rtype,
                    value=str(ip.address),
                )
                if twin is not None:
                    if is_primary_zone:
                        ip.dns_record_id = twin.id
                        ip.forward_zone_id = effective_zone_id
                    forward_published = True
                    continue
                new_rec = DNSRecord(
                    zone_id=desired_zone_id,
                    name=owner,
                    fqdn=target_fqdn,
                    record_type=forward_rtype,
                    value=str(ip.address),
                    ttl=zone_ttl,
                    auto_generated=True,
                    ip_address_id=ip.id,
                    created_by_user_id=ip.created_by_user_id,
                )
                db.add(new_rec)
                await db.flush()
                if desired_zone_id == effective_zone_id:
                    ip.dns_record_id = new_rec.id
                    ip.forward_zone_id = effective_zone_id
                await _enqueue_dns_op(
                    db,
                    target_zone,
                    "create",
                    owner,
                    forward_rtype,
                    str(ip.address),
                    zone_ttl,
                    ip=ip,
                    stamped_record_id=new_rec.id,
                )
            else:
                old_name = existing.name
                old_value = existing.value
                # Case-insensitive, like DNS (#5335): a record published in
                # another case (an integration name stored before #5335, or a
                # case-only rename) is the same name, and is left as it is.
                name_changed = old_name.lower() != owner
                value_changed = old_value != str(ip.address)
                if name_changed and await _cname_at(
                    db, target_zone, ip, forward_rtype, exclude_id=existing.id
                ):
                    # Renamed onto a CNAME's name in this zone: the record at
                    # the old name stays until the new one can be written
                    # (#6090). The primary zone is held above, so this is an
                    # additional one.
                    kept_zone_ids.add(desired_zone_id)
                    kept_names.add(fqdn_key(existing.fqdn))
                    if not is_primary_zone:
                        cname_extra.append((target_zone, existing.fqdn))
                    primary_cname_skip = primary_cname_skip or is_primary_zone
                    continue
                if name_changed or value_changed:
                    twin = await _operator_record_twin(
                        db,
                        desired_zone_id,
                        name=owner,
                        rtype=forward_rtype,
                        value=str(ip.address),
                    )
                    if twin is not None:
                        # #1867 — renamed (or re-addressed) onto a record the
                        # operator wrote: retract ours, adopt theirs. The
                        # delete names our row, so an RRset the operator's
                        # row shares keeps it on the wire.
                        await _enqueue_dns_op(
                            db,
                            target_zone,
                            "delete",
                            old_name,
                            forward_rtype,
                            old_value,
                            existing.ttl,
                            record_id=existing.id,
                        )
                        await db.delete(existing)
                        if is_primary_zone:
                            ip.dns_record_id = twin.id
                            ip.forward_zone_id = effective_zone_id
                        forward_published = True
                        continue
                if name_changed:
                    # A rename is delete-at-old-name + create-at-new-name at
                    # the driver level: the agent's "update" op replaces the
                    # RRset AT a given name and never removes the old name, so
                    # a bare update would leave the old name (e.g. web01) live
                    # on the server after renaming to web02 (#492). Emit the
                    # delete for the old RRset before recreating under the new
                    # name.
                    await _enqueue_dns_op(
                        db,
                        target_zone,
                        "delete",
                        old_name,
                        forward_rtype,
                        old_value,
                        existing.ttl,
                        record_id=existing.id,
                    )
                # #3776 — the DDNS path owns the TTL of its records: a
                # changed effective ddns_ttl reaches an existing record too.
                ttl_changed = enforce_ttl and existing.ttl != zone_ttl
                if ttl_changed:
                    existing.ttl = zone_ttl
                if name_changed:
                    existing.name = owner
                    existing.fqdn = target_fqdn
                existing.value = str(ip.address)
                if desired_zone_id == effective_zone_id:
                    ip.dns_record_id = existing.id
                    ip.forward_zone_id = effective_zone_id
                if name_changed:
                    await _enqueue_dns_op(
                        db,
                        target_zone,
                        "create",
                        owner,
                        forward_rtype,
                        str(ip.address),
                        existing.ttl,
                        ip=ip,
                        stamped_record_id=existing.id,
                    )
                elif value_changed or ttl_changed:
                    await _enqueue_dns_op(
                        db,
                        target_zone,
                        "update",
                        existing.name,
                        forward_rtype,
                        str(ip.address),
                        existing.ttl,
                    )
            forward_published = True

    # #6090 — an additional zone held on its own is reported like the primary.
    if cname_extra:
        held_zone, held_fqdn = cname_extra[0]
        ip._dns_cname_hold = _cname_hold_reason(  # type: ignore[attr-defined]
            ip, held_zone, forward_rtype, refusal_user, kept=held_fqdn
        )

    # #6028 — the CNAME aliases follow the name. Not when it is published
    # nowhere (unpublishable, too long, or a CNAME already holds it).
    if owner_err is None and not primary_too_long and (forward_published or not primary_cname_skip):
        host_zones = [zone_domain] if zone else []
        for zone_id_ in desired_zone_ids:
            if zone_id_ != effective_zone_id and zone_id_ not in kept_zone_ids:
                extra = await db.get(DNSZone, zone_id_)
                if extra is not None:
                    host_zones.append(extra.name.rstrip("."))
        if host_zones:
            await _repoint_cname_aliases(
                db,
                ip,
                host_zones,
                former_names,
                skip_existing=skip_existing,
                kept_names=kept_names,
            )

    # #6880 — the address has a name in DNS again: its waiting aliases follow.
    if forward_published and ip.status not in NO_DNS_STATUSES and not ip.auto_from_lease:
        await _publish_waiting_aliases(
            db, ip, subnet, user=refusal_user, host_zone_ids=desired_zone_ids
        )

    # Backfill the reverse zone if missing. Subnets created before DNS was
    # assigned won't have had `ensure_reverse_zones_for_subnet` run at create
    # time, so every IP allocation is an opportunity to catch up. After the
    # forward records (#3503): a zone it creates is audited, and that audit
    # row's flush takes the audit-chain lock, after which bumping the forward
    # zone's serial would deadlock against a record create holding that zone.
    if backfill_reverse_zone:
        try:
            from app.services.dns.reverse_zone import ensure_reverse_zones_for_subnet

            # Honours the subnet's stored skip_reverse_zone opt-out (#2735).
            await ensure_reverse_zones_for_subnet(db, subnet, None)
            if zone is not None and zone.view_id is not None:
                # #5470 — the PTR goes into a reverse zone of the view of the
                # zone the address is written to (#4797), which an additional
                # zone of another view makes different from the subnet's.
                await ensure_reverse_zones_for_subnet(db, subnet, None, view_zone_id=zone.id)
        except BROKEN_TRANSACTION_ERRORS:
            raise
        except Exception:  # noqa: BLE001 — best-effort, don't block IP allocation
            pass

    # ── Reverse PTR ─────────────────────────────────────────────────────────
    # A PTR points AT the forward FQDN. With no effective primary forward zone
    # ``fqdn`` is None (subnet resolved to no forward zone, or a stale/deleted
    # primary-zone FK reset it above), so there is no name to point at. The
    # forward fan-out above already published to any extra zones via their own
    # ``target_fqdn``. Without this guard ``ptr_value = fqdn + "."`` below raises
    # TypeError (None + str) — reachable through the public create endpoint for a
    # split-horizon IP with extra_zone_ids and no forward zone, or an IP whose
    # primary forward zone was deleted (issue #480).
    # #1493 — and when the primary zone's forward record was skipped because
    # the hostname holds a CNAME: a PTR naming it would name an alias, which
    # RFC 1912 section 2.4 rules out (the reverse lookup would lead forward
    # to the CNAME's target, not back to this address). Retract it the same
    # way. The sync then reports whether any forward record was published,
    # so the DDNS path stops logging a skipped name as applied.
    if fqdn is None or primary_cname_skip:
        # Don't just skip: retract any auto-generated PTR we previously
        # published for this IP. When the primary forward zone was deleted /
        # detached, the PTR now points at a name that can no longer be
        # generated — leaving it stranded in DNS + DB. Retract it (Copilot
        # review on #480).
        stale_ptrs = (
            (
                await db.execute(
                    select(DNSRecord).where(
                        DNSRecord.ip_address_id == ip.id,
                        DNSRecord.auto_generated.is_(True),
                        DNSRecord.record_type == "PTR",
                    )
                )
            )
            .scalars()
            .all()
        )
        for rec in stale_ptrs:
            if rec.id in skip_existing:
                continue  # #3081 — the operator unticked this record
            old_zone = await db.get(DNSZone, rec.zone_id)
            if old_zone is not None and ipam_authors_zone(old_zone):
                await _enqueue_dns_op(
                    db, old_zone, "delete", rec.name, "PTR", rec.value, rec.ttl, record_id=rec.id
                )
            await db.delete(rec)
        if stale_ptrs:
            ip.reverse_zone_id = None
        if owner_err is not None:
            # Nothing was published: the name is not a usable owner.
            return False
        if primary_cname_skip and not forward_published:
            # Read by the DDNS path so it reports the CNAME clash, not "no
            # forward zone" (not a mapped column; lives for this request).
            ip._dns_skipped_cname = True  # type: ignore[attr-defined]
            if zone is not None:
                reason = _cname_hold_reason(ip, zone, forward_rtype, refusal_user)
                ip._dns_cname_hold = reason  # type: ignore[attr-defined]
                ip._dns_skip_reason = reason  # type: ignore[attr-defined]
            return False
        if primary_too_long and not forward_published:
            # #2072 — read by the DDNS path the same way, so it reports the
            # over-long name, not "no forward zone".
            ip._dns_skipped_too_long = True  # type: ignore[attr-defined]
            return False
        return True
    try:
        ip_obj = ipaddress.ip_address(str(ip.address))
    except ValueError:
        return True
    rev_zone = await _resolve_reverse_zone(
        db, subnet, ip_obj, zone.view_id if zone is not None else None
    )
    if rev_zone is None:
        # No zone IPAM authors covers this IP — skip the PTR. A PTR in a
        # primary zone is left alone, as before; one a release before #1419
        # wrote into a forwarder, a secondary or a stub is dropped, with no
        # op: such a zone never took it. That write stamped the IP's
        # ``reverse_zone_id``, so an IP without one has nothing to drop.
        if ip.reverse_zone_id is None:
            return True
        unauthored = (
            (
                await db.execute(
                    select(DNSRecord)
                    .join(DNSZone, DNSZone.id == DNSRecord.zone_id)
                    .where(
                        DNSRecord.ip_address_id == ip.id,
                        DNSRecord.auto_generated.is_(True),
                        DNSRecord.record_type == "PTR",
                        DNSZone.zone_type != "primary",
                    )
                )
            )
            .scalars()
            .all()
        )
        for rec in unauthored:
            if ip.reverse_zone_id == rec.zone_id:
                ip.reverse_zone_id = None
            await db.delete(rec)
        return True

    rev_pointer_full = ip_obj.reverse_pointer + "."
    ptr_name = _ptr_owner(ip_obj, rev_zone)
    ptr_value = fqdn + "."

    ptr_ttl = await capped_ttl(db, rev_zone, ttl)  # #6541, as on the forward side

    result = await db.execute(
        select(DNSRecord).where(
            DNSRecord.ip_address_id == ip.id,
            DNSRecord.auto_generated.is_(True),
            DNSRecord.record_type == "PTR",
        )
    )
    existing_ptr = result.scalars().all()

    # #4796 — a CNAME at the PTR's name (RFC 2317 puts one at an address's
    # label in a /24's reverse zone) holds no PTR: the record API refuses
    # the pair and BIND refuses the zone file. Skip the PTR, as the forward
    # record is skipped (#1441), and retract one an earlier release wrote
    # beside it, so a re-sync repairs the zone.
    if await _cname_at(db, rev_zone, ip, "PTR", name=ptr_name):
        for record in existing_ptr:
            if record.id in skip_existing:
                continue
            old_zone = (
                rev_zone if record.zone_id == rev_zone.id else await db.get(DNSZone, record.zone_id)
            )
            if old_zone is not None and ipam_authors_zone(old_zone):
                await _enqueue_dns_op(
                    db,
                    old_zone,
                    "delete",
                    record.name,
                    "PTR",
                    record.value,
                    record.ttl,
                    record_id=record.id,
                )
            await db.delete(record)
            if ip.reverse_zone_id == record.zone_id:
                ip.reverse_zone_id = None
        return True

    if not existing_ptr:
        ptr_twin = await _operator_record_twin(
            db, rev_zone.id, name=ptr_name, rtype="PTR", value=ptr_value
        )
        if ptr_twin is not None:
            # #1867 — the operator wrote this PTR: adopt it, write no twin.
            ip.reverse_zone_id = rev_zone.id
            return True
        if ("PTR", rev_zone.id) in skip_create or ("PTR", None) in skip_create:
            return True  # #2471 unticked, or #6306 held back
        ptr_rec = DNSRecord(
            zone_id=rev_zone.id,
            name=ptr_name,
            fqdn=rev_pointer_full,
            record_type="PTR",
            value=ptr_value,
            ttl=ptr_ttl,
            auto_generated=True,
            ip_address_id=ip.id,
            created_by_user_id=ip.created_by_user_id,
        )
        db.add(ptr_rec)
        ip.reverse_zone_id = rev_zone.id
        await _enqueue_dns_op(db, rev_zone, "create", ptr_name, "PTR", ptr_value, ptr_ttl)
    else:
        for record in existing_ptr:
            if record.id in skip_existing:
                continue  # #3081 — the operator unticked this record
            if record.zone_id != rev_zone.id:
                old_zone = await db.get(DNSZone, record.zone_id)
                if old_zone is not None and ipam_authors_zone(old_zone):
                    await _enqueue_dns_op(
                        db,
                        old_zone,
                        "delete",
                        record.name,
                        "PTR",
                        record.value,
                        record.ttl,
                        record_id=record.id,
                    )
                await db.delete(record)
                ip.reverse_zone_id = rev_zone.id
                if await _operator_record_twin(
                    db, rev_zone.id, name=ptr_name, rtype="PTR", value=ptr_value
                ):
                    continue  # #1867 — the operator wrote this PTR: adopt it.
                new_ptr = DNSRecord(
                    zone_id=rev_zone.id,
                    name=ptr_name,
                    fqdn=rev_pointer_full,
                    record_type="PTR",
                    value=ptr_value,
                    ttl=ptr_ttl,
                    auto_generated=True,
                    ip_address_id=ip.id,
                    created_by_user_id=ip.created_by_user_id,
                )
                db.add(new_ptr)
                ip.reverse_zone_id = rev_zone.id
                await _enqueue_dns_op(db, rev_zone, "create", ptr_name, "PTR", ptr_value, ptr_ttl)
            else:
                old_ptr_name, old_ptr_value = record.name, record.value
                name_changed = old_ptr_name != ptr_name
                # The target compares as DNS does (#5335), so a PTR published
                # with a target in another case is not rewritten.
                value_changed = record.value.lower() != ptr_value.lower()
                changed = value_changed or name_changed
                if changed and await _operator_record_twin(
                    db, rev_zone.id, name=ptr_name, rtype="PTR", value=ptr_value
                ):
                    # #1867 — rewritten onto a PTR the operator wrote: retract
                    # ours (by row, so a shared RRset keeps theirs), adopt it.
                    await _enqueue_dns_op(
                        db,
                        rev_zone,
                        "delete",
                        old_ptr_name,
                        "PTR",
                        old_ptr_value,
                        record.ttl,
                        record_id=record.id,
                    )
                    await db.delete(record)
                    continue
                ttl_changed = enforce_ttl and record.ttl != ptr_ttl  # #3776
                if ttl_changed:
                    record.ttl = ptr_ttl
                record.name = ptr_name
                record.fqdn = rev_pointer_full
                if value_changed:
                    record.value = ptr_value
                if name_changed:
                    # #1822 — the address moved inside the same reverse zone:
                    # the PTR's owner name changed. An "update" replaces the
                    # RRset AT the new name and never touches the old one, so
                    # the old PTR stayed served (agentless: indefinitely).
                    # Retract the old name first, then create the new one
                    # (#1489 order) — the same delete + create the forward
                    # rename and the record PUT (#1773) emit, as ONE batch so
                    # an agentless primary gets both in a single
                    # apply_record_changes call. Inside a bulk
                    # ``_batched_dns_ops`` block the outer collector already
                    # batches per zone, so only open our own when none is
                    # active. A value-only change (hostname rename) stays a
                    # single update.
                    async with contextlib.AsyncExitStack() as stack:
                        if _dns_op_collector.get() is None:
                            await stack.enter_async_context(_batched_dns_ops(db))
                        await _enqueue_dns_op(
                            db,
                            rev_zone,
                            "delete",
                            old_ptr_name,
                            "PTR",
                            old_ptr_value,
                            record.ttl,
                            record_id=record.id,
                        )
                        await _enqueue_dns_op(
                            db, rev_zone, "create", ptr_name, "PTR", record.value, record.ttl
                        )
                elif changed or ttl_changed:
                    await _enqueue_dns_op(
                        db, rev_zone, "update", ptr_name, "PTR", record.value, record.ttl
                    )
    return True


def _compute_free_cidrs(
    block_network: str,
    child_networks: list[str],
    max_results: int = 200,
) -> list[dict[str, Any]]:
    """Return a sorted list of free CIDR ranges inside ``block_network``.

    Each entry has ``network`` (CIDR), ``first``, ``last`` (string IPs),
    and ``size`` (usable address count for the free gap, counted as raw
    addresses — network/broadcast are not excluded because a free gap
    is not a routable subnet yet).

    The algorithm subtracts each existing child network from the block
    using ``ipaddress.Network.address_exclude`` repeatedly. This is
    correct for arbitrary combinations of child sizes and does not
    require them to be aligned.
    """
    working = _free_networks(block_network, child_networks)
    out: list[dict[str, Any]] = []
    for net in working[:max_results]:
        out.append(
            {
                "network": str(net),
                "first": str(net.network_address),
                "last": str(net.broadcast_address),
                "size": net.num_addresses,
                "prefix_len": net.prefixlen,
            }
        )
    return out


def _audit(
    user: Any,
    action: str,
    resource_type: str,
    resource_id: str,
    resource_display: str,
    old_value: dict | None = None,
    new_value: dict | None = None,
    changed_fields: list[str] | None = None,
) -> AuditLog:
    return AuditLog(
        user_id=user.id,
        user_display_name=user.display_name,
        auth_source=user.auth_source,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        resource_display=resource_display,
        old_value=old_value,
        new_value=new_value,
        changed_fields=changed_fields,
        result="success",
    )


async def _diff_as_stored(db: AsyncSession, row: Any, before: dict[str, Any]) -> dict[str, Any]:
    """``audit_row_diff`` against ``row`` read back, so a value sent in another
    spelling (a time zone, an address) is recorded as the column stores it."""
    await db.flush()
    await db.refresh(row, attribute_names=list(before))
    return audit_row_diff(before, row)


async def _audit_row_update(
    db: AsyncSession,
    user: Any,
    resource_type: str,
    row: Any,
    display: str,
    before: dict[str, Any],
    **extra: Any,
) -> AuditLog:
    """The audit row for an edit of ``row``: old -> new of every column that
    moved since ``before`` (``lock_stored_values``), read back as stored (#883).

    ``extra`` is request detail that is not a column (``new_value`` only).
    """
    diff = await _diff_as_stored(db, row, before)
    if extra:
        diff["new_value"] = {**(diff["new_value"] or {}), **extra}
    return _audit(user, "update", resource_type, str(row.id), display, **diff)


# ── Schemas ────────────────────────────────────────────────────────────────────


VALID_SPACE_COLORS = {
    "slate",
    "red",
    "amber",
    "emerald",
    "cyan",
    "blue",
    "violet",
    "pink",
}


_DDNS_POLICIES = {"client_provided", "client_or_generated", "always_generate", "disabled"}


def _validate_ddns_policy_optional(v: str | None) -> str | None:
    if v is None:
        return None
    if v not in _DDNS_POLICIES:
        raise ValueError(
            f"ddns_hostname_policy must be one of: {', '.join(sorted(_DDNS_POLICIES))}"
        )
    return v


def _no_zone_index(values: list[str] | None) -> list[str] | None:
    """A subnet's resolvers reach router advertisements as written, so an
    address with a zone index is refused (see ``app.core.address_text``)."""
    for value in values or []:
        if "%" in value:
            raise ValueError(f"{value!r}: a zone index (%...) is not accepted here")
    return values


class IPSpaceCreate(BaseModel):
    name: str
    # Tenant that owns the space (#4263). A tenant user's spaces always belong
    # to their tenant: it is filled in for them (a user of several tenants must
    # name one), and naming a tenant outside their scope reads as not found.
    tenant_id: uuid.UUID | None = None
    description: str = ""
    is_default: bool = False
    tags: dict[str, Any] = {}
    color: str | None = None
    dns_group_ids: list[str] = []
    dns_zone_id: str | None = None
    dns_additional_zone_ids: list[str] = []
    dhcp_server_group_id: uuid.UUID | None = None
    ddns_enabled: bool = False
    ddns_hostname_policy: str = "client_or_generated"
    ddns_domain_override: DDNSDomainOverride = None
    ddns_ttl: int | None = Field(None, ge=0, le=DNS_TTL_MAX)  # #2073
    # Fragile-device probe suppression (#722). Set at any level of the
    # space → block → subnet chain; ORs downward and cannot be
    # overridden from below.
    do_not_probe: bool = False
    do_not_probe_reason: str = ""
    # VRF / routing annotation. Pure metadata; address allocation
    # ignores these. ``route_targets`` is a list of strings rather
    # than a structured object so the inline ``import:A:B; export:C:D``
    # convention some operators use stays expressible.
    vrf_id: uuid.UUID | None = None
    vrf_name: str | None = None
    route_distinguisher: str | None = None
    route_targets: list[str] | None = None
    asn_id: uuid.UUID | None = None
    # Logical ownership (issue #91).
    customer_id: uuid.UUID | None = None

    @field_validator("color")
    @classmethod
    def validate_color(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        if v not in VALID_SPACE_COLORS:
            raise ValueError(f"color must be one of {sorted(VALID_SPACE_COLORS)}")
        return v

    @field_validator("ddns_hostname_policy")
    @classmethod
    def _v(cls, v: str) -> str:
        if v not in _DDNS_POLICIES:
            raise ValueError(
                f"ddns_hostname_policy must be one of: {', '.join(sorted(_DDNS_POLICIES))}"
            )
        return v

    @field_validator("dns_zone_id")
    @classmethod
    def _validate_dns_zone_id(cls, v: str | None) -> str | None:
        return check_zone_uuid(v, blank=None)

    @field_validator("dns_additional_zone_ids")
    @classmethod
    def _validate_dns_additional_zone_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_zone_uuid_list(v, field="dns_additional_zone_ids")

    @field_validator("dns_group_ids")
    @classmethod
    def _validate_dns_group_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_group_uuid_list(v)


class IPSpaceUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    is_default: bool | None = None
    tags: dict[str, Any] | None = None
    color: str | None = None
    dns_group_ids: list[str] | None = None
    dns_zone_id: str | None = None
    dns_additional_zone_ids: list[str] | None = None
    dhcp_server_group_id: uuid.UUID | None = None
    ddns_enabled: bool | None = None
    ddns_hostname_policy: str | None = None
    ddns_domain_override: DDNSDomainOverride = None
    ddns_ttl: int | None = Field(None, ge=0, le=DNS_TTL_MAX)  # #2073
    do_not_probe: bool | None = None
    do_not_probe_reason: str | None = None
    vrf_id: uuid.UUID | None = None
    vrf_name: str | None = None
    route_distinguisher: str | None = None
    route_targets: list[str] | None = None
    asn_id: uuid.UUID | None = None
    customer_id: uuid.UUID | None = None

    @field_validator("color")
    @classmethod
    def validate_color(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        if v not in VALID_SPACE_COLORS:
            raise ValueError(f"color must be one of {sorted(VALID_SPACE_COLORS)}")
        return v

    @field_validator("ddns_hostname_policy")
    @classmethod
    def _v(cls, v: str | None) -> str | None:
        return _validate_ddns_policy_optional(v)

    @field_validator("dns_zone_id")
    @classmethod
    def _validate_dns_zone_id(cls, v: str | None) -> str | None:
        return check_zone_uuid(v, blank=None)

    @field_validator("dns_additional_zone_ids")
    @classmethod
    def _validate_dns_additional_zone_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_zone_uuid_list(v, field="dns_additional_zone_ids")

    @field_validator("dns_group_ids")
    @classmethod
    def _validate_dns_group_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_group_uuid_list(v)


class IPSpaceResponse(BaseModel):
    id: uuid.UUID
    name: str
    tenant_id: uuid.UUID | None = None
    description: str
    is_default: bool
    tags: dict[str, Any]
    color: str | None = None
    dns_group_ids: list[str] = []
    dns_zone_id: str | None = None
    dns_additional_zone_ids: list[str] = []
    dhcp_server_group_id: uuid.UUID | None = None
    ddns_enabled: bool = False
    ddns_hostname_policy: str = "client_or_generated"
    ddns_domain_override: str | None = None
    ddns_ttl: int | None = None
    do_not_probe: bool = False
    do_not_probe_reason: str = ""
    vrf_id: uuid.UUID | None = None
    vrf_name: str | None = None
    route_distinguisher: str | None = None
    route_targets: list[str] | None = None
    asn_id: uuid.UUID | None = None
    customer_id: uuid.UUID | None = None
    created_at: datetime
    modified_at: datetime

    model_config = {"from_attributes": True}

    @field_validator("dns_group_ids", "dns_additional_zone_ids", mode="before")
    @classmethod
    def _coerce_list(cls, v: Any) -> list[str]:
        return v if isinstance(v, list) else []


class IPBlockCreate(BaseModel):
    space_id: uuid.UUID
    parent_block_id: uuid.UUID | None = None
    network: str
    name: str = ""
    description: str = ""
    tags: dict[str, Any] = {}
    custom_fields: dict[str, Any] = {}
    dns_group_ids: list[str] = []
    dns_zone_id: str | None = None
    dns_additional_zone_ids: list[str] = []
    dns_inherit_settings: bool = True
    # Issue #25 — opt-in for the multi-zone IP picker on descendant
    # subnets. False by default; existing IPAM trees keep their
    # single-zone publishing semantics.
    dns_split_horizon: bool = False
    dhcp_server_group_id: uuid.UUID | None = None
    dhcp_inherit_settings: bool = True
    ddns_enabled: bool = False
    ddns_hostname_policy: str = "client_or_generated"
    ddns_domain_override: DDNSDomainOverride = None
    ddns_ttl: int | None = Field(None, ge=0, le=DNS_TTL_MAX)  # #2073
    ddns_inherit_settings: bool = True
    # Fragile-device probe suppression (#722) — see IPSpaceCreate.
    do_not_probe: bool = False
    do_not_probe_reason: str = ""
    asn_id: uuid.UUID | None = None
    vrf_id: uuid.UUID | None = None
    # Logical ownership (issue #91).
    customer_id: uuid.UUID | None = None
    site_id: uuid.UUID | None = None
    # Optional IPAM template (issue #26). When set, the matching
    # template's defaults pre-fill any operator-supplied fields that
    # are still empty before the row commits. Operator overrides
    # always win.
    template_id: uuid.UUID | None = None

    @field_validator("network")
    @classmethod
    def validate_network(cls, v: str) -> str:
        try:
            ipaddress.ip_network(v, strict=False)
        except ValueError:
            raise ValueError(f"Invalid CIDR notation: {v}")
        return v

    @field_validator("ddns_hostname_policy")
    @classmethod
    def _v(cls, v: str) -> str:
        if v not in _DDNS_POLICIES:
            raise ValueError(
                f"ddns_hostname_policy must be one of: {', '.join(sorted(_DDNS_POLICIES))}"
            )
        return v

    @field_validator("dns_zone_id")
    @classmethod
    def _validate_dns_zone_id(cls, v: str | None) -> str | None:
        return check_zone_uuid(v, blank=None)

    @field_validator("dns_additional_zone_ids")
    @classmethod
    def _validate_dns_additional_zone_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_zone_uuid_list(v, field="dns_additional_zone_ids")

    @field_validator("dns_group_ids")
    @classmethod
    def _validate_dns_group_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_group_uuid_list(v)


class IPBlockUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    parent_block_id: uuid.UUID | None = None
    tags: dict[str, Any] | None = None
    custom_fields: dict[str, Any] | None = None
    dns_group_ids: list[str] | None = None
    dns_zone_id: str | None = None
    dns_additional_zone_ids: list[str] | None = None
    dns_inherit_settings: bool | None = None
    dns_split_horizon: bool | None = None
    dhcp_server_group_id: uuid.UUID | None = None
    dhcp_inherit_settings: bool | None = None
    ddns_enabled: bool | None = None
    ddns_hostname_policy: str | None = None
    ddns_domain_override: DDNSDomainOverride = None
    ddns_ttl: int | None = Field(None, ge=0, le=DNS_TTL_MAX)  # #2073
    ddns_inherit_settings: bool | None = None
    do_not_probe: bool | None = None
    do_not_probe_reason: str | None = None
    asn_id: uuid.UUID | None = None
    vrf_id: uuid.UUID | None = None
    customer_id: uuid.UUID | None = None
    site_id: uuid.UUID | None = None

    @field_validator("ddns_hostname_policy")
    @classmethod
    def _v(cls, v: str | None) -> str | None:
        return _validate_ddns_policy_optional(v)

    @field_validator("dns_zone_id")
    @classmethod
    def _validate_dns_zone_id(cls, v: str | None) -> str | None:
        return check_zone_uuid(v, blank=None)

    @field_validator("dns_additional_zone_ids")
    @classmethod
    def _validate_dns_additional_zone_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_zone_uuid_list(v, field="dns_additional_zone_ids")

    @field_validator("dns_group_ids")
    @classmethod
    def _validate_dns_group_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_group_uuid_list(v)


class IPBlockResponse(BaseModel):
    id: uuid.UUID
    space_id: uuid.UUID
    parent_block_id: uuid.UUID | None
    network: str
    name: str
    description: str
    utilization_percent: float
    allocated_ips: int = 0
    total_ips: int = 0
    tags: dict[str, Any]
    custom_fields: dict[str, Any]
    dns_group_ids: list[str] | None
    dns_zone_id: str | None
    dns_additional_zone_ids: list[str] | None
    dns_inherit_settings: bool
    dns_split_horizon: bool = False
    dhcp_server_group_id: uuid.UUID | None = None
    dhcp_inherit_settings: bool = True
    ddns_enabled: bool = False
    ddns_hostname_policy: str = "client_or_generated"
    ddns_domain_override: str | None = None
    ddns_ttl: int | None = None
    ddns_inherit_settings: bool = True
    do_not_probe: bool = False
    do_not_probe_reason: str = ""
    vrf_id: uuid.UUID | None = None
    # Non-blocking warning when the block's VRF differs from its
    # parent space's VRF — intentional in some hub-and-spoke designs
    # but worth flagging so it doesn't go unnoticed (issue #86 phase
    # 2 cross-cutting validation). ``None`` when both VRFs match or
    # at least one is unset.
    vrf_warning: str | None = None
    asn_id: uuid.UUID | None = None
    customer_id: uuid.UUID | None = None
    site_id: uuid.UUID | None = None
    applied_template_id: uuid.UUID | None = None
    created_at: datetime
    modified_at: datetime

    model_config = {"from_attributes": True}

    @field_validator("network", mode="before")
    @classmethod
    def coerce_network(cls, v: Any) -> str:
        return str(v)


class SubnetCreate(BaseModel):
    space_id: uuid.UUID
    block_id: uuid.UUID
    network: str
    name: str = ""
    description: str = ""
    vlan_id: int | None = None
    vxlan_id: int | None = None
    vlan_ref_id: uuid.UUID | None = None
    gateway: str | None = None  # None → auto-assign first usable IP
    status: str = "active"
    skip_auto_addresses: bool = (
        False  # True for loopbacks/P2P — skips network/broadcast/gateway records
    )
    # Reverse-zone auto-create controls (see services/dns/reverse_zone.py).
    # The matching reverse zone is created automatically once the subnet has
    # an effective DNS group or zone — dns_group_id / dns_zone_id (below — the
    # subnet's DNS binding), or the DNS it inherits from its block or space
    # (spatiumddi#1149); opt out with skip_reverse_zone=True. ``dns_group_id``
    # is the legacy singular form: it names the group the reverse zone goes
    # into and, when ``dns_group_ids`` is empty, seeds it too
    # (spatiumddi#1066).
    dns_group_id: uuid.UUID | None = None
    skip_reverse_zone: bool = False
    dns_servers: Annotated[list[str] | None, AfterValidator(_no_zone_index)] = None
    domain_name: str | None = None
    tags: dict[str, Any] = {}
    custom_fields: dict[str, Any] = {}
    dns_group_ids: list[str] = []
    # The subnet's primary forward zone. ONE declaration: a second
    # ``uuid.UUID | None`` copy used to sit with the reverse-zone controls
    # above, and create_subnet excluded the field from the row for that
    # meaning, so the binding a POST named was never stored (spatiumddi#1066).
    # Text like every zone id in the IPAM tree; validated as a UUID string.
    dns_zone_id: str | None = None
    dns_additional_zone_ids: list[str] = []
    dns_inherit_settings: bool = True
    # Issue #25 — opt-in for the multi-zone IP picker on this subnet.
    dns_split_horizon: bool = False
    dhcp_server_group_id: uuid.UUID | None = None
    dhcp_inherit_settings: bool = True
    # DDNS — see Subnet model. Defaults mirror the DB: off by default,
    # policy ``client_or_generated`` only takes effect when enabled.
    # ``ddns_inherit_settings=True`` means the four fields above are
    # ignored in favour of the first non-inheriting ancestor (block or
    # space) — see services/dns/ddns.resolve_effective_ddns.
    ddns_enabled: bool = False
    ddns_hostname_policy: str = "client_or_generated"
    ddns_domain_override: DDNSDomainOverride = None
    ddns_ttl: int | None = Field(None, ge=0, le=DNS_TTL_MAX)  # #2073
    ddns_inherit_settings: bool = True
    # Device profiling — see Subnet model. Default off because nmap is loud.
    auto_profile_on_dhcp_lease: bool = False
    auto_profile_preset: str = "service_and_os"
    auto_profile_refresh_days: int = 30
    # IP discovery (issue #23) — opt-in scheduled ping/ARP sweep.
    discovery_enabled: bool = False
    discovery_interval_minutes: int = 360
    # Fragile-device probe suppression (#722). Orthogonal to
    # ``discovery_enabled``: a subnet can be opted into discovery and
    # still be suppressed by an ancestor, in which case no sweep runs.
    do_not_probe: bool = False
    do_not_probe_reason: str = ""
    show_free_ranges: bool | None = None  # #2137 — None = default rule
    ipv6_allocation_policy: str = "random"
    # Compliance / classification flags — see Subnet model.
    pci_scope: bool = False
    hipaa_scope: bool = False
    internet_facing: bool = False
    # Planned decommission date (issue #46). Null = no scheduled decom.
    decom_date: date | None = None
    # Network-role classification (issue #112 phase 2). Pure metadata
    # — null means unspecified.
    subnet_role: str | None = None
    # Logical ownership (issue #91).
    customer_id: uuid.UUID | None = None
    site_id: uuid.UUID | None = None
    # Optional IPAM template (issue #26). Same pre-fill semantics as
    # IPBlockCreate.template_id — operator-supplied fields win.
    template_id: uuid.UUID | None = None

    @field_validator("ipv6_allocation_policy")
    @classmethod
    def validate_ipv6_alloc_create(cls, v: str) -> str:
        allowed = {"sequential", "random", "eui64"}
        if v not in allowed:
            raise ValueError(f"ipv6_allocation_policy must be one of: {', '.join(sorted(allowed))}")
        return v

    @field_validator("dns_zone_id")
    @classmethod
    def validate_dns_zone_id_create(cls, v: str | None) -> str | None:
        # The binding is stored as text but must name a zone: a body that
        # sends garbage here used to be accepted because the field was
        # dropped on the floor (spatiumddi#1066); now it is refused.
        return check_zone_uuid(v, blank=None)

    @field_validator("subnet_role")
    @classmethod
    def validate_subnet_role_create(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        if v not in SUBNET_ROLES:
            raise ValueError(f"subnet_role must be one of: {', '.join(sorted(SUBNET_ROLES))}")
        return v

    @field_validator("ddns_hostname_policy")
    @classmethod
    def validate_ddns_policy_create(cls, v: str) -> str:
        allowed = {"client_provided", "client_or_generated", "always_generate", "disabled"}
        if v not in allowed:
            raise ValueError(f"ddns_hostname_policy must be one of: {', '.join(sorted(allowed))}")
        return v

    @field_validator("auto_profile_preset")
    @classmethod
    def validate_auto_profile_preset_create(cls, v: str) -> str:
        # ``custom`` is intentionally excluded — auto-profile dispatches
        # have no operator-supplied argv to attach a custom flag list to.
        allowed = {
            "quick",
            "service_version",
            "os_fingerprint",
            "service_and_os",
            "default_scripts",
            "udp_top1000",
            "aggressive",
        }
        if v not in allowed:
            raise ValueError(f"auto_profile_preset must be one of: {', '.join(sorted(allowed))}")
        return v

    @field_validator("auto_profile_refresh_days")
    @classmethod
    def validate_auto_profile_refresh_create(cls, v: int) -> int:
        if v < 1 or v > 365:
            raise ValueError("auto_profile_refresh_days must be between 1 and 365")
        return v

    @field_validator("discovery_interval_minutes")
    @classmethod
    def validate_discovery_interval_create(cls, v: int) -> int:
        # 5 min floor (matches the beat dispatcher's clamp) so a misclick
        # can't hammer the network; 1-week ceiling.
        if v < 5 or v > 10080:
            raise ValueError("discovery_interval_minutes must be between 5 and 10080")
        return v

    @field_validator("network")
    @classmethod
    def validate_network(cls, v: str) -> str:
        try:
            ipaddress.ip_network(v, strict=True)
            return v
        except ValueError:
            pass
        # If strict fails, check whether host bits are the problem
        try:
            canonical = str(ipaddress.ip_network(v, strict=False))
            raise ValueError(f"Host bits are set in '{v}'. Did you mean {canonical}?")
        except ValueError as e:
            if "Did you mean" in str(e):
                raise
            raise ValueError(f"Invalid CIDR notation: {v}")

    @field_validator("status")
    @classmethod
    def validate_status(cls, v: str) -> str:
        allowed = {"active", "deprecated", "reserved", "quarantine"}
        if v not in allowed:
            raise ValueError(f"status must be one of: {', '.join(sorted(allowed))}")
        return v

    @field_validator("domain_name")
    @classmethod
    def _domain_name(cls, v: str | None) -> str | None:
        # Feeds radvd's DNSSL (GHSA-6235-5gh6-4hr2), the DHCPv6 domain search
        # and DHCPv4 option 15; a delegated subnet writer must not be able to
        # smuggle config syntax.
        if v is None or not v.strip():
            return v
        return validate_fqdn(v, field="domain_name")

    @field_validator("dns_additional_zone_ids")
    @classmethod
    def _validate_dns_additional_zone_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_zone_uuid_list(v, field="dns_additional_zone_ids")

    @field_validator("dns_group_ids")
    @classmethod
    def _validate_dns_group_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_group_uuid_list(v)


class SubnetUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    block_id: uuid.UUID | None = None
    vlan_id: int | None = None
    vxlan_id: int | None = None
    vlan_ref_id: uuid.UUID | None = None
    gateway: str | None = None
    status: str | None = None
    dns_servers: Annotated[list[str] | None, AfterValidator(_no_zone_index)] = None
    domain_name: str | None = None
    tags: dict[str, Any] | None = None
    custom_fields: dict[str, Any] | None = None
    # When True: remove network/broadcast/gateway auto records.
    # When False: create them if not already present.
    manage_auto_addresses: bool | None = None
    dns_group_ids: list[str] | None = None
    dns_zone_id: str | None = None
    dns_additional_zone_ids: list[str] | None = None
    dns_inherit_settings: bool | None = None
    dns_split_horizon: bool | None = None
    dhcp_server_group_id: uuid.UUID | None = None
    dhcp_inherit_settings: bool | None = None
    ddns_enabled: bool | None = None
    ddns_hostname_policy: str | None = None
    ddns_domain_override: DDNSDomainOverride = None
    ddns_ttl: int | None = Field(None, ge=0, le=DNS_TTL_MAX)  # #2073
    ddns_inherit_settings: bool | None = None
    auto_profile_on_dhcp_lease: bool | None = None
    auto_profile_preset: str | None = None
    auto_profile_refresh_days: int | None = None
    discovery_enabled: bool | None = None
    discovery_interval_minutes: int | None = None
    do_not_probe: bool | None = None
    do_not_probe_reason: str | None = None
    show_free_ranges: bool | None = None  # #2137 — explicit null restores default
    skip_reverse_zone: bool | None = None  # #2735
    ipv6_allocation_policy: str | None = None
    pci_scope: bool | None = None
    hipaa_scope: bool | None = None
    internet_facing: bool | None = None
    # Planned decommission date (issue #46). Explicit null clears it —
    # handled through the model_fields_set block in ``update_subnet``.
    decom_date: date | None = None
    subnet_role: str | None = None
    customer_id: uuid.UUID | None = None
    site_id: uuid.UUID | None = None
    # #1211 — a generated client cannot send an explicit null, so a nullable
    # field is cleared by naming it here (same effect as ``"gateway": null``).
    clear: list[Literal["gateway"]] = Field(default_factory=list, exclude=True)

    @model_validator(mode="after")
    def _apply_clear(self) -> "SubnetUpdate":
        apply_clear_list(self, self.clear)
        return self

    @field_validator("discovery_interval_minutes")
    @classmethod
    def validate_discovery_interval_update(cls, v: int | None) -> int | None:
        if v is not None and (v < 5 or v > 10080):
            raise ValueError("discovery_interval_minutes must be between 5 and 10080")
        return v

    @field_validator("subnet_role")
    @classmethod
    def validate_subnet_role_update(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        if v not in SUBNET_ROLES:
            raise ValueError(f"subnet_role must be one of: {', '.join(sorted(SUBNET_ROLES))}")
        return v

    @field_validator("ipv6_allocation_policy")
    @classmethod
    def validate_ipv6_alloc_update(cls, v: str | None) -> str | None:
        if v is None:
            return v
        allowed = {"sequential", "random", "eui64"}
        if v not in allowed:
            raise ValueError(f"ipv6_allocation_policy must be one of: {', '.join(sorted(allowed))}")
        return v

    @field_validator("status")
    @classmethod
    def validate_status(cls, v: str | None) -> str | None:
        if v is None:
            return v
        allowed = {"active", "deprecated", "reserved", "quarantine"}
        if v not in allowed:
            raise ValueError(f"status must be one of: {', '.join(sorted(allowed))}")
        return v

    @field_validator("ddns_hostname_policy")
    @classmethod
    def validate_ddns_policy_update(cls, v: str | None) -> str | None:
        if v is None:
            return v
        allowed = {"client_provided", "client_or_generated", "always_generate", "disabled"}
        if v not in allowed:
            raise ValueError(f"ddns_hostname_policy must be one of: {', '.join(sorted(allowed))}")
        return v

    @field_validator("auto_profile_preset")
    @classmethod
    def validate_auto_profile_preset_update(cls, v: str | None) -> str | None:
        if v is None:
            return v
        allowed = {
            "quick",
            "service_version",
            "os_fingerprint",
            "service_and_os",
            "default_scripts",
            "udp_top1000",
            "aggressive",
        }
        if v not in allowed:
            raise ValueError(f"auto_profile_preset must be one of: {', '.join(sorted(allowed))}")
        return v

    @field_validator("auto_profile_refresh_days")
    @classmethod
    def validate_auto_profile_refresh_update(cls, v: int | None) -> int | None:
        if v is None:
            return v
        if v < 1 or v > 365:
            raise ValueError("auto_profile_refresh_days must be between 1 and 365")
        return v

    @field_validator("domain_name")
    @classmethod
    def _domain_name(cls, v: str | None) -> str | None:
        # Feeds radvd's DNSSL (GHSA-6235-5gh6-4hr2), the DHCPv6 domain search
        # and DHCPv4 option 15; a delegated subnet writer must not be able to
        # smuggle config syntax.
        if v is None or not v.strip():
            return v
        return validate_fqdn(v, field="domain_name")

    @field_validator("dns_zone_id")
    @classmethod
    def _validate_dns_zone_id(cls, v: str | None) -> str | None:
        return check_zone_uuid(v, blank=None)

    @field_validator("dns_additional_zone_ids")
    @classmethod
    def _validate_dns_additional_zone_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_zone_uuid_list(v, field="dns_additional_zone_ids")

    @field_validator("dns_group_ids")
    @classmethod
    def _validate_dns_group_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_group_uuid_list(v)


class SubnetVLANRef(BaseModel):
    id: uuid.UUID
    router_id: uuid.UUID
    router_name: str | None = None
    vlan_id: int
    name: str

    model_config = {"from_attributes": True}


class SubnetResponse(BaseModel):
    id: uuid.UUID
    space_id: uuid.UUID
    # Nullable because the DB column is ``NULL``-able even though the ORM
    # model declares it non-null — historical schema drift. A subnet with
    # ``block_id IS NULL`` is an orphan from before blocks were mandatory;
    # surface it rather than 500 the whole list endpoint.
    block_id: uuid.UUID | None
    network: str
    name: str
    description: str
    # ``unicast`` (default) | ``multicast``. Auto-detected from
    # the CIDR on create — multicast subnets sit inside the IANA
    # ranges (issue #126 Phase 2). Operator-readable; not
    # operator-settable.
    kind: str = "unicast"
    # Auto-derived (issue #42): True when ``network`` sits inside
    # CGNAT space (RFC 6598, ``100.64.0.0/10``). Operator-readable,
    # NOT operator-settable — computed from the CIDR, no column. Drives
    # the "CGNAT" badge so operators don't mistake carrier-grade NAT /
    # Tailscale-overlay space for a normal on-prem LAN.
    is_cgnat: bool = False
    vlan_id: int | None
    vxlan_id: int | None
    vlan_ref_id: uuid.UUID | None = None
    vlan: SubnetVLANRef | None = None
    gateway: str | None
    status: str
    utilization_percent: float
    total_ips: int
    allocated_ips: int
    dns_servers: list[str] | None
    domain_name: str | None
    tags: dict[str, Any]
    custom_fields: dict[str, Any]
    dns_group_ids: list[str] | None
    dns_zone_id: str | None
    dns_additional_zone_ids: list[str] | None
    dns_inherit_settings: bool
    dns_split_horizon: bool = False
    dhcp_server_group_id: uuid.UUID | None = None
    dhcp_inherit_settings: bool = True
    ddns_enabled: bool = False
    ddns_hostname_policy: str = "client_or_generated"
    ddns_domain_override: str | None = None
    ddns_ttl: int | None = None
    ddns_inherit_settings: bool = True
    auto_profile_on_dhcp_lease: bool = False
    auto_profile_preset: str = "service_and_os"
    auto_profile_refresh_days: int = 30
    discovery_enabled: bool = False
    discovery_interval_minutes: int = 360
    last_discovery_at: datetime | None = None
    # The subnet's OWN flag (#722), not the effective verdict — an
    # ancestor can suppress a subnet whose own flag is False. The
    # resolved answer is a separate call
    # (``GET /ipam/subnets/{id}/probe-policy``) because resolving it
    # per-row would put a hierarchy walk inside every list page.
    do_not_probe: bool = False
    do_not_probe_reason: str = ""
    # #2735 — opted out of the auto-created reverse zone.
    skip_reverse_zone: bool = False
    # #2137 — the subnet's own choice; None = use the default rule.
    show_free_ranges: bool | None = None
    # #2137 — name of the integration mirroring this subnet (kubernetes,
    # tailscale, …), derived from the ownership FKs; None when operator-owned.
    integration_owner: str | None = None
    ipv6_allocation_policy: str = "random"
    pci_scope: bool = False
    hipaa_scope: bool = False
    internet_facing: bool = False
    decom_date: date | None = None
    subnet_role: str | None = None
    customer_id: uuid.UUID | None = None
    site_id: uuid.UUID | None = None
    applied_template_id: uuid.UUID | None = None
    created_at: datetime
    modified_at: datetime
    # #6157 — set only on the answer to a create / update / resize that needed
    # a reverse zone an agentless DNS server does not have: what could not be
    # done there and why. The subnet itself is saved.
    warnings: list[str] = Field(default_factory=list)

    model_config = {"from_attributes": True}

    @field_validator("network", "gateway", mode="before")
    @classmethod
    def coerce_inet(cls, v: Any) -> Any:
        return str(v) if v is not None else v

    @model_validator(mode="after")
    def _derive_is_cgnat(self) -> "SubnetResponse":
        # Computed from the (already-coerced) network CIDR regardless of
        # input shape, so the ``_attach_vlan`` dict path and the plain
        # ORM path both get a correct value. See issue #42.
        from app.services.ipam.classify import is_cgnat_cidr

        self.is_cgnat = is_cgnat_cidr(self.network)
        return self

    @model_validator(mode="before")
    @classmethod
    def _attach_vlan(cls, data: Any) -> Any:
        # When serializing a Subnet ORM instance, enrich with nested `vlan` from `vlan_ref`.
        if isinstance(data, Subnet):
            from app.services.integration_ownership import owning_integration

            vref = getattr(data, "vlan_ref", None)
            # Not a column: the handler sets it on the row it returns (#6157).
            warnings = getattr(data, "warnings", [])
            if vref is None:
                return {
                    **{c.name: getattr(data, c.name) for c in data.__table__.columns},
                    "integration_owner": owning_integration(data),
                    "warnings": warnings,
                }
            return {
                **{c.name: getattr(data, c.name) for c in data.__table__.columns},
                "integration_owner": owning_integration(data),
                "warnings": warnings,
                "vlan": {
                    "id": vref.id,
                    "router_id": vref.router_id,
                    "router_name": getattr(getattr(vref, "router", None), "name", None),
                    "vlan_id": vref.vlan_id,
                    "name": vref.name,
                },
            }
        return data


class ProbePolicyResponse(BaseModel):
    """Effective do-not-probe verdict for a subnet (#722).

    ``inherited`` distinguishes "this subnet is flagged" from "an
    ancestor flagged it", which is what tells the UI whether clearing
    the subnet's own checkbox would actually re-enable probing.
    """

    do_not_probe: bool
    reason: str = ""
    # ``"subnet:<id>"`` / ``"block:<id>"`` / ``"space:<id>"``; null when
    # nothing is suppressing.
    source: str | None = None
    scope: str | None = None
    inherited: bool = False


class EffectiveDnsResponse(BaseModel):
    dns_group_ids: list[str]
    dns_zone_id: str | None
    dns_additional_zone_ids: list[str]
    inherited_from_block_id: str | None


class WritableZoneResponse(BaseModel):
    id: uuid.UUID
    name: str
    group_id: uuid.UUID
    zone_type: str


class EffectiveDdnsResponse(BaseModel):
    """What a subnet's DDNS resolves to, and where it comes from (#2475).

    ``source`` is ``subnet`` (its own settings), ``block`` / ``space`` (the
    ancestor it inherits from, named by ``source_id`` / ``source_name``) or
    ``none``.
    """

    enabled: bool
    hostname_policy: str
    domain_override: str | None
    ttl: int | None
    source: str
    source_id: str | None = None
    source_name: str | None = None


async def _effective_ddns_response(db: AsyncSession, eff: EffectiveDDNS) -> EffectiveDdnsResponse:
    kind, _, ident = eff.source.partition(":")
    name: str | None = None
    if ident:
        row = await db.get(IPBlock if kind == "block" else IPSpace, uuid.UUID(ident))
        if row is not None:
            name = (row.name or str(getattr(row, "network", ""))) if kind == "block" else row.name
    return EffectiveDdnsResponse(
        enabled=eff.enabled,
        hostname_policy=eff.hostname_policy,
        domain_override=eff.domain_override,
        ttl=eff.ttl,
        source=kind,
        source_id=ident or None,
        source_name=name,
    )


class EffectiveDhcpResponse(BaseModel):
    """Effective DHCP server-group resolution for a space/block/subnet.

    Walks the hierarchy until it finds a level that explicitly sets a server
    group (or opts out of inheritance). ``inherited_from_block_id`` is set
    when the value came from an ancestor block; None when it came from the
    level itself or the space.
    """

    dhcp_server_group_id: str | None
    inherited_from_block_id: str | None
    inherited_from_space: bool = False


class AliasInput(BaseModel):
    name: str  # label within the zone (e.g. "www", "mail")
    record_type: str = "CNAME"  # CNAME → points to the IP's FQDN; A → points to the IP

    @field_validator("record_type")
    @classmethod
    def _rt(cls, v: str) -> str:
        v = v.upper()
        if v not in {"CNAME", "A"}:
            raise ValueError("alias record_type must be CNAME or A")
        return v

    @field_validator("name")
    @classmethod
    def _n(cls, v: str) -> str:
        v = v.strip().rstrip(".")
        if not v:
            raise ValueError("alias name is required")
        return v

    @model_validator(mode="after")
    def _owner_rule(self) -> "AliasInput":
        """Apply the DNS record API's owner-name rules to the alias (#2070).

        The same two checks ``POST /dns/.../records`` runs: the RFC 2181
        owner syntax, then BIND's check-names rule for the record type (an
        A/AAAA owner must be a host name, so ``under_score`` is refused as
        an A alias; a CNAME owner may keep an underscore).
        """
        owner = validate_record_owner(self.name, field=f"alias '{self.name}'")
        err = bind_check_names_error(self.record_type, owner, None, origin="")
        if err is not None:
            raise ValueError(f"alias '{self.name}': {err}")
        # Store the name the checks passed, as the record API does: an
        # internationalized alias becomes its ``xn--`` A-label and the name
        # is lower-cased. Keeping the raw form would write ``café`` into the
        # zone, which check-names refuses for an A record even though its
        # A-label passed.
        self.name = owner
        return self


def _validate_role(v: Any) -> Any:
    """Reject role values outside the curated ``IP_ROLES`` set.

    Empty string is normalised to None so the modal can submit a
    blank picker value (= "no specific role") without the operator
    having to send ``null`` explicitly.
    """
    if v is None or v == "":
        return None
    # A non-string (a JSON list/object/number) reaches this ``mode="before"``
    # validator raw. ``v not in IP_ROLES`` then hashes ``v`` against the role
    # set and an unhashable list raised TypeError — a 500, not the 422 the
    # contract declares. Hand any non-string to core validation, which rejects
    # it against the ``str | None`` field as a normal 422.
    if not isinstance(v, str):
        return v
    if v not in IP_ROLES:
        raise ValueError(f"role must be one of: {', '.join(sorted(IP_ROLES))}")
    return v


def _validate_duid(v: str | None) -> str | None:
    """Canonical colon-hex DUID, or ``None`` when blank (#3900)."""
    if v is None or not v.strip():
        return None
    return canonical_duid(v)


class IPAddressCreate(BaseModel):
    address: str
    status: str = "allocated"
    hostname: str
    mac_address: str | None = None
    # DHCPv6 DUID (#3900) — identifies a ``static_dhcp`` IPv6 address that has
    # no MAC. Canonicalised; IPv6 addresses only.
    duid: str | None = None
    description: str = ""
    owner_user_id: uuid.UUID | None = None
    custom_fields: dict[str, Any] = {}
    tags: dict[str, Any] = {}
    dns_zone_id: str | None = (
        None  # explicit zone override; null falls back to subnet's effective DNS; "" = no DNS record
    )
    # Issue #25 — split-horizon publishing. Additional zone UUIDs to
    # publish A/AAAA records into beyond the singular primary. Each
    # entry is a UUID stored as string (Pydantic accepts UUIDs as
    # strings here so the JSONB column round-trips cleanly). Empty
    # list = current behaviour (one record).
    extra_zone_ids: list[str] = []
    aliases: list[AliasInput] = []
    # Optional role tag. See ``IP_ROLES`` for the set; null means
    # "ordinary host" and skips the badge in the UI. Roles in
    # ``IP_ROLES_SHARED`` (anycast / vip / vrrp) bypass the
    # MAC-collision warning.
    role: str | None = None
    # #5022 — explicit built-in icon (``mdi:<name>``). Null / omitted = automatic.
    icon: str | None = None
    # Reservation TTL — only honoured when ``status='reserved'``.
    # When set, the ``sweep_expired_reservations`` Celery beat task
    # flips the row back to ``available`` after the timestamp passes.
    reserved_until: datetime | None = None
    # Planned decommission date (issue #46). Null = no scheduled decom.
    decom_date: date | None = None
    # When False (default), the server returns 409 if the pending assignment
    # collides with another IP's FQDN or MAC. Clients re-submit with True
    # after the user confirms the warning.
    force: bool = False

    _duid = field_validator("duid")(_validate_duid)

    @field_validator("hostname")
    @classmethod
    def hostname_valid(cls, v: str) -> str:
        # Required + must be a valid RFC 1123 host name. ``validate_hostname``
        # normalizes to lowercase A-labels and raises on empty (issue #597),
        # so the old "required" check is subsumed.
        return validate_hostname(v, preserve_case=True)

    @field_validator("status")
    @classmethod
    def validate_status(cls, v: str) -> str:
        # Manual creation: only operator-settable statuses + ``dhcp``
        # for the static-reservation conversion path. Integration
        # statuses (proxmox-vm, kubernetes-node, …) are reserved for
        # the reconcilers — operators picking them on a brand-new
        # row would create a phantom "owned by no integration"
        # record.
        allowed = IP_STATUSES_CREATE_SETTABLE
        if v not in allowed:
            raise ValueError(
                f"status must be one of: {', '.join(sorted(allowed))}. "
                "Use 'reserved' for gateway/infrastructure IPs."
            )
        return v

    @field_validator("role", mode="before")
    @classmethod
    def validate_role(cls, v: Any) -> Any:
        return _validate_role(v)

    @field_validator("icon", mode="before")
    @classmethod
    def validate_icon(cls, v: Any) -> Any:
        return validate_icon(v)

    @field_validator("dns_zone_id")
    @classmethod
    def _validate_dns_zone_id(cls, v: str | None) -> str | None:
        return check_zone_uuid(v, blank="")

    @field_validator("extra_zone_ids")
    @classmethod
    def _validate_extra_zone_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_zone_uuid_list(v, field="extra_zone_ids")


class IPAddressUpdate(BaseModel):
    status: str | None = None
    hostname: str | None = None
    mac_address: str | None = None
    duid: str | None = None  # DHCPv6 DUID (#3900); explicit null clears it
    description: str | None = None
    owner_user_id: uuid.UUID | None = None
    custom_fields: dict[str, Any] | None = None
    tags: dict[str, Any] | None = None
    _duid = field_validator("duid")(_validate_duid)
    dns_zone_id: str | None = None  # explicit zone override for DNS record
    # See IPAddressCreate. Pass ``[]`` to explicitly clear; omit
    # the field to leave the existing list untouched.
    extra_zone_ids: list[str] | None = None
    role: str | None = None
    # #5022 — explicit icon; null (or "") clears it back to automatic. Never
    # stamps ``user_modified_at``.
    icon: str | None = None
    reserved_until: datetime | None = None
    # Planned decommission date (issue #46). Explicit null clears it —
    # the update path uses exclude_unset so null-clear works directly.
    decom_date: date | None = None
    # See IPAddressCreate.force.
    force: bool = False
    # #1211 — a generated client cannot send an explicit null, so a nullable
    # field is cleared by naming it here (same effect as ``"mac_address": null``).
    clear: list[Literal["mac_address"]] = Field(default_factory=list, exclude=True)

    @model_validator(mode="after")
    def _apply_clear(self) -> "IPAddressUpdate":
        apply_clear_list(self, self.clear)
        return self

    @field_validator("hostname")
    @classmethod
    def blank_hostname(cls, v: str | None) -> str | None:
        # Update-path hostname is optional. ``None`` (omitted) leaves it
        # untouched; an empty string clears it. A non-empty value is judged
        # in the handler, which knows whether it changed (#7171).
        if v is None or v.strip():
            return v
        return ""

    @field_validator("status")
    @classmethod
    def validate_status(cls, v: str | None) -> str | None:
        if v is None:
            return v
        # Update path accepts the full status set so an operator can
        # edit an integration-mirrored row (e.g. change the hostname
        # on a proxmox-vm row) without having to first move it off
        # the integration's status. Switching *to* an operator status
        # on an integration-owned row is allowed too — that, plus the
        # ``user_modified_at`` stamp the handler writes, is how
        # operators "claim" a row away from the reconciler.
        if v not in IP_STATUSES:
            raise ValueError(f"status must be one of: {', '.join(sorted(IP_STATUSES))}")
        return v

    @field_validator("role", mode="before")
    @classmethod
    def validate_role(cls, v: Any) -> Any:
        return _validate_role(v)

    @field_validator("icon", mode="before")
    @classmethod
    def validate_icon(cls, v: Any) -> Any:
        return validate_icon(v)

    @field_validator("dns_zone_id")
    @classmethod
    def _validate_dns_zone_id(cls, v: str | None) -> str | None:
        return check_zone_uuid(v, blank="")

    @field_validator("extra_zone_ids")
    @classmethod
    def _validate_extra_zone_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_zone_uuid_list(v, field="extra_zone_ids")


class IPAddressResponse(BaseModel):
    id: uuid.UUID
    subnet_id: uuid.UUID
    address: str
    status: str
    role: str | None = None
    reserved_until: datetime | None = None
    decom_date: date | None = None
    hostname: str | None
    fqdn: str | None
    mac_address: str | None
    duid: str | None = None
    description: str
    owner_user_id: uuid.UUID | None
    last_seen_at: datetime | None
    last_seen_method: str | None
    # #6155 — set on list / get / search when whether the device is there
    # cannot be told: its lease shows no renewals and nothing else saw it.
    seen_unknown_reason: str | None = None
    custom_fields: dict[str, Any]
    tags: dict[str, Any]
    # Linkage (§3) — populated by Wave 3 DDNS/DHCP integration.
    forward_zone_id: uuid.UUID | None = None
    extra_zone_ids: list[str] = []
    reverse_zone_id: uuid.UUID | None = None
    dns_record_id: uuid.UUID | None = None
    dhcp_lease_id: str | None = None
    static_assignment_id: str | None = None
    # #1628 — set transiently by the create / update handlers when the row
    # is a ``static_dhcp`` reservation the server could NOT mirror into a
    # DHCPStaticAssignment (no scope, several candidate scopes, or a
    # conflicting reservation). Not a column; ``None`` when the reservation
    # is in step (or the row is not a reservation at all).
    dhcp_static_warning: str | None = None
    # #6120 — True when ``dhcp_static_warning`` is not a reservation the server
    # could not write, but says what this save changed on the reservation (or
    # through it on the address) beyond what was asked for, or that it removed
    # it (#7396).
    dhcp_static_changed: bool = False
    # True when this IPAM row was auto-created by the DHCP lease-pull task
    # mirroring a dynamic lease. Surfaced so the UI can suppress the per-IP
    # edit/delete actions — the row reflects server state, not user intent,
    # and any edit would be overwritten on the next pull cycle.
    auto_from_lease: bool = False
    # Number of user-added CNAME/A alias records on this IP (excludes the primary A).
    # Populated in list/get endpoints via a bulk lookup; defaults to 0 on other paths.
    alias_count: int = 0
    # Count of NAT mappings referencing this IP as either ``internal_ip``
    # or ``external_ip``. Populated by the address list endpoint via a
    # cheap LEFT-JOIN-like grouped lookup. Defaults to 0 on writes /
    # singular GET.
    nat_mapping_count: int = 0
    # IEEE OUI vendor for this MAC, when the feature is enabled and we have
    # the prefix in our local DB. None on writes / unknown MACs / OUI off.
    vendor: str | None = None
    # ``True`` when ``vendor`` matches the curated VoIP-phone vendor list
    # (issue #112 phase 3). Drives the Phone icon next to the MAC in the
    # IP detail modal + IPAM table + DHCP lease row. Always ``False`` when
    # vendor is null.
    is_voip_phone: bool = False
    # Device profile (Phase 1 — active layer). ``last_profiled_at`` is
    # the finished_at timestamp of the most recent successful nmap
    # profile scan; ``last_profile_scan_id`` deep-links to that scan
    # row for the IP detail modal's "Device profile" section.
    last_profiled_at: datetime | None = None
    last_profile_scan_id: uuid.UUID | None = None
    # Device profile (Phase 2 — passive layer). Denormalised from the
    # ``dhcp_fingerprint`` row matching this IP's MAC; populated by
    # the fingerbank lookup task. Null when no fingerprint exists yet
    # or the operator's ``user_modified_at`` lock is set.
    device_type: str | None = None
    device_class: str | None = None
    device_manufacturer: str | None = None
    # #5022 — ``icon`` is the explicit choice; ``effective_icon`` is what to
    # draw (explicit, else the device-class default, else the IP-role default)
    # and ``icon_source`` says which one it was.
    icon: str | None = None
    effective_icon: str | None = None
    icon_source: str = "none"
    # What the row would draw with no explicit icon, so an edit form can say
    # "Automatic (currently: ...)" while an explicit icon is set or being cleared.
    automatic_icon: str | None = None
    automatic_icon_source: str = "none"
    created_at: datetime
    modified_at: datetime

    model_config = {"from_attributes": True}

    @model_validator(mode="after")
    def _resolve_icon(self) -> "IPAddressResponse":
        auto = resolve_ip_icon(
            icon=None,
            device_class=self.device_class,
            device_type=self.device_type,
            role=self.role,
        )
        self.automatic_icon, self.automatic_icon_source = auto.icon, auto.source
        resolved = resolve_ip_icon(
            icon=self.icon,
            device_class=self.device_class,
            device_type=self.device_type,
            role=self.role,
        )
        self.effective_icon, self.icon_source = resolved.icon, resolved.source
        return self

    @field_validator("address", "mac_address", mode="before")
    @classmethod
    def coerce_inet(cls, v: Any) -> Any:
        return str(v) if v is not None else v

    @model_validator(mode="after")
    def _fqdn_only_with_hostname(self) -> "IPAddressResponse":
        # #3297 — a cleared hostname keeps ``fqdn`` stored (the orphan restore
        # needs it), so a live row without a name must not report one.
        self.fqdn = current_fqdn(self.hostname, self.fqdn)
        return self


class IPAddressSearchItem(IPAddressResponse):
    """Cross-subnet address search row (issues #517 #3 / #520).

    Mirrors :class:`IPAddressResponse` and joins the parent subnet + space
    so a global search result can render the network context and group
    hits without a second round-trip. ``subnet_cidr`` / ``subnet_name`` /
    ``space_name`` are populated from the JOIN; ``space_id`` is the parent
    space UUID.
    """

    subnet_cidr: str
    subnet_name: str | None = None
    space_id: uuid.UUID
    space_name: str | None = None


class AddressSearchResponse(BaseModel):
    """Paginated envelope for ``GET /ipam/addresses/search``.

    Distinct from the per-subnet list endpoint (which stays a bare
    ``list[IPAddressResponse]`` for backward compat) because the
    cross-subnet surface needs the total + window echoed back for
    client-side pagination.
    """

    items: list[IPAddressSearchItem]
    total: int
    limit: int
    offset: int


class AddressSearchIdsResponse(BaseModel):
    """Id-only envelope for ``GET /ipam/addresses/search/ids`` — feeds the
    frontend "select all matches → bulk-edit / bulk-delete" flow. ``ids`` is
    capped (see ``_SEARCH_IDS_CAP``); ``capped`` is ``True`` when ``total``
    exceeds the cap so the UI can warn that not every match was selected."""

    ids: list[str]
    total: int
    capped: bool
    # The ids among ``ids`` that have a DHCP reservation, so Bulk edit can say
    # how many a change of status deletes (#7396).
    reservation_ids: list[str] = []


class NextIPRequest(BaseModel):
    strategy: str = "sequential"
    status: str = "allocated"
    hostname: str
    mac_address: str | None = None
    duid: str | None = None  # DHCPv6 DUID (#3900), see IPAddressCreate
    description: str = ""
    custom_fields: dict[str, Any] = {}
    tags: dict[str, Any] = {}
    dns_zone_id: str | None = (
        None  # explicit zone override; null falls back to subnet's effective DNS; "" = no DNS record
    )
    # Issue #25 — split-horizon publishing. Additional zone UUIDs to publish
    # A/AAAA records into beyond the singular primary. Mirrors
    # ``IPAddressCreate.extra_zone_ids`` so next-IP allocation reaches parity
    # with manual create (#523). Empty list = one record.
    extra_zone_ids: list[str] = []
    aliases: list[AliasInput] = []
    role: str | None = None
    # #5022 — see ``IPAddressCreate.icon``.
    icon: str | None = None
    reserved_until: datetime | None = None
    # Planned decommission date (issue #46). Null = no scheduled decom.
    # Mirrors ``IPAddressCreate.decom_date`` (#523).
    decom_date: date | None = None
    # See IPAddressCreate.force.
    force: bool = False

    _duid = field_validator("duid")(_validate_duid)

    @field_validator("hostname")
    @classmethod
    def hostname_valid(cls, v: str) -> str:
        # Required + must be a valid RFC 1123 host name. ``validate_hostname``
        # normalizes to lowercase A-labels and raises on empty (issue #597),
        # so the old "required" check is subsumed.
        return validate_hostname(v, preserve_case=True)

    @field_validator("strategy")
    @classmethod
    def validate_strategy(cls, v: str) -> str:
        if v not in {"sequential", "random", "eui64"}:
            raise ValueError("strategy must be 'sequential', 'random', or 'eui64'")
        return v

    @field_validator("status")
    @classmethod
    def validate_status(cls, v: str) -> str:
        # next-IP allocation: same shape as manual create — operator
        # statuses + dhcp. No integration statuses; those rows come
        # from reconcilers, not the next-IP picker.
        allowed = IP_STATUSES_CREATE_SETTABLE
        if v not in allowed:
            raise ValueError(f"status must be one of: {', '.join(sorted(allowed))}")
        return v

    @field_validator("role", mode="before")
    @classmethod
    def validate_role(cls, v: Any) -> Any:
        return _validate_role(v)

    @field_validator("icon", mode="before")
    @classmethod
    def validate_icon(cls, v: Any) -> Any:
        return validate_icon(v)

    @field_validator("dns_zone_id")
    @classmethod
    def _validate_dns_zone_id(cls, v: str | None) -> str | None:
        return check_zone_uuid(v, blank="")

    @field_validator("extra_zone_ids")
    @classmethod
    def _validate_extra_zone_ids(cls, v: list[str] | None) -> list[str] | None:
        return check_zone_uuid_list(v, field="extra_zone_ids")


# ── IP Spaces ──────────────────────────────────────────────────────────────────


@router.get("/spaces", response_model=list[IPSpaceResponse])
async def list_spaces(
    current_user: CurrentUser,
    db: DB,
    customer_id: uuid.UUID | None = None,
    tag: list[str] = Query(default_factory=list),
) -> list[IPSpace]:
    query = select(IPSpace).order_by(IPSpace.name)
    if customer_id is not None:
        query = query.where(IPSpace.customer_id == customer_id)
    query = apply_tag_filter(query, IPSpace.tags, tag)
    # Subnet-scoped token (#523): only surface the space(s) that parent the
    # subnet(s) the token is bound to, matching the by-id scope gate.
    scoped_subnets = _token_subnet_scope_uuids(current_user)
    if scoped_subnets is not None:
        query = query.where(
            IPSpace.id.in_(select(Subnet.space_id).where(Subnet.id.in_(scoped_subnets)))
        )
    result = await db.execute(query)
    rows = list(result.scalars().all())
    # A caller admitted only by grants scoped to individual spaces (#3039) sees
    # those spaces and no others.
    if not type_level_allows(current_user, "read", "ip_space"):
        rows = [r for r in rows if user_has_permission(current_user, "read", "ip_space", r.id)]
    return rows


@router.post("/spaces", response_model=IPSpaceResponse, status_code=status.HTTP_201_CREATED)
async def create_space(body: IPSpaceCreate, current_user: CurrentUser, db: DB) -> IPSpace:
    _require_type_write(current_user, "ip_space")
    _refuse_tenant_shared_refs(db, body)
    # A space's zone binding is inherited by every subnet under it, so a
    # zone it names must be one the token holds a grant on.
    await _enforce_zone_token_scope(
        db, current_user, None, [body.dns_zone_id, *(body.dns_additional_zone_ids or [])]
    )
    await assert_zones_exist(db, [body.dns_zone_id, *(body.dns_additional_zone_ids or [])])
    await _assert_dns_groups_exist(db, body.dns_group_ids)
    # Pre-check the unique-name constraint so we can return a clean 409
    # instead of letting the DB raise an IntegrityError (→ 500).
    if body.tenant_id is not None and await db.get(Tenant, body.tenant_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tenant not found")
    # Names are unique per tenant (#4263); a tenant user's own spaces are all a
    # tenant session can see, and an untenanted name is only compared to other
    # untenanted ones.
    scope = session_scope(db)
    clash_tenant = body.tenant_id
    if clash_tenant is None and scope is not None and len(scope) == 1:
        clash_tenant = next(iter(scope))
    existing = await db.execute(
        select(IPSpace).where(
            IPSpace.name == body.name, IPSpace.tenant_id.is_not_distinct_from(clash_tenant)
        )
    )
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"An IP space named {body.name!r} already exists",
        )
    space = IPSpace(**body.model_dump())
    db.add(space)
    # The pre-check above (an ORM SELECT) can't see a soft-deleted space and a
    # concurrent create can race it, so translate the name unique-violation
    # into a clean 409 (#491). Any other integrity failure is unexpected — roll
    # back and let it surface as a 500 rather than masking it.
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        if not any(n in str(exc.orig) for n in ("ix_ip_space_name", "ix_ip_space_tenant_name")):
            raise
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"An IP space named {body.name!r} already exists",
        ) from exc
    db.add(
        _audit(
            current_user,
            "create",
            "ip_space",
            str(space.id),
            body.name,
            new_value=body.model_dump(),
        )
    )
    await db.commit()
    await db.refresh(space)
    logger.info("ip_space_created", space_id=str(space.id), name=space.name)
    return space


@router.get("/spaces/{space_id}", response_model=IPSpaceResponse)
async def get_space(space_id: uuid.UUID, current_user: CurrentUser, db: DB) -> IPSpace:
    # Per-row token-scope gate (#484 / #400 L4). No-op for sessions / unscoped
    # tokens; a resource-scoped token is constrained to its bound resource. This
    # is defense-in-depth today (``ip_space`` isn't in TOKEN_GRANT_RESOURCE_TYPES
    # yet, so no token binds to a space) that stays in lockstep with the
    # vocabulary — the moment ``ip_space`` becomes grantable, a space-scoped
    # token is already prevented from reading any other space.
    _enforce_token_scope(current_user, "ip_space", space_id, "read")
    space = await db.get(IPSpace, space_id)
    if space is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP space not found")
    return space


@router.put("/spaces/{space_id}", response_model=IPSpaceResponse)
async def update_space(
    space_id: uuid.UUID, body: IPSpaceUpdate, current_user: CurrentUser, db: DB
) -> IPSpace:
    _require_type_write(current_user, "ip_space", resource_id=space_id)
    space = await db.get(IPSpace, space_id)
    if space is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP space not found")
    _refuse_tenant_shared_refs(db, body, space)
    _assert_scoped_item_bindings(
        current_user,
        "ip_space",
        _sent_fields(body),
        space,
        _SPACE_BINDING_FIELDS,
        _SPACE_NULL_IS_NOOP,
    )
    await _enforce_zone_token_scope(
        db,
        current_user,
        None,
        [body.dns_zone_id, *(body.dns_additional_zone_ids or [])],
        already=[space.dns_zone_id, *(space.dns_additional_zone_ids or [])],
    )
    await assert_zones_exist(
        db,
        [body.dns_zone_id, *(body.dns_additional_zone_ids or [])],
        already=[space.dns_zone_id, *(space.dns_additional_zone_ids or [])],
    )
    await _assert_dns_groups_exist(db, body.dns_group_ids, already=space.dns_group_ids)

    before = await lock_stored_values(db, space)
    # Rename uniqueness pre-check (#491): the partial unique index on name
    # would otherwise raise a raw IntegrityError → 500 on a colliding rename.
    if body.name is not None and body.name != space.name:
        clash = await db.execute(
            select(IPSpace.id).where(
                IPSpace.name == body.name,
                IPSpace.id != space_id,
                IPSpace.tenant_id.is_not_distinct_from(space.tenant_id),
            )
        )
        if clash.scalar_one_or_none():
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"An IP space named {body.name!r} already exists",
            )
    # Nullable columns the operator must be able to clear; excluded from the
    # exclude_none dump and applied explicitly below so a null clears them
    # rather than being silently dropped (#502).
    _space_nullable_clearable = (
        "dns_zone_id",
        "vrf_id",
        "asn_id",
        "customer_id",
        "ddns_domain_override",
        "ddns_ttl",
    )
    changes = body.model_dump(
        exclude_none=True, exclude={"dhcp_server_group_id", *_space_nullable_clearable}
    )
    # ``color`` is nullable and NULL is a meaningful intent ("clear the
    # color"). Re-inject when explicitly set to None in the payload.
    if "color" in body.model_fields_set and body.color is None:
        changes["color"] = None
    for field, value in changes.items():
        setattr(space, field, value)
    for field in _space_nullable_clearable:
        if field in body.model_fields_set:
            setattr(space, field, getattr(body, field))
    # Handle DHCP fields explicitly so explicit null (clear) is preserved.
    if "dhcp_server_group_id" in body.model_fields_set:
        space.dhcp_server_group_id = body.dhcp_server_group_id
    # VRF / routing annotations are nullable and explicit null is a
    # meaningful intent ("clear this field"). model_dump(exclude_none)
    # would have dropped them; re-apply explicitly.
    for vrf_field in ("vrf_name", "route_distinguisher", "route_targets"):
        if vrf_field in body.model_fields_set:
            setattr(space, vrf_field, getattr(body, vrf_field))

    db.add(await _audit_row_update(db, current_user, "ip_space", space, space.name, before))
    # #6340 — read back before the commit: it frees the row for a delete.
    await db.flush()
    await db.refresh(space)
    await db.commit()
    return space


@router.get("/spaces/{space_id}/effective-dns", response_model=EffectiveDnsResponse)
async def get_effective_space_dns(
    space_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> EffectiveDnsResponse:
    """Return DNS settings set directly on the space (used as the top-level default)."""
    space = await db.get(IPSpace, space_id)
    if space is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP space not found")
    return EffectiveDnsResponse(
        dns_group_ids=space.dns_group_ids or [],
        dns_zone_id=space.dns_zone_id,
        dns_additional_zone_ids=space.dns_additional_zone_ids or [],
        inherited_from_block_id=None,
    )


@router.get(
    "/spaces/{space_id}/effective-dhcp",
    response_model=EffectiveDhcpResponse,
    dependencies=[Depends(require_module("core.dhcp"))],
)
async def get_effective_space_dhcp(
    space_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> EffectiveDhcpResponse:
    """Return the DHCP server group set directly on the space."""
    space = await db.get(IPSpace, space_id)
    if space is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP space not found")
    return EffectiveDhcpResponse(
        dhcp_server_group_id=(
            str(space.dhcp_server_group_id) if space.dhcp_server_group_id else None
        ),
        inherited_from_block_id=None,
        inherited_from_space=False,
    )


@router.delete("/spaces/{space_id}", status_code=status.HTTP_204_NO_CONTENT, response_model=None)
async def delete_space(
    space_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    request: Request,
    permanent: bool = False,
) -> Any:
    """Delete an IP space.

    Default behavior is soft-delete: the space, every block under it, every
    subnet under those blocks, and the DHCP scopes anchored to those subnets
    all get stamped with the same ``deletion_batch_id`` so a single restore
    brings the whole subtree back. The rows still exist in the DB but are
    hidden from every default SELECT by the global query filter.

    ``?permanent=true`` runs the legacy hard-delete path (super-admin only).

    Two-person approval (#62): when the ``governance.approvals`` module is on
    and a ``delete:ip_space`` policy matches, this returns ``202 Accepted``
    with a pending change-request instead of executing. Module-off / no
    policy → executes inline via ``operation.apply`` exactly as before.
    """
    _require_type_write(current_user, "ip_space", "delete")
    op = get_operation("delete_space")
    assert op is not None  # registered at import
    args = DeleteSpaceArgs(space_id=space_id, permanent=permanent)
    pending = await gate_or_execute(db, current_user, request, operation=op, args=args)
    if pending is not None:
        return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content=pending.as_dict())
    await op.apply(db, current_user, args)
    return None


# ── IP Blocks ──────────────────────────────────────────────────────────────────


_BLOCK_VRF_DIVERGENCE_MSG = (
    "Block VRF differs from parent space VRF — intentional in "
    "hub-and-spoke designs but worth verifying"
)


async def _block_vrf_warning(
    db: AsyncSession,
    block: IPBlock,
    _space_vrf_cache: dict[uuid.UUID, uuid.UUID | None] | None = None,
) -> str | None:
    """Compute the per-block VRF mismatch warning (issue #86 phase 2).

    Returns the warning string when both ``block.vrf_id`` and the
    parent space's ``vrf_id`` are set and they disagree; otherwise
    ``None``. Caller can pass ``_space_vrf_cache`` (a dict of
    ``space_id → vrf_id``) so list endpoints don't re-issue the
    same SELECT for every block under the same space.
    """
    if block.vrf_id is None:
        return None
    space_vrf: uuid.UUID | None
    if _space_vrf_cache is not None and block.space_id in _space_vrf_cache:
        space_vrf = _space_vrf_cache[block.space_id]
    else:
        space = await db.get(IPSpace, block.space_id)
        space_vrf = space.vrf_id if space is not None else None
        if _space_vrf_cache is not None:
            _space_vrf_cache[block.space_id] = space_vrf
    if space_vrf is None:
        return None
    if block.vrf_id != space_vrf:
        return _BLOCK_VRF_DIVERGENCE_MSG
    return None


def _block_to_response(block: IPBlock, vrf_warning: str | None) -> dict[str, Any]:
    """Serialise an IPBlock + computed vrf_warning into the response shape.

    We hand-roll the dict instead of letting pydantic ``from_attributes``
    walk the ORM row so we can splice ``vrf_warning`` (which has no
    ORM-side counterpart) into the same payload.
    """
    return {
        "id": block.id,
        "space_id": block.space_id,
        "parent_block_id": block.parent_block_id,
        "network": str(block.network),
        "name": block.name,
        "description": block.description,
        "utilization_percent": block.utilization_percent,
        "allocated_ips": block.allocated_ips,
        "total_ips": block.total_ips,
        "tags": dict(block.tags or {}),
        "custom_fields": dict(block.custom_fields or {}),
        "dns_group_ids": block.dns_group_ids,
        "dns_zone_id": block.dns_zone_id,
        "dns_additional_zone_ids": block.dns_additional_zone_ids,
        "dns_inherit_settings": block.dns_inherit_settings,
        # Was omitted (#496): IPBlockResponse defaulted it to False on every
        # read, so enabling split-horizon on a block appeared to save then
        # showed off on re-open, and re-saving the form wrote False back.
        "dns_split_horizon": block.dns_split_horizon,
        # Same defect, next field pair: the column persisted fine but the
        # response fell back to the model defaults (False/""), so a block the
        # operator excluded from probing read as probe-eligible everywhere —
        # and a UI round-trip wrote the False back.
        "do_not_probe": block.do_not_probe,
        "do_not_probe_reason": block.do_not_probe_reason,
        "dhcp_server_group_id": block.dhcp_server_group_id,
        "dhcp_inherit_settings": block.dhcp_inherit_settings,
        "ddns_enabled": block.ddns_enabled,
        "ddns_hostname_policy": block.ddns_hostname_policy,
        "ddns_domain_override": block.ddns_domain_override,
        "ddns_ttl": block.ddns_ttl,
        "ddns_inherit_settings": block.ddns_inherit_settings,
        "vrf_id": block.vrf_id,
        "vrf_warning": vrf_warning,
        "asn_id": block.asn_id,
        "customer_id": block.customer_id,
        "site_id": block.site_id,
        "applied_template_id": block.applied_template_id,
        "created_at": block.created_at,
        "modified_at": block.modified_at,
    }


@router.get("/blocks", response_model=list[IPBlockResponse])
async def list_blocks(
    current_user: CurrentUser,
    db: DB,
    space_id: uuid.UUID | None = None,
    customer_id: uuid.UUID | None = None,
    site_id: uuid.UUID | None = None,
    tag: list[str] = Query(default_factory=list),
) -> list[dict[str, Any]]:
    query = select(IPBlock).order_by(IPBlock.network)
    if space_id:
        query = query.where(IPBlock.space_id == space_id)
    if customer_id is not None:
        query = query.where(IPBlock.customer_id == customer_id)
    if site_id is not None:
        query = query.where(IPBlock.site_id == site_id)
    query = apply_tag_filter(query, IPBlock.tags, tag)
    # Subnet-scoped token (#523): only surface the block(s) that parent the
    # subnet(s) the token is bound to, matching the by-id scope gate.
    scoped_subnets = _token_subnet_scope_uuids(current_user)
    if scoped_subnets is not None:
        query = query.where(
            IPBlock.id.in_(
                select(Subnet.block_id)
                .where(Subnet.id.in_(scoped_subnets))
                .where(Subnet.block_id.isnot(None))
            )
        )
    result = await db.execute(query)
    blocks = list(result.scalars().all())
    # A caller admitted only by grants scoped to individual blocks (#3039) sees
    # those blocks and no others.
    if not type_level_allows(current_user, "read", "ip_block"):
        blocks = [b for b in blocks if user_has_permission(current_user, "read", "ip_block", b.id)]
    space_vrf_cache: dict[uuid.UUID, uuid.UUID | None] = {}
    out: list[dict[str, Any]] = []
    for block in blocks:
        warn = await _block_vrf_warning(db, block, space_vrf_cache)
        out.append(_block_to_response(block, warn))
    return out


@router.post("/blocks", response_model=IPBlockResponse, status_code=status.HTTP_201_CREATED)
async def create_block(body: IPBlockCreate, current_user: CurrentUser, db: DB) -> dict[str, Any]:
    _require_type_write(current_user, "ip_block")
    _refuse_tenant_template(db, body.template_id)
    _refuse_tenant_shared_refs(db, body)
    # Verify space exists
    if await db.get(IPSpace, body.space_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP space not found")

    # IPAM template pre-fill (issue #26). Mutates ``body`` in place
    # before any other validation runs, so the rest of this handler
    # treats the merged values as if the operator had typed them.
    template_id = body.template_id
    if template_id is not None:
        from app.models.ipam import IPAMTemplate as _Tmpl  # noqa: PLC0415
        from app.services.ipam.templates import (  # noqa: PLC0415
            TemplateError,
            apply_template_on_create_block,
        )

        template = await db.get(_Tmpl, template_id)
        if template is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template not found")
        try:
            apply_template_on_create_block(template, body)
        except TemplateError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    # A block's zone binding is inherited by every subnet under it, so a zone
    # it names (including one a template filled in) must be one the token
    # holds a grant on.
    await _enforce_zone_token_scope(
        db, current_user, None, [body.dns_zone_id, *(body.dns_additional_zone_ids or [])]
    )
    await assert_zones_exist(db, [body.dns_zone_id, *(body.dns_additional_zone_ids or [])])
    await _assert_dns_groups_exist(db, body.dns_group_ids)

    # Verify parent block exists and belongs to the same space
    if body.parent_block_id:
        parent = await db.get(IPBlock, body.parent_block_id)
        if parent is not None:
            require_target_block_write(current_user, parent)
        if parent is None or parent.space_id != body.space_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Parent block not found in this space"
            )
        # Validate child fits within parent
        child_net = _parse_network(body.network)
        parent_net = _parse_network(str(parent.network))
        if not child_net.subnet_of(parent_net):  # type: ignore[arg-type]
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"{body.network} is not contained within parent block {parent.network}",
            )

    await validate_custom_field_values(db, "ip_block", body.custom_fields)
    # A Required custom field needs a value (#2478), after any template
    # pre-fill above, counting what the parent chain already carries.
    await enforce_required_custom_fields(
        db,
        "ip_block",
        body.custom_fields,
        inherited=await inherited_block_custom_fields(db, body.parent_block_id),
        creating=True,
    )

    # Reject duplicates / overlaps at the same tree level. Any
    # existing sibling that's a strict subset of the new block is
    # returned for reparenting — treat the new block as their parent
    # instead of rejecting the create.
    canonical = str(_parse_network(body.network))
    # #6273 — held to commit, so a concurrent create sees this row.
    await lock_ipam_spaces(db, [body.space_id])
    # #6448 — a block that takes others under it rewrites their rows: keep the
    # space's address writes out first. Read under the space lock, so nothing
    # arrives in the range afterwards. An empty range takes nothing.
    if await _block_would_reparent(db, body.space_id, canonical):
        await lock_ipam_restructure(db, space_ids=[body.space_id], hold=False)
    await require_live_target(db, body.space_id, body.parent_block_id)
    reparent_ids = await _assert_no_block_overlap(
        db, body.space_id, canonical, body.parent_block_id
    )

    block_payload = body.model_dump()
    block_payload.pop("template_id", None)
    block = IPBlock(**block_payload)
    if template_id is not None:
        from app.api.v1.ipam.templates_router import may_record_instance  # noqa: PLC0415

        assert template is not None  # fetched, or 404, above
        if await may_record_instance(db, current_user, template, block):
            block.applied_template_id = template_id
    db.add(block)
    await db.flush()

    # If the template carries a child_layout, carve sub-subnets into
    # the new block. A child that overlaps a live subnet anywhere in the
    # space is refused (#6623); one the template carved earlier at the
    # same CIDR is skipped.
    carved_children: list[dict[str, Any]] = []
    if template_id is not None:
        from app.services.ipam.templates import (  # noqa: PLC0415
            TemplateError as _TmplErr,
        )
        from app.services.ipam.templates import carve_children as _carve  # noqa: PLC0415

        if template is not None and template.child_layout is not None:
            try:
                carved = await _carve(db, template, block)
                carved_children = [
                    {"cidr": r.cidr, "name": r.name, "skipped": r.skipped} for r in carved
                ]
            except _TmplErr as exc:
                raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    reparented: list[str] = []
    for sid in reparent_ids:
        existing = await db.get(IPBlock, sid)
        if existing is None:
            continue  # raced / deleted — skip
        existing.parent_block_id = block.id
        reparented.append(str(existing.network))

    # Subnet reparenting: any subnet currently sitting directly
    # under the new block's parent (i.e. the new block's would-be
    # sibling) whose CIDR falls inside the new block's range gets
    # pulled under the new block. Matches operator intent — adding
    # a /13 inside a /12 that already holds /16 subnets should
    # adopt the /16s without a manual move per subnet. Top-level
    # blocks (parent_block_id IS NULL) have no subnet siblings
    # because every Subnet.block_id is non-nullable, so this is a
    # no-op in that case.
    reparented_subnets: list[str] = []
    if body.parent_block_id is not None:
        sibling_subnets = (
            await db.execute(
                text(
                    "SELECT id, network FROM subnet "
                    "WHERE space_id = CAST(:space_id AS uuid) "
                    "AND block_id = CAST(:parent_id AS uuid) "
                    "AND deleted_at IS NULL"
                ),
                {
                    "space_id": str(body.space_id),
                    "parent_id": str(body.parent_block_id),
                },
            )
        ).fetchall()
        new_block_net = _parse_network(canonical)
        for srow in sibling_subnets:
            sub_net = ipaddress.ip_network(str(srow[1]), strict=False)
            if sub_net.subnet_of(new_block_net):  # type: ignore[arg-type]
                sub = await db.get(Subnet, srow[0])
                if sub is None:
                    continue
                sub.block_id = block.id
                reparented_subnets.append(str(sub.network))
    # The new block rolls up the subnets it just adopted (and any it carved);
    # without this it reads 0 / 0 until the hourly recount (#2412).
    await db.flush()
    await _update_block_utilization(db, block.id)
    db.add(
        _audit(
            current_user,
            "create",
            "ip_block",
            str(block.id),
            f"{body.network} ({body.name})",
            new_value={
                **body.model_dump(mode="json"),
                # Surface any reparented children in the audit payload
                # so operators can see what moved when they check the
                # log later.
                "reparented_children": reparented if reparented else None,
                "reparented_subnets": reparented_subnets if reparented_subnets else None,
                "carved_children": carved_children if carved_children else None,
            },
        )
    )
    await db.commit()
    await db.refresh(block)
    logger.info(
        "ip_block_created",
        block_id=str(block.id),
        network=block.network,
        reparented_children=reparented or None,
        reparented_subnets=reparented_subnets or None,
    )
    warn = await _block_vrf_warning(db, block)
    return _block_to_response(block, warn)


@router.get("/blocks/{block_id}", response_model=IPBlockResponse)
async def get_block(block_id: uuid.UUID, current_user: CurrentUser, db: DB) -> dict[str, Any]:
    # Per-row token-scope gate (#484 / #400 L4). No-op for sessions / unscoped
    # tokens; a resource-scoped token is constrained to its bound resource.
    # Defense-in-depth today (``ip_block`` isn't in TOKEN_GRANT_RESOURCE_TYPES
    # yet) that stays in lockstep with the vocabulary — the moment ``ip_block``
    # becomes grantable, a block-scoped token can't read any other block.
    _enforce_token_scope(current_user, "ip_block", block_id, "read")
    block = await db.get(IPBlock, block_id)
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP block not found")
    warn = await _block_vrf_warning(db, block)
    return _block_to_response(block, warn)


@router.put("/blocks/{block_id}", response_model=IPBlockResponse)
async def update_block(
    block_id: uuid.UUID, body: IPBlockUpdate, current_user: CurrentUser, db: DB
) -> dict[str, Any]:
    _require_type_write(current_user, "ip_block", resource_id=block_id)
    block = await db.get(IPBlock, block_id)
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP block not found")
    _refuse_tenant_shared_refs(db, body, block)
    _assert_scoped_item_bindings(
        current_user,
        "ip_block",
        _sent_fields(body),
        block,
        _BLOCK_BINDING_FIELDS,
        _BLOCK_NULL_IS_NOOP,
    )
    await _enforce_zone_token_scope(
        db,
        current_user,
        None,
        [body.dns_zone_id, *(body.dns_additional_zone_ids or [])],
        already=[block.dns_zone_id, *(block.dns_additional_zone_ids or [])],
    )
    await assert_zones_exist(
        db,
        [body.dns_zone_id, *(body.dns_additional_zone_ids or [])],
        already=[block.dns_zone_id, *(block.dns_additional_zone_ids or [])],
    )
    await _assert_dns_groups_exist(db, body.dns_group_ids, already=block.dns_group_ids)

    # Required custom fields (#2478): checked only when the request sends
    # custom_fields, and only for a field it sends or the block already holds.
    if body.custom_fields is not None:
        await validate_custom_field_values(
            db, "ip_block", body.custom_fields, stored=block.custom_fields
        )
        await enforce_required_custom_fields(
            db,
            "ip_block",
            body.custom_fields,
            inherited=await inherited_block_custom_fields(
                db,
                (
                    body.parent_block_id
                    if "parent_block_id" in body.model_fields_set
                    else block.parent_block_id
                ),
            ),
            stored=block.custom_fields,
            creating=False,
        )

    # A recount takes the audit-chain lock before it writes the block
    # (``_lock_for_recount``), so this edit does too; the space's write lock a
    # move needs comes before both (``app.services.lock_order``).
    if "parent_block_id" in body.model_fields_set:
        await lock_ipam_spaces(db, [block.space_id])  # #6273
    await lock_audit_chain(db)
    before = await lock_stored_values(db, block)

    # Handle parent_block_id (reparent) separately so we can run validation and
    # rollups. `parent_block_id` appearing in `model_fields_set` means the caller
    # set it explicitly (including to null for "move to top level").
    old_parent_id = block.parent_block_id
    reparent_requested = "parent_block_id" in body.model_fields_set
    if reparent_requested:
        new_parent_id = body.parent_block_id
        if new_parent_id is not None:
            if new_parent_id == block.id:
                raise HTTPException(status_code=422, detail="A block cannot be its own parent")
            new_parent = await db.get(IPBlock, new_parent_id)
            if new_parent is not None and new_parent_id != block.parent_block_id:
                require_target_block_write(current_user, new_parent)
            if new_parent is None or new_parent.space_id != block.space_id:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Target parent block not found in this space",
                )
            # CIDR containment
            child_net = _parse_network(str(block.network))
            parent_net = _parse_network(str(new_parent.network))
            if not child_net.subnet_of(parent_net):  # type: ignore[arg-type]
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail=f"{block.network} is not contained within target parent {new_parent.network}",
                )
            # Cycle detection: walk new_parent's ancestry and ensure we don't find block.id
            cursor: IPBlock | None = new_parent
            while cursor is not None:
                if cursor.id == block.id:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail="Reparenting would create a cycle",
                    )
                if cursor.parent_block_id is None:
                    break
                cursor = await db.get(IPBlock, cursor.parent_block_id)
        # Reject overlap with future siblings under the new parent (or with
        # top-level blocks when moving to the root).
        await require_live_target(db, block.space_id, new_parent_id)
        await _assert_no_block_overlap(
            db,
            block.space_id,
            str(block.network),
            new_parent_id,
            exclude_id=block.id,
        )
        block.parent_block_id = new_parent_id

    # Nullable columns the operator must be able to clear; excluded from the
    # exclude_none dump and applied explicitly below so a null clears them
    # instead of being silently dropped (#502).
    _block_nullable_clearable = (
        "vrf_id",
        "asn_id",
        "customer_id",
        "site_id",
        "ddns_domain_override",
        "ddns_ttl",
    )
    changes = body.model_dump(
        exclude_none=True,
        exclude={
            "dns_group_ids",
            "dns_zone_id",
            "dns_additional_zone_ids",
            "dns_inherit_settings",
            "dhcp_server_group_id",
            "dhcp_inherit_settings",
            "parent_block_id",
            *_block_nullable_clearable,
        },
    )
    for field, value in changes.items():
        setattr(block, field, value)
    # Nullable columns (#502), then the DNS / DHCP fields, where boolean False
    # and an explicit null must be preserved.
    explicit = {
        *_block_nullable_clearable,
        "dns_group_ids",
        "dns_zone_id",
        "dns_additional_zone_ids",
        "dns_inherit_settings",
        "dhcp_server_group_id",
        "dhcp_inherit_settings",
    }
    for field in explicit & body.model_fields_set:
        setattr(block, field, getattr(body, field))

    db.add(
        await _audit_row_update(
            db, current_user, "ip_block", block, f"{block.network} ({block.name})", before
        )
    )
    await db.flush()

    # Update utilization rollups for old and new ancestor chains
    if reparent_requested and old_parent_id != block.parent_block_id:
        if old_parent_id:
            await _update_block_utilization(db, old_parent_id)
        if block.parent_block_id:
            await _update_block_utilization(db, block.parent_block_id)

    # #6340 — read back before the commit: it frees the row for a delete.
    await db.flush()
    await db.refresh(block)
    await db.commit()
    warn = await _block_vrf_warning(db, block)
    return _block_to_response(block, warn)


@router.delete("/blocks/{block_id}", status_code=status.HTTP_204_NO_CONTENT, response_model=None)
async def delete_block(
    block_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    request: Request,
    permanent: bool = False,
) -> Any:
    """Delete an IP block.

    Default soft-delete cascades to child blocks + every subnet (and their
    DHCP scopes) anchored under this block. ``?permanent=true`` is the
    legacy hard-delete path (superadmin only).

    Two-person approval (#62): when the ``governance.approvals`` module is on
    and a ``delete:ip_block`` policy matches, returns ``202`` with a pending
    change-request; otherwise executes inline via ``operation.apply``.
    """
    _require_type_write(current_user, "ip_block", "delete")
    op = get_operation("delete_block")
    assert op is not None  # registered at import
    args = DeleteBlockArgs(block_id=block_id, permanent=permanent)
    pending = await gate_or_execute(db, current_user, request, operation=op, args=args)
    if pending is not None:
        return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content=pending.as_dict())
    await op.apply(db, current_user, args)
    return None


@router.get("/blocks/{block_id}/available-subnets", response_model=list[str])
async def get_available_subnets(
    block_id: uuid.UUID,
    prefix_len: int = Query(
        ...,
        ge=1,
        le=128,
        description="Desired prefix length — /1-/32 for IPv4 blocks, /1-/128 for IPv6",
    ),
    limit: int = Query(20, ge=1, le=50),
    current_user: CurrentUser = ...,  # type: ignore[assignment]
    db: DB = ...,  # type: ignore[assignment]
) -> list[str]:
    """Return available /prefix_len subnets within this block, sorted sequentially.

    Accepts both IPv4 (/1-/32) and IPv6 (/1-/128) prefix lengths — the block's
    own family is inferred from its CIDR.
    """
    _refuse_container_scan_for_bound_token(current_user)
    block = await db.get(IPBlock, block_id)
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Block not found")

    block_net = ipaddress.ip_network(str(block.network), strict=False)
    max_prefix = 32 if isinstance(block_net, ipaddress.IPv4Network) else 128
    if prefix_len > max_prefix:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                f"prefix_len {prefix_len} exceeds max {max_prefix} for "
                f"{'IPv4' if max_prefix == 32 else 'IPv6'} block"
            ),
        )
    if prefix_len <= block_net.prefixlen:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"prefix_len {prefix_len} must be greater than block prefix length {block_net.prefixlen}",
        )

    result = await db.execute(
        text(
            "SELECT network FROM subnet "
            "WHERE space_id = CAST(:sid AS uuid) AND network && CAST(:net AS cidr) "
            "AND deleted_at IS NULL"  # raw SQL skips the ORM soft-delete filter (#490)
        ),
        {"sid": str(block.space_id), "net": str(block.network)},
    )
    existing = [ipaddress.ip_network(str(row[0]), strict=False) for row in result.fetchall()]
    # Also exclude direct child blocks so this preview agrees with what
    # POST /blocks/{id}/allocate-subnet actually carves (#372 review) — that
    # endpoint subtracts child blocks too, so without this the preview could
    # show a candidate the carve then skips.
    child_blocks = await db.execute(
        select(IPBlock.network).where(IPBlock.parent_block_id == block.id)
    )
    existing += [ipaddress.ip_network(str(n), strict=False) for (n,) in child_blocks.all()]
    # A CIDR held for a future project (#4492) is not offered either (#5824).
    from app.services.ipam.holds import active_hold_networks  # noqa: PLC0415

    existing += [
        ipaddress.ip_network(n, strict=False)
        for n in await active_hold_networks(db, block.space_id, str(block.network))
    ]

    # Walk the block's FREE ranges (maximal CIDRs, few) rather than every
    # candidate of this size, which for an IPv6 /48 at /64 is 65,536 and for a
    # /32 at /64 is 2^32. A candidate is free iff it sits inside one free
    # range, so each range of prefix <= prefix_len yields its subnets lazily
    # and the walk ends as soon as ``limit`` are found (#3849).
    available: list[str] = []
    for free_net in _free_networks(str(block.network), [str(n) for n in existing]):
        if free_net.prefixlen > prefix_len:
            continue
        for candidate in itertools.islice(
            free_net.subnets(new_prefix=prefix_len), limit - len(available)
        ):
            available.append(str(candidate))
        if len(available) >= limit:
            break

    return available


class FreeCidrRange(BaseModel):
    network: str
    first: str
    last: str
    size: int = Field(description=_COUNT_DESC)
    size_exact: str = Field(description=_EXACT_DESC)
    prefix_len: int
    more_after: int = Field(
        0,
        description=(
            "Only ever non-zero on the LAST range of a capped answer: how many further "
            "free ranges (higher addresses) were left out. Everything after this range "
            "up to the end of the block is the omitted part (#3848)."
        ),
    )


@router.get("/blocks/{block_id}/free-space", response_model=list[FreeCidrRange])
async def get_block_free_space(
    block_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    limit: int = Query(200, ge=1, le=10000, description="Most free ranges to return"),
) -> list[FreeCidrRange]:
    """Return free CIDR ranges inside this block.

    Free space is computed by subtracting all direct-child blocks, direct-child
    subnets and the space's active holds (#4492) from the block's CIDR. (Nested blocks' own children are accounted for
    inside those nested blocks, not here.)
    """
    _refuse_container_scan_for_bound_token(current_user)
    block = await db.get(IPBlock, block_id)
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Block not found")

    child_blocks = await db.execute(
        select(IPBlock.network).where(IPBlock.parent_block_id == block.id)
    )
    child_subnets = await db.execute(select(Subnet.network).where(Subnet.block_id == block.id))
    occupied = [str(n) for (n,) in child_blocks.all()] + [str(n) for (n,) in child_subnets.all()]
    # A held CIDR is not free: the band turns a free range into a pre-filled
    # Create Subnet, which create_subnet would refuse (#5696).
    from app.services.ipam.holds import active_hold_networks  # noqa: PLC0415

    occupied += await active_hold_networks(db, block.space_id, str(block.network))
    all_free = _free_networks(str(block.network), occupied)
    out = [
        FreeCidrRange(
            network=str(n),
            first=str(n.network_address),
            last=str(n.broadcast_address),
            size=_int64_count(n.num_addresses),
            size_exact=str(n.num_addresses),
            prefix_len=n.prefixlen,
        )
        for n in all_free[:limit]
    ]
    # A capped answer says so on its last range instead of reading as the
    # whole block (#3848).
    if out and len(all_free) > len(out):
        out[-1].more_after = len(all_free) - len(out)
    return out


class PlanRequestItem(BaseModel):
    """One sized request: e.g. {count: 4, prefix_len: 24} = four /24s."""

    count: int = Field(ge=1, le=1024)
    prefix_len: int = Field(ge=0, le=128)


class PlanAllocationRequest(BaseModel):
    items: list[PlanRequestItem] = Field(min_length=1, max_length=64)


class PlannedSubnet(BaseModel):
    prefix_len: int
    network: str
    first: str
    last: str
    size: int = Field(description=_COUNT_DESC)
    size_exact: str = Field(description=_EXACT_DESC)


class UnfulfilledItem(BaseModel):
    prefix_len: int
    requested: int
    allocated: int


class PlanAllocationResponse(BaseModel):
    block_network: str
    block_prefix_len: int
    allocations: list[PlannedSubnet]
    unfulfilled: list[UnfulfilledItem]
    remaining_free: list[FreeCidrRange]


@router.post("/blocks/{block_id}/plan-allocation", response_model=PlanAllocationResponse)
@read_only_post
async def plan_block_allocation(
    block_id: uuid.UUID,
    body: PlanAllocationRequest,
    current_user: CurrentUser,
    db: DB,
) -> PlanAllocationResponse:
    """Pack requested subnet sizes into the block's free space.

    Largest-first heuristic — sorts requests by ascending prefix_len (= largest
    network first) and places each first-fit by address, in the lowest-addressed
    free range that can hold it. Returns the planned allocations plus anything that couldn't fit. This is
    a preview only; nothing is written.
    """
    _refuse_container_scan_for_bound_token(current_user)
    block = await db.get(IPBlock, block_id)
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Block not found")

    block_net = ipaddress.ip_network(str(block.network), strict=False)
    family_max = 32 if block_net.version == 4 else 128

    for item in body.items:
        if item.prefix_len > family_max:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"prefix_len {item.prefix_len} exceeds max {family_max} for IPv{block_net.version}",
            )
        if item.prefix_len <= block_net.prefixlen:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    f"prefix_len {item.prefix_len} must be greater than "
                    f"block prefix length {block_net.prefixlen}"
                ),
            )

    child_blocks = await db.execute(
        select(IPBlock.network).where(IPBlock.parent_block_id == block.id)
    )
    child_subnets = await db.execute(select(Subnet.network).where(Subnet.block_id == block.id))
    occupied_strs = [str(n) for (n,) in child_blocks.all()] + [
        str(n) for (n,) in child_subnets.all()
    ]
    # A CIDR held for a future project (#4492) is not free (#5696).
    from app.services.ipam.holds import active_hold_networks  # noqa: PLC0415

    occupied_strs += await active_hold_networks(db, block.space_id, str(block.network))

    # Working free list as live ipaddress networks.
    working: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [block_net]
    for raw in occupied_strs:
        child = ipaddress.ip_network(raw, strict=False)
        next_working: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for net in working:
            if child == net:
                continue
            if child.subnet_of(net):  # type: ignore[arg-type]
                next_working.extend(net.address_exclude(child))  # type: ignore[arg-type]
            elif net.subnet_of(child):  # type: ignore[arg-type]
                continue
            else:
                next_working.append(net)
        working = next_working

    # Flatten request into a list of prefix_lens with stable submission order, then
    # sort by prefix_len ascending (largest network first).
    flat: list[tuple[int, int]] = []  # (submission_index, prefix_len)
    for idx, item in enumerate(body.items):
        for _ in range(item.count):
            flat.append((idx, item.prefix_len))
    flat.sort(key=lambda t: (t[1], t[0]))

    allocated: list[tuple[int, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
    fulfilled_counts: dict[int, int] = {}

    for submission_idx, prefix_len in flat:
        # First-fit by address order: pick the lowest-address free range that's
        # big enough, carve from its low end. This packs sequential same-size
        # requests contiguously inside one big free chunk rather than scattering
        # them across small islands (which best-fit would do).
        candidates = [n for n in working if n.prefixlen <= prefix_len]
        if not candidates:
            continue
        candidates.sort(key=lambda n: int(n.network_address))
        chosen = candidates[0]
        # `subnets()` on the IPv4Network|IPv6Network union widens to ``object``
        # under mypy because the generator's element type can't be narrowed
        # without a runtime check; the carved network is always the same
        # family as ``chosen``, so a cast is safe.
        carved = cast(
            ipaddress.IPv4Network | ipaddress.IPv6Network,
            next(chosen.subnets(new_prefix=prefix_len)),
        )
        allocated.append((submission_idx, carved))
        working.remove(chosen)
        if chosen != carved:
            working.extend(chosen.address_exclude(carved))  # type: ignore[arg-type]
        fulfilled_counts[submission_idx] = fulfilled_counts.get(submission_idx, 0) + 1

    # Re-order allocations by submission index then prefix_len for stable output.
    allocated.sort(key=lambda t: (t[0], t[1].prefixlen))
    planned = [
        PlannedSubnet(
            prefix_len=net.prefixlen,
            network=str(net),
            first=str(net.network_address),
            last=str(net.broadcast_address),
            size=_int64_count(net.num_addresses),
            size_exact=str(net.num_addresses),
        )
        for _, net in allocated
    ]

    unfulfilled = [
        UnfulfilledItem(
            prefix_len=item.prefix_len,
            requested=item.count,
            allocated=fulfilled_counts.get(idx, 0),
        )
        for idx, item in enumerate(body.items)
        if fulfilled_counts.get(idx, 0) < item.count
    ]

    working.sort(key=lambda n: int(n.network_address))
    remaining_free = [
        FreeCidrRange(
            network=str(n),
            first=str(n.network_address),
            last=str(n.broadcast_address),
            size=_int64_count(n.num_addresses),
            size_exact=str(n.num_addresses),
            prefix_len=n.prefixlen,
        )
        for n in working
    ]

    return PlanAllocationResponse(
        block_network=str(block.network),
        block_prefix_len=block_net.prefixlen,
        allocations=planned,
        unfulfilled=unfulfilled,
        remaining_free=remaining_free,
    )


class AggregationSuggestion(BaseModel):
    supernet: str
    prefix_len: int
    total_size: int = Field(description=_COUNT_DESC)
    total_size_exact: str = Field(description=_EXACT_DESC)
    subnet_ids: list[str]
    subnet_networks: list[str]
    # Stable identifier for the snooze map — hash of parent block + sorted
    # child CIDRs so the entry still matches if collapse_addresses returns
    # the children in a different order on a later pass. See
    # ``_aggregation_candidate_key``.
    candidate_key: str
    # ``None`` (default) when the operator hasn't acted on this candidate.
    # An ISO-8601 timestamp means snoozed-until-then; the literal
    # ``"permanent"`` means dismissed permanently. Server filters these
    # out by default; ``include_snoozed=true`` returns them so the popover
    # can surface "show snoozed" for un-snoozing.
    snoozed_until: str | None = None


def _aggregation_candidate_key(block_id: uuid.UUID, child_cidrs: list[str]) -> str:
    """Stable key for a candidate so the snooze entry matches across passes.

    Hashed over the parent block UUID + the sorted set of child CIDRs —
    independent of the order ``collapse_addresses`` happened to return.
    """
    payload = f"{block_id}|{','.join(sorted(child_cidrs))}"
    return hashlib.sha256(payload.encode()).hexdigest()[:32]


def _mergeable_groups(rows: Sequence[Any]) -> list[tuple[Any, list[tuple[Any, Any]]]]:
    """``(supernet, [(subnet id, network), ...])`` for every set of sibling
    subnets ``(id, network)`` of one block that packs into a supernet."""
    parsed = [(rid, ipaddress.ip_network(str(net), strict=False)) for rid, net in rows]
    try:
        collapsed = list(ipaddress.collapse_addresses([n for _, n in parsed]))  # type: ignore[type-var]
    except TypeError:
        # Mixed v4/v6 inside one block — collapse_addresses refuses; nothing
        # meaningful to suggest in that case.
        return []
    out = []
    for super_net in collapsed:
        members = [(rid, n) for rid, n in parsed if n.subnet_of(super_net)]  # type: ignore[arg-type]
        if len(members) < 2:
            continue
        if super_net.prefixlen >= max(n.prefixlen for _, n in members):
            continue
        out.append((super_net, members))
    return out


def _snooze_active(value: str, now: datetime) -> bool:
    """``True`` if a snooze entry should still hide the candidate."""
    if value == "permanent":
        return True
    try:
        until = datetime.fromisoformat(value)
    except ValueError:
        return False
    if until.tzinfo is None:
        until = until.replace(tzinfo=UTC)
    return until > now


@router.get(
    "/blocks/{block_id}/aggregation-suggestions",
    response_model=list[AggregationSuggestion],
)
async def get_aggregation_suggestions(
    block_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    include_snoozed: bool = False,
) -> list[AggregationSuggestion]:
    """Surface contiguous sibling subnets that could be merged into a supernet.

    Uses ``ipaddress.collapse_addresses`` to produce the minimal cover of the
    block's direct-child subnets — any output that subsumes more than one input
    is a clean merge opportunity (the inputs pack perfectly into the supernet
    with no gaps). Returns an empty list when nothing is aggregable.

    Snoozed / dismissed candidates (``platform_settings.aggregation_snooze``)
    are filtered out unless ``include_snoozed=true`` is passed — the popover
    uses that to render a "Show snoozed" toggle.
    """
    block = await db.get(IPBlock, block_id)
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Block not found")

    agg_q = select(Subnet.id, Subnet.network).where(Subnet.block_id == block.id)
    # A subnet-bound token is offered merges among its own subnets only.
    scoped_subnets = _token_subnet_scope_uuids(current_user)
    if scoped_subnets is not None:
        agg_q = agg_q.where(Subnet.id.in_(scoped_subnets))
    rows = (await db.execute(agg_q)).all()
    if len(rows) < 2:
        return []

    groups = _mergeable_groups(rows)

    settings = (await db.execute(select(PlatformSettings).limit(1))).scalar_one_or_none()
    snooze_map: dict[str, str] = dict(settings.aggregation_snooze) if settings else {}
    now = datetime.now(UTC)

    out: list[AggregationSuggestion] = []
    for super_net, members in groups:
        child_cidrs = [str(n) for _, n in members]
        key = _aggregation_candidate_key(block_id, child_cidrs)
        snooze_value = snooze_map.get(key)
        if snooze_value and _snooze_active(snooze_value, now) and not include_snoozed:
            continue
        out.append(
            AggregationSuggestion(
                supernet=str(super_net),
                prefix_len=super_net.prefixlen,
                total_size=_int64_count(super_net.num_addresses),
                total_size_exact=str(super_net.num_addresses),
                subnet_ids=[str(rid) for rid, _ in members],
                subnet_networks=child_cidrs,
                candidate_key=key,
                snoozed_until=(
                    snooze_value if snooze_value and _snooze_active(snooze_value, now) else None
                ),
            )
        )
    out.sort(key=lambda s: (-int(s.total_size_exact), s.supernet))
    return out


class AggregationSnoozeRequest(BaseModel):
    candidate_key: str = Field(..., min_length=8, max_length=128)
    days: int = Field(30, ge=1, le=3650)


class AggregationDismissRequest(BaseModel):
    candidate_key: str = Field(..., min_length=8, max_length=128)


class AggregationClearRequest(BaseModel):
    candidate_key: str = Field(..., min_length=8, max_length=128)


async def _load_or_create_settings(db: AsyncSession) -> PlatformSettings:
    settings = (await db.execute(select(PlatformSettings).limit(1))).scalar_one_or_none()
    if settings is None:
        settings = PlatformSettings(id=1)
        db.add(settings)
        await db.flush()
    return settings


def _aggregation_snooze_audit(
    user: Any, action: str, candidate_key: str, old: str | None, new: str | None
) -> AuditLog:
    """Audit row for a change to the shared ``aggregation_snooze`` map.

    The map lives on ``platform_settings`` and decides what every operator's
    aggregation badge shows, so each change is recorded against the
    candidate key it touched, with the entry's value before and after
    (``None`` = no entry, an ISO timestamp = snoozed until, ``"permanent"``
    = dismissed).
    """
    return _audit(
        user,
        action,
        "aggregation_snooze",
        candidate_key,
        f"aggregation candidate {candidate_key}",
        old_value={"snoozed_until": old},
        new_value={"snoozed_until": new},
    )


async def _refuse_foreign_candidate(
    db: AsyncSession, current_user: User, candidate_key: str
) -> None:
    """A tenant user changes the entry of a suggestion on their own tenant's
    blocks only (#6530). The session filter narrows the subnets read here, so
    another tenant's key and a made-up one both read as not found."""
    if session_scope(db) is None:
        return
    query = select(Subnet.block_id, Subnet.id, Subnet.network)
    scoped_subnets = _token_subnet_scope_uuids(current_user)
    if scoped_subnets is not None:
        query = query.where(Subnet.id.in_(scoped_subnets))
    blocks: dict[uuid.UUID, list[tuple[uuid.UUID, Any]]] = {}
    for block_id, subnet_id, network in (await db.execute(query)).all():
        blocks.setdefault(block_id, []).append((subnet_id, network))
    for block_id, rows in blocks.items():
        for _, members in _mergeable_groups(rows):
            if _aggregation_candidate_key(block_id, [str(n) for _, n in members]) == candidate_key:
                return
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND, detail="Aggregation suggestion not found"
    )


# The snooze map is platform-wide (``platform_settings.aggregation_snooze``):
# changing it changes the suggestions every operator sees, so these routes
# require type-level write on ``ip_block`` — the resource the suggestions are
# computed over (the router gate asks the same, #3058) — and audit every change.
# A tenant user is further held to the suggestions of their own blocks.
@router.post("/aggregation-snoozes/snooze", status_code=status.HTTP_204_NO_CONTENT)
async def snooze_aggregation_candidate(
    body: AggregationSnoozeRequest, current_user: CurrentUser, db: DB
) -> None:
    """Hide a candidate from the badge for ``days`` days (default 30)."""
    _require_type_write(current_user, "ip_block")
    await _refuse_foreign_candidate(db, current_user, body.candidate_key)
    settings = await _load_or_create_settings(db)
    until = datetime.now(UTC) + timedelta(days=body.days)
    snooze = dict(settings.aggregation_snooze)
    old = snooze.get(body.candidate_key)
    snooze[body.candidate_key] = until.isoformat()
    settings.aggregation_snooze = snooze
    db.add(
        _aggregation_snooze_audit(
            current_user, "snooze", body.candidate_key, old, until.isoformat()
        )
    )
    await db.commit()


@router.post("/aggregation-snoozes/dismiss", status_code=status.HTTP_204_NO_CONTENT)
async def dismiss_aggregation_candidate(
    body: AggregationDismissRequest, current_user: CurrentUser, db: DB
) -> None:
    """Hide a candidate permanently — operator-flagged "don't suggest again"."""
    _require_type_write(current_user, "ip_block")
    await _refuse_foreign_candidate(db, current_user, body.candidate_key)
    settings = await _load_or_create_settings(db)
    snooze = dict(settings.aggregation_snooze)
    old = snooze.get(body.candidate_key)
    snooze[body.candidate_key] = "permanent"
    settings.aggregation_snooze = snooze
    db.add(_aggregation_snooze_audit(current_user, "dismiss", body.candidate_key, old, "permanent"))
    await db.commit()


@router.post("/aggregation-snoozes/clear", status_code=status.HTTP_204_NO_CONTENT)
async def clear_aggregation_snooze(
    body: AggregationClearRequest, current_user: CurrentUser, db: DB
) -> None:
    """Remove a snooze / dismiss entry — operator changed their mind.

    Clearing a key that has no entry changes nothing and writes no audit row.
    """
    _require_type_write(current_user, "ip_block")
    await _refuse_foreign_candidate(db, current_user, body.candidate_key)
    settings = await _load_or_create_settings(db)
    snooze = dict(settings.aggregation_snooze)
    if body.candidate_key in snooze:
        old = snooze.pop(body.candidate_key)
        settings.aggregation_snooze = snooze
        db.add(
            _aggregation_snooze_audit(current_user, "clear_snooze", body.candidate_key, old, None)
        )
        await db.commit()


@router.get("/blocks/{block_id}/effective-dns", response_model=EffectiveDnsResponse)
async def get_effective_block_dns(
    block_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> EffectiveDnsResponse:
    """Resolve effective DNS settings by walking up block ancestors then the space."""
    block = await db.get(IPBlock, block_id)
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Block not found")

    current = block
    while current is not None:
        if not current.dns_inherit_settings:
            return EffectiveDnsResponse(
                dns_group_ids=current.dns_group_ids or [],
                dns_zone_id=current.dns_zone_id,
                dns_additional_zone_ids=current.dns_additional_zone_ids or [],
                inherited_from_block_id=str(current.id) if current.id != block_id else None,
            )
        if current.parent_block_id:
            current = await db.get(IPBlock, current.parent_block_id)
        else:
            # Reached the root block — fall through to the space-level settings
            space = await db.get(IPSpace, current.space_id)
            if space and (space.dns_group_ids or space.dns_zone_id):
                return EffectiveDnsResponse(
                    dns_group_ids=space.dns_group_ids or [],
                    dns_zone_id=space.dns_zone_id,
                    dns_additional_zone_ids=space.dns_additional_zone_ids or [],
                    inherited_from_block_id=None,
                )
            break

    return EffectiveDnsResponse(
        dns_group_ids=[], dns_zone_id=None, dns_additional_zone_ids=[], inherited_from_block_id=None
    )


@router.get("/blocks/{block_id}/effective-ddns", response_model=EffectiveDdnsResponse)
async def get_effective_block_ddns(
    block_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> EffectiveDdnsResponse:
    """DDNS a subnet created in this block would inherit (#2475)."""
    block = await db.get(IPBlock, block_id)
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Block not found")
    return await _effective_ddns_response(db, await resolve_effective_ddns_for_block(db, block))


@router.get(
    "/blocks/{block_id}/effective-dhcp",
    response_model=EffectiveDhcpResponse,
    dependencies=[Depends(require_module("core.dhcp"))],
)
async def get_effective_block_dhcp(
    block_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> EffectiveDhcpResponse:
    """Resolve effective DHCP server group by walking block ancestors then the space."""
    block = await db.get(IPBlock, block_id)
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Block not found")

    current = block
    while current is not None:
        if not current.dhcp_inherit_settings:
            return EffectiveDhcpResponse(
                dhcp_server_group_id=(
                    str(current.dhcp_server_group_id) if current.dhcp_server_group_id else None
                ),
                inherited_from_block_id=str(current.id) if current.id != block_id else None,
                inherited_from_space=False,
            )
        if current.parent_block_id:
            current = await db.get(IPBlock, current.parent_block_id)
        else:
            # Root block → fall through to the space-level default.
            space = await db.get(IPSpace, current.space_id)
            if space and space.dhcp_server_group_id:
                return EffectiveDhcpResponse(
                    dhcp_server_group_id=str(space.dhcp_server_group_id),
                    inherited_from_block_id=None,
                    inherited_from_space=True,
                )
            break

    return EffectiveDhcpResponse(
        dhcp_server_group_id=None, inherited_from_block_id=None, inherited_from_space=False
    )


# ── Subnets ────────────────────────────────────────────────────────────────────


@router.get("/subnets", response_model=list[SubnetResponse])
async def list_subnets(
    current_user: CurrentUser,
    db: DB,
    space_id: list[uuid.UUID] = Query(default_factory=list),
    block_id: uuid.UUID | None = None,
    vlan_ref_id: uuid.UUID | None = None,
    pci_scope: bool | None = None,
    hipaa_scope: bool | None = None,
    internet_facing: bool | None = None,
    subnet_role: list[str] = Query(default_factory=list),
    customer_id: uuid.UUID | None = None,
    site_id: uuid.UUID | None = None,
    tag: list[str] = Query(default_factory=list),
) -> list[Subnet]:
    # ``space_id`` accepts repeated values (``?space_id=<uuid>&space_id=<uuid>``)
    # for the dashboard multi-select filter; passing none returns every subnet.
    query = select(Subnet).order_by(Subnet.network)
    if space_id:
        query = query.where(Subnet.space_id.in_(space_id))
    if block_id:
        query = query.where(Subnet.block_id == block_id)
    if vlan_ref_id:
        query = query.where(Subnet.vlan_ref_id == vlan_ref_id)
    if pci_scope is not None:
        query = query.where(Subnet.pci_scope == pci_scope)
    if hipaa_scope is not None:
        query = query.where(Subnet.hipaa_scope == hipaa_scope)
    if internet_facing is not None:
        query = query.where(Subnet.internet_facing == internet_facing)
    if subnet_role:
        # Multi-value (``?subnet_role=voice&subnet_role=management``).
        # Reject unknown values eagerly so the operator sees the typo
        # instead of an empty result. Empty list = no filter.
        unknown = [r for r in subnet_role if r not in SUBNET_ROLES]
        if unknown:
            raise HTTPException(
                status_code=422,
                detail=f"unknown subnet_role values: {', '.join(unknown)}",
            )
        query = query.where(Subnet.subnet_role.in_(subnet_role))
    if customer_id is not None:
        query = query.where(Subnet.customer_id == customer_id)
    if site_id is not None:
        query = query.where(Subnet.site_id == site_id)
    query = apply_tag_filter(query, Subnet.tags, tag)
    # Subnet-scoped token (#523): narrow to the bound subnet(s) so a
    # subnet-scoped token can't enumerate the whole tree via list — mirrors the
    # by-id gate ``_enforce_subnet_token_scope`` already applies on GET /{id}.
    scoped_subnets = _token_subnet_scope_uuids(current_user)
    if scoped_subnets is not None:
        query = query.where(Subnet.id.in_(scoped_subnets))
    result = await db.execute(query)
    rows = list(result.scalars().all())
    # A caller admitted only by grants scoped to individual subnets (#2438)
    # sees those subnets and no others. A type-level subnet read keeps the full
    # list.
    if not type_level_allows(current_user, "read", "subnet"):
        rows = [r for r in rows if user_has_permission(current_user, "read", "subnet", r.id)]
    return rows


@router.post("/subnets", response_model=SubnetResponse, status_code=status.HTTP_201_CREATED)
@checks_bound_rows
async def create_subnet(body: SubnetCreate, current_user: CurrentUser, db: DB) -> Subnet:
    # A token bound to a specific subnet (#374) manages addresses *within* that
    # subnet — it cannot mint new subnets. token_scope_allows(..., None) is True
    # for sessions / unscoped tokens / subnet-wildcard tokens, False only for an
    # instance-bound subnet token.
    if not token_scope_allows(current_user, "subnet", None, "write"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="API token is bound to a specific subnet and cannot create new subnets",
        )
    _require_type_write(current_user, "subnet")
    _refuse_tenant_template(db, body.template_id)
    _refuse_tenant_shared_refs(db, body)
    if body.discovery_enabled or body.auto_profile_on_dhcp_lease:
        _refuse_tenant_probing(db)
    # The token's zone grants come before the existence check, so the answer
    # for a zone outside them does not depend on whether it exists.
    await _enforce_zone_token_scope(
        db, current_user, None, [body.dns_zone_id, *(body.dns_additional_zone_ids or [])]
    )
    await assert_zones_exist(db, [body.dns_zone_id, *(body.dns_additional_zone_ids or [])])
    if await db.get(IPSpace, body.space_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP space not found")

    block = await db.get(IPBlock, body.block_id)
    if block is not None:
        require_target_block_write(current_user, block)
    if block is None or block.space_id != body.space_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Block not found in this space"
        )

    # The subnet CIDR must fit inside its parent block. The reparent path in
    # update_subnet already enforces this, but create didn't — so an
    # out-of-range child could be inserted, corrupting the block's free-space
    # math and allocate-subnet accounting (#497).
    _subnet_net = _parse_network(body.network)
    _block_net = _parse_network(str(block.network))
    if _subnet_net.version != _block_net.version or not _subnet_net.subnet_of(_block_net):  # type: ignore[arg-type]
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Subnet {body.network} is not contained within block {block.network}",
        )

    # IPAM template pre-fill (issue #26). Mutates ``body`` in place
    # so the rest of this handler treats the merged values as if the
    # operator had typed them. Operator overrides win.
    template_id = body.template_id
    if template_id is not None:
        from app.models.ipam import IPAMTemplate as _Tmpl  # noqa: PLC0415
        from app.services.ipam.templates import (  # noqa: PLC0415
            TemplateError,
            apply_template_on_create_subnet,
        )

        template = await db.get(_Tmpl, template_id)
        if template is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template not found")
        try:
            apply_template_on_create_subnet(template, body)
        except TemplateError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    # A zone the new subnet is bound to (including one a template
    # filled in) must be one the token may write (zones it inherits from its
    # block are not named here).
    await _enforce_zone_token_scope(
        db, current_user, None, [body.dns_zone_id, *(body.dns_additional_zone_ids or [])]
    )

    net = _parse_network(body.network)
    canonical = str(net)  # normalise e.g. "10.0.0.1/24" → "10.0.0.0/24"

    # Auto-detect subnet kind from the CIDR (issue #126 Phase 2):
    # ``multicast`` for any subnet inside the IANA multicast ranges,
    # ``unicast`` otherwise. Operators don't (and shouldn't have to)
    # set ``kind`` manually — the wire shape determines it. Forks
    # placeholder-row generation + IP-allocation gating below.
    if isinstance(net, ipaddress.IPv4Network):
        is_multicast_subnet = net.subnet_of(ipaddress.IPv4Network("224.0.0.0/4"))
    else:
        is_multicast_subnet = net.subnet_of(ipaddress.IPv6Network("ff00::/8"))
    subnet_kind = "multicast" if is_multicast_subnet else "unicast"

    # #6273 — held to commit: without it two requests both pass the check.
    await lock_ipam_spaces(db, [body.space_id])
    await require_live_target(db, body.space_id, body.block_id)
    await _assert_no_overlap(db, body.space_id, canonical)

    # Validate an explicit gateway: inside the subnet, and not on the network
    # or broadcast address its own placeholder rows hold (which used to reach
    # the unique constraint as a generic 409). Subnet Planner runs the same
    # rule (#2984).
    gw_problem = gateway_problem(
        body.gateway or None,
        net,
        reject_reserved=(
            subnet_kind != "multicast"
            and not body.skip_auto_addresses
            and net.prefixlen < (127 if net.version == 6 else 31)
        ),
    )
    if gw_problem:
        raise HTTPException(status_code=422, detail=gw_problem)

    total = _total_ips(net)

    # Resolve vlan_ref_id → authoritative vlan_id tag
    if body.vlan_ref_id is not None:
        vlan_obj = await db.get(VLAN, body.vlan_ref_id)
        if vlan_obj is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Referenced VLAN not found"
            )
        if body.vlan_id is not None and body.vlan_id != vlan_obj.vlan_id:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    f"vlan_id ({body.vlan_id}) does not match the tag of the "
                    f"referenced VLAN ({vlan_obj.vlan_id})"
                ),
            )
        # Override to enforce consistency
        body.vlan_id = vlan_obj.vlan_id

    await validate_custom_field_values(db, "subnet", body.custom_fields)
    # A Required custom field needs a value (#2478), after any template
    # pre-fill above, counting what the block chain already carries.
    await enforce_required_custom_fields(
        db,
        "subnet",
        body.custom_fields,
        inherited=await inherited_block_custom_fields(db, body.block_id),
        creating=True,
    )

    # spatiumddi#1065 — a subnet-level DDNS opt-in is a request for THIS
    # subnet's DDNS settings, so it turns the family's inheritance off:
    # ``ddns_enabled`` is only ever read when ``ddns_inherit_settings`` is
    # false (services/dns/ddns.resolve_effective_ddns), and the subnet form
    # sends the flag without any inherit toggle, so a body saying
    # ``ddns_enabled: true`` and nothing about inheriting was stored and
    # ignored. Same lock the IPAM-template path applies on create
    # (services/ipam/templates.py); the response shows the flag cleared.
    if body.ddns_enabled:
        body.ddns_inherit_settings = False

    # spatiumddi#1066 — the DNS binding the body names is the binding the row
    # keeps. ``dns_zone_id`` was declared twice on SubnetCreate (a reverse-zone
    # control shadowing the binding) and excluded from the row for the first
    # meaning, so a subnet created with a zone stored none and resolved its
    # forward zone from the space while the reverse zone was still created
    # from the very field that was dropped. The legacy singular
    # ``dns_group_id`` keeps driving the reverse-zone auto-create and now also
    # seeds ``dns_group_ids`` when no list was given; a primary zone makes the
    # subnet's own DNS settings the effective ones, exactly what a PUT of the
    # same fields does with ``dns_inherit_settings=false``.
    if body.dns_group_id is not None and not body.dns_group_ids:
        body.dns_group_ids = [str(body.dns_group_id)]
    await _assert_dns_groups_exist(db, body.dns_group_ids)
    if body.dns_zone_id:
        body.dns_inherit_settings = False

    subnet = Subnet(
        **{
            **body.model_dump(
                exclude={
                    "skip_auto_addresses",
                    "dns_group_id",
                    "template_id",
                }
            ),
            "network": canonical,
        },
        kind=subnet_kind,
        total_ips=total,
        utilization_percent=0.0,
        allocated_ips=0,
    )
    if template_id is not None:
        from app.api.v1.ipam.templates_router import may_record_instance  # noqa: PLC0415

        # A value the request set over the template's is one a later reapply
        # would replace, so the link needs the right to write the template's.
        assert template is not None  # fetched, or 404, above
        if await may_record_instance(db, current_user, template, subnet):
            subnet.applied_template_id = template_id
    db.add(subnet)
    await db.flush()

    # For standard subnets (prefixlen < 31), create network, broadcast, and gateway records
    # unless skip_auto_addresses is set (e.g. loopbacks, point-to-point links).
    # IPv6 has no broadcast; the network address itself is usable, but we
    # still create a "network" pseudo-row (same UX) plus the gateway row.
    # Multicast subnets skip placeholder rows entirely — multicast
    # addresses are stream identities (tracked by MulticastGroup),
    # not endpoint slots, so the network/broadcast/gateway concept
    # doesn't apply.
    auto_created: list[str] = []
    gw_row: IPAddress | None = None
    # Version-aware (#506): a v4 /31+/32 and a v6 /127+/128 get none.
    if has_boundary_rows(net, subnet_kind) and not body.skip_auto_addresses:
        auto_created, gw_row = await create_placeholder_rows(
            db,
            subnet,
            net,
            gateway=body.gateway,
            created_by_user_id=current_user.id,
        )

    # Auto-create the matching reverse zone once the subnet has an effective
    # DNS group or zone — the binding in the body, or the one it inherits from
    # its block or space (spatiumddi#1149): the console sends no DNS fields at
    # all while "Inherit from parent" is on, and gating on the body alone left
    # every such subnet without a reverse zone. The helper resolves the group
    # (#844 guard included) and is a no-op when there is none.
    if not body.skip_reverse_zone:
        from app.services.dns.reverse_zone import ensure_reverse_zones_for_subnet

        await ensure_reverse_zones_for_subnet(
            db,
            subnet,
            current_user,
            dns_group_id=body.dns_group_id,
            dns_zone_id=uuid.UUID(body.dns_zone_id) if body.dns_zone_id else None,
        )

    # spatiumddi#1150 — publish the gateway placeholder's PTR now, the way an
    # address allocated a second later gets its records. The rows above are
    # plain db.add()s, so a subnet under a reverse zone started "1 DNS record
    # out of sync · 1 missing" (sync_check expects the gateway's PTR) until
    # someone ran Sync DNS. _sync_dns_record already treats the `gateway`
    # hostname specially: no forward A, PTR only. No reverse-zone catch-up
    # inside it — the step above just ran, or skip_reverse_zone said not to.
    if gw_row is not None:
        # The placeholder rows are plain db.add()s: flush them first, or the
        # gateway row has no id yet and the sync's lookup of the records it
        # owns (``ip_address_id == ip.id``) matches every unowned record.
        await db.flush()
        await _sync_dns_record(db, gw_row, subnet, backfill_reverse_zone=False)

    # #3503: the audit row and the recounts come after the PTR above. Both take
    # the audit-chain lock (the recount explicitly, #3345), and the PTR bumps
    # the reverse zone's serial: a zone row written after that lock waits for
    # a record create on the zone that holds the row and waits for the lock.
    db.add(
        _audit(
            current_user,
            "create",
            "subnet",
            str(subnet.id),
            f"{canonical} ({body.name})",
            new_value={**body.model_dump(mode="json"), "network": canonical},
        )
    )
    await db.flush()

    if auto_created:
        await _update_utilization(db, subnet.id)
        # The block rollup sums subnet.allocated_ips in SQL: flush the new
        # count first or it reads the row as inserted (0) (#2532).
        await db.flush()

    await _update_block_utilization(db, subnet.block_id)

    await db.commit()
    await db.refresh(subnet)
    logger.info(
        "subnet_created", subnet_id=str(subnet.id), network=canonical, gateway=subnet.gateway
    )
    subnet.warnings = await zone_provision_warnings(db, current_user)  # type: ignore[attr-defined]
    return subnet


class SubnetAllocate(SubnetCreate):
    """Body for the atomic carve-and-create endpoint (#372).

    Inherits every optional create field + validator from ``SubnetCreate`` so
    a carve composes with IPAM templates, DNS/DHCP inheritance, custom fields,
    etc. ``network`` / ``space_id`` / ``block_id`` are computed by the handler
    (the network from the free-space scan, the other two from the path block),
    so they are optional here and ignored if sent.
    """

    prefix_len: int = Field(
        ...,
        ge=1,
        le=128,
        description="Prefix length of the subnet to carve — /1-/32 for IPv4 blocks, /1-/128 for IPv6",
    )
    network: str = ""
    space_id: uuid.UUID | None = None  # type: ignore[assignment]
    block_id: uuid.UUID | None = None  # type: ignore[assignment]


@router.post(
    "/blocks/{block_id}/allocate-subnet",
    response_model=SubnetResponse,
    status_code=status.HTTP_201_CREATED,
)
async def allocate_subnet(
    block_id: uuid.UUID, body: SubnetAllocate, current_user: CurrentUser, db: DB
) -> Subnet:
    """Atomically carve a free child CIDR of ``prefix_len`` and create it (#372).

    The automation-facing analog of ``POST /subnets/{id}/next`` for IPs: a
    single locked call picks a free CIDR and persists the subnet (full
    ``create_subnet`` side effects — placeholder rows, kind detection, template
    pre-fill, DNS/DHCP inheritance, audit row). Concurrency-safe: the space's
    write lock (#6273).

    If the caller passes a specific ``network`` (the operator clicked a
    candidate in the "Find by size" picker), that exact CIDR is allocated after
    validating it's a free, in-block, ``prefix_len``-sized child — a concurrent
    claim of the same CIDR yields a clean ``409``. With no ``network`` the
    lowest free CIDR of ``prefix_len`` is carved (the Terraform / automation
    default).

    Returns ``409`` when the chosen / lowest CIDR isn't free, ``422`` for an
    invalid ``prefix_len`` (≤ the block's own prefix, or > the family max) or a
    ``network`` that isn't an in-block, correctly-sized child.
    """
    _require_type_write(current_user, "subnet")
    # Concurrent allocate-subnet calls serialize on the space's write lock
    # (#6273): the second waits until the first commits, then recomputes free
    # space and picks the next free CIDR. A block delete or resize takes it too.
    space_id = await db.scalar(select(IPBlock.space_id).where(IPBlock.id == block_id))
    await lock_ipam_spaces(db, [space_id])
    # No row lock on the block: the space lock keeps out every writer of its
    # range, and ``FOR UPDATE`` deadlocked with an address delete below it,
    # which holds the audit-chain lock and then recounts the block (#6448).
    block = await db.scalar(select(IPBlock).where(IPBlock.id == block_id))
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Block not found")
    if block.space_id != space_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The block was moved to another IP space; try again",
        )
    # Before the answers below, which name the block's CIDR and what is free
    # in it (#3425); create_subnet re-checks.
    require_target_block_write(current_user, block)

    block_net = ipaddress.ip_network(str(block.network), strict=False)
    family_max = 32 if block_net.version == 4 else 128
    if body.prefix_len > family_max:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                f"prefix_len {body.prefix_len} exceeds max {family_max} for "
                f"IPv{block_net.version} block"
            ),
        )
    if body.prefix_len <= block_net.prefixlen:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                f"prefix_len {body.prefix_len} must be greater than block "
                f"prefix length {block_net.prefixlen}"
            ),
        )

    # Free space = block minus its direct child blocks and direct child
    # subnets (same accounting as GET /blocks/{id}/free-space). _compute_free_cidrs
    # returns maximal aligned free CIDRs sorted by address, so the first one
    # large enough to hold a /prefix_len yields the globally-lowest free CIDR.
    child_blocks = await db.execute(
        select(IPBlock.network).where(IPBlock.parent_block_id == block.id)
    )
    child_subnets = await db.execute(select(Subnet.network).where(Subnet.block_id == block.id))
    occupied = [str(n) for (n,) in child_blocks.all()] + [str(n) for (n,) in child_subnets.all()]
    # A CIDR held for a future project (#4492) is not free either: the carve
    # skips it instead of picking it and then failing create_subnet's 409.
    held = await db.execute(
        text(
            "SELECT network FROM subnet_hold WHERE space_id = CAST(:space_id AS uuid) "
            "AND status = 'active' AND network && CAST(:block AS cidr)"
        ),
        {"space_id": str(block.space_id), "block": str(block.network)},
    )
    occupied += [str(n) for (n,) in held.all()]
    occupied_nets = [ipaddress.ip_network(o, strict=False) for o in occupied]

    chosen: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
    if body.network:
        # Operator picked a specific candidate (the "Find by size" list is
        # clickable). Validate it's an in-block, correctly-sized, free child;
        # the space lock makes a concurrent claim of the same CIDR a clean 409.
        try:
            picked = ipaddress.ip_network(body.network, strict=False)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"invalid network: {exc}",
            ) from exc
        if picked.version != block_net.version or not picked.subnet_of(block_net):  # type: ignore[arg-type]
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"{picked} is not within block {block.network}",
            )
        if picked.prefixlen != body.prefix_len:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"{picked} is not a /{body.prefix_len}",
            )
        if any(picked.overlaps(o) for o in occupied_nets):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"{picked} is already allocated or overlaps an existing block, subnet or hold",
            )
        chosen = picked
    else:
        # No specific pick — carve the lowest free CIDR. _compute_free_cidrs
        # returns maximal aligned free CIDRs sorted by address, so the first
        # one large enough to hold a /prefix_len yields the globally-lowest.
        free = _compute_free_cidrs(str(block.network), occupied, max_results=100_000)
        for fr in free:
            fnet = ipaddress.ip_network(fr["network"], strict=False)
            if fnet.prefixlen <= body.prefix_len:
                chosen = next(fnet.subnets(new_prefix=body.prefix_len))
                break
        if chosen is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(f"No free /{body.prefix_len} subnet available in block {block.network}"),
            )

    # Delegate to create_subnet for the full side-effect set + the overlap
    # re-check inside this still-open transaction (the space lock is held through
    # create_subnet's commit, which releases it).
    create_body = SubnetCreate(
        **{
            # exclude_unset: the rebuilt body's ``model_fields_set`` must hold
            # only what the caller sent, or the template pre-fill reads every
            # default as an explicit value and fills nothing (#2566).
            **body.model_dump(exclude={"prefix_len"}, exclude_unset=True),
            "network": str(chosen),
            "space_id": block.space_id,
            "block_id": block_id,
        }
    )
    return await create_subnet(create_body, current_user, db)


class CapacityForecastEntry(BaseModel):
    subnet_id: uuid.UUID
    network: str
    name: str
    utilization_percent: float
    slope_percent_per_day: float
    sample_count: int
    days_to_full: int
    forecast_full_date: date


# Registered before ``/subnets/{subnet_id}`` so the literal path wins.
@router.get("/subnets/capacity-forecast", response_model=list[CapacityForecastEntry])
async def get_subnet_capacity_forecast(
    current_user: CurrentUser,
    db: DB,
    subnet_id: list[uuid.UUID] = Query(default_factory=list),
    max_days: int | None = Query(default=None, ge=0, le=3650),
) -> list[CapacityForecastEntry]:
    """Projected full date per subnet (#43), soonest first.

    A least-squares fit over the last 30 days of the #44 utilisation history,
    computed for every subnet in one query. Only subnets with a projectable
    trend appear: no row means too little history (snapshots on < 14 days), a flat or
    falling trend, or a prefix excluded from utilisation. ``subnet_id``
    (repeatable) narrows to specific subnets; ``max_days`` keeps those full
    within that many days.
    """
    from app.services.ipam.capacity_forecast import compute_capacity_forecasts

    scoped = _token_subnet_scope_uuids(current_user)
    ids: list[uuid.UUID] | None = list(subnet_id) if subnet_id else None
    if scoped is not None:
        ids = [i for i in ids if i in scoped] if ids is not None else list(scoped)
    if ids is not None and not ids:
        return []
    rows = await compute_capacity_forecasts(db, subnet_ids=ids)
    # A caller admitted only by grants scoped to individual subnets (#2438;
    # the gate lists this route as a subnet collection) sees those and no
    # others, as on ``GET /subnets``.
    if not type_level_allows(current_user, "read", "subnet"):
        rows = [r for r in rows if user_has_permission(current_user, "read", "subnet", r.subnet_id)]
    if max_days is not None:
        rows = [r for r in rows if r.days_to_full <= max_days]
    return [CapacityForecastEntry(**vars(r)) for r in rows]


@router.get("/subnets/{subnet_id}", response_model=SubnetResponse)
async def get_subnet(subnet_id: uuid.UUID, current_user: CurrentUser, db: DB) -> Subnet:
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    _enforce_subnet_token_scope(current_user, subnet_id, "read")
    return subnet


class UtilizationHistoryPoint(BaseModel):
    sampled_at: datetime
    allocated_ips: int
    total_ips: int
    utilization_percent: float


@router.get(
    "/subnets/{subnet_id}/utilization-history",
    response_model=list[UtilizationHistoryPoint],
)
async def get_subnet_utilization_history(
    subnet_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    days: int = Query(default=90, ge=1, le=365),
) -> list[UtilizationHistoryPoint]:
    """Per-subnet IP-utilization over the last ``days`` (#44).

    Daily samples are captured by the ``subnet_utilization_snapshot`` beat
    task (90-day retention), so this is read-only history — it powers the
    "% used over time" chart on the subnet detail. Empty until the first
    nightly snapshot runs.
    """
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None or subnet.deleted_at is not None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    since = datetime.now(UTC) - timedelta(days=days)
    rows = (
        (
            await db.execute(
                select(SubnetUtilizationHistory)
                .where(SubnetUtilizationHistory.subnet_id == subnet_id)
                .where(SubnetUtilizationHistory.sampled_at >= since)
                .order_by(SubnetUtilizationHistory.sampled_at)
            )
        )
        .scalars()
        .all()
    )
    return [
        UtilizationHistoryPoint(
            sampled_at=r.sampled_at,
            allocated_ips=r.allocated_ips,
            total_ips=r.total_ips,
            utilization_percent=(
                round(r.allocated_ips / r.total_ips * 100, 2) if r.total_ips > 0 else 0.0
            ),
        )
        for r in rows
    ]


# ── Typed report envelopes (issue #917) ──────────────────────────────
#
# These three reports were the largest untyped surfaces in the API: each
# returned a bare ``dict``, so the published OpenAPI schema was ``{}`` and a
# generated client got an untyped container. #907 fixed that class for
# nullable *properties*; a route with no ``response_model`` at all is the same
# silent drift arriving through a different door.
#
# Timestamps here are declared ``datetime`` even though the service layer
# hands back ``isoformat()`` strings — pydantic parses them on the way in and
# the #907 serializer re-emits them as RFC 3339 with milliseconds, so typing
# these also fixes their wire format.


class StaleIPEntry(BaseModel):
    id: uuid.UUID
    address: str
    status: str
    hostname: str | None = None
    mac_address: str | None = None
    last_seen_at: datetime | None = None
    last_seen_method: str | None = None
    #: ``None`` when the row was never seen at all, which is a different
    #: statement from "stale for 0 days".
    days_stale: int | None = None
    subnet_id: uuid.UUID
    subnet_network: str | None = None
    subnet_name: str | None = None


class StaleIPReport(BaseModel):
    generated_at: datetime
    stale_days: int
    include_never_seen: bool
    #: Full match count, not ``len(entries)`` — the page is capped and an
    #: estate with thousands of stale rows is exactly the one that needs the
    #: real number.
    total: int
    limit: int
    offset: int
    entries: list[StaleIPEntry]


class ReconciliationEntry(BaseModel):
    id: uuid.UUID
    address: str
    status: str
    hostname: str | None = None
    mac_address: str | None = None
    last_seen_at: datetime | None = None
    last_seen_method: str | None = None


class ReconciliationCounts(BaseModel):
    in_ipam_not_seen: int
    discovered_not_allocated: int
    status_mismatch: int


class UnfinishedSweep(BaseModel):
    #: When it was stopped; while ``running`` or ``interrupted``, when it began.
    at: datetime
    #: ``running``, ``interrupted`` (worker stopped or the sweep failed),
    #: ``do_not_probe``, ``discovery_disabled``, ``subnet_missing``,
    #: ``subnet_resized``, ``too_large`` or ``ipv6`` (never swept).
    reason: str


class ReconciliationReport(BaseModel):
    subnet_id: uuid.UUID
    network: str
    generated_at: datetime
    stale_minutes: int
    #: When a sweep last finished. ``None`` when none has — which is why
    #: an empty report must not read as "everything is reconciled".
    last_discovery_at: datetime | None = None
    #: The latest sweep, when it did not finish. It wrote nothing, so a row in
    #: ``in_ipam_not_seen`` may not have been looked at.
    unfinished_sweep: UnfinishedSweep | None = None
    #: Addresses the latest sweep could not ping. Rows among them are left out
    #: of ``in_ipam_not_seen``, so an empty bucket says nothing about them.
    not_probed: int = 0
    counts: ReconciliationCounts
    in_ipam_not_seen: list[ReconciliationEntry]
    discovered_not_allocated: list[ReconciliationEntry]
    status_mismatch: list[ReconciliationEntry]


class HygieneFinding(BaseModel):
    ip_id: uuid.UUID
    address: str
    detail: str


class HygieneCounts(BaseModel):
    free_but_responding: int
    stale_reservations: int
    unknown_mac_in_static_range: int


class HygieneThresholds(BaseModel):
    free_responding_days: int
    stale_reservation_days: int
    squat_days: int


class HygieneReport(BaseModel):
    """Live answers to the three #369 hygiene detections.

    The detections have existed as alert *rules* since #369; this reports them
    on demand at a threshold the caller chooses, without requiring a rule to
    have been configured first (issue #917).
    """

    free_but_responding: list[HygieneFinding]
    stale_reservations: list[HygieneFinding]
    unknown_mac_in_static_range: list[HygieneFinding]
    counts: HygieneCounts
    thresholds: HygieneThresholds
    limit: int
    #: True when any bucket held more rows than ``limit`` — otherwise a client
    #: that received exactly ``limit`` rows has to compare against ``counts``
    #: itself to find out.
    truncated: bool


@router.get("/subnets/{subnet_id}/reconciliation", response_model=ReconciliationReport)
async def get_subnet_reconciliation(
    subnet_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    stale_minutes: int = 1440,
) -> ReconciliationReport:
    """IP-discovery reconciliation report for a subnet (issue #23).

    Three buckets — allocated-but-not-seen, discovered-but-not-allocated,
    and available-but-active (status mismatch). ``stale_minutes`` (default
    24 h) is the window after which a row's ``last_seen_at`` counts as
    stale. See docs/features/IPAM.md §8.
    """
    from app.services.ipam.discovery import build_reconciliation_report

    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    stale_minutes = max(1, min(stale_minutes, 525600))  # clamp 1 min … 1 year
    # ``model_validate`` rather than a bare return: the service hands back a
    # plain dict (it predates the typed envelope and is also called by the
    # copilot tool), and validating here is what makes the declared schema a
    # guarantee rather than a claim.
    return ReconciliationReport.model_validate(
        await build_reconciliation_report(db, subnet, stale_minutes=stale_minutes)
    )


@router.post("/subnets/{subnet_id}/discover", status_code=status.HTTP_202_ACCEPTED)
async def trigger_subnet_discovery(subnet_id: uuid.UUID, current_user: CurrentUser, db: DB) -> dict:
    """Queue an on-demand IP-discovery sweep for this subnet (issue #23).

    Runs the same ``run_subnet_discovery`` Celery task the beat
    dispatcher uses, independent of the per-subnet schedule / enabled
    toggle — an operator can sweep on demand even with the scheduled
    sweep off.
    """
    _require_type_write(current_user, "subnet")
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    _enforce_subnet_token_scope(current_user, subnet_id, "write")

    queued = True
    try:
        from app.tasks.ipam_discovery import run_subnet_discovery

        await dispatch(run_subnet_discovery, str(subnet_id))
    except Exception as exc:  # noqa: BLE001 — broker unreachable; report, don't 500
        queued = False
        logger.warning("ipam_discovery_trigger_enqueue_failed", error=str(exc))

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="discover",
            resource_type="subnet",
            resource_id=str(subnet.id),
            resource_display=str(subnet.network),
            result="success" if queued else "error",
            error_detail=None if queued else "task broker unreachable",
        )
    )
    await db.commit()
    return {"status": "queued" if queued else "enqueue_failed", "subnet_id": str(subnet_id)}


# ── Stale-IP report + one-click bulk-deprecate (issue #45) ──────────────────
# Cross-subnet hygiene view over the discovery (#23) ``last_seen_at`` signal:
# which allocated IPs has nothing seen on the wire in N days? The deprecate
# action flips them to ``deprecated`` (reversible — the operator can re-edit
# any row back), stamping ``user_modified_at`` so a later sweep won't undo it.


@router.get("/reports/stale-ips", response_model=StaleIPReport)
async def get_stale_ip_report(
    current_user: CurrentUser,
    db: DB,
    stale_days: int = Query(90, ge=1, le=3650),
    include_never_seen: bool = Query(False),
    space_id: uuid.UUID | None = Query(None),
    block_id: uuid.UUID | None = Query(None),
    subnet_id: uuid.UUID | None = Query(None),
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> StaleIPReport:
    """Allocated IPs nothing has seen in ``stale_days`` days (issue #45).

    Optional ``space_id`` / ``block_id`` / ``subnet_id`` scope the report.
    ``include_never_seen`` folds in allocated rows that were never seen on
    the wire (off by default — those are often in subnets where discovery
    was never enabled). See docs/features/IPAM.md §9.
    """
    from app.services.ipam.stale_ips import build_stale_ip_report

    return StaleIPReport.model_validate(
        await build_stale_ip_report(
            db,
            stale_days=stale_days,
            include_never_seen=include_never_seen,
            space_id=space_id,
            block_id=block_id,
            subnet_id=subnet_id,
            # A subnet-bound token's report covers its own subnets only.
            subnet_ids=_token_subnet_scope_uuids(current_user),
            limit=limit,
            offset=offset,
        )
    )


@router.get("/reports/hygiene", response_model=HygieneReport)
async def get_ip_hygiene_report(
    current_user: CurrentUser,
    db: DB,
    free_responding_days: int = Query(
        DEFAULT_FREE_RESPONDING_DAYS,
        ge=1,
        le=365,
        description="An 'available' row counts as responding if seen within N days.",
    ),
    stale_reservation_days: int = Query(
        DEFAULT_STALE_RESERVATION_DAYS,
        ge=1,
        le=3650,
        description="A reservation counts as stale if nothing has seen it in N days.",
    ),
    squat_days: int = Query(
        DEFAULT_SQUAT_DAYS,
        ge=1,
        le=365,
        description="An observed MAC differing from the recorded one counts if seen within N days.",
    ),
    limit: int = Query(100, ge=1, le=500, description="Max rows per bucket."),
) -> HygieneReport:
    """Address-space hygiene, computed live (issue #917 over the #369 detections).

    Three buckets: IPs marked ``available`` that are answering, reservations
    nothing has seen in ``stale_reservation_days``, and static-range IPs
    answered by a **different MAC** than the one recorded — a squat.

    These have existed as alert *rules* since #369, which answers "tell me
    when this becomes true". This answers "is it true right now, at the
    threshold I care about", without requiring a rule to have been configured
    first — and it is the same code path the rules use, so the two cannot
    disagree about what a detection means.
    """
    return HygieneReport.model_validate(
        await build_hygiene_report(
            db,
            free_responding_days=free_responding_days,
            stale_reservation_days=stale_reservation_days,
            squat_days=squat_days,
            limit=limit,
            subnet_ids=_token_subnet_scope_uuids(current_user),
        )
    )


# ── Vendor rollup (issue #917) ───────────────────────────────────────


class VendorCount(BaseModel):
    vendor: str
    count: int


class VendorRollup(BaseModel):
    """MAC → vendor counts across the estate.

    ``total_macs_seen`` counts every MAC in scope and ``total_with_vendor``
    only those whose OUI resolved. The gap between the two is how complete the
    OUI table is — collapsing them would make a stale table look like an empty
    network, and OUI lookup is off by default.
    """

    source: str
    total_macs_seen: int
    #: MACs whose OUI resolved, across the whole estate — NOT narrowed by
    #: ``vendor_search``, so it stays a statement about the OUI table.
    total_with_vendor: int
    #: MACs in the buckets actually returned, i.e. after ``vendor_search``.
    matching_macs: int
    distinct_vendors: int
    vendors: list[VendorCount]


class VendorDevice(BaseModel):
    #: ``ipam`` for a managed row, ``dhcp_lease`` for a currently-active lease.
    source: str
    ip_address: str
    mac_address: str
    vendor: str
    hostname: str | None = None
    fqdn: str | None = None
    subnet_id: uuid.UUID | None = None
    subnet_network: str | None = None
    subnet_name: str | None = None
    status: str | None = None
    last_seen_at: datetime | None = None


class VendorDeviceList(BaseModel):
    vendor_search: str
    matches: list[VendorDevice]
    error: str | None = None


@router.get("/reports/vendors", response_model=VendorRollup)
async def get_vendor_rollup(
    current_user: CurrentUser,
    db: DB,
    source: Literal["ipam", "dhcp_active", "all"] = Query(
        "ipam",
        description="'ipam' = managed rows, 'dhcp_active' = live leases, 'all' = union by MAC.",
    ),
    vendor_search: str | None = Query(
        None, max_length=255, description="Case-insensitive substring on the OUI vendor name."
    ),
    limit: int = Query(100, ge=1, le=500),
) -> VendorRollup:
    """Device counts by hardware vendor — "how many Apple devices?" (#917).

    Requires OUI lookup to be enabled in Settings → IPAM. When it is off the
    rollup reports zero matches with an unchanged shape rather than erroring,
    which ``total_macs_seen`` makes distinguishable from an empty network.
    """
    return VendorRollup.model_validate(
        await count_by_vendor(
            db,
            source=source,
            vendor_search=vendor_search,
            limit=limit,
            subnet_ids=_token_subnet_scope_uuids(current_user),
        )
    )


@router.get("/reports/vendors/devices", response_model=VendorDeviceList)
async def get_vendor_devices(
    current_user: CurrentUser,
    db: DB,
    vendor_search: str = Query(
        ..., min_length=1, max_length=255, description="e.g. 'apple', 'raspberry', 'cisco'."
    ),
    source: Literal["ipam", "dhcp_active", "all"] = Query("ipam"),
    limit: int = Query(100, ge=1, le=500),
) -> VendorDeviceList:
    """The devices behind a vendor bucket, IPAM rows first.

    Deduplicated by normalized MAC, so a device with both a managed row and a
    live lease is listed once — as the managed row, which carries the hostname
    and subnet context the lease does not.
    """
    return VendorDeviceList.model_validate(
        await find_devices(
            db,
            vendor_search=vendor_search,
            source=source,
            limit=limit,
            subnet_ids=_token_subnet_scope_uuids(current_user),
        )
    )


class StaleIPDeprecateRequest(BaseModel):
    # Either deprecate a hand-picked set (``ip_ids`` — the rows the operator
    # ticked) or every row the current filter selects (``all_matching`` —
    # reuses the same filter params the report endpoint takes).
    ip_ids: list[uuid.UUID] | None = None
    all_matching: bool = False
    stale_days: int = 90
    include_never_seen: bool = False
    space_id: uuid.UUID | None = None
    block_id: uuid.UUID | None = None
    subnet_id: uuid.UUID | None = None


class StaleIPDeprecateResponse(BaseModel):
    batch_id: uuid.UUID
    deprecated_count: int
    # The skipped rows the caller may read, by id (at most
    # ``MAX_BULK_DEPRECATE``). ``skipped_count`` counts every skipped row,
    # named or not, and ``skipped_not_permitted`` how many of those the
    # caller's write grants do not cover (#5160).
    skipped: list[uuid.UUID] = []
    skipped_count: int = 0
    skipped_not_permitted: int = 0
    # True when ``all_matching`` hit the server-side cap — the operator
    # should re-run to sweep the remainder.
    capped: bool = False


@router.post("/reports/stale-ips/deprecate", response_model=StaleIPDeprecateResponse)
@checks_bound_rows
async def deprecate_stale_ips(
    body: StaleIPDeprecateRequest,
    current_user: CurrentUser,
    db: DB,
) -> StaleIPDeprecateResponse:
    """One-click bulk-deprecate of stale allocated IPs (issue #45).

    Provide ``ip_ids`` to deprecate a hand-picked set, or
    ``all_matching=true`` to deprecate every IP the report filter selects
    (capped at ``MAX_BULK_DEPRECATE``). Only genuinely ``allocated`` rows
    are touched; system placeholders and DHCP-lease mirrors are skipped
    even if an id slips through a stale client-side selection. Each row's
    status flips to ``deprecated`` and ``user_modified_at`` is stamped so a
    later discovery / integration sweep won't silently un-deprecate it.
    Each row is also held to the caller's write grants (subnet-wide write
    or a covering address set); rows outside them, including every
    matching row of a subnet the caller cannot write, are skipped and
    counted in ``skipped_count`` / ``skipped_not_permitted``, so deprecated
    plus skipped reaches the report's total (#5160). ``skipped`` names a
    filter-selected row only when the caller may read its subnet; the rest
    are counted, never named.
    """
    from app.services.ipam.stale_ips import (
        MAX_BULK_DEPRECATE,
        count_stale_ips,
        select_stale_id_subnet_pairs,
        select_stale_ip_ids,
    )

    stale_days = max(1, min(body.stale_days, 3650))
    now = datetime.now(UTC)
    stale_cutoff = now - timedelta(days=stale_days)

    # A subnet-bound token deprecates rows in its own subnets only: the
    # filter is narrowed, and a hand-picked id outside them is skipped.
    scoped_subnets = _token_subnet_scope_uuids(current_user)
    # Every row is held to the caller's write grants (subnet-wide, or an
    # address set covering it). For the filter-driven path the selection is
    # narrowed to subnets the caller can write in before the cap applies.
    writable_subnets = await _writable_subnet_ids(db, current_user)
    select_subnets: set[uuid.UUID] | None = scoped_subnets
    if writable_subnets is not None:
        select_subnets = (
            writable_subnets if scoped_subnets is None else scoped_subnets & writable_subnets
        )
    set_gate_cache: dict[uuid.UUID, tuple[bool, WritableSetRanges]] = {}

    async def _gate_for(sid: uuid.UUID) -> tuple[bool, WritableSetRanges]:
        if sid not in set_gate_cache:
            set_gate_cache[sid] = (
                user_has_permission(current_user, "write", "subnet", sid),
                await _load_writable_set_ranges(db, current_user, sid),
            )
        return set_gate_cache[sid]

    # A filter-selected row is named in ``skipped`` only to a caller who may
    # read it; hand-picked ``ip_ids`` came from the caller, so echoing them
    # back says nothing new (#5160).
    reads_all = user_has_permission(current_user, "read", "subnet") or user_has_permission(
        current_user, "read", "ip_address"
    )

    def _nameable(sid: uuid.UUID) -> bool:
        return (
            not body.all_matching
            or reads_all
            or user_has_permission(current_user, "read", "subnet", sid)
        )

    capped = False
    unwritable_count = 0
    skipped: list[uuid.UUID] = []
    not_permitted = 0
    if body.all_matching:
        # Fetch one past the cap so "exactly at cap, no remainder" doesn't
        # read as capped — a false "re-run to finish" prompt otherwise.
        ids = await select_stale_ip_ids(
            db,
            stale_days=stale_days,
            include_never_seen=body.include_never_seen,
            space_id=body.space_id,
            block_id=body.block_id,
            subnet_id=body.subnet_id,
            subnet_ids=select_subnets,
            cap=MAX_BULK_DEPRECATE + 1,
        )
        capped = len(ids) > MAX_BULK_DEPRECATE
        ids = ids[:MAX_BULK_DEPRECATE]
        if writable_subnets is not None:
            # Rows of subnets the caller cannot write are counted by the
            # report (and the page's "Deprecate all N") but never selected
            # above; count them as skipped so every counted row is accounted
            # for, and name the ones the caller may read (#5160).
            unwritable_filter: dict[str, Any] = {
                "stale_days": stale_days,
                "include_never_seen": body.include_never_seen,
                "space_id": body.space_id,
                "block_id": body.block_id,
                "subnet_id": body.subnet_id,
                "subnet_ids": scoped_subnets,
                "exclude_subnet_ids": writable_subnets,
            }
            unwritable_count = await count_stale_ips(db, **unwritable_filter)
            if unwritable_count:
                for uid, usid in await select_stale_id_subnet_pairs(
                    db, **unwritable_filter, cap=MAX_BULK_DEPRECATE
                ):
                    if _nameable(usid):
                        skipped.append(uid)
            not_permitted = unwritable_count
    else:
        ids = list(body.ip_ids or [])
    if not ids and not unwritable_count:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Provide ip_ids or set all_matching=true with a filter that matches rows",
        )

    await share_address_write_of_addresses(db, ids)  # #6448: before any row lock
    batch_id = uuid.uuid4()
    # #6208 — all of them in id order, before the first audit row. The read
    # below then sees each row as it is now.
    await lock_address_rows(db, ids)
    rows = list(
        (await db.execute(select(IPAddress).where(IPAddress.id.in_(ids), live_subnet_clause())))
        .scalars()
        .all()
    )
    deprecated = 0
    skipped_count = unwritable_count
    blind = await blind_address_ids(db, [ip.id for ip in rows])

    def _skip(ip: IPAddress) -> None:
        nonlocal skipped_count
        skipped_count += 1
        if _nameable(ip.subnet_id) and len(skipped) < MAX_BULK_DEPRECATE:
            skipped.append(ip.id)

    for ip in rows:
        if ip.status != "allocated" or ip.auto_from_lease:
            _skip(ip)
            continue
        if scoped_subnets is not None and ip.subnet_id not in scoped_subnets:
            _skip(ip)
            not_permitted += 1
            continue
        subnet_writable, set_ranges = await _gate_for(ip.subnet_id)
        if not _user_can_write_ip(
            current_user, int(ipaddress.ip_address(str(ip.address))), subnet_writable, set_ranges
        ):
            _skip(ip)
            not_permitted += 1
            continue
        # Re-check staleness against the request's window so a row that came
        # back to life after the report page loaded isn't deprecated out from
        # under a live host. The all_matching path already filtered on this,
        # so the re-check is a no-op there and the real guard for explicit
        # ip_ids (the frontend passes the filter it showed the operator).
        if ip.id in blind:  # #6155 — unknown, not stale
            _skip(ip)
            continue
        is_stale = ip.last_seen_at is not None and ip.last_seen_at < stale_cutoff
        if not is_stale and not (body.include_never_seen and ip.last_seen_at is None):
            _skip(ip)
            continue
        old_status = ip.status
        before_edit = edit_snapshot(ip)
        ip.status = "deprecated"
        stamp_operator_edit(ip, before_edit, now=now)
        db.add(
            _audit(
                current_user,
                "update",
                "ip_address",
                str(ip.id),
                str(ip.address),
                old_value={"status": old_status, AUDIT_INCOMPLETE_KEY: []},
                new_value={
                    "status": "deprecated",
                    "reason": "stale_ip_deprecate",
                    "batch_id": str(batch_id),
                },
                changed_fields=["status"],
            )
        )
        deprecated += 1

    await db.commit()
    logger.info(
        "stale_ip_bulk_deprecate",
        user=current_user.username,
        batch_id=str(batch_id),
        deprecated=deprecated,
        skipped=skipped_count,
        all_matching=body.all_matching,
        capped=capped,
    )
    return StaleIPDeprecateResponse(
        batch_id=batch_id,
        deprecated_count=deprecated,
        skipped=skipped,
        skipped_count=skipped_count,
        skipped_not_permitted=not_permitted,
        capped=capped,
    )


@router.get("/subnets/{subnet_id}/probe-policy", response_model=ProbePolicyResponse)
async def get_subnet_probe_policy(
    subnet_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> ProbePolicyResponse:
    """Resolve the effective do-not-probe verdict for a subnet (#722).

    A separate call rather than a field on ``SubnetResponse`` because
    resolving it walks the block chain: cheap once, but N walks on a
    list page for information only the detail view renders.

    ``do_not_probe`` on the subnet row itself answers "did *this* row
    set the flag"; this answers "will a probe actually be refused",
    which is the question an operator staring at a greyed-out Discovery
    toggle is asking.
    """
    _ = current_user
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    verdict = await resolve_probe_policy(db, subnet)
    return ProbePolicyResponse(
        do_not_probe=verdict.blocked,
        reason=verdict.reason,
        source=verdict.source or None,
        scope=verdict.scope_label or None,
        inherited=verdict.blocked and not subnet.do_not_probe,
    )


@router.get("/subnets/{subnet_id}/writable-zones", response_model=list[WritableZoneResponse])
async def list_subnet_writable_zones(
    subnet_id: uuid.UUID, current_user: CurrentUser, db: DB, group_id: uuid.UUID | None = None
) -> list[WritableZoneResponse]:
    """DNS zones in the subnet's effective DNS groups that the caller may write (#4854).

    A role scoped to one subnet and one zone cannot read ``GET /dns/groups/{id}/zones``
    (a type-level DNS read), yet ``_assert_scoped_zones`` lets it name that zone. This
    is the picker's source for such a caller: only zones it holds ``write`` on.
    """
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    group_ids, _, _ = await _resolve_effective_dns(db, subnet)
    wanted = {str(g) for g in group_ids}
    if group_id is not None:
        wanted &= {str(group_id)}
    if not wanted:
        return []
    rows = await db.execute(
        select(DNSZone)
        .where(DNSZone.group_id.in_([uuid.UUID(g) for g in wanted]))
        .order_by(DNSZone.name)
    )
    return [
        WritableZoneResponse(id=z.id, name=z.name, group_id=z.group_id, zone_type=z.zone_type)
        for z in rows.scalars().all()
        if user_has_permission(current_user, "write", "dns_zone", z.id)
    ]


@router.get("/subnets/{subnet_id}/effective-dns", response_model=EffectiveDnsResponse)
async def get_effective_subnet_dns(
    subnet_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> EffectiveDnsResponse:
    """Resolve effective DNS settings for a subnet, walking up its block ancestry."""
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")

    if not subnet.dns_inherit_settings:
        return EffectiveDnsResponse(
            dns_group_ids=subnet.dns_group_ids or [],
            dns_zone_id=subnet.dns_zone_id,
            dns_additional_zone_ids=subnet.dns_additional_zone_ids or [],
            inherited_from_block_id=None,
        )

    current = await db.get(IPBlock, subnet.block_id) if subnet.block_id else None
    while current is not None:
        if not current.dns_inherit_settings:
            return EffectiveDnsResponse(
                dns_group_ids=current.dns_group_ids or [],
                dns_zone_id=current.dns_zone_id,
                dns_additional_zone_ids=current.dns_additional_zone_ids or [],
                inherited_from_block_id=str(current.id),
            )
        if current.parent_block_id:
            current = await db.get(IPBlock, current.parent_block_id)
        else:
            # Reached the root block — fall through to the space, mirroring
            # _resolve_effective_dns (the actual record-routing path). Without
            # this the endpoint returned empty while allocations still
            # published into the space's zone, so the UI showed "no DNS" (#507).
            space = await db.get(IPSpace, current.space_id)
            if space is not None:
                return EffectiveDnsResponse(
                    dns_group_ids=space.dns_group_ids or [],
                    dns_zone_id=space.dns_zone_id,
                    dns_additional_zone_ids=space.dns_additional_zone_ids or [],
                    inherited_from_block_id=None,
                )
            current = None

    return EffectiveDnsResponse(
        dns_group_ids=[], dns_zone_id=None, dns_additional_zone_ids=[], inherited_from_block_id=None
    )


@router.get("/subnets/{subnet_id}/effective-ddns", response_model=EffectiveDdnsResponse)
async def get_effective_subnet_ddns(
    subnet_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> EffectiveDdnsResponse:
    """Resolve effective DDNS for a subnet: its own, or its block chain / space (#2475)."""
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    return await _effective_ddns_response(db, await resolve_effective_ddns(db, subnet))


@router.get(
    "/subnets/{subnet_id}/effective-dhcp",
    response_model=EffectiveDhcpResponse,
    dependencies=[Depends(require_module("core.dhcp"))],
)
async def get_effective_subnet_dhcp(
    subnet_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> EffectiveDhcpResponse:
    """Resolve effective DHCP server group for a subnet, walking up block ancestors
    and finally the space."""
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")

    if not subnet.dhcp_inherit_settings:
        return EffectiveDhcpResponse(
            dhcp_server_group_id=(
                str(subnet.dhcp_server_group_id) if subnet.dhcp_server_group_id else None
            ),
            inherited_from_block_id=None,
            inherited_from_space=False,
        )

    current = await db.get(IPBlock, subnet.block_id) if subnet.block_id else None
    while current is not None:
        if not current.dhcp_inherit_settings:
            return EffectiveDhcpResponse(
                dhcp_server_group_id=(
                    str(current.dhcp_server_group_id) if current.dhcp_server_group_id else None
                ),
                inherited_from_block_id=str(current.id),
                inherited_from_space=False,
            )
        if current.parent_block_id:
            current = await db.get(IPBlock, current.parent_block_id)
        else:
            # Fall through to space-level default when no block overrides.
            space = await db.get(IPSpace, current.space_id)
            if space and space.dhcp_server_group_id:
                return EffectiveDhcpResponse(
                    dhcp_server_group_id=str(space.dhcp_server_group_id),
                    inherited_from_block_id=None,
                    inherited_from_space=True,
                )
            current = None

    return EffectiveDhcpResponse(
        dhcp_server_group_id=None, inherited_from_block_id=None, inherited_from_space=False
    )


def _same_ip(a: str | None, b: str | None) -> bool:
    """Two optional IP strings name the same address (spelling-insensitive)."""
    if a is None or b is None:
        return a is b
    try:
        return ipaddress.ip_address(a) == ipaddress.ip_address(b)
    except ValueError:
        return a == b


@router.put("/subnets/{subnet_id}", response_model=SubnetResponse)
async def update_subnet(
    subnet_id: uuid.UUID, body: SubnetUpdate, current_user: CurrentUser, db: DB
) -> Subnet:
    # #6448 — these two write the subnet row before the audit row (the sync of
    # the Gateway row and the boundary rows flush it). Before any row lock.
    if {"gateway", "manage_auto_addresses"} & body.model_fields_set:
        await lock_ipam_restructure(db, subnet_ids=[subnet_id], hold=False)
    await lock_subnet_allocation(db, subnet_id)  # #6334: after the gates above
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    _enforce_subnet_token_scope(current_user, subnet_id, "write")
    _refuse_tenant_shared_refs(db, body, subnet)
    # GHSA-875w — rebinding the subnet's zones would make every later address
    # write publish there: a zone it names must be one the token may write
    # (its current effective zones pass, so a re-save is not refused).
    await _enforce_zone_token_scope(
        db,
        current_user,
        subnet,
        [body.dns_zone_id, *(body.dns_additional_zone_ids or [])],
    )
    await assert_zones_exist(
        db,
        [body.dns_zone_id, *(body.dns_additional_zone_ids or [])],
        already=[subnet.dns_zone_id, *(subnet.dns_additional_zone_ids or [])],
    )
    # Per-row: a grant scoped to this subnet suffices (#2438); an unscoped one
    # still does. A scoped holder may not point the subnet at another resource
    # (block, customer, site, VLAN, DHCP / DNS servers) nor at a DNS zone it
    # does not already publish into: the grant names this subnet only.
    _require_type_write(current_user, "subnet", resource_id=subnet_id)
    _guard_tenant_probe_update(db, subnet, body)
    await _assert_scoped_subnet_changes(db, current_user, subnet, _sent_fields(body))
    await _assert_dns_groups_exist(db, body.dns_group_ids, already=subnet.dns_group_ids)

    old_block_id = subnet.block_id

    # Validate reparent (block_id change): the target block must be in the same
    # space and the subnet CIDR must fit inside the target block's CIDR.
    if body.block_id is not None and body.block_id != subnet.block_id:
        target = await db.get(IPBlock, body.block_id)
        if target is not None:
            require_target_block_write(current_user, target)
        if target is None or target.space_id != subnet.space_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Target block not found in this space",
            )
        subnet_net = _parse_network(str(subnet.network))
        target_net = _parse_network(str(target.network))
        if not subnet_net.subnet_of(target_net):  # type: ignore[arg-type]
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Subnet {subnet.network} is not contained within block {target.network}",
            )

    # Validate new gateway: the same rule as create, #2984 — inside the subnet,
    # and (when the subnet holds network / broadcast rows) not on either of
    # them (#3318). A gateway the edit leaves as it was is not re-judged, so a
    # re-save of a subnet whose stored gateway predates the rule still works.
    old_gateway = str(subnet.gateway) if subnet.gateway else None
    gateway_edit = "gateway" in body.model_fields_set and not _same_ip(body.gateway, old_gateway)
    manages_gateway_row = gateway_edit and await holds_placeholder_rows(db, subnet)
    if body.gateway is not None:
        gw_problem = gateway_problem(
            body.gateway,
            _parse_network(str(subnet.network)),
            reject_reserved=manages_gateway_row,
        )
        if gw_problem:
            raise HTTPException(status_code=422, detail=gw_problem)
    # The default "Gateway" row the old gateway holds, found while the stored
    # gateway is still the old one (the setattr below would autoflush the new).
    old_gateway_row: IPAddress | None = None
    if manages_gateway_row:
        if body.gateway is not None:
            # A host, a lease or a discovered row already at the new address
            # is refused, as Resize refuses it (#2413); a reserved row is kept
            # and an available one (a free slot) is taken over (#3709).
            target_problem = await gateway_target_problem(
                db, subnet, str(ipaddress.ip_address(body.gateway))
            )
            if target_problem:
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=target_problem)
        old_gateway_row = await find_untouched_gateway_row(db, subnet)

    # If vlan_ref_id is being set, derive/validate the integer vlan_id tag.
    if "vlan_ref_id" in body.model_fields_set:
        if body.vlan_ref_id is None:
            # Clearing the FK (#2474). The integer tag was derived from the
            # referenced VLAN, so it goes with it — unless the caller also
            # sent a vlan_id of its own, or the subnet had no reference (a
            # hand-typed legacy tag must survive an untouched save).
            if subnet.vlan_ref_id is not None and "vlan_id" not in body.model_fields_set:
                body.vlan_id = None
                body.model_fields_set.add("vlan_id")
        else:
            vlan_obj = await db.get(VLAN, body.vlan_ref_id)
            if vlan_obj is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="Referenced VLAN not found"
                )
            if (
                "vlan_id" in body.model_fields_set
                and body.vlan_id is not None
                and body.vlan_id != vlan_obj.vlan_id
            ):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail=(
                        f"vlan_id ({body.vlan_id}) does not match the tag of the "
                        f"referenced VLAN ({vlan_obj.vlan_id})"
                    ),
                )
            body.vlan_id = vlan_obj.vlan_id

    # Required custom fields (#2478): checked only when the request sends
    # custom_fields, and only for a field it sends or the subnet already holds.
    if body.custom_fields is not None:
        await validate_custom_field_values(
            db, "subnet", body.custom_fields, stored=subnet.custom_fields
        )
        await enforce_required_custom_fields(
            db,
            "subnet",
            body.custom_fields,
            inherited=await inherited_block_custom_fields(db, body.block_id or subnet.block_id),
            stored=subnet.custom_fields,
            creating=False,
        )

    # A recount takes the audit-chain lock before it writes the subnet
    # (``_lock_for_recount``), so this edit does too. What a moved gateway or
    # the automatic rows write comes before it: their address rows, then the
    # zones of their PTRs (``app.services.lock_order``).
    if manages_gateway_row or body.manage_auto_addresses is not None:
        touched_rows: list[ColumnElement[bool]] = [IPAddress.status.in_(("network", "broadcast"))]
        if old_gateway_row is not None:
            touched_rows.append(IPAddress.id == old_gateway_row.id)
        if manages_gateway_row and body.gateway is not None:
            touched_rows.append(IPAddress.address == str(ipaddress.ip_address(body.gateway)))
        await db.execute(
            select(IPAddress.id)
            .where(IPAddress.subnet_id == subnet.id, or_(*touched_rows))
            .order_by(IPAddress.id)
            .with_for_update()
        )
        await lock_zone_rows(db, await zone_ids_for_subnets(db, [subnet.id]))
    await lock_audit_chain(db)
    before = await lock_stored_values(db, subnet)
    exclude_fields = {
        "manage_auto_addresses",
        "dns_group_ids",
        "dns_zone_id",
        "dns_additional_zone_ids",
        "dns_inherit_settings",
        "dhcp_server_group_id",
        "dhcp_inherit_settings",
        # decom_date is nullable and operators must be able to CLEAR it
        # (set to null). model_dump(exclude_none=True) silently drops a
        # null, so handle it explicitly through the model_fields_set
        # block below — same pattern as the DNS / DHCP fields.
        "decom_date",
        # Other nullable columns that exclude_none would strip on a clear,
        # applied explicitly below so a null actually clears them (#502).
        "gateway",
        "customer_id",
        "site_id",
        "ddns_domain_override",
        "ddns_ttl",
        "show_free_ranges",  # #2137 — null restores the default
        # #2474 — the Edit dialog's "clear" for these three sends null.
        "vxlan_id",
        "subnet_role",
        "vlan_ref_id",
        "vlan_id",
    }
    changes = body.model_dump(exclude_none=True, exclude=exclude_fields)
    for field, value in changes.items():
        setattr(subnet, field, value)
    # Handle DNS fields explicitly so boolean False and explicit null are preserved
    dns_fields = {"dns_group_ids", "dns_zone_id", "dns_additional_zone_ids", "dns_inherit_settings"}
    for field in dns_fields & body.model_fields_set:
        setattr(subnet, field, getattr(body, field))
    # Same treatment for DHCP fields.
    dhcp_fields = {"dhcp_server_group_id", "dhcp_inherit_settings"}
    for field in dhcp_fields & body.model_fields_set:
        setattr(subnet, field, getattr(body, field))

    # spatiumddi#1065 / #1066 — an opt-in or a binding sent for THIS subnet
    # makes the subnet's own settings the effective ones, the same rule
    # create_subnet applies: ``ddns_enabled: true`` turns DDNS inheritance
    # off, a primary ``dns_zone_id`` turns DNS inheritance off. Until now a
    # PUT of the form's body (the flag, no toggle) or of a GET body with the
    # flag flipped was stored with inheritance still on and changed nothing;
    # the response now shows the flag cleared. A ``false`` is not an opt-in
    # and a null zone is not a binding — neither touches inheritance, so
    # ``{"ddns_inherit_settings": true}`` on its own still re-inherits.
    if body.ddns_enabled is True:
        subnet.ddns_inherit_settings = False
    if body.dns_zone_id:
        subnet.dns_inherit_settings = False

    # Planned decommission date (issue #46). Explicitly applied (not via
    # the exclude_none dump) so an operator CAN clear it back to null.
    if "decom_date" in body.model_fields_set:
        subnet.decom_date = body.decom_date

    # Nullable scalars/FKs the operator must be able to clear (#502) — same
    # explicit model_fields_set treatment as decom_date, because exclude_none
    # drops a null and the clear would otherwise be a silent no-op.
    for _field in (
        "gateway",
        "customer_id",
        "site_id",
        "ddns_domain_override",
        "ddns_ttl",
        "show_free_ranges",
        "vxlan_id",
        "subnet_role",
        "vlan_ref_id",
        "vlan_id",
    ):
        if _field in body.model_fields_set:
            setattr(subnet, _field, getattr(body, _field))

    # A moved gateway is reserved the way create_subnet reserves a new subnet's
    # gateway, so Next available never offers it to a host (#3317, the third
    # path after Resize #2413 and the import #2979). The old default "Gateway"
    # row is retired with its PTR; a renamed / DNS-bearing / owned one is the
    # operator's and is kept, as is a reserved row already at the new address.
    # #6149 — every address this edit removes gets its own delete row, added
    # with the subnet's below, after the last zone write (#3503).
    removed_address_audits: list[AuditLog] = []
    if manages_gateway_row:
        # The row before the zones the sync locks (``lock_order``, #3723):
        # deleting it last took them the other way round from a zone delete.
        if old_gateway_row is not None and await lock_if_still_there(db, old_gateway_row):
            await _sync_dns_record(db, old_gateway_row, subnet, action="delete")
            removed_address_audits.append(address_delete_audit(current_user, old_gateway_row))
            await db.delete(old_gateway_row)
            await db.flush()
        if subnet.gateway:
            gw_row = await add_gateway_row(
                db,
                subnet,
                str(subnet.gateway),
                created_by_user_id=current_user.id,
                user=current_user,
            )
            if gw_row is not None:
                # Same as create_subnet: the placeholder's PTR (spatiumddi#1150).
                await _sync_dns_record(db, gw_row, subnet, backfill_reverse_zone=False)
        await db.flush()
        await _update_utilization(db, subnet.id)

    # Handle add/remove of auto-created network/broadcast/gateway records.
    # Kubernetes-semantics subnets (pod / service CIDRs) are routed
    # overlays without LAN broadcasts — skip the add path so the
    # operator can't accidentally stamp placeholder rows on them. A multicast
    # subnet holds stream identities, not endpoints, so it takes none either
    # (``has_boundary_rows``, #5833); removing stray ones is still allowed.
    if body.manage_auto_addresses is not None and not subnet.kubernetes_semantics:
        net = _parse_network(str(subnet.network))
        # Version-aware threshold (see create_subnet, #506): v4 /31+/32 and v6
        # /127+/128 have no network/broadcast pseudo-rows.
        is_v6 = isinstance(net, ipaddress.IPv6Network)
        if net.prefixlen < (127 if is_v6 else 31):
            auto_statuses = {"network", "broadcast"}
            # Locked, so of two concurrent removals only one sees each row.
            existing_result = await db.execute(
                select(IPAddress)
                .where(
                    IPAddress.subnet_id == subnet.id,
                    IPAddress.status.in_(auto_statuses),
                )
                .order_by(IPAddress.id)
                .with_for_update()
            )
            existing_auto = existing_result.scalars().all()

            if body.manage_auto_addresses is False:
                # Add: create records that are missing
                if not has_boundary_rows(net, subnet.kind):
                    raise HTTPException(
                        status_code=422,
                        detail="A multicast subnet has no network / broadcast records.",
                    )
                existing_addrs = {str(a.address) for a in existing_auto}
                if str(net.network_address) not in existing_addrs:
                    db.add(
                        IPAddress(
                            subnet_id=subnet.id,
                            address=str(net.network_address),
                            status="network",
                            description="Network address",
                            created_by_user_id=current_user.id,
                        )
                    )
                # IPv6 has no broadcast — skip.
                if not is_v6 and str(net.broadcast_address) not in existing_addrs:
                    db.add(
                        IPAddress(
                            subnet_id=subnet.id,
                            address=str(net.broadcast_address),
                            status="broadcast",
                            description="Broadcast address",
                            created_by_user_id=current_user.id,
                        )
                    )
                await db.flush()
                await _update_utilization(db, subnet.id)
            else:
                # Remove: permanently delete network/broadcast records
                for addr in existing_auto:
                    removed_address_audits.append(address_delete_audit(current_user, addr))
                    await db.delete(addr)
                await db.flush()
                await _update_utilization(db, subnet.id)

    db.add_all(removed_address_audits)
    # ``manage_auto_addresses`` is not a column (it adds or removes rows), so
    # it is noted beside the columns that moved.
    extra: dict[str, Any] = {}
    if body.manage_auto_addresses is not None:
        extra["manage_auto_addresses"] = body.manage_auto_addresses
    db.add(
        await _audit_row_update(
            db,
            current_user,
            "subnet",
            subnet,
            f"{subnet.network} ({subnet.name})",
            before,
            **extra,
        )
    )
    await db.flush()

    # Reparent: recalc utilization for both the old and the new block chains
    if old_block_id != subnet.block_id:
        await _update_block_utilization(db, old_block_id)
        await _update_block_utilization(db, subnet.block_id)

    # #2040 — the DHCP bundle reads this row (DNS servers + domain name for
    # RA, the DHCPv6 domain search and DHCPv4 option 15, VLAN + site for the E911 options), so
    # wake every group serving a scope here. Stashed now, published by the
    # router's ``wake_publishing`` after the commit below.
    collect_wake(*await dhcp_group_channels_for_subnets(db, [subnet.id]))

    # #6340 — read back before the commit: it frees the row for a delete.
    await db.flush()
    await db.refresh(subnet)
    subnet.warnings = await zone_provision_warnings(db, current_user)  # type: ignore[attr-defined]
    await db.commit()
    return subnet


async def _revoke_subnet_lease_mirrors(db: DB, subnet: Subnet) -> int:
    """#428 — on subnet delete, revoke the DDNS records published for the
    subnet's DHCP-lease mirrors and drop the transient mirror rows. Returns
    the count revoked. Best-effort per row: a DNS-revoke hiccup must not
    block the delete (the backstop / next reconcile cleans residue). A mirror
    a person has hung something on stays with the subnet, as a typed address
    does, for the restore to bring back (#6952).

    #3617: the mirror rows are locked by id, then every zone the delete may
    write, in id order, before any revoke: one revoke per row took the zones
    one address at a time, out of id order. The caller locks the scopes'
    lease rows before this (``app.services.lock_order``)."""
    from app.services.dns.ddns import revoke_ddns_for_lease  # noqa: PLC0415
    from app.services.lock_order import lock_zones_for_subnets  # noqa: PLC0415

    rows = (
        (
            await db.execute(
                select(IPAddress)
                .where(
                    IPAddress.subnet_id == subnet.id,
                    IPAddress.auto_from_lease.is_(True),
                    not_(kept_through_trash_clause()),
                )
                .order_by(IPAddress.id)
                .with_for_update()
            )
        )
        .scalars()
        .all()
    )
    await lock_zones_for_subnets(db, [subnet.id])
    # #3186 — their records a zone deleted earlier took into its batch go too.
    await purge_trashed_address_records(db, [row.id for row in rows])
    revoked = 0
    for row in rows:
        try:
            await revoke_ddns_for_lease(db, subnet=subnet, ipam_row=row)
        except Exception as exc:  # noqa: BLE001 — never block the delete
            logger.warning(
                "subnet_delete_ddns_revoke_failed",
                subnet_id=str(subnet.id),
                ip=str(row.address),
                error=str(exc),
            )
        await db.delete(row)
        revoked += 1
    return revoked


@router.delete("/subnets/{subnet_id}", status_code=status.HTTP_204_NO_CONTENT, response_model=None)
async def delete_subnet(
    subnet_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    request: Request,
    force: bool = False,
    permanent: bool = False,
) -> Any:
    """Delete a subnet.

    Default soft-delete stamps the subnet (and its DHCP scopes) under one
    batch UUID. The ``force`` query param keeps the legacy
    "skip the non-empty check" semantic for the hard-delete path.
    ``permanent=true`` runs the legacy hard-delete path; soft-delete is
    additive — non-emptiness doesn't block it because the operator can
    always restore on second thought.

    Two-person approval (#62): when the ``governance.approvals`` module is on
    and a ``delete:subnet`` policy matches, returns ``202`` with a pending
    change-request (the ``force`` / ``permanent`` flags are frozen so the
    approved replay takes the identical branch). Otherwise executes inline via
    ``operation.apply`` — same logic, side effects, audit, and 204 as before.
    """
    _require_type_write(current_user, "subnet", "delete")
    op = get_operation("delete_subnet")
    assert op is not None  # registered at import
    args = DeleteSubnetArgs(subnet_id=subnet_id, force=force, permanent=permanent)
    pending = await gate_or_execute(db, current_user, request, operation=op, args=args)
    if pending is not None:
        return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content=pending.as_dict())
    await op.apply(db, current_user, args)
    return None


# ── Subnet + Block Resize (grow-only) ─────────────────────────────────────────
#
# Two endpoints per resource: ``/resize/preview`` (read-only blast-radius
# calculator) and ``/resize`` (commit under an advisory lock). The heavy
# lifting lives in ``app.services.ipam.resize``; handlers stay thin — parse
# the request, call the service, write the audit, commit, return.


class _ResizePlaceholderRow(BaseModel):
    ip: str
    hostname: str


class SubnetResizePreviewRequest(BaseModel):
    new_cidr: str
    # Included on preview so the service can surface a conflict when the
    # user asks to move the gateway on a CIDR with no usable host range
    # (/31/32/127/128). The UI forwards its checkbox state so "commit is
    # disabled because the ask is impossible" is visible before commit.
    move_gateway_to_first_usable: bool = False


class SubnetResizePreviewResponse(BaseModel):
    old_cidr: str
    new_cidr: str
    network_address_shifts: bool
    old_network_ip: str
    new_network_ip: str
    old_broadcast_ip: str | None
    new_broadcast_ip: str | None
    total_ips_before: int = Field(description=_COUNT_DESC)
    total_ips_after: int = Field(description=_COUNT_DESC)
    total_ips_before_exact: str = Field(description=_EXACT_DESC)
    total_ips_after_exact: str = Field(description=_EXACT_DESC)
    gateway_current: str | None
    gateway_suggested_new_first_usable: str | None
    placeholders_default_named: list[_ResizePlaceholderRow]
    placeholders_renamed: list[_ResizePlaceholderRow]
    affected_ip_addresses_total: int
    affected_dhcp_scopes: int
    affected_dhcp_pools: int
    affected_dhcp_static_assignments: int
    affected_dns_records_auto: int
    affected_active_leases: int
    reverse_zones_existing: list[str]
    reverse_zones_will_be_created: list[str]
    conflicts: list[dict[str, str]]
    warnings: list[str]


class SubnetResizeCommitRequest(BaseModel):
    new_cidr: str
    move_gateway_to_first_usable: bool = False
    replace_default_placeholders: bool = True


class SubnetResizeCommitResponse(BaseModel):
    subnet: SubnetResponse
    old_cidr: str
    new_cidr: str
    placeholders_deleted: int
    placeholders_created: int
    dhcp_servers_notified: int
    summary: list[str]


class BlockResizePreviewRequest(BaseModel):
    new_cidr: str


class _BlockResizeChildRow(BaseModel):
    id: str
    network: str
    name: str


class BlockResizePreviewResponse(BaseModel):
    old_cidr: str
    new_cidr: str
    network_address_shifts: bool
    old_network_ip: str
    new_network_ip: str
    total_ips_before: int = Field(description=_COUNT_DESC)
    total_ips_after: int = Field(description=_COUNT_DESC)
    total_ips_before_exact: str = Field(description=_EXACT_DESC)
    total_ips_after_exact: str = Field(description=_EXACT_DESC)
    child_blocks_count: int
    child_blocks: list[_BlockResizeChildRow]
    child_subnets_count: int
    child_subnets: list[_BlockResizeChildRow]
    descendant_ip_addresses_total: int
    conflicts: list[dict[str, str]]
    warnings: list[str]


class BlockResizeCommitRequest(BaseModel):
    new_cidr: str


class BlockResizeCommitResponse(BaseModel):
    block: IPBlockResponse
    old_cidr: str
    new_cidr: str
    summary: list[str]


@router.post(
    "/subnets/{subnet_id}/resize/preview",
    response_model=SubnetResizePreviewResponse,
)
@read_only_post
async def resize_subnet_preview(
    subnet_id: uuid.UUID,
    body: SubnetResizePreviewRequest,
    current_user: CurrentUser,
    db: DB,
) -> SubnetResizePreviewResponse:
    _require_type_write(current_user, "subnet")
    from app.services.ipam.resize import ResizeConflict, preview_subnet_resize

    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    _enforce_subnet_token_scope(current_user, subnet_id, "write")
    preview = await preview_subnet_resize(
        db,
        subnet,
        body.new_cidr,
        move_gateway_to_first_usable=body.move_gateway_to_first_usable,
        current_user=current_user,
    )
    refusal = await _resize_parent_refusal(db, current_user, subnet.block_id)
    if refusal is not None:
        preview.conflicts.insert(0, ResizeConflict(type="permission", detail=refusal))
        if _token_subnet_scope_uuids(current_user) is not None:
            # A subnet-bound token cannot commit any resize, and the other
            # conflicts name whatever else the IP space holds under the CIDR
            # it asked about: answer with the refusal alone.
            del preview.conflicts[1:]
            preview.reverse_zones_existing = []
            preview.reverse_zones_will_be_created = []
    return SubnetResizePreviewResponse(
        old_cidr=preview.old_cidr,
        new_cidr=preview.new_cidr,
        network_address_shifts=preview.network_address_shifts,
        old_network_ip=preview.old_network_ip,
        new_network_ip=preview.new_network_ip,
        old_broadcast_ip=preview.old_broadcast_ip,
        new_broadcast_ip=preview.new_broadcast_ip,
        total_ips_before=_int64_count(preview.total_ips_before),
        total_ips_after=_int64_count(preview.total_ips_after),
        total_ips_before_exact=str(preview.total_ips_before),
        total_ips_after_exact=str(preview.total_ips_after),
        gateway_current=preview.gateway_current,
        gateway_suggested_new_first_usable=preview.gateway_suggested_new_first_usable,
        placeholders_default_named=[
            _ResizePlaceholderRow(**p) for p in preview.placeholders_default_named
        ],
        placeholders_renamed=[_ResizePlaceholderRow(**p) for p in preview.placeholders_renamed],
        affected_ip_addresses_total=preview.affected_ip_addresses_total,
        affected_dhcp_scopes=preview.affected_dhcp_scopes,
        affected_dhcp_pools=preview.affected_dhcp_pools,
        affected_dhcp_static_assignments=preview.affected_dhcp_static_assignments,
        affected_dns_records_auto=preview.affected_dns_records_auto,
        affected_active_leases=preview.affected_active_leases,
        reverse_zones_existing=preview.reverse_zones_existing,
        reverse_zones_will_be_created=preview.reverse_zones_will_be_created,
        conflicts=[{"type": c.type, "detail": c.detail} for c in preview.conflicts],
        warnings=preview.warnings,
    )


@router.post("/subnets/{subnet_id}/resize", response_model=SubnetResizeCommitResponse)
async def resize_subnet_commit(
    subnet_id: uuid.UUID,
    body: SubnetResizeCommitRequest,
    current_user: CurrentUser,
    db: DB,
) -> SubnetResizeCommitResponse:
    _require_type_write(current_user, "subnet")
    from app.services.ipam.resize import ResizeError, commit_subnet_resize

    await lock_ipam_restructure(db, subnet_ids=[subnet_id], write_lock=True)  # #6448
    await lock_subnet_allocation(db, subnet_id)  # #6334: after the gates above
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    _enforce_subnet_token_scope(current_user, subnet_id, "write")
    await _require_resize_parent_write(db, current_user, subnet.block_id)

    old_snapshot = {
        "network": str(subnet.network),
        "gateway": str(subnet.gateway) if subnet.gateway else None,
        "total_ips": subnet.total_ips,
    }

    try:
        result = await commit_subnet_resize(
            db,
            subnet,
            body.new_cidr,
            move_gateway_to_first_usable=body.move_gateway_to_first_usable,
            replace_default_placeholders=body.replace_default_placeholders,
            current_user=current_user,
        )
    except ResizeError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    db.add(
        _audit(
            current_user,
            "resize",
            "subnet",
            str(subnet.id),
            f"{result.old_cidr} → {result.new_cidr}",
            old_value=old_snapshot,
            new_value={
                "network": result.new_cidr,
                "gateway": str(subnet.gateway) if subnet.gateway else None,
                "total_ips": subnet.total_ips,
                "reason": "user_resize",
                "placeholders_deleted": result.placeholders_deleted,
                "placeholders_created": result.placeholders_created,
                "dhcp_servers_notified": result.dhcp_servers_notified,
            },
        )
    )

    await db.commit()
    await db.refresh(subnet)
    subnet.warnings = await zone_provision_warnings(db, current_user)  # type: ignore[attr-defined]
    return SubnetResizeCommitResponse(
        subnet=SubnetResponse.model_validate(subnet),
        old_cidr=result.old_cidr,
        new_cidr=result.new_cidr,
        placeholders_deleted=result.placeholders_deleted,
        placeholders_created=result.placeholders_created,
        dhcp_servers_notified=result.dhcp_servers_notified,
        summary=result.summary,
    )


@router.post(
    "/blocks/{block_id}/resize/preview",
    response_model=BlockResizePreviewResponse,
)
@read_only_post
async def resize_block_preview(
    block_id: uuid.UUID,
    body: BlockResizePreviewRequest,
    current_user: CurrentUser,
    db: DB,
) -> BlockResizePreviewResponse:
    _require_type_write(current_user, "ip_block")
    from app.services.ipam.resize import ResizeConflict, preview_block_resize

    block = await db.get(IPBlock, block_id)
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP block not found")
    preview = await preview_block_resize(db, block, body.new_cidr)
    refusal = await _resize_parent_refusal(db, current_user, block.parent_block_id)
    if refusal is not None:
        preview.conflicts.insert(0, ResizeConflict(type="permission", detail=refusal))
    return BlockResizePreviewResponse(
        old_cidr=preview.old_cidr,
        new_cidr=preview.new_cidr,
        network_address_shifts=preview.network_address_shifts,
        old_network_ip=preview.old_network_ip,
        new_network_ip=preview.new_network_ip,
        total_ips_before=_int64_count(preview.total_ips_before),
        total_ips_after=_int64_count(preview.total_ips_after),
        total_ips_before_exact=str(preview.total_ips_before),
        total_ips_after_exact=str(preview.total_ips_after),
        child_blocks_count=preview.child_blocks_count,
        child_blocks=[_BlockResizeChildRow(**c) for c in preview.child_blocks],
        child_subnets_count=preview.child_subnets_count,
        child_subnets=[_BlockResizeChildRow(**c) for c in preview.child_subnets],
        descendant_ip_addresses_total=preview.descendant_ip_addresses_total,
        conflicts=[{"type": c.type, "detail": c.detail} for c in preview.conflicts],
        warnings=preview.warnings,
    )


@router.post("/blocks/{block_id}/resize", response_model=BlockResizeCommitResponse)
async def resize_block_commit(
    block_id: uuid.UUID,
    body: BlockResizeCommitRequest,
    current_user: CurrentUser,
    db: DB,
) -> BlockResizeCommitResponse:
    _require_type_write(current_user, "ip_block")
    from app.services.ipam.resize import ResizeError, commit_block_resize

    await lock_ipam_restructure(db, block_ids=[block_id], write_lock=True)  # #6448
    block = await db.get(IPBlock, block_id)
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP block not found")

    await _require_resize_parent_write(db, current_user, block.parent_block_id)

    old_snapshot = {"network": str(block.network)}

    try:
        result = await commit_block_resize(db, block, body.new_cidr, current_user=current_user)
    except ResizeError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    db.add(
        _audit(
            current_user,
            "resize",
            "ip_block",
            str(block.id),
            f"{result.old_cidr} → {result.new_cidr}",
            old_value=old_snapshot,
            new_value={"network": result.new_cidr, "reason": "user_resize"},
        )
    )

    await db.commit()
    await db.refresh(block)
    return BlockResizeCommitResponse(
        block=IPBlockResponse.model_validate(block),
        old_cidr=result.old_cidr,
        new_cidr=result.new_cidr,
        summary=result.summary,
    )


# ── Block move (issue #27) ────────────────────────────────────────────────────
#
# Operator-driven relocation of an IPBlock + everything under it
# (descendant blocks, subnets, addresses) into a different IPSpace.
# Two endpoints mirroring the resize shape:
#   POST /blocks/{id}/move/preview  — pure read, returns a MovePlan
#   POST /blocks/{id}/move/commit   — typed-CIDR-confirmed rewrite
#
# Service layer in ``app.services.ipam.block_move`` does the heavy
# lifting (descendant walk, integration-owner detection, target-side
# overlap re-check, advisory lock); the handlers parse / call /
# audit / commit.


class _MoveIntegrationBlocker(BaseModel):
    kind: str
    resource_id: str
    network: str
    integration: str


class BlockMovePreviewRequest(BaseModel):
    target_space_id: uuid.UUID
    target_parent_id: uuid.UUID | None = None


class BlockMovePreviewResponse(BaseModel):
    block_id: str
    block_network: str
    source_space_id: str
    target_space_id: str
    target_parent_id: str | None
    descendant_blocks_count: int
    # Child blocks in the Trash: they move too, but are not in the count above.
    descendant_blocks_trashed: int = 0
    descendant_subnets_count: int
    descendant_ip_addresses_total: int
    # Active subnet holds that move with the block (#5997).
    active_holds_count: int = 0
    reparent_chain_block_ids: list[str]
    integration_blockers: list[_MoveIntegrationBlocker]
    warnings: list[str]


class BlockMoveCommitRequest(BaseModel):
    target_space_id: uuid.UUID
    target_parent_id: uuid.UUID | None = None
    confirmation_cidr: str


class BlockMoveCommitResponse(BaseModel):
    block: IPBlockResponse
    source_space_id: str
    target_space_id: str
    target_parent_id: str | None
    blocks_moved: int
    subnets_moved: int
    addresses_in_moved_subtree: int
    reparented_block_ids: list[str]
    holds_moved: int = 0


async def _require_move_target_write(
    current_user: User, db: AsyncSession, block: IPBlock, target_parent_id: uuid.UUID | None
) -> None:
    """A block move into a parent needs ``write`` on that parent (#3425); a move
    to a space's top level has no parent block to check. A parent that does not
    exist falls through to the service's own 404."""
    if target_parent_id is None:
        return
    parent = await db.get(IPBlock, target_parent_id)
    if parent is not None:
        require_target_block_write(current_user, parent)


@router.post(
    "/blocks/{block_id}/move/preview",
    response_model=BlockMovePreviewResponse,
)
@read_only_post
async def move_block_preview(
    block_id: uuid.UUID,
    body: BlockMovePreviewRequest,
    current_user: CurrentUser,
    db: DB,
) -> BlockMovePreviewResponse:
    _require_type_write(current_user, "ip_block")
    from app.services.ipam.block_move import BlockMoveError, preview_move

    block = await db.get(IPBlock, block_id)
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP block not found")
    await _require_move_target_write(current_user, db, block, body.target_parent_id)
    try:
        plan = await preview_move(
            db,
            block,
            body.target_space_id,
            body.target_parent_id,
            name_tenants=is_effective_superadmin(current_user),
        )
    except BlockMoveError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    # The Trash is left out of the count (#3922), as Resize's preview does
    # (#3710); the commit still moves those blocks, so they are reported apart.
    live_descendants = 0
    if plan.descendant_block_ids:
        live_descendants = (
            await db.execute(
                select(func.count())
                .select_from(IPBlock)
                .where(IPBlock.id.in_([uuid.UUID(b) for b in plan.descendant_block_ids]))
            )
        ).scalar_one()
    return BlockMovePreviewResponse(
        block_id=plan.block_id,
        block_network=plan.block_network,
        source_space_id=plan.source_space_id,
        target_space_id=plan.target_space_id,
        target_parent_id=plan.target_parent_id,
        descendant_blocks_count=live_descendants,
        descendant_blocks_trashed=len(plan.descendant_block_ids) - live_descendants,
        descendant_subnets_count=len(plan.descendant_subnet_ids),
        descendant_ip_addresses_total=plan.descendant_ip_count,
        active_holds_count=len(plan.hold_ids),
        reparent_chain_block_ids=plan.reparent_chain_block_ids,
        integration_blockers=[
            _MoveIntegrationBlocker(
                kind=b.kind,
                resource_id=b.resource_id,
                network=b.network,
                integration=b.integration,
            )
            for b in plan.integration_blockers
        ],
        warnings=plan.warnings,
    )


@router.post("/blocks/{block_id}/move/commit", response_model=BlockMoveCommitResponse)
async def move_block_commit(
    block_id: uuid.UUID,
    body: BlockMoveCommitRequest,
    current_user: CurrentUser,
    db: DB,
) -> BlockMoveCommitResponse:
    _require_type_write(current_user, "ip_block")
    from app.services.ipam.block_move import BlockMoveError, commit_move

    # #6448 — the source space's creates and deletes, and the target's.
    await lock_ipam_restructure(
        db, block_ids=[block_id], space_ids=[body.target_space_id], write_lock=True
    )
    block = await db.get(IPBlock, block_id)
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP block not found")

    await _require_move_target_write(current_user, db, block, body.target_parent_id)
    old_space_id = str(block.space_id)
    old_parent_id = str(block.parent_block_id) if block.parent_block_id else None

    try:
        result = await commit_move(
            db,
            block,
            body.target_space_id,
            body.target_parent_id,
            body.confirmation_cidr,
        )
    except BlockMoveError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    db.add(
        _audit(
            current_user,
            "move",
            "ip_block",
            str(block.id),
            f"{block.network} → space {result.target_space_id}",
            old_value={
                "space_id": old_space_id,
                "parent_block_id": old_parent_id,
            },
            new_value={
                "space_id": result.target_space_id,
                "parent_block_id": result.target_parent_id,
                "blocks_moved": result.blocks_moved,
                "subnets_moved": result.subnets_moved,
                "addresses_in_moved_subtree": result.addresses_in_moved_subtree,
                "reparented_block_ids": result.reparented_block_ids,
                "holds_moved": result.holds_moved,
            },
        )
    )

    await db.commit()
    await db.refresh(block)
    return BlockMoveCommitResponse(
        block=IPBlockResponse.model_validate(block),
        source_space_id=result.source_space_id,
        target_space_id=result.target_space_id,
        target_parent_id=result.target_parent_id,
        blocks_moved=result.blocks_moved,
        subnets_moved=result.subnets_moved,
        addresses_in_moved_subtree=result.addresses_in_moved_subtree,
        reparented_block_ids=result.reparented_block_ids,
        holds_moved=result.holds_moved,
    )


# ── Free-space finder (Item 1) ────────────────────────────────────────────────
#
# POST /api/v1/ipam/spaces/{space_id}/find-free walks the space (or one
# block subtree) for unused CIDRs of the requested prefix length.
# Service layer in ``app.services.ipam.free_space``; router stays thin.


class FindFreeRequest(BaseModel):
    prefix_length: int
    address_family: int = 4
    count: int = 5
    min_free_addresses: int | None = None
    parent_block_id: uuid.UUID | None = None

    @field_validator("address_family")
    @classmethod
    def _af(cls, v: int) -> int:
        if v not in (4, 6):
            raise ValueError("address_family must be 4 or 6")
        return v

    @field_validator("count")
    @classmethod
    def _count(cls, v: int) -> int:
        if v < 1:
            raise ValueError("count must be >= 1")
        # Cap silently rather than raising — the service caps at 100 too;
        # we mirror it here so the schema documents the upper bound.
        return min(v, 100)

    @model_validator(mode="after")
    def _bounds(self) -> "FindFreeRequest":
        if self.address_family == 4 and not (8 <= self.prefix_length <= 30):
            raise ValueError(
                f"prefix_length must be between 8 and 30 for IPv4 (got {self.prefix_length})"
            )
        if self.address_family == 6 and not (8 <= self.prefix_length <= 126):
            raise ValueError(
                f"prefix_length must be between 8 and 126 for IPv6 (got {self.prefix_length})"
            )
        return self


class FindFreeCandidate(BaseModel):
    cidr: str
    parent_block_id: uuid.UUID
    parent_block_cidr: str
    free_addresses: int | None = Field(default=None, description=_COUNT_DESC)
    free_addresses_exact: str | None = Field(default=None, description=_EXACT_DESC)


class FindFreeResponse(BaseModel):
    candidates: list[FindFreeCandidate]
    summary: dict[str, Any] = {}


@router.post(
    "/spaces/{space_id}/find-free",
    response_model=FindFreeResponse,
)
@read_only_post
async def find_free_space_in_space(
    space_id: uuid.UUID,
    body: FindFreeRequest,
    current_user: CurrentUser,
    db: DB,
) -> FindFreeResponse:
    """Search an IPSpace for unused CIDRs of the requested prefix length.

    Returns up to ``count`` candidates (capped at 100). Empty space
    yields HTTP 200 with ``summary.warning="space has no blocks"``;
    the UI uses this for the "create a block first" nudge.
    """
    from app.services.ipam.free_space import find_free_space

    _refuse_container_scan_for_bound_token(current_user)
    space = await db.get(IPSpace, space_id)
    if space is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP space not found")

    # If the caller scoped to a specific block, validate it lives in
    # this space — otherwise an operator could leak space membership
    # across spaces by passing an arbitrary block UUID.
    if body.parent_block_id is not None:
        parent = await db.get(IPBlock, body.parent_block_id)
        if parent is None or parent.space_id != space_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="parent_block_id not found in this space",
            )

    result = await find_free_space(
        db,
        space_id=space_id,
        prefix_length=body.prefix_length,
        address_family=body.address_family,
        count=body.count,
        min_free_addresses=body.min_free_addresses,
        parent_block_id=body.parent_block_id,
    )
    return FindFreeResponse(
        candidates=[
            FindFreeCandidate(
                cidr=c.cidr,
                parent_block_id=c.parent_block_id,
                parent_block_cidr=c.parent_block_cidr,
                free_addresses=(
                    _int64_count(c.free_addresses) if c.free_addresses is not None else None
                ),
                free_addresses_exact=(
                    str(c.free_addresses) if c.free_addresses is not None else None
                ),
            )
            for c in result.candidates
        ],
        summary=result.summary,
    )


# ── Subnet split (Item 2) ─────────────────────────────────────────────────────
#
# POST /subnets/{id}/split/preview — pure read; per-child counters +
# structured conflicts.
# POST /subnets/{id}/split/commit — atomic mutation under advisory lock.


class _SplitChildResp(BaseModel):
    cidr: str
    allocations_count: int
    placeholders_default_named: int
    placeholders_renamed: int
    dhcp_scope_id: uuid.UUID | None
    dhcp_pool_count: int
    dhcp_static_count: int
    dns_record_count: int


class SplitSubnetPreviewRequest(BaseModel):
    new_prefix_length: int


class SplitSubnetPreviewResponse(BaseModel):
    parent_cidr: str
    new_prefix_length: int
    children: list[_SplitChildResp]
    conflicts: list[dict[str, str]]
    warnings: list[str]


class SplitSubnetCommitRequest(BaseModel):
    new_prefix_length: int
    confirm_cidr: str


class SplitSubnetCommitResponse(BaseModel):
    parent_cidr: str
    children: list[SubnetResponse]
    summary: list[str]


@router.post(
    "/subnets/{subnet_id}/split/preview",
    response_model=SplitSubnetPreviewResponse,
)
@read_only_post
async def split_subnet_preview(
    subnet_id: uuid.UUID,
    body: SplitSubnetPreviewRequest,
    current_user: CurrentUser,
    db: DB,
) -> SplitSubnetPreviewResponse:
    _require_type_write(current_user, "subnet")
    from app.services.ipam.subnet_dependents import may_name_wake_schedules
    from app.services.ipam.subnet_split import preview_subnet_split

    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")

    preview = await preview_subnet_split(
        db,
        subnet,
        body.new_prefix_length,
        name_wake_schedules=await may_name_wake_schedules(db, current_user),
    )
    return SplitSubnetPreviewResponse(
        parent_cidr=preview.parent_cidr,
        new_prefix_length=preview.new_prefix_length,
        children=[
            _SplitChildResp(
                cidr=c.cidr,
                allocations_count=c.allocations_count,
                placeholders_default_named=c.placeholders_default_named,
                placeholders_renamed=c.placeholders_renamed,
                dhcp_scope_id=c.dhcp_scope_id,
                dhcp_pool_count=c.dhcp_pool_count,
                dhcp_static_count=c.dhcp_static_count,
                dns_record_count=c.dns_record_count,
            )
            for c in preview.children
        ],
        conflicts=[{"type": c.type, "detail": c.detail} for c in preview.conflicts],
        warnings=preview.warnings,
    )


@router.post(
    "/subnets/{subnet_id}/split/commit",
    response_model=SplitSubnetCommitResponse,
)
async def split_subnet_commit(
    subnet_id: uuid.UUID,
    body: SplitSubnetCommitRequest,
    current_user: CurrentUser,
    db: DB,
) -> SplitSubnetCommitResponse:
    _require_type_write(current_user, "subnet")
    _refuse_bound_token_new_subnet(current_user)
    from app.services.ipam.subnet_split import SplitError, commit_subnet_split

    # #6396, #6448 — before the subnet is read and checked.
    await lock_ipam_restructure(db, subnet_ids=[subnet_id])
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")

    parent_snapshot = {
        "id": str(subnet.id),
        "network": str(subnet.network),
    }

    try:
        result = await commit_subnet_split(
            db,
            subnet,
            body.new_prefix_length,
            confirm_cidr=body.confirm_cidr,
            current_user=current_user,
        )
    except SplitError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    db.add(
        _audit(
            current_user,
            "split",
            "subnet",
            str(subnet_id),
            f"{result.parent_cidr} → {len(result.children)} child(ren)",
            old_value=parent_snapshot,
            new_value={
                "new_prefix_length": body.new_prefix_length,
                "children": [str(c.id) for c in result.children],
                "summary": result.summary,
            },
        )
    )
    await db.commit()
    for child in result.children:
        await db.refresh(child)
    return SplitSubnetCommitResponse(
        parent_cidr=result.parent_cidr,
        children=[SubnetResponse.model_validate(c) for c in result.children],
        summary=result.summary,
    )


# ── Subnet merge (Item 3) ─────────────────────────────────────────────────────


class _MergeSourceResp(BaseModel):
    id: uuid.UUID
    cidr: str


class MergeSubnetPreviewRequest(BaseModel):
    sibling_subnet_ids: list[uuid.UUID]


class MergeSubnetPreviewResponse(BaseModel):
    merged_cidr: str | None
    source_subnets: list[_MergeSourceResp]
    surviving_dhcp_scope_id: uuid.UUID | None
    conflicts: list[dict[str, str]]
    warnings: list[str]


class MergeSubnetCommitRequest(BaseModel):
    sibling_subnet_ids: list[uuid.UUID]
    confirm_cidr: str


class MergeSubnetCommitResponse(BaseModel):
    merged_subnet: SubnetResponse
    deleted_subnet_ids: list[uuid.UUID]
    summary: list[str]


def _require_merge_sources_writable(
    user: Any, subnet_id: uuid.UUID, sibling_ids: list[uuid.UUID]
) -> None:
    """403 unless the caller may write EVERY subnet a merge names.

    The path subnet and each id in the body get the same per-subnet RBAC check
    and token-binding check, before any of them is loaded, and a refusal is
    one fixed answer whether the id is forbidden or does not exist, so the
    preview cannot be used to probe ids."""
    for sid in dict.fromkeys([subnet_id, *sibling_ids]):
        if not user_has_permission(user, "write", "subnet", sid) or not token_scope_allows(
            user, "subnet", sid, "write"
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Permission denied: need 'write' on every subnet named in the merge",
            )


@router.post(
    "/subnets/{subnet_id}/merge/preview",
    response_model=MergeSubnetPreviewResponse,
)
@read_only_post
async def merge_subnet_preview(
    subnet_id: uuid.UUID,
    body: MergeSubnetPreviewRequest,
    current_user: CurrentUser,
    db: DB,
) -> MergeSubnetPreviewResponse:
    _require_type_write(current_user, "subnet")
    _require_merge_sources_writable(current_user, subnet_id, body.sibling_subnet_ids)
    from app.services.ipam.subnet_dependents import may_name_wake_schedules
    from app.services.ipam.subnet_merge import preview_subnet_merge

    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")

    preview = await preview_subnet_merge(
        db,
        subnet,
        body.sibling_subnet_ids,
        name_wake_schedules=await may_name_wake_schedules(db, current_user),
        current_user=current_user,
    )
    return MergeSubnetPreviewResponse(
        merged_cidr=preview.merged_cidr,
        source_subnets=[_MergeSourceResp(id=s.id, cidr=s.cidr) for s in preview.source_subnets],
        surviving_dhcp_scope_id=preview.surviving_dhcp_scope_id,
        conflicts=[{"type": c.type, "detail": c.detail} for c in preview.conflicts],
        warnings=preview.warnings,
    )


@router.post(
    "/subnets/{subnet_id}/merge/commit",
    response_model=MergeSubnetCommitResponse,
)
async def merge_subnet_commit(
    subnet_id: uuid.UUID,
    body: MergeSubnetCommitRequest,
    current_user: CurrentUser,
    db: DB,
) -> MergeSubnetCommitResponse:
    _require_type_write(current_user, "subnet")
    _require_merge_sources_writable(current_user, subnet_id, body.sibling_subnet_ids)
    _refuse_bound_token_new_subnet(current_user)
    from app.services.ipam.subnet_merge import MergeError, commit_subnet_merge

    # #6396, #6448 — before the sources are read and checked.
    await lock_ipam_restructure(db, subnet_ids=[subnet_id, *body.sibling_subnet_ids])
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")

    target_snapshot = {
        "id": str(subnet.id),
        "network": str(subnet.network),
    }
    sources_snapshot = [str(subnet.id)] + [str(sid) for sid in body.sibling_subnet_ids]

    try:
        result = await commit_subnet_merge(
            db,
            subnet,
            body.sibling_subnet_ids,
            confirm_cidr=body.confirm_cidr,
            current_user=current_user,
        )
    except MergeError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    db.add(
        _audit(
            current_user,
            "merge",
            "subnet",
            str(result.merged_subnet.id),
            f"{len(sources_snapshot)} subnets → {body.confirm_cidr}",
            old_value={
                "target": target_snapshot,
                "source_ids": sources_snapshot,
            },
            new_value={
                "merged_cidr": body.confirm_cidr,
                "merged_subnet_id": str(result.merged_subnet.id),
                "deleted_subnet_ids": [str(i) for i in result.deleted_subnet_ids],
                "summary": result.summary,
            },
        )
    )
    await db.commit()
    await db.refresh(result.merged_subnet)
    return MergeSubnetCommitResponse(
        merged_subnet=SubnetResponse.model_validate(result.merged_subnet),
        deleted_subnet_ids=result.deleted_subnet_ids,
        summary=result.summary,
    )


# ── Subnet ↔ DNS sync (drift detection + reconcile) ───────────────────────────


class _DnsSyncMissingResp(BaseModel):
    ip_id: uuid.UUID
    ip_address: str
    hostname: str
    record_type: str
    expected_name: str
    expected_value: str
    zone_id: uuid.UUID
    zone_name: str
    # #6229 — publishing it gives the name one more address.
    name_taken: bool = False


class _DnsSyncMismatchResp(BaseModel):
    record_id: uuid.UUID
    ip_id: uuid.UUID
    ip_address: str
    record_type: str
    zone_id: uuid.UUID
    zone_name: str
    current_name: str
    current_value: str
    expected_name: str
    expected_value: str


class _DnsSyncStaleResp(BaseModel):
    record_id: uuid.UUID
    record_type: str
    zone_id: uuid.UUID
    zone_name: str
    name: str
    value: str
    reason: str
    # Live IPAM row the record hangs off; null for ``ip-deleted`` (#2101).
    ip_id: uuid.UUID | None = None


class _DnsSyncBlockedResp(BaseModel):
    ip_id: uuid.UUID
    ip_address: str
    hostname: str
    zone_id: uuid.UUID
    zone_name: str
    reason: str
    published_name: str | None = None


class _DnsSyncHeldBackResp(BaseModel):
    ip_id: uuid.UUID
    ip_address: str
    hostname: str
    # The address's host records exist and keep answering; False: they are not there.
    published: bool


class DnsSyncPreviewResponse(BaseModel):
    subnet_id: uuid.UUID
    forward_zone_id: uuid.UUID | None
    forward_zone_name: str | None
    reverse_zone_id: uuid.UUID | None
    reverse_zone_name: str | None
    # Every reverse zone the subnet's addresses resolve to, in address order:
    # a subnet wider than a /24 spans several (#1840). ``reverse_zone_id`` /
    # ``reverse_zone_name`` are the first of them. Empty on block/space scope.
    reverse_zone_names: list[str] = []
    # #1932 — why the subnet has no reverse zone when its DNS group runs a
    # cloud driver that has not opted in: its PTRs are skipped. Else null.
    reverse_zone_skipped_reason: str | None = None
    # #5661 — a reverse zone pinned to one view holds the PTRs of addresses
    # whose forward zone is served in every view: the other views get none.
    reverse_view_gap: str | None = None
    # #6882 — the reverse zones Sync DNS makes when it is applied, on every
    # scope: the console's Apply runs the reverse-zone backfill first.
    reverse_zones_to_create: list[str] = []
    # #6157 — zones of the scope an agentless DNS server does not have, and why.
    zone_warnings: list[str] = []
    missing: list[_DnsSyncMissingResp]
    mismatched: list[_DnsSyncMismatchResp]
    stale: list[_DnsSyncStaleResp]
    # #6090 — addresses whose name a CNAME holds. Listed, never applied.
    blocked: list[_DnsSyncBlockedResp] = []
    # #6134 — free addresses still carrying a client's MAC or DUID. Not drift:
    # the sync writes and deletes nothing for them.
    held_back: list[_DnsSyncHeldBackResp] = []


class DnsSyncRecordKey(BaseModel):
    ip_id: uuid.UUID
    record_type: str
    zone_id: uuid.UUID


class DnsSyncCommitRequest(BaseModel):
    """Lists of IP IDs and DNS record IDs the user wants to act on.
    Anything omitted is left alone — we never auto-fix the whole report.

    No record is created for an address the report lists under ``held_back``
    (free, and still carrying a released client's MAC or DUID): an ID of one
    in ``create_for_ip_ids`` is skipped and answered in ``errors``, and the
    rest of the request is applied."""

    create_for_ip_ids: list[uuid.UUID] = []
    update_record_ids: list[uuid.UUID] = []
    delete_stale_record_ids: list[uuid.UUID] = []
    # #2471 — missing rows the operator unticked. An address is re-synced
    # whole, so without this its A, extra-zone A and PTR were all written
    # when any one of its rows was ticked. A listed record is not written;
    # everything else behaves as before.
    skip_records: list[DnsSyncRecordKey] = []


class DnsSyncCommitResponse(BaseModel):
    created: int
    updated: int
    deleted: int
    errors: list[str]
    # #2577 — stale record IDs the request asked to delete that the scope's
    # own drift report does not list (another subnet's or space's orphan, a
    # record that is no longer stale, or one that does not exist). They are
    # ignored, never deleted, and listed here so a client can tell.
    skipped_stale_record_ids: list[uuid.UUID] = []


class DnsSyncSummaryResponse(BaseModel):
    """Compact drift counts — cheap to poll from the subnet header so the
    UI can flag "N records out of sync" without rendering the full
    per-row preview. Internally runs the same ``compute_subnet_dns_drift``
    as the preview endpoint."""

    subnet_id: uuid.UUID
    missing: int
    mismatched: int
    stale: int
    # #6205 — names held by a CNAME, the preview's ``blocked`` rows. Counted in
    # ``total`` and ``has_drift``: their records are not what IPAM says.
    blocked: int
    total: int
    has_drift: bool
    # #6134 — not part of ``total``: see ``DnsSyncPreviewResponse.held_back``.
    held_back: int = 0
    # As on the preview: why no drift does not mean the PTRs are all there.
    reverse_zone_skipped_reason: str | None = None
    reverse_view_gap: str | None = None
    reverse_zones_to_create: list[str] = []
    zone_warnings: list[str] = []


@router.get(
    "/subnets/{subnet_id}/dns-sync/summary",
    response_model=DnsSyncSummaryResponse,
)
async def dns_sync_summary(
    subnet_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> DnsSyncSummaryResponse:
    """Counts-only drift report for surfacing a "you have N stale records"
    banner on the subnet header without the per-row payload cost."""
    from app.services.dns.sync_check import compute_subnet_dns_drift  # noqa: PLC0415

    if await db.get(Subnet, subnet_id) is None:
        raise HTTPException(status_code=404, detail="Subnet not found")
    report = await compute_subnet_dns_drift(db, subnet_id)
    missing = len(report.missing)
    mismatched = len(report.mismatched)
    stale = len(report.stale)
    blocked = len(report.blocked)
    total = missing + mismatched + stale + blocked
    return DnsSyncSummaryResponse(
        subnet_id=subnet_id,
        missing=missing,
        mismatched=mismatched,
        stale=stale,
        blocked=blocked,
        total=total,
        has_drift=total > 0,
        held_back=len(report.held_back),
        reverse_zone_skipped_reason=report.reverse_zone_skipped_reason,
        reverse_view_gap=report.reverse_view_gap,
        reverse_zones_to_create=report.reverse_zones_to_create,
        zone_warnings=zone_not_on_server_messages(report.pending_zones, current_user),
    )


@router.get(
    "/subnets/{subnet_id}/dns-sync/preview",
    response_model=DnsSyncPreviewResponse,
)
async def dns_sync_preview(
    subnet_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> DnsSyncPreviewResponse:
    """Return a drift report comparing IPAM-expected DNS records to the actual
    rows in the DB. Read-only — does not push anything to BIND."""
    from app.services.dns.sync_check import compute_subnet_dns_drift

    if await db.get(Subnet, subnet_id) is None:
        raise HTTPException(status_code=404, detail="Subnet not found")
    report = await compute_subnet_dns_drift(db, subnet_id)
    return DnsSyncPreviewResponse(
        subnet_id=report.subnet_id,
        forward_zone_id=report.forward_zone_id,
        forward_zone_name=report.forward_zone_name,
        reverse_zone_id=report.reverse_zone_id,
        reverse_zone_name=report.reverse_zone_name,
        reverse_zone_names=report.reverse_zone_names,
        reverse_zone_skipped_reason=report.reverse_zone_skipped_reason,
        reverse_view_gap=report.reverse_view_gap,
        reverse_zones_to_create=report.reverse_zones_to_create,
        zone_warnings=zone_not_on_server_messages(report.pending_zones, current_user),
        missing=await _dns_sync_missing(db, report.missing),
        mismatched=[_DnsSyncMismatchResp(**m.__dict__) for m in report.mismatched],
        stale=[_DnsSyncStaleResp(**s.__dict__) for s in report.stale],
        blocked=[_DnsSyncBlockedResp(**b.__dict__) for b in report.blocked],
        held_back=[_DnsSyncHeldBackResp(**h.__dict__) for h in report.held_back],
    )


async def _dns_sync_missing(db: AsyncSession, missing: list[Any]) -> list[_DnsSyncMissingResp]:
    """The preview's missing records, marking the forward ones whose name is
    shared (#6229). A subnet or block given a DNS zone publishes its names here
    for the first time, so this is where two of them are first seen together."""
    rows = [_DnsSyncMissingResp(**item.__dict__) for item in missing]
    forward = {
        i: (row.ip_id, row.record_type, row.zone_id, row.expected_name)
        for i, row in enumerate(rows)
        if row.record_type in ("A", "AAAA")
    }
    if forward:
        taken = await taken_record_keys(db, list(forward.values()))
        for i, key in forward.items():
            rows[i].name_taken = key in taken
    return rows


def _stale_ids(report: Any) -> frozenset[uuid.UUID]:
    """The record IDs a drift report lists as stale (#2577)."""
    return frozenset(s.record_id for s in report.stale)


async def _dns_sync_lock_targets(
    db: AsyncSession,
    body: DnsSyncCommitRequest,
    *,
    allowed_stale_ids: Iterable[uuid.UUID] = (),
) -> tuple[set[uuid.UUID], set[uuid.UUID]]:
    """The ``ip_address`` rows and the extra ``dns_zone`` rows a
    :func:`_apply_dns_sync` of ``body`` may write (#3724), unlocked.

    Addresses: the ones it syncs (``create_for_ip_ids`` and the address each
    ticked record belongs to), the address a deleted stale record belongs to
    (whose DNS cache the delete clears), and every row whose
    ``dns_record_id`` names a record it deletes (``ON DELETE SET NULL``).
    Zones: the zones of the records it deletes, which an orphan's (no live
    address) are not found through any address."""
    from app.services.lock_order import address_ids_of_records  # noqa: PLC0415

    allowed = frozenset(allowed_stale_ids)
    delete_ids = [rid for rid in dict.fromkeys(body.delete_stale_record_ids) if rid in allowed]
    record_ids = sorted(set(body.update_record_ids) | set(delete_ids))
    addresses: set[uuid.UUID] = set(body.create_for_ip_ids)
    zones: set[uuid.UUID] = set()
    for i in range(0, len(record_ids), 1000):
        res = await db.execute(
            select(DNSRecord.ip_address_id, DNSRecord.zone_id).where(
                DNSRecord.id.in_(record_ids[i : i + 1000])
            )
        )
        for ip_id, zone_id in res.all():
            if ip_id is not None:
                addresses.add(ip_id)
            zones.add(zone_id)
    if record_ids:
        addresses |= await address_ids_of_records(db, record_ids)
    return addresses, zones


async def _lock_dns_sync_rows(
    db: AsyncSession,
    address_ids: Iterable[uuid.UUID],
    *,
    zone_ids: Iterable[uuid.UUID] = (),
    ddns: bool = False,
    restrict_subnet_id: uuid.UUID | None = None,
    gate_zones: bool = False,
) -> list[uuid.UUID]:
    """Lock a DNS sync's rows in the global order (#3724): ``address_ids``
    ascending, then every zone their syncs may write plus ``zone_ids``,
    ascending. Returns the address ids locked.

    ``_sync_dns_record`` locks an address's zones and then writes the
    address, so a sync of several addresses in one transaction held a zone
    while it wrote the next address, which a permanent zone delete (address
    rows, then the zone, #3691) could hold: 40P01. ``ddns`` adds each
    subnet's DDNS override zone (the lease re-apply publishes into it);
    ``restrict_subnet_id`` leaves out addresses the sync will not publish.

    ``gate_zones`` first takes, shared, the sync gate of every zone the rows
    may write (``lock_zone_gate``, before any row lock; the caller must hold
    none): a permanent zone delete takes it exclusive, so it queues ahead of
    the caller's next batch instead of losing to it at the commit boundary."""
    from app.services.lock_order import (  # noqa: PLC0415
        lock_zone_gate,
        zone_ids_for_addresses,
    )

    async def publishing_rows(
        ids: list[uuid.UUID], *, refresh: bool = False
    ) -> list[tuple[Subnet, IPAddress]]:
        subnets: dict[uuid.UUID, Subnet | None] = {}
        found: list[tuple[Subnet, IPAddress]] = []
        for i in range(0, len(ids), 1000):
            q = select(IPAddress).where(IPAddress.id.in_(ids[i : i + 1000]))
            if restrict_subnet_id is not None:
                q = q.where(IPAddress.subnet_id == restrict_subnet_id)
            if refresh:
                # Re-read under the lock: the rows are in the session already
                # from the unlocked pass, and may have changed since.
                q = q.execution_options(populate_existing=True)
            for ip in (await db.execute(q.order_by(IPAddress.id))).scalars().all():
                if ip.subnet_id not in subnets:
                    subnets[ip.subnet_id] = await db.get(Subnet, ip.subnet_id)
                sn = subnets[ip.subnet_id]
                if sn is not None:
                    found.append((sn, ip))
        return found

    wanted = sorted(set(address_ids))
    extra = list(zone_ids)
    if gate_zones:
        await lock_zone_gate(
            db,
            await zone_ids_for_addresses(
                db, publishing=await publishing_rows(wanted), ddns=ddns, extra_zone_ids=extra
            ),
            exclusive=False,
        )
    ordered = await lock_address_rows(db, wanted)
    await lock_zones_for_addresses(
        db,
        publishing=await publishing_rows(ordered, refresh=gate_zones),
        ddns=ddns,
        extra_zone_ids=extra,
    )
    return ordered


async def _apply_dns_sync(
    db: AsyncSession,
    body: DnsSyncCommitRequest,
    *,
    allowed_stale_ids: Iterable[uuid.UUID] = (),
    restrict_subnet_id: uuid.UUID | None = None,
    skipped_stale_out: list[uuid.UUID] | None = None,
    prelocked: bool = False,
) -> tuple[int, int, int, list[str]]:
    """Apply create/update/delete actions, looking up each IP's owning subnet
    on the fly. ``restrict_subnet_id`` scopes the create/update set to a
    single subnet (used by the per-subnet endpoint); aggregate endpoints
    leave it None.

    ``allowed_stale_ids`` is the stale set of the scope being synced, from
    its own drift report computed server-side: a stale ID the client sends
    is deleted only when that set also lists it (#2577). It defaults to
    empty, so a caller that does not pass one deletes nothing (fail closed).
    The client's list used to be trusted outright, so a commit could delete
    any auto-generated record in the install — another subnet's, another
    space's — by naming it. The rest are ignored rather than refused, so one
    record that stopped being stale between preview and commit does not
    fail the whole sync; they are appended to ``skipped_stale_out``.

    Every row it writes is locked first, addresses then zones
    (:func:`_lock_dns_sync_rows`, #3724); ``prelocked`` says the caller has
    already locked them (and maybe more) that way."""
    if not prelocked:
        lock_addresses, lock_zones = await _dns_sync_lock_targets(
            db, body, allowed_stale_ids=allowed_stale_ids
        )
        await _lock_dns_sync_rows(
            db, lock_addresses, zone_ids=lock_zones, restrict_subnet_id=restrict_subnet_id
        )
    created = 0
    updated = 0
    deleted = 0
    errors: list[str] = []

    allowed = frozenset(allowed_stale_ids)
    delete_ids = [rid for rid in dict.fromkeys(body.delete_stale_record_ids) if rid in allowed]
    skipped = [rid for rid in dict.fromkeys(body.delete_stale_record_ids) if rid not in allowed]
    if skipped:
        logger.warning(
            "dns_sync_stale_ids_outside_scope",
            skipped=len(skipped),
            restrict_subnet_id=str(restrict_subnet_id) if restrict_subnet_id else None,
        )
        if skipped_stale_out is not None:
            skipped_stale_out.extend(skipped)

    create_ids: set[uuid.UUID] = set(body.create_for_ip_ids)
    ip_ids_to_sync: set[uuid.UUID] = set(create_ids)
    skip_by_ip: dict[uuid.UUID, set[tuple[str, uuid.UUID | None]]] = {}
    for key in body.skip_records:
        skip_by_ip.setdefault(key.ip_id, set()).add((key.record_type, key.zone_id))
    ticked_ids = frozenset(body.update_record_ids)
    ticked_ip_ids: set[uuid.UUID] = set()
    if body.update_record_ids:
        rec_res = await db.execute(
            select(DNSRecord.id, DNSRecord.ip_address_id).where(
                DNSRecord.id.in_(body.update_record_ids)
            )
        )
        for _rid, ip_id in rec_res.all():
            if ip_id is not None:
                ticked_ip_ids.add(ip_id)
        ip_ids_to_sync |= ticked_ip_ids

    if ip_ids_to_sync:
        q = select(IPAddress).where(IPAddress.id.in_(ip_ids_to_sync))
        if restrict_subnet_id is not None:
            q = q.where(IPAddress.subnet_id == restrict_subnet_id)
        # Re-read: a row already in the session may have been set to Available
        # since it was loaded (the report, or the auto-sync's plan).
        ips = (await db.execute(q.execution_options(populate_existing=True))).scalars().all()
        # #6306 — the addresses the report holds back get no new record,
        # whatever the request names. A ticked record that exists is still
        # updated, as the report offers it; the sibling records the report
        # left out of ``missing`` are not written beside it.
        released = [ip for ip in ips if is_held_back(ip)]
        if released:
            from app.services.dns.sync_check import compute_subnet_dns_drift  # noqa: PLC0415
        for subnet_id in {ip.subnet_id for ip in released}:
            report = await compute_subnet_dns_drift(db, subnet_id)
            for ip_id, rtype, zone_id in report.held_back_records:
                skip_by_ip.setdefault(ip_id, set()).add((rtype, zone_id))
        for ip in released:
            if ip.id not in create_ids:
                continue
            errors.append(
                f"{ip.address}: no record created. The address is free and still carries "
                "a released client's MAC or DUID. Set it to Allocated to publish its name."
            )
            create_ids.discard(ip.id)
        held_only = {ip.id for ip in released} - ticked_ip_ids
        # One with no PTR gets none, in any zone: the report cannot list it
        # where the reverse zone is only created by the sync below.
        if released:
            with_ptr = set(
                (
                    await db.execute(
                        select(DNSRecord.ip_address_id).where(
                            DNSRecord.ip_address_id.in_([ip.id for ip in released]),
                            DNSRecord.auto_generated.is_(True),
                            DNSRecord.record_type == "PTR",
                        )
                    )
                )
                .scalars()
                .all()
            )
            for ip in released:
                if ip.id not in with_ptr:
                    skip_by_ip.setdefault(ip.id, set()).add(("PTR", None))
        # Cache subnets so we don't re-fetch per IP in the same subnet.
        subnet_cache: dict[uuid.UUID, Subnet | None] = {}
        wrote_ip_ids: set[uuid.UUID] = set()
        # #3081 — an address is re-synced whole, so every auto-generated
        # record it already has that the request does not name in
        # ``update_record_ids`` is held back: the operator unticked it (or
        # was never shown it), and Sync writes only what was ticked.
        existing_by_ip: dict[uuid.UUID, set[uuid.UUID]] = {}
        held_res = await db.execute(
            select(DNSRecord.id, DNSRecord.ip_address_id).where(
                DNSRecord.ip_address_id.in_(ip_ids_to_sync),
                DNSRecord.auto_generated.is_(True),
            )
        )
        for rid, rip in held_res.all():
            if rid not in ticked_ids:
                existing_by_ip.setdefault(rip, set()).add(rid)
        # Batch the forward/reverse ops per zone so an agentless Windows-DNS
        # primary takes one WinRM round trip per zone, matching the delete
        # branch below (issue #341).
        async with _batched_dns_ops(db) as flush_results:
            for ip in ips:
                if ip.id in held_only:
                    continue
                sn = subnet_cache.get(ip.subnet_id)
                if sn is None and ip.subnet_id not in subnet_cache:
                    sn = await db.get(Subnet, ip.subnet_id)
                    subnet_cache[ip.subnet_id] = sn
                if sn is None:
                    errors.append(f"{ip.address}: parent subnet missing")
                    continue
                try:
                    # #2072 — strict, so a name too long for its zone is
                    # reported in ``errors`` instead of counted as synced. The
                    # refusal comes before anything is written for this IP.
                    # #2104 — the address's own zone (#493), which the drift
                    # check judged it against. Passing none resolved the
                    # subnet's zone and moved a host the operator had put in
                    # another zone back into the subnet's.
                    # #2118 — an address whose own A / AAAA alias already
                    # serves its name is skipped there, not refused, so its
                    # missing PTR is still written.
                    # #2352 — count only an address the sync wrote for: ops
                    # queued in the batch collector. One whose records already
                    # exist as desired queues nothing and counts as unchanged.
                    collector = _dns_op_collector.get()
                    ops_before = len(collector) if collector is not None else 0
                    await _sync_dns_record(
                        db,
                        ip,
                        sn,
                        zone_id=await address_own_forward_zone_id(db, ip),
                        action="create",
                        strict=True,
                        skip_own_alias=True,
                        skip_create=frozenset(skip_by_ip.get(ip.id, ())),
                        skip_existing=frozenset(existing_by_ip.get(ip.id, ())),
                    )
                    held = getattr(ip, "_dns_cname_hold", None)
                    if held:
                        errors.append(f"{ip.address}: {held}")
                    if collector is not None and len(collector) == ops_before:
                        continue
                    wrote_ip_ids.add(ip.id)
                    if ip.id in create_ids:
                        created += 1
                    else:
                        updated += 1
                except HTTPException as exc:
                    errors.append(f"{ip.address}: {exc.detail}")
                except Exception as exc:
                    errors.append(f"{ip.address}: {exc}")
        # #1536 — a batched agentless op that came back ``failed`` was
        # invisible above: batch mode returns no op, so the loop counted the
        # IP as synced. Fold the flagged (primary forward create) failures
        # back in: the flush already un-stamped ``dns_record_id``; here the
        # IP must not count as created/updated and the failure is an error.
        failed_sync_ips: set[uuid.UUID] = set()
        for result in flush_results:
            fip = result.get("ip")
            op_row = result.get("op_row")
            if fip is None or getattr(op_row, "state", None) != "failed":
                continue
            if fip.id in failed_sync_ips:
                continue
            failed_sync_ips.add(fip.id)
            errors.append(
                f"{fip.address}: DNS create failed — "
                f"{getattr(op_row, 'last_error', None) or 'unknown'}"
            )
            if fip.id not in wrote_ip_ids:
                continue
            if fip.id in create_ids:
                created = max(0, created - 1)
            elif fip.id in ip_ids_to_sync:
                updated = max(0, updated - 1)

    if delete_ids:
        from app.services.dns.record_ops import (  # noqa: PLC0415
            enqueue_record_ops_batch,
        )

        stale_res = await db.execute(
            select(DNSRecord)
            .where(
                DNSRecord.id.in_(delete_ids),
                DNSRecord.auto_generated.is_(True),
            )
            .options(selectinload(DNSRecord.zone))
        )
        stale_records = list(stale_res.scalars().all())

        # #1554 re-check: a stale ID handed to us (by the auto-sync task
        # or a manual apply) may name a record owned by an integration
        # mirror, the DNS pool pipeline, or ACME — those are not IPAM
        # sync output and must never be deleted here, whatever the
        # report that produced the ID said.
        from app.services.integration_ownership import (  # noqa: PLC0415
            dns_record_owned_elsewhere,
        )

        stale_records = [r for r in stale_records if not dns_record_owned_elsewhere(r)]

        # Group by zone so each zone's primary server gets a single
        # batched driver call (critical for agentless Windows DNS — one
        # WinRM round trip per zone instead of one per record).
        by_zone: dict[uuid.UUID, list[DNSRecord]] = {}
        zones_by_id: dict[uuid.UUID, Any] = {}
        orphans: list[DNSRecord] = []  # records whose zone link is gone
        for rec in stale_records:
            if rec.zone is None:
                orphans.append(rec)
                continue
            by_zone.setdefault(rec.zone_id, []).append(rec)
            zones_by_id[rec.zone_id] = rec.zone

        # Preload every linked IP up front so cache invalidation below
        # doesn't fire N per-record fetches after the WinRM round trip.
        ip_ids = {rec.ip_address_id for rec in stale_records if rec.ip_address_id is not None}
        ips_by_id: dict[uuid.UUID, IPAddress] = {}
        if ip_ids:
            ips_res = await db.execute(select(IPAddress).where(IPAddress.id.in_(ip_ids)))
            ips_by_id = {ip.id: ip for ip in ips_res.scalars().all()}

        for zone_id, recs in by_zone.items():
            zone = zones_by_id[zone_id]
            ops = [
                {
                    "op": "delete",
                    "record": {
                        "record_id": str(r.id),
                        "name": r.name,
                        "type": r.record_type,
                        "value": r.value,
                        "ttl": r.ttl,
                    },
                }
                for r in recs
            ]
            try:
                op_rows = await enqueue_record_ops_batch(db, zone, ops)
            except Exception as exc:  # noqa: BLE001 — whole-batch failure
                errors.append(f"batch delete on {zone.name}: {exc}")
                continue

            # Honor per-op state. A failed wire op must NOT remove the
            # DB row — otherwise the UI tells the user "deleted" but the
            # record is still published on the DNS server, and a later
            # "Sync with server" pulls the zombie back into IPAM.
            #
            # Only ``failed`` blocks, though (#962 — the same defect #950
            # fixed in the DNS bulk-delete route). Agent-based servers
            # never answer inline: ``enqueue_record_ops_batch`` queues
            # their rows as ``pending`` and the agent applies them on its
            # next long-poll. Gating on ``!= "applied"`` reported every one
            # of those as "wire delete failed — unknown" and kept the row,
            # while the op still queued and the agent still removed the
            # record from the served zone — so the next drift report
            # listed it as missing-on-server and invited the operator to
            # re-create the record they had just asked to delete.
            for r, op_row in zip(recs, op_rows, strict=True):
                if op_row is None:
                    # No server in the zone's group will apply the op (no
                    # primary configured, or the only primary is a disabled
                    # agentless server) — so nothing is serving this zone and
                    # there is no wire state to diverge from. A stale record
                    # (its IPAM address already deleted) is therefore just
                    # DB-only cruft; delete it, exactly like the zone-less
                    # orphans below. Without this a no-primary zone's stale
                    # records could never be cleared from the subnet's DNS view
                    # (#623). Contrast: op_row.state=="failed" means a real
                    # server rejected the delete and still serves the record.
                    try:
                        linked_ip = (
                            ips_by_id.get(r.ip_address_id) if r.ip_address_id is not None else None
                        )
                        _invalidate_ip_dns_cache(r, linked_ip)
                        await db.delete(r)
                        deleted += 1
                    except Exception as exc:  # noqa: BLE001
                        errors.append(f"record {r.id}: {exc}")
                    continue
                if op_row.state == "failed":
                    errors.append(
                        f"{r.record_type} {r.name}.{zone.name}: "
                        f"wire delete failed — {op_row.last_error or 'unknown'}"
                    )
                    continue
                try:
                    linked_ip = (
                        ips_by_id.get(r.ip_address_id) if r.ip_address_id is not None else None
                    )
                    _invalidate_ip_dns_cache(r, linked_ip)
                    await db.delete(r)
                    deleted += 1
                except Exception as exc:
                    errors.append(f"record {r.id}: {exc}")

        # Zone-less stragglers: just drop the DB row (no wire op possible).
        for rec in orphans:
            try:
                linked_ip = (
                    ips_by_id.get(rec.ip_address_id) if rec.ip_address_id is not None else None
                )
                _invalidate_ip_dns_cache(rec, linked_ip)
                await db.delete(rec)
                deleted += 1
            except Exception as exc:
                errors.append(f"record {rec.id}: {exc}")

    return created, updated, deleted, errors


@router.post(
    "/subnets/{subnet_id}/dns-sync/commit",
    response_model=DnsSyncCommitResponse,
)
async def dns_sync_commit(
    subnet_id: uuid.UUID,
    body: DnsSyncCommitRequest,
    current_user: CurrentUser,
    db: DB,
) -> DnsSyncCommitResponse:
    """Apply the user-selected drift actions for one subnet. Anything not
    listed is skipped."""
    _require_type_write(current_user, "subnet")
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=404, detail="Subnet not found")

    from app.services.dns.sync_check import compute_subnet_dns_drift  # noqa: PLC0415

    # #2577 — the subnet's own stale set, recomputed here: only a record it
    # lists may be deleted, whatever IDs the request names.
    allowed: frozenset[uuid.UUID] = frozenset()
    if body.delete_stale_record_ids:
        allowed = _stale_ids(await compute_subnet_dns_drift(db, subnet_id))
    skipped: list[uuid.UUID] = []
    created, updated, deleted, errors = await _apply_dns_sync(
        db,
        body,
        allowed_stale_ids=allowed,
        restrict_subnet_id=subnet_id,
        skipped_stale_out=skipped,
    )

    if created or updated or deleted:
        db.add(
            _audit(
                current_user,
                "dns-sync",
                "subnet",
                str(subnet.id),
                f"{subnet.network}",
                new_value={
                    "created": created,
                    "updated": updated,
                    "deleted": deleted,
                    "errors": errors,
                    "skipped_stale": len(skipped),
                },
            )
        )
    await db.commit()
    errors += await zone_provision_warnings(db, current_user)
    return DnsSyncCommitResponse(
        created=created,
        updated=updated,
        deleted=deleted,
        errors=errors,
        skipped_stale_record_ids=skipped,
    )


@router.get(
    "/blocks/{block_id}/dns-sync/preview",
    response_model=DnsSyncPreviewResponse,
)
async def dns_sync_preview_block(
    block_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> DnsSyncPreviewResponse:
    from app.services.dns.sync_check import compute_block_dns_drift

    if await db.get(IPBlock, block_id) is None:
        raise HTTPException(status_code=404, detail="Block not found")
    # A subnet-bound token sees drift for its own subnets in the block only.
    report = await compute_block_dns_drift(
        db, block_id, subnet_ids=_token_subnet_scope_uuids(current_user)
    )
    return DnsSyncPreviewResponse(
        subnet_id=report.subnet_id,
        forward_zone_id=None,
        forward_zone_name=None,
        reverse_zone_id=None,
        reverse_zone_name=None,
        reverse_zones_to_create=report.reverse_zones_to_create,
        zone_warnings=zone_not_on_server_messages(report.pending_zones, current_user),
        missing=await _dns_sync_missing(db, report.missing),
        mismatched=[_DnsSyncMismatchResp(**m.__dict__) for m in report.mismatched],
        stale=[_DnsSyncStaleResp(**s.__dict__) for s in report.stale],
        blocked=[_DnsSyncBlockedResp(**b.__dict__) for b in report.blocked],
        held_back=[_DnsSyncHeldBackResp(**h.__dict__) for h in report.held_back],
    )


@router.post(
    "/blocks/{block_id}/dns-sync/commit",
    response_model=DnsSyncCommitResponse,
)
async def dns_sync_commit_block(
    block_id: uuid.UUID,
    body: DnsSyncCommitRequest,
    current_user: CurrentUser,
    db: DB,
) -> DnsSyncCommitResponse:
    _require_type_write(current_user, "ip_block")
    block = await db.get(IPBlock, block_id)
    if block is None:
        raise HTTPException(status_code=404, detail="Block not found")
    from app.services.dns.sync_check import compute_block_dns_drift  # noqa: PLC0415

    # #2577 — deletable only what the block's own report lists (the same
    # subnet scope the preview applied to this caller).
    allowed: frozenset[uuid.UUID] = frozenset()
    if body.delete_stale_record_ids:
        allowed = _stale_ids(
            await compute_block_dns_drift(
                db, block_id, subnet_ids=_token_subnet_scope_uuids(current_user)
            )
        )
    skipped: list[uuid.UUID] = []
    created, updated, deleted, errors = await _apply_dns_sync(
        db, body, allowed_stale_ids=allowed, skipped_stale_out=skipped
    )
    if created or updated or deleted:
        db.add(
            _audit(
                current_user,
                "dns-sync",
                "block",
                str(block.id),
                str(block.network),
                new_value={
                    "created": created,
                    "updated": updated,
                    "deleted": deleted,
                    "errors": errors,
                    "skipped_stale": len(skipped),
                },
            )
        )
    await db.commit()
    errors += await zone_provision_warnings(db, current_user)
    return DnsSyncCommitResponse(
        created=created,
        updated=updated,
        deleted=deleted,
        errors=errors,
        skipped_stale_record_ids=skipped,
    )


@router.get(
    "/spaces/{space_id}/dns-sync/preview",
    response_model=DnsSyncPreviewResponse,
)
async def dns_sync_preview_space(
    space_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> DnsSyncPreviewResponse:
    from app.services.dns.sync_check import compute_space_dns_drift

    if await db.get(IPSpace, space_id) is None:
        raise HTTPException(status_code=404, detail="Space not found")
    report = await compute_space_dns_drift(
        db, space_id, subnet_ids=_token_subnet_scope_uuids(current_user)
    )
    return DnsSyncPreviewResponse(
        subnet_id=report.subnet_id,
        forward_zone_id=None,
        forward_zone_name=None,
        reverse_zone_id=None,
        reverse_zone_name=None,
        reverse_zones_to_create=report.reverse_zones_to_create,
        zone_warnings=zone_not_on_server_messages(report.pending_zones, current_user),
        missing=await _dns_sync_missing(db, report.missing),
        mismatched=[_DnsSyncMismatchResp(**m.__dict__) for m in report.mismatched],
        stale=[_DnsSyncStaleResp(**s.__dict__) for s in report.stale],
        blocked=[_DnsSyncBlockedResp(**b.__dict__) for b in report.blocked],
        held_back=[_DnsSyncHeldBackResp(**h.__dict__) for h in report.held_back],
    )


@router.post(
    "/spaces/{space_id}/dns-sync/commit",
    response_model=DnsSyncCommitResponse,
)
async def dns_sync_commit_space(
    space_id: uuid.UUID,
    body: DnsSyncCommitRequest,
    current_user: CurrentUser,
    db: DB,
) -> DnsSyncCommitResponse:
    _require_type_write(current_user, "ip_space")
    space = await db.get(IPSpace, space_id)
    if space is None:
        raise HTTPException(status_code=404, detail="Space not found")
    from app.services.dns.sync_check import compute_space_dns_drift  # noqa: PLC0415

    # #2577 — deletable only what the space's own report lists.
    allowed: frozenset[uuid.UUID] = frozenset()
    if body.delete_stale_record_ids:
        allowed = _stale_ids(
            await compute_space_dns_drift(
                db, space_id, subnet_ids=_token_subnet_scope_uuids(current_user)
            )
        )
    skipped: list[uuid.UUID] = []
    created, updated, deleted, errors = await _apply_dns_sync(
        db, body, allowed_stale_ids=allowed, skipped_stale_out=skipped
    )
    if created or updated or deleted:
        db.add(
            _audit(
                current_user,
                "dns-sync",
                "space",
                str(space.id),
                space.name,
                new_value={
                    "created": created,
                    "updated": updated,
                    "deleted": deleted,
                    "errors": errors,
                    "skipped_stale": len(skipped),
                },
            )
        )
    await db.commit()
    errors += await zone_provision_warnings(db, current_user)
    return DnsSyncCommitResponse(
        created=created,
        updated=updated,
        deleted=deleted,
        errors=errors,
        skipped_stale_record_ids=skipped,
    )


# ── Reverse-zone backfill ──────────────────────────────────────────────────────
#
# Subnets created before DNS was assigned never had their matching in-addr.arpa
# / ip6.arpa zone auto-created. Rather than delete+recreate the subnet, the
# operator can call these endpoints to create any missing reverse zones in
# bulk. Idempotent — skips subnets whose reverse zone already exists.


class BackfillReverseZonesResponse(BaseModel):
    created: list[dict[str, str]] = []  # [{"subnet": "10.1.0.0/24", "zone": "0.1.10.in-addr.arpa"}]
    skipped: int = 0  # subnets that already had a reverse zone or no DNS group
    # #6157 — zones among them an agentless DNS server does not have, and why.
    warnings: list[str] = []


async def _backfill_reverse_zones(
    db: AsyncSession, subnets: list[Subnet], user: Any, *, honour_opt_out: bool = True
) -> BackfillReverseZonesResponse:
    from app.services.dns.reverse_zone import (
        compute_reverse_zone_names,
        ensure_reverse_zones_for_subnet,
    )

    resp = BackfillReverseZonesResponse()
    for s in subnets:
        # The zones of the subnet's set that exist BEFORE the call, in any
        # group or view: "created" is only what the call made. Whether the
        # SUBNET's own group (and view) holds one is decided by the helper
        # (#4941); a zone of the name elsewhere is not the subnet's.
        try:
            expected = compute_reverse_zone_names(str(s.network))
        except Exception:  # noqa: BLE001
            resp.skipped += 1
            continue
        have = set(
            (
                await db.execute(
                    select(DNSZone.id).where(DNSZone.name.in_(expected), DNSZone.kind == "reverse")
                )
            ).scalars()
        )
        try:
            zones = await ensure_reverse_zones_for_subnet(
                db, s, user, honour_opt_out=honour_opt_out
            )
        except Exception:  # noqa: BLE001
            resp.skipped += 1
            continue
        # Only zones this call made are "created"; one that already existed
        # is returned by the helper too.
        made = [z for z in zones if z.id not in have]
        if made:
            for z in made:
                resp.created.append({"subnet": str(s.network), "zone": z.name})
        else:
            # Subnet has no effective DNS group, or its zones all exist → nothing to do.
            resp.skipped += 1
    return resp


@router.post(
    "/subnets/{subnet_id}/reverse-zones/backfill",
    response_model=BackfillReverseZonesResponse,
)
async def backfill_reverse_zones_subnet(
    subnet_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> BackfillReverseZonesResponse:
    _require_type_write(current_user, "subnet")
    s = await db.get(Subnet, subnet_id)
    if s is None:
        raise HTTPException(status_code=404, detail="Subnet not found")
    # Asked for by name on this one subnet: overrides its create-time opt-out (#2735).
    resp = await _backfill_reverse_zones(db, [s], current_user, honour_opt_out=False)
    await db.commit()
    resp.warnings = await zone_provision_warnings(db, current_user)
    return resp


@router.post(
    "/blocks/{block_id}/reverse-zones/backfill",
    response_model=BackfillReverseZonesResponse,
)
async def backfill_reverse_zones_block(
    block_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> BackfillReverseZonesResponse:
    _require_type_write(current_user, "ip_block")
    # Walk the block subtree (block + descendant blocks' subnets)
    block_ids: set[uuid.UUID] = {block_id}
    pending = [block_id]
    while pending:
        parent = pending.pop()
        res = await db.execute(select(IPBlock).where(IPBlock.parent_block_id == parent))
        for b in res.scalars().all():
            block_ids.add(b.id)
            pending.append(b.id)
    subs_res = await db.execute(select(Subnet).where(Subnet.block_id.in_(block_ids)))
    subnets = list(subs_res.scalars().all())
    resp = await _backfill_reverse_zones(db, subnets, current_user)
    await db.commit()
    resp.warnings = await zone_provision_warnings(db, current_user)
    return resp


@router.post(
    "/spaces/{space_id}/reverse-zones/backfill",
    response_model=BackfillReverseZonesResponse,
)
async def backfill_reverse_zones_space(
    space_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> BackfillReverseZonesResponse:
    _require_type_write(current_user, "ip_space")
    space = await db.get(IPSpace, space_id)
    if space is None:
        raise HTTPException(status_code=404, detail="Space not found")
    subs_res = await db.execute(select(Subnet).where(Subnet.space_id == space_id))
    subnets = list(subs_res.scalars().all())
    resp = await _backfill_reverse_zones(db, subnets, current_user)
    await db.commit()
    resp.warnings = await zone_provision_warnings(db, current_user)
    return resp


# ── IP Addresses ───────────────────────────────────────────────────────────────


async def _alias_counts_for(db: AsyncSession, ips: list[IPAddress]) -> dict[uuid.UUID, int]:
    """Return {ip_id: alias_count} excluding each IP's primary A record."""
    if not ips:
        return {}
    ip_ids = [ip.id for ip in ips]
    conds = [
        DNSRecord.ip_address_id.in_(ip_ids),
        DNSRecord.auto_generated.is_(True),
        DNSRecord.ip_alias.is_(True),  # #2084
        DNSRecord.record_type.in_(["CNAME", "A", "AAAA"]),
    ]
    q = (
        select(DNSRecord.ip_address_id, func.count(DNSRecord.id))
        .where(*conds)
        .group_by(DNSRecord.ip_address_id)
    )
    return {row[0]: row[1] for row in (await db.execute(q)).all()}


async def _nat_mapping_counts_for(db: AsyncSession, ips: list[IPAddress]) -> dict[str, int]:
    """Return {address_str: count} for NAT mappings referencing each IP.

    Mappings are matched as either ``internal_ip`` or ``external_ip``.
    Keying by the stringified address (rather than ``ip.id``) means a
    single SQL query covers all IPs without join through ``ip_address``
    — NATMapping.internal_ip is a free-standing INET, not an FK to the
    IPAM row, because operators may record mappings before the IP lands
    in IPAM.
    """
    from app.models.ipam import NATMapping  # noqa: PLC0415 — keep import local

    if not ips:
        return {}
    addrs = list({str(ip.address) for ip in ips if ip.address is not None})
    if not addrs:
        return {}

    # Two grouped counts (one per side) merged in Python — simpler than
    # an OR-with-CASE that would still need post-processing for the
    # "same IP on both sides of a mapping" edge case.
    counts: dict[str, int] = {}
    int_q = (
        select(NATMapping.internal_ip, func.count(NATMapping.id))
        .where(NATMapping.internal_ip.in_(addrs))
        .group_by(NATMapping.internal_ip)
    )
    ext_q = (
        select(NATMapping.external_ip, func.count(NATMapping.id))
        .where(NATMapping.external_ip.in_(addrs))
        .group_by(NATMapping.external_ip)
    )
    for ip_addr, n in (await db.execute(int_q)).all():
        counts[str(ip_addr)] = counts.get(str(ip_addr), 0) + int(n)
    for ip_addr, n in (await db.execute(ext_q)).all():
        counts[str(ip_addr)] = counts.get(str(ip_addr), 0) + int(n)
    return counts


# ── Address search / filter / sort shared helpers (issues #517 / #520) ─────────
#
# Both the per-subnet address list and the cross-subnet search endpoint share
# the same substring / hostname / MAC / status filter grammar and the same
# sort-key set. Keeping the WHERE-condition + ORDER-BY builders here means the
# two surfaces can never drift apart.

_ADDRESS_SORT_KEYS = {"address", "hostname", "status", "mac", "last_seen", "description"}

# Cap on the id-only search endpoint (#520). Aligns with the bulk-op blast
# radius: the frontend feeds these ids straight into bulk-edit / bulk-delete.
_SEARCH_IDS_CAP = 5000


_MAC_GROUPED_RE = re.compile(r"[0-9a-f]{2}(?:([:-])[0-9a-f]{2})(?:\1[0-9a-f]{2}){0,4}")
_MAC_CISCO_RE = re.compile(r"[0-9a-f]{4}(?:\.[0-9a-f]{4}){1,2}")


def _mac_colon_form(q: str) -> str | None:
    """The stored (colon) spelling of a MAC-shaped query, or None (#2991).

    Only a query written the way a MAC is written counts: a full MAC in any
    notation, or a partial one in whole octets with ``:`` / ``-`` (``aa-bb-cc``)
    or Cisco 4-hex groups (``aabb.cc00``). Matching that colon form against
    ``CAST(mac_address AS text)`` keeps the match octet-aligned. Bare hex and
    digit-and-dot queries (``cafe``, ``123``, ``10.0.5``) are hostname or
    address fragments, so they keep the plain substring match, where a colon
    MAC can only hold them within one octet; normalising them instead would
    match across octet boundaries and widen the set "Select all" hands to the
    bulk actions.
    """
    s = q.strip().lower()
    shape = shape_of(s)
    if shape.is_ip or shape.is_cidr:
        return None
    if shape.is_mac:
        hexs = shape.mac_normalized
    elif _MAC_GROUPED_RE.fullmatch(s) or _MAC_CISCO_RE.fullmatch(s):
        hexs = re.sub(r"[:\-.]", "", s)
    else:
        return None
    return ":".join(hexs[i : i + 2] for i in range(0, len(hexs), 2))


def _mac_like_condition(value: str) -> Any:
    """Wildcard-safe MAC substring match for the ``mac`` filter (#2991).

    Octet-aligned when the value is written as a MAC; otherwise (bare hex
    such as an OUI ``aabbcc``) separator-insensitive, since the field says
    the operator means a MAC.
    """
    colon = _mac_colon_form(value)
    if colon:
        return sa_cast(IPAddress.mac_address, String).ilike(like_pattern(colon), escape="\\")
    norm = shape_of(value.strip()).mac_normalized
    return text(f"{IP_MAC_NORMALIZED_SQL} ILIKE :mac_norm").bindparams(
        mac_norm=f"%{escape_like(norm)}%"
    )


def _address_search_conditions(
    *,
    q: str | None,
    hostname: str | None,
    mac: str | None,
    status_filter: str | None,
) -> list[Any]:
    """Build the shared WHERE conditions for an ``IPAddress`` filter.

    ``q`` is a case-insensitive substring matched across the host form of
    the address, hostname, FQDN, description and MAC. ``hostname`` / ``mac``
    are targeted ``ILIKE %..%`` filters. All conditions AND together (and
    with any tag filter the caller applies separately).
    """
    conds: list[Any] = []
    if status_filter:
        conds.append(IPAddress.status == status_filter)
    if hostname:
        conds.append(IPAddress.hostname.ilike(like_pattern(hostname), escape="\\"))
    if mac:
        conds.append(_mac_like_condition(mac))
    if q:
        pat = like_pattern(q)
        alternatives = [
            func.host(IPAddress.address).ilike(pat, escape="\\"),
            IPAddress.hostname.ilike(pat, escape="\\"),
            fqdn_matches(IPAddress.fqdn.ilike(pat, escape="\\")),
            IPAddress.description.ilike(pat, escape="\\"),
        ]
        # A MAC in any notation, octet-aligned (#2991); see _mac_colon_form.
        mac_q = _mac_colon_form(q)
        alternatives.append(
            sa_cast(IPAddress.mac_address, String).ilike(
                like_pattern(mac_q) if mac_q else pat, escape="\\"
            )
        )
        conds.append(or_(*alternatives))
    return conds


def _address_order_by(sort: str | None, order: str) -> list[Any]:
    """ORDER-BY clause list for the address surfaces.

    Default (``sort`` unset or ``"address"``) preserves the historical
    ``CAST(address AS inet)`` numeric ordering. Other keys sort on the
    matching column with a stable inet tiebreak so equal keys page
    deterministically.
    """
    descending = order.lower() == "desc"
    inet_expr = text("CAST(address AS inet) DESC" if descending else "CAST(address AS inet) ASC")
    if not sort or sort == "address":
        return [inet_expr]
    colmap = {
        "hostname": IPAddress.hostname,
        "status": IPAddress.status,
        "mac": IPAddress.mac_address,
        "last_seen": IPAddress.last_seen_at,
        "description": IPAddress.description,
    }
    col = colmap[sort]
    primary = desc(col) if descending else asc(col)
    return [primary, text("CAST(address AS inet) ASC")]


def _validate_sort_order(sort: str | None, order: str) -> None:
    if sort is not None and sort not in _ADDRESS_SORT_KEYS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"sort must be one of: {', '.join(sorted(_ADDRESS_SORT_KEYS))}",
        )
    if order.lower() not in ("asc", "desc"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="order must be 'asc' or 'desc'",
        )


async def _enrich_addresses(db: AsyncSession, rows: list[IPAddress]) -> None:
    """Stamp alias / NAT-mapping counts, OUI vendor and unknown presence onto a
    page of IP rows.

    Mutates the ORM objects in place (the response schema reads the extra
    attributes via ``from_attributes``). Only ever called on the returned
    page — never the whole matching set — so the bulk lookups stay cheap.
    """
    counts = await _alias_counts_for(db, rows)
    # #2100 — with NAT mappings switched off the count is neither shown nor
    # worth a query; report 0 rather than leak a hidden surface's data. A tenant
    # user is refused the NAT pages (one catalogue for the install), so the
    # count follows them (#4263).
    nat_shown = session_scope(db) is None and await is_module_enabled(db, "ipam.nat")
    nat_counts = await _nat_mapping_counts_for(db, rows) if nat_shown else {}
    vendors = await bulk_lookup_vendors(
        db, [str(ip.mac_address) if ip.mac_address else None for ip in rows]
    )
    for ip in rows:
        ip.alias_count = counts.get(ip.id, 0)  # type: ignore[attr-defined]
        ip.nat_mapping_count = nat_counts.get(str(ip.address), 0)  # type: ignore[attr-defined]
        key = normalize_mac_key(str(ip.mac_address)) if ip.mac_address else None
        vendor = vendors.get(key) if key else None
        ip.vendor = vendor  # type: ignore[attr-defined]
        ip.is_voip_phone = is_voip_phone_vendor(vendor)  # type: ignore[attr-defined]
    await mark_unknown_presence(db, rows)


async def _readable_subnet_ids(
    db: AsyncSession, user: Any, structural_conds: list[Any]
) -> list[uuid.UUID] | None:
    """Resolve which subnets ``user`` may READ, for cross-subnet address search.

    Returns ``None`` for an effective superadmin — "no restriction", the
    caller should skip the ``IN()`` filter entirely. Otherwise returns the
    concrete list of subnet ids the caller can read, computed by enumerating
    the candidate subnets (already narrowed by the structural filters) and
    running the authoritative per-row :func:`user_has_permission` check
    (which folds in RBAC + time-bound grants + resource-scoped API-token
    narrowing, #374). Subnets are orders of magnitude fewer than IPs, so this
    scales with the structural filter, not the address count — and the
    resulting id list is pushed back into the SQL ``WHERE`` so pagination /
    totals are computed post-permission-filter (never a post-limit slice).
    """
    if is_effective_superadmin(user):
        return None
    q = select(Subnet.id)
    for cond in structural_conds:
        q = q.where(cond)
    candidate_ids = [row[0] for row in (await db.execute(q)).all()]
    return [sid for sid in candidate_ids if user_has_permission(user, "read", "subnet", sid)]


# Most rows ``GET /subnets/{id}/addresses`` returns in one response (#1256).
# It is both the ceiling on an explicit ``limit`` and the implicit window of a
# call that sends none, so "fetch everything" can no longer be one request on a
# subnet with hundreds of thousands of materialised rows. Page with
# ``limit`` / ``offset`` (``X-Total-Count`` says when to stop).
_ADDRESS_LIST_CAP = 10_000


@router.get("/subnets/{subnet_id}/addresses", response_model=list[IPAddressResponse])
async def list_addresses(
    subnet_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    response: Response,
    status_filter: str | None = None,
    tag: list[str] = Query(default_factory=list),
    q: str | None = None,
    hostname: str | None = None,
    mac: str | None = None,
    sort: str | None = None,
    order: str = "asc",
    limit: int | None = Query(default=None, ge=1, le=_ADDRESS_LIST_CAP),
    offset: int = Query(default=0, ge=0),
) -> list[IPAddress]:
    """List a subnet's IPs.

    Still a bare inet-sorted ``list[IPAddressResponse]`` (#517), with optional
    substring search (``q``), targeted ``hostname`` / ``mac`` filters, column
    ``sort`` + ``order`` and ``limit`` / ``offset`` windowing.
    ``X-Total-Count`` always carries the total matching rows *before* the
    limit/offset window (exposed to the browser via CORS ``expose_headers``).

    A call with no ``limit`` is capped at ``_ADDRESS_LIST_CAP`` rows (#1256)
    rather than returning every row. When that cap cuts the list short the
    response says so: ``X-Result-Truncated: true`` and a ``Warning`` header,
    with ``X-Total-Count`` still the full match count. An explicit ``limit`` is
    bounded by the same cap.
    """
    if await db.get(Subnet, subnet_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    _enforce_subnet_token_scope(current_user, subnet_id, "read")
    _validate_sort_order(sort, order)

    if q or hostname or mac:
        await plan_for_the_search_term(db)
    base = select(IPAddress).where(IPAddress.subnet_id == subnet_id)
    for cond in _address_search_conditions(
        q=q, hostname=hostname, mac=mac, status_filter=status_filter
    ):
        base = base.where(cond)
    base = apply_tag_filter(base, IPAddress.tags, tag)

    query = base.order_by(*_address_order_by(sort, order))
    if offset:
        query = query.offset(offset)
    window = limit if limit is not None else _ADDRESS_LIST_CAP
    query = query.limit(window)
    rows = list((await db.execute(query)).scalars().all())

    # X-Total-Count carries the match total *before* the window. When the
    # returned rows are provably the whole match set (no offset, and fewer
    # rows than the window) skip the extra COUNT(*) on that hot path.
    if not offset and len(rows) < window:
        total = len(rows)
    else:
        total = await db.scalar(select(func.count()).select_from(base.subquery())) or 0
    response.headers["X-Total-Count"] = str(total)
    if limit is None and offset + len(rows) < total:
        response.headers["X-Result-Truncated"] = "true"
        response.headers["Warning"] = (
            f'299 - "Address list truncated to {_ADDRESS_LIST_CAP} of {total} rows; '
            'page with limit and offset"'
        )

    await _enrich_addresses(db, rows)
    return rows


async def address_create_warnings(
    db: AsyncSession,
    subnet: Subnet,
    *,
    address: str,
    hostname: str | None,
    mac_address: str | None,
    role: str | None,
    forward_zone_id: uuid.UUID | None,
    extra_zone_ids: list[str] | None = None,
    user: Any | None = None,
) -> list[dict[str, Any]]:
    """The confirm-or-force warnings the address create refuses with a 409.

    Name / MAC / PTR collisions, a private address in a public-facing zone and
    an address inside a DHCP dynamic pool. One home so the create and the
    request portal's submit and apply (#3243, #3248) apply the same checks.
    """
    # An ``available`` row at this address is the slot being taken (#2980):
    # its own name and PTR are retracted by the take, not a collision.
    free_row_id = await db.scalar(
        select(IPAddress.id).where(
            IPAddress.subnet_id == subnet.id,
            IPAddress.address == address,
            IPAddress.status == "available",
        )
    )
    warnings = await _check_ip_collisions(
        db,
        hostname=hostname,
        forward_zone_id=forward_zone_id,
        mac_address=mac_address,
        role=role,
        subnet=subnet,
        address=address,
        exclude_ip_id=free_row_id,
    )
    # Public-facing safety guard (issue #25). Append to the same
    # warnings list so the operator sees both surfaces in one
    # 409 — they only have to typed-CIDR-confirm once.
    warnings.extend(
        await _check_public_facing_warnings(
            db,
            address=address,
            forward_zone_id=forward_zone_id,
            extra_zone_ids=extra_zone_ids,
            user=user,
        )
    )
    # Allocating inside a dynamic DHCP pool is allowed but flagged (#631):
    # soft, force-overridable warning rather than the old hard 422, since a
    # MAC pinned inside the range is the standard idiom on every driver.
    dynamic_ranges = await _load_dynamic_pool_ranges(db, subnet.id)
    addr_int = int(ipaddress.ip_address(address))
    if dynamic_ranges and _ip_int_in_dynamic_pool(addr_int, dynamic_ranges):
        warnings.append(_dynamic_pool_warning(address, addr_int, dynamic_ranges))
    return warnings


@router.post(
    "/subnets/{subnet_id}/addresses",
    response_model=IPAddressResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_address(
    subnet_id: uuid.UUID, body: IPAddressCreate, current_user: CurrentUser, db: DB
) -> IPAddress:
    _refuse_tenant_aliases(db, body.aliases)
    _refuse_tenant_shared_refs(db, body)
    _refuse_beside_no_dns(body.dns_zone_id, body.extra_zone_ids, body.aliases)
    await share_address_write(db, [subnet_id])  # #6448: first lock
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    _enforce_subnet_token_scope(current_user, subnet_id, "write")
    await validate_custom_field_values(db, "ip_address", body.custom_fields)

    # Multicast subnets don't allocate per-IP endpoint rows. Use the
    # multicast group registry under ``/multicast/groups`` instead —
    # the address there is a stream identity, not an endpoint.
    assert_subnet_takes_addresses(subnet)

    # Validate address belongs to subnet
    try:
        addr = ipaddress.ip_address(body.address)
    except ValueError:
        raise HTTPException(status_code=422, detail=f"Invalid IP address: {body.address}")

    net = _parse_network(str(subnet.network))
    if addr not in net:
        raise HTTPException(
            status_code=422,
            detail=f"Address {body.address} is not within subnet {subnet.network}",
        )

    # Address-set write delegation (#103): permit if the caller holds subnet
    # write OR write/admin on an address set covering this IP.
    subnet_writable = user_has_permission(current_user, "write", "subnet", subnet_id)
    set_ranges = await _load_writable_set_ranges(db, current_user, subnet_id)
    if not _user_can_write_ip(current_user, int(addr), subnet_writable, set_ranges):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(f"No write permission on subnet or any address set covering {body.address}"),
        )
    # A holder admitted by a grant scoped to this subnet (#2438) publishes only
    # into the zones the subnet already uses (or ones it may write).
    # The same holds for one admitted through an address set: the zone check
    # runs for every caller without type-level subnet write.
    await _assert_scoped_zones(
        db, current_user, subnet, [body.dns_zone_id, *(body.extra_zone_ids or [])]
    )

    # MAC address required for static_dhcp
    assert_static_dhcp_has_mac(body.status, body.mac_address, body.duid, body.address)

    # Check address not already in use
    assert_not_boundary_address(subnet, body.address)
    await assert_address_unallocated(
        db, subnet_id, body.address, mac_address=body.mac_address, duid=body.duid
    )

    # GHSA-875w — a zone named in the body must be one the token may write.
    await _enforce_zone_token_scope(
        db, current_user, subnet, [body.dns_zone_id, *(body.extra_zone_ids or [])]
    )
    await assert_zones_exist(db, [body.dns_zone_id, *(body.extra_zone_ids or [])])

    # Resolve the zone that WILL be used by _sync_dns_record so the collision
    # check sees the same forward_zone_id that will land on the row.
    explicit_zone = uuid.UUID(body.dns_zone_id) if body.dns_zone_id else None
    # ``dns_zone_id: ""`` is the dialog's "None (no DNS record)" (#2466): the
    # address is allocated with no forward zone, no A and no PTR. Absent / null
    # still means "use the subnet's effective zone".
    no_dns = body.dns_zone_id == ""
    effective_zone = (
        None if no_dns else (explicit_zone or await _resolve_effective_zone(db, subnet))
    )
    if body.hostname:
        await _refuse_name_of_another_tenant(
            db, subnet, body.hostname, effective_zone, None if no_dns else body.extra_zone_ids
        )
    if body.hostname and not no_dns:
        await _assert_alias_names_fit(db, body.aliases, effective_zone)
    if not body.force:
        warnings = await address_create_warnings(
            db,
            subnet,
            address=body.address,
            hostname=body.hostname,
            mac_address=body.mac_address,
            role=body.role,
            forward_zone_id=effective_zone,
            extra_zone_ids=body.extra_zone_ids,
            user=current_user,
        )
        if warnings:
            warnings = await _redact_foreign_collisions(db, current_user, subnet_id, warnings)
            raise _collision_http_exc(warnings)

    if body.hostname and not no_dns:
        held = await hostname_cname_refusal(
            db,
            subnet,
            body.hostname,
            user=current_user,
            address=body.address,
            zone_id=explicit_zone,
            extra_zone_ids=body.extra_zone_ids or [],
        )
        if held is not None:
            raise HTTPException(status.HTTP_409_CONFLICT, held)
    await _assert_alias_cname_rules(
        db,
        subnet,
        body.aliases,
        hostname=body.hostname,
        address=body.address,
        zone_id=explicit_zone,
        user=current_user,
    )
    # An ``available`` row at this address is a free slot (#2980): taken over
    # in place (its DNS retracted, its identity kept), not duplicated.
    fields = body.model_dump(exclude={"address", "dns_zone_id", "force", "aliases"})
    if no_dns:
        fields["extra_zone_ids"] = []
    ip = await take_address_row(
        db,
        subnet,
        body.address,
        current_user,
        created_by_user_id=current_user.id,
        **fields,
    )

    # Stamp a MAC observation row. Idempotent on the (ip_id, mac)
    # uniqueness — a future PUT bumps last_seen instead of inserting.
    if body.mac_address:
        await _record_mac_history(db, ip.id, body.mac_address)

    # Sync DNS A record
    if not no_dns:
        await _sync_dns_record(
            db,
            ip,
            subnet,
            zone_id=explicit_zone,
            action="create",
            strict=True,
            refusal_user=current_user,
        )
    # User-specified alias records (CNAME / A) tied to this IP
    if body.aliases and not no_dns:
        await _create_alias_records(
            db, ip, subnet, body.aliases, zone_id=explicit_zone, user=current_user
        )

    # #1628 — a ``static_dhcp`` row must own a real DHCPStaticAssignment or
    # it never reaches the rendered Kea bundle. The server creates it here
    # (the frontend used to chain a second createStatic call to do this);
    # an ambiguous scope yields a warning on the response, not a guess.
    dhcp_sync = await sync_static_for_ipam_row(
        db, ip, created_by_user_id=current_user.id, user=current_user
    )
    dhcp_sync = await settle_refused_reservation(db, ip, dhcp_sync)

    db.add(
        _audit(
            current_user,
            "create",
            "ip_address",
            str(ip.id),
            body.address,
            new_value={
                **body.model_dump(mode="json", exclude={"dns_zone_id", "force"}),
                "status": ip.status,
            },
        )
    )
    await db.flush()
    await _update_utilization(db, subnet_id)
    await _update_block_utilization(db, subnet.block_id)
    await db.commit()
    await db.refresh(ip)
    ip.dhcp_static_warning = dhcp_sync.warning or dhcp_sync.notice
    ip.dhcp_static_changed = dhcp_sync.notice is not None
    logger.info(
        "ip_address_created", ip_id=str(ip.id), address=body.address, subnet_id=str(subnet_id)
    )
    return ip


def _search_structural_conds(
    space_id: uuid.UUID | None,
    block_id: uuid.UUID | None,
    subnet_id: uuid.UUID | None,
) -> list[Any]:
    """Subnet-level WHERE conditions for the cross-subnet search scope narrowers."""
    conds: list[Any] = []
    if space_id is not None:
        conds.append(Subnet.space_id == space_id)
    if block_id is not None:
        conds.append(Subnet.block_id == block_id)
    if subnet_id is not None:
        conds.append(Subnet.id == subnet_id)
    return conds


# NOTE: ``/addresses/search`` + ``/addresses/search/ids`` are declared BEFORE
# ``/addresses/{address_id}`` so the literal paths win over the UUID-path
# route. (Starlette's ``uuid`` path convertor already refuses to match the
# non-UUID segment ``search``, but keeping the declaration order explicit
# guards against a future switch to a permissive path type.)
@router.get("/addresses/search", response_model=AddressSearchResponse)
async def search_addresses(
    current_user: CurrentUser,
    db: DB,
    q: str | None = None,
    status_filter: str | None = None,
    tag: list[str] = Query(default_factory=list),
    hostname: str | None = None,
    mac: str | None = None,
    space_id: uuid.UUID | None = None,
    block_id: uuid.UUID | None = None,
    subnet_id: uuid.UUID | None = None,
    sort: str | None = None,
    order: str = "asc",
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> AddressSearchResponse:
    """Cross-subnet IP address search (issues #517 #3 / #520).

    Same filter grammar as the per-subnet list plus ``space_id`` /
    ``block_id`` / ``subnet_id`` scope narrowers. Only returns IPs in subnets
    the caller may READ — the permission filter is pushed into the SQL
    (``Subnet.id IN (readable)``) so ``total`` and the limit/offset window are
    both computed post-permission-filter, never as a slice after the fact.
    Each item joins the parent subnet CIDR / name + space id / name so the UI
    can render + group hits without a second round-trip.
    """
    _validate_sort_order(sort, order)
    structural = _search_structural_conds(space_id, block_id, subnet_id)
    readable = await _readable_subnet_ids(db, current_user, structural)

    def _scoped(stmt: Any) -> Any:
        # No join to ip_space (#6821): it is too small for autovacuum to analyze,
        # and without its row count PostgreSQL reads every address instead.
        stmt = stmt.join(Subnet, Subnet.id == IPAddress.subnet_id)
        for cond in structural:
            stmt = stmt.where(cond)
        for cond in _address_search_conditions(
            q=q, hostname=hostname, mac=mac, status_filter=status_filter
        ):
            stmt = stmt.where(cond)
        stmt = apply_tag_filter(stmt, IPAddress.tags, tag)
        if readable is not None:
            stmt = stmt.where(Subnet.id.in_(readable))
        return stmt

    if q or hostname or mac:
        await plan_for_the_search_term(db)
    count_stmt = _scoped(select(IPAddress.id))
    total = await db.scalar(select(func.count()).select_from(count_stmt.subquery())) or 0

    data_stmt = (
        _scoped(select(IPAddress, Subnet.network, Subnet.name, Subnet.space_id))
        .order_by(*_address_order_by(sort, order), IPAddress.id)
        .offset(offset)
        .limit(limit)
    )
    result_rows = (await db.execute(data_stmt)).all()
    ip_rows = [row[0] for row in result_rows]
    await _enrich_addresses(db, ip_rows)
    space_names = await space_names_by_id(db, {row[3] for row in result_rows})

    items: list[IPAddressSearchItem] = []
    for ip, net, sub_name, sp_id in result_rows:
        ip.subnet_cidr = str(net)  # type: ignore[attr-defined]
        ip.subnet_name = sub_name or None  # type: ignore[attr-defined]
        ip.space_id = sp_id  # type: ignore[attr-defined]
        ip.space_name = space_names.get(sp_id) or None  # type: ignore[attr-defined]
        items.append(IPAddressSearchItem.model_validate(ip))
    return AddressSearchResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/addresses/search/ids", response_model=AddressSearchIdsResponse)
async def search_address_ids(
    current_user: CurrentUser,
    db: DB,
    q: str | None = None,
    status_filter: str | None = None,
    tag: list[str] = Query(default_factory=list),
    hostname: str | None = None,
    mac: str | None = None,
    space_id: uuid.UUID | None = None,
    block_id: uuid.UUID | None = None,
    subnet_id: uuid.UUID | None = None,
) -> AddressSearchIdsResponse:
    """Id-only companion to ``/addresses/search`` (issue #520).

    Same filters + read-permission scoping, no sort / limit / offset. Returns
    every matching id up to ``_SEARCH_IDS_CAP`` (``capped=True`` when the true
    total exceeds the cap). Feeds the "select all matches → bulk-edit /
    bulk-delete" flow — those bulk endpoints re-check per-IP token scope +
    write delegation, so this list is a selection convenience, not an
    authorization bypass.
    """
    structural = _search_structural_conds(space_id, block_id, subnet_id)
    readable = await _readable_subnet_ids(db, current_user, structural)

    if q or hostname or mac:
        await plan_for_the_search_term(db)
    stmt = select(IPAddress.id, IPAddress.static_assignment_id).join(
        Subnet, Subnet.id == IPAddress.subnet_id
    )
    for cond in structural:
        stmt = stmt.where(cond)
    for cond in _address_search_conditions(
        q=q, hostname=hostname, mac=mac, status_filter=status_filter
    ):
        stmt = stmt.where(cond)
    stmt = apply_tag_filter(stmt, IPAddress.tags, tag)
    if readable is not None:
        stmt = stmt.where(Subnet.id.in_(readable))

    total = await db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    capped_stmt = stmt.order_by(text("CAST(address AS inet) ASC")).limit(_SEARCH_IDS_CAP)
    rows = (await db.execute(capped_stmt)).all()
    return AddressSearchIdsResponse(
        ids=[str(row[0]) for row in rows],
        total=total,
        capped=total > _SEARCH_IDS_CAP,
        reservation_ids=[str(row[0]) for row in rows if row[1]],
    )


def _require_address_read(current_user: Any, ip: IPAddress) -> None:
    """The by-id read gate of one address (get, timeline).

    The gate admits a read scoped to ONE subnet (#5206) without knowing which
    subnet the address is in: it must cover this one, as for the subnet's
    address list. A type-level ``subnet`` read stays refused here (#3058: the
    by-id read is typed ``ip_address``); a type-level ``ip_address`` read
    reads any address.
    """
    _enforce_subnet_token_scope(current_user, ip.subnet_id, "read")
    if not type_level_allows(current_user, "read", "ip_address") and not (
        not type_level_allows(current_user, "read", "subnet")
        and user_has_permission(current_user, "read", "subnet", ip.subnet_id)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permission denied: need 'read' on 'ip_address' or on its subnet",
        )


@router.get("/addresses/{address_id}", response_model=IPAddressResponse)
async def get_address(address_id: uuid.UUID, current_user: CurrentUser, db: DB) -> IPAddress:
    ip = await get_live_address(db, address_id)
    if ip is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP address not found")
    _require_address_read(current_user, ip)
    # #2625 — the schema promises alias_count / nat_mapping_count / vendor on
    # get as well as list; without this the single GET answered 0 for an
    # address the subnet list counted an alias on.
    await _enrich_addresses(db, [ip])
    return ip


class MacHistoryEntry(BaseModel):
    """Per-row entry in an IP's MAC observation history.

    ``vendor`` is best-effort — populated when the OUI lookup
    feature is enabled and the prefix is in our local DB. Null
    when OUI is off or the prefix is unknown.
    """

    id: uuid.UUID
    mac_address: str
    first_seen: datetime
    last_seen: datetime
    vendor: str | None = None

    model_config = {"from_attributes": True}

    @field_validator("mac_address", mode="before")
    @classmethod
    def coerce_mac(cls, v: Any) -> Any:
        return str(v) if v is not None else v


@router.get("/addresses/{address_id}/mac-history", response_model=list[MacHistoryEntry])
async def list_mac_history(
    address_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> list[MacHistoryEntry]:
    """List every distinct MAC seen on or written to this IP, newest first.

    The history is appended on every IP create/update where a MAC is
    present — see ``_record_mac_history``. Each entry carries the
    ``first_seen`` (initial insert, or the first sighting of a MAC
    that was only typed) and ``last_seen`` (the latest sighting, or
    the latest write when there was none) timestamps; the spread tells operators how long the MAC
    has been associated with the IP. Permission gate is the same
    ``read:ip_address`` the parent endpoint uses (router-level).
    """
    ip = await get_live_address(db, address_id)
    if ip is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP address not found")
    _enforce_subnet_token_scope(current_user, ip.subnet_id, "read")

    rows = list(
        (
            await db.execute(
                select(IpMacHistory)
                .where(IpMacHistory.ip_address_id == address_id)
                .order_by(IpMacHistory.last_seen.desc())
            )
        )
        .scalars()
        .all()
    )
    macs: list[str | None] = [str(r.mac_address) for r in rows]
    vendors = await bulk_lookup_vendors(db, macs)
    out: list[MacHistoryEntry] = []
    for r in rows:
        key = normalize_mac_key(str(r.mac_address))
        out.append(
            MacHistoryEntry(
                id=r.id,
                mac_address=str(r.mac_address),
                first_seen=r.first_seen,
                last_seen=r.last_seen,
                vendor=vendors.get(key) if key else None,
            )
        )
    return out


class TimelineEventResponse(BaseModel):
    id: str
    timestamp: datetime
    source: str
    kind: str
    title: str
    actor: str | None = None
    detail: dict[str, Any] = {}
    link: dict[str, str] | None = None


class TimelineResponse(BaseModel):
    items: list[TimelineEventResponse]
    next_cursor: str | None = None
    # The sources this caller may read; the UI greys out the rest.
    sources_available: list[str]


async def _timeline_page(
    db: AsyncSession,
    current_user: Any,
    address_id: uuid.UUID,
    source: list[str] | None,
    since: datetime | None,
    until: datetime | None,
    cursor: str | None,
    limit: int,
) -> tuple[list[ip_timeline.TimelineEvent], str | None, ip_timeline.TimelineAccess]:
    ip = await get_live_address(db, address_id)
    if ip is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP address not found")
    _require_address_read(current_user, ip)
    unknown = sorted(set(source or []) - set(ip_timeline.SOURCES))
    if unknown:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"unknown source(s) {unknown}; expected any of {list(ip_timeline.SOURCES)}",
        )
    access = await ip_timeline.allowed_sources(db, current_user, ip)
    try:
        events, nxt = await ip_timeline.build_timeline(
            db,
            ip,
            access,
            sources=set(source) if source else None,
            since=since,
            until=until,
            cursor=cursor,
            limit=limit,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="bad cursor"
        ) from exc
    return events, nxt, access


@router.get("/addresses/{address_id}/timeline", response_model=TimelineResponse)
async def get_address_timeline(
    address_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    source: list[str] | None = Query(None, description="restrict to these sources"),
    since: datetime | None = Query(None, description="oldest event to include"),
    until: datetime | None = Query(None, description="newest event to include"),
    cursor: str | None = Query(None, description="next_cursor of the previous page"),
    limit: int = Query(ip_timeline.DEFAULT_LIMIT, ge=1, le=ip_timeline.MAX_LIMIT),
) -> TimelineResponse:
    """One newest-first history of this address (#4733).

    Merges IPAM changes, DNS record changes, DHCP leases and discovery
    sightings — all read from data already collected. Each source is returned
    only when the caller may read it elsewhere (``sources_available``).
    """
    events, nxt, access = await _timeline_page(
        db, current_user, address_id, source, since, until, cursor, limit
    )
    return TimelineResponse(
        items=[TimelineEventResponse(**e.as_dict()) for e in events],
        next_cursor=nxt,
        sources_available=sorted(access.sources),
    )


_TIMELINE_EXPORT_CONTENT: dict[int | str, dict[str, Any]] = {
    200: {
        "description": "The timeline as CSV or JSON, by ``format``",
        "content": {"text/csv": {}},
    }
}


def _csv_cell(value: Any) -> str:
    # Neutralise spreadsheet formulas in operator-controlled text with the one
    # shared rule (ipam_io.export.sanitize_cell), as every other CSV export does.
    return "" if value is None else str(sanitize_cell(str(value)))


@router.get(
    "/addresses/{address_id}/timeline/export",
    response_class=Response,
    responses=_TIMELINE_EXPORT_CONTENT,
)
async def export_address_timeline(
    address_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    format: Literal["csv", "json"] = Query("csv"),
    source: list[str] | None = Query(None),
    since: datetime | None = Query(None),
    until: datetime | None = Query(None),
    limit: int = Query(ip_timeline.MAX_EXPORT_LIMIT, ge=1, le=ip_timeline.MAX_EXPORT_LIMIT),
) -> Response:
    """The newest ``limit`` events of the (filtered) timeline as a download."""
    events, _nxt, _access = await _timeline_page(
        db, current_user, address_id, source, since, until, None, limit
    )
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    name = f"ip-timeline-{address_id}-{stamp}.{format}"
    headers = {"Content-Disposition": content_disposition(name)}
    if format == "json":
        return Response(
            content=json.dumps([e.as_dict() for e in events], default=str),
            media_type="application/json",
            headers=headers,
        )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["timestamp", "source", "kind", "title", "actor", "detail"])
    for e in events:
        writer.writerow(
            [
                _csv_cell(e.ts.isoformat()),
                _csv_cell(e.source),
                _csv_cell(e.kind),
                _csv_cell(e.title),
                _csv_cell(e.actor),
                _csv_cell(json.dumps(e.detail, default=str)),
            ]
        )
    return Response(content=buf.getvalue(), media_type="text/csv", headers=headers)


# Network-context endpoint is registered after this module finishes
# loading — the schema lives in app.api.v1.network.schemas which
# imports from this module's siblings, so a top-level import here
# would be circular. See ``_register_network_context_endpoint`` below.


async def _clear_ip_dns_zone(db: AsyncSession, ip: IPAddress, subnet: Subnet, *, user: Any) -> bool:
    """Remove an address's DNS presence: the operator picked "None" as its zone.

    The one clear path, shared by single Edit and Bulk edit (#2172) so the two
    cannot diverge. It deletes the forward A/AAAA in its zone and in any extra
    zone and the PTR, queueing a delete op for each zone IPAM authors. The
    aliases are withdrawn, not deleted (#6880): publishing the address again
    brings them back, and one already waiting on an orphan or a cleared name
    now waits for the zone. The row keeps no name (``fqdn``, #6528). It then
    nulls ``forward_zone_id`` and empties ``extra_zone_ids``: with either left set,
    the next Sync DNS (and the scheduled auto-sync) lists the record missing
    there and publishes it again, as does a later unrelated edit. A subnet
    that has a forward zone of its own still claims the host: the address
    follows it, so Sync DNS offers the record there.

    It must go through ``action="delete"``: an ``"update"`` with
    ``zone_id=None`` means "resolve a zone", which falls back to the subnet's
    zone (a move) or the row's own ``forward_zone_id`` (a re-publish in place),
    and removes nothing (#502, #2172). An address with no records is a no-op.

    Returns whether any record was removed.
    """
    from app.services.lock_order import lock_zones_for_sync  # noqa: PLC0415

    # All of the address's zones in id order, before the first is written.
    await lock_zones_for_sync(db, ip, subnet, action="delete")
    batch_id = zone_none_alias_batch_id(ip.id)
    withdrawn = await _withdraw_aliases(db, user, ip, batch_id=batch_id)
    await _rebatch_aliases(db, ip.id, orphan_alias_batch_id(ip.id), deletion_batch_id=batch_id)
    removed = await _sync_dns_record(db, ip, subnet, action="delete")
    ip.forward_zone_id = None
    ip.reverse_zone_id = None
    ip.extra_zone_ids = []
    ip.fqdn = None
    return removed or withdrawn > 0


@router.put("/addresses/{address_id}", response_model=IPAddressResponse)
async def update_address(
    address_id: uuid.UUID, body: IPAddressUpdate, current_user: CurrentUser, db: DB
) -> IPAddress:
    await share_address_write_of_addresses(db, [address_id])  # #6448: first lock
    ip = await get_live_address(db, address_id)
    if ip is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP address not found")
    # Address-set write delegation (#103). Checked before anything else is
    # said about the row, so a caller without access learns nothing of it.
    await _require_ip_writable(db, current_user, ip)
    _enforce_subnet_token_scope(current_user, ip.subnet_id, "write")
    # #6208 — wait here for a delete that holds the row, before this request
    # holds anything, and read the row as that delete left it.
    ip = await _lock_live_address(db, ip)
    _refuse_tenant_shared_refs(db, body, ip)

    # A changed name must be a valid RFC 1123 host name (#597). The stored
    # one sent back as it is must not block the edit (#7171).
    if body.hostname and body.hostname != ip.hostname:
        try:
            body.hostname = validate_hostname(body.hostname, preserve_case=True)
        except ValueError as exc:
            raise RequestValidationError(
                [
                    {
                        "type": "value_error",
                        "loc": ("body", "hostname"),
                        "msg": f"Value error, {exc}",
                        "input": body.hostname,
                    }
                ]
            ) from exc

    # Dynamic-lease mirrors are owned by the DHCP server, not IPAM. Any edit
    # here would be overwritten on the next pull cycle, so refuse outright —
    # the user needs to edit the lease / reservation at the source.
    if ip.auto_from_lease:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "This IP mirrors a dynamic DHCP lease and is managed by the "
                "DHCP server. Edit the lease or convert it to a reservation "
                "at the source."
            ),
        )

    # MAC required if transitioning to static_dhcp. An explicit
    # ``mac_address: null`` is a *clear*, not "unchanged" (#1629 walk):
    # the Edit dialog sends null for a blanked MAC, and treating it as
    # unchanged let the save through, deleted the linked reservation in
    # the sync, and left the row at ``static_dhcp`` with no MAC.
    new_status = body.status or ip.status
    if "mac_address" in body.model_fields_set:
        new_mac = body.mac_address
    else:
        new_mac = ip.mac_address
    new_duid = body.duid if "duid" in body.model_fields_set else ip.duid
    assert_static_dhcp_has_mac(
        new_status, str(new_mac) if new_mac else None, new_duid, str(ip.address)
    )

    before = await lock_stored_values(db, ip)
    old_status = ip.status
    was = address_state(ip)
    old_reserved_until = ip.reserved_until
    was_out_of_dns = ip.forward_zone_id is None and not ip.extra_zone_ids

    # Collision check — only on fields the client actually touched. We use
    # ``exclude_unset`` rather than value-equality so an unchanged field
    # never surfaces a warning, even if an existing cross-subnet collision
    # would match it. The ``exclude_ip_id`` filter prevents this IP from
    # colliding with its own current state.
    touched = body.model_dump(exclude_unset=True)
    # GHSA-875w — a zone this edit names must be one the token may write; the
    # row's current bindings pass, so a re-save is not refused.
    if "dns_zone_id" in touched or "extra_zone_ids" in touched:
        zone_subnet = await db.get(Subnet, ip.subnet_id)
        if zone_subnet is not None:
            await _assert_scoped_zones(
                db,
                current_user,
                zone_subnet,
                [
                    body.dns_zone_id if "dns_zone_id" in touched else None,
                    *((body.extra_zone_ids or []) if "extra_zone_ids" in touched else []),
                ],
                already=[ip.forward_zone_id, *(ip.extra_zone_ids or [])],
            )
        await _enforce_zone_token_scope(
            db,
            current_user,
            zone_subnet,
            [
                body.dns_zone_id if "dns_zone_id" in touched else None,
                *((body.extra_zone_ids or []) if "extra_zone_ids" in touched else []),
            ],
            already=[ip.forward_zone_id, *(ip.extra_zone_ids or [])],
        )
        await assert_zones_exist(
            db,
            [
                body.dns_zone_id if "dns_zone_id" in touched else None,
                *((body.extra_zone_ids or []) if "extra_zone_ids" in touched else []),
            ],
            already=[ip.forward_zone_id, *(ip.extra_zone_ids or [])],
        )
    # #6879 — "None" clears the extra zones too, so one it would add is refused
    # rather than dropped. Sending back those the address has is not adding.
    if "dns_zone_id" in touched and not body.dns_zone_id:
        _refuse_beside_no_dns("", set(body.extra_zone_ids or []) - set(ip.extra_zone_ids or []), [])
    # "Touched" means CHANGED, not merely present: a client may send the whole
    # row back (the Edit dialog did), so presence alone re-ran every
    # collision check and an untouched Save of a row that already shared a MAC
    # or hostname (stored with a confirmation) was refused again (#2467).
    # A new case of the same name is no DNS rename (#5335): nothing to collide
    # with, hold or publish.
    hostname_changed = "hostname" in touched and not same_dns_name(body.hostname, ip.hostname)
    zone_changed = (
        "dns_zone_id" in touched
        and (uuid.UUID(body.dns_zone_id) if body.dns_zone_id else None) != ip.forward_zone_id
    )
    hostname_or_zone_touched = hostname_changed or zone_changed
    new_mac_norm = _normalize_mac(body.mac_address)
    old_mac_norm = _normalize_mac(str(ip.mac_address) if ip.mac_address else None)
    mac_touched = "mac_address" in touched and (
        new_mac_norm != old_mac_norm or (new_mac_norm is None and bool(body.mac_address))
    )
    # Effective role for the collision check — pending value if the
    # client touched it, otherwise the existing row's role. The role
    # exemption only matters when MAC was touched (otherwise no MAC
    # collision check runs anyway).
    effective_role = body.role if "role" in touched else ip.role
    extra_zones_touched = "extra_zone_ids" in touched and sorted(
        body.extra_zone_ids or []
    ) != sorted(ip.extra_zone_ids or [])
    if not body.force and (hostname_or_zone_touched or mac_touched or extra_zones_touched):
        subnet_for_check = await db.get(Subnet, ip.subnet_id)
        new_hostname = body.hostname if body.hostname is not None else ip.hostname
        if "dns_zone_id" in touched:
            new_zone_id = uuid.UUID(body.dns_zone_id) if body.dns_zone_id else None
        else:
            new_zone_id = ip.forward_zone_id or (
                await _resolve_effective_zone(db, subnet_for_check) if subnet_for_check else None
            )
        warnings = await _check_ip_collisions(
            db,
            hostname=new_hostname if hostname_or_zone_touched else None,
            forward_zone_id=new_zone_id if hostname_or_zone_touched else None,
            mac_address=body.mac_address if mac_touched else None,
            exclude_ip_id=ip.id,
            role=effective_role,
            subnet=subnet_for_check if hostname_or_zone_touched else None,
            address=str(ip.address),
        )
        # Public-facing safety guard (issue #25). Run on every update
        # that touches the zone bindings — adding an extra zone can
        # quietly expose a private IP to a public-facing resolver.
        new_extras = body.extra_zone_ids if extra_zones_touched else list(ip.extra_zone_ids or [])
        warnings.extend(
            await _check_public_facing_warnings(
                db,
                address=str(ip.address),
                forward_zone_id=new_zone_id,
                extra_zone_ids=new_extras,
                user=current_user,
            )
        )
        if warnings:
            # A holder admitted by a grant scoped to one subnet (#5338) or an
            # address set learns that a name or MAC is taken, not where, as
            # on the create (#2438).
            warnings = await _redact_foreign_collisions(db, current_user, ip.subnet_id, warnings)
            raise _collision_http_exc(warnings)

    # #6090 — a name a CNAME holds is refused before anything is written, when
    # this edit is what puts the address there: a new name, zone or additional
    # zone, or an orphan brought back.
    brought_back = old_status == "orphan" and body.status not in (None, "orphan")
    new_name = body.hostname if "hostname" in touched else ip.hostname
    zone_cleared_now = "dns_zone_id" in touched and not body.dns_zone_id
    # A tenant user's edit that publishes a name somewhere new: a new name, zone
    # or additional zone, or a row that held no name (orphan, released) again.
    # A cleared zone is the subnet's at the next DNS sync.
    if (
        session_scope(db) is not None
        and new_name
        and (
            hostname_or_zone_touched
            or extra_zones_touched
            or (old_status in ("orphan", "available") and body.status not in (None, old_status))
        )
    ):
        zone_of = (
            (uuid.UUID(body.dns_zone_id) if body.dns_zone_id else None)
            if "dns_zone_id" in touched
            else ip.forward_zone_id
        )
        if zone_of is None:
            name_subnet = await db.get(Subnet, ip.subnet_id)
            if name_subnet is not None:
                zone_of = await _resolve_effective_zone(db, name_subnet)
        extras = body.extra_zone_ids if "extra_zone_ids" in touched else ip.extra_zone_ids
        taken = await other_tenant_name_refusal(
            db, new_name, forward_zone_ids_in_order(zone_of, extras), ip=ip
        )
        if taken is not None:
            raise HTTPException(status.HTTP_409_CONFLICT, taken)
    if (
        new_name
        and not zone_cleared_now
        and (hostname_or_zone_touched or extra_zones_touched or brought_back)
    ):
        subnet_for_cname = await db.get(Subnet, ip.subnet_id)
        if subnet_for_cname is not None:
            held = await hostname_cname_refusal(
                db,
                subnet_for_cname,
                new_name,
                user=current_user,
                address=str(ip.address),
                ip=ip,
                zone_id=(
                    uuid.UUID(body.dns_zone_id)
                    if "dns_zone_id" in touched and body.dns_zone_id
                    else None
                ),
                extra_zone_ids=(
                    list(body.extra_zone_ids or []) if "extra_zone_ids" in touched else None
                ),
                # With the name unchanged, the zones it is already in are not
                # new: a row held from before must stay editable.
                skip_zone_ids=(
                    ()
                    if hostname_changed or brought_back
                    else forward_zone_ids_in_order(
                        ip.forward_zone_id
                        or (
                            None
                            if zone_changed
                            else await _resolve_effective_zone(db, subnet_for_cname)
                        ),
                        ip.extra_zone_ids,
                    )
                ),
            )
            if held is not None:
                raise HTTPException(status.HTTP_409_CONFLICT, held)

    # ``exclude_unset`` lets the client legitimately clear ``role`` /
    # ``reserved_until`` by sending an explicit null. ``dns_zone_id`` /
    # ``force`` are routing fields, not row attrs.
    changes = body.model_dump(exclude_unset=True, exclude={"dns_zone_id", "force"})
    await validate_custom_field_values(
        db, "ip_address", changes.get("custom_fields"), stored=ip.custom_fields
    )
    before_edit = edit_snapshot(ip)
    for field, value in changes.items():
        setattr(ip, field, value)
    # If status moved off "reserved", clear the TTL so a stale
    # ``reserved_until`` can't accidentally trip the sweeper later.
    if "status" in changes and ip.status != "reserved":
        ip.reserved_until = None
    # On every successful update, if the row carries a MAC, record it.
    # Touching the MAC adds (or refreshes) a row; leaving it alone
    # refreshes ``last_seen`` unless the MAC has been seen on the
    # network, whose time a save does not move (#6037).
    if ip.mac_address:
        await _record_mac_history(db, ip.id, str(ip.mac_address))
    # Stamp on every operator edit, not just integration-owned rows, so
    # operator-set values stick if a later integration adopts the row.
    stamp_operator_edit(ip, before_edit)

    # Sync DNS:
    # - hostname or dns_zone_id changed → update
    # - status flipped from 'orphan' to a live state AND we have a remembered
    #   forward_zone_id from before the soft-delete → restore the records
    subnet = await db.get(Subnet, ip.subnet_id)
    restoring = (
        old_status == "orphan"
        and ip.status != "orphan"
        and ip.hostname
        and ip.forward_zone_id is not None
    )
    # #2604 — the aliases Mark as Orphan withdrew come back with the row.
    # Checked before any record is written, so a name taken meanwhile is a
    # 409 and nothing is half-restored.
    aliases_back: list[tuple[DNSZone, list[DNSRecord]]] = []
    # #6028 — naming an address again brings back what clearing its name
    # withdrew.
    named_again = "hostname" in changes and not before["hostname"] and bool(ip.hostname)
    # Not with "None" in the same request: they wait for a zone (#6880).
    zone_none = "dns_zone_id" in body.model_fields_set and not body.dns_zone_id
    if (
        subnet
        and not zone_none
        and ip.status != "orphan"
        and (old_status == "orphan" or named_again)
    ):
        aliases_back = await _aliases_to_restore(db, ip, subnet, user=current_user)
    # Issue #25 — re-sync when ``extra_zone_ids`` changes too. The
    # sync helper handles fanout + cleanup-on-shrink in one call so a
    # pure extras edit (no hostname / zone change) still triggers the
    # add / delete of the per-zone records.
    extras_changed = "extra_zone_ids" in changes
    # Distinguish "dns_zone_id omitted" from "explicitly set (incl. null)".
    # On a hostname-only edit the operator's per-IP zone override must be
    # preserved — passing zone_id=None would let _sync_dns_record recompute
    # the subnet's effective zone and silently re-home the record out of the
    # IP's forward_zone_id (#493). Only honour a caller-supplied zone (or an
    # explicit null = clear) when dns_zone_id is actually in the payload.
    dns_zone_explicit = "dns_zone_id" in body.model_fields_set
    # Operator explicitly chose "None (remove DNS record)" — an empty/null
    # dns_zone_id that was actually sent (vs omitted, which means "keep").
    zone_cleared = dns_zone_explicit and not body.dns_zone_id
    # #6880 — an edit that publishes the address again brings the waiting
    # aliases with it (the sync does); a name taken meanwhile is a 409 here,
    # before anything is written, as on an orphan's Restore.
    # One already published with an alias left over is not held by it.
    if (
        subnet
        and was_out_of_dns
        and not zone_cleared
        and ip.status not in NO_DNS_STATUSES
        and (dns_zone_explicit or extras_changed or before["hostname"] != ip.hostname)
    ):
        await _aliases_to_restore(
            db,
            ip,
            subnet,
            user=current_user,
            batch_id=zone_none_alias_batch_id(ip.id),
        )
    hostname_cleared = "hostname" in changes and not ip.hostname
    # #6621 — a status set to "orphan" here leaves DNS as Delete does.
    orphaning = old_status != "orphan" and ip.status == "orphan"
    if subnet and orphaning:
        # All of the address's zones in id order, before the first is written.
        from app.services.lock_order import lock_zones_for_sync  # noqa: PLC0415

        await lock_zones_for_sync(db, ip, subnet, action="delete")
        await _withdraw_aliases(db, current_user, ip)
    if subnet and (hostname_cleared or zone_cleared):
        # Clearing the hostname OR explicitly picking "None" removes the IP's
        # DNS presence. Route through "delete" — an "update" with zone_id=None
        # falls back to the subnet's effective zone (and early-returns on an
        # empty hostname), so it would NOT actually remove the records
        # (#502, and the bot review of the #493 fix).
        if zone_cleared:
            # Also nulls forward_zone_id and empties extra_zone_ids, so the
            # removal sticks: otherwise Sync DNS, or a later unrelated edit,
            # would publish the records there again (#2172). The clear wins
            # over extra_zone_ids sent in the same request.
            await _clear_ip_dns_zone(db, ip, subnet, user=current_user)
        else:
            # #6028 — the aliases go to the Trash, not away for good: naming
            # the address again brings them back under the new name.
            await _withdraw_aliases(db, current_user, ip)
            await _sync_dns_record(db, ip, subnet, action="delete")
    elif subnet and orphaning:
        await _sync_dns_record(db, ip, subnet, action="delete", marking_orphan=True)
    elif subnet and ip.status in NO_DNS_STATUSES:
        # #6621 — no record for such a row, so a rename publishes none. A zone
        # chosen here is kept for Restore.
        if dns_zone_explicit:
            ip.forward_zone_id = uuid.UUID(body.dns_zone_id)
    elif (
        subnet
        and old_status == "available"
        and is_released_address(ip)
        and not (hostname_changed or zone_changed or extra_zones_touched)
        and not await _has_host_records(db, ip)
    ):
        # #6134 — a free address a released client's MAC or DUID is still on,
        # with nothing published. Edit IP sends the old name back on every Save,
        # so editing a description would publish the deleted host again.
        pass
    elif (
        subnet
        and not dns_zone_explicit
        and not extras_changed
        and ip.forward_zone_id is None
        and same_dns_name(before["hostname"], ip.hostname)
    ):
        # An address with no forward zone that keeps its DNS name has no DNS
        # presence to keep in step — an untouched Save must not resolve the
        # subnet's zone and publish the A / PTR an operator removed with "None"
        # (#2466), and neither must a change of case (#6424). A new name still
        # falls through to the sync below.
        pass
    elif subnet and ("hostname" in changes or dns_zone_explicit or extras_changed):
        # zone_cleared is handled above, so an explicit zone here is a real
        # UUID; otherwise preserve the IP's current forward zone (#493).
        zone_id = uuid.UUID(body.dns_zone_id) if dns_zone_explicit else ip.forward_zone_id
        try:
            await _sync_dns_record(
                db,
                ip,
                subnet,
                zone_id=zone_id,
                action="update",
                strict=True,
                refusal_user=current_user,
            )
        except HTTPException as exc:
            # A client may send the unchanged hostname along with another
            # field, so the sync runs on that edit too. A name a later rule
            # refuses (#2918: an underscore label in the zone's own name;
            # #2072: past 253 characters) must not block such an edit (the
            # #1228 / #2467 changed-fields rule): the refusal comes before
            # anything is written, so the address's DNS is left as it was.
            # Changing the hostname, the zone or the extras is still refused.
            if exc.status_code != 422 or (hostname_changed or zone_changed or extra_zones_touched):
                raise
            logger.warning(
                "ipam_dns_unchanged_name_not_republished",
                ip=str(ip.address),
                reason=exc.detail,
            )
    elif subnet and restoring:
        await _sync_dns_record(
            db,
            ip,
            subnet,
            zone_id=ip.forward_zone_id,
            action="create",
            strict=True,
            refusal_user=current_user,
        )
    if aliases_back:
        await _restore_aliases_after_orphan(db, current_user, ip, aliases_back)

    # #1628 — keep the DHCP reservation in step with the row: a MAC /
    # hostname change lands on the linked DHCPStaticAssignment, flipping
    # the row into ``static_dhcp`` creates one (sole matching scope only),
    # and flipping it away removes it. Ambiguity warns instead of guessing.
    dhcp_sync = await sync_static_for_ipam_row(
        db, ip, created_by_user_id=current_user.id, user=current_user, was=was
    )
    dhcp_sync = await settle_refused_reservation(
        db, ip, dhcp_sync, was=was, reserved_until=old_reserved_until
    )

    db.add(
        await _audit_row_update(
            db,
            current_user,
            "ip_address",
            ip,
            str(ip.address),
            before,
            **freed_while_mirrored(ip, old_status),
        )
    )

    # Update utilization if status changed (available ↔ non-available)
    status_was_available = old_status == "available"
    status_now_available = ip.status == "available"
    if status_was_available != status_now_available:
        await db.flush()
        if subnet:
            await _update_utilization(db, ip.subnet_id)
            await _update_block_utilization(db, subnet.block_id)

    # #6340 — read back before the commit: it frees the row for a delete.
    await db.flush()
    await db.refresh(ip)
    await db.commit()
    ip.dhcp_static_warning = dhcp_sync.warning or dhcp_sync.notice
    ip.dhcp_static_changed = dhcp_sync.notice is not None
    return ip


class AliasResponse(BaseModel):
    id: uuid.UUID
    name: str
    record_type: str
    value: str
    zone_id: uuid.UUID
    fqdn: str
    # #6880 — stored but not served: the address has no DNS zone yet.
    waiting: bool = False

    model_config = {"from_attributes": True}


@router.get("/addresses/{address_id}/aliases", response_model=list[AliasResponse])
async def list_aliases(
    address_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    include_waiting: bool = Query(
        False,
        description="Also list the aliases stored but not served, waiting for the address "
        "to have a DNS zone (`waiting: true`).",
    ),
) -> list[DNSRecord | AliasResponse]:
    ip = await get_live_address(db, address_id)
    if ip is None:
        raise HTTPException(status_code=404, detail="IP address not found")
    _enforce_subnet_token_scope(current_user, ip.subnet_id, "read")
    # Aliases are the records marked ``ip_alias`` (#2084): the host record(s),
    # including one published into an extra zone, are not.
    query = select(DNSRecord).where(
        DNSRecord.ip_address_id == ip.id,
        DNSRecord.auto_generated.is_(True),
        DNSRecord.ip_alias.is_(True),
        DNSRecord.record_type.in_(["CNAME", "A", "AAAA"]),
    )
    if include_waiting:
        # #6880 — so that the dialog can show one, and take it back.
        query = query.where(
            DNSRecord.deleted_at.is_(None)
            | (DNSRecord.deletion_batch_id == zone_none_alias_batch_id(ip.id))
        ).execution_options(include_deleted=True)
    res = await db.execute(query)
    return [
        (
            rec
            if rec.deleted_at is None
            else AliasResponse.model_validate(rec).model_copy(update={"waiting": True})
        )
        for rec in res.scalars().all()
    ]


@router.post(
    "/addresses/{address_id}/aliases",
    response_model=AliasResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        200: {
            "model": AliasResponse,
            "description": "The address already has this alias; it is returned unchanged.",
        }
    },
)
async def add_alias(
    address_id: uuid.UUID,
    body: AliasInput,
    current_user: CurrentUser,
    db: DB,
    response: Response,
) -> DNSRecord | AliasResponse:
    ip = await get_live_address(db, address_id)
    if ip is None:
        raise HTTPException(status_code=404, detail="IP address not found")
    # An alias is a DNS record on this address: the same per-address write
    # check as editing the address itself (#103).
    await _require_ip_writable(db, current_user, ip)
    # #6208 — the alias is a record that references the row: not while a
    # delete holds it.
    ip = await _lock_live_address(db, ip)
    subnet = await db.get(Subnet, ip.subnet_id)
    if subnet is None:
        raise HTTPException(status_code=404, detail="Subnet not found")
    zone_id = ip.forward_zone_id or await _resolve_effective_zone(db, subnet)
    if not zone_id:
        raise HTTPException(
            status_code=409,
            detail="No DNS zone configured for this subnet — add one first.",
        )
    zone = await db.get(DNSZone, zone_id)
    if zone is not None and not ipam_authors_zone(zone):
        # #1633 — say why rather than fall through to "failed to create".
        raise HTTPException(
            status_code=409,
            detail=(
                f"DNS zone {zone.name} is a {zone.zone_type} zone, not one SpatiumDDI "
                "serves as primary: another server owns its names, so IPAM writes no "
                "records into it."
            ),
        )
    if ip.hostname:
        await _assert_alias_names_fit(db, [body], zone_id)
    # #6880 — out of DNS, the alias waits for a zone, beside those already there.
    waiting = await _waits_for_a_zone(db, ip)
    queued: list[DNSRecord] = []
    if waiting:
        from app.services.lock_order import lock_zone_rows  # noqa: PLC0415

        # A waiting alias queues no op, so nothing else would make two adds of
        # one take turns: both stored it, and publishing the address then
        # refused the pair. Re-read the address once the zone is ours.
        await lock_zone_rows(db, [zone_id])
        await db.refresh(ip)
        waiting = await _waits_for_a_zone(db, ip)
    if waiting:
        res = await db.execute(
            select(DNSRecord)
            .where(
                DNSRecord.ip_address_id == ip.id,
                DNSRecord.ip_alias.is_(True),
                DNSRecord.zone_id == zone_id,
                DNSRecord.deleted_at.is_not(None),
                DNSRecord.deletion_batch_id == zone_none_alias_batch_id(ip.id),
            )
            .execution_options(include_deleted=True)
        )
        queued = list(res.scalars().all())
    await _assert_alias_cname_rules(
        db,
        subnet,
        [*queued, body],
        hostname=ip.hostname,
        address=ip.address,
        zone_id=zone_id,
        own_ip_id=ip.id,
        user=current_user,
    )
    # Find the record by the type that is written: an A alias on an IPv6
    # address is stored as AAAA (#2081).
    try:
        is_v6 = isinstance(ipaddress.ip_address(str(ip.address)), ipaddress.IPv6Address)
    except ValueError:
        is_v6 = False
    written_type = _alias_written_type(body.record_type, is_v6=is_v6)
    # #2122 — an alias the address already has is returned as it stands,
    # with 200 rather than 201: nothing is created, so nothing is audited.
    existing = await _alias_record_at(db, zone_id, body.name, written_type)
    if existing is not None and _is_own_alias(existing, ip.id):
        response.status_code = status.HTTP_200_OK
        return existing
    for held in queued:
        if held.name.lower() == body.name.lower() and held.record_type == written_type:
            response.status_code = status.HTTP_200_OK
            return AliasResponse.model_validate(held).model_copy(update={"waiting": True})
    await _create_alias_records(
        db, ip, subnet, [body], zone_id=zone_id, user=current_user, waiting=waiting
    )
    res = await db.execute(
        select(DNSRecord)
        .where(
            DNSRecord.zone_id == zone_id,
            DNSRecord.name == body.name,
            DNSRecord.record_type == written_type,
            DNSRecord.ip_address_id == ip.id,
            DNSRecord.ip_alias.is_(True),
            (
                DNSRecord.deletion_batch_id == zone_none_alias_batch_id(ip.id)
                if waiting
                else DNSRecord.deleted_at.is_(None)
            ),
        )
        .execution_options(include_deleted=True)
    )
    rec = res.scalar_one_or_none()
    if rec is None:
        raise HTTPException(status_code=409, detail="Alias already exists or failed to create")
    db.add(
        _audit(
            current_user,
            "create",
            "dns_record",
            str(rec.id),
            rec.fqdn,
            new_value={
                "name": rec.name,
                "record_type": rec.record_type,
                "value": rec.value,
                "alias_of": str(ip.id),
                **({"waiting": True} if waiting else {}),
            },
        )
    )
    created = AliasResponse.model_validate(rec).model_copy(update={"waiting": waiting})
    await db.commit()
    return created


@router.delete(
    "/addresses/{address_id}/aliases/{record_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_alias(
    address_id: uuid.UUID,
    record_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
) -> None:
    ip = await get_live_address(db, address_id)
    if ip is None:
        raise HTTPException(status_code=404, detail="IP address not found")
    await _require_ip_writable(db, current_user, ip)
    # The route's ``delete`` must cover this address too (#3636), as on the
    # address's own delete.
    await _require_ip_deletable(db, current_user, ip)
    rec = await db.get(DNSRecord, record_id)
    if rec is None:
        # #6880 — one added while the address was out of DNS is stored withdrawn,
        # and whoever added it may take it back: it was never served.
        rec = await db.scalar(
            select(DNSRecord)
            .where(
                DNSRecord.id == record_id,
                DNSRecord.deletion_batch_id == zone_none_alias_batch_id(ip.id),
            )
            .execution_options(include_deleted=True)
        )
    if rec is None or rec.ip_address_id != ip.id:
        raise HTTPException(status_code=404, detail="Alias not found")
    if not rec.ip_alias:
        # #2084 — a host record (the primary, or one published into an extra
        # zone) or a PTR is not an alias, whatever the address links to.
        raise HTTPException(
            status_code=409,
            detail="Can't delete the address's own DNS record — change the IP's hostname, its extra zones, or delete the IP instead.",
        )
    zone = await db.get(DNSZone, rec.zone_id)
    if zone is not None and rec.deleted_at is None:
        await _enqueue_dns_op(
            db,
            zone,
            "delete",
            rec.name,
            rec.record_type,
            rec.value,
            rec.ttl,
            record_id=rec.id,
        )
    db.add(
        _audit(
            current_user,
            "delete",
            "dns_record",
            str(rec.id),
            rec.fqdn,
            old_value=await audit_deleted_row(db, rec),
        )
    )
    await db.delete(rec)
    await db.commit()


class ProfileScanRequest(BaseModel):
    """Optional override of the subnet's configured auto-profile preset.

    When ``preset`` is omitted, ``services.profiling.auto_profile.enqueue_now``
    falls back to ``Subnet.auto_profile_preset``.
    """

    preset: str | None = None

    @field_validator("preset")
    @classmethod
    def _v(cls, v: str | None) -> str | None:
        if v is None:
            return v
        allowed = {
            "quick",
            "service_version",
            "os_fingerprint",
            "service_and_os",
            "default_scripts",
            "udp_top1000",
            "aggressive",
        }
        if v not in allowed:
            raise ValueError(f"preset must be one of: {', '.join(sorted(allowed))}")
        return v


class ProfileScanResponse(BaseModel):
    scan_id: uuid.UUID
    preset: str
    status: str


@router.post(
    "/addresses/{address_id}/profile",
    response_model=ProfileScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
    # An nmap scan under the un-gated IPAM router (#2279): 404 with the
    # nmap module off, exactly as /nmap/scans does.
    dependencies=[Depends(require_module("tools.nmap"))],
)
async def profile_address(
    address_id: uuid.UUID,
    body: ProfileScanRequest,
    current_user: CurrentUser,
    db: DB,
) -> ProfileScanResponse:
    """Operator-triggered "Re-profile now" for an IP.

    Bypasses the subnet-level dedupe window — the operator just told us
    to scan again — but still respects the per-subnet concurrency cap
    (returns 429 when exceeded), and 503 says that the job queue did
    not answer (#7253). The dispatched scan flows through the
    same NmapScan pipeline as auto-profiles and operator-initiated
    scans; on success the runner stamps ``last_profiled_at`` +
    ``last_profile_scan_id`` back on the IP.
    """
    ip = await get_live_address(db, address_id)
    if ip is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP address not found")
    _enforce_subnet_token_scope(current_user, ip.subnet_id, "write")

    from app.services.nmap.jobs import JOB_NOT_SENT, send_scan_job
    from app.services.profiling.auto_profile import ProbeSuppressed, enqueue_now

    try:
        scan = await enqueue_now(db, ipam_row=ip, preset=body.preset)
    except ProbeSuppressed as exc:
        # Fragile-device suppression (#722) — a standing refusal, not a
        # transient one, so 422 rather than the cap's 429. There is
        # deliberately no override on this endpoint: an operator who
        # genuinely must scan a suppressed host has the audited
        # superadmin path on /nmap/scans.
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc
    except ValueError as exc:
        # Concurrency cap reached — surfaced as 429 so the UI can show
        # a "try again in a moment" message rather than treating this
        # as a permanent failure.
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc

    db.add(
        _audit(
            current_user,
            "create",
            "ip_address",
            str(ip.id),
            f"profile_scan {ip.address}",
            new_value={"scan_id": str(scan.id), "preset": scan.preset},
        )
    )
    await db.commit()
    await db.refresh(scan)
    if not await send_scan_job(db, scan):
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, JOB_NOT_SENT)
    return ProfileScanResponse(scan_id=scan.id, preset=scan.preset, status=scan.status)


class DHCPFingerprintResponse(BaseModel):
    """Passive DHCP fingerprint surface for the IP detail modal.

    Mirrors ``DHCPFingerprint`` columns one-for-one. Fingerbank
    fields are nullable when no API key is configured or the lookup
    hasn't run yet — the UI shows the raw signature in either case.
    """

    mac_address: str
    option_55: str | None
    option_60: str | None
    option_77: str | None
    client_id: str | None
    fingerbank_device_id: int | None
    fingerbank_device_name: str | None
    fingerbank_device_class: str | None
    fingerbank_manufacturer: str | None
    fingerbank_score: int | None
    fingerbank_last_lookup_at: datetime | None
    fingerbank_last_error: str | None
    first_seen_at: datetime
    last_seen_at: datetime

    model_config = {"from_attributes": True}

    @field_validator("mac_address", mode="before")
    @classmethod
    def coerce_mac(cls, v: Any) -> Any:
        return str(v) if v is not None else v


@router.get(
    "/addresses/{address_id}/dhcp-fingerprint",
    response_model=DHCPFingerprintResponse,
)
async def get_address_dhcp_fingerprint(
    address_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
) -> DHCPFingerprintResponse:
    """Fetch the DHCP fingerprint row keyed by this IP's MAC.

    404s when the IP has no MAC, or when no fingerprint has been
    captured yet for that MAC. The agent's scapy sniffer must be
    enabled (``DHCP_FINGERPRINT_ENABLED=1``) for these rows to
    populate.
    """
    ip = await get_live_address(db, address_id)
    if ip is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP address not found")

    from app.services.profiling.passive import get_fingerprint_for_ip

    fingerprint = await get_fingerprint_for_ip(db, ip=ip)
    if fingerprint is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No DHCP fingerprint recorded for this IP's MAC",
        )
    return DHCPFingerprintResponse.model_validate(fingerprint)


@router.delete("/addresses/{address_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_address(
    address_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    permanent: bool = Query(
        default=False, description="Permanently delete instead of marking orphan"
    ),
) -> None:
    await share_address_write_of_addresses(db, [address_id])  # #6448: first lock
    ip = await get_live_address(db, address_id)
    if ip is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP address not found")
    # Address-set write delegation (#103), then a delete grant that covers THIS
    # address (delete on its subnet, or on an address set containing it). Both
    # come before anything else is said about the row.
    await _require_ip_writable(db, current_user, ip)
    await _require_ip_deletable(db, current_user, ip)
    _enforce_subnet_token_scope(current_user, ip.subnet_id, "delete")
    # #6208 — the row before anything that hangs off it (reservation, zones,
    # audit chain), as every other writer of it takes them.
    ip = await _lock_live_address(db, ip)

    # Dynamic-lease mirrors are owned by the DHCP server. Deleting one here
    # would just get recreated on the next pull cycle — block it so the user
    # sees why and goes to release the lease at the source. (The lease-pull
    # task deletes these rows via its own SessionLocal, not this endpoint.)
    if ip.auto_from_lease:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "This IP mirrors a dynamic DHCP lease. Release or convert "
                "the lease at the DHCP server; the IPAM row will be removed "
                "automatically on the next pull cycle."
            ),
        )

    subnet = await db.get(Subnet, ip.subnet_id)

    # Clean up any DHCP static reservations tied to this IP. The FK is
    # ``ondelete=SET NULL`` (so a stray orphan row can't block an IP delete),
    # but without this step a reservation stays on Windows / Kea forever and
    # the DB row lingers with a null ip_address_id. Push the delete through
    # the write-through first — if Windows refuses, we raise 502 before
    # committing and no drift is introduced.
    # #1628 — a reservation created from the IPAM side is also linked from
    # the row (``static_assignment_id``); match it even if its forward
    # link (``ip_address_id``) was never stamped.
    statics_rows = (await _linked_statics_by_ip(db, [ip])).get(ip.id, [])
    _require_static_delete(current_user, statics_rows, f"Address {ip.address}")
    # Batched push on windows_dhcp servers (one WinRM round trip per
    # server instead of one per row); ABC default loops sequentially for
    # Kea / ISC. Typically one row — the batch overhead is negligible.
    # #3891 — refuse a bound permanent delete BEFORE any DHCP write-through:
    # the 409 rolls the DB back, but a Windows / FortiGate reservation removal
    # would already have left the process.
    if permanent:
        await refuse_if_e911_bound(db, f"address {ip.address}", ip_ids=[ip.id])
    # The whole row as it was, before the reservation / DNS teardown below
    # edits it (#883).
    deleted_row = await audit_deleted_row(db, ip)
    # Zones before the reservation's audit row (``app.services.lock_order``).
    await lock_zones_for_addresses(db, retracting=[ip])
    await _remove_linked_statics(db, current_user, statics_rows)

    if permanent:
        subnet_id = ip.subnet_id
        # Remove auto-generated DNS record before deleting the IP (FK would null it anyway,
        # but we want a clean delete and fqdn cleared)
        if subnet:
            await _sync_dns_record(db, ip, subnet, action="delete")
        await _purge_withdrawn_aliases(db, [ip.id])
        await purge_trashed_address_records(db, [ip.id])
        db.add(
            _audit(
                current_user,
                "delete",
                "ip_address",
                str(ip.id),
                str(ip.address),
                old_value=deleted_row,
            )
        )
        await db.delete(ip)
        await db.flush()
        await _update_utilization(db, subnet_id)
        if subnet:
            await _update_block_utilization(db, subnet.block_id)
    else:
        # Soft-delete: mark as orphan; remove DNS record since the name is being
        # released. The aliases are withdrawn, not deleted, so the row's
        # Restore brings them back (#2604).
        await _withdraw_aliases(db, current_user, ip)
        if subnet:
            await _sync_dns_record(db, ip, subnet, action="delete", marking_orphan=True)
        old_status = ip.status
        # #6870 — an operator's write, so a mirror leaves the row an orphan.
        before_edit = edit_snapshot(ip)
        ip.status = "orphan"
        stamp_operator_edit(ip, before_edit)
        db.add(
            _audit(
                current_user,
                "update",
                "ip_address",
                str(ip.id),
                str(ip.address),
                old_value={"status": old_status, AUDIT_INCOMPLETE_KEY: []},
                new_value={"status": "orphan"},
                changed_fields=["status"],
            )
        )
        await db.flush()
        await _update_utilization(db, ip.subnet_id)
        if subnet:
            await _update_block_utilization(db, subnet.block_id)
    await db.commit()


class PurgeOrphansRequest(BaseModel):
    ip_ids: list[uuid.UUID]


@router.post("/subnets/{subnet_id}/orphans/purge")
async def purge_orphans(
    subnet_id: uuid.UUID,
    body: PurgeOrphansRequest,
    current_user: CurrentUser,
    db: DB,
) -> dict[str, int]:
    """Permanently delete the given orphan IPs in this subnet.

    The router gate requires ``delete`` here, as for a permanent single-row
    ``DELETE /addresses/{id}`` (``MULTI_ROW_DELETE_SUFFIXES``); the ``write`` on
    the subnet below is the per-subnet check the single delete makes too.

    The UI lists orphans from `GET /subnets/{id}/addresses?status=orphan` (client-
    side filter) and passes the chosen ids here. We scope by subnet so a stale UI
    can't purge rows from a different subnet.
    """
    _require_type_write(current_user, "subnet")
    await share_address_write(db, [subnet_id])  # #6448: first lock
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    _enforce_subnet_token_scope(current_user, subnet_id, "delete")
    if not body.ip_ids:
        return {"purged": 0}
    res = await db.execute(
        select(IPAddress).where(
            IPAddress.subnet_id == subnet_id,
            IPAddress.id.in_(body.ip_ids),
            IPAddress.status == "orphan",
        )
    )
    # #6208 — every row before the first audit row; one that stopped being an
    # orphan or was purged while this request waited is left alone.
    rows = [
        ip
        for ip in await _lock_live_addresses(db, list(res.scalars().all()))
        if ip.status == "orphan"
    ]
    await refuse_if_e911_bound(db, "these orphan addresses", ip_ids=[ip.id for ip in rows])  # #3891
    # Gather any lingering DHCP reservations across all orphan IPs in one
    # query, then push-delete them in one batched WinRM round trip per
    # server (versus one round trip per IP × one per static). Normally
    # ``delete_address``'s orphan-transition already removed these; the
    # loop catches older orphans created before that code existed.
    lingering_statics = list(
        {
            st.id: st
            for linked in (await _linked_statics_by_ip(db, rows)).values()
            for st in linked
        }.values()
    )
    _require_static_delete(current_user, lingering_statics, "This purge")
    deleted_rows = {ip.id: await audit_deleted_row(db, ip) for ip in rows}  # #883
    await _push_statics_removal(db, lingering_statics)

    await lock_zones_for_addresses(db, retracting=rows, large_delete=True)
    await _delete_address_rows(db, rows)
    # Audit rows last: the first takes the audit-chain lock, which every other
    # write needs, so it is held only from here to the commit (#6259).
    await _audit_and_delete_statics(db, current_user, lingering_statics)
    db.add_all(
        [
            _audit(
                current_user,
                "delete",
                "ip_address",
                str(ip.id),
                str(ip.address),
                old_value=deleted_rows[ip.id],
            )
            for ip in rows
        ]
    )
    await db.flush()
    await _update_utilization(db, subnet_id)
    await _update_block_utilization(db, subnet.block_id)
    await db.commit()
    return {"purged": len(rows)}


# ── Bulk allocate (subnet-level) ─────────────────────────────────────────────
#
# Stamp a contiguous IP range with name templating in one shot — the
# operator types ``192.168.0.100`` → ``192.168.0.200`` plus a hostname
# template like ``dhcp-{n}`` and the endpoint creates IPAM rows + DNS
# records in a single transaction. Two endpoints: ``/preview`` (read-only
# blast radius) and the bare commit (advisory-locks the subnet).
#
# Template language is a small subset of Python's ``{name[:fmt]}``:
#
#   {n}       → iterator value (starts at ``template_start``, default 1)
#   {n:03d}   → zero-padded decimal
#   {n:x}     → hex (and any other ``str.format`` int-format)
#   {oct1}    → first octet of the IP (IPv4 only)
#   {oct2-4}  → other octets
#
# Anything outside those tokens is literal. The same token grammar is
# mirrored client-side for live preview as the operator types — keep them
# in sync.

_BULK_MAX_IPS = 1024
_BULK_ALLOC_ALLOWED_STATUSES = frozenset({"allocated", "reserved", "deprecated"})
# Token format specs the console's live preview also implements (#2071), for
# ``{n}`` and ``{oct1}``-``{oct4}`` alike: plain, ``d``, ``x`` / ``X``, each
# optionally zero-padded to a width of at most 99 (``03``, ``03d``, ``04x``).
# Anything else renders differently in Python and in the browser (``{n:_}``,
# ``{n:,}``, ``{oct4:03}`` on a string octet gives ``100``) or pads with spaces
# (``{n:5d}``), so it is refused instead of previewing one name and storing
# another. The width cap also stops ``{n:0999999999d}`` allocating a gigabyte
# per candidate.
# Matched with ``fullmatch``: ``$`` also matches before a trailing newline,
# which let ``{n:d\n}`` through to render as the unpadded fallback.
_BULK_SPEC_RE = re.compile(r"(?:0[1-9][0-9]?)?[dxX]?")
# Upper bound on the iterator: the browser computes names with IEEE doubles,
# which stop being exact integers past 2**53, and render 1e21 as ``1e+21``.
_BULK_TEMPLATE_START_MAX = 999_999_999
_BULK_TEMPLATE_FIELDS: frozenset[str] = frozenset({"n", "oct1", "oct2", "oct3", "oct4"})


def _bulk_template_has_token(template: str) -> bool:
    """Linear-time check — does the template carry a real interpolation
    token? Uses the same ``string.Formatter`` parser as the renderer so
    escaped braces (``{{n}}``) are correctly treated as literal.
    Warns the operator when N>1 IPs would all collapse to the same
    hostname."""
    try:
        parsed = string.Formatter().parse(template)
    except ValueError:
        return False
    for _literal, field_name, _spec, _conv in parsed:
        if field_name in _BULK_TEMPLATE_FIELDS:
            return True
    return False


def _bulk_template_format_error(template: str) -> str | None:
    """Reason the template uses a token form the live preview can't mirror."""
    if not template.isascii():
        # validate_host_label would IDNA-encode a unicode name to ``xn--…``,
        # which the console cannot preview; bulk names stay ASCII.
        return "Template must be ASCII; host names are letters, digits and hyphens."
    try:
        parsed = list(string.Formatter().parse(template))
    except ValueError as exc:
        return f"Template is malformed: {exc}"
    for _literal, field_name, spec, conversion in parsed:
        if field_name is None:
            continue
        if conversion:
            return f"Template token {{{field_name}!{conversion}}}: conversions are not supported."
        if field_name in _BULK_TEMPLATE_FIELDS and not _BULK_SPEC_RE.fullmatch(spec or ""):
            return (
                f"Template token {{{field_name}:{spec}}} is not supported; use "
                f"{{{field_name}}}, {{{field_name}:03d}} (zero-pad), "
                f"{{{field_name}:x}} or {{{field_name}:X}}."
            )
    return None


def _bulk_stored_hostname(rendered: str) -> str:
    """The name bulk allocate stores for one rendered template (#2071).

    Raises ``ValueError`` when the rendering is not a host label. Pinned
    against the console's copy (``frontend/src/lib/bulk-allocate-template.ts``)
    by the shared vectors in ``bulk-allocate-template.vectors.json``.
    """
    return validate_host_label(rendered, field="hostname")


def _expand_bulk_template(
    template: str,
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    n: int,
) -> str:
    """Substitute ``{n}`` / ``{oct1-4}`` tokens.

    Implementation note — we used to drive this with a hand-rolled
    regex (``\\{(n|oct[1-4])(?::([^}]+))?\\}``) but CodeQL flagged the
    inner ``[^}]+`` as polynomial-redos under
    ``re.sub`` (alerts #19 + #20): for inputs starting with ``{{n:``
    and many repetitions thereof, every starting ``{`` triggers an
    O(n) backtrack scan, taking the whole substitution to O(n²).
    Pydantic caps ``hostname_template`` at 128 chars so the practical
    surface is small, but the warning shouldn't be ignored.

    Replaced by Python's stdlib ``string.Formatter`` parser, which is
    a C-implemented linear-time tokenizer — exactly the grammar we
    want anyway (``{n}`` / ``{n:03d}`` / ``{oct1}``) without the
    custom regex. A spec ``format`` refuses degrades to ``str(value)``
    rather than raising; the IPAM bulk path refuses such specs up front
    (``_bulk_template_format_error``, #2071), and the multicast path, which
    has no browser-side preview to disagree with, renders the fallback."""
    octets = str(ip_obj).split(".") if isinstance(ip_obj, ipaddress.IPv4Address) else []

    def _value_for(field_name: str) -> str | int | None:
        if field_name == "n":
            return n
        if len(field_name) == 4 and field_name.startswith("oct") and field_name[3] in "1234":
            idx = int(field_name[3]) - 1
            # An int, so ``{oct4:03d}`` pads like ``{n:03d}`` (as a string
            # octet ``d`` raised and the spec was silently dropped).
            return int(octets[idx]) if 0 <= idx < len(octets) else ""
        return None  # unknown token — leave literal

    formatter = string.Formatter()
    out_parts: list[str] = []
    try:
        parsed = list(formatter.parse(template))
    except ValueError:
        # Malformed template (unbalanced braces, etc) — return literal so
        # the operator can see + correct the bad input.
        return template

    for literal_text, field_name, format_spec, conversion in parsed:
        out_parts.append(literal_text)
        if field_name is None:
            continue
        value = _value_for(field_name)
        if value is None:
            # Unknown token — re-emit literally so {server}-style typos
            # surface in the preview without raising.
            spec_part = f":{format_spec}" if format_spec else ""
            conv_part = f"!{conversion}" if conversion else ""
            out_parts.append(f"{{{field_name}{conv_part}{spec_part}}}")
            continue
        try:
            out_parts.append(format(value, format_spec or ""))
        except (ValueError, TypeError):
            out_parts.append(str(value))
    return "".join(out_parts)


class BulkAllocateItem(BaseModel):
    address: str
    hostname: str
    fqdn: str | None
    in_use: bool
    in_dynamic_pool: bool
    fqdn_collision: bool


class BulkAllocateRequest(BaseModel):
    range_start: str
    range_end: str
    hostname_template: str = Field(min_length=1, max_length=128)
    template_start: int = Field(default=1, ge=0, le=_BULK_TEMPLATE_START_MAX)
    status: str = "allocated"
    description: str | None = None
    dns_zone_id: str | None = None
    create_dns_records: bool = True
    on_collision: str = "skip"  # "skip" | "abort"
    # ``IPAddress.tags`` is JSONB dict (not a list) — matches the rest of
    # IPAM. Empty dict means "no tags".
    tags: dict[str, Any] = Field(default_factory=dict)
    custom_fields: dict[str, Any] = Field(default_factory=dict)

    @field_validator("dns_zone_id")
    @classmethod
    def _validate_dns_zone_id(cls, v: str | None) -> str | None:
        return check_zone_uuid(v, blank="")


class BulkAllocatePreviewResponse(BaseModel):
    total: int
    will_create: int
    conflicts_in_use: int
    conflicts_in_pool: int
    conflicts_fqdn: int
    # Addresses the caller may not write (outside every address set it holds
    # on this subnet, #103); the commit skips these as ``skipped_no_perm``.
    conflicts_no_perm: int = 0
    sample: list[BulkAllocateItem]
    warnings: list[str]


class BulkAllocateCommitResponse(BaseModel):
    created: int
    skipped_in_use: int
    skipped_in_pool: int
    skipped_fqdn_collision: int
    # IPs the caller has no write permission on (subnet-wide nor any address
    # set covering them) — #103 delegation.
    skipped_no_perm: int = 0
    sample_created: list[str]
    summary: list[str]


async def _build_bulk_allocate_candidates(
    db: AsyncSession,
    subnet: Subnet,
    body: BulkAllocateRequest,
) -> tuple[list[BulkAllocateItem], list[str], uuid.UUID | None]:
    """Validate + render the per-IP candidate list for preview and commit.

    Shared by both endpoints so they always agree on what the conflict
    flags mean. Raises ``HTTPException`` for hard validation errors
    (range outside subnet, range too large, malformed template); soft
    issues end up in the returned ``warnings`` list.
    """
    if body.status not in _BULK_ALLOC_ALLOWED_STATUSES:
        raise HTTPException(
            status_code=422,
            detail=f"status must be one of {sorted(_BULK_ALLOC_ALLOWED_STATUSES)}",
        )
    if body.on_collision not in {"skip", "abort"}:
        raise HTTPException(status_code=422, detail="on_collision must be 'skip' or 'abort'")

    try:
        start = ipaddress.ip_address(body.range_start)
        end = ipaddress.ip_address(body.range_end)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid IP in range: {exc}") from exc
    if type(start) is not type(end):
        raise HTTPException(
            status_code=422,
            detail="range_start and range_end must be the same address family",
        )
    if int(start) > int(end):
        raise HTTPException(status_code=422, detail="range_start must be ≤ range_end")

    net = _parse_network(str(subnet.network))
    if start not in net or end not in net:
        raise HTTPException(
            status_code=422,
            detail=f"Range must be inside subnet {subnet.network}",
        )

    total = int(end) - int(start) + 1
    if total > _BULK_MAX_IPS:
        raise HTTPException(
            status_code=422,
            detail=f"Range too large ({total} IPs); max {_BULK_MAX_IPS} per call",
        )

    # Every generated name must be a host label by the rule the single
    # allocate path applies to each label of its hostname (core/dns_names,
    # #2071); the stored name is the normalized (lower-cased) one, as there,
    # so preview == stored.
    fmt_err = _bulk_template_format_error(body.hostname_template)
    if fmt_err:
        raise HTTPException(status_code=422, detail=fmt_err)
    hostnames: list[str] = []
    bad_names: list[str] = []
    bad_count = 0
    for idx in range(total):
        ip_obj = ipaddress.ip_address(int(start) + idx)
        raw = _expand_bulk_template(body.hostname_template, ip_obj, body.template_start + idx)
        try:
            hostnames.append(_bulk_stored_hostname(raw))
        except ValueError as exc:
            hostnames.append(raw)
            bad_count += 1
            if len(bad_names) < 5:
                bad_names.append(f"#{idx + 1} ({ip_obj}) '{raw}': {exc}")
    if bad_count:
        more = f" (and {bad_count - len(bad_names)} more)" if bad_count > len(bad_names) else ""
        raise HTTPException(
            status_code=422,
            detail=(
                f"Template produces {bad_count} invalid host name(s): "
                + "; ".join(bad_names)
                + more
                + ". Host names are letters, digits and hyphens, with no leading or "
                "trailing hyphen, at most 63 characters."
            ),
        )

    warnings: list[str] = []
    if total > 1 and not _bulk_template_has_token(body.hostname_template):
        warnings.append("Template has no {n}/{oct1-4} token — every IP gets the same hostname.")

    dynamic_ranges = await _load_dynamic_pool_ranges(db, subnet.id)

    existing_rows = await db.execute(
        # An ``available`` row is a free slot (#2980, #3319): the commit takes it
        # over, as Next available and Specific IP do, so it is not "in use".
        select(IPAddress.address).where(IPAddress.subnet_id == subnet.id, holds_address())
    )
    existing_ips = {str(addr) for (addr,) in existing_rows.all()}
    reserved_ips = {str(ip) for ip in await db.scalars(reserved_addresses(subnet.id))}
    if isinstance(net, ipaddress.IPv4Network):
        # A subnet made with skip_auto_addresses holds no network / broadcast
        # rows, but its total leaves both out (#3321): refuse them, as a single
        # create does, rather than store a host the figures cannot count.
        for edge in sorted(boundary_addresses(net, subnet.kind) - existing_ips):
            if start <= ipaddress.ip_address(edge) <= end:
                raise HTTPException(
                    status_code=422,
                    detail=(
                        f"{edge} is the network or broadcast address of {subnet.network} "
                        "and cannot hold a host; leave it out of the range."
                    ),
                )

    explicit_zone = uuid.UUID(body.dns_zone_id) if body.dns_zone_id else None
    effective_zone = explicit_zone or await _resolve_effective_zone(db, subnet)

    items: list[BulkAllocateItem] = []
    name_pairs: list[tuple[str, int]] = []  # (lower hostname, idx)
    for idx in range(total):
        ip_int = int(start) + idx
        ip_obj = ipaddress.ip_address(ip_int)
        ip_str = str(ip_obj)
        hostname = hostnames[idx]
        items.append(
            BulkAllocateItem(
                address=ip_str,
                hostname=hostname,
                fqdn=None,
                # A reservation with no IPAM row holds its address (#6078).
                in_use=ip_str in existing_ips or ip_str in reserved_ips,
                in_dynamic_pool=_ip_int_in_dynamic_pool(ip_int, dynamic_ranges),
                fqdn_collision=False,
            )
        )
        name_pairs.append((hostname.lower(), idx))

    # FQDN collision: existing rows in the same zone, plus any duplicate
    # within this batch (operator template that maps multiple IPs to the
    # same hostname). One bulk SELECT keeps it cheap on a 1000-IP range.
    if body.create_dns_records and effective_zone is not None and name_pairs:
        zone = await db.get(DNSZone, effective_zone)
        zone_domain = zone.name.rstrip(".") if zone is not None else None
        host_set = {h for (h, _) in name_pairs}
        rows = await db.execute(
            select(IPAddress.hostname).where(
                func.lower(IPAddress.hostname).in_(host_set),
                IPAddress.forward_zone_id == effective_zone,
                # A free ``available`` row's leftover name is not a taken one,
                holds_address(),
                # nor is the name of an address whose subnet is in the Trash (#6966).
                live_subnet_clause(),
            )
        )
        taken_hosts = {h.lower() for (h,) in rows.all() if h}
        # #6143 — nor is one another address's record still answers free.
        answering: dict[str, set[str]] = {}
        for rec_name, rec_address in (
            await db.execute(
                select(DNSRecord.name, IPAddress.address)
                .join(IPAddress, IPAddress.id == DNSRecord.ip_address_id)
                .where(*host_records_named([effective_zone], list(host_set)))
            )
        ).all():
            answering.setdefault(rec_name.lower(), set()).add(str(rec_address))
        # #6090 — and a name a CNAME holds takes no host record at all.
        if zone is not None and ipam_authors_zone(zone):
            from app.services.dns.sync_check import cname_names_in_zone  # noqa: PLC0415

            taken_hosts |= host_set & await cname_names_in_zone(db, zone.id)
        for h_lower, idx in name_pairs:
            if zone_domain:
                items[idx].fqdn = f"{items[idx].hostname}.{zone_domain}"
            if h_lower in taken_hosts or answering.get(h_lower, set()) - {items[idx].address}:
                items[idx].fqdn_collision = True
        seen_in_batch: set[str] = set()
        for h_lower, idx in name_pairs:
            if items[idx].in_use or items[idx].in_dynamic_pool:
                continue
            if h_lower in seen_in_batch:
                items[idx].fqdn_collision = True
            else:
                seen_in_batch.add(h_lower)

    # A tenant user takes no name another tenant holds in the shared zone, with
    # DNS records off too: the next DNS sync publishes into the subnet's zone.
    if name_pairs and session_scope(db) is not None:
        name_zone = effective_zone or await _resolve_effective_zone(db, subnet)
        theirs = await _names_of_other_tenants(
            db, {h for (h, _) in name_pairs}, [name_zone] if name_zone else []
        )
        for h_lower, idx in name_pairs:
            if (h_lower, name_zone) in theirs:
                items[idx].fqdn_collision = True

    return items, warnings, effective_zone


def _assert_bulk_allocate_kind(subnet: Subnet) -> None:
    """Refuse a subnet kind bulk allocate cannot stamp rows into (422).

    Shared by the preview and the commit so the preview never offers
    addresses the commit then refuses (#5165).
    """
    if subnet.kind == "multicast":
        raise HTTPException(
            status_code=422,
            detail=(
                "Subnet is multicast; use /multicast/groups/bulk-allocate "
                "for sequential address stamping."
            ),
        )


async def _refuse_bulk_names(
    db: AsyncSession,
    user: User,
    body: "BulkAllocateRequest",
    items: list["BulkAllocateItem"],
    zone_id: uuid.UUID | None,
    no_perm: Callable[[str], bool],
) -> None:
    """422 when a name a bulk allocate would publish does not fit its zone: the
    rule and words of the strict sync (#2920), which would abort the batch."""
    if not body.create_dns_records or zone_id is None:
        return
    zone = await db.get(DNSZone, zone_id)
    if zone is None or zone.deleted_at is not None:
        return
    domain = zone.name.rstrip(".")
    for i in items:
        if i.in_use or i.in_dynamic_pool or i.fqdn_collision or no_perm(i.address):
            continue
        name_err = host_in_zone_error_for_user(
            i.hostname,
            domain,
            name_zone=user_has_permission(user, "read", "dns_zone", str(zone_id)),
        )
        if name_err is not None:
            raise HTTPException(status_code=422, detail=name_err)


@router.post(
    "/subnets/{subnet_id}/bulk-allocate/preview",
    response_model=BulkAllocatePreviewResponse,
)
@read_only_post
async def bulk_allocate_preview(
    subnet_id: uuid.UUID,
    body: BulkAllocateRequest,
    current_user: CurrentUser,
    db: DB,
) -> BulkAllocatePreviewResponse:
    """Read-only blast radius for a bulk-allocate."""
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    # The preview applies the same subnet scope as the commit.
    _enforce_subnet_token_scope(current_user, subnet_id, "write")
    _assert_bulk_allocate_kind(subnet)
    # The preview reports name collisions in the zone the body names, so it
    # is held to the same zone rule as the commit.
    await _assert_scoped_zones(db, current_user, subnet, [body.dns_zone_id])
    await _enforce_zone_token_scope(db, current_user, subnet, [body.dns_zone_id])
    await assert_zones_exist(db, [body.dns_zone_id])

    # Address-set write delegation (#103): the same per-address test the
    # commit applies. A caller who can write nothing on this subnet is refused
    # rather than shown its occupancy.
    subnet_writable = user_has_permission(current_user, "write", "subnet", subnet_id)
    set_ranges = await _load_writable_set_ranges(db, current_user, subnet_id)
    if not subnet_writable and not set_ranges:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No write permission on subnet or any address set on it.",
        )

    def _no_perm(addr: str) -> bool:
        try:
            return not _user_can_write_ip(
                current_user, int(ipaddress.ip_address(addr)), subnet_writable, set_ranges
            )
        except ValueError:
            return True

    items, warnings, preview_zone_id = await _build_bulk_allocate_candidates(db, subnet, body)
    # #2920 — name here what the commit would refuse, in the commit's words.
    await _refuse_bulk_names(db, current_user, body, items, preview_zone_id, _no_perm)
    in_use = sum(1 for i in items if i.in_use)
    in_pool = sum(1 for i in items if not i.in_use and i.in_dynamic_pool)
    fqdn_coll = sum(1 for i in items if not i.in_use and not i.in_dynamic_pool and i.fqdn_collision)
    no_perm = sum(
        1
        for i in items
        if not i.in_use and not i.in_dynamic_pool and not i.fqdn_collision and _no_perm(i.address)
    )
    will_create = len(items) - in_use - in_pool - fqdn_coll - no_perm

    sample = items if len(items) <= 7 else items[:5] + items[-2:]

    return BulkAllocatePreviewResponse(
        total=len(items),
        will_create=will_create,
        conflicts_in_use=in_use,
        conflicts_in_pool=in_pool,
        conflicts_fqdn=fqdn_coll,
        conflicts_no_perm=no_perm,
        sample=sample,
        warnings=warnings,
    )


@router.post(
    "/subnets/{subnet_id}/bulk-allocate",
    response_model=BulkAllocateCommitResponse,
)
async def bulk_allocate_commit(
    subnet_id: uuid.UUID,
    body: BulkAllocateRequest,
    current_user: CurrentUser,
    db: DB,
) -> BulkAllocateCommitResponse:
    """Atomically allocate every non-conflicting IP in the range.

    ``on_collision='abort'`` refuses the whole batch on any conflict
    so the operator gets a clean retry path. ``on_collision='skip'``
    quietly drops conflicts and creates the rest.

    A second bulk allocate in the subnet, and a delete, split, merge, edit,
    resize or block move of the subnet, wait on its allocation gate; a next-address
    allocate waits on the row lock. That
    row lock is ``FOR KEY SHARE`` (#6334): the audit rows are written last, so
    a delete in this subnet takes the audit-chain lock and recounts the
    subnet while this request is still working, and a stronger lock here would
    deadlock with it.
    """
    # #6448: before the row lock below.
    await share_ipam_tree_of_subnets(db, [subnet_id])
    await lock_subnet_allocation(db, subnet_id)
    result = await db.execute(
        select(Subnet)
        .where(Subnet.id == subnet_id)
        .with_for_update(read=True, key_share=True, of=Subnet)
    )
    subnet = result.unique().scalar_one_or_none()
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    # Token-scope parity with the other address handlers (this one historically
    # lacked the check).
    _enforce_subnet_token_scope(current_user, subnet_id, "write")
    # GHSA-875w — a zone named in the body must be one the token may write.
    await _assert_scoped_zones(db, current_user, subnet, [body.dns_zone_id])
    await _enforce_zone_token_scope(db, current_user, subnet, [body.dns_zone_id])
    await assert_zones_exist(db, [body.dns_zone_id])
    _assert_bulk_allocate_kind(subnet)

    # Address-set write delegation (#103), resolved once for the whole batch.
    subnet_writable = user_has_permission(current_user, "write", "subnet", subnet_id)
    set_ranges = await _load_writable_set_ranges(db, current_user, subnet_id)

    def _no_perm(addr: str) -> bool:
        try:
            return not _user_can_write_ip(
                current_user, int(ipaddress.ip_address(addr)), subnet_writable, set_ranges
            )
        except ValueError:
            return True

    items, _warnings, zone_id = await _build_bulk_allocate_candidates(db, subnet, body)
    # #6334 — the rows are written before the names are published, so a name the
    # publish would refuse is refused here, before any write.
    await _refuse_bulk_names(db, current_user, body, items, zone_id, _no_perm)

    skipped_in_use = sum(1 for i in items if i.in_use)
    skipped_in_pool = sum(1 for i in items if not i.in_use and i.in_dynamic_pool)
    skipped_fqdn = sum(
        1 for i in items if not i.in_use and not i.in_dynamic_pool and i.fqdn_collision
    )
    # Only IPs that survive the other conflict buckets can be perm-blocked —
    # count them on the would-be-created set so the buckets don't double-count.
    skipped_no_perm = sum(
        1
        for i in items
        if not i.in_use and not i.in_dynamic_pool and not i.fqdn_collision and _no_perm(i.address)
    )
    total_conflicts = skipped_in_use + skipped_in_pool + skipped_fqdn + skipped_no_perm

    if body.on_collision == "abort" and total_conflicts > 0:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "message": (
                    f"{total_conflicts} of {len(items)} IPs conflict — "
                    "aborting (on_collision=abort)"
                ),
                "conflicts_in_use": skipped_in_use,
                "conflicts_in_pool": skipped_in_pool,
                "conflicts_fqdn": skipped_fqdn,
                "conflicts_no_perm": skipped_no_perm,
            },
        )

    await validate_custom_field_values(db, "ip_address", body.custom_fields)
    explicit_zone = uuid.UUID(body.dns_zone_id) if body.dns_zone_id else None
    wanted = [
        item
        for item in items
        if not (item.in_use or item.in_dynamic_pool or item.fqdn_collision)
        and not _no_perm(item.address)
    ]
    created_addrs = [item.address for item in wanted]

    def _fields(item: BulkAllocateItem) -> dict[str, Any]:
        return {
            "status": body.status,
            "hostname": item.hostname,
            # Coalesce: description is `str | None` on the request but the
            # column is NOT NULL. Passing None to the constructor marks the
            # attribute set, suppressing the model default="" → NOT NULL
            # violation → 500, rolling back the whole batch (#498).
            "description": body.description or "",
            "tags": dict(body.tags),
            "custom_fields": dict(body.custom_fields),
            "created_by_user_id": current_user.id,
        }

    # #6334 — the rows, then the zones, then the audit rows, which go in at the
    # commit: the first takes the audit-chain lock, which every other write and
    # every sign-in needs.
    available = await db.execute(
        select(IPAddress.address, IPAddress.id).where(
            IPAddress.subnet_id == subnet.id, IPAddress.status == "available"
        )
    )
    free_ids = {str(address): ip_id for address, ip_id in available.all()}
    taken_ids = [free_ids[item.address] for item in wanted if item.address in free_ids]
    await lock_address_rows(db, taken_ids)
    created = [
        IPAddress(subnet_id=subnet.id, address=item.address, **_fields(item))
        for item in wanted
        if item.address not in free_ids
    ]
    db.add_all(created)
    await db.flush()

    old_rows: list[IPAddress] = []
    if taken_ids:
        res = await db.execute(select(IPAddress).where(IPAddress.id.in_(taken_ids)))
        old_rows = list(res.scalars().all())
    zones = await _lock_zones_for_new_addresses(
        db,
        subnet,
        created_addrs,
        explicit_zone=explicit_zone,
        publish=body.create_dns_records,
        reclaimed=old_rows,
    )

    # Every allocated IP lands in the same subnet → same zone(s); batch the
    # DNS ops per zone so an agentless Windows-DNS primary takes one WinRM
    # round trip instead of one per IP (issue #341).
    async with _batched_dns_ops(db):
        reclaimed: list[IPAddress] = []
        for item in wanted:
            if item.address not in free_ids:
                continue
            # A free ``available`` row is taken over, not replaced (#2980).
            row = await take_address_row(
                db,
                subnet,
                item.address,
                current_user,
                defer_audits=True,
                **_fields(item),
            )
            reclaimed.append(row)

        if body.create_dns_records:
            await _publish_new_addresses(
                db,
                subnet,
                created,
                reclaimed,
                zones,
                explicit_zone=explicit_zone,
                user=current_user,
            )

    await db.flush()
    by_address = {str(ip.address): ip for ip in (*created, *reclaimed)}
    for item in wanted:
        defer_audit(
            db,
            _audit(
                current_user,
                "create",
                "ip_address",
                str(by_address[item.address].id),
                item.address,
                new_value={
                    "address": item.address,
                    "hostname": item.hostname,
                    "status": body.status,
                    "reason": "bulk_allocate",
                },
            ),
        )
    defer_audit(
        db,
        _audit(
            current_user,
            "bulk_allocate",
            "subnet",
            str(subnet.id),
            str(subnet.network),
            new_value={
                "range": f"{body.range_start} → {body.range_end}",
                "template": body.hostname_template,
                "status": body.status,
                "created": len(created_addrs),
                "skipped_in_use": skipped_in_use,
                "skipped_in_pool": skipped_in_pool,
                "skipped_fqdn": skipped_fqdn,
                "skipped_no_perm": skipped_no_perm,
            },
        ),
    )
    await _lock_for_recount(db, True)
    # The row lock above lets a soft delete of the subnet through: check again,
    # holding the row from here to the commit.
    still_live = await db.scalar(
        select(Subnet.id).where(Subnet.id == subnet_id).with_for_update(key_share=True, of=Subnet)
    )
    if still_live is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The subnet was deleted while its addresses were being created.",
        )
    _expire_counters(db)
    await _update_utilization(db, subnet_id)
    await _update_block_utilization(db, subnet.block_id)
    await db.commit()
    logger.info(
        "ipam_bulk_allocate",
        subnet_id=str(subnet_id),
        created=len(created_addrs),
        skipped_in_use=skipped_in_use,
        skipped_in_pool=skipped_in_pool,
        skipped_fqdn=skipped_fqdn,
        skipped_no_perm=skipped_no_perm,
    )

    sample_created = (
        created_addrs[:10] + created_addrs[-2:] if len(created_addrs) > 12 else created_addrs
    )
    summary: list[str] = [f"Created {len(created_addrs)} IPs in {subnet.network}."]
    if skipped_in_use:
        summary.append(f"Skipped {skipped_in_use} already-allocated IP(s).")
    if skipped_in_pool:
        summary.append(f"Skipped {skipped_in_pool} IP(s) inside dynamic DHCP pools.")
    if skipped_fqdn:
        summary.append(f"Skipped {skipped_fqdn} IP(s) due to FQDN collisions.")
    if skipped_no_perm:
        summary.append(f"Skipped {skipped_no_perm} IP(s) outside your write permission.")

    return BulkAllocateCommitResponse(
        created=len(created_addrs),
        skipped_in_use=skipped_in_use,
        skipped_in_pool=skipped_in_pool,
        skipped_fqdn_collision=skipped_fqdn,
        skipped_no_perm=skipped_no_perm,
        sample_created=sample_created,
        summary=summary,
    )


# ── Next available IP ──────────────────────────────────────────────────────────


class NextIPPreview(BaseModel):
    # ``None`` when nothing is free. The UI should hide the candidate line +
    # disable submit in that case.
    address: str | None
    # The strategy that picked ``address``: for IPv6 the subnet's
    # ``ipv6_allocation_policy``, whatever was asked. ``random`` means a
    # draw — the commit draws again, so ``address`` is one free candidate,
    # not the one the commit will hand out (#1307).
    strategy: str


@router.get("/subnets/{subnet_id}/next-ip-preview", response_model=NextIPPreview)
async def preview_next_ip(
    subnet_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    strategy: str = "sequential",
    mac_address: str | None = None,
) -> NextIPPreview:
    """Read-only peek at the IP ``allocate_next_ip`` would hand out next.

    Used by the ``Allocate IP`` modal to show the candidate without
    committing. No lock, no write — so two users opening the modal at
    the same time see the same candidate, and the commit re-picks for
    whichever submits second. The response's ``strategy`` is the one
    that picked the candidate; a ``random`` one is not repeatable, so
    the commit hands out a different address (#1307).

    ``mac_address`` is only consulted for EUI-64 (IPv6); ignored
    otherwise.
    """
    if strategy not in {"sequential", "random", "eui64"}:
        raise HTTPException(
            status_code=422,
            detail="strategy must be 'sequential', 'random', or 'eui64'",
        )
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    _enforce_subnet_token_scope(current_user, subnet_id, "read")
    if subnet.kind == "multicast":
        # No "next available" semantics for multicast — addresses
        # are operator-named stream identities, not endpoint slots.
        raise HTTPException(
            status_code=422,
            detail=(
                "Subnet is multicast; use /multicast/groups/bulk-allocate "
                "for sequential address stamping."
            ),
        )
    # Mirror ``allocate_next_ip``'s address-set delegation (#103) so the
    # previewed candidate is the same one the commit path would hand out
    # (#523). A caller without subnet-wide write is constrained to their
    # writable ranges; without that, the preview could show an IP the
    # commit then skips or 403s.
    subnet_writable = user_has_permission(current_user, "write", "subnet", subnet_id)
    set_ranges = await _load_writable_set_ranges(db, current_user, subnet_id)
    allowed_ranges = None if subnet_writable else set_ranges
    pick = await _pick_next_available_ip(
        db,
        subnet,
        strategy=strategy,
        mac_address=mac_address,
        allowed_ranges=allowed_ranges,
    )
    return NextIPPreview(
        address=str(pick.address) if pick.address else None, strategy=pick.strategy
    )


@router.post(
    "/subnets/{subnet_id}/next",
    response_model=IPAddressResponse,
    status_code=status.HTTP_201_CREATED,
)
async def allocate_next_ip(
    subnet_id: uuid.UUID, body: NextIPRequest, current_user: CurrentUser, db: DB
) -> IPAddress:
    """Atomically allocate the next available IP in the subnet."""
    _refuse_tenant_aliases(db, body.aliases)
    _refuse_beside_no_dns(body.dns_zone_id, body.extra_zone_ids, body.aliases)
    await validate_custom_field_values(db, "ip_address", body.custom_fields)
    # Lock the subnet row to serialise concurrent allocations. `of=Subnet`
    # restricts the FOR UPDATE to the base table; Subnet has joined-eager
    # relationships (vlan, etc.) and Postgres rejects FOR UPDATE on the
    # nullable side of an outer join. FOR UPDATE also waits for every
    # uncommitted address in the subnet (a DHCP import's), so the pick sees it.
    # #6448: the allocation gate first, so that no request creating or deleting
    # an address here holds the audit-chain lock while this one holds the row.
    await share_ipam_tree_of_subnets(db, [subnet_id])  # #6448: first lock
    await lock_subnet_allocation(db, subnet_id)
    result = await db.execute(
        select(Subnet).where(Subnet.id == subnet_id).with_for_update(of=Subnet)
    )
    subnet = result.unique().scalar_one_or_none()
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")
    _enforce_subnet_token_scope(current_user, subnet_id, "write")
    # Resolve address-set write delegation (#103) once, before the pick loop
    # so a caller scoped to one set can't allocate outside it.
    subnet_writable = user_has_permission(current_user, "write", "subnet", subnet_id)
    set_ranges = await _load_writable_set_ranges(db, current_user, subnet_id)
    # #8: a caller with neither subnet-wide write nor any writable address set
    # on this subnet can't allocate anywhere — 403 early with a clear message
    # rather than scanning the subnet and 403'ing per-candidate. When the
    # caller IS address-set-delegated (no subnet write), constrain the
    # candidate space to their writable ranges so the picker never hands out
    # an address outside them (which would then 403, or report "none available"
    # while free IPs exist outside their reach).
    if not subnet_writable and not set_ranges:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No write permission on this subnet or any address set on it.",
        )
    allowed_ranges = None if subnet_writable else set_ranges
    if subnet.kind == "multicast":
        raise HTTPException(
            status_code=422,
            detail=(
                "Subnet is multicast; allocate stream identities via " "/multicast/groups instead."
            ),
        )

    assert_static_dhcp_has_mac(
        body.status,
        body.mac_address,
        body.duid,
        # The address is picked below; its family is the subnet's.
        "::" if ":" in str(subnet.network) else None,
    )

    # A zone named in the body must be one the caller may publish into: the
    # subnet's own zones or one it holds write on (#2438), as create_address.
    await _assert_scoped_zones(
        db, current_user, subnet, [body.dns_zone_id, *(body.extra_zone_ids or [])]
    )
    # GHSA-875w — a zone named in the body must be one the token may write.
    await _enforce_zone_token_scope(
        db, current_user, subnet, [body.dns_zone_id, *(body.extra_zone_ids or [])]
    )
    await assert_zones_exist(db, [body.dns_zone_id, *(body.extra_zone_ids or [])])
    explicit_zone = uuid.UUID(body.dns_zone_id) if body.dns_zone_id else None
    # ``dns_zone_id: ""`` is the dialog's "None (no DNS record)" (#2466): the
    # address is allocated with no forward zone, no A and no PTR. Absent / null
    # still means "use the subnet's effective zone".
    no_dns = body.dns_zone_id == ""
    effective_zone = (
        None if no_dns else (explicit_zone or await _resolve_effective_zone(db, subnet))
    )
    if body.hostname:
        await _refuse_name_of_another_tenant(
            db, subnet, body.hostname, effective_zone, None if no_dns else body.extra_zone_ids
        )
    if body.hostname and not no_dns:
        await _assert_alias_names_fit(db, body.aliases, effective_zone)
        held = await hostname_cname_refusal(
            db,
            subnet,
            body.hostname,
            user=current_user,
            # The address is picked below; its family is the subnet's.
            address=str(subnet.network),
            zone_id=explicit_zone,
            extra_zone_ids=body.extra_zone_ids or [],
        )
        if held is not None:
            raise HTTPException(status.HTTP_409_CONFLICT, held)
    if not body.force:
        warnings = await _check_ip_collisions(
            db,
            hostname=body.hostname,
            forward_zone_id=effective_zone,
            mac_address=body.mac_address,
            role=body.role,
            space_id=subnet.space_id,
        )
        if warnings:
            warnings = await _redact_foreign_collisions(db, current_user, subnet_id, warnings)
            raise _collision_http_exc(warnings)

    chosen = (
        await _pick_next_available_ip(
            db,
            subnet,
            strategy=body.strategy,
            mac_address=body.mac_address,
            allowed_ranges=allowed_ranges,
        )
    ).address
    if chosen is None:
        # Tailor the message: a delegated caller's "none" means none free
        # inside THEIR ranges, not the whole subnet.
        if allowed_ranges is not None:
            detail = (
                "No available IP addresses inside the address set(s) you can "
                "write on this subnet (every host is allocated or in a dynamic "
                "DHCP pool)."
            )
        else:
            detail = (
                "No available IP addresses in this subnet (every free host "
                "is reserved or falls in a dynamic DHCP pool)."
            )
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=detail)

    if not _user_can_write_ip(current_user, int(chosen), subnet_writable, set_ranges):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(f"No write permission on subnet or any address set covering {chosen}"),
        )

    # Public-facing safety guard (issue #25) — parity with create_address
    # (#523). Runs after the pick because the check keys off the concrete
    # candidate address (private IP published into a public-facing zone). Same
    # ``force`` gate + ``_collision_http_exc`` shape so the frontend's
    # confirm-and-resubmit path lights up identically.
    if not body.force:
        public_warnings = await _check_public_facing_warnings(
            db,
            address=str(chosen),
            forward_zone_id=effective_zone,
            extra_zone_ids=body.extra_zone_ids,
            user=current_user,
        )
        if public_warnings:
            raise _collision_http_exc(public_warnings)

    await _assert_alias_cname_rules(
        db,
        subnet,
        body.aliases,
        hostname=body.hostname,
        address=chosen,
        zone_id=explicit_zone,
        user=current_user,
    )
    ip = await take_address_row(
        db,
        subnet,
        str(chosen),
        current_user,
        status=body.status,
        hostname=body.hostname,
        mac_address=body.mac_address,
        duid=body.duid,
        description=body.description,
        custom_fields=body.custom_fields,
        tags=body.tags,
        role=body.role,
        icon=body.icon,
        reserved_until=body.reserved_until,
        extra_zone_ids=[] if no_dns else body.extra_zone_ids,
        decom_date=body.decom_date,
        created_by_user_id=current_user.id,
    )

    if body.mac_address:
        await _record_mac_history(db, ip.id, body.mac_address)

    # Sync DNS A record
    if not no_dns:
        await _sync_dns_record(
            db,
            ip,
            subnet,
            zone_id=explicit_zone,
            action="create",
            strict=True,
            refusal_user=current_user,
        )
    # User-specified alias records (CNAME / A) tied to this IP
    if body.aliases and not no_dns:
        await _create_alias_records(
            db, ip, subnet, body.aliases, zone_id=explicit_zone, user=current_user
        )

    # #1628 — same server-side reservation sync as create_address.
    dhcp_sync = await sync_static_for_ipam_row(
        db, ip, created_by_user_id=current_user.id, user=current_user
    )
    dhcp_sync = await settle_refused_reservation(db, ip, dhcp_sync)

    db.add(
        _audit(
            current_user,
            "create",
            "ip_address",
            str(ip.id),
            str(chosen),
            new_value={
                **body.model_dump(mode="json", exclude={"dns_zone_id", "force"}),
                "address": str(chosen),
                "status": ip.status,
            },
        )
    )
    await db.flush()
    await _update_utilization(db, subnet_id)
    await _update_block_utilization(db, subnet.block_id)
    await db.commit()
    await db.refresh(ip)
    ip.dhcp_static_warning = dhcp_sync.warning or dhcp_sync.notice
    ip.dhcp_static_changed = dhcp_sync.notice is not None
    logger.info(
        "ip_allocated",
        ip_id=str(ip.id),
        address=str(chosen),
        subnet_id=str(subnet_id),
        strategy=body.strategy,
    )
    return ip


# ── Subnet ↔ DNS Domain associations (§11) ────────────────────────────────────


class SubnetDomainCreate(BaseModel):
    dns_zone_id: uuid.UUID
    is_primary: bool = False


class SubnetDomainResponse(BaseModel):
    id: uuid.UUID
    subnet_id: uuid.UUID
    dns_zone_id: uuid.UUID
    is_primary: bool
    zone_name: str | None = None

    model_config = {"from_attributes": True}


async def _sync_primary_zone_pointer(db: AsyncSession, subnet_id: uuid.UUID) -> None:
    """Keep `subnet.dns_zone_id` pointing at the row flagged `is_primary` (if any).

    If no row is primary, sets the pointer to NULL.  The column exists on
    `subnet` as a text convenience pointer (see migration a1b2c3d4e5f6); we
    write it via raw SQL because it is not declared on the ORM model.
    """
    result = await db.execute(
        select(SubnetDomain.dns_zone_id)
        .where(SubnetDomain.subnet_id == subnet_id)
        .where(SubnetDomain.is_primary.is_(True))
        .limit(1)
    )
    primary = result.scalar_one_or_none()
    await db.execute(
        text("UPDATE subnet SET dns_zone_id = :zid WHERE id = CAST(:sid AS uuid)"),
        {"zid": str(primary) if primary else None, "sid": str(subnet_id)},
    )


@router.get("/subnets/{subnet_id}/domains", response_model=list[SubnetDomainResponse])
async def list_subnet_domains(
    subnet_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> list[SubnetDomainResponse]:
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")

    result = await db.execute(
        select(SubnetDomain, DNSZone)
        .join(DNSZone, SubnetDomain.dns_zone_id == DNSZone.id)
        .where(SubnetDomain.subnet_id == subnet_id)
        .order_by(SubnetDomain.is_primary.desc(), DNSZone.name)
    )
    out: list[SubnetDomainResponse] = []
    for sd, zone in result.all():
        out.append(
            SubnetDomainResponse(
                id=sd.id,
                subnet_id=sd.subnet_id,
                dns_zone_id=sd.dns_zone_id,
                is_primary=sd.is_primary,
                zone_name=zone.name,
            )
        )
    return out


@router.post(
    "/subnets/{subnet_id}/domains",
    response_model=SubnetDomainResponse,
    status_code=status.HTTP_201_CREATED,
)
async def add_subnet_domain(
    subnet_id: uuid.UUID,
    body: SubnetDomainCreate,
    current_user: CurrentUser,
    db: DB,
) -> SubnetDomainResponse:
    _require_type_write(current_user, "subnet")
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")

    # A token bound to specific zones may only bind one of them. The subnet's
    # current effective zone does not whitelist a new one (``subnet=None``):
    # once bound as primary, every address write in the subnet publishes into
    # it. Zones the subnet is already bound to pass, so a re-bind is not
    # refused here (it answers 409 below).
    current_zone_ids = (
        await db.execute(
            select(SubnetDomain.dns_zone_id).where(SubnetDomain.subnet_id == subnet_id)
        )
    ).scalars()
    await _enforce_zone_token_scope(
        db,
        current_user,
        None,
        [body.dns_zone_id],
        already=[*current_zone_ids, subnet.dns_zone_id],
    )

    zone = await db.get(DNSZone, body.dns_zone_id)
    if zone is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="DNS zone not found")

    existing = await db.execute(
        select(SubnetDomain).where(
            SubnetDomain.subnet_id == subnet_id,
            SubnetDomain.dns_zone_id == body.dns_zone_id,
        )
    )
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This DNS zone is already associated with this subnet",
        )

    # Only one primary per subnet: demote others if this one is primary.
    if body.is_primary:
        await db.execute(
            text(
                "UPDATE subnet_domain SET is_primary = false "
                "WHERE subnet_id = CAST(:sid AS uuid)"
            ),
            {"sid": str(subnet_id)},
        )

    sd = SubnetDomain(
        subnet_id=subnet_id,
        dns_zone_id=body.dns_zone_id,
        is_primary=body.is_primary,
    )
    db.add(sd)
    await db.flush()

    # #6334 — before the subnet row is written: the audit-chain lock comes first.
    db.add(
        _audit(
            current_user,
            "create",
            "subnet_domain",
            str(sd.id),
            f"{subnet.network} → {zone.name}",
            new_value={
                "subnet_id": str(subnet_id),
                "dns_zone_id": str(body.dns_zone_id),
                "is_primary": body.is_primary,
            },
        )
    )
    await _sync_primary_zone_pointer(db, subnet_id)
    await db.commit()
    await db.refresh(sd)
    return SubnetDomainResponse(
        id=sd.id,
        subnet_id=sd.subnet_id,
        dns_zone_id=sd.dns_zone_id,
        is_primary=sd.is_primary,
        zone_name=zone.name,
    )


@router.delete(
    "/subnets/{subnet_id}/domains/{domain_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def remove_subnet_domain(
    subnet_id: uuid.UUID,
    domain_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
) -> None:
    _require_type_write(current_user, "subnet")
    sd = await db.get(SubnetDomain, domain_id)
    if sd is None or sd.subnet_id != subnet_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet domain not found")

    db.add(
        _audit(
            current_user,
            "delete",
            "subnet_domain",
            str(sd.id),
            f"subnet={subnet_id} zone={sd.dns_zone_id}",
            old_value={
                "subnet_id": str(sd.subnet_id),
                "dns_zone_id": str(sd.dns_zone_id),
                "is_primary": sd.is_primary,
            },
        )
    )
    await db.delete(sd)
    await db.flush()
    await _sync_primary_zone_pointer(db, subnet_id)
    await db.commit()


# ── Subnet bulk edit (§11) ────────────────────────────────────────────────────


_BULK_ALLOWED_STATUSES = {"active", "deprecated", "reserved", "quarantine"}


def _merge_dict_patch(existing: dict[str, Any] | None, patch: dict[str, Any]) -> dict[str, Any]:
    """Merge ``patch`` into ``existing`` per key; a ``None`` value removes the key."""
    merged = dict(existing or {})
    for k, v in patch.items():
        if v is None:
            merged.pop(k, None)
        else:
            merged[k] = v
    return merged


class SubnetBulkChanges(BaseModel):
    name: str | None = None
    description: str | None = None
    status: str | None = None
    vlan_id: int | None = None
    # Merged into the existing dicts per key (set a key to null to remove it),
    # like the address bulk edit (#4304).
    tags: dict[str, Any] | None = None
    custom_fields: dict[str, Any] | None = None

    @field_validator("status")
    @classmethod
    def _validate_status(cls, v: str | None) -> str | None:
        if v is not None and v not in _BULK_ALLOWED_STATUSES:
            raise ValueError(f"status must be one of: {', '.join(sorted(_BULK_ALLOWED_STATUSES))}")
        return v


class SubnetBulkEditRequest(BaseModel):
    subnet_ids: list[uuid.UUID]
    changes: SubnetBulkChanges


class SubnetBulkEditResponse(BaseModel):
    batch_id: uuid.UUID
    updated_count: int
    not_found: list[uuid.UUID] = []


@router.post("/subnets/bulk-edit", response_model=SubnetBulkEditResponse)
@checks_bound_rows
async def bulk_edit_subnets(
    body: SubnetBulkEditRequest,
    current_user: CurrentUser,
    db: DB,
) -> SubnetBulkEditResponse:
    """Apply the same set of changes to multiple subnets atomically.

    ``name`` / ``description`` / ``status`` / ``vlan_id`` replace the existing
    value. ``tags`` and ``custom_fields`` are **merged** into each subnet's
    existing dict per key; a key set to ``null`` is removed (same as the
    address bulk edit). Before #4304 they replaced the whole dict.

    All mutations happen in a single transaction; one audit row per
    successfully-updated subnet shares a `batch_id` in `new_value`.
    """
    _require_type_write(current_user, "subnet")
    changes = body.changes.model_dump(exclude_none=True)
    if not changes:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="At least one field must be provided in changes",
        )
    if not body.subnet_ids:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="subnet_ids must not be empty",
        )

    # The subnets are named in the body, which the router-level token check
    # does not read: a token bound to specific subnets edits only those, and
    # the whole batch is refused before anything changes.
    for sid in body.subnet_ids:
        _enforce_subnet_token_scope(current_user, sid, "write")

    await validate_custom_field_values(db, "subnet", changes.get("custom_fields"))

    batch_id = uuid.uuid4()
    updated = 0
    not_found: list[uuid.UUID] = []

    # The order of a recount (``_lock_for_recount``): the audit-chain lock, then
    # every subnet in id order.
    await lock_audit_chain(db)
    await db.execute(
        select(Subnet.id)
        .where(Subnet.id.in_(body.subnet_ids))
        .order_by(Subnet.id)
        .with_for_update(key_share=True)
    )
    for sid in body.subnet_ids:
        subnet = await db.get(Subnet, sid)
        if subnet is None:
            not_found.append(sid)
            continue

        before = await lock_stored_values(db, subnet)
        for field, value in changes.items():
            if field in ("tags", "custom_fields"):
                value = _merge_dict_patch(getattr(subnet, field, None), value)
            setattr(subnet, field, value)

        diff = audit_row_diff(before, subnet)
        diff["new_value"] = {**(diff["new_value"] or {}), "batch_id": str(batch_id)}
        db.add(
            _audit(
                current_user,
                "update",
                "subnet",
                str(subnet.id),
                f"{subnet.network} ({subnet.name})",
                **diff,
            )
        )
        updated += 1

    await db.commit()
    logger.info(
        "subnet_bulk_edit",
        user=current_user.username,
        batch_id=str(batch_id),
        requested=len(body.subnet_ids),
        updated=updated,
        not_found=len(not_found),
    )
    return SubnetBulkEditResponse(batch_id=batch_id, updated_count=updated, not_found=not_found)


# ── Effective fields (tags + custom_fields inheritance, §11) ──────────────────


class EffectiveFieldsResponse(BaseModel):
    subnet_id: uuid.UUID
    tags: dict[str, Any]
    custom_fields: dict[str, Any]
    # Per-key source trail: "subnet" | "block:<id>" | "space:<id>"
    tag_sources: dict[str, str]
    custom_field_sources: dict[str, str]


@router.get(
    "/subnets/{subnet_id}/effective-fields",
    response_model=EffectiveFieldsResponse,
)
async def get_effective_fields(
    subnet_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> EffectiveFieldsResponse:
    """Merge tags + custom_fields up the Subnet → Block(s) → Space chain.

    Closer-to-leaf values override farther-from-leaf; storage is NOT modified.
    """
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")

    # Collect the chain, leaf-last: [space, block_root, ..., block_leaf, subnet]
    chain: list[tuple[str, str, dict, dict]] = []

    space = await db.get(IPSpace, subnet.space_id)
    if space is not None:
        # IPSpace has tags but no custom_fields column.
        chain.append((f"space:{space.id}", "space", space.tags or {}, {}))

    # Walk block ancestors (root → leaf).
    block_path: list[IPBlock] = []
    cur: IPBlock | None = await db.get(IPBlock, subnet.block_id)
    while cur is not None:
        block_path.append(cur)
        if cur.parent_block_id is None:
            break
        cur = await db.get(IPBlock, cur.parent_block_id)
    for b in reversed(block_path):
        chain.append((f"block:{b.id}", "block", b.tags or {}, b.custom_fields or {}))

    chain.append(("subnet", "subnet", subnet.tags or {}, subnet.custom_fields or {}))

    tags: dict[str, Any] = {}
    custom_fields: dict[str, Any] = {}
    tag_sources: dict[str, str] = {}
    custom_field_sources: dict[str, str] = {}

    for src, _kind, tmap, cmap in chain:
        for k, v in tmap.items():
            tags[k] = v
            tag_sources[k] = src
        for k, v in cmap.items():
            # ``""`` / null is "no value of its own" (#4558): the console's
            # spelling of a cleared field, and what the Required rule already
            # reads as empty. It must not hide an ancestor's value.
            if is_empty_value(v):
                continue
            custom_fields[k] = v
            custom_field_sources[k] = src

    return EffectiveFieldsResponse(
        subnet_id=subnet.id,
        tags=tags,
        custom_fields=custom_fields,
        tag_sources=tag_sources,
        custom_field_sources=custom_field_sources,
    )


class BlockEffectiveFieldsResponse(BaseModel):
    block_id: uuid.UUID
    tags: dict[str, Any]
    custom_fields: dict[str, Any]
    # Per-key source trail: "block:<id>" | "space:<id>"
    tag_sources: dict[str, str]
    custom_field_sources: dict[str, str]


@router.get(
    "/blocks/{block_id}/effective-fields",
    response_model=BlockEffectiveFieldsResponse,
)
async def get_block_effective_fields(
    block_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> BlockEffectiveFieldsResponse:
    """Merge tags + custom_fields up the Block → parent Block(s) → Space chain.

    Closer-to-leaf values override farther-from-leaf; storage is NOT modified.
    The ``sources`` maps let callers tell which key came from which ancestor,
    so the edit modal can render inherited values as placeholders with a
    "inherited from <ancestor>" badge.
    """
    block = await db.get(IPBlock, block_id)
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Block not found")

    # Collect the chain, leaf-last: [space, root_block, ..., this_block]
    chain: list[tuple[str, dict, dict]] = []

    space = await db.get(IPSpace, block.space_id)
    if space is not None:
        chain.append((f"space:{space.id}", space.tags or {}, {}))

    block_path: list[IPBlock] = []
    cur: IPBlock | None = block
    while cur is not None:
        block_path.append(cur)
        if cur.parent_block_id is None:
            break
        cur = await db.get(IPBlock, cur.parent_block_id)
    for b in reversed(block_path):
        chain.append((f"block:{b.id}", b.tags or {}, b.custom_fields or {}))

    tags: dict[str, Any] = {}
    custom_fields: dict[str, Any] = {}
    tag_sources: dict[str, str] = {}
    custom_field_sources: dict[str, str] = {}
    for src, tmap, cmap in chain:
        for k, v in tmap.items():
            tags[k] = v
            tag_sources[k] = src
        for k, v in cmap.items():
            # ``""`` / null is "no value of its own" (#4558): the console's
            # spelling of a cleared field, and what the Required rule already
            # reads as empty. It must not hide an ancestor's value.
            if is_empty_value(v):
                continue
            custom_fields[k] = v
            custom_field_sources[k] = src

    return BlockEffectiveFieldsResponse(
        block_id=block.id,
        tags=tags,
        custom_fields=custom_fields,
        tag_sources=tag_sources,
        custom_field_sources=custom_field_sources,
    )


# ── Subnet aliases (aggregate CNAME/A records for every IP in the subnet) ─────


class SubnetAliasResponse(BaseModel):
    id: uuid.UUID
    zone_id: uuid.UUID
    name: str
    record_type: str
    value: str
    fqdn: str
    ip_address_id: uuid.UUID
    ip_address: str
    ip_hostname: str | None

    model_config = {"from_attributes": True}


@router.get("/subnets/{subnet_id}/aliases", response_model=list[SubnetAliasResponse])
async def list_subnet_aliases(
    subnet_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
) -> list[SubnetAliasResponse]:
    """List every user-added DNS alias (CNAME or secondary A) for IPs in this subnet.

    The address's own host records are excluded (aliases carry ``ip_alias``, #2084).
    """
    if await db.get(Subnet, subnet_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")

    ips = list(
        (await db.execute(select(IPAddress).where(IPAddress.subnet_id == subnet_id)))
        .scalars()
        .all()
    )
    if not ips:
        return []
    ip_by_id = {ip.id: ip for ip in ips}
    conds = [
        DNSRecord.ip_address_id.in_(list(ip_by_id.keys())),
        DNSRecord.auto_generated.is_(True),
        DNSRecord.ip_alias.is_(True),  # #2084
        DNSRecord.record_type.in_(["CNAME", "A", "AAAA"]),
    ]
    records = list((await db.execute(select(DNSRecord).where(*conds))).scalars().all())
    out: list[SubnetAliasResponse] = []
    for rec in records:
        ip = ip_by_id.get(rec.ip_address_id) if rec.ip_address_id else None
        if ip is None:
            continue
        out.append(
            SubnetAliasResponse(
                id=rec.id,
                zone_id=rec.zone_id,
                name=rec.name,
                record_type=rec.record_type,
                value=rec.value,
                fqdn=rec.fqdn,
                ip_address_id=ip.id,
                ip_address=str(ip.address),
                ip_hostname=ip.hostname,
            )
        )
    out.sort(key=lambda a: (a.ip_address, a.record_type, a.name))
    return out


# ── IP address bulk delete / bulk edit ────────────────────────────────────────


class IPAddressBulkDeleteRequest(BaseModel):
    ip_ids: list[uuid.UUID]
    permanent: bool = False


class IPAddressBulkDeleteResponse(BaseModel):
    deleted_count: int
    not_found: list[uuid.UUID] = []
    skipped: list[uuid.UUID] = []  # system rows (network/broadcast) or already-orphaned
    # Why a row in ``skipped`` was skipped, keyed by id (#1714). The
    # reservation refusal and a missing delete grant (#3636) are itemised;
    # other skips keep the generic meaning documented above.
    skipped_reasons: dict[str, str] = {}


@router.post(
    "/addresses/bulk-delete",
    response_model=IPAddressBulkDeleteResponse,
    responses={202: {"description": "Queued for two-person approval (#717)"}},
)
@checks_bound_rows
async def bulk_delete_addresses(
    body: IPAddressBulkDeleteRequest,
    current_user: CurrentUser,
    db: DB,
    request: Request,
) -> Any:
    """Soft-delete (→ orphan) or permanently delete multiple IPs in one call.

    System rows (``network``/``broadcast``) are always skipped. When
    ``permanent=False``, rows already in ``orphan`` are skipped; when
    ``permanent=True``, any row is purged.

    Two-person approval (#717): when the ``governance.approvals`` module is on
    and a ``bulk_delete:ip_address`` policy matches (``min_count`` is compared
    with the number of ids sent), returns ``202`` with a pending change request
    and deletes nothing. Otherwise runs inline, exactly as before.
    """
    if not body.ip_ids:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="ip_ids must not be empty",
        )
    op = get_operation("bulk_delete_addresses")
    assert op is not None  # registered at import
    # What is frozen on a request is only what the REQUESTER may delete, now.
    # The approve runs under the approver's grants, which may be broader (a
    # subnet-scoped requester, a superadmin approver): without this cut an
    # approval would delete addresses the requester could never have touched.
    # The replay can still only narrow it further, by the approver's own grants.
    allowed_ids = await _ids_user_may_delete(db, current_user, body.ip_ids)
    if not allowed_ids:
        # Nothing the caller may delete: nothing to review. Run inline, where
        # every row is skipped with its reason, as today.
        return await _bulk_delete_addresses_impl(db, current_user, body)
    args = BulkDeleteAddressesArgs(ip_ids=allowed_ids, permanent=body.permanent)
    pending = await gate_or_execute(
        db, current_user, request, operation=op, args=args, count=len(set(body.ip_ids))
    )
    if pending is not None:
        return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content=pending.as_dict())
    return await _bulk_delete_addresses_impl(db, current_user, body)


async def _ids_user_may_delete(
    db: AsyncSession, user: User, ip_ids: list[uuid.UUID]
) -> list[uuid.UUID]:
    """``ip_ids`` minus the live rows ``user`` is not allowed to delete (#717).

    The per-row grant checks of :func:`_bulk_delete_addresses_impl` (token
    scope, write and delete on the subnet or a covering address set, the
    linked DHCP reservation rule). Ids that match no live row are kept: they
    carry no authority and the delete reports them as ``not_found``.
    """
    rows = list(
        (await db.execute(select(IPAddress).where(IPAddress.id.in_(ip_ids), live_subnet_clause())))
        .scalars()
        .all()
    )
    statics_by_ip = await _linked_statics_by_ip(db, rows)
    caches: dict[tuple[str, uuid.UUID], tuple[bool, WritableSetRanges]] = {}
    denied: set[uuid.UUID] = set()
    for ip in rows:
        if not token_scope_allows(user, "subnet", ip.subnet_id, "delete"):
            denied.add(ip.id)
            continue
        n = int(ipaddress.ip_address(str(ip.address)))
        ok = True
        for action in ("write", "delete"):
            key = (action, ip.subnet_id)
            if key not in caches:
                caches[key] = (
                    user_has_permission(user, action, "subnet", ip.subnet_id),
                    await _load_writable_set_ranges(db, user, ip.subnet_id, action=action),
                )
            if not _user_can_write_ip(user, n, *caches[key]):
                ok = False
                break
        if ok and _static_delete_refusal(user, statics_by_ip.get(ip.id, []), "") is not None:
            ok = False
        if not ok:
            denied.add(ip.id)
    return [i for i in ip_ids if i not in denied]


async def _bulk_delete_addresses_impl(
    db: AsyncSession,
    current_user: User,
    body: IPAddressBulkDeleteRequest,
) -> IPAddressBulkDeleteResponse:
    """The bulk delete itself — shared by the route and the approved replay."""
    await share_address_write_of_addresses(db, body.ip_ids)  # #6448: before any row lock
    batch_id = uuid.uuid4()
    rows = list(
        (
            await db.execute(
                select(IPAddress).where(IPAddress.id.in_(body.ip_ids), live_subnet_clause())
            )
        )
        .scalars()
        .all()
    )
    # A row the caller can neither read nor write is reported as not found,
    # as an unknown id is, rather than skipped with a reason about the row.
    see_cache: dict[tuple[uuid.UUID, str], WritableSetRanges] = {}
    rows = [ip for ip in rows if await _caller_sees_ip(db, current_user, ip, see_cache)]
    # #6208 — every row before the first audit row, in id order. An edit of
    # one of them then waits for this delete, and not this delete for it.
    rows = await _lock_live_addresses(db, rows)
    found_ids = {ip.id for ip in rows}
    not_found = [i for i in body.ip_ids if i not in found_ids]
    deleted = 0

    skipped: list[uuid.UUID] = []
    skipped_reasons: dict[str, str] = {}
    subnets_touched: set[uuid.UUID] = set()
    # Address-set write delegation (#103): resolve writable ranges once per
    # distinct subnet so a per-IP check is cheap.
    set_gate_cache: dict[uuid.UUID, tuple[bool, WritableSetRanges]] = {}
    # The same, for the ``delete`` grant a removal also needs.
    delete_gate_cache: dict[uuid.UUID, tuple[bool, WritableSetRanges]] = {}

    async def _gate_for(sid: uuid.UUID) -> tuple[bool, WritableSetRanges]:
        if sid not in set_gate_cache:
            set_gate_cache[sid] = (
                user_has_permission(current_user, "write", "subnet", sid),
                await _load_writable_set_ranges(db, current_user, sid),
            )
        return set_gate_cache[sid]

    async def _delete_gate_for(sid: uuid.UUID) -> tuple[bool, WritableSetRanges]:
        if sid not in delete_gate_cache:
            delete_gate_cache[sid] = (
                user_has_permission(current_user, "delete", "subnet", sid),
                await _load_writable_set_ranges(db, current_user, sid, action="delete"),
            )
        return delete_gate_cache[sid]

    # Linked DHCP reservations, gathered once with the single delete's own
    # helper (#1714). The single delete removes them with the row and refuses
    # a caller without ``delete`` on ``dhcp_static`` (#1656); the bulk path
    # applies the same rule per row — refusing as a skip with a reason, so the
    # rest of the selection still goes through.
    statics_by_ip = await _linked_statics_by_ip(db, rows)

    # Pass 1: decide which rows go. Nothing is mutated here, so the
    # reservation push below runs before any DNS teardown or row change —
    # the single delete's order — and a push refusal (502) leaves nothing
    # half-done.
    to_delete: list[IPAddress] = []
    removed_statics: dict[uuid.UUID, DHCPStaticAssignment] = {}
    # A permanent delete takes an address's E911 binding with it (#3891): skip
    # those rows, with the reason, the way the other refusals here do.
    e911_bound: dict[uuid.UUID, list[str]] = {}
    # One query for the whole set; row by row only when some row is bound.
    if body.permanent and await e911_bindings_blocking(db, ip_ids=[ip.id for ip in rows]):
        for ip in rows:
            lines = await e911_bindings_blocking(db, ip_ids=[ip.id])
            if lines:
                e911_bound[ip.id] = lines
    for ip in rows:
        if ip.status in ("network", "broadcast"):
            skipped.append(ip.id)
            continue
        # Dynamic-lease mirrors are owned by the DHCP server. Single-delete
        # 409s them and bulk-edit skips them; bulk-delete must skip too, or a
        # permanent delete retracts live DDNS records for an active lease and a
        # soft delete just gets recreated on the next pull cycle (#499).
        if ip.auto_from_lease:
            skipped.append(ip.id)
            continue
        if not body.permanent and ip.status == "orphan":
            skipped.append(ip.id)
            continue
        # Resource-scoped token (#374): skip IPs outside the token's bound
        # subnet so a subnet-scoped token can't bulk-delete across subnets.
        if not token_scope_allows(current_user, "subnet", ip.subnet_id, "delete"):
            skipped.append(ip.id)
            continue
        # Address-set write delegation (#103): skip IPs the caller has no
        # write permission on (subnet-wide nor any covering address set).
        subnet_writable, set_ranges = await _gate_for(ip.subnet_id)
        if not _user_can_write_ip(
            current_user, int(ipaddress.ip_address(str(ip.address))), subnet_writable, set_ranges
        ):
            skipped.append(ip.id)
            continue
        # Nor may it go without a delete grant covering this address.
        subnet_deletable, delete_ranges = await _delete_gate_for(ip.subnet_id)
        if not _user_can_write_ip(
            current_user,
            int(ipaddress.ip_address(str(ip.address))),
            subnet_deletable,
            delete_ranges,
        ):
            skipped.append(ip.id)
            skipped_reasons[str(ip.id)] = (
                f"No delete permission on subnet or any address set covering {ip.address}"
            )
            continue
        if body.permanent and ip.id in e911_bound:
            skipped.append(ip.id)
            skipped_reasons[str(ip.id)] = e911_refusal_detail(
                f"address {ip.address}", e911_bound[ip.id]
            )
            continue
        row_statics = statics_by_ip.get(ip.id, [])
        refusal = _static_delete_refusal(current_user, row_statics, f"Address {ip.address}")
        if refusal is not None:
            skipped.append(ip.id)
            skipped_reasons[str(ip.id)] = refusal
            continue
        for st in row_statics:
            removed_statics[st.id] = st
        to_delete.append(ip)

    # The whole rows as they were, before anything below edits them (#883).
    deleted_rows = (
        {ip.id: await audit_deleted_row(db, ip) for ip in to_delete} if body.permanent else {}
    )
    statics = list(removed_statics.values())
    if body.permanent:
        # #6259 — in statements over the whole selection, and the audit rows
        # last: the first takes the audit-chain lock, which every other write
        # needs, so it is held only from there to the commit.
        await _push_statics_removal(db, statics)
        await lock_zones_for_addresses(db, retracting=to_delete, large_delete=True)
        await _delete_address_rows(db, to_delete)
        await _audit_and_delete_statics(db, current_user, statics)
        db.add_all(
            [
                _audit(
                    current_user,
                    "delete",
                    "ip_address",
                    str(ip.id),
                    str(ip.address),
                    old_value=deleted_rows[ip.id],
                    new_value={"batch_id": str(batch_id)},
                )
                for ip in to_delete
            ]
        )
        subnets_touched.update(ip.subnet_id for ip in to_delete)
        deleted = len(to_delete)
    else:
        # #6334 — in statements over the whole selection, and the audit rows
        # last, as above.
        await _push_statics_removal(db, statics)
        await lock_zones_for_addresses(db, retracting=to_delete)
        old_statuses = [ip.status for ip in to_delete]
        await _orphan_address_rows(db, current_user, to_delete)
        await _audit_and_delete_statics(db, current_user, statics)
        db.add_all(
            [
                _audit(
                    current_user,
                    "update",
                    "ip_address",
                    str(ip.id),
                    str(ip.address),
                    old_value={"status": old_status, AUDIT_INCOMPLETE_KEY: []},
                    new_value={"status": "orphan", "batch_id": str(batch_id)},
                    changed_fields=["status"],
                )
                for ip, old_status in zip(to_delete, old_statuses, strict=True)
            ]
        )
        subnets_touched.update(ip.subnet_id for ip in to_delete)
        deleted = len(to_delete)

    await db.flush()
    for sid in subnets_touched:
        await _update_utilization(db, sid)
        s = await db.get(Subnet, sid)
        if s is not None:
            await _update_block_utilization(db, s.block_id)
    await db.commit()
    logger.info(
        "ip_address_bulk_delete",
        user=current_user.username,
        batch_id=str(batch_id),
        requested=len(body.ip_ids),
        deleted=deleted,
        permanent=body.permanent,
    )
    return IPAddressBulkDeleteResponse(
        deleted_count=deleted,
        not_found=not_found,
        skipped=skipped,
        skipped_reasons=skipped_reasons,
    )


_IP_BULK_ALLOWED_STATUSES = {
    "available",
    "allocated",
    "reserved",
    "static_dhcp",
    "deprecated",
}


class IPAddressBulkChanges(BaseModel):
    status: str | None = None
    description: str | None = None
    # Merged into existing dicts (set key=null to remove).
    tags: dict[str, Any] | None = None
    custom_fields: dict[str, Any] | None = None
    # Apply a forward DNS zone change to every selected IP. Triggers per-row
    # record reconciliation (create / move) via _sync_dns_record. The empty
    # string ``""`` clears: each address's records are removed and its
    # ``forward_zone_id`` nulled, as single Edit does for zone None (#2172).
    dns_zone_id: str | None = None
    # Role + reservation TTL — both opt-in like the other bulk fields.
    # Empty string on ``role`` clears (= "no specific role" for the
    # selected IPs); explicit ``null`` on ``reserved_until`` clears.
    # Field presence (model_dump exclude_none) is the opt-in signal,
    # so the client should omit fields it doesn't intend to change.
    role: str | None = None
    # #5022 — "" clears the icon back to automatic, like ``role``.
    icon: str | None = None
    reserved_until: datetime | None = None

    @field_validator("icon", mode="before")
    @classmethod
    def _validate_icon(cls, v: Any) -> Any:
        return validate_icon(v)

    @field_validator("status")
    @classmethod
    def _validate_status(cls, v: str | None) -> str | None:
        if v is not None and v not in _IP_BULK_ALLOWED_STATUSES:
            raise ValueError(
                f"status must be one of: {', '.join(sorted(_IP_BULK_ALLOWED_STATUSES))}"
            )
        return v

    @field_validator("role", mode="before")
    @classmethod
    def _validate_role(cls, v: Any) -> Any:
        return _validate_role(v)


class IPAddressBulkEditRequest(BaseModel):
    ip_ids: list[uuid.UUID]
    changes: IPAddressBulkChanges


class IPAddressBulkEditPreviewResponse(BaseModel):
    name_warnings: list[str] = []


class IPAddressBulkEditResponse(BaseModel):
    batch_id: uuid.UUID
    updated_count: int
    not_found: list[uuid.UUID] = []
    skipped: list[uuid.UUID] = []
    # With ``dns_zone_id: ""``: the updated addresses whose DNS records were
    # removed. An updated address absent from it had none to remove (#2172).
    dns_cleared: list[uuid.UUID] = []
    # Why a row in ``skipped`` was skipped, keyed by id (#3905), as the bulk
    # delete does (#1714): a delegate must not be told its grant's gap is a
    # "system row".
    skipped_reasons: dict[str, str] = {}
    # Updated addresses whose DNS could not follow the edit, one line each: a
    # CNAME holds the name in the new zone (#6090).
    # Each reservation the edit removed (#7396), what else it changed on them
    # unasked (#6120), and why a status change made or removed none (#6492).
    warnings: list[str] = []
    # Addresses a zone change moved under a name that is shared there, one line
    # each (#6229). The change is made: two addresses may share a name on
    # purpose. The preview route reports the same lines before it.
    name_warnings: list[str] = []


@router.post("/addresses/bulk-edit", response_model=IPAddressBulkEditResponse)
@checks_bound_rows
async def bulk_edit_addresses(
    body: IPAddressBulkEditRequest,
    current_user: CurrentUser,
    db: DB,
) -> IPAddressBulkEditResponse:
    """Apply the same change set to multiple IPs.

    * ``status``, ``description``, ``role`` and ``reserved_until``
      replace the existing value (per-field opt-in: omit the field
      from the payload to leave it untouched). For ``role``, an
      empty string clears it (= no specific role).
    * ``tags`` and ``custom_fields`` are **merged** into the existing dicts —
      set a key to ``null`` to remove it. This matches UX expectations when
      bulk-tagging a set of IPs.
    * System rows (``network``/``broadcast``/``orphan``) are skipped.
    """
    changes = body.changes.model_dump(exclude_unset=True)
    if not changes:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="At least one field must be provided in changes",
        )
    if not body.ip_ids:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="ip_ids must not be empty",
        )

    await share_address_write_of_addresses(db, body.ip_ids)  # #6448: before any row lock
    batch_id = uuid.uuid4()
    sync_notices: list[str] = []
    rows = list(
        (
            await db.execute(
                select(IPAddress).where(IPAddress.id.in_(body.ip_ids), live_subnet_clause())
            )
        )
        .scalars()
        .all()
    )
    # A row the caller can neither read nor write is reported as not found,
    # as an unknown id is, rather than skipped with a reason about the row.
    see_cache: dict[tuple[uuid.UUID, str], WritableSetRanges] = {}
    rows = [ip for ip in rows if await _caller_sees_ip(db, current_user, ip, see_cache)]
    # #6208 — all of them in id order, before the first is written.
    rows = await _lock_live_addresses(db, rows)
    found_ids = {ip.id for ip in rows}
    not_found = [i for i in body.ip_ids if i not in found_ids]
    updated = 0

    skipped_reasons: dict[str, str] = {}
    skipped: list[uuid.UUID] = []
    # Subnets whose utilization must be recomputed after the batch (#509).
    touched_subnets: set[uuid.UUID] = set()
    # Addresses whose DNS records a zone clear removed (#2172).
    dns_cleared: list[uuid.UUID] = []
    warnings: list[str] = []
    # #3503: added after the loop. A row's audit flushed before the next row's
    # DNS sync takes the audit-chain lock ahead of that row's zone, which
    # deadlocks against a record create holding the zone.
    audit_rows: list[AuditLog] = []

    tags_patch = body.changes.tags
    cf_patch = body.changes.custom_fields
    await validate_custom_field_values(db, "ip_address", cf_patch)
    # Per-field opt-in: the change set carries ONLY the fields the
    # client explicitly set. ``role`` and ``reserved_until`` flow
    # through as scalars; an empty string on ``role`` clears.
    scalar_field_names = ("status", "description", "role", "icon", "reserved_until")
    scalar_changes: dict[str, Any] = {}
    for k in scalar_field_names:
        if k not in changes:
            continue
        v = changes[k]
        if k == "role" and v == "":
            v = None
        scalar_changes[k] = v
    apply_zone = body.changes.dns_zone_id is not None
    new_zone_id: uuid.UUID | None = None
    if apply_zone and body.changes.dns_zone_id:
        try:
            new_zone_id = uuid.UUID(body.changes.dns_zone_id)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="dns_zone_id must be a valid UUID or the empty string to clear",
            ) from None

    # Cache the subnet rows so per-IP DNS sync doesn't re-query for every row.
    subnet_cache: dict[uuid.UUID, Subnet] = {}
    # Address-set write delegation (#103): resolve writable ranges once per
    # distinct subnet (not per IP).
    set_gate_cache: dict[uuid.UUID, tuple[bool, WritableSetRanges]] = {}

    refusals = {
        ip.id: await _bulk_edit_refusal(
            db,
            current_user,
            ip,
            new_zone_id,
            subnet_cache,
            set_gate_cache,
            apply_zone=apply_zone,
            new_status=scalar_changes.get("status"),
        )
        for ip in rows
    }
    # #6229 — read before anything moves.
    name_warnings = (
        await _bulk_zone_name_warnings(
            db, current_user, [ip for ip in rows if refusals[ip.id] is None], new_zone_id
        )
        if new_zone_id is not None
        else []
    )

    # A zone re-assignment edit fans the same op out to one new zone across
    # every selected IP — batch per zone so an agentless Windows-DNS primary
    # takes one WinRM round trip instead of one per IP (issue #341).
    async with _batched_dns_ops(db):
        for ip in rows:
            refusal = refusals[ip.id]
            if refusal is not None:
                skipped.append(ip.id)
                skipped_reasons[str(ip.id)] = refusal
                continue

            before = stored_values(ip)  # #883; locked by ``_lock_live_addresses``
            was = address_state(ip)
            old_status = ip.status
            old_reserved_until = ip.reserved_until
            before_edit = edit_snapshot(ip)
            for k, v in scalar_changes.items():
                setattr(ip, k, v)
            stamp_operator_edit(ip, before_edit)  # #6870
            # Mirror single-edit (#509): moving off "reserved" clears the TTL so
            # the reservation sweeper can't later flip the row unexpectedly.
            if "status" in scalar_changes and ip.status != "reserved":
                ip.reserved_until = None
            # A status change alters the allocated/available split, so the
            # subnet (and its block rollup) utilization must be recomputed —
            # single-edit does this; bulk-edit didn't, leaving bars + the
            # dashboard heatmap stale until some other mutation touched the
            # subnet (#509).
            if "status" in scalar_changes:
                touched_subnets.add(ip.subnet_id)

            if tags_patch is not None:
                ip.tags = _merge_dict_patch(ip.tags, tags_patch)
            if cf_patch is not None:
                ip.custom_fields = _merge_dict_patch(ip.custom_fields, cf_patch)

            if apply_zone:
                subnet = subnet_cache.get(ip.subnet_id)
                if subnet is None:
                    subnet = await db.get(Subnet, ip.subnet_id)
                    if subnet is not None:
                        subnet_cache[ip.subnet_id] = subnet
                if subnet is not None:
                    if new_zone_id is None:
                        # ``""`` clears (#2172): the same removal single Edit
                        # runs for zone None. An ``"update"`` with
                        # ``zone_id=None`` would resolve a zone instead, moving
                        # the records into the subnet's zone or re-publishing
                        # them where they are.
                        if await _clear_ip_dns_zone(db, ip, subnet, user=current_user):
                            dns_cleared.append(ip.id)
                    elif (
                        old_status == "available"
                        and is_released_address(ip)
                        and new_zone_id == ip.forward_zone_id
                        and not await _has_host_records(db, ip)
                    ):
                        # #6306 — as single Edit does (#6134): naming the zone
                        # a released address already has, with nothing
                        # published, is no change and publishes nothing.
                        pass
                    else:
                        await _sync_dns_record(
                            db,
                            ip,
                            subnet,
                            zone_id=new_zone_id,
                            action="update",
                            strict=True,
                            refusal_user=current_user,
                        )
                        held = getattr(ip, "_dns_cname_hold", None)
                        if held:
                            warnings.append(f"{ip.address}: {held}")

            # #1629 walk — bulk edit ran no reservation sync at all: rows
            # bulk-set to ``static_dhcp`` got no reservation, and a linked
            # row bulk-set away from it kept serving its reservation in
            # Kea. Run the same per-row sync the single edit runs. A sync
            # warning (no grant / ambiguous scope / conflict) is logged
            # with the address and, when this edit set the status, returned
            # in ``warnings`` (#6492), as is what the sync changed beyond the
            # edit (#6120).
            dhcp_sync = await sync_static_for_ipam_row(
                db, ip, created_by_user_id=current_user.id, user=current_user, was=was
            )
            settled = await settle_refused_reservation(
                db, ip, dhcp_sync, was=was, reserved_until=old_reserved_until
            )
            stored: dict[str, Any] = {}
            if ip.status != scalar_changes.get("status", old_status):
                # #6482 — the reservation was refused: say so, and count the
                # row as what it is stored as.
                stored["status"] = ip.status
                touched_subnets.add(ip.subnet_id)
                warnings.append(f"{ip.address}: {settled.warning or settled.notice}")
            elif settled.notice:
                sync_notices.append(settled.notice)
            if settled.warning:
                logger.warning(
                    "ip_address_bulk_edit_dhcp_sync_warning",
                    address=str(ip.address),
                    warning=settled.warning,
                )
            # #6492: only for a status this edit set, so a tags edit of a row
            # that has long had no reservation says nothing. A status that was
            # put back is named above.
            # Nor for a description its reservation did not take (#6934).
            told = "status" in scalar_changes or (
                "description" in scalar_changes and ip.static_assignment_id is not None
            )
            if told and not stored:
                reason = settled.warning
                if reason is None and "status" in scalar_changes and ip.status == "static_dhcp":
                    if not (ip.mac_address or ip.duid):
                        reason = "No MAC address or DUID, so no DHCP reservation was created."
                if reason is not None:
                    named = str(ip.address) in reason
                    sync_notices.append(reason if named else f"{ip.address}: {reason}")
            # Only a time can be sent in another spelling than it is stored
            # in (its time zone); reading every row back would cost 2 queries.
            if "reserved_until" in scalar_changes:
                diff = await _diff_as_stored(db, ip, before)
            else:
                diff = audit_row_diff(before, ip)
            diff["new_value"] = {
                **(diff["new_value"] or {}),
                **freed_while_mirrored(ip, old_status),
                "batch_id": str(batch_id),
            }
            audit_rows.append(
                _audit(current_user, "update", "ip_address", str(ip.id), str(ip.address), **diff)
            )
            updated += 1

    db.add_all(audit_rows)
    # Recompute utilization for every subnet whose status mix changed, plus
    # the block rollups above them (#509).
    for sid in touched_subnets:
        await _update_utilization(db, sid)
        sn = subnet_cache.get(sid) or await db.get(Subnet, sid)
        if sn is not None and sn.block_id is not None:
            await _update_block_utilization(db, sn.block_id)

    await db.commit()
    logger.info(
        "ip_address_bulk_edit",
        user=current_user.username,
        batch_id=str(batch_id),
        requested=len(body.ip_ids),
        updated=updated,
    )
    return IPAddressBulkEditResponse(
        batch_id=batch_id,
        updated_count=updated,
        not_found=not_found,
        skipped=skipped,
        skipped_reasons=skipped_reasons,
        dns_cleared=dns_cleared,
        warnings=[*warnings, *sync_notices],
        name_warnings=name_warnings,
    )


@router.post("/addresses/bulk-edit/preview", response_model=IPAddressBulkEditPreviewResponse)
@read_only_post
async def bulk_edit_addresses_preview(
    body: IPAddressBulkEditRequest,
    current_user: CurrentUser,
    db: DB,
) -> IPAddressBulkEditPreviewResponse:
    """Which names a bulk DNS zone change would share (#6229). Writes nothing.

    Takes the bulk edit's own body and looks only at the addresses the edit
    would change. A change that moves no address to a zone reports nothing.
    """
    zone_raw = body.changes.dns_zone_id
    if not zone_raw:
        return IPAddressBulkEditPreviewResponse()
    try:
        zone_id = uuid.UUID(zone_raw)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="dns_zone_id must be a valid UUID or the empty string to clear",
        ) from None
    rows = list(
        (
            await db.execute(
                select(IPAddress).where(IPAddress.id.in_(body.ip_ids), live_subnet_clause())
            )
        )
        .scalars()
        .all()
    )
    see_cache: dict[tuple[uuid.UUID, str], WritableSetRanges] = {}
    rows = [ip for ip in rows if await _caller_sees_ip(db, current_user, ip, see_cache)]
    subnet_cache: dict[uuid.UUID, Subnet] = {}
    set_gate_cache: dict[uuid.UUID, tuple[bool, WritableSetRanges]] = {}
    editable = [
        ip
        for ip in rows
        if await _bulk_edit_refusal(
            db,
            current_user,
            ip,
            zone_id,
            subnet_cache,
            set_gate_cache,
            apply_zone=True,
            new_status=body.changes.status,
        )
        is None
    ]
    return IPAddressBulkEditPreviewResponse(
        name_warnings=await _bulk_zone_name_warnings(db, current_user, editable, zone_id)
    )


async def _bulk_edit_refusal(
    db: AsyncSession,
    current_user: Any,
    ip: IPAddress,
    new_zone_id: uuid.UUID | None,
    subnet_cache: dict[uuid.UUID, Subnet],
    set_gate_cache: dict[uuid.UUID, tuple[bool, WritableSetRanges]],
    *,
    apply_zone: bool,
    new_status: str | None,
) -> str | None:
    """Why a bulk edit leaves ``ip`` alone, or None. Shared by the edit and its
    preview. Both caches are per request: one lookup per distinct subnet."""
    if ip.status in ("network", "broadcast", "orphan"):
        return "System row (network, broadcast or orphan); not editable."
    # Skip dynamic-lease mirrors — DHCP server owns their state and any
    # edit here would be overwritten on the next pull. The UI already
    # blocks these from being selected; this is defence-in-depth.
    if ip.auto_from_lease:
        return "DHCP lease mirror; the DHCP server owns it."
    # Resource-scoped token (#374): a subnet-scoped token can't bulk-edit
    # IPs outside its bound subnet.
    if not token_scope_allows(current_user, "subnet", ip.subnet_id, "write"):
        return "Outside the subnet this API token is scoped to."
    # GHSA-875w — nor move an IP into a zone the token holds no grant
    # on (the IP's own subnet zones and its current zone pass).
    if new_zone_id is not None:
        if ip.subnet_id not in subnet_cache:
            loaded = await db.get(Subnet, ip.subnet_id)
            if loaded is not None:
                subnet_cache[ip.subnet_id] = loaded
        try:
            zone_subnet = subnet_cache.get(ip.subnet_id)
            if zone_subnet is not None:
                await _assert_scoped_zones(
                    db, current_user, zone_subnet, [new_zone_id], already=[ip.forward_zone_id]
                )
            await _enforce_zone_token_scope(
                db, current_user, zone_subnet, [new_zone_id], already=[ip.forward_zone_id]
            )
        except HTTPException:
            return "Names a DNS zone this token or user may not use."
    # Address-set write delegation (#103): skip IPs the caller has no
    # write permission on (subnet-wide nor any covering address set).
    if ip.subnet_id not in set_gate_cache:
        set_gate_cache[ip.subnet_id] = (
            user_has_permission(current_user, "write", "subnet", ip.subnet_id),
            await _load_writable_set_ranges(db, current_user, ip.subnet_id),
        )
    subnet_writable, set_ranges = set_gate_cache[ip.subnet_id]
    if not _user_can_write_ip(
        current_user, int(ipaddress.ip_address(str(ip.address))), subnet_writable, set_ranges
    ):
        return "Not in an address set you can edit, and no write permission on its subnet."
    # A tenant user's row that changes zone, or holds its name again
    # (released), is asked as on the single edit.
    zone_moves = apply_zone and new_zone_id != ip.forward_zone_id
    holds_again = ip.status == "available" and new_status not in (None, "available")
    if session_scope(db) is not None and ip.hostname and (zone_moves or holds_again):
        target = new_zone_id if apply_zone else ip.forward_zone_id
        if target is None:
            named_in = await db.get(Subnet, ip.subnet_id)
            if named_in is not None:
                target = await _resolve_effective_zone(db, named_in)
        extras = [] if apply_zone and new_zone_id is None else ip.extra_zone_ids
        return await other_tenant_name_refusal(
            db, ip.hostname, forward_zone_ids_in_order(target, extras), ip=ip
        )
    return None


def _address_order(address: str) -> tuple[int, int]:
    parsed = ipaddress.ip_address(address)
    return parsed.version, int(parsed)


async def _bulk_zone_name_warnings(
    db: AsyncSession,
    current_user: Any,
    rows: list[IPAddress],
    zone_id: uuid.UUID,
) -> list[str]:
    """The names moving ``rows`` (the ones the edit would change) to ``zone_id``
    would share (#6229), one line each in address order. An address already in
    that zone takes no new name there."""
    planned: list[PlannedName] = []
    for ip in sorted(rows, key=lambda r: _address_order(str(r.address))):
        name = (ip.hostname or "").strip()
        if not name or name == "gateway" or ip.forward_zone_id == zone_id:
            continue
        planned.append(PlannedName(str(ip.address), zone_id, name, ip.id))
    cache: dict[tuple[uuid.UUID, str], WritableSetRanges] = {}

    async def _can_see(ip: IPAddress) -> bool:
        return await _may_be_told_address(db, current_user, ip, cache)

    return await planned_name_warnings(
        db,
        planned,
        can_see=_can_see,
        can_read_zone=lambda z: user_has_permission(current_user, "read", "dns_zone", str(z)),
        batch="in this change",
    )


# ── Network discovery cross-reference ──────────────────────────────────────
# Registered at module bottom so ``app.api.v1.network.schemas`` (which
# may import sibling modules) can finish loading first. The handler
# joins each IP's MAC into the SNMP-discovered FDB so operators can
# answer "where on the network is this IP plugged in?" without leaving
# the IPAM page.

from app.api.v1.network.schemas import NetworkContextEntry  # noqa: E402
from app.core.celery_dispatch import dispatch  # noqa: E402
from app.models.network import (  # noqa: E402
    NetworkDevice as _NetworkDevice,
)
from app.models.network import (  # noqa: E402
    NetworkFdbEntry as _NetworkFdbEntry,
)
from app.models.network import (  # noqa: E402
    NetworkInterface as _NetworkInterface,
)


@router.get(
    "/addresses/{address_id}/network-context",
    response_model=list[NetworkContextEntry],
)
async def list_network_context(
    address_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> list[NetworkContextEntry]:
    """Cross-reference an IP's MAC against SNMP-discovered FDB entries.

    Joins ``IPAddress.mac_address`` → ``NetworkFdbEntry`` →
    ``NetworkInterface`` → ``NetworkDevice``. Returns one entry per
    matching FDB row — multiple results are normal when the same MAC
    is learned across VLANs / trunked interfaces. Empty list when the
    IP has no MAC or the MAC isn't in any device's FDB.
    """
    ip = await get_live_address(db, address_id)
    if ip is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP address not found")
    if ip.mac_address is None:
        return []

    rows = (
        await db.execute(
            select(_NetworkFdbEntry, _NetworkInterface, _NetworkDevice)
            .join(
                _NetworkInterface,
                _NetworkInterface.id == _NetworkFdbEntry.interface_id,
            )
            .join(_NetworkDevice, _NetworkDevice.id == _NetworkFdbEntry.device_id)
            .where(_NetworkFdbEntry.mac_address == str(ip.mac_address))
            .order_by(_NetworkFdbEntry.last_seen.desc())
        )
    ).all()

    out: list[NetworkContextEntry] = []
    for fdb, iface, device in rows:
        out.append(
            NetworkContextEntry(
                device_id=device.id,
                device_name=device.name,
                interface_id=iface.id,
                interface_name=iface.name,
                interface_alias=iface.alias,
                vlan_id=fdb.vlan_id,
                mac_address=str(fdb.mac_address),
                fdb_type=fdb.fdb_type,
                last_seen=fdb.last_seen,
            )
        )
    return out


@router.get(
    "/subnets/{subnet_id}/network-context",
    response_model=dict[str, list[NetworkContextEntry]],
)
async def list_subnet_network_context(
    subnet_id: uuid.UUID, current_user: CurrentUser, db: DB
) -> dict[str, list[NetworkContextEntry]]:
    """Batched network-context lookup for every IP in a subnet.

    Returns ``{<ip_address_id>: [NetworkContextEntry, ...]}``. IPs
    with no MAC or no FDB hit are absent from the response (the
    frontend treats them as empty). One DB round-trip per subnet
    instead of N per page-of-IPs — drives the "Network" column on
    the IPAM IP listing.
    """
    subnet = await db.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Subnet not found")

    rows = (
        await db.execute(
            select(IPAddress.id, _NetworkFdbEntry, _NetworkInterface, _NetworkDevice)
            .join(_NetworkFdbEntry, _NetworkFdbEntry.mac_address == IPAddress.mac_address)
            .join(
                _NetworkInterface,
                _NetworkInterface.id == _NetworkFdbEntry.interface_id,
            )
            .join(_NetworkDevice, _NetworkDevice.id == _NetworkFdbEntry.device_id)
            .where(IPAddress.subnet_id == subnet_id)
            .where(IPAddress.mac_address.is_not(None))
            .order_by(_NetworkFdbEntry.last_seen.desc())
        )
    ).all()

    out: dict[str, list[NetworkContextEntry]] = {}
    for ip_id, fdb, iface, device in rows:
        out.setdefault(str(ip_id), []).append(
            NetworkContextEntry(
                device_id=device.id,
                device_name=device.name,
                interface_id=iface.id,
                interface_name=iface.name,
                interface_alias=iface.alias,
                vlan_id=fdb.vlan_id,
                mac_address=str(fdb.mac_address),
                fdb_type=fdb.fdb_type,
                last_seen=fdb.last_seen,
            )
        )
    return out
