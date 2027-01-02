"""DNS API: server groups, servers, server options, views, ACLs, zones, records."""

from __future__ import annotations

import asyncio
import hashlib
import io
import ipaddress
import json
import re
import uuid
import zipfile
import zlib
from collections.abc import Awaitable, Callable, Collection, Iterable, Sequence
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, Literal, Self, cast

import structlog
from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    UploadFile,
    status,
)
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import (
    BaseModel,
    Field,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)
from sqlalchemy import and_, case, func, not_, or_, select
from sqlalchemy import delete as sa_delete
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import InvalidRequestError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.deps import DB, CurrentUser, SuperAdmin, ensure_superadmin
from app.api.pagination import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE,
    MAX_PAGE_SIZE,
    Page,
    paginate,
)
from app.api.pre_body_auth import PreBodyAuthUploadRoute
from app.api.v1._common import (
    WinRMSettings,
    readable_credentials,
    stored_credentials_or_422,
    unreadable_credentials,
    verify_tls_from_blob,
    winrm_settings_from_blob,
)
from app.config import settings
from app.core.address_text import parse_address, parse_network
from app.core.agent_wake import (
    appliance_channel,
    collect_wake,
    dns_group_channel,
    dns_server_channel,
)
from app.core.celery_dispatch import dispatch
from app.core.content_disposition import content_disposition
from app.core.crypto import encrypt_dict, encrypt_str
from app.core.dns_names import (
    admin_email_error,
    bind_check_names_error,
    canonical_record_fields,
    dns_form_target,
    primary_ns_error,
    record_value_error,
    validate_fqdn,
    validate_hostname,
    validate_record_owner,
)
from app.core.json_equality import json_equal
from app.core.permissions import (
    _token_grants_for,
    is_effective_superadmin,
    refuse_and_audit,
    require_permission,
    require_route_types,
    require_type_level,
    token_scope_allows,
    token_scoped_resource_ids,
    type_level_allows,
    user_has_permission,
)
from app.core.responses import CsvResponse, DnsZoneResponse, ZipResponse
from app.core.stored_secret_guard import (
    VERIFY_TLS_DEFAULTS,
    WINRM_TLS_DEFAULTS,
    checked_credential_block,
    require_secret_for_changed_connection,
    require_secret_for_new_winrm_port,
    require_secret_for_weaker_tls,
    require_secret_with_destination_change,
    sent_server_credential,
    winrm_port,
)
from app.core.update_nulls import (
    apply_clear_list,
    audit_diff,
    audit_value,
    changed_keys,
    resolve_update_changes,
)
from app.drivers._winrm import ps_error_text, validate_transport, winrm_settings_diff
from app.drivers.dns import _DRIVERS as _DNS_DRIVERS
from app.drivers.dns import (
    CLOUD_DNS_DRIVERS,
    CREDENTIALED_DNS_DRIVERS,
    TOPOLOGY_PULL_DRIVERS,
    blocklist_capable,
    get_driver,
    is_agentless,
    supports_topology_pull,
    ttl_refusal,
)
from app.drivers.dns.base import (
    DynamicUpdateCaps,
    RecordData,
    UpdateAclConflictError,
    UpdateAclEntry,
)
from app.drivers.dns.windows import test_winrm_credentials
from app.models.appliance import ApplianceCertificate
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dns import (
    DEFAULT_ALLOW_QUERY_CACHE,
    DEFAULT_ALLOW_RECURSION,
    DNS_TTL_MAX,
    DNSSEC_ALGORITHMS,
    SCHEDULED_CHANGE_ACTIONS,
    SCHEDULED_CHANGE_STATES,
    ZONE_DEFAULT_EXPIRE,
    ZONE_DEFAULT_MINIMUM,
    ZONE_DEFAULT_REFRESH,
    ZONE_DEFAULT_RETRY,
    DNSAcl,
    DNSAclEntry,
    DNSBlockList,
    DNSKey,
    DNSPool,
    DNSRecord,
    DNSScheduledChange,
    DNSSECPolicy,
    DNSServer,
    DNSServerGroup,
    DNSServerOptions,
    DNSServerRuntimeState,
    DNSTrustAnchor,
    DNSTSIGKey,
    DNSView,
    DNSZone,
    DNSZoneUpdateAcl,
    dns_blocklist_view_assoc,
    dnssec_algorithm_name,
)
from app.models.metrics import DNSMetricSample
from app.services import service_loss
from app.services.agents.config_apply import held_zone_state
from app.services.agents.container_oom import daemon_reported_by
from app.services.agents.daemon_state import is_not_serving
from app.services.agents.memory_status import (
    MAX_HISTORY_HOURS,
    MemoryHistory,
    MemoryStatus,
    fresh_memory_status,
    memory_history,
)
from app.services.agents.spool_status import SpoolStatus
from app.services.agents.version_skew import VersionSkew, dns_server_skew
from app.services.ai.operations import get_operation
from app.services.ai.operations_risky import DeleteZoneArgs
from app.services.api_token_scopes import read_only_post, token_outbound, token_write
from app.services.appliance.group_names import (
    group_assigned_to_appliance,
    group_name_problem,
)
from app.services.appliance.tls import certificate_store_location
from app.services.approvals.gate import gate_or_execute
from app.services.audit_chain import lock_audit_chain
from app.services.dns import (
    agentless_held,
    answer_filter,
    dnssec_policy_support,
    dnssec_signers,
    option_support,
    signed_zone_ttl,
    technitium_api_apex,
    technitium_api_scope,
    view_coverage,
)
from app.services.dns.agent_instance import duplicate_active as duplicate_agent_active
from app.services.dns.blocklist_coverage import unapplied_blocklist_warning
from app.services.dns.bundle_dirty import mark_bundles_dirty
from app.services.dns.cname_conflict import (
    APEX_CNAME_DETAIL,
    CNAME_CONFLICT_REASON,
    describe_cname_conflict,
    find_cname_conflict,
    is_apex,
    types_conflict,
    views_overlap,
)
from app.services.dns.dangling_records import build_dangling_record_report
from app.services.dns.delegation import (
    compute_delegation,
    find_parent_zone,
    preview_to_dict,
    unauthored_parent_reason,
)
from app.services.dns.dnssec_trust import (
    NEEDS_ANCHOR_MESSAGE,
    STATIC_ROOT_ANCHOR_MESSAGE,
    count_anchors,
    has_static_root_anchor,
    is_root_zone,
    stored_validation,
)
from app.services.dns.dnstap import DnstapSettings
from app.services.dns.drift import zone_state_in_sync
from app.services.dns.memory_estimate import GroupMemoryEstimate, group_memory_estimate
from app.services.dns.name_scope import classify_zone_name, zone_kind_for_name
from app.services.dns.name_targets import (
    absolute_target_error,
    dotless_target,
    dotless_target_error,
    group_needs_absolute_targets,
)
from app.services.dns.named_conf_validation import (
    ADDRESS_MATCH_LIST_OPTIONS,
    AclCycleError,
    ViewValidationError,
    is_name_reference,
    key_reference,
    order_acls_for_render,
    validate_acl_entries,
    validate_acl_name,
    validate_address_match_list,
    validate_key_lifetime_days,
    validate_nsec3_iterations,
    validate_nsec3_salt_length,
    validate_server_option,
    validate_update_acl_entry,
    validate_view_name,
    validate_zone_forwarders,
)
from app.services.dns.new_object_defaults import (
    DNSSEC_VALIDATION_MODES,
    ZONE_TYPES,
    default_zone_ttl,
    load_dns_defaults,
)
from app.services.dns.ns_address import apex_ns_warning
from app.services.dns.powerdns_alias import (
    ALIAS_NO_FORWARDER_MESSAGE,
    alias_resolver,
    group_can_resolve_alias,
)
from app.services.dns.record_identity import describe_identical, find_identical_record
from app.services.dns.record_limits import (
    group_applies_zone_options,
    limit_message,
    record_limit_error,
    with_check_names_hint,
    written_records_limit_refusal,
    zone_settings_refusal,
)
from app.services.dns.record_ops import (
    clear_dnssec_key_state,
    enqueue_dnssec_op,
    enqueue_record_op,
    enqueue_record_ops_batch,
    enqueue_record_ops_bulk,
    note_zones_seen_at_provider,
    queued_op_counts,
    record_op_payload,
    refused_zone_changes,
    resolve_primary_server,
    zone_create_in_trash_where,
    zone_not_on_server_message,
)
from app.services.dns.resolver_presets import (
    all_presets,
    catalog_version,
    encrypted_only_presets,
    find_forwarder_conflict,
)
from app.services.dns.reverse_zone import (
    auto_reverse_zones_in_view_of,
    rehome_auto_reverse_zones,
)
from app.services.dns.scheduled_changes import record_fingerprint
from app.services.dns.scheduled_changes import record_label as scheduled_record_label
from app.services.dns.scheduled_changes import run_order as scheduled_run_order
from app.services.dns.serial import bump_zone_serial
from app.services.dns.server_move import (
    CATALOG_UNSUPPORTED_DRIVERS,
    DRIVER_GATED_RECORD_TYPES,
    ServerMoveError,
    ServerMoveResult,
    catalog_unsupported_message,
    classless_zone_refusal,
    ensure_group_catalog_compatible,
    ensure_group_classless_compatible,
    ensure_group_dnssec_policy_compatible,
    ensure_group_record_types_compatible,
    ensure_group_single_driver,
    ensure_group_views_compatible,
    ensure_group_zone_types_compatible,
    lock_server_row,
    move_server_to_group,
    record_type_refusal,
    served_zone_type_refusal,
    views_refusal,
    views_unsupported_message,
)
from app.services.dns.server_removal import mark_removing, start_removals
from app.services.dns.server_resync import resync_after_reenable
from app.services.dns.technitium_options import (
    allow_query_problem as technitium_query_problem,
)
from app.services.dns.technitium_options import (
    allow_transfer_problem as technitium_transfer_problem,
)
from app.services.dns.technitium_options import (
    also_notify_problem as technitium_also_notify_problem,
)
from app.services.dns.technitium_options import refusals as technitium_option_refusals
from app.services.dns.technitium_options import stored_warnings as technitium_stored_warnings
from app.services.dns.tld_registry import (
    SOURCE_URL,
    TldFetchError,
    TldPayloadError,
    TldRegistry,
    effective_registry,
    fetch_remote_payload,
    invalidate_effective_cache,
    load_bundled,
    load_snapshot,
    resolve_effective,
    store_snapshot,
)
from app.services.dns.tsig import (
    RESERVED_TSIG_PREFIX,
    group_key_names,
    group_view_descriptors,
    normalize_tsig_name,
    rotate_group_tsig_key,
    tsig_secret_problem,
    zone_master_key_names,
)
from app.services.dns.tsig_algorithms import key_refusal as tsig_key_refusal
from app.services.dns.view_collisions import RenderGuard
from app.services.dns.zone_apex import apex_name_length_error, served_apex_for_zones
from app.services.dns.zone_citations import ZONE_CITING_FIELDS
from app.services.dns.zone_forward_transport import zone_forward_transport_refusal
from app.services.dns.zone_guards import soa_field_error, zone_name_taken
from app.services.dns.zone_move import (
    ZoneMoveError,
    ZoneMovePlan,
    provider_copies_kept_header,
    same_provider_target_ids,
    shared_provider_sources,
    shared_zone_copy_servers,
)
from app.services.dns.zone_move import commit_move as commit_zone_move
from app.services.dns.zone_move import preview_move as preview_zone_move
from app.services.dns.zone_synthesis import synthesised_zone_error, unauthored_zone_error
from app.services.dns.zone_templates import ZoneTemplate as ZoneTemplateDef
from app.services.dns.zone_templates import (
    get_template,
    list_templates,
    materialize,
    validate_params,
)
from app.services.dns_io import (
    ParsedRecord,
    RecordChange,
    ZoneDiff,
    ZoneParseError,
    apply_cname_rule,
    diff_records,
    parse_zone_file,
    write_zone_file_served,
)
from app.services.dns_io import spreadsheet as sheet_io
from app.services.dns_io.parser import ParsedZone
from app.services.feature_modules import require_module
from app.services.icons import attach_record_icons, validate_icon
from app.services.ipam.zone_binding import prune_group_ids, prune_zone_ids
from app.services.lock_order import (
    address_ids_of_records,
    lock_addresses_before,
    lock_dns_group_names,
    lock_zone_rows,
)
from app.services.log_stream_forward import prune_filter_ids
from app.services.soft_delete import (
    SoftDeleteBatch,
    add_to_batch,
    apply_soft_delete,
    collect_soft_delete_batch,
)
from app.services.tags import apply_tag_filter

logger = structlog.get_logger(__name__)

# Router-level RBAC: GET=read, POST/PUT/PATCH=write, DELETE=delete, on EVERY
# type the route serves (#3073). Until then the gate admitted a type-level
# grant on ANY of (dns_group, dns_zone, dns_record), so a role holding only
# ``{read, dns_record}`` listed every group, server and zone. Server groups,
# servers, their options, views, ACLs and TSIG keys are ``dns_group``; zones
# (and zone-level settings: DNSSEC, update ACLs, moves) ``dns_zone``; records
# ``dns_record``. A route whose answer carries several types needs each of
# them. A route missing from this map admits nobody;
# ``tests/test_dns_route_types.py`` fails until it is classified.
_G = ("dns_group",)
_Z = ("dns_zone",)
_R = ("dns_record",)
_DNS_ROUTE_TYPES: dict[str, tuple[str, ...]] = {
    # server groups
    "GET /groups": _G,
    "POST /groups": _G,
    "GET /groups/{group_id}": _G,
    "PUT /groups/{group_id}": _G,
    "DELETE /groups/{group_id}": _G,
    "POST /groups/{group_id}/group-tsig-key/rotate": _G,
    "POST /groups/{group_id}/sync-with-servers": _G,
    "GET /groups/{group_id}/sync-job": _G,
    "GET /groups/{group_id}/sync-jobs/{job_id}": _G,
    "GET /groups/{group_id}/dynamic-update-caps": _G,
    # servers
    "GET /groups/{group_id}/servers": _G,
    "POST /groups/{group_id}/servers": _G,
    "PUT /groups/{group_id}/servers/{server_id}": _G,
    "DELETE /groups/{group_id}/servers/{server_id}": _G,
    "POST /groups/{group_id}/servers/{server_id}/approve": _G,
    "POST /groups/{group_id}/servers/{server_id}/pause": _G,
    "POST /groups/{group_id}/servers/{server_id}/resume": _G,
    "POST /groups/{group_id}/servers/{server_id}/test-connection": _G,
    "POST /groups/{group_id}/servers/{server_id}/pull-zones-from-server": _G,
    "POST /groups/{group_id}/servers/{server_id}/sync-from-server": _G,
    "POST /test-windows-credentials": _G,
    "GET /servers/{server_id}/recent-events": _G,
    "GET /servers/{server_id}/memory-history": _G,
    "GET /servers/{server_id}/rendered-config": _G,
    "GET /servers/{server_id}/rndc-status": _G,
    # a server's view of every zone in its group, and its queued record ops
    "GET /servers/{server_id}/zone-state": ("dns_group", "dns_zone"),
    "GET /servers/{server_id}/secondary-health": ("dns_group", "dns_zone"),
    "GET /servers/{server_id}/pending-ops": ("dns_group", "dns_record"),
    "POST /servers/{server_id}/apply-record": _R,
    # options, forwarders, trust anchors, DNSSEC policies
    "GET /groups/{group_id}/options": _G,
    "PUT /groups/{group_id}/options": _G,
    "POST /groups/{group_id}/options/trust-anchors": _G,
    "DELETE /groups/{group_id}/options/trust-anchors/{anchor_id}": _G,
    "GET /forwarder-presets": _G,
    "GET /dnssec-policies": _G,
    "POST /dnssec-policies": _G,
    "PUT /dnssec-policies/{policy_id}": _G,
    "DELETE /dnssec-policies/{policy_id}": _G,
    # ACLs, TSIG keys, views
    "GET /groups/{group_id}/acls": _G,
    "POST /groups/{group_id}/acls": _G,
    "PUT /groups/{group_id}/acls/{acl_id}": _G,
    "DELETE /groups/{group_id}/acls/{acl_id}": _G,
    "GET /groups/{group_id}/tsig-keys/generate-secret": _G,
    "GET /groups/{group_id}/tsig-keys": _G,
    "POST /groups/{group_id}/tsig-keys": _G,
    "GET /groups/{group_id}/tsig-keys/{key_id}": _G,
    "PUT /groups/{group_id}/tsig-keys/{key_id}": _G,
    "POST /groups/{group_id}/tsig-keys/{key_id}/rotate": _G,
    "DELETE /groups/{group_id}/tsig-keys/{key_id}": _G,
    "GET /groups/{group_id}/memory-estimate": _G,
    "GET /groups/{group_id}/blocklist-coverage": _G,
    "GET /groups/{group_id}/views": _G,
    "POST /groups/{group_id}/views": _G,
    "PUT /groups/{group_id}/views/{view_id}": _G,
    "DELETE /groups/{group_id}/views/{view_id}": _G,
    # zones
    "GET /groups/{group_id}/zones": _Z,
    "POST /groups/{group_id}/zones": _Z,
    "POST /groups/{group_id}/zones/from-template": _Z,
    "GET /groups/{group_id}/zones/{zone_id}": _Z,
    "PUT /groups/{group_id}/zones/{zone_id}": _Z,
    "DELETE /groups/{group_id}/zones/{zone_id}": _Z,
    # a zone's state on each server of its group (server names and hosts),
    # and its update ACL, which names the group's TSIG keys
    "GET /groups/{group_id}/zones/{zone_id}/server-state": ("dns_zone", "dns_group"),
    "GET /groups/{group_id}/zones/{zone_id}/update-acl": ("dns_zone", "dns_group"),
    "PUT /groups/{group_id}/zones/{zone_id}/update-acl": _Z,
    "GET /groups/{group_id}/zones/{zone_id}/dnssec/info": _Z,
    "POST /groups/{group_id}/zones/{zone_id}/dnssec/sign": _Z,
    "POST /groups/{group_id}/zones/{zone_id}/dnssec/unsign": _Z,
    "POST /groups/{group_id}/zones/{zone_id}/dnssec/rollover": _Z,
    "POST /groups/{group_id}/zones/{zone_id}/dnssec/ack-ds-change": _Z,
    "POST /groups/{group_id}/zones/{zone_id}/dnssec/ds-removed": _Z,
    "POST /groups/{group_id}/zones/{zone_id}/move/preview": _Z,
    "POST /groups/{group_id}/zones/{zone_id}/move/commit": _Z,
    "GET /zone-templates": _Z,
    "POST /groups/{group_id}/zones/{zone_id}/apply-template/preview": _R,
    "POST /groups/{group_id}/zones/{zone_id}/apply-template": _R,
    "GET /tld-registry": _Z,
    "GET /tld-registry/classify": _Z,
    "POST /tld-registry/refresh": _Z,
    # zones with their records: exports, the live-vs-DB diff (reported per
    # server, so it carries the group's servers too), and delegation, which
    # reads and writes NS + glue records in the parent zone
    "GET /groups/{group_id}/zones/export": ("dns_zone", "dns_record"),
    "GET /groups/{group_id}/zones/{zone_id}/export": ("dns_zone", "dns_record"),
    "GET /groups/{group_id}/zones/{zone_id}/drift": ("dns_zone", "dns_record", "dns_group"),
    "GET /groups/{group_id}/zones/{zone_id}/secondary-health": ("dns_zone", "dns_group"),
    "GET /groups/{group_id}/zones/{zone_id}/transfers": ("dns_zone", "dns_group"),
    "GET /groups/{group_id}/zones/{zone_id}/delegation-health": _Z,
    "POST /groups/{group_id}/zones/{zone_id}/delegation-health/check": _Z,
    "GET /delegation-health": _Z,
    "GET /groups/{group_id}/zones/{zone_id}/delegation-preview": ("dns_zone", "dns_record"),
    "POST /groups/{group_id}/zones/{zone_id}/delegate-from-parent": ("dns_zone", "dns_record"),
    # records
    "GET /groups/{group_id}/records": _R,
    # a record row carries its zone's name and id, so the report needs both
    "GET /dangling-records": ("dns_zone", "dns_record"),
    "GET /groups/{group_id}/zones/{zone_id}/records": _R,
    "POST /groups/{group_id}/zones/{zone_id}/records": _R,
    "PUT /groups/{group_id}/zones/{zone_id}/records/{record_id}": _R,
    "DELETE /groups/{group_id}/zones/{zone_id}/records/{record_id}": _R,
    "POST /groups/{group_id}/zones/{zone_id}/records/bulk-delete": _R,
    # record changes held until a set time (#4830)
    "GET /groups/{group_id}/zones/{zone_id}/scheduled-changes": _R,
    "POST /groups/{group_id}/zones/{zone_id}/scheduled-changes": _R,
    "GET /groups/{group_id}/zones/{zone_id}/scheduled-changes/{change_id}": _R,
    "PUT /groups/{group_id}/zones/{zone_id}/scheduled-changes/{change_id}": _R,
    "POST /groups/{group_id}/zones/{zone_id}/scheduled-changes/{change_id}/cancel": _R,
    "POST /groups/{group_id}/zones/{zone_id}/records/bulk-create": _R,
    "POST /groups/{group_id}/zones/{zone_id}/import/preview": _R,
    "POST /groups/{group_id}/zones/{zone_id}/import/commit": _R,
    "POST /groups/{group_id}/zones/{zone_id}/sync-with-server": _R,
    "GET /groups/{group_id}/zones/{zone_id}/import/template": _R,
    "POST /groups/{group_id}/zones/{zone_id}/import/spreadsheet/preview": _R,
    "POST /groups/{group_id}/zones/{zone_id}/import/spreadsheet/commit": _R,
}
# The server-group routes are gated on ``dns_group`` but audit their changes as
# ``dns_server_group``; a refusal is written under the audited type (#4718) so
# the Audit Log's Resource filter lists it with the group's changes. Only the
# routes whose own rows are ``dns_server_group`` are listed: the group's
# servers, ACLs, views and keys are audited as their own types.
_DNS_AUDIT_TYPES: dict[str, str] = {
    "POST /groups": "dns_server_group",
    "PUT /groups/{group_id}": "dns_server_group",
    "DELETE /groups/{group_id}": "dns_server_group",
    "POST /groups/{group_id}/group-tsig-key/rotate": "dns_server_group",
}
_DNS_GATE = require_route_types(_DNS_ROUTE_TYPES, "/dns", _DNS_AUDIT_TYPES)

# The upload routes here check the login from the request headers before
# the multipart body is read (app.api.pre_body_auth, #2780).
router = APIRouter(
    route_class=PreBodyAuthUploadRoute,
    dependencies=[Depends(_DNS_GATE)],
)


# The router gate takes the action from the HTTP method, so a POST asks for
# ``write`` (``read`` for one marked ``@read_only_post``). A POST that answers
# with the zone's existing records (an import preview / commit, a
# sync-with-server) also needs what a GET of those records needs: ``read`` on
# ``dns_record``, as the record list asks.
async def _dns_records_read(request: Request, current_user: CurrentUser, db: DB) -> Any:
    if not type_level_allows(current_user, "read", "dns_record"):
        await refuse_and_audit(
            db,
            current_user,
            request,
            action="read",
            resource_type="dns_record",
            resource_id="",
            resource_display="dns_record:*",
            reason="permission denied (read on dns_record)",
            detail="Permission denied: need 'read' on 'dns_record'",
        )
    return current_user


_dns_records_read.spatium_requires = ("exact", [("read", "dns_record")])  # type: ignore[attr-defined]

# An import preview is ``@read_only_post``, so the router gate asks only for
# ``read``; it still needs the ``write`` on ``dns_record`` its commit needs
# (#3302). A dependency rather than a handler check, so the upload route's
# ``PreBodyAuthUploadRoute`` refuses a reader before the sheet is read (#2780).
_RECORD_WRITE_FOR_PREVIEW = Depends(require_type_level("write", "dns_record"))


# Sourced from the driver registry so new drivers (e.g. ``windows_dns``)
# don't also need a schema edit to be accepted on create/update.
VALID_DRIVERS = frozenset(_DNS_DRIVERS.keys())
VALID_GROUP_TYPES = {"internal", "external", "dmz", "custom"}
VALID_ZONE_TYPES = set(ZONE_TYPES)
VALID_RECORD_TYPES = {
    "A",
    "AAAA",
    "ALIAS",
    "CNAME",
    "MX",
    "TXT",
    "NS",
    "PTR",
    "SRV",
    "CAA",
    "TLSA",
    "SSHFP",
    "NAPTR",
    "LOC",
    "LUA",
    # RFC 9460 service binding (HTTP/3, ECH, alt-svc) + RFC 6672 subtree
    # redirection. Self-hosted authoritative only (see the gate below).
    "SVCB",
    "HTTPS",
    "DNAME",
}

# Record types only some drivers support: the table lives in
# ``server_move`` (the zone move and server joins read it too, #5827); this
# gates at the create / update boundary so operators get a clear 422 from the
# API instead of a confusing apply failure later.
_DRIVER_GATED_RECORD_TYPES = DRIVER_GATED_RECORD_TYPES

# Zone-level operations only some drivers support. Same shape as
# ``_DRIVER_GATED_RECORD_TYPES`` but keyed by op name; used by the
# DNSSEC sign/unsign endpoints (Phase 3c) where pdns can sign
# online via REST and BIND9 needs the manual ``dnssec-keygen``
# dance that's #49's umbrella scope.
_DRIVER_GATED_OPERATIONS: dict[str, frozenset[str]] = {
    # PowerDNS (online signing) and BIND9 (inline-signing via dnssec-policy,
    # issue #49) and Technitium (#1767: the agent reconciles signing state
    # from every bundle) can sign; the set lives in ``dnssec_signers`` so the
    # single-signer rule (#1762) and zone move read the same one. The
    # agentless ``technitium_api`` and Windows DNS cannot sign.
    "dnssec_sign": dnssec_signers.SIGNING_DRIVERS,
    "dnssec_unsign": dnssec_signers.PER_SERVER_SIGNING_DRIVERS,
    # Manual key rollover: BIND9 (rndc dnssec -rollover) and Technitium
    # (zones/dnssec/properties/rolloverDnsKey, #1767); PowerDNS rolls on its
    # own schedule + Windows DNS isn't supported.
    "dnssec_rollover": frozenset({"bind9", "technitium"}),
}
VALID_FORWARD_POLICIES = {"first", "only"}
VALID_DNSSEC = set(DNSSEC_VALIDATION_MODES)
VALID_NOTIFY = {"yes", "no", "explicit", "master-only", "primary-only"}
# Per-zone ``check-names`` modes (#3582) and the largest ``max-records-per-type``
# the API stores (BIND takes a uint32; 0 means unlimited).
VALID_CHECK_NAMES = {"fail", "warn", "ignore"}
MAX_RECORDS_PER_TYPE_CEILING = 1_000_000
VALID_IXFR_FROM_DIFFERENCES = {"yes", "no", "primary", "secondary"}
VALID_DNSDIST_ACTIONS = {"truncate", "drop"}
# Upstream forwarding transport (issue #50). No "https" member: BIND has no
# client-side HTTP transport, so DoH-upstream isn't expressible on the BIND9
# driver. The dnsdist front used by PowerDNS can do it and gets its own knob
# if/when that's wired.
VALID_FORWARD_TRANSPORTS = {"do53", "tls", "https", "quic"}
# Transports only some drivers can actually speak. BIND 9.20 forwards
# over DoT but has no client-side HTTP or QUIC transport, so https /
# quic are refused for a bind9 group rather than rendered into a
# named.conf that would not load. Technitium does all four (verified
# live against 15.4.0). Issue #741.
_TRANSPORT_DRIVER_GATE: dict[str, frozenset[str]] = {
    "https": frozenset({"technitium"}),
    "quic": frozenset({"technitium"}),
}
# Ports a DoT / DoH listener may never claim (issue #50). The listeners bind
# ``any``, which includes loopback, so they collide with the fixed ports the
# agent hardcodes into every rendered named.conf. Value is the operator-facing
# reason. Keep in sync with ``NAMED_CONF_SKELETON`` +  the ``controls`` block
# in ``agent/dns/spatium_dns_agent/drivers/bind9.py``.
_RESERVED_DNS_PORTS: dict[int, str] = {
    53: "the Do53 listener already binds it",
    953: "rndc's control channel already binds it",
    8053: "the BIND statistics channel already binds it",
}


# ── Pydantic schemas ────────────────────────────────────────────────────────


# #4185 — a BIND size for ``max-cache-size``: a positive integer with an
# optional k / m / g suffix. ``unlimited`` and ``0`` are refused on purpose:
# BIND 9.21.21+ ignores both and falls back to 90 % of physical memory, the
# ceiling this setting exists to defeat (#3565). The agent applies the same rule.
_MAX_CACHE_SIZE_RE = re.compile(r"[1-9]\d*[kKmMgG]?")


def _validate_max_cache_size(v: str | None) -> str | None:
    if v is None:
        return None
    v = v.strip().lower()
    if not v:
        return None
    if not _MAX_CACHE_SIZE_RE.fullmatch(v) or len(v) > 16:
        raise ValueError(
            "max_cache_size must be a BIND size such as 64m, 512m or 1g "
            "(unlimited and 0 are not accepted)"
        )
    return v


class ServerGroupCreate(BaseModel):
    name: str
    description: str = ""
    group_type: str = "internal"
    default_view: str | None = None
    # #3087 — omitted ⇒ Settings → DNS "Recursive by Default" (resolved in
    # the create handler; an explicit value always wins).
    is_recursive: bool | None = None
    # BIND9 catalog zones (RFC 9432). Off by default — only meaningful in
    # ≥2-server BIND9 groups.
    catalog_zones_enabled: bool = False
    catalog_zone_name: str = "catalog.spatium.invalid."
    # Issue #25 — flag this group as exposed to the public internet.
    # The IPAM safety guard returns ``requires_confirmation`` when an
    # operator pins a private IP into a zone in this group, forcing a
    # typed-CIDR confirm. Off by default — existing groups unaffected.
    is_public_facing: bool = False
    # #1932 — auto-create subnet reverse zones in a cloud DNS group. Off by
    # default: the provider bills per hosted zone. Other drivers ignore it.
    auto_reverse_zones_at_provider: bool = False
    # #4185 — BIND ``max-cache-size`` per recursive view; null = agent default.
    max_cache_size: str | None = None

    @field_validator("max_cache_size")
    @classmethod
    def validate_max_cache_size(cls, v: str | None) -> str | None:
        return _validate_max_cache_size(v)

    @field_validator("group_type")
    @classmethod
    def validate_group_type(cls, v: str) -> str:
        if v not in VALID_GROUP_TYPES:
            raise ValueError(f"group_type must be one of {sorted(VALID_GROUP_TYPES)}")
        return v


class ServerGroupUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    group_type: str | None = None
    default_view: str | None = None
    is_recursive: bool | None = None
    catalog_zones_enabled: bool | None = None
    catalog_zone_name: str | None = None
    is_public_facing: bool | None = None
    auto_reverse_zones_at_provider: bool | None = None
    max_cache_size: str | None = None

    @field_validator("max_cache_size")
    @classmethod
    def validate_max_cache_size(cls, v: str | None) -> str | None:
        return _validate_max_cache_size(v)

    @field_validator("group_type")
    @classmethod
    def validate_group_type(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_GROUP_TYPES:
            raise ValueError(f"group_type must be one of {sorted(VALID_GROUP_TYPES)}")
        return v


class DNSMemoryRpzLoad(BaseModel):
    """One blocklist (RPZ) zone as named loads it (#3551)."""

    zone: str
    views: list[str]
    entries: int
    estimated_bytes: int


class DNSMemoryServer(BaseModel):
    """One BIND9 server's reported memory, next to the group estimate (#4193).
    Null fields are unreported (an older agent), never 0."""

    name: str
    daemon_rss_bytes: int | None = None
    used_bytes: int | None = None
    peak_bytes: int | None = None
    limit_bytes: int | None = None
    reported_at: str | None = None


class DNSMemoryEstimateResponse(BaseModel):
    """A BIND9 group's estimated named memory against its agents' limit (#3551).

    Advisory: under split-horizon each view that applies a blocklist loads its
    own copy of it (BIND cannot share an RPZ zone between views), so adding a
    view can push named over the container limit. ``warn`` is set at 80 % of
    the limit. ``limit_source`` is ``agent`` when a BIND9 agent of the group
    reported its container limit (the smallest is used), ``default`` when none
    did and the shipped 2 GiB DNS pod limit is assumed.
    """

    group_id: uuid.UUID
    estimated_bytes: int
    limit_bytes: int
    limit_source: Literal["agent", "default"]
    limit_server: str | None = None
    unknown_limit_servers: list[str] = []
    percent: float
    warn: bool
    message: str | None = None
    baseline_bytes: int
    zone_records_loaded: int
    zone_bytes: int
    rpz_bytes: int
    rpz: list[DNSMemoryRpzLoad] = []
    views: list[str] = []
    # #4193 — what each BIND9 server actually reports using (named's RSS and
    # the container's usage), beside the estimate above.
    servers: list[DNSMemoryServer] = []

    @classmethod
    def from_estimate(cls, est: GroupMemoryEstimate) -> DNSMemoryEstimateResponse:
        a = est.assessment
        return cls(
            group_id=est.group_id,
            estimated_bytes=a.estimated_bytes,
            limit_bytes=a.limit_bytes,
            limit_source=a.limit_source,
            limit_server=est.limit_server,
            unknown_limit_servers=list(est.unknown_limit_servers),
            percent=a.percent,
            warn=a.warn,
            message=est.message,
            baseline_bytes=est.baseline_bytes,
            zone_records_loaded=est.zone_records_loaded,
            zone_bytes=est.zone_bytes,
            rpz_bytes=est.rpz_bytes,
            rpz=[
                DNSMemoryRpzLoad(
                    zone=r.zone, views=list(r.views), entries=r.entries, estimated_bytes=r.bytes
                )
                for r in est.rpz
            ],
            views=list(est.views),
            servers=[DNSMemoryServer(**asdict(s)) for s in est.servers],
        )


class OptionSupportEntry(BaseModel):
    """One row of the per-driver option table, for one group (#4562)."""

    state: str
    drivers: list[str]
    note: str
    locked: bool


class ServerGroupResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    group_type: str
    default_view: str | None
    is_recursive: bool
    catalog_zones_enabled: bool
    catalog_zone_name: str
    is_public_facing: bool = False
    auto_reverse_zones_at_provider: bool = False
    max_cache_size: str | None = None
    # #934 follow-up — the distinct drivers of the servers currently in this
    # group. Empty means an empty group, which is compatible with anything.
    # A group is single-driver, so one entry is the normal case; two or more
    # is a group that was mixed before create / driver-change enforcement
    # landed (#1540) — those paths now 422 like the move does.
    # Exposed so a client can tell which groups a given server may move into
    # without fetching every group's server list to find out.
    server_drivers: list[str] = []
    # #1782 — set when catalog zones are on for a group that has a driver
    # which cannot do them (Technitium). Existing groups keep rendering as
    # before; this is the visible warning.
    catalog_unsupported_warning: str | None = None
    # #3578 — set when catalog zones are on for a group that has views. A BIND9
    # catalog zone is a top-level zone, which named refuses next to views, so
    # the agent publishes no catalog for such a group; this is the visible
    # warning rather than a silently absent catalog.
    catalog_views_warning: str | None = None
    # #1784 — set when the group holds an experimental ``technitium_api``
    # server, and says where an already-existing group falls outside the
    # supported scope (second server, pools). #4565 — also set when the group
    # holds views its servers cannot serve. Empty for every other group.
    scope_warnings: list[str] = []
    # #4562 — group fields a driver in the group does not apply
    # (``is_recursive``), in the shape of the options response's
    # ``option_support``. Empty when every field is applied.
    unapplied_fields: dict[str, OptionSupportEntry] = {}
    # #3551 — the group's estimated named memory against its agents' limit.
    # Filled by ``GET /groups/{id}`` only (counting the RPZ entries each view
    # loads is too heavy for the list); null there and for non-BIND9 groups.
    # ``GET /groups/{id}/memory-estimate`` returns the same object.
    memory_estimate: DNSMemoryEstimateResponse | None = None
    # #6159 — what a zone in this group can be, so a form offers only that.
    # False when a server in the group has no DNSSEC signing: the sign
    # endpoint and ``dnssec_enabled`` answer 422 there.
    dnssec_signing_supported: bool = True
    # Zone types a zone in this group cannot be given (create or change), 422.
    unsupported_zone_types: list[str] = []
    created_at: datetime
    modified_at: datetime

    model_config = {"from_attributes": True}

    @classmethod
    def from_model(
        cls,
        g: DNSServerGroup,
        drivers: list[str] | None = None,
        warnings: list[str] | None = None,
        has_views: bool = False,
        windows_writes: bool = False,
    ) -> ServerGroupResponse:
        return cls(
            id=g.id,
            name=g.name,
            description=g.description,
            group_type=g.group_type,
            default_view=g.default_view,
            is_recursive=g.is_recursive,
            catalog_zones_enabled=g.catalog_zones_enabled,
            catalog_zone_name=g.catalog_zone_name,
            is_public_facing=g.is_public_facing,
            auto_reverse_zones_at_provider=g.auto_reverse_zones_at_provider,
            max_cache_size=g.max_cache_size,
            server_drivers=sorted(drivers or []),
            catalog_unsupported_warning=(
                catalog_unsupported_message(drivers or [])
                if g.catalog_zones_enabled and set(drivers or []) & CATALOG_UNSUPPORTED_DRIVERS
                else None
            ),
            catalog_views_warning=(
                CATALOG_VIEWS_WARNING
                if g.catalog_zones_enabled and has_views and "bind9" in (drivers or [])
                else None
            ),
            scope_warnings=list(warnings or []),
            unapplied_fields={
                field: OptionSupportEntry(**entry)
                for field, entry in option_support.group_support(
                    drivers or [], g, option_support.GROUP_FIELDS
                ).items()
            },
            dnssec_signing_supported=set(drivers or []) <= dnssec_signers.SIGNING_DRIVERS,
            # #7086 — a hosted provider is given primary zones only.
            unsupported_zone_types=(
                _windows_unsupported_zone_types()
                if windows_writes
                else (
                    ["secondary", "stub", "forward"]
                    if CLOUD_DNS_DRIVERS.intersection(drivers or [])
                    else []
                )
            ),
            created_at=g.created_at,
            modified_at=g.modified_at,
        )


def _windows_unsupported_zone_types() -> list[str]:
    creatable = get_driver("windows_dns").capabilities()["creatable_zone_types"]
    return [t for t in ("primary", "secondary", "stub", "forward") if t not in creatable]


async def _groups_with_windows_writes(db: DB, group_ids: list[uuid.UUID]) -> set[uuid.UUID]:
    """Which of these groups hold a Windows DNS server with credentials, the
    ones whose zones SpatiumDDI creates on the server (#6159)."""
    if not group_ids:
        return set()
    rows = await db.execute(
        select(DNSServer.group_id)
        .where(
            DNSServer.group_id.in_(group_ids),
            DNSServer.driver == "windows_dns",
            DNSServer.credentials_encrypted.is_not(None),
        )
        .distinct()
    )
    return {gid for (gid,) in rows.all()}


CATALOG_VIEWS_WARNING = (
    "Catalog zones are on, but this group has DNS views. BIND9 does not allow "
    "a catalog zone next to views, so no catalog is published for this group. "
    "Remove the views or turn catalog zones off."
)


async def _groups_with_views(db: DB, group_ids: list[uuid.UUID]) -> set[uuid.UUID]:
    """Which of these groups hold at least one DNS view, in ONE query (#3578)."""
    if not group_ids:
        return set()
    rows = await db.execute(
        select(DNSView.group_id).where(DNSView.group_id.in_(group_ids)).distinct()
    )
    return {gid for (gid,) in rows.all()}


async def _drivers_by_group(db: DB, group_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[str]]:
    """Distinct server drivers per group, in ONE query.

    Aggregated rather than fetched per group: the group list is rendered on
    every visit to the DNS page, and a per-group lookup would be an N+1 that
    grows with the estate.
    """
    if not group_ids:
        return {}
    rows = (
        await db.execute(
            select(DNSServer.group_id, DNSServer.driver)
            .where(DNSServer.group_id.in_(group_ids))
            .distinct()
        )
    ).all()
    out: dict[uuid.UUID, list[str]] = {}
    for gid, driver in rows:
        if driver:
            out.setdefault(gid, []).append(driver)
    return out


async def _scope_warnings_by_group(
    db: DB, group_ids: list[uuid.UUID], drivers: dict[uuid.UUID, list[str]]
) -> dict[uuid.UUID, list[str]]:
    """Each group's ``scope_warnings``: the ``technitium_api`` scope (#1784),
    and views held by a group whose servers cannot serve them (#4565).

    Views are refused on such a group now, but one may hold them from before
    (or an agent registered straight into it); this is where that shows.
    One query for every group, like :func:`_drivers_by_group`.
    """
    out = await technitium_api_scope.scope_warnings_by_group(db, group_ids)
    # #5904 — ALIAS / LUA records (#5827) held by a group whose agent-managed
    # servers cannot serve them: refused at every door now, but an agent that
    # registers with another engine lands here, and this is where it shows.
    typed = [gid for gid in group_ids if drivers.get(gid)]
    if typed:
        rt_rows = (
            await db.execute(
                select(DNSZone.group_id, DNSRecord.record_type)
                .join(DNSRecord, DNSRecord.zone_id == DNSZone.id)
                .where(
                    DNSZone.group_id.in_(typed),
                    DNSZone.deleted_at.is_(None),
                    DNSRecord.deleted_at.is_(None),
                    DNSRecord.record_type.in_(sorted(DRIVER_GATED_RECORD_TYPES)),
                )
                .distinct()
            )
        ).all()
        held: dict[uuid.UUID, list[str]] = {}
        for gid, rtype in rt_rows:
            held.setdefault(gid, []).append(rtype)
        for gid, rtypes in held.items():
            rt_msg = record_type_refusal(drivers.get(gid) or [], rtypes)
            if rt_msg:
                out.setdefault(gid, []).append(rt_msg[0].upper() + rt_msg[1:])
    unable = [gid for gid in group_ids if views_refusal(drivers.get(gid) or [])]
    if not unable:
        return out
    rows = (
        await db.execute(
            select(DNSView.group_id, DNSView.name)
            .where(DNSView.group_id.in_(unable))
            .order_by(DNSView.name)
        )
    ).all()
    names: dict[uuid.UUID, list[str]] = {}
    for gid, name in rows:
        names.setdefault(gid, []).append(name)
    for gid, view_names in names.items():
        msg = views_unsupported_message(view_names, drivers.get(gid) or [])
        if msg:
            out.setdefault(gid, []).append(msg)
    return out


# ── Server schemas ──────────────────────────────────────────────────────────


class WindowsCredentialsInput(BaseModel):
    """Windows DNS admin credentials (for driver='windows_dns' Path B).

    Stored Fernet-encrypted on ``DNSServer.credentials_encrypted``.
    The username and password are never returned — responses expose
    ``has_credentials`` and the non-secret ``winrm_settings`` (port,
    transport, TLS, certificate validation) only.

    Mirrors the DHCP-side shape. All fields are optional to support
    **partial updates**: sending ``{"transport": "credssp"}`` on an
    existing server decrypts the stored blob, merges the transport
    change, and re-encrypts. On first-time set, ``username`` + ``password``
    are still required — the endpoint validates that explicitly.
    """

    username: str | None = None
    password: str | None = None
    winrm_port: int | None = None
    # transport: ntlm | credssp | basic (kerberos: #1128)
    transport: str | None = None
    use_tls: bool | None = None
    verify_tls: bool | None = None

    @field_validator("transport")
    @classmethod
    def _valid_transport(cls, v: str | None) -> str | None:
        # #426 / #1128: reject a transport this build cannot speak at save,
        # instead of failing opaquely at the first call.
        return validate_transport(v)

    @field_validator("winrm_port")
    @classmethod
    def _valid_port(cls, v: int | None) -> int | None:
        if v is not None and not 1 <= v <= 65535:
            raise ValueError("winrm_port must be between 1 and 65535")
        return v


def _refuse_windows_api_settings(driver: str, *, api_port: int | None, api_key: str | None) -> None:
    """422 an rndc / REST API port or key on a Windows DNS server (#6159).

    The driver reads neither: it writes over WinRM (``windows_credentials``)
    or RFC 2136 on ``port``.
    """
    if driver == "windows_dns" and (api_port is not None or api_key):
        raise HTTPException(
            status_code=422,
            detail=(
                "api_port and api_key do not apply to a Windows DNS server; "
                "its WinRM port belongs in windows_credentials."
            ),
        )


class ServerCreate(BaseModel):
    name: str
    driver: str = "bind9"
    host: str
    port: int = 53
    api_port: int | None = None
    api_key: str | None = None
    roles: list[str] = []
    notes: str = ""
    is_enabled: bool = True
    # Only meaningful when driver='windows_dns' (Path B). Ignored
    # otherwise. Leaving this null on windows_dns is fine — the server
    # falls back to Path A (RFC 2136 record CRUD only, no zone topology
    # management).
    windows_credentials: WindowsCredentialsInput | None = None
    # Provider-specific credential dict for cloud DNS drivers
    # (cloudflare/route53/azure_dns/google_dns — issue #37 Part B).
    # Fernet-encrypted into the same ``credentials_encrypted`` column.
    # Shape varies per driver (e.g. {"api_token"} for cloudflare).
    cloud_credentials: dict[str, Any] | None = None

    @field_validator("driver")
    @classmethod
    def validate_driver(cls, v: str) -> str:
        if v not in VALID_DRIVERS:
            raise ValueError(f"driver must be one of {sorted(VALID_DRIVERS)}")
        return v


class ServerUpdate(BaseModel):
    name: str | None = None
    driver: str | None = None
    host: str | None = None
    port: int | None = None
    api_port: int | None = None
    api_key: str | None = None
    # #5336 — read-only for agent-managed servers (the agent reports them):
    # a different value is a 422, the stored value is accepted unchanged.
    roles: list[str] | None = Field(
        default=None,
        description=(
            "Read-only for agent-managed servers: the agent reports them (AGENT_ROLES) and a "
            "different value is a 422; the stored value is accepted unchanged. Editable for "
            "agentless drivers."
        ),
    )
    status: str | None = None
    notes: str | None = None
    is_enabled: bool | None = None
    # #7379 — accept that the change leaves a server group with zones without a
    # working server; without it such a change is a 409.
    acknowledge_service_loss: bool = False
    # #934 — move this server to another server group. Same contract as the
    # DHCP side's ``server_group_id``: omitted / null leaves it alone,
    # re-sending the current group is a no-op. The handler routes it through
    # ``move_server_to_group`` rather than the generic setattr loop, because
    # the move has to purge old-group state and re-elect primaries.
    group_id: uuid.UUID | None = None
    # #934 — designate this server as the group's primary (the row DDNS /
    # RFC 2136 writes are queued against). Setting it demotes whatever other
    # member currently holds the flag: two primaries in one group is not a
    # tie-break, it is a ``MultipleResultsFound`` inside the agent long-poll.
    # Until now the flag was only ever set implicitly, on create and on first
    # agent registration, while three separate comments — including the hint
    # an operator sees when a record write is dropped for want of a primary —
    # told them to flip it "later via the API".
    is_primary: bool | None = None
    # Same contract as the DHCP side:
    #   * None → leave stored creds alone
    #   * {}   → clear stored creds (revert to Path A only)
    #   * dict → partial patch if server already has creds (decrypt-merge-
    #            reencrypt), full username+password if it doesn't
    windows_credentials: WindowsCredentialsInput | dict[str, Any] | None = None
    # Cloud DNS driver credentials (issue #37). Same contract as the
    # windows block: None = leave alone, {} = clear, dict = replace.
    cloud_credentials: dict[str, Any] | None = None

    @field_validator("windows_credentials")
    @classmethod
    def _well_formed_block(cls, v: Any) -> Any:
        return checked_credential_block(WindowsCredentialsInput, v)

    @field_validator("driver")
    @classmethod
    def validate_driver(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_DRIVERS:
            raise ValueError(f"driver must be one of {sorted(VALID_DRIVERS)}")
        return v


def _duplicate_agent_fields(s: DNSServer) -> dict[str, Any]:
    """#2044 — the server row's duplicate-agent fields, all empty unless an
    episode is current (one reading, shared with the alert)."""
    if not duplicate_agent_active(s):
        return {}
    return {
        "duplicate_agent": True,
        "duplicate_agent_since": s.duplicate_agent_first_at,
        "duplicate_agent_last_at": s.duplicate_agent_last_at,
        "duplicate_agent_ip": s.duplicate_agent_ip,
    }


class ServerResponse(BaseModel):
    id: uuid.UUID
    group_id: uuid.UUID
    name: str
    driver: str
    host: str
    port: int
    api_port: int | None
    roles: list[str]
    status: str
    is_enabled: bool
    last_sync_at: datetime | None
    last_health_check_at: datetime | None
    notes: str
    # Surface capability flags so the UI can conditionally render the
    # Windows-specific affordances (credential form, Test Connection
    # button, Sync Zones from Server action) without hardcoding driver
    # names client-side.
    has_credentials: bool
    # The stored non-secret WinRM settings (windows_dns with credentials;
    # null otherwise). Lets the edit dialog show what is stored, so an
    # untouched save sends nothing and keeps it. Never carries the secrets.
    winrm_settings: WinRMSettings | None = None
    # The stored certificate check of a technitium_api server with readable
    # credentials (null otherwise), so the edit dialog shows what is stored.
    verify_tls: bool | None = None
    is_agentless: bool
    # Agent-state fields used by the Server Detail modal — surfacing
    # these lets operators answer "what's this server doing right now"
    # without crawling the database.
    agent_id: uuid.UUID | None
    last_seen_at: datetime | None
    last_seen_ip: str | None
    # #2078 — the agent's own version; NULL = never reported (UNKNOWN).
    agent_version: str | None = None
    # #5941 — derived, never stored: ``agent_version`` against the control
    # plane's release. ``unknown`` for a dev / nightly / unreported version,
    # ``not_applicable`` for a driver that has no agent.
    version_skew: VersionSkew
    last_config_etag: str | None
    pending_approval: bool
    # #4173 — a delete was requested and the worker is still removing the
    # server's rows; the UI shows "Removing…" and disables its actions.
    removing: bool = False
    is_primary: bool
    # Per-server maintenance mode (issue #182).
    maintenance_mode: bool = False
    maintenance_started_at: datetime | None = None
    # #6052 — the driver renders the blocklists of its group.
    applies_blocklists: bool = True
    # #6052 — set only on the answer to a save that moved the server, or
    # changed its driver, into a group whose lists it does not apply.
    move_warnings: list[str] = Field(default_factory=list)
    # #882 — last config-apply verdict reported by the agent.
    # ``ok`` / ``reverted`` / ``revert_failed`` / ``no_previous``; NULL when
    # the agent has never reported (a pre-#882 agent, or an agentless driver
    # with no apply loop). NULL means UNKNOWN, never "fine".
    config_apply_status: str | None = None
    config_apply_error: str | None = None
    config_failed_etag: str | None = None
    config_apply_at: datetime | None = None
    # #1077 — the agent's push spool as last reported on its heartbeat.
    # NULL when never reported (a pre-#1077 agent, or an agentless driver):
    # UNKNOWN, never "empty".
    spool_status: SpoolStatus | None = None
    # #4193 — the agent's actual memory use as last reported on its heartbeat
    # (container used / peak / limit, daemon and agent RSS). NULL when never
    # reported (an older agent, an agentless driver): UNKNOWN, never 0.
    memory_status: MemoryStatus | None = None
    # #1067 — the daemon state the agent reports on its heartbeat. ``ok`` or
    # ``degraded`` (the agent's own word); NULL when the agent has never
    # reported one — UNKNOWN, never "fine". ``daemon_status_since`` is when
    # the CURRENT state began; a repeated report never moves it.
    daemon_status: str | None = None
    daemon_reason: str | None = None
    daemon_status_since: datetime | None = None
    # Derived, never stored: ``daemon_state.is_not_serving``, the one reading
    # of the three fields above that the ``agent_daemon_degraded`` rule, the
    # server chip, the detail banner and the dashboard all share. ``true`` —
    # the agent reports a daemon that is not serving. ``false`` — ``ok``, or
    # a ``degraded`` that is the agent echoing a failed config apply, which
    # ``config_apply_status`` reports at #882's severity. ``null`` — never
    # reported.
    daemon_not_serving: bool | None = None
    # #2962 — who the current not-``ok`` daemon state came from: ``agent``
    # (its own heartbeat) or ``supervisor`` (the appliance's supervisor, from
    # the kubelet's container state, when the agent died with its container
    # or has gone silent). ``null`` on ``ok`` or never reported. Derived
    # (``container_oom.daemon_reported_by``), the same reading the alert's
    # wording uses.
    daemon_reported_by: Literal["agent", "supervisor"] | None = None
    # #2044 — a second live agent process is polling as this server (a cloned
    # VM or a copied state dir keeps the agent_id) and is being refused: only
    # the most recent process is served record ops. Derived
    # (``agent_instance.duplicate_active``), as the
    # ``dns_agent_duplicate_instance`` alert reads it. ``duplicate_agent_ip``
    # is where the refused process last polled from.
    duplicate_agent: bool = False
    duplicate_agent_since: datetime | None = None
    duplicate_agent_last_at: datetime | None = None
    duplicate_agent_ip: str | None = None
    # #1111 — the stored agent config bundle: what the long-poll serves and
    # when it was rendered, whether the newest render is behind the changes
    # made since (watermark < dirty_seq), how many renders this server has
    # had (the "builds per change" number), and the CONTROL PLANE's own
    # verdict on its last render — distinct from the agent's #882 verdict
    # above, which is about applying what it was sent.
    bundle_etag: str | None = None
    bundle_built_at: datetime | None = None
    bundle_rendered_by: str | None = None
    bundle_watermark: int | None = None
    bundle_dirty_seq: int = 0
    bundle_render_count: int = 0
    bundle_render_status: str | None = None
    bundle_render_error: str | None = None
    bundle_render_at: datetime | None = None
    # The release and renderer revision that rendered the stored bundle
    # (#1185): a revision below the running one means the upgrade's
    # re-render is still pending. And when the stored bundle fell behind —
    # NULL while it is current.
    bundle_app_version: str | None = None
    bundle_renderer_revision: int | None = None
    bundle_dirty_at: datetime | None = None
    maintenance_reason: str | None = None
    created_at: datetime
    modified_at: datetime

    model_config = {"from_attributes": True}

    @classmethod
    def from_model(cls, s: DNSServer) -> ServerResponse:
        return cls(
            id=s.id,
            group_id=s.group_id,
            name=s.name,
            driver=s.driver,
            host=s.host,
            port=s.port,
            api_port=s.api_port,
            roles=list(s.roles or []),
            applies_blocklists=blocklist_capable(s.driver),
            status=s.status,
            is_enabled=s.is_enabled,
            last_sync_at=s.last_sync_at,
            last_health_check_at=s.last_health_check_at,
            notes=s.notes,
            has_credentials=bool(s.credentials_encrypted),
            winrm_settings=(
                winrm_settings_from_blob(s.credentials_encrypted)
                if s.driver == "windows_dns"
                else None
            ),
            verify_tls=(
                verify_tls_from_blob(s.credentials_encrypted)
                if s.driver == "technitium_api"
                else None
            ),
            is_agentless=is_agentless(s.driver),
            agent_id=s.agent_id,
            last_seen_at=s.last_seen_at,
            last_seen_ip=s.last_seen_ip,
            agent_version=s.agent_version,
            version_skew=dns_server_skew(s.driver, s.agent_version),
            last_config_etag=s.last_config_etag,
            pending_approval=s.pending_approval,
            removing=s.removing_at is not None,
            is_primary=s.is_primary,
            maintenance_mode=s.maintenance_mode,
            maintenance_started_at=s.maintenance_started_at,
            config_apply_status=s.config_apply_status,
            config_apply_error=s.config_apply_error,
            config_failed_etag=s.config_failed_etag,
            config_apply_at=s.config_apply_at,
            spool_status=s.spool_status,
            memory_status=fresh_memory_status(s.memory_status),
            daemon_status=s.daemon_status,
            daemon_reason=s.daemon_reason,
            daemon_status_since=s.daemon_status_since,
            daemon_not_serving=is_not_serving(s.daemon_status, s.daemon_reason),
            daemon_reported_by=daemon_reported_by(s.daemon_status, s.daemon_reason),
            **_duplicate_agent_fields(s),
            bundle_etag=s.bundle_etag,
            bundle_built_at=s.bundle_built_at,
            bundle_rendered_by=s.bundle_rendered_by,
            bundle_watermark=s.bundle_watermark,
            bundle_dirty_seq=s.bundle_dirty_seq,
            bundle_render_count=s.bundle_render_count,
            bundle_render_status=s.bundle_render_status,
            bundle_render_error=s.bundle_render_error,
            bundle_render_at=s.bundle_render_at,
            bundle_app_version=s.bundle_app_version,
            bundle_renderer_revision=s.bundle_renderer_revision,
            bundle_dirty_at=s.bundle_dirty_at,
            maintenance_reason=s.maintenance_reason,
            created_at=s.created_at,
            modified_at=s.modified_at,
        )


class TestWindowsCredentialsRequest(BaseModel):
    """Pre-save dry-run: test a host + creds without writing them to the DB.

    For editing an existing server, omit ``credentials`` and pass the
    ``server_id`` — the endpoint decrypts the stored credentials and runs
    the same probe. If both are omitted, the request is rejected.
    """

    host: str
    credentials: WindowsCredentialsInput | None = None
    server_id: uuid.UUID | None = None


class TestResult(BaseModel):
    ok: bool
    message: str


class PullZonesResult(BaseModel):
    """Neutral shape for ``WindowsDNSDriver.pull_zones_from_server`` output."""

    zones: list[dict[str, Any]]


# ── Server options schemas ──────────────────────────────────────────────────


class TrustAnchorCreate(BaseModel):
    zone_name: str
    algorithm: int
    key_tag: int
    public_key: str
    is_initial_key: bool = True

    # All four land verbatim inside a ``trust-anchors { ... };`` statement in
    # named.conf (#2266), so each is held to what BIND can parse: a malformed
    # value would not break one anchor, it would make ``named-checkconf``
    # reject the file and stop the whole group converging (#876 / #899).
    @field_validator("zone_name")
    @classmethod
    def validate_anchor_zone(cls, v: str) -> str:
        v = v.strip()
        if v in (".", ""):
            return "."
        return validate_fqdn(v, field="zone_name")

    @field_validator("algorithm")
    @classmethod
    def validate_anchor_algorithm(cls, v: int) -> int:
        if not 1 <= v <= 255:
            raise ValueError("algorithm must be a DNSSEC algorithm number (1-255)")
        return v

    @field_validator("key_tag")
    @classmethod
    def validate_anchor_key_tag(cls, v: int) -> int:
        if not 0 <= v <= 65535:
            raise ValueError("key_tag must be between 0 and 65535")
        return v

    @field_validator("public_key")
    @classmethod
    def validate_anchor_public_key(cls, v: str) -> str:
        compact = "".join(v.split())
        if not compact or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact):
            raise ValueError("public_key must be the base64 DNSKEY public key")
        return compact


class TrustAnchorResponse(BaseModel):
    id: uuid.UUID
    zone_name: str
    algorithm: int
    key_tag: int
    public_key: str
    is_initial_key: bool
    added_at: datetime

    model_config = {"from_attributes": True}


class ServerOptionsUpdate(BaseModel):
    forwarders: list[str] | None = None
    forward_policy: str | None = None
    recursion_enabled: bool | None = None
    allow_recursion: list[str] | None = None
    dnssec_validation: str | None = None
    # #5976 — BIND9 ``trust-anchor-telemetry`` (RFC 8145); off unless opted in.
    trust_anchor_telemetry: bool | None = None
    notify_enabled: str | None = None
    also_notify: list[str] | None = None
    allow_notify: list[str] | None = None
    allow_query: list[str] | None = None
    allow_query_cache: list[str] | None = None
    allow_transfer: list[str] | None = None
    blackhole: list[str] | None = None
    # #3570: BIND address-match list; empty = unset (BIND's own ``none``)
    allow_update_forwarding: list[str] | None = None
    query_log_enabled: bool | None = None
    # Issue #914 — BIND9 only, and only alongside query logging (see the
    # 422 in ``update_options``).
    response_log_enabled: bool | None = None
    # #4730 — 1 keeps every query; N ships one in N and keeps exact counters.
    query_log_sample_rate: int | None = Field(default=None, ge=1, le=100_000)
    query_log_channel: str | None = None
    query_log_file: str | None = None
    query_log_severity: str | None = None
    query_log_print_category: bool | None = None
    query_log_print_severity: bool | None = None
    query_log_print_time: bool | None = None
    # dnstap (#5974), BIND9 only; see ``services.dns.dnstap``.
    dnstap: DnstapSettings | None = None
    # RRL + amplification defenses (issue #146). Ranges per the issue.
    rrl_enabled: bool | None = None
    rrl_responses_per_second: int | None = Field(default=None, ge=1, le=1000)
    rrl_window: int | None = Field(default=None, ge=1, le=3600)
    rrl_slip: int | None = Field(default=None, ge=0, le=10)
    rrl_qps_scale: int | None = Field(default=None, ge=1, le=1000)
    rrl_exempt_clients: list[str] | None = None
    rrl_log_only: bool | None = None
    minimal_responses: bool | None = None
    tcp_clients: int | None = Field(default=None, ge=1, le=10000)
    clients_per_query: int | None = Field(default=None, ge=1, le=1000)
    max_clients_per_query: int | None = Field(default=None, ge=1, le=10000)
    # Resolver limits + serve-stale (#3567)
    recursive_clients: int | None = Field(default=None, ge=1, le=1000000)
    serve_stale_enabled: bool | None = None
    stale_answer_ttl: int | None = Field(default=None, ge=1, le=86400)
    max_stale_ttl: int | None = Field(default=None, ge=1, le=31536000)
    # Transfer efficiency + NOTIFY batching (#3576). The journal floor is
    # named's own minimum useful size; the ceiling is 1 TiB.
    ixfr_from_differences: str | None = None
    max_journal_size: int | None = Field(default=None, ge=4096, le=1099511627776)
    notify_defer: int | None = Field(default=None, ge=1, le=86400)
    stale_refresh_time: int | None = Field(default=None, ge=0, le=86400)
    max_recursion_queries: int | None = Field(default=None, ge=1, le=1000)
    max_query_count: int | None = Field(default=None, ge=1, le=10000)
    # dnsdist front for PowerDNS (#146 Phase 2)
    dnsdist_enabled: bool | None = None
    dnsdist_max_qps_per_client: int | None = Field(default=None, ge=1, le=1000000)
    dnsdist_action: str | None = None
    dnsdist_dynblock_qps: int | None = Field(default=None, ge=1, le=1000000)
    dnsdist_dynblock_seconds: int | None = Field(default=None, ge=1, le=86400)
    # Encrypted transports (issue #50)
    dot_enabled: bool | None = None
    dot_port: int | None = Field(default=None, ge=1, le=65535)
    # #3568 — serve zone transfers over the DoT listener only (XoT).
    allow_transfer_tls_only: bool | None = None
    doh_enabled: bool | None = None
    doh_port: int | None = Field(default=None, ge=1, le=65535)
    # max_length mirrors the column widths (String(128) / String(255)) so an
    # over-long value 422s at the boundary instead of 500-ing on asyncpg's
    # StringDataRightTruncation at commit.
    doh_path: str | None = Field(default=None, max_length=128)
    # DNS-over-QUIC (#741) — Technitium-only, and UDP, so it may share a
    # port number with DoT without colliding.
    doq_enabled: bool | None = None
    doq_port: int | None = Field(default=None, ge=1, le=65535)
    tls_certificate_id: uuid.UUID | None = None
    forward_transport: str | None = None
    forward_tls_hostname: str | None = Field(default=None, max_length=255)
    forward_tls_verify: bool | None = None

    @field_validator("forward_transport")
    @classmethod
    def validate_forward_transport(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_FORWARD_TRANSPORTS:
            raise ValueError(f"forward_transport must be one of {sorted(VALID_FORWARD_TRANSPORTS)}")
        return v

    @field_validator("doh_path")
    @classmethod
    def validate_doh_path(cls, v: str | None) -> str | None:
        # RFC 8484 endpoints are absolute paths. BIND's ``endpoints { … }``
        # takes the path verbatim, so a missing leading slash renders a
        # config named refuses to load. Whitespace would do the same.
        if v is None:
            return None
        path = v.strip()
        if not path.startswith("/"):
            raise ValueError("doh_path must start with '/'")
        if any(c.isspace() for c in path) or '"' in path:
            raise ValueError("doh_path must not contain whitespace or quotes")
        return path

    @field_validator("forward_tls_hostname")
    @classmethod
    def validate_forward_tls_hostname(cls, v: str | None) -> str | None:
        # Empty string is the UI's "cleared the field" shape; normalise it to
        # NULL so the renderer's ``is not None`` checks stay honest.
        if v is None:
            return None
        host = v.strip()
        if not host:
            return None
        if any(c.isspace() for c in host) or '"' in host:
            raise ValueError("forward_tls_hostname must not contain whitespace or quotes")
        return host

    @field_validator("dnsdist_action")
    @classmethod
    def validate_dnsdist_action(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_DNSDIST_ACTIONS:
            raise ValueError(f"dnsdist_action must be one of {sorted(VALID_DNSDIST_ACTIONS)}")
        return v

    @field_validator("forward_policy")
    @classmethod
    def validate_forward_policy(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_FORWARD_POLICIES:
            raise ValueError(f"forward_policy must be one of {sorted(VALID_FORWARD_POLICIES)}")
        return v

    @field_validator("dnssec_validation")
    @classmethod
    def validate_dnssec(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_DNSSEC:
            raise ValueError(f"dnssec_validation must be one of {sorted(VALID_DNSSEC)}")
        return v

    @field_validator("notify_enabled")
    @classmethod
    def validate_notify(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_NOTIFY:
            raise ValueError(f"notify_enabled must be one of {sorted(VALID_NOTIFY)}")
        return v

    @field_validator("ixfr_from_differences")
    @classmethod
    def validate_ixfr_from_differences(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_IXFR_FROM_DIFFERENCES:
            raise ValueError(
                f"ixfr_from_differences must be one of {sorted(VALID_IXFR_FROM_DIFFERENCES)}"
            )
        return v

    @field_validator("rrl_exempt_clients")
    @classmethod
    def normalize_rrl_exempt_clients(cls, v: list[str] | None) -> list[str] | None:
        # Strip + drop blank entries + dedup (preserve order). A blank token
        # would render an invalid ``exempt-clients { ; };`` stanza; normalizing
        # at the boundary keeps both renderers (agent + Jinja preview) fed clean
        # data. Entries may be CIDRs/IPs OR BIND ACL names (any/localhost/…), so
        # we don't hard-validate as CIDR.
        if v is None:
            return None
        out: list[str] = []
        for item in v:
            tok = item.strip()
            if tok and tok not in out:
                out.append(tok)
        return out


class ServerOptionsResponse(BaseModel):
    # Null when the group has no options row yet: the answer is the defaults,
    # and the row is created by the first PUT (#3302).
    id: uuid.UUID | None
    group_id: uuid.UUID
    forwarders: list[str]
    forward_policy: str
    recursion_enabled: bool
    allow_recursion: list[str]
    dnssec_validation: str
    trust_anchor_telemetry: bool = False
    notify_enabled: str
    also_notify: list[str]
    allow_notify: list[str]
    allow_query: list[str]
    allow_query_cache: list[str]
    allow_transfer: list[str]
    blackhole: list[str]
    allow_update_forwarding: list[str]
    dnstap: DnstapSettings | None = None
    query_log_enabled: bool
    response_log_enabled: bool
    query_log_sample_rate: int = 1
    query_log_channel: str
    query_log_file: str
    query_log_severity: str
    query_log_print_category: bool
    query_log_print_severity: bool
    query_log_print_time: bool
    rrl_enabled: bool
    rrl_responses_per_second: int
    rrl_window: int
    rrl_slip: int
    rrl_qps_scale: int | None
    rrl_exempt_clients: list[str]
    rrl_log_only: bool
    minimal_responses: bool
    tcp_clients: int | None
    clients_per_query: int | None
    max_clients_per_query: int | None
    recursive_clients: int | None
    serve_stale_enabled: bool
    stale_answer_ttl: int | None
    max_stale_ttl: int | None
    ixfr_from_differences: str | None
    max_journal_size: int | None
    notify_defer: int | None
    stale_refresh_time: int | None
    max_recursion_queries: int | None
    max_query_count: int | None
    dnsdist_enabled: bool
    dnsdist_max_qps_per_client: int | None
    dnsdist_action: str
    dnsdist_dynblock_qps: int | None
    dnsdist_dynblock_seconds: int
    dot_enabled: bool
    dot_port: int
    allow_transfer_tls_only: bool = False
    doh_enabled: bool
    doh_port: int
    doh_path: str
    doq_enabled: bool
    doq_port: int
    tls_certificate_id: uuid.UUID | None
    forward_transport: str
    forward_tls_hostname: str | None
    forward_tls_verify: bool
    trust_anchors: list[TrustAnchorResponse]
    # Null, like ``id``, while the group has no options row (#3302).
    modified_at: datetime | None
    # Stored values a Technitium server in this group will not apply (#1763).
    # Empty for a group with no agent-managed Technitium server.
    technitium_warnings: list[str] = Field(default_factory=list)
    # Stored group forwarders that cannot work with the group's transport,
    # saved before the #2128 refusal. Advisory: the save is not refused.
    forwarder_warnings: list[str] = Field(default_factory=list)
    # DNSSEC config stored before the API refused it, and what is rendered
    # instead: ``yes`` with no trust anchor on a BIND9 group renders as
    # ``auto`` (#3560), a static root anchor as initial-key (#3609).
    dnssec_warnings: list[str] = Field(default_factory=list)
    # #4562: the group's slice of the per-driver table (``option_support``).
    # One entry per option some driver in the group applies in part or not at
    # all: ``state`` (``partial`` / ``not_applied``), the ``drivers`` it is
    # about, a ``note`` and ``locked`` (disable the control: not applied, and
    # the stored value already does nothing). An applied option is absent.
    option_support: dict[str, OptionSupportEntry] = Field(default_factory=dict)
    # Set when a driver in the group applies no option at all (Windows DNS,
    # the hosted providers, agentless Technitium): the page shows this line in
    # place of the form.
    options_unmanaged_note: str | None = None
    # Stored non-default values a driver in the group does not apply, saved
    # before the gate or before the server joined. Technitium's are in
    # ``technitium_warnings``.
    unapplied_warnings: list[str] = Field(default_factory=list)

    model_config = {"from_attributes": True}


# ── ACL schemas ─────────────────────────────────────────────────────────────


class AclEntryCreate(BaseModel):
    value: str
    negate: bool = False
    order: int = 0


class AclEntryResponse(BaseModel):
    id: uuid.UUID
    value: str
    negate: bool
    order: int

    model_config = {"from_attributes": True}


class AclCreate(BaseModel):
    name: str
    description: str = ""
    entries: list[AclEntryCreate] = []


class AclUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    entries: list[AclEntryCreate] | None = None
    # #7378 — accept that clients no view matches are refused; without it a
    # change that takes clients out of every view is a 409.
    acknowledge_refused_clients: bool = False


class AclResponse(BaseModel):
    id: uuid.UUID
    group_id: uuid.UUID | None
    name: str
    description: str
    entries: list[AclEntryResponse]
    created_at: datetime
    modified_at: datetime

    model_config = {"from_attributes": True}


# ── View schemas ────────────────────────────────────────────────────────────


class ViewCreate(BaseModel):
    name: str
    description: str = ""
    match_clients: list[str] = ["any"]
    match_destinations: list[str] = []
    recursion: bool = True
    order: int = 0
    # View-level query control overrides (fall back to server-group options if null)
    allow_query: list[str] | None = None
    allow_query_cache: list[str] | None = None
    # The view's own default forwarders (#3523), BIND9 only. Unset inherits the
    # group's ``forwarders`` / ``forward_policy``; the transport is the view's own.
    forwarders: list[str] | None = None
    forward_policy: str | None = None
    forward_transport: str = "do53"
    forward_tls_hostname: str | None = Field(default=None, max_length=255)
    # Rebinding protection (#4728), BIND9 only: refuse recursive answers that
    # map a name to a private address. ``ranges`` None = the built-in preset.
    deny_answer_private: bool = False
    deny_answer_ranges: list[str] | None = None
    deny_answer_except_from: list[str] | None = None
    # #7378 — accept that clients no view matches are refused; without it a
    # change that takes clients out of every view is a 409.
    acknowledge_refused_clients: bool = False

    @field_validator("forward_policy")
    @classmethod
    def validate_forward_policy(cls, v: str | None) -> str | None:
        return _validate_view_forward_policy(v)

    @field_validator("forward_tls_hostname")
    @classmethod
    def validate_forward_tls_hostname(cls, v: str | None) -> str | None:
        return _validate_zone_forward_tls_hostname(v)


class ViewUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    match_clients: list[str] | None = None
    match_destinations: list[str] | None = None
    recursion: bool | None = None
    order: int | None = None
    allow_query: list[str] | None = None
    allow_query_cache: list[str] | None = None
    forwarders: list[str] | None = None
    forward_policy: str | None = None
    forward_transport: str | None = None
    forward_tls_hostname: str | None = Field(default=None, max_length=255)
    deny_answer_private: bool | None = None
    deny_answer_ranges: list[str] | None = None
    deny_answer_except_from: list[str] | None = None
    # #7378 — accept that clients no view matches are refused; without it a
    # change that takes clients out of every view is a 409.
    acknowledge_refused_clients: bool = False

    @field_validator("forward_policy")
    @classmethod
    def validate_forward_policy(cls, v: str | None) -> str | None:
        return _validate_view_forward_policy(v)

    @field_validator("forward_tls_hostname")
    @classmethod
    def validate_forward_tls_hostname(cls, v: str | None) -> str | None:
        return _validate_zone_forward_tls_hostname(v)


class ViewResponse(BaseModel):
    id: uuid.UUID
    group_id: uuid.UUID
    name: str
    description: str
    match_clients: list[str]
    match_destinations: list[str]
    recursion: bool
    order: int
    allow_query: list[str] | None = None
    allow_query_cache: list[str] | None = None
    forwarders: list[str] | None = None
    forward_policy: str | None = None
    forward_transport: str = "do53"
    forward_tls_hostname: str | None = None
    deny_answer_private: bool = False
    deny_answer_ranges: list[str] | None = None
    deny_answer_except_from: list[str] | None = None
    # #3551 — set on ``GET /groups/{id}/views`` when the group's estimated
    # named memory is at 80 % or more of its agents' limit: each view that
    # applies a blocklist loads its own copy of it.
    memory_warning: str | None = None
    created_at: datetime
    modified_at: datetime

    model_config = {"from_attributes": True}


# ── Zone schemas ────────────────────────────────────────────────────────────


VALID_ZONE_COLORS = {
    "slate",
    "red",
    "amber",
    "emerald",
    "cyan",
    "blue",
    "violet",
    "pink",
}


def resolved_zone_kind(name: str, kind: str | None, zone_type: str) -> str:
    """The kind to store for a ``zone_type`` zone named ``name`` that a request
    asked to be ``kind`` (#1310).

    A primary zone named under in-addr.arpa / ip6.arpa is a reverse-lookup
    zone: the API's own classifier scopes the name ``reverse`` and the zone's
    Add Record pre-fills PTR. IPAM publishes PTR records only into kind
    "reverse" zones (``_resolve_reverse_zone``), and the reverse-zone
    auto-create finds a zone of the computed name and creates nothing beside it
    (``ensure_reverse_zones_for_subnet``). Stored as anything else, such a zone
    silently gets no PTR, for a gateway or a host, while the DNS-sync summary
    reads in sync. So for a primary zone ``None`` (the request did not say)
    takes the kind from the name, and a kind the name contradicts raises
    ``ValueError``.

    Secondary, stub and forward zones keep the kind they are given
    (``forward`` when omitted, as before). Those zones are not SpatiumDDI's to
    write into, and IPAM writes no PTR into them whatever their kind (#1419):
    the zone that owns a reverse name is the most specific one covering it, of
    any type, and IPAM writes there only when it is a primary. Only one
    direction is enforced: kind "reverse" on a name outside those trees is
    left to the operator, since IPAM never matches such a zone.
    """
    if zone_type != "primary":
        return kind if kind is not None else "forward"
    derived = zone_kind_for_name(name)
    if kind is None:
        return derived
    if derived == "reverse" and kind != "reverse":
        raise ValueError(
            f"{name.rstrip('.')} is a reverse-lookup zone name (under in-addr.arpa "
            "or ip6.arpa), so a primary zone by that name must be kind 'reverse', "
            f"not {kind!r}: IPAM publishes PTR records only into reverse zones"
        )
    return kind


def _validate_masters_format(v: list[str] | None) -> list[str]:
    """Validate each ``masters`` entry is a bare IP or ``ip@port`` — the only
    shapes the BIND9 ``masters { ... };`` renderer accepts; a zone index
    (``%eth0``) only on a link-local address. Rejects anything
    carrying named-config metacharacters (``;`` ``{`` ``}`` whitespace, etc.)
    so a crafted value can't be injected into the rendered server config
    (issue #336 — config-injection hardening)."""
    cleaned: list[str] = []
    for raw in v or []:
        entry = str(raw).strip()
        if not entry:
            continue
        host, sep, port = entry.partition("@")
        try:
            parse_address(host, zone_ok=True)
        except ValueError as exc:
            reason = f": {exc}" if "%" in host else ""
            raise ValueError(
                f"master {entry!r} must be a bare IPv4/IPv6 address (optionally 'ip@port'){reason}"
            ) from exc
        if sep and (not (port.isascii() and port.isdigit()) or not (1 <= int(port) <= 65535)):
            raise ValueError(f"master {entry!r}: port must be an integer in 1..65535")
        cleaned.append(entry)
    return cleaned


class ZoneMasterOptions(BaseModel):
    """One primary's transfer options on a secondary / stub zone (#3568).

    ``tsig_key`` is the name of a TSIG key of the zone's server group the
    transfer from this primary is signed with (a Windows DC, an Infoblox grid
    or an EfficientIP primary refuses an unsigned request). ``tls_hostname``
    switches the transfer to XFR-over-TLS (RFC 9103) and is the certificate
    name the primary must present. Both are optional.
    """

    model_config = {"extra": "forbid"}

    tsig_key: str | None = Field(default=None, max_length=255)
    tls_hostname: str | None = Field(default=None, max_length=255)

    @field_validator("tsig_key")
    @classmethod
    def validate_tsig_key(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        name = v.strip()
        if not _TSIG_NAME_RE.match(name.lower()):
            raise ValueError("tsig_key must be a DNS-style TSIG key name (letters, digits, . -)")
        return name

    @field_validator("tls_hostname")
    @classmethod
    def validate_tls_hostname(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        return validate_hostname(v, field="tls_hostname")


def _clean_master_options(v: dict[str, ZoneMasterOptions] | None) -> dict[str, ZoneMasterOptions]:
    """Drop empty entries and normalise the keys the way ``masters`` is held."""
    out: dict[str, ZoneMasterOptions] = {}
    for raw, opts in (v or {}).items():
        key = str(raw).strip()
        if opts.tsig_key or opts.tls_hostname:
            out[key] = opts
    return out


def _master_options_dump(v: dict[str, ZoneMasterOptions] | None) -> dict[str, dict[str, str]]:
    return {
        k: {f: val for f, val in o.model_dump().items() if val}
        for k, o in _clean_master_options(v).items()
    }


async def _check_zone_master_options(
    db: DB,
    group_id: uuid.UUID,
    zone_type: str,
    masters: list[str],
    options: dict[str, Any],
) -> None:
    """422 per-primary options the zone cannot honour (#3568).

    Every key must be one of the zone's masters (an option for a primary the
    zone does not transfer from would be dead data), the zone must be a
    secondary / stub, the group must be BIND9 only (PowerDNS signs transfers
    through zone metadata and has no XFR-over-TLS; the Technitium mapping is
    unverified), and a named TSIG key must be an operator key of this group:
    the generated key is the control plane's own write identity and is never
    offered to a remote primary.
    """
    if not options:
        return
    if zone_type not in {"secondary", "stub"}:
        raise HTTPException(
            422,
            "master_options apply to secondary and stub zones only (zone_type is "
            f"{zone_type!r})",
        )
    held = set(masters)
    stray = sorted(k for k in options if k not in held)
    if stray:
        raise HTTPException(
            422, f"master_options names {stray[0]!r}, which is not one of the zone's masters"
        )
    drivers = await _group_driver_names(db, group_id)
    if any(d != "bind9" for d in drivers):
        raise HTTPException(
            422,
            "a per-primary TSIG key or TLS hostname is rendered by BIND9 only; this group has "
            f"{', '.join(sorted(set(drivers) - {'bind9'}))} servers",
        )
    wanted = {o["tsig_key"] for o in options.values() if o.get("tsig_key")}
    if wanted:
        have = {
            normalize_tsig_name(n)
            for n in (
                await db.execute(select(DNSTSIGKey.name).where(DNSTSIGKey.group_id == group_id))
            )
            .scalars()
            .all()
        }
        for name in sorted(wanted):
            if normalize_tsig_name(name) not in have:
                raise HTTPException(
                    422,
                    f"TSIG key {name!r} is not a key of this server group; add it under "
                    "the group's TSIG keys first",
                )


# The SOA timers the agent writes into a zone file (#1171), with the zone's
# default TTL ($TTL): a change to any of them is a change to what the zone
# serves, so it moves the serial (update_zone).
_ZONE_FILE_TIMER_FIELDS = ("ttl", "refresh", "retry", "expire", "minimum")
# RFC 2181 section 8 bounds a TTL at 2^31 - 1; it is also the column's (int4).
# BIND refuses a zone whose SOA carries a negative timer, or a negative $TTL or
# record TTL (#2073), so one never reaches it.
_SOA_TIMER_MAX = DNS_TTL_MAX


def _validate_zone_forward_transport(v: str | None) -> str | None:
    if v is not None and v not in VALID_FORWARD_TRANSPORTS:
        raise ValueError(f"forward_transport must be one of {sorted(VALID_FORWARD_TRANSPORTS)}")
    return v


def _validate_view_forward_policy(v: str | None) -> str | None:
    """A view's ``forward`` policy (#3523): first | only, or None to inherit the group's."""
    if v is not None and v not in VALID_FORWARD_POLICIES:
        raise ValueError(f"forward_policy must be one of {sorted(VALID_FORWARD_POLICIES)}")
    return v


def _validate_zone_forward_tls_hostname(v: str | None) -> str | None:
    """A forward zone's upstream certificate name (#2121), or None.

    It is interpolated into ``remote-hostname "…";`` by the BIND renderers,
    so it must be a host name and nothing else. Empty is the UI's "cleared
    the field" shape and reads as None.
    """
    if v is None or not v.strip():
        return None
    return validate_hostname(v, field="forward_tls_hostname")


class ZoneCreate(BaseModel):
    name: str
    view_id: uuid.UUID | None = None
    # Stays "primary" when omitted (#3087): Settings' Default Zone Type is a
    # pre-selection for the Add Zone form only.  A forward / secondary / stub
    # zone needs fields (forwarders, masters) a bare create never carries, so
    # defaulting the API's type to it would turn an omitted type into a 422.
    zone_type: str = "primary"
    # #1310 — omitted ⇒ ``resolved_zone_kind``: a primary zone's is taken
    # from its name.
    kind: str | None = None
    # #3087 — omitted ⇒ Settings → DNS "Default Zone TTL" (resolved in the
    # create handler; an explicit value, including 0, always wins).
    ttl: int | None = Field(None, ge=0, le=_SOA_TIMER_MAX)
    refresh: int = Field(ZONE_DEFAULT_REFRESH, ge=0, le=_SOA_TIMER_MAX)
    retry: int = Field(ZONE_DEFAULT_RETRY, ge=0, le=_SOA_TIMER_MAX)
    expire: int = Field(ZONE_DEFAULT_EXPIRE, ge=0, le=_SOA_TIMER_MAX)
    minimum: int = Field(ZONE_DEFAULT_MINIMUM, ge=0, le=_SOA_TIMER_MAX)
    primary_ns: str = ""
    admin_email: str = ""
    dnssec_enabled: bool = False
    # #5974 — BIND9 per-zone counters, graphed in the server's Stats tab.
    statistics_enabled: bool = False
    # TLS cert monitoring (#118) — opt every A/AAAA record in this zone
    # into auto-discovered cert probing.
    auto_tls_probe: bool = False
    color: str | None = None
    linked_subnet_id: uuid.UUID | None = None
    domain_id: uuid.UUID | None = None
    allow_query: list[str] | None = None
    allow_transfer: list[str] | None = None
    also_notify: list[str] | None = None
    notify_enabled: str | None = None
    # BIND ``check-names`` (fail | warn | ignore) and ``max-records-per-type``
    # for this zone (#3582). NULL = BIND's defaults (fail / 100).
    check_names: str | None = None
    max_records_per_type: int | None = Field(default=None, ge=0, le=MAX_RECORDS_PER_TYPE_CEILING)
    # #3570: BIND address-match list; a secondary zone's own update-forwarding
    # grant (null inherits the group's).
    allow_update_forwarding: list[str] | None = None
    # Forward-zone fields. Required when ``zone_type == "forward"``;
    # ignored otherwise.
    forwarders: list[str] = []
    forward_only: bool = True
    # The forward zone's OWN upstream transport (#2121), default plain DNS.
    # The group's ``forward_transport`` applies to its resolver forwarders
    # only. ``forward_tls_hostname`` is required for an encrypted transport.
    forward_transport: str = "do53"
    forward_tls_hostname: str | None = Field(default=None, max_length=255)
    # Secondary / stub primaries (issue #336). Required + non-empty when
    # ``zone_type`` in {secondary, stub}; ignored otherwise. Each entry is
    # an ``ip`` or ``ip@port`` string — the IP that this zone AXFRs from.
    masters: list[str] = []
    # Per-primary TSIG key / TLS hostname (#3568), keyed by a ``masters``
    # entry. Secondary / stub zones on a BIND9 group only.
    master_options: dict[str, ZoneMasterOptions] = Field(default_factory=dict)
    # Logical ownership (issue #91). Optional FK to the Customer that
    # owns this zone (managed-DNS engagements typically have one
    # customer per zone).
    customer_id: uuid.UUID | None = None
    tags: dict[str, Any] = Field(default_factory=dict)

    @field_validator("zone_type")
    @classmethod
    def validate_zone_type(cls, v: str) -> str:
        if v not in VALID_ZONE_TYPES:
            raise ValueError(f"zone_type must be one of {sorted(VALID_ZONE_TYPES)}")
        return v

    @field_validator("masters")
    @classmethod
    def validate_masters(cls, v: list[str]) -> list[str]:
        return _validate_masters_format(v)

    @field_validator("forward_transport")
    @classmethod
    def validate_forward_transport(cls, v: str) -> str:
        return _validate_zone_forward_transport(v) or "do53"

    @field_validator("forward_tls_hostname")
    @classmethod
    def validate_forward_tls_hostname(cls, v: str | None) -> str | None:
        return _validate_zone_forward_tls_hostname(v)

    @model_validator(mode="after")
    def require_masters_for_secondary(self) -> ZoneCreate:
        # A secondary / stub zone with no masters renders un-loadable BIND9
        # config (``type slave;`` / ``type stub;`` with no ``masters`` clause
        # is hard-rejected by named-checkconf). Reject at create time so
        # operators never persist a silently-broken zone (issue #336).
        if self.zone_type in {"secondary", "stub"}:
            cleaned = [m.strip() for m in self.masters if m and m.strip()]
            if not cleaned:
                raise ValueError(
                    f"a {self.zone_type} zone requires at least one master "
                    "(primary server IP) to transfer from"
                )
            self.masters = cleaned
        return self

    @model_validator(mode="after")
    def kind_follows_name(self) -> ZoneCreate:
        self.kind = resolved_zone_kind(self.name, self.kind, self.zone_type)
        return self

    @field_validator("color")
    @classmethod
    def validate_color(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        if v not in VALID_ZONE_COLORS:
            raise ValueError(f"color must be one of {sorted(VALID_ZONE_COLORS)}")
        return v

    @field_validator("check_names")
    @classmethod
    def validate_check_names(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_CHECK_NAMES:
            raise ValueError(f"check_names must be one of {sorted(VALID_CHECK_NAMES)}")
        return v

    @field_validator("name")
    @classmethod
    def validate_zone_name(cls, v: str) -> str:
        # Validate as an FQDN (issue #597) — rejects spaces / control chars /
        # zone-file-dangerous punctuation, IDNA-normalizes, and lower-cases —
        # then re-append the trailing root dot the storage convention uses.
        # ``allow_underscore`` keeps ``_msdcs`` / ``_sip._tcp`` zones legal.
        return validate_fqdn(v, field="zone name") + "."

    @field_validator("primary_ns", "admin_email")
    @classmethod
    def validate_soa_fields(cls, v: str, info: ValidationInfo) -> str:
        return _validate_soa_field(v, field=info.field_name)


class ZoneUpdate(BaseModel):
    name: str | None = None
    view_id: uuid.UUID | None = None
    zone_type: str | None = None
    kind: str | None = None
    ttl: int | None = Field(None, ge=0, le=_SOA_TIMER_MAX)
    refresh: int | None = Field(None, ge=0, le=_SOA_TIMER_MAX)
    retry: int | None = Field(None, ge=0, le=_SOA_TIMER_MAX)
    expire: int | None = Field(None, ge=0, le=_SOA_TIMER_MAX)
    minimum: int | None = Field(None, ge=0, le=_SOA_TIMER_MAX)
    primary_ns: str | None = None
    admin_email: str | None = None
    dnssec_enabled: bool | None = None
    statistics_enabled: bool | None = None  # per-zone counters (#5974)
    auto_tls_probe: bool | None = None  # TLS cert monitoring (#118)
    # DNSSEC signing policy (issue #49). null ⇒ BIND built-in "default".
    dnssec_policy_id: uuid.UUID | None = None
    color: str | None = None
    linked_subnet_id: uuid.UUID | None = None
    domain_id: uuid.UUID | None = None
    allow_query: list[str] | None = None
    allow_transfer: list[str] | None = None
    also_notify: list[str] | None = None
    notify_enabled: str | None = None
    # BIND ``check-names`` (fail | warn | ignore) and ``max-records-per-type``
    # for this zone (#3582). NULL = BIND's defaults (fail / 100).
    check_names: str | None = None
    max_records_per_type: int | None = Field(default=None, ge=0, le=MAX_RECORDS_PER_TYPE_CEILING)
    # #3570: BIND address-match list; a secondary zone's own update-forwarding
    # grant (null inherits the group's).
    allow_update_forwarding: list[str] | None = None
    # Dynamic-update (RFC 2136) ACL toggle (issue #641). The ACL rows
    # themselves are managed through the dedicated
    # ``/zones/{id}/update-acl`` endpoint; this flag gates whether they
    # render into ``allow-update``. Flipping it re-renders the zone.
    dynamic_update_enabled: bool | None = None
    forwarders: list[str] | None = None
    forward_only: bool | None = None
    # #2121 — the forward zone's own upstream transport (see ZoneCreate).
    forward_transport: str | None = None
    forward_tls_hostname: str | None = Field(default=None, max_length=255)
    # Secondary / stub primaries (issue #336). Validated against the
    # effective zone_type in the handler (the new value may come from this
    # same payload or stay as-is on the existing row).
    masters: list[str] | None = None
    # #3568 — per-primary TSIG key / TLS hostname; see ZoneCreate.
    master_options: dict[str, ZoneMasterOptions] | None = None
    customer_id: uuid.UUID | None = None
    tags: dict[str, Any] | None = None

    @field_validator("name")
    @classmethod
    def validate_zone_name(cls, v: str | None) -> str | None:
        # Optional on update; validate + re-append the trailing dot when set
        # (issue #597), mirroring ZoneCreate.
        if v is None:
            return v
        return validate_fqdn(v, field="zone name") + "."

    @field_validator("primary_ns", "admin_email")
    @classmethod
    def validate_soa_fields(cls, v: str | None) -> str | None:
        # Optional on update; same injection guard as ZoneCreate (issue #597).
        # The #2075 host-name rule for primary_ns is applied in update_zone,
        # to a CHANGED value only: a zone stored before it must stay
        # editable by a request that re-sends what it holds.
        if v is None:
            return v
        return _validate_soa_field(v)

    @field_validator("zone_type")
    @classmethod
    def validate_zone_type(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_ZONE_TYPES:
            raise ValueError(f"zone_type must be one of {sorted(VALID_ZONE_TYPES)}")
        return v

    @field_validator("masters")
    @classmethod
    def validate_masters(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else _validate_masters_format(v)

    @field_validator("forward_transport")
    @classmethod
    def validate_forward_transport(cls, v: str | None) -> str | None:
        return _validate_zone_forward_transport(v)

    @field_validator("forward_tls_hostname")
    @classmethod
    def validate_forward_tls_hostname(cls, v: str | None) -> str | None:
        return _validate_zone_forward_tls_hostname(v)

    @field_validator("color")
    @classmethod
    def validate_color(cls, v: str | None) -> str | None:
        # "" clears the color; any other value must be in the curated set.
        if v is None or v == "":
            return None
        if v not in VALID_ZONE_COLORS:
            raise ValueError(f"color must be one of {sorted(VALID_ZONE_COLORS)}")
        return v

    @field_validator("notify_enabled")
    @classmethod
    def validate_notify(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_NOTIFY:
            raise ValueError(f"notify_enabled must be one of {sorted(VALID_NOTIFY)}")
        return v

    @field_validator("check_names")
    @classmethod
    def validate_check_names(cls, v: str | None) -> str | None:
        if v is not None and v not in VALID_CHECK_NAMES:
            raise ValueError(f"check_names must be one of {sorted(VALID_CHECK_NAMES)}")
        return v


class ZoneNameScopeDetail(BaseModel):
    """Why a zone's name landed in the scope it did (#986).

    ``matched_suffix`` is the special-use entry or TLD the decision rests
    on, so the UI can explain itself rather than just asserting. ``rfc``
    names the document that reserved the suffix — or the ICANN action,
    for ``.internal`` / ``.corp`` / ``.home`` / ``.mail``, which are
    withheld by policy rather than by RFC.
    """

    scope: str
    reason: str
    matched_suffix: str | None = None
    rfc: str | None = None
    # ``.local`` only — an authoritative zone by that name collides with
    # mDNS / Bonjour on the same LAN. Drives the amber pill variant.
    mdns_conflict: bool = False


class ZoneResponse(BaseModel):
    id: uuid.UUID
    group_id: uuid.UUID
    view_id: uuid.UUID | None
    name: str
    zone_type: str
    kind: str
    ttl: int
    refresh: int
    retry: int
    expire: int
    minimum: int
    primary_ns: str
    admin_email: str
    is_auto_generated: bool
    linked_subnet_id: uuid.UUID | None
    domain_id: uuid.UUID | None = None
    dnssec_enabled: bool
    # #1762 — True when the zone is signed on a group with >1 agent DNS server
    # (each signs with its own keys; disabled ones too — they still serve the
    # bundle). Derived in ``_zones_out``; never stored.
    dnssec_multi_signer: bool = False
    statistics_enabled: bool = False
    auto_tls_probe: bool = False
    dnssec_policy_id: uuid.UUID | None = None
    dynamic_update_enabled: bool = False
    color: str | None
    last_serial: int
    last_pushed_at: datetime | None
    allow_query: list[str] | None
    allow_transfer: list[str] | None
    also_notify: list[str] | None
    notify_enabled: str | None
    check_names: str | None = None
    max_records_per_type: int | None = None
    allow_update_forwarding: list[str] | None
    forwarders: list[str]
    forward_only: bool
    # #2121 — the forward zone's own upstream transport; not the group's.
    forward_transport: str = "do53"
    forward_tls_hostname: str | None = None
    masters: list[str]
    # #3568 — per-primary TSIG key name / TLS hostname, keyed by master.
    master_options: dict[str, ZoneMasterOptions] = Field(default_factory=dict)
    # Non-null when the zone was synthesised by the Tailscale Phase 2
    # reconciler. The UI uses this to render a read-only badge and
    # disable edit/delete controls; the API enforces it on the
    # write paths regardless of UI state.
    tailscale_tenant_id: uuid.UUID | None = None
    # The same for a NetBird zone (#6558: the UI offers no scheduled change).
    netbird_instance_id: uuid.UUID | None = None
    customer_id: uuid.UUID | None = None
    tags: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    modified_at: datetime
    # #986 — derived at serialisation from the zone name, never stored.
    # See ``_zone_out`` below; nothing writes these to the DB. Unrelated to
    # ``UpdateAclEntryIn.name_scope`` further down this file, which is the
    # RFC 2136 grant scope (self / subdomain / zonesub / …) — same word,
    # different concept.
    #
    # A default is needed at all because ``model_validate`` runs against the
    # ORM row, which has no such attribute. It is None and NOT "public": a
    # path that ever bypassed ``_zone_out`` should render no pill, not a
    # confident "this name is fine". Same rule as #882's config_apply_status,
    # where NULL means UNKNOWN and never ``ok``.
    name_scope: str | None = None
    name_scope_detail: ZoneNameScopeDetail | None = None
    # #1537 — on a create, the agentless servers that ALREADY held a zone of
    # this name, which SpatiumDDI adopted rather than created. Set only by
    # the create handlers; empty everywhere else. A later delete removes the
    # zone from those servers too, so the operator should know it was found.
    adopted_existing_on: list[str] = Field(default_factory=list)
    # True when the zone is flagged signed on a group with an agentless Technitium
    # server (agentless API): SpatiumDDI will not keep it signed. Derived at
    # serialisation.
    dnssec_unmanaged_warning: bool = False
    # #6157 — set when the zone is not on its group's agentless server yet:
    # one sentence saying so, with the server's refusal when a create failed.
    # Derived at serialisation from ``agentless_create_due_at`` / ``_error``.
    provider_create_warning: str | None = None

    model_config = {"from_attributes": True}


async def _zone_out(db: DB, zone: DNSZone) -> ZoneResponse:
    """Serialise one zone, stamping its #986 name scope."""
    return (await _zones_out(db, [zone]))[0]


async def _zones_out(db: DB, zones: Sequence[DNSZone]) -> list[ZoneResponse]:
    """Serialise zones, stamping each one's #986 name scope.

    The effective TLD registry is resolved **once** per call rather than
    per zone: it is a ~1,400-entry set behind a short TTL cache, and a
    group with a few thousand zones would otherwise re-resolve it a few
    thousand times for an identical answer.
    """
    if not zones:
        return []
    registry = await effective_registry(db)
    multi = await dnssec_signers.multi_signer_group_ids(
        db, {z.group_id for z in zones if z.dnssec_enabled}
    )
    unmanaged = await dnssec_signers.unmanaged_signing_group_ids(
        db, {z.group_id for z in zones if z.dnssec_enabled}
    )
    out: list[ZoneResponse] = []
    for z in zones:
        scope = classify_zone_name(z.name, tlds=registry.tlds)
        row = ZoneResponse.model_validate(z)
        row.name_scope = scope.scope
        row.dnssec_multi_signer = bool(z.dnssec_enabled) and z.group_id in multi
        row.dnssec_unmanaged_warning = bool(z.dnssec_enabled) and z.group_id in unmanaged
        # Whoever is served the zone reads zones, so gets the server's answer.
        row.provider_create_warning = zone_not_on_server_message(z, with_answer=True)
        row.name_scope_detail = ZoneNameScopeDetail(
            scope=scope.scope,
            reason=scope.reason,
            matched_suffix=scope.matched_suffix,
            rfc=scope.rfc,
            mdns_conflict=scope.mdns_conflict,
        )
        out.append(row)
    return out


# ── Record schemas ──────────────────────────────────────────────────────────


class RecordCreate(BaseModel):
    name: str
    record_type: str
    value: str
    # #2073 — null inherits the zone's $TTL.
    ttl: int | None = Field(None, ge=0, le=_SOA_TIMER_MAX)
    priority: int | None = None
    weight: int | None = None
    port: int | None = None
    view_id: uuid.UUID | None = None
    tags: dict[str, Any] = Field(default_factory=dict)
    # #5022 — explicit built-in icon (``mdi:<name>``). Null / omitted = automatic
    # (follows the linked IPAM address).
    icon: str | None = None

    @field_validator("icon", mode="before")
    @classmethod
    def validate_icon(cls, v: Any) -> Any:
        return validate_icon(v)

    @field_validator("record_type")
    @classmethod
    def validate_record_type(cls, v: str) -> str:
        v = v.upper()
        if v not in VALID_RECORD_TYPES:
            raise ValueError(f"record_type must be one of {sorted(VALID_RECORD_TYPES)}")
        return v

    @field_validator("name")
    @classmethod
    def validate_owner(cls, v: str) -> str:
        # RFC 2181 owner label rule (issue #597) — permits ``_`` owners
        # (``_acme-challenge``, ``_443._tcp``) and a leftmost ``*`` wildcard,
        # normalizes ``""``/``@`` to the apex sentinel ``@`` the handlers use
        # (``fqdn = name.zone if name != "@" else zone``).
        # An RFC 2317 delegation owner (``64/26``) passes by shape here and is
        # held to NS / DS in a classless child's parent by the handlers' check-names (#4166).
        return validate_record_owner(v, field="record name", allow_classless=True)

    @model_validator(mode="after")
    def _stored_form(self) -> RecordCreate:
        # #6749 — every way of typing a new record builds one of these.
        self.value, self.priority, self.weight, self.port = canonical_record_fields(
            self.record_type, self.value, self.priority, self.weight, self.port
        )
        return self


class RecordUpdate(BaseModel):
    name: str | None = None
    value: str | None = None
    # #2073 — null inherits the zone's $TTL.
    ttl: int | None = Field(None, ge=0, le=_SOA_TIMER_MAX)
    priority: int | None = None
    weight: int | None = None
    port: int | None = None
    view_id: uuid.UUID | None = None
    tags: dict[str, Any] | None = None
    # #5022 — explicit icon; null (or "") clears it back to automatic.
    icon: str | None = None

    @field_validator("icon", mode="before")
    @classmethod
    def validate_icon(cls, v: Any) -> Any:
        return validate_icon(v)

    # #1211 — a generated client cannot send an explicit null, so a nullable
    # field is cleared by naming it here. ``ttl`` goes back to the zone default.
    clear: list[Literal["ttl", "priority", "weight", "port"]] = Field(
        default_factory=list, exclude=True
    )

    @model_validator(mode="after")
    def _apply_clear(self) -> RecordUpdate:
        apply_clear_list(self, self.clear)
        return self

    @field_validator("name")
    @classmethod
    def validate_owner(cls, v: str | None) -> str | None:
        # Optional on update; same RFC 2181 owner rule as RecordCreate.
        if v is None:
            return v
        return validate_record_owner(v, field="record name", allow_classless=True)


class RecordResponse(BaseModel):
    id: uuid.UUID
    zone_id: uuid.UUID
    view_id: uuid.UUID | None
    name: str
    fqdn: str
    record_type: str
    value: str
    ttl: int | None
    priority: int | None
    weight: int | None
    port: int | None
    auto_generated: bool
    # Non-null when the record was synthesised by Tailscale Phase 2.
    tailscale_tenant_id: uuid.UUID | None = None
    # Non-null when the record is rendered by the DNS pool health-check
    # pipeline. Operator edits / deletes are blocked while non-null.
    pool_member_id: uuid.UUID | None = None
    tags: dict[str, Any] = Field(default_factory=dict)
    # #5022 — ``icon`` is the explicit choice; ``effective_icon`` is what to
    # draw (explicit, else the linked IPAM address's effective icon) and
    # ``icon_source`` says which. The list / create / update handlers fill the
    # linked part (``attach_record_icons``); elsewhere only an explicit icon
    # resolves.
    icon: str | None = None
    effective_icon: str | None = None
    icon_source: str = "none"
    # What the record would draw with no explicit icon (the linked address's
    # effective icon), for the edit form's "Automatic (currently: ...)".
    automatic_icon: str | None = None
    automatic_icon_source: str = "none"
    created_at: datetime
    modified_at: datetime
    # #1538 — set when the record's agentless provider op did not land on
    # its first attempt (it is rescheduled with backoff, or terminally
    # failed): the DB change saved, but the provider does not have it yet.
    # Always None for agent-based groups (their ops apply asynchronously
    # by design) and on a clean agentless apply.
    provider_warning: str | None = None
    # #6242 — set on a create / update that leaves an apex NS record of a
    # BIND9 zone with no address inside the zone. The record is saved, but
    # BIND does not serve it until the address exists.
    zone_warning: str | None = None

    model_config = {"from_attributes": True}

    @model_validator(mode="after")
    def _explicit_icon(self) -> RecordResponse:
        if self.icon:
            self.effective_icon, self.icon_source = self.icon, "explicit"
        return self


class ServedApexSoa(BaseModel):
    mname: str
    rname: str


class ServedApexInView(BaseModel):
    """One split-horizon view's apex, when the views do not all agree."""

    view: str
    soa: ServedApexSoa
    ns: list[str]
    source: Literal["declared", "primary_ns", "placeholder"]
    placeholder_glue_loopback: bool
    placeholder_reason: Literal["primary_ns_has_no_address", "no_primary_ns"] | None = None
    unaddressed_primary_ns: str | None = None
    unaddressed_ns: list[str] = []


class ServedApex(BaseModel):
    """The SOA and apex NS a primary zone serves from its settings (#3518).

    Read-only and never a ``DNSRecord``: nothing here can be edited, exported,
    imported or counted as a record. Present only on a primary zone; every
    field but ``driver_applies`` is meaningful only when that is true.
    """

    # False when the group runs a driver that does not render the zone apex by
    # the BIND9 agent's rule (PowerDNS, Technitium, Windows, cloud, mixed
    # groups). The rest then describes what BIND9 *would* serve, so the UI
    # shows it only as a note.
    driver_applies: bool
    soa: ServedApexSoa
    # The NS set the zone serves at its apex, absolute names.
    ns: list[str]
    # ``declared``: the zone's own apex NS records are the set (nothing is
    # synthesised); ``primary_ns``: Edit Zone's Primary NS; ``placeholder``:
    # the invented ``ns1.<zone>`` (or ``invalid.`` for a non-host-name zone).
    source: Literal["declared", "primary_ns", "placeholder"]
    # The placeholder NS is glued to 127.0.0.1: every resolver that follows
    # the zone's NS set is sent to its own loopback. This also holds for a
    # declared apex NS record naming ``ns1.<zone>`` with no address record.
    placeholder_glue_loopback: bool
    # Why the placeholder is served (#3670), null unless ``source`` is
    # ``placeholder``: ``primary_ns_has_no_address`` (the Primary NS is inside
    # the zone and no A/AAAA record holds it; ``unaddressed_primary_ns`` names
    # it) or ``no_primary_ns`` (no Primary NS that can resolve, no NS records).
    placeholder_reason: Literal["primary_ns_has_no_address", "no_primary_ns"] | None = None
    unaddressed_primary_ns: str | None = None
    # Declared apex NS inside the zone, other than the placeholder, with no
    # A/AAAA record: BIND will not load the zone until one is added.
    unaddressed_ns: list[str] = []
    # Under split-horizon the apex is rendered per view, from that view's
    # records. Empty when every view serves the same apex (or there are no
    # views); otherwise each view's apex in render order, and the fields above
    # are the worst of them, so the loopback glue is never summarised away.
    by_view: list[ServedApexInView] = []


class RecordPage(Page[RecordResponse]):
    """A page of records plus the apex the zone serves beside them (#3518).
    ``total`` and ``items`` count stored records only."""

    served_apex: ServedApex | None = None


async def _refresh_record_or_404(db: AsyncSession, record: DNSRecord) -> None:
    """``db.refresh(record)`` after a commit, a vanished row answered 404 (#3801).

    A permanent delete of the record's zone queued behind the zone-row lock
    runs the instant the write commits and takes the new record with the zone,
    so the re-read finds no row and SQLAlchemy raises ``InvalidRequestError``.
    The zone is gone, which is what ``404 Zone not found`` says to a request
    that arrives after the delete. Whether the row is gone is decided by
    looking for it, not by the exception's wording; anything else re-raises.
    The id is read from the instance's identity, never ``record.id``: after the
    failed refresh the instance is expired and an attribute read would lazy-load
    on the sync path, raising ``MissingGreenlet`` (#4043).
    """
    try:
        await db.refresh(record)
    except InvalidRequestError as exc:
        identity = sa_inspect(record).identity
        if identity is None:
            raise
        still_there = await db.scalar(select(DNSRecord.id).where(DNSRecord.id == identity[0]))
        if still_there is not None:
            raise
        raise HTTPException(status_code=404, detail="Zone not found") from exc


def _agentless_op_warning(op: Any) -> str | None:
    """The provider warning for a record op whose first agentless attempt
    did not land (#1538), or None when it applied / was queued for an
    agent. A failed attempt leaves the op ``pending`` with ``last_error``
    set (retry budget left) or ``failed`` (budget spent)."""
    if op is None:
        return None
    if getattr(op, "state", None) not in ("pending", "failed"):
        return None
    error = getattr(op, "last_error", None)
    if not error:
        return None
    if agentless_held.is_held_message(error):
        return error
    if op.state == "failed":
        return f"DNS provider rejected this change and retries are exhausted: {error}"
    return f"DNS provider did not accept this change yet; it is scheduled for retry: {error}"


def _agentless_batch_warning(ops: list[Any]) -> str | None:
    """:func:`_agentless_op_warning` for a batch of ops (#1683): None when
    every op landed or was queued for an agent, else the first warning,
    prefixed with how many of the batch's changes it stands for."""
    warnings = [w for w in (_agentless_op_warning(op) for op in ops) if w]
    if not warnings:
        return None
    if len(ops) == 1:
        return warnings[0]
    return f"{len(warnings)} of {len(ops)} record changes: {warnings[0]}"


def _normalize_record_struct_fields(
    record_type: str,
    priority: int | None,
    weight: int | None,
    port: int | None,
) -> tuple[int | None, int | None, int | None]:
    """Enforce per-type rules for the structured columns and return the
    normalized ``(priority, weight, port)`` (#424).

    These three columns are the source of truth — every driver
    (bind9 / powerdns / windows) stitches them into the wire format and
    silently substitutes ``0`` for a NULL. So a NULL weight/port on an
    SRV renders as a meaningless ``prio 0 0 target``; the UI bug that
    left them unset is what this guards against.

    - **SRV** uses all three (RFC 2782 ``priority weight port target``);
      all are required.
    - **MX** uses ``priority`` (the preference); defaults to ``10`` when
      omitted so the column is never NULL. Weight/port are not part of an
      MX record.
    - Every other type carries none of the three.

    Raises ``HTTPException(422)`` on a type/field mismatch or out-of-range
    value.
    """
    rtype = record_type.upper()

    def _check_range(label: str, v: int | None) -> None:
        if v is not None and not 0 <= v <= 65535:
            raise HTTPException(
                status_code=422,
                detail=f"{label} must be between 0 and 65535",
            )

    if rtype == "SRV":
        missing = [
            n for n, v in (("priority", priority), ("weight", weight), ("port", port)) if v is None
        ]
        if missing:
            raise HTTPException(
                status_code=422,
                detail=(
                    "SRV records require "
                    + ", ".join(missing)
                    + " (an SRV is priority + weight + port + target)"
                ),
            )
        _check_range("priority", priority)
        _check_range("weight", weight)
        _check_range("port", port)
        return priority, weight, port

    if rtype == "MX":
        extra = [n for n, v in (("weight", weight), ("port", port)) if v is not None]
        if extra:
            raise HTTPException(
                status_code=422,
                detail=f"MX records take only a priority, not {', '.join(extra)}",
            )
        prio = priority if priority is not None else 10
        _check_range("priority", prio)
        return prio, None, None

    extra = [
        n for n, v in (("priority", priority), ("weight", weight), ("port", port)) if v is not None
    ]
    if extra:
        raise HTTPException(
            status_code=422,
            detail=f"{rtype} records do not take {', '.join(extra)}",
        )
    return None, None, None


def _drop_stray_struct_fields(
    record_type: str,
    priority: int | None,
    weight: int | None,
    port: int | None,
    named: Collection[str],
) -> tuple[int | None, int | None, int | None]:
    """An edit's priority / weight / port without the stored numbers the type
    does not take, unless the edit names them (#7117).

    A row imported before the fix can hold one (Linode sends ``priority: 0``
    for every record); refusing it would refuse a change of the value or TTL.
    """
    takes = {"MX": ("priority",), "SRV": ("priority", "weight", "port")}.get(
        record_type.upper(), ()
    )

    def keep(field: str, value: int | None) -> int | None:
        return value if field in takes or field in named else None

    return keep("priority", priority), keep("weight", weight), keep("port", port)


def _validate_soa_field(v: str | None, field: str | None = None) -> str:
    """Reject a zone SOA ``primary_ns`` / ``admin_email`` that could inject.

    Both are interpolated raw into the BIND9 SOA line (issue #597 review), so
    a newline / space / zone-file metacharacter would inject a record the same
    way an unescaped owner would. These fields are stored in exact SOA form
    (RNAME with a *significant* trailing dot, e.g. ``admin.example.com.``), so
    validate WITHOUT mutating — a valid nameserver / RNAME contains none of the
    ``contains_zonefile_unsafe`` set. Empty ("" default / auto-filled) passes.
    """
    err = soa_field_error(v, field)
    if err is not None:
        raise ValueError(err)
    return v or ""


async def _enforce_absolute_target(db: DB, zone: DNSZone, record_type: str, value: str) -> None:
    """422 a name target with no trailing dot on a PowerDNS group (#2060).

    PowerDNS's API refuses the dot-less spelling, and an operator there
    almost certainly means the absolute name, so the row is refused with both
    spellings it could have meant rather than stored and served as the
    relative one. See ``app.services.dns.name_targets``.
    """
    err = await absolute_target_error(db, zone.group_id, record_type, value, zone.name)
    if err is not None:
        raise HTTPException(status_code=422, detail=err)


def _validate_address_record_value(
    record_type: str,
    value: str,
    *,
    priority: int | None = None,
    weight: int | None = None,
    port: int | None = None,
    origin: str | None = None,
) -> None:
    """Reject rdata that would break — or inject into — a rendered zone (#467, #597).

    The rule lives in ``app.core.dns_names.record_value_error`` so the
    operation layer (requests portal, Copilot) applies exactly the same one:
    a control character / newline is refused for every type, A / AAAA must be
    a single address of the matching family, a bare-name target type must be a
    valid FQDN, and any other type must be readable rdata.

    Raises ``HTTPException(422)`` with guidance on any failure.
    """
    err = record_value_error(
        record_type, value, priority=priority, weight=weight, port=port, origin=origin
    )
    if err is not None:
        raise HTTPException(status_code=422, detail=err)


def _enforce_bind_check_names(
    record_type: str,
    owner_fqdn: str,
    value: str,
    zone_name: str,
    *,
    check_owner: bool = True,
    check_target: bool = True,
    zone: DNSZone | None = None,
) -> None:
    """422 a record BIND's default ``check-names`` would refuse (#1378).

    A zone set to ``check-names warn`` or ``ignore`` (#3582) loads the record,
    so nothing is refused for it.

    The RFC 2181 owner rule lets ``_`` into any owner, but BIND refuses a zone
    whose A / AAAA / MX owner, or MX / NS / SRV target, is not a host name —
    and one such record made the agent quarantine the server's whole config
    bundle, so no later change on that server applied. Refusing it here keeps
    the API from storing what the group's BIND will not load. The rule lives in
    ``app.core.dns_names.bind_check_names_error``.
    """
    if zone is not None and zone.check_names in ("warn", "ignore"):
        return
    err = bind_check_names_error(
        record_type,
        owner_fqdn,
        value,
        origin=zone_name,
        check_owner=check_owner,
        check_target=check_target,
    )
    if err is not None:
        if zone is not None:
            err = with_check_names_hint(err)
        raise HTTPException(status_code=422, detail=err)


def _enforce_bind_check_names_on_edit(
    record_type: str,
    zone_name: str,
    *,
    before_name: str | None,
    after_name: str | None,
    before_value: str | None,
    after_value: str | None,
    zone: DNSZone,
) -> None:
    """Apply check-names to an edit, judging only what the edit changes (#1378).

    Shared by the immediate edit and the scheduled edit (#5762) so the two
    cannot drift: the owner is checked when the name changes, the target when
    the value changes, and an unrelated edit (a TTL) re-judges neither.
    """
    name_changed = (after_name or "").lower() != (before_name or "").lower()
    value_changed = (after_value or "").strip() != (before_value or "").strip()
    if not (name_changed or value_changed):
        return
    name = after_name or ""
    fqdn = f"{name}.{zone_name}" if name != "@" else zone_name
    _enforce_bind_check_names(
        record_type,
        fqdn,
        after_value or "",
        zone_name,
        check_owner=name_changed,
        check_target=value_changed,
        zone=zone,
    )


# ── Server Group endpoints ──────────────────────────────────────────────────


@router.get("/groups", response_model=list[ServerGroupResponse])
async def list_groups(db: DB, current_user: CurrentUser) -> list[ServerGroupResponse]:
    stmt = select(DNSServerGroup).order_by(DNSServerGroup.name)
    # A zone-bound API token lists only the groups its zones sit in (#3073),
    # as ``token_path_scope`` holds it to them on every ``{group_id}`` route.
    # A ``dns_group`` grant of the token's own admits the groups it names.
    token_zone_ids = _zone_token_id_filter(current_user)
    token_group_ids = token_scoped_resource_ids(current_user, "dns_group")
    if token_zone_ids is not None and token_group_ids is not None:
        stmt = stmt.where(
            or_(
                DNSServerGroup.id.in_(
                    select(DNSZone.group_id).where(DNSZone.id.in_(token_zone_ids))
                ),
                DNSServerGroup.id.in_(_uuids_of(token_group_ids)),
            )
        )
    result = await db.execute(stmt)
    groups = list(result.scalars().all())
    drivers = await _drivers_by_group(db, [g.id for g in groups])
    warns = await _scope_warnings_by_group(db, [g.id for g in groups], drivers)
    with_views = await _groups_with_views(db, [g.id for g in groups])
    win = await _groups_with_windows_writes(db, [g.id for g in groups])
    return [
        ServerGroupResponse.from_model(
            g, drivers.get(g.id), warns.get(g.id), g.id in with_views, g.id in win
        )
        for g in groups
    ]


@router.post("/groups", response_model=ServerGroupResponse, status_code=status.HTTP_201_CREATED)
async def create_group(
    body: ServerGroupCreate, db: DB, current_user: SuperAdmin
) -> ServerGroupResponse:
    existing = await db.execute(select(DNSServerGroup).where(DNSServerGroup.name == body.name))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="A server group with that name already exists")

    defaults = await load_dns_defaults(db)
    group_fields = body.model_dump()
    if body.is_recursive is None:
        group_fields["is_recursive"] = defaults.recursive
    group = DNSServerGroup(**group_fields)
    db.add(group)
    await db.flush()  # column-default id must exist before the audit row reads it (#2006)

    # Auto-create default options (#3087: DNSSEC validation from Settings)
    options = DNSServerOptions(group=group, dnssec_validation=defaults.dnssec_validation)
    db.add(options)

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="create",
            resource_type="dns_server_group",
            resource_id=str(group.id),
            resource_display=group.name,
            result="success",
        )
    )
    await db.commit()
    await db.refresh(group)
    logger.info("dns_group_created", group_id=str(group.id), name=group.name)
    # A group is empty at creation, so no aggregate query is needed here.
    return ServerGroupResponse.from_model(group, [])


@router.get("/groups/{group_id}", response_model=ServerGroupResponse)
async def get_group(group_id: uuid.UUID, db: DB, _: CurrentUser) -> ServerGroupResponse:
    group = await db.get(DNSServerGroup, group_id)
    if not group:
        raise HTTPException(status_code=404, detail="Server group not found")
    drivers = await _drivers_by_group(db, [group.id])
    warns = await _scope_warnings_by_group(db, [group.id], drivers)
    out = ServerGroupResponse.from_model(
        group,
        drivers.get(group.id),
        warns.get(group.id),
        group.id in await _groups_with_views(db, [group.id]),
        group.id in await _groups_with_windows_writes(db, [group.id]),
    )
    est = await group_memory_estimate(db, group.id)
    if est is not None:
        out.memory_estimate = DNSMemoryEstimateResponse.from_estimate(est)
    return out


@router.get(
    "/groups/{group_id}/memory-estimate",
    response_model=DNSMemoryEstimateResponse | None,
)
async def get_group_memory_estimate(
    group_id: uuid.UUID, db: DB, _: CurrentUser
) -> DNSMemoryEstimateResponse | None:
    """#3551 — estimated named memory for a BIND9 group against the memory
    limit its agents report, with a warning at 80 %. Null for a group with no
    BIND9 server."""
    await _require_group(group_id, db)
    est = await group_memory_estimate(db, group_id)
    return DNSMemoryEstimateResponse.from_estimate(est) if est is not None else None


@router.put("/groups/{group_id}", response_model=ServerGroupResponse)
async def update_group(
    group_id: uuid.UUID, body: ServerGroupUpdate, db: DB, current_user: SuperAdmin
) -> ServerGroupResponse:
    group = await db.get(DNSServerGroup, group_id)
    if not group:
        raise HTTPException(status_code=404, detail="Server group not found")

    # #1563 — explicit null clears default_view (nullable); null for a
    # NOT NULL column is a 422.
    changes = resolve_update_changes(
        body,
        clearable={"default_view", "max_cache_size"},
        non_nullable={
            "name",
            "description",
            "group_type",
            "is_recursive",
            "catalog_zones_enabled",
            "catalog_zone_name",
            "is_public_facing",
            "auto_reverse_zones_at_provider",
        },
    )
    # #1784 — only turning catalog zones ON is refused: turning an
    # unapplied setting OFF is the way out of it, and a re-save of the
    # stored value must keep working.
    if (
        changes.get("catalog_zones_enabled") is True
        and not group.catalog_zones_enabled
        and await technitium_api_scope.group_is_technitium_api(db, group.id)
    ):
        raise technitium_api_scope.refusal(
            "catalog zones are not written to the Technitium server."
        )
    # #4562 — ``is_recursive`` folds into the bundle's ``recursion_enabled``,
    # which only the BIND9 and Technitium agents apply. Same table and
    # transition-only rule as the options PUT.
    if "is_recursive" in changes:
        for driver in sorted((await _drivers_by_group(db, [group.id])).get(group.id, [])):
            if refused := option_support.refusals(
                driver, {"is_recursive": changes["is_recursive"]}, group
            ):
                raise HTTPException(422, option_support.refusal_message(driver, refused))
    # #1468 — an appliance's supervisor gets this group by NAME and drops a
    # name it won't put in its role env, so don't rename an assigned group
    # into one. Only on an actual change: re-saving a legacy name is fine.
    new_name = changes.get("name")
    if (
        new_name is not None
        and new_name != group.name
        and await group_assigned_to_appliance(db, "dns", group.id)
    ):
        problem = group_name_problem("dns", new_name)
        if problem is not None:
            raise HTTPException(status_code=422, detail=problem)
    # #1782 — refuse turning catalog zones ON for a group running a driver
    # that cannot do them. Only the False -> True transition: re-saving an
    # already-enabled legacy group must keep working (it gets a warning).
    if changes.get("catalog_zones_enabled") is True and not group.catalog_zones_enabled:
        group_drivers = (await _drivers_by_group(db, [group.id])).get(group.id, [])
        if set(group_drivers) & CATALOG_UNSUPPORTED_DRIVERS:
            raise HTTPException(status_code=422, detail=catalog_unsupported_message(group_drivers))
    before = {k: getattr(group, k, None) for k in changes}
    for k, v in changes.items():
        setattr(group, k, v)

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="update",
            resource_type="dns_server_group",
            resource_id=str(group.id),
            resource_display=group.name,
            **audit_diff(before, changes),
            result="success",
        )
    )
    collect_wake(dns_group_channel(group.id))
    await db.commit()
    await db.refresh(group)
    drivers = await _drivers_by_group(db, [group.id])
    warns = await _scope_warnings_by_group(db, [group.id], drivers)
    return ServerGroupResponse.from_model(
        group,
        drivers.get(group.id),
        warns.get(group.id),
        group.id in await _groups_with_views(db, [group.id]),
        group.id in await _groups_with_windows_writes(db, [group.id]),
    )


@router.post("/groups/{group_id}/group-tsig-key/rotate", response_model=ServerGroupResponse)
async def rotate_group_key(
    group_id: uuid.UUID, db: DB, current_user: SuperAdmin
) -> ServerGroupResponse:
    """Replace the group's own TSIG key secret (#1364).

    That key is granted ``allow-update`` and ``allow-transfer`` on every
    primary zone the group serves, so anyone holding it can transfer and
    rewrite them. Rotating it is the answer to "it may have leaked" (a
    database or backup read). The name is kept, so the next bundle carries
    one changed secret and every agent re-renders its ``key {}`` stanza; an
    RFC 2136 update signed with the old secret in that window is refused and
    retried (#1232). The secret is never returned.
    """
    group = await _require_group(group_id, db)
    rotate_group_tsig_key(group)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="rotate",
            resource_type="dns_server_group",
            resource_id=str(group.id),
            resource_display=group.name,
            new_value={"tsig_key_name": group.tsig_key_name},
            result="success",
        )
    )
    collect_wake(dns_group_channel(group.id))
    await db.commit()
    await db.refresh(group)
    drivers = await _drivers_by_group(db, [group.id])
    warns = await _scope_warnings_by_group(db, [group.id], drivers)
    return ServerGroupResponse.from_model(
        group,
        drivers.get(group.id),
        warns.get(group.id),
        group.id in await _groups_with_views(db, [group.id]),
        group.id in await _groups_with_windows_writes(db, [group.id]),
    )


@router.delete("/groups/{group_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_group(group_id: uuid.UUID, db: DB, current_user: SuperAdmin) -> None:
    """Delete a DNS server group.

    Refused (409) while the group holds servers or zones. Its zones already in
    Trash are deleted with it, for good, with their records (#1399).
    """
    group = await db.get(DNSServerGroup, group_id)
    if not group:
        raise HTTPException(status_code=404, detail="Server group not found")

    # The ORM-level ``cascade="all, delete-orphan"`` on zones/servers/views will
    # happily wipe a populated group, which is an easy foot-gun — the user can
    # accidentally nuke a group that still has live zones and registered
    # servers. Pre-check and return 409 with counts so the UI gets a clear
    # error instead of a silent cascade. Matches the IP space / block pattern.
    server_count = (
        await db.execute(
            select(func.count()).select_from(DNSServer).where(DNSServer.group_id == group_id)
        )
    ).scalar_one()
    zone_count = (
        await db.execute(
            select(func.count()).select_from(DNSZone).where(DNSZone.group_id == group_id)
        )
    ).scalar_one()
    if server_count or zone_count:
        parts = []
        if server_count:
            parts.append(f"{server_count} server(s)")
        if zone_count:
            parts.append(f"{zone_count} zone(s)")
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"DNS server group {group.name!r} still contains "
                f"{' and '.join(parts)}. Delete or move them before deleting "
                "the group."
            ),
        )

    # The zones left are the ones in Trash (the live ones were refused above).
    # They go with the group by FK cascade, which runs no Python, so write the
    # per-item row a Trash purge writes (#1957): name, view and record count.
    trashed_zones = (
        (
            await db.execute(
                select(DNSZone)
                .where(DNSZone.group_id == group_id)
                .execution_options(include_deleted=True)
            )
        )
        .scalars()
        .all()
    )
    view_names: dict[uuid.UUID, str] = {}
    view_ids = {z.view_id for z in trashed_zones if z.view_id is not None}
    if view_ids:
        view_names = {
            v.id: v.name
            for v in (await db.execute(select(DNSView).where(DNSView.id.in_(view_ids))))
            .scalars()
            .all()
        }
    for z in trashed_zones:
        record_count = (
            await db.execute(
                select(func.count())
                .select_from(DNSRecord)
                .where(DNSRecord.zone_id == z.id)
                .execution_options(include_deleted=True)
            )
        ).scalar_one()
        db.add(
            AuditLog(
                user_id=current_user.id,
                user_display_name=current_user.display_name,
                auth_source=current_user.auth_source,
                action="delete",
                resource_type="dns_zone",
                resource_id=str(z.id),
                resource_display=z.name,
                old_value={
                    "name": z.name,
                    "view": view_names.get(z.view_id) if z.view_id else None,
                    "record_count": record_count,
                    "purged_with": "dns_server_group",
                    "group": group.name,
                },
                result="success",
            )
        )

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="delete",
            resource_type="dns_server_group",
            resource_id=str(group.id),
            resource_display=group.name,
            old_value={"trashed_zones_deleted": len(trashed_zones)},
            result="success",
        )
    )
    # IPAM names DNS groups in ``dns_group_ids``, a JSONB id list with no
    # foreign key, so nothing removes the id when the group goes: every space,
    # block and subnet that named it kept counting it as an inherited group
    # and effective-dns kept returning it (#3433). Pruned here, Trash rows
    # included, in any spelling the readers resolve.
    await prune_group_ids(db, [group.id])
    # Its Trash zones go with it by FK cascade; IPAM names zones with no
    # foreign key, so their ids are pruned here too (#3443).
    await prune_zone_ids(db, [z.id for z in trashed_zones])
    # Target stream filters name groups / servers by id with no FK (#5219).
    await prune_filter_ids(
        db, "dns_server_group_ids", [group.id], user=current_user, deleted=group.name
    )
    collect_wake(dns_group_channel(group.id))
    await db.delete(group)
    await db.commit()


# ── DNS Server endpoints ────────────────────────────────────────────────────


class BlocklistCoverageResponse(BaseModel):
    warning: str | None


@router.get("/groups/{group_id}/blocklist-coverage", response_model=BlocklistCoverageResponse)
async def blocklist_coverage(
    group_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
    driver: str = Query(..., description="Driver of the server about to join the group"),
) -> BlocklistCoverageResponse:
    """Asked before a server is moved or added into this group (#6052): would
    it leave the group's blocklists unapplied? ``warning`` is null when it
    would not, and for a caller who may not read blocklists."""
    group = await _require_group(group_id, db)
    if driver not in VALID_DRIVERS:
        raise HTTPException(
            status_code=422, detail=f"driver must be one of {sorted(VALID_DRIVERS)}"
        )
    return BlocklistCoverageResponse(
        warning=await unapplied_blocklist_warning(db, current_user, group, driver)
    )


@router.get("/groups/{group_id}/servers", response_model=list[ServerResponse])
async def list_servers(
    group_id: uuid.UUID,
    db: DB,
    _: CurrentUser,
    version_skew: list[VersionSkew] | None = Query(
        None,
        description=(
            "Keep only servers with one of these verdicts (repeatable). "
            "``behind`` + ``ahead`` is every agent on another release."
        ),
    ),
) -> list[ServerResponse]:
    await _require_group(group_id, db)
    result = await db.execute(
        select(DNSServer).where(DNSServer.group_id == group_id).order_by(DNSServer.name)
    )
    rows = [ServerResponse.from_model(s) for s in result.scalars().all()]
    if version_skew:
        rows = [r for r in rows if r.version_skew in version_skew]
    return rows


async def _validate_driver_credentials(driver: str, creds: dict[str, Any]) -> None:
    """Structurally validate a credential dict before it is encrypted.

    Cheap, offline checks only — a real auth test is
    ``POST …/servers/{id}/test-connection``, which needs a saved row and
    which the operator may legitimately skip. The point here is to turn
    "saved fine, then every sync fails" into a 422 on save.

    ``technitium_api`` (#810) has two things worth catching:

    * the API URL must carry an explicit scheme. Guessing ``http`` for a
      bare host would silently put the bearer token on the wire in
      cleartext.
    * SECURITY (#400 / L5): the URL is operator-supplied and the *server*
      dials it, so it goes through the SSRF guard like every other
      operator-supplied integration target. Advisory, not blocking — a
      co-located Technitium on the appliance's own loopback is a legitimate
      target, and this module's contract is to log those rather than refuse
      them.

    ``azure_dns`` (#1534) validates that all five credential fields are
    present — an empty ``resource_group`` used to pass the probe (which
    listed zones subscription-wide) while every record op failed.
    """
    if driver == "azure_dns":
        from app.drivers.dns.azuredns import AzureDNSDriver  # noqa: PLC0415

        missing = [
            field
            for field in AzureDNSDriver.credential_fields
            if not str(creds.get(field) or "").strip()
        ]
        if missing:
            raise HTTPException(
                status_code=422,
                detail=(
                    "azure_dns credentials are missing required field(s): "
                    + ", ".join(missing)
                    + ". All of tenant_id, client_id, client_secret, "
                    "subscription_id and resource_group are required."
                ),
            )
        return

    if driver != "technitium_api":
        return

    from app.core.ssrf import assert_safe_target  # noqa: PLC0415
    from app.drivers.dns._cloud_base import CloudDNSError  # noqa: PLC0415
    from app.drivers.dns.technitium_api import TechnitiumAPIDriver  # noqa: PLC0415

    raw_url = str(creds.get("api_url") or "")
    try:
        api_url = TechnitiumAPIDriver.normalize_api_url(raw_url)
    except CloudDNSError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not str(creds.get("api_token") or "").strip():
        raise HTTPException(
            status_code=422,
            detail=(
                "technitium_api requires an api_token. Create one in the "
                "Technitium console under Administration → Sessions → Create "
                "Token; a session token from a login expires and will not do."
            ),
        )
    assert_safe_target(api_url, label="technitium_api")


@router.post(
    "/groups/{group_id}/servers",
    response_model=ServerResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_server(
    group_id: uuid.UUID, body: ServerCreate, db: DB, current_user: SuperAdmin
) -> ServerResponse:
    group = await _require_group(group_id, db)
    # #1540 — a group is single-driver (DNS_DRIVERS.md §5.1). The move path
    # has always enforced it; create did not, and a mixed group silently
    # diverges: record fan-out follows the primary's driver while zone
    # create/delete fan out to every agentless server. Fail closed here
    # with the move path's check instead of manufacturing that state.
    try:
        await ensure_group_single_driver(
            db,
            group_id,
            body.driver,
            group_name=group.name,
            hint=f"create it in a {body.driver}-only group, or an empty one.",
        )
        await ensure_group_catalog_compatible(db, group, body.driver)
        await ensure_group_classless_compatible(db, group, body.driver)
        await ensure_group_zone_types_compatible(db, group, body.driver)  # #4570
        await ensure_group_dnssec_policy_compatible(db, group, body.driver)
        await ensure_group_views_compatible(db, group, body.driver)
        await ensure_group_record_types_compatible(db, group, body.driver)  # #5827
    except ServerMoveError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    await _refuse_second_signer(db, group, driver=body.driver)
    existing = await db.execute(
        select(DNSServer).where(DNSServer.group_id == group_id, DNSServer.name == body.name)
    )
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=409,
            detail="A server with that name already exists in this group",
        )

    data = body.model_dump(exclude={"api_key", "windows_credentials", "cloud_credentials"})
    data["group_id"] = group_id
    if body.api_key:
        # Issue #210 — Fernet-encrypted at rest, matching the unifi /
        # tailscale / fingerbank surfaces (encrypt_str → LargeBinary).
        # Pre-#210 the value landed in a Text column with a stale
        # ``# TODO: encrypt`` marker.
        data["api_key_encrypted"] = encrypt_str(body.api_key)

    # Auto-mark this server as primary if the group has no primary yet, so a
    # freshly-created group has one from the start. (A group without one no
    # longer drops writes — ``resolve_primary_server`` falls back to the
    # election's pick and the beat sweep stamps it, #2276 — but the paths that
    # read the flag directly, catalog producer and DNSSEC reporter among them,
    # still want it set.) Admins can move it later via PUT.
    has_primary = await db.execute(
        select(DNSServer).where(DNSServer.group_id == group_id, DNSServer.is_primary.is_(True))
    )
    if has_primary.first() is None:
        data["is_primary"] = True

    server = DNSServer(**data)

    _refuse_windows_api_settings(body.driver, api_port=body.api_port, api_key=body.api_key)

    # Windows-only optional credential block. Driver-check + both-fields
    # required on first set — mirror DHCP.
    if body.driver == "windows_dns" and body.windows_credentials is not None:
        creds = body.windows_credentials.model_dump(exclude_none=True)
        if not creds.get("username") or not creds.get("password"):
            raise HTTPException(
                status_code=400,
                detail="windows_dns create with credentials requires both username and password",
            )
        creds.setdefault("transport", "ntlm")
        creds.setdefault("use_tls", False)
        creds.setdefault("verify_tls", False)
        # #426: HTTPS WinRM listens on 5986, not 5985 — derive from use_tls.
        creds.setdefault("winrm_port", 5986 if creds.get("use_tls") else 5985)
        server.credentials_encrypted = encrypt_dict(creds)

    # Credentialed agentless drivers — the cloud providers (issue #37) plus
    # self-hosted technitium_api (issue #810). Driver-specific dict,
    # Fernet-encrypted into the same column. Required on create: without it
    # the driver has no way to reach the API at all.
    if body.driver in CREDENTIALED_DNS_DRIVERS:
        if not body.cloud_credentials:
            raise HTTPException(
                status_code=400,
                detail=f"{body.driver} create requires cloud_credentials",
            )
        await _validate_driver_credentials(body.driver, body.cloud_credentials)
        server.credentials_encrypted = encrypt_dict(body.cloud_credentials)

    db.add(server)
    await db.flush()  # column-default id must exist before the audit row reads it (#2006)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="create",
            resource_type="dns_server",
            resource_id=str(server.id),
            resource_display=server.name,
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    await db.commit()
    await db.refresh(server)
    return ServerResponse.from_model(server)


async def _refuse_second_signer(
    db: DB, group: DNSServerGroup, *, driver: str, exclude: uuid.UUID | None = None
) -> None:
    """#1762 — 422 when a server joining ``group`` would be a second
    independent DNSSEC signer for zones that are already signed there. A
    disabled server counts: it still receives and serves the bundle."""
    refusal = await dnssec_signers.second_signer_refusal(
        db, group, driver=driver, exclude_server_id=exclude
    )
    if refusal is not None:
        raise HTTPException(status_code=422, detail=refusal)


def _server_update_audit_value(
    move_result: ServerMoveResult | None, winrm_diff: dict[str, dict[str, Any]]
) -> dict[str, object] | None:
    """The server-update audit row's ``new_value``: the group move (if any)
    and the old → new value of each WinRM setting the update changed."""
    value: dict[str, object] = {}
    if move_result is not None:
        value.update(move_result.as_audit_value())
    if winrm_diff:
        value["winrm_settings_changed"] = winrm_diff
    return value or None


def _server_audit_kwargs(
    before: dict[str, Any],
    changes: dict[str, Any],
    move_result: ServerMoveResult | None,
    winrm_diff: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """``AuditLog`` kwargs of a server update: old -> new of each changed
    field (#883) plus the group-move / WinRM detail ``new_value`` carries."""
    # The credential markers (``windows_credentials_updated`` ...) are handler
    # bookkeeping, not columns: named in changed_fields, never diffed (their
    # names look secret and would come out as ``..._set_set``).
    plain = {
        k: v
        for k, v in changes.items()
        if not k.startswith(("windows_credentials_", "cloud_credentials_"))
    }
    kwargs = audit_diff(before, plain)
    kwargs["changed_fields"] += [k for k in changes if k not in plain]
    extra = _server_update_audit_value(move_result, winrm_diff)
    if extra:
        kwargs["new_value"] = {**(kwargs["new_value"] or {}), **extra}
    return kwargs


@router.put("/groups/{group_id}/servers/{server_id}", response_model=ServerResponse)
async def update_server(
    group_id: uuid.UUID,
    server_id: uuid.UUID,
    body: ServerUpdate,
    db: DB,
    current_user: SuperAdmin,
) -> ServerResponse:
    server = await _require_server(group_id, server_id, db)
    # #7155 — how the server reached its provider, before this request changes it.
    was = SimpleNamespace(
        id=server.id,
        name=server.name,
        driver=server.driver,
        host=server.host,
        port=server.port,
        credentials_encrypted=server.credentials_encrypted,
    )
    if body.group_id is not None and body.group_id != server.group_id:
        # #1703 — before ANY write to the row, or the first autoflush takes the
        # weaker lock and the move deadlocks against the worker's render.
        await lock_server_row(db, server.id)
        # #6855 — and the audit chain before the row of any other server (the
        # move demotes and elects), the order of every other audited change.
        await lock_audit_chain(db)
    # #1540 — a driver change on update is the other path that used to
    # manufacture a mixed group. Enforce single-driver against the OTHER
    # members of the group the server stays in. When the same request
    # also moves the server to a different group, the move path runs its
    # own check against the target group with the new driver applied, so
    # checking here too would refuse a legitimate combined change.
    if (
        body.driver is not None
        and body.driver != server.driver
        and (body.group_id is None or body.group_id == server.group_id)
    ):
        group = await _require_group(server.group_id, db)
        try:
            await ensure_group_single_driver(
                db,
                server.group_id,
                body.driver,
                group_name=group.name,
                hint=(
                    f"change the driver only in a group whose other servers "
                    f"all run {body.driver}, or an empty one."
                ),
                exclude_server_id=server.id,
            )
            await ensure_group_catalog_compatible(db, group, body.driver)
            await ensure_group_classless_compatible(db, group, body.driver)
            await ensure_group_zone_types_compatible(db, group, body.driver)  # #4570
            await ensure_group_dnssec_policy_compatible(db, group, body.driver)
            await ensure_group_views_compatible(db, group, body.driver)
            await ensure_group_record_types_compatible(db, group, body.driver)  # #5827
        except ServerMoveError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    # #5336 — an agent-managed server's roles are what its agent registered
    # with (AGENT_ROLES); the next registration overwrites them and no bundle
    # carries them, so an edit would be stored, change nothing the server does,
    # and be undone without notice. Refuse a different value; an unchanged one
    # still passes so a GET body can be sent back as it is. Agentless drivers
    # have no agent to report them, so there the operator's value stands. The
    # driver the row will have after this PUT decides, so a request that also
    # changes the driver is judged by the new one.
    if (
        body.roles is not None
        and not is_agentless(body.driver or server.driver)
        and sorted(body.roles) != sorted(server.roles or [])
    ):
        raise HTTPException(
            status_code=422,
            detail=(
                "roles of an agent-managed server are reported by its agent when it "
                "registers and cannot be edited here; set AGENT_ROLES on the agent to "
                "change them. Recursion is set on the server group and its options."
            ),
        )
    # #6159 — only what the request changes, so a stored value still round-trips.
    _refuse_windows_api_settings(
        body.driver or server.driver,
        api_port=body.api_port if body.api_port != server.api_port else None,
        api_key=body.api_key,
    )
    # #1563 — explicit null clears api_port; null for a NOT NULL column
    # is a 422. The excluded fields keep their own contracts below.
    changes = resolve_update_changes(
        body,
        clearable={"api_port"},
        non_nullable={
            "name",
            "driver",
            "host",
            "port",
            "roles",
            "status",
            "notes",
            "is_enabled",
        },
        # ``group_id`` / ``is_primary`` (#934) are NOT plain column writes —
        # each has cross-row consequences the generic loop below can't have.
        exclude={
            "api_key",
            "windows_credentials",
            "cloud_credentials",
            "group_id",
            "is_primary",
            "acknowledge_service_loss",
        },
    )
    if body.api_key is not None:
        # Issue #210 — Fernet-encrypted at rest; matches the create
        # path above. ``body.api_key == ""`` clears the column.
        changes["api_key_encrypted"] = encrypt_str(body.api_key) if body.api_key else None
    # When the user flips is_enabled, reflect it in status immediately so
    # the UI pill updates without waiting for the next 60s health-sweep
    # tick. The sweep then re-asserts on schedule.
    if body.is_enabled is not None and body.is_enabled != server.is_enabled:
        if body.is_enabled:
            # Re-enabling → transitional "syncing" state. Next sweep tick
            # will probe and set active/unreachable.
            if server.status == "disabled":
                changes["status"] = "syncing"
        else:
            changes["status"] = "disabled"
    # The stored credential belongs to the driver it was entered for (a WinRM
    # login or an API token), so a driver switch drops it instead of keeping it
    # to be sent wherever a later edit points; the new driver's is entered as
    # on create (as for DHCP servers, #5136, #5137).
    target_driver = body.driver or server.driver
    driver_switched = target_driver != server.driver
    # A credential block of a driver the server does not have is ignored: it
    # must neither count as sending the stored credential again nor change the
    # stored blob's settings. ``{}`` (clear) is honoured for any driver.
    if target_driver != "windows_dns" and body.windows_credentials not in (None, {}):
        body = body.model_copy(update={"windows_credentials": None})
    require_secret_with_destination_change(
        server,
        {
            **changes,
            "credentials": sent_server_credential(body.windows_credentials, body.cloud_credentials),
            "api_key": body.api_key,
        },
        destination=("host", "port"),
        secrets={
            "credentials": None if driver_switched else server.credentials_encrypted,
            "api_key": server.api_key_encrypted,
        },
    )
    reenabled = body.is_enabled is True and not server.is_enabled
    # #7379 — judged on the row as it still is: the group it leaves or is
    # disabled in. Asked for after every other refusal, before the commit.
    disabling = body.is_enabled is False and server.is_enabled
    moving = body.group_id is not None and body.group_id != server.group_id
    losses = (
        await service_loss.dns_losses(db, [server])
        if (moving or disabling) and not body.acknowledge_service_loss
        else []
    )
    before = {k: getattr(server, k, None) for k in changes}
    for k, v in changes.items():
        setattr(server, k, v)
    if reenabled:
        # #2281 — it got no record ops while disabled; make its agent
        # re-render every zone from the current records. #2654 — where the
        # agent reads dynamic zones back, the re-render waits for that read,
        # so a record a writer added on it while it was off is mirrored first.
        changes["zone_resync_ops_retired"] = await resync_after_reenable(db, server)
    elif body.is_enabled is False:
        # A re-render still owed from an earlier re-enable is owed again,
        # from the next one; nothing is done for a disabled server.
        server.zone_resync_pending_since = None

    if driver_switched and server.credentials_encrypted:
        server.credentials_encrypted = None
        changes["credentials_cleared_on_driver_switch"] = True

    # Credentials contract matches DHCP:
    #   None → leave alone, {} → clear, partial dict → decrypt-merge-reencrypt
    winrm_diff: dict[str, dict[str, Any]] = {}
    if body.windows_credentials is not None:
        if isinstance(body.windows_credentials, WindowsCredentialsInput):
            patch = body.windows_credentials.model_dump(exclude_none=True)
            if not patch:
                pass  # empty WindowsCredentialsInput — no-op
            elif (existing := readable_credentials(server.credentials_encrypted)) is not None:
                # Merge: a key the request does not carry keeps its stored
                # value, so an edit that omits the TLS settings never resets
                # them to the create defaults.
                require_secret_for_weaker_tls(
                    existing,
                    patch,
                    secret="password",
                    defaults=WINRM_TLS_DEFAULTS,
                )
                require_secret_for_new_winrm_port(existing, patch)
                before_creds = dict(existing)
                existing.update(patch)
                server.credentials_encrypted = encrypt_dict(existing)
                changes["windows_credentials_updated"] = sorted(patch.keys())
                winrm_diff = winrm_settings_diff(before_creds, existing)
            else:
                # Nothing stored, or nothing that can be read (#7296): what
                # was typed is the whole set.
                if not patch.get("username") or not patch.get("password"):
                    if server.credentials_encrypted:
                        raise unreadable_credentials("both the user name and the password")
                    raise HTTPException(
                        status_code=400,
                        detail=(
                            "First-time credentials require both username and "
                            "password (other fields are optional)."
                        ),
                    )
                patch.setdefault("transport", "ntlm")
                patch.setdefault("use_tls", False)
                patch.setdefault("verify_tls", False)
                # #426: TLS-aware port default (5986 for HTTPS WinRM).
                patch.setdefault("winrm_port", 5986 if patch.get("use_tls") else 5985)
                server.credentials_encrypted = encrypt_dict(patch)
                changes["windows_credentials_set"] = True
                winrm_diff = winrm_settings_diff(None, patch)
        elif body.windows_credentials == {}:
            server.credentials_encrypted = None
            changes["windows_credentials_cleared"] = True

    # Credentialed-driver credentials (issue #37 cloud + #810 technitium_api):
    # None → leave alone, {} → clear, non-empty dict → full replace (the modal
    # sends the complete cred set, so no partial-merge needed).
    # ``server.driver`` here is the EFFECTIVE driver (the changes loop above
    # already applied any driver change). Reject cloud_credentials on a driver
    # that doesn't take them so we never clobber a Windows server's
    # ``credentials_encrypted`` (or set a meaningless blob on bind9).
    if body.cloud_credentials is not None:
        if server.driver not in CREDENTIALED_DNS_DRIVERS:
            raise HTTPException(
                status_code=400,
                detail=(
                    "cloud_credentials is only valid for the credentialed "
                    f"agentless drivers ({', '.join(sorted(CREDENTIALED_DNS_DRIVERS))}); "
                    f"this server's driver is {server.driver!r}"
                ),
            )
        if body.cloud_credentials == {}:
            server.credentials_encrypted = None
            changes["cloud_credentials_cleared"] = True
        else:
            # MERGE over the stored blob rather than replacing it. The modal
            # tells the operator that blank fields keep their stored value,
            # and it renders every field blank on edit because credentials are
            # never returned — so a full replace meant "change the API URL"
            # silently wiped the token. Same decrypt-merge-reencrypt contract
            # the windows_credentials block above already honours.
            # Unreadable stored blob (key rotation, restore without rewrap):
            # treat the submitted set as the whole truth rather than refusing
            # the edit that would fix it.
            stored = readable_credentials(server.credentials_encrypted)
            readable = stored is not None
            merged: dict[str, Any] = stored or {}
            # The stored API token goes with the API URL it was entered for: a
            # new URL needs the token sent again in the same request.
            if "api_url" in body.cloud_credentials:
                require_secret_with_destination_change(
                    SimpleNamespace(api_url=_url_key(merged.get("api_url"))),
                    {
                        "api_url": _url_key(body.cloud_credentials.get("api_url")),
                        "api_token": body.cloud_credentials.get("api_token"),
                    },
                    destination=("api_url",),
                    secrets={"api_token": merged.get("api_token")},
                    blank_keeps=("api_token",),
                )
            patch = dict(body.cloud_credentials)
            # A null keeps the stored setting. Stored, the driver would read it
            # as "do not verify".
            if patch.get("verify_tls", True) is None:
                del patch["verify_tls"]
            require_secret_for_weaker_tls(
                merged,
                patch,
                secret="api_token",
                defaults=VERIFY_TLS_DEFAULTS,
            )
            merged.update(patch)
            if server.credentials_encrypted and not readable:
                missing = [
                    f for f in get_driver(server.driver).credential_fields if not merged.get(f)
                ]
                if missing:
                    raise unreadable_credentials(", ".join(missing))
            await _validate_driver_credentials(server.driver, merged)
            server.credentials_encrypted = encrypt_dict(merged)
            changes["cloud_credentials_set"] = True

    # ── #934 group move ───────────────────────────────────────────────
    # Deliberately AFTER the setattr loop: a payload that renames and moves
    # in one request must have its name collision checked against the NEW
    # name, and its driver homogeneity against the NEW driver.
    move_result = None
    if body.group_id is not None and body.group_id != server.group_id:
        target_group = await _require_group(body.group_id, db)
        try:
            move_result = await move_server_to_group(db, server, target_group)
        except ServerMoveError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        if move_result is not None:
            changes["group_id"] = str(move_result.new_group_id)

    # ── #934 explicit primary designation ─────────────────────────────
    # Runs after the move so "put it in that group and make it primary" is
    # one request, and so the demotion sweep targets the group the server
    # ends up in rather than the one it left.
    if body.is_primary is not None and body.is_primary != server.is_primary:
        # Read without a flush and demoted through the session, so that every
        # row this request changes is written in the one flush that also takes
        # the audit-chain lock and the group's rows (#6855). An UPDATE of its
        # own had the old primary's row in hand when it asked for those.
        with db.no_autoflush:
            others = (
                await db.scalars(
                    select(DNSServer).where(
                        DNSServer.group_id == server.group_id,
                        DNSServer.id != server.id,
                        DNSServer.is_primary.is_(True),
                    )
                )
            ).all()
        if body.is_primary:
            for other in others:
                other.is_primary = False
            server.is_primary = True
        else:
            # Clearing the LAST primary would not stick: since #2276 the
            # write path stands in the election's pick and the 60 s beat
            # sweep re-stamps the flag — very likely on this same server, the
            # oldest. Refuse, and point at the operation that does what the
            # operator means: promote a replacement, which demotes this one.
            if not others:
                raise HTTPException(
                    status_code=422,
                    detail=(
                        "This is the only primary in its group, and a group without "
                        "one has a primary re-elected automatically within a minute, "
                        "so clearing it would not stick. Mark another server in the "
                        "group as primary instead — that demotes this one."
                    ),
                )
            server.is_primary = False
        changes["is_primary"] = server.is_primary

    if losses:
        raise service_loss.refusal(losses, disabled=not moving)

    # #7155 — a waiting zone delete follows replaced credentials only where they
    # reach the same copy. A server that left the group is sent none anyway.
    if is_agentless(server.driver) and move_result is None:
        await agentless_held.vouch_waiting_deletes(db, was, server)

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="update",
            resource_type="dns_server",
            resource_id=str(server.id),
            resource_display=server.name,
            **_server_audit_kwargs(before, changes, move_result, winrm_diff),
            result="success",
        )
    )
    collect_wake(dns_group_channel(server.group_id), dns_server_channel(server.id))
    await db.commit()
    await db.refresh(server)
    response = ServerResponse.from_model(server)
    if move_result is not None or "driver" in changed_keys(before, changes):
        warning = await unapplied_blocklist_warning(
            db, current_user, await _require_group(server.group_id, db), server.driver
        )
        response.move_warnings = [warning] if warning else []
    return response


@router.delete(
    "/groups/{group_id}/servers/{server_id}",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=ServerResponse,
)
async def delete_server(
    group_id: uuid.UUID, server_id: uuid.UUID, db: DB, current_user: SuperAdmin
) -> ServerResponse:
    """Start deleting a server; a worker finishes it (#4173).

    The cascade over a server's query log, bundles and record ops used to run
    inside this request, minutes long on a big install. Now the row is marked
    ``removing`` (its agent is refused, the UI shows "Removing…"), and the
    ``dns_server_removal`` task deletes the rest in batches and the row last.
    Answers 202, not 204; a client that treats any 2xx as success is unaffected.
    If the enqueue is lost, a sweep starts the task some minutes later (#6943),
    and so does calling this again on a server already being removed.
    """
    server = await _require_server(group_id, server_id, db)
    if server.removing_at is None:
        # #2276 — deleting the primary elects a successor in the same
        # transaction, the way the #934 move does. A group left without one
        # used to drop every later record write before the agent fan-out,
        # behind a 200.
        elected = await mark_removing(db, [server])
        db.add(
            AuditLog(
                user_id=current_user.id,
                user_display_name=current_user.display_name,
                auth_source=current_user.auth_source,
                action="delete",
                resource_type="dns_server",
                resource_id=str(server.id),
                resource_display=server.name,
                new_value=(
                    {"primary_elected": str(elected[0].id), "primary_elected_name": elected[0].name}
                    if elected
                    else None
                ),
                result="success",
            )
        )
        await db.commit()
        await db.refresh(server)
    await start_removals([server.id])
    return ServerResponse.from_model(server)


# ── Agent approval (spatiumddi#1121) ────────────────────────────────────────


@router.post(
    "/groups/{group_id}/servers/{server_id}/approve",
    response_model=ServerResponse,
)
async def approve_server(
    group_id: uuid.UUID,
    server_id: uuid.UUID,
    db: DB,
    current_user: SuperAdmin,
) -> ServerResponse:
    """Clear the agent-approval hold on this DNS server.

    With ``DNS_REQUIRE_AGENT_APPROVAL=true`` the register path holds an agent
    whose fingerprint changed at ``pending_approval`` (a wiped agent volume
    legitimately produces a new fingerprint — see ``agent_register`` in
    ``dns/agents.py``). While held, the agent's config long-poll answers
    ``{"pending_approval": true, "etag": null}`` and never a bundle, so
    ``named`` stays deferred. This is the operator's way back in — the DNS
    twin of ``POST /dhcp/servers/{id}/approve`` — and before it existed the
    only recovery was a database write or delete-and-re-register.

    The row already carries the NEW fingerprint (register stores it while
    holding the agent), so approving accepts that identity as-is. Idempotent:
    approving an already-approved server is a 200 with the row, so a double
    click cannot fail. The wake is best-effort — a held agent re-polls on its
    own cadence and the next poll serves the bundle either way.
    """
    server = await _require_server(group_id, server_id, db)
    was_pending = server.pending_approval
    server.pending_approval = False
    if was_pending:
        # Record changes made while it was held were not queued for it, and in
        # a group without views a record change alone does not make an agent
        # that already holds the zones render them again.
        await resync_after_reenable(db, server)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="dns.server.approve",
            resource_type="dns_server",
            resource_id=str(server.id),
            resource_display=server.name,
            old_value={"pending_approval": was_pending},
            new_value={"pending_approval": False},
            result="success",
        )
    )
    collect_wake(dns_server_channel(server.id))
    await db.commit()
    await db.refresh(server)
    logger.info(
        "dns_server_approved",
        server_id=str(server.id),
        was_pending=was_pending,
        user_id=str(current_user.id),
    )
    return ServerResponse.from_model(server)


# ── Maintenance mode (issue #182) ───────────────────────────────────────────


class MaintenancePauseRequest(BaseModel):
    """Body for ``POST /dns/groups/.../servers/{id}/pause`` — reason
    is optional but strongly encouraged so the audit trail explains
    *why* an operator took a server offline."""

    reason: str | None = None


@router.post(
    "/groups/{group_id}/servers/{server_id}/pause",
    response_model=ServerResponse,
)
async def pause_server(
    group_id: uuid.UUID,
    server_id: uuid.UUID,
    body: MaintenancePauseRequest,
    db: DB,
    current_user: SuperAdmin,
) -> ServerResponse:
    """Mark this DNS server as in operator-set maintenance mode.

    Effects of the flag:
      * pending DNSRecordOp rows aren't shipped to the agent
      * heartbeat-stale alerts auto-resolve and won't re-fire
    The container itself isn't stopped from this endpoint — the
    appliance supervisor handles that when wired (see #182 design);
    docker / k8s operators stop the container however they normally
    would. The flag silences the noise about it.
    """
    server = await _require_server(group_id, server_id, db)
    was_paused = server.maintenance_mode
    server.maintenance_mode = True
    if not was_paused:
        server.maintenance_started_at = datetime.now(UTC)
    if body.reason is not None:
        server.maintenance_reason = body.reason.strip() or None
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action=(
                "dns.server.maintenance_entered"
                if not was_paused
                else "dns.server.maintenance_updated"
            ),
            resource_type="dns_server",
            resource_id=str(server.id),
            resource_display=server.name,
            new_value={"reason": server.maintenance_reason},
            result="success",
        )
    )
    await db.commit()
    await db.refresh(server)
    return ServerResponse.from_model(server)


@router.post(
    "/groups/{group_id}/servers/{server_id}/resume",
    response_model=ServerResponse,
)
async def resume_server(
    group_id: uuid.UUID,
    server_id: uuid.UUID,
    db: DB,
    current_user: SuperAdmin,
) -> ServerResponse:
    """Exit maintenance mode — pending ops resume shipping, alerts
    fire normally again. The operator is expected to have already
    started the container if they stopped it themselves; we don't
    dispatch a start command from here.
    """
    server = await _require_server(group_id, server_id, db)
    if not server.maintenance_mode:
        return ServerResponse.from_model(server)
    server.maintenance_mode = False
    server.maintenance_started_at = None
    server.maintenance_reason = None
    if is_agentless(server.driver):
        # #7092 — the zones held for it are due now; the retry sweep sends
        # them and the changes waiting in them.
        await resync_after_reenable(db, server)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="dns.server.maintenance_exited",
            resource_type="dns_server",
            resource_id=str(server.id),
            resource_display=server.name,
            result="success",
        )
    )
    # Resuming re-enables pending-op shipping for this server, so wake it
    # to pick up anything queued while paused. Pause itself does NOT wake.
    collect_wake(dns_server_channel(server.id))
    await db.commit()
    await db.refresh(server)
    return ServerResponse.from_model(server)


# ── Windows DNS (Path B) — WinRM helpers ────────────────────────────────────


@router.post("/test-windows-credentials", response_model=TestResult)
async def test_windows_credentials_endpoint(
    body: TestWindowsCredentialsRequest, db: DB, _user: SuperAdmin
) -> TestResult:
    """Dry-run WinRM probe — reach the host, run ``Get-DnsServerSetting``.

    Two modes (mirrors the DHCP-side endpoint):
      * **Pre-save** (create/edit form) — pass plaintext ``credentials``
        and the typed ``host``. Nothing is written to the DB.
      * **Post-save** (existing server) — pass ``server_id`` only;
        stored Fernet-encrypted credentials are decrypted and used.
    """
    if body.credentials is not None:
        host = body.host
        creds = body.credentials.model_dump(exclude_none=True)
        if not creds.get("username") or not creds.get("password"):
            # Partial patch (e.g. transport-only) → merge with stored
            # credentials if a server_id was also sent, else reject as
            # ambiguous. Same behaviour as the DHCP test endpoint.
            if body.server_id is None:
                raise HTTPException(
                    status_code=400,
                    detail="Partial credentials require 'server_id' to merge with stored",
                )
            srv = await db.get(DNSServer, body.server_id)
            if srv is None:
                raise HTTPException(status_code=404, detail="Server not found")
            if not srv.credentials_encrypted:
                raise HTTPException(
                    status_code=400,
                    detail="Server has no stored credentials to merge against",
                )
            existing = stored_credentials_or_422(
                srv.credentials_encrypted, "the user name and the password"
            )
            require_secret_for_changed_connection(
                SimpleNamespace(
                    **{
                        **WINRM_TLS_DEFAULTS,
                        **existing,
                        "host": srv.host,
                        "winrm_port": winrm_port(existing),
                    }
                ),
                {**creds, "host": body.host, "winrm_port": winrm_port({**existing, **creds})},
                destination=("host", "winrm_port"),
                secrets={
                    "password": existing.get("password"),
                    "username": existing.get("username"),
                },
            )
            existing.update(creds)
            creds = existing
            host = host or srv.host
        creds.setdefault("transport", "ntlm")
        creds.setdefault("use_tls", False)
        creds.setdefault("verify_tls", False)
        # #426: HTTPS WinRM listens on 5986, not 5985 — derive from use_tls.
        creds.setdefault("winrm_port", 5986 if creds.get("use_tls") else 5985)
    elif body.server_id is not None:
        srv = await db.get(DNSServer, body.server_id)
        if srv is None:
            raise HTTPException(status_code=404, detail="Server not found")
        if not srv.credentials_encrypted:
            raise HTTPException(status_code=400, detail="Server has no stored credentials to test")
        creds = stored_credentials_or_422(
            srv.credentials_encrypted, "the user name and the password"
        )
        require_secret_for_changed_connection(
            srv,
            {"host": body.host},
            destination=("host",),
            secrets={"password": creds.get("password"), "username": creds.get("username")},
        )
        host = body.host or srv.host
    else:
        raise HTTPException(
            status_code=400,
            detail="Provide either 'credentials' (dry-run) or 'server_id' (stored)",
        )

    if not host:
        raise HTTPException(status_code=400, detail="host is required")
    ok, msg = await test_winrm_credentials(host, creds)
    return TestResult(ok=ok, message=msg)


@router.post(
    "/groups/{group_id}/servers/{server_id}/test-connection",
    response_model=TestResult,
)
async def test_server_connection(
    group_id: uuid.UUID,
    server_id: uuid.UUID,
    db: DB,
    _user: SuperAdmin,
) -> TestResult:
    """Probe a credentialed agentless server with its stored credentials.

    Answers the question an operator has immediately after saving a token:
    *did that work?* Every driver in ``CREDENTIALED_DNS_DRIVERS`` implements
    ``probe()``; before #810 nothing called it, so the answer was "wait for
    the next sync to fail".

    Read-only and never raises for an expected failure — a bad token comes
    back as ``ok=false`` with the provider's own message, which is the useful
    thing to show. Post-save only: the credentials come from the row, so
    there is no plaintext-credential mode like the Windows endpoint's
    (that one predates the encrypted-column round trip being cheap).
    """
    server = await _require_server(group_id, server_id, db)
    if server.driver not in CREDENTIALED_DNS_DRIVERS:
        raise HTTPException(
            status_code=400,
            detail=(
                f"test-connection applies to the credentialed agentless drivers "
                f"({', '.join(sorted(CREDENTIALED_DNS_DRIVERS))}); this server's "
                f"driver is {server.driver!r}. Windows DNS uses "
                f"/test-windows-credentials."
            ),
        )
    if not server.credentials_encrypted:
        raise HTTPException(status_code=400, detail="Server has no stored credentials to test")

    driver = get_driver(server.driver)
    probe = getattr(driver, "probe", None)
    if probe is None:  # pragma: no cover — every credentialed driver has one
        raise HTTPException(status_code=400, detail=f"{server.driver} has no probe")
    result = await probe(server)
    return TestResult(ok=bool(result.ok), message=str(result.message))


@router.post(
    "/groups/{group_id}/servers/{server_id}/pull-zones-from-server",
    response_model=PullZonesResult,
)
async def pull_zones_from_server(
    group_id: uuid.UUID,
    server_id: uuid.UUID,
    db: DB,
    current_user: SuperAdmin,
) -> PullZonesResult:
    """List the zones hosted on a Windows DNS server over WinRM.

    Requires ``driver='windows_dns'`` and stored credentials on the
    server row. Returns the raw zone topology as PowerShell reported it
    — caller decides what to do next (show in UI, import, reconcile).
    """
    server = await _require_server(group_id, server_id, db)
    # Zone-topology reads are supported by the agentless drivers that
    # implement ``pull_zones_from_server`` — Windows DNS (WinRM), the cloud
    # DNS drivers (provider API, #37) and technitium_api (#810). The set
    # lives in the driver registry so a new driver lands in one place; this
    # used to be two inline driver-name comparisons that had to be kept in
    # step with each other by hand.
    if not supports_topology_pull(server.driver):
        raise HTTPException(
            status_code=400,
            detail=(
                f"pull-zones is only supported on drivers that can read zone "
                f"topology ({', '.join(sorted(TOPOLOGY_PULL_DRIVERS))}); got "
                f"{server.driver!r}"
            ),
        )
    if not server.credentials_encrypted:
        raise HTTPException(
            status_code=400,
            detail=(
                "This server has no credentials configured. Add credentials on the "
                "server to enable zone topology reads."
            ),
        )

    from app.drivers.dns import get_driver  # noqa: PLC0415

    driver = get_driver(server.driver)
    try:
        zones = await driver.pull_zones_from_server(server)  # type: ignore[attr-defined]
    except Exception as exc:  # noqa: BLE001 — surface PS / WinRM errors verbatim
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="dns.server.pull_zones",
            resource_type="dns_server",
            resource_id=str(server.id),
            resource_display=server.name,
            result="success",
        )
    )
    await db.commit()
    return PullZonesResult(zones=zones)


class ZoneSyncItem(BaseModel):
    """Per-zone result entry in ``SyncFromServerResponse``."""

    zone: str
    imported: int
    pushed: int
    server_records: int
    push_errors: list[str]
    # #7309 — things to look at; not failures.
    notes: list[str] = []
    queued_for_agent: bool = False
    error: str | None = None
    # #6168 — rows stored damaged that were repaired or removed.
    repaired: int = 0


class SyncFromServerResponse(BaseModel):
    zones_attempted: int
    zones_succeeded: int
    zones_failed: int
    total_imported: int
    total_pushed: int
    # Subset of ``total_pushed`` that was queued as record ops (a large
    # agentless zone, #3817) rather than applied inline.
    total_queued: int = 0
    total_push_errors: int
    # #7436 — the sum of the items' ``repaired``.
    total_repaired: int = 0
    # Zones listed by the server over WinRM (windows_dns Path B only).
    # Empty for BIND9 and Windows DNS without credentials — the caller can
    # still act on the imported-records count.
    zones_on_server: list[str]
    # Zones present on the server but not tracked in SpatiumDDI. With
    # ``import_new_zones=True`` (the default) these are auto-created in
    # the DB before the AXFR loop runs, so records land in one pass.
    new_zones_on_server: list[str]
    zones_imported: list[str]
    # Discovered but deliberately not adopted: SpatiumDDI's own reserved
    # names, plus zones the driver reports as non-manageable (a Technitium
    # Secondary / Stub / Forwarder — #810), and names the zone-name validator
    # refuses (#4445).
    zones_skipped_system: list[str]
    # Zones present in SpatiumDDI but not on the server, that we pushed
    # over WinRM during this sync. Only populated for windows_dns+creds —
    # closes the "I created a zone in SpatiumDDI before the write-through
    # was wired up" drift loop on the first sync after the fact.
    zones_pushed_to_server: list[str] = []
    zones_push_to_server_errors: list[str] = []
    items: list[ZoneSyncItem]


class SyncJobResponse(BaseModel):
    """A server or group sync running in the worker (#5337).

    Returned by 202 from both sync endpoints and by the status routes. While
    ``status`` is ``queued`` or ``running`` the progress fields move; once it
    is ``succeeded``, ``completed_with_errors`` or ``failed`` the job is over
    and ``result`` holds the end state.
    """

    job_id: str
    kind: Literal["server", "group"]
    group_id: uuid.UUID
    server_id: uuid.UUID | None = None
    status: Literal["queued", "running", "succeeded", "completed_with_errors", "failed"]
    requested_by: str
    created_at: str
    started_at: str | None = None
    finished_at: str | None = None
    servers_total: int = 0
    servers_done: int = 0
    # The server being walked; None between servers and after the end.
    current_server: str | None = None
    # Zones of the server being walked (they restart at each server of a group).
    zones_total: int = 0
    zones_done: int = 0
    zones_failed: int = 0
    # Summed over the servers finished so far.
    total_imported: int = 0
    total_pushed: int = 0
    total_queued: int = 0
    total_push_errors: int = 0
    total_repaired: int = 0
    error: str | None = None
    # End state: ``servers_succeeded`` and one entry per server (its counts,
    # imported / pushed zones, and up to 100 failed zones).
    result: dict[str, Any] | None = None


# Windows-internal zone names we never want to auto-import. ``TrustAnchors``
# is the DNSSEC trust-anchor store; ``RootHints`` and ``Cache`` are also
# Windows internal. Anything without a dot in the name is suspicious too
# — a real DNS zone always has at least one label separator.
_WINDOWS_SYSTEM_ZONE_NAMES: frozenset[str] = frozenset(
    {"TrustAnchors", "RootHints", "Cache", ".", ""}
)


def _is_system_zone_name(name: str) -> bool:
    bare = (name or "").rstrip(".")
    if bare in _WINDOWS_SYSTEM_ZONE_NAMES:
        return True
    # No-dot "zones" like ``TrustAnchors`` were caught above; this guards
    # future weirdness without blocking single-label experimental setups
    # that operators intentionally added to their DB.
    return "." not in bare


def _infer_zone_kind(name: str, is_reverse: bool | None) -> str:
    bare = (name or "").rstrip(".").lower()
    if is_reverse:
        return "reverse"
    if bare.endswith(".in-addr.arpa") or bare.endswith(".ip6.arpa"):
        return "reverse"
    return "forward"


def _skipped_zone_label(server: DNSServer, name: str, meta: dict[str, Any]) -> str:
    """A zone Sync leaves alone, with why for the Windows zone kinds (#6164)."""
    if server.driver != "windows_dns":
        return name
    kind = str(meta.get("zone_type") or "non-primary").lower()
    return f"{name} ({kind} zone on the server)"


def _windows_primary_in_place_of(
    server: DNSServer, zone: DNSZone, meta: dict[str, Any]
) -> str | None:
    """Why the Windows server's zone of this name is not the one SpatiumDDI
    holds, or None (#7390): a primary zone where ours is a forward, stub or
    secondary one, as a version before #6170 made it. A conditional forwarder
    or a secondary zone on the server is not reported."""
    if server.driver != "windows_dns" or meta.get("zone_type") != "Primary":
        return None
    if zone.zone_type not in ("forward", "stub", "secondary"):
        return None
    does = "forwards nothing" if zone.zone_type == "forward" else "transfers nothing"
    return (
        f"the server has a primary zone of this name, which answers for these names "
        f"itself and {does}, while SpatiumDDI holds a {zone.zone_type} zone. An earlier "
        "version made such zones, empty. Look at it in DNS Manager on the server: if it "
        "holds only its SOA and NS records, delete it there and make the "
        f"{zone.zone_type} zone by hand."
    )


async def _sync_single_server(
    db: DB,
    server: DNSServer,
    current_user: CurrentUser,
    *,
    import_new_zones: bool = True,
    progress: Callable[[int, int, int], Awaitable[None]] | None = None,
) -> SyncFromServerResponse:
    """Bi-directional additive sync against a single server.

    Shared core of the per-server and group-level sync jobs
    (``app.tasks.dns_sync_job``); it never runs inside a request (#5337).
    It commits as it goes: after the zone import and push steps, and after
    every zone, so each zone's repair ops are queued (and visible to the
    agents) when they are found, and no zone row stays locked for the rest
    of the walk. A zone that raises is rolled back alone and listed in the
    result. ``progress(zones_total, zones_done, zones_failed)`` is awaited
    after each zone.

    Ordering is load-bearing:
      1. List zones on the server over WinRM (windows_dns Path B only).
      2. Import new zones server→DB if any are missing from our DB.
      3. **Push missing zones DB→server** for windows_dns+creds. Without
         this step, records queued in SpatiumDDI against a zone the
         Windows server has never heard of fail with "zone not found"
         on the first record-push — exactly the joe.com drift we hit.
      4. Run the existing bi-directional per-zone sync for records.
    """
    from app.drivers.dns import get_driver  # noqa: PLC0415
    from app.services.dns.pull_from_server import (  # noqa: PLC0415
        non_authoritative_reason,
        sync_zone_with_server,
    )

    group_id = server.group_id
    # Agentless drivers that can list zones from the authoritative side:
    # Windows DNS (WinRM Path B), the cloud DNS drivers (provider API) and
    # technitium_api (#810). Credentials are a per-ROW fact, so they stay a
    # separate conjunct — the driver-level question is answered centrally.
    topology_capable = supports_topology_pull(server.driver) and bool(server.credentials_encrypted)

    # 1. Topology discovery (Path B for Windows / REST API for the rest).
    zones_on_server: list[str] = []
    zone_meta_by_name: dict[str, dict[str, Any]] = {}
    # #1771 — a failed zone listing is not an empty server: step 3 must not
    # read "nothing on the server" and create every zone in the group.
    zone_pull_failed = False
    if topology_capable:
        try:
            discovered = await get_driver(server.driver).pull_zones_from_server(server)  # type: ignore[attr-defined]
            for z in discovered:
                name = str(z.get("name") or "").rstrip(".")
                if not name:
                    continue
                zones_on_server.append(name)
                zone_meta_by_name[name] = z
        except Exception as exc:  # noqa: BLE001 — informational, keep going
            zone_pull_failed = True
            logger.warning(
                "dns.sync_from_server.pull_zones_failed",
                server=str(server.id),
                driver=server.driver,
                error=str(exc),
            )

    existing_res = await db.execute(select(DNSZone.name).where(DNSZone.group_id == group_id))
    existing_names = {str(n).rstrip(".") for n in existing_res.scalars().all()}
    # #7084 — a zone deleted while the server was off, whose delete has not
    # been sent yet, is not a new zone to import back.
    existing_names |= await agentless_held.zones_owed_a_delete(db, server.id)
    new_zones = sorted({n for n in zones_on_server if n not in existing_names})

    # 2. Auto-import server→DB.
    zones_imported: list[str] = []
    zones_skipped_system: list[str] = []
    if import_new_zones and new_zones:
        # The server reports no zone TTL; the stored default fills the gap (#3087).
        pull_ttl = await default_zone_ttl(db, group_id)
        for name in new_zones:
            if _is_system_zone_name(name):
                zones_skipped_system.append(name)
                continue
            meta = zone_meta_by_name.get(name, {})
            # A driver may report a zone it can enumerate but that SpatiumDDI
            # must not adopt as its own — Technitium (#810) serves Secondary /
            # Stub / Forwarder zones alongside its primaries, and importing one
            # as ``zone_type="primary"`` would claim authority over a zone this
            # server only transfers or forwards. Absent key = adoptable, so
            # every other driver is unaffected.
            if meta.get("manageable") is False:
                zones_skipped_system.append(_skipped_zone_label(server, name, meta))
                continue
            is_reverse = bool(meta.get("is_reverse_lookup"))
            kind = _infer_zone_kind(name, is_reverse)
            try:
                zone = DNSZone(
                    group_id=group_id,
                    name=name if name.endswith(".") else name + ".",
                    zone_type="primary",
                    kind=kind,
                    ttl=pull_ttl,
                    refresh=ZONE_DEFAULT_REFRESH,
                    retry=ZONE_DEFAULT_RETRY,
                    expire=ZONE_DEFAULT_EXPIRE,
                    minimum=ZONE_DEFAULT_MINIMUM,
                    primary_ns="",
                    admin_email="",
                    dnssec_enabled=False,
                )
            except ValueError as exc:
                # A name the zone-name validator refuses (a Route 53 ``\057``
                # escape, an IDN label) is reported and skipped; it must not
                # abort the sync of every other zone (#4445).
                logger.warning("dns_sync_zone_name_rejected", zone=name, error=str(exc))
                zones_skipped_system.append(name)
                continue
            db.add(zone)
            await db.flush()  # column-default id must exist before the audit row reads it (#2006)
            zones_imported.append(name)
            db.add(
                AuditLog(
                    user_id=current_user.id,
                    user_display_name=current_user.display_name,
                    auth_source=current_user.auth_source,
                    action="dns.zone.auto_import_from_server",
                    resource_type="dns_zone",
                    resource_id=str(zone.id),
                    resource_display=zone.name,
                    result="success",
                    new_value={
                        "server_id": str(server.id),
                        "kind": kind,
                        "windows_zone_type": meta.get("zone_type"),
                    },
                )
            )
        if zones_imported:
            await db.commit()

    # 3. Push missing zones DB→server (topology-capable drivers only:
    #    Windows DNS over WinRM + cloud DNS via provider API).
    zones_pushed_to_server: list[str] = []
    zones_push_to_server_errors: list[str] = []
    if topology_capable and zone_pull_failed:
        zones_push_to_server_errors.append(
            "zone listing from the server failed, so no missing zone was pushed"
        )
    elif topology_capable:
        server_zone_set = {n for n in zones_on_server}
        driver = get_driver(server.driver)
        # Re-query zones after the import step so newly-imported rows
        # are excluded from the "missing on server" set automatically.
        db_zones_res = await db.execute(select(DNSZone).where(DNSZone.group_id == group_id))
        # #6157 — the zone rows are written after the loop, and before the
        # audit rows: a query or flush in the loop would hold the audit chain
        # across the next provider call, and a zone row written after that
        # lock can deadlock (#3503).
        pushed_audit: list[AuditLog] = []
        seen: list[tuple[DNSZone, str | None, bool]] = []
        for zone in db_zones_res.scalars().all():
            bare = zone.name.rstrip(".")
            if bare in server_zone_set:
                # #7390 — say it; nothing is changed on the server.
                wrong = _windows_primary_in_place_of(server, zone, zone_meta_by_name.get(bare, {}))
                if wrong is not None:
                    zones_push_to_server_errors.append(f"{bare}: {wrong}")
                seen.append((zone, None, False))
                continue
            try:
                changed = await driver.apply_zone_change(server, zone, "create")
                seen.append((zone, None, changed is not False))
                if changed is False:
                    # Already on the server (a zone the listing hid from this
                    # token): adopted, not pushed (#1771).
                    continue
                zones_pushed_to_server.append(bare)
                pushed_audit.append(
                    AuditLog(
                        user_id=current_user.id,
                        user_display_name=current_user.display_name,
                        auth_source=current_user.auth_source,
                        action="dns.zone.push_missing_to_server",
                        resource_type="dns_zone",
                        resource_id=str(zone.id),
                        resource_display=zone.name,
                        result="success",
                        new_value={"server_id": str(server.id)},
                    )
                )
            except Exception as exc:  # noqa: BLE001 — per-zone isolation
                zones_push_to_server_errors.append(f"{bare}: {exc}")
                seen.append((zone, str(exc) or type(exc).__name__, False))
                logger.warning(
                    "dns.sync_from_server.zone_push_failed",
                    server=str(server.id),
                    zone=zone.name,
                    error=str(exc),
                )
        await note_zones_seen_at_provider(db, server, seen)
        await db.flush()
        db.add_all(pushed_audit)
        await db.commit()

    # 4. Per-zone record sync.
    zones_res = await db.execute(
        select(DNSZone)
        .where(DNSZone.group_id == group_id)
        .order_by(DNSZone.name, DNSZone.view_id, DNSZone.id)
    )
    # Ids and names only: a rollback after one zone's failure expires every
    # loaded row, so each zone is re-read at its turn.
    zone_refs = [(z.id, z.name) for z in zones_res.scalars().all()]

    items: list[ZoneSyncItem] = []
    zones_succeeded = 0
    zones_done = 0
    zones_errored = 0
    total_imported = 0
    total_pushed = 0
    total_queued = 0
    total_push_errors = 0
    total_repaired = 0

    for zone_id, zone_name in zone_refs:
        zones_done += 1
        try:
            zone = await db.get(DNSZone, zone_id)
            if zone is None:  # deleted while the walk ran
                continue
            # #3758 — forward / stub zones aren't held authoritatively; skip.
            if non_authoritative_reason(zone) is not None:
                continue
            # #6164 — an earlier version imported Windows secondary, stub and
            # forwarder zones as primary. Nothing is written to or read from
            # one; deleting it here leaves it on the server.
            meta = zone_meta_by_name.get(zone.name.rstrip("."), {})
            if server.driver == "windows_dns" and meta.get("manageable") is False:
                zones_skipped_system.append(
                    _skipped_zone_label(server, zone.name.rstrip("."), meta)
                )
                continue
            # #7390 — its records are not those of the zone SpatiumDDI holds,
            # so none is read into it (step 3 has said so).
            if _windows_primary_in_place_of(server, zone, meta) is not None:
                continue
            result = await sync_zone_with_server(db, zone, apply=True, server=server)
            await db.commit()
            zones_succeeded += 1
            total_imported += result.pull.imported
            total_pushed += result.push.pushed
            if result.push.queued_for_agent:
                total_queued += result.push.pushed
            total_push_errors += len(result.push.push_errors)
            total_repaired += len(result.pull.repaired_records)
            items.append(
                ZoneSyncItem(
                    zone=zone_name.rstrip("."),
                    imported=result.pull.imported,
                    repaired=len(result.pull.repaired_records),
                    pushed=result.push.pushed,
                    server_records=result.pull.server_records,
                    push_errors=result.push.push_errors,
                    notes=result.notes,
                    queued_for_agent=result.push.queued_for_agent,
                )
            )
        except Exception as exc:  # noqa: BLE001 — per-zone isolation
            await db.rollback()
            await db.refresh(server)
            zones_errored += 1
            items.append(
                ZoneSyncItem(
                    zone=zone_name.rstrip("."),
                    imported=0,
                    pushed=0,
                    server_records=0,
                    push_errors=[],
                    error=str(exc),
                )
            )
            logger.warning(
                "dns.sync_from_server.zone_failed",
                server=str(server.id),
                zone=zone_name,
                error=str(exc),
            )
        finally:
            if progress is not None:
                await progress(len(zone_refs), zones_done, zones_errored)

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="dns.server.sync_from_server",
            resource_type="dns_server",
            resource_id=str(server.id),
            resource_display=server.name,
            result=(
                "error"
                if total_push_errors or zones_push_to_server_errors or any(i.error for i in items)
                else "success"
            ),
            new_value={
                "zones_attempted": len(zone_refs),
                "zones_succeeded": zones_succeeded,
                "zones_auto_imported": zones_imported,
                "zones_skipped_system": zones_skipped_system,
                "zones_pushed_to_server": zones_pushed_to_server,
                "zones_push_to_server_errors": zones_push_to_server_errors,
                "total_imported": total_imported,
                "total_pushed": total_pushed,
                "total_push_errors": total_push_errors,
                "total_repaired": total_repaired,
                "new_zones_on_server": new_zones,
            },
        )
    )
    await db.commit()

    return SyncFromServerResponse(
        zones_attempted=len(zone_refs),
        zones_succeeded=zones_succeeded,
        zones_failed=len(zone_refs) - zones_succeeded,
        total_imported=total_imported,
        total_pushed=total_pushed,
        total_queued=total_queued,
        total_push_errors=total_push_errors,
        total_repaired=total_repaired,
        zones_on_server=sorted(set(zones_on_server)),
        new_zones_on_server=new_zones,
        zones_imported=zones_imported,
        zones_skipped_system=zones_skipped_system,
        zones_pushed_to_server=zones_pushed_to_server,
        zones_push_to_server_errors=zones_push_to_server_errors,
        items=items,
    )


async def _start_sync_job(
    db: DB,
    group_id: uuid.UUID,
    server: DNSServer | None,
    current_user: User,
    import_new_zones: bool,
) -> SyncJobResponse:
    """Claim the group, audit the start, enqueue the task, answer at once (#5337).

    A group runs one sync at a time, started for one server or for all of
    them; a second start answers 409 naming the running job. The audit row is
    committed before the task is enqueued.
    """
    from app.services.dns import sync_job as sj  # noqa: PLC0415
    from app.tasks.dns_sync_job import run_sync_job  # noqa: PLC0415

    job = sj.new_job(
        group_id=group_id,
        server_id=server.id if server is not None else None,
        import_new_zones=import_new_zones,
        requested_by=current_user.display_name,
    )
    start_action = (
        "dns.server.sync_from_server.start"
        if server is not None
        else "dns.group.sync_with_servers.start"
    )
    store = sj.SyncJobStore()
    claimed = False
    try:
        holder = await store.claim(group_id, job["job_id"])
        if holder is not None:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"A sync of this server group is already running (job {holder}); "
                    f"follow it at GET /dns/groups/{group_id}/sync-jobs/{holder}"
                ),
            )
        claimed = True
        await store.save(job)
        db.add(
            AuditLog(
                user_id=current_user.id,
                user_display_name=current_user.display_name,
                auth_source=current_user.auth_source,
                action=start_action,
                resource_type="dns_server" if server is not None else "dns_server_group",
                resource_id=str(server.id if server is not None else group_id),
                resource_display=server.name if server is not None else str(group_id),
                result="success",
                new_value={"job_id": job["job_id"], "import_new_zones": import_new_zones},
            )
        )
        await db.commit()
        try:
            await dispatch(
                run_sync_job,
                job["job_id"],
                str(group_id),
                str(server.id) if server is not None else None,
                import_new_zones,
                {
                    "id": str(current_user.id),
                    "display_name": current_user.display_name,
                    "auth_source": current_user.auth_source,
                },
            )
        except Exception as exc:  # noqa: BLE001 — the job never started
            logger.exception("dns_sync_job_enqueue_failed", job_id=job["job_id"])
            # The start row is committed; say the sync never ran.
            db.add(
                AuditLog(
                    user_id=current_user.id,
                    user_display_name=current_user.display_name,
                    auth_source=current_user.auth_source,
                    action=start_action,
                    resource_type="dns_server" if server is not None else "dns_server_group",
                    resource_id=str(server.id if server is not None else group_id),
                    resource_display=server.name if server is not None else str(group_id),
                    result="error",
                    new_value={"job_id": job["job_id"], "error": "could not enqueue the sync"},
                )
            )
            await db.commit()
            job.update(status=sj.FAILED, error="could not enqueue", finished_at=sj.now_iso())
            await store.save(job)
            raise HTTPException(
                status_code=503, detail="Could not start the sync; retry shortly"
            ) from exc
        claimed = False  # the task owns the claim now and releases it
    except sj.SyncJobStoreUnavailable as exc:
        raise HTTPException(status_code=503, detail="Sync job store unavailable") from exc
    finally:
        if claimed:
            await store.release(group_id, job["job_id"])
        await store.aclose()
    return SyncJobResponse(**job)


@router.post(
    "/groups/{group_id}/servers/{server_id}/sync-from-server",
    response_model=SyncJobResponse,
    status_code=202,
)
async def sync_server_from_server(
    group_id: uuid.UUID,
    server_id: uuid.UUID,
    db: DB,
    current_user: SuperAdmin,
    import_new_zones: bool = True,
) -> SyncJobResponse:
    """Start a bi-directional sync with a single server. See ``_sync_single_server``.

    Answers 202 with the job at once; the zones are walked in the worker, each
    committed as it is done, so a group of any size neither times out nor
    holds one transaction (#5337). Follow it with
    ``GET /groups/{group_id}/sync-jobs/{job_id}``. 409 while a sync of the
    group is already running.
    """
    server = await _require_server(group_id, server_id, db)
    return await _start_sync_job(db, group_id, server, current_user, import_new_zones)


@router.post(
    "/groups/{group_id}/sync-with-servers",
    response_model=SyncJobResponse,
    status_code=202,
)
async def sync_group_with_servers(
    group_id: uuid.UUID,
    db: DB,
    current_user: SuperAdmin,
    import_new_zones: bool = True,
) -> SyncJobResponse:
    """Start a bi-directional sync against every enabled server in a group.

    Answers 202 with the job at once (see ``sync_server_from_server``); the
    job walks the servers one after another. Per-server failure is isolated
    — a bad DC doesn't abort the sync for the other DCs in the group — and
    the job's ``result`` carries a per-server breakdown.

    The same write-through contract applies: windows_dns+creds servers
    get their missing zones auto-pushed from SpatiumDDI, so zones
    created here before credentials landed still converge on this click.
    """
    await _require_group(group_id, db)
    return await _start_sync_job(db, group_id, None, current_user, import_new_zones)


@router.get("/groups/{group_id}/sync-job", response_model=SyncJobResponse | None)
async def get_active_sync_job(
    group_id: uuid.UUID, db: DB, current_user: SuperAdmin
) -> SyncJobResponse | None:
    """The group's running sync, or null. Lets a console that was closed
    mid-sync find the job again."""
    from app.services.dns import sync_job as sj  # noqa: PLC0415

    await _require_group(group_id, db)
    store = sj.SyncJobStore()
    try:
        job = await store.active(group_id)
    except sj.SyncJobStoreUnavailable as exc:
        raise HTTPException(status_code=503, detail="Sync job store unavailable") from exc
    finally:
        await store.aclose()
    return SyncJobResponse(**job) if job is not None else None


@router.get("/groups/{group_id}/sync-jobs/{job_id}", response_model=SyncJobResponse)
async def get_sync_job(
    group_id: uuid.UUID, job_id: str, db: DB, current_user: SuperAdmin
) -> SyncJobResponse:
    """Progress and end state of a server / group sync job (#5337).

    A job is kept for a week after it last changed; after that, or for an id
    that belongs to another group, 404.
    """
    from app.services.dns import sync_job as sj  # noqa: PLC0415

    await _require_group(group_id, db)
    store = sj.SyncJobStore()
    try:
        job = await store.load_current(job_id)
    except sj.SyncJobStoreUnavailable as exc:
        raise HTTPException(status_code=503, detail="Sync job store unavailable") from exc
    finally:
        await store.aclose()
    if job is None or job["group_id"] != str(group_id):
        raise HTTPException(status_code=404, detail="Sync job not found")
    return SyncJobResponse(**job)


# ── Incremental record push (per DNS_AGENT.md §3) ──────────────────────────
#
# The control plane records the intent (serial bump + last_pushed_at) and
# returns 202. Actual loopback nsupdate to ``named`` happens inside the
# agent when it pulls the ConfigBundle — the control plane never speaks
# RFC 2136 over the network itself.


class ApplyRecordRequest(BaseModel):
    zone_id: uuid.UUID
    record_id: uuid.UUID
    op: str  # create | update | delete

    @field_validator("op")
    @classmethod
    def _validate_op(cls, v: str) -> str:
        if v not in {"create", "update", "delete"}:
            raise ValueError("op must be one of create|update|delete")
        return v


class ApplyRecordResponse(BaseModel):
    server_id: uuid.UUID
    zone_id: uuid.UUID
    record_id: uuid.UUID
    op: str
    target_serial: int
    accepted_at: datetime


@router.post(
    "/servers/{server_id}/apply-record",
    response_model=ApplyRecordResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def apply_record(
    server_id: uuid.UUID,
    body: ApplyRecordRequest,
    db: DB,
    current_user: SuperAdmin,
) -> ApplyRecordResponse:
    """Record a per-record push intent for a DNS server.

    The control plane bumps the zone serial, marks the zone ``last_pushed_at``
    now, and returns 202. The agent running alongside the daemon picks this up
    through its long-poll config channel and executes the matching loopback
    nsupdate via RFC 2136.
    """
    server = await db.get(DNSServer, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="DNS server not found")
    # #3688: the zone row first, as every record write takes it (#3535): the
    # serial bump below must not meet a zone delete that committed meanwhile
    # (StaleDataError) or land on a zone just moved to the trash.
    try:
        zone = await _require_zone(server.group_id, body.zone_id, db, lock="write")
    except HTTPException:
        raise HTTPException(
            status_code=404, detail="Zone not found on this server's group"
        ) from None

    if body.op != "delete":
        record = await db.get(DNSRecord, body.record_id)
        if record is None or record.zone_id != zone.id:
            raise HTTPException(status_code=404, detail="Record not found in zone")

    now = datetime.now(UTC)
    target_serial = bump_zone_serial(zone)
    zone.last_pushed_at = now
    # #3389: the zone row before the audit-chain lock (see
    # ``_replace_update_acl_rows``).
    await db.flush()

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="apply_record",
            resource_type="dns_zone",
            resource_id=str(zone.id),
            resource_display=zone.name,
            new_value={
                "server_id": str(server.id),
                "record_id": str(body.record_id),
                "op": body.op,
                "target_serial": target_serial,
            },
            result="success",
        )
    )
    await db.commit()

    return ApplyRecordResponse(
        server_id=server.id,
        zone_id=zone.id,
        record_id=body.record_id,
        op=body.op,
        target_serial=target_serial,
        accepted_at=now,
    )


# ── Server Options endpoints ────────────────────────────────────────────────


async def _collect_appliance_wakes_for_dns_group(db: DB, group_id: uuid.UUID) -> None:
    """Queue a wake for every appliance serving this DNS group (issue #50).

    The supervisor's firewall opens the group's DoT/DoH ports, so a listener
    change is a per-appliance desired-state change even though the operator
    made it on a DNS screen. Advisory only — the heartbeat re-reads the role
    assignment on its own interval regardless, so a miss here costs latency,
    never correctness.
    """
    from app.models.appliance import Appliance  # noqa: PLC0415 — avoids an import cycle

    rows = (
        (await db.execute(select(Appliance.id).where(Appliance.assigned_dns_group_id == group_id)))
        .scalars()
        .all()
    )
    if rows:
        collect_wake(*[appliance_channel(a) for a in rows])


async def _assert_encrypted_transport_sane(opts: DNSServerOptions, db: DB) -> None:
    """Validate the issue-#50 encrypted-transport knobs as a *merged* set.

    Runs against the post-mutation row rather than the request payload, so
    a two-call sequence ("set the cert" then "enable DoT") is validated the
    same as a single combined call.

    Everything here is a config that BIND would reject at load time, or a
    port bind that would fail at runtime. Catching it on the API boundary
    turns an agent that won't start into a 422 the operator can read.
    """
    if opts.dot_enabled or opts.doh_enabled or opts.doq_enabled:
        if opts.tls_certificate_id is None:
            raise HTTPException(
                422,
                "A TLS certificate is required to enable DoT, DoH or DoQ. "
                "Upload or issue one through "
                f"{certificate_store_location(settings.appliance_mode)} first.",
            )
        cert = await db.get(ApplianceCertificate, opts.tls_certificate_id)
        if cert is None:
            raise HTTPException(422, "tls_certificate_id does not match a certificate")
        if not cert.cert_pem:
            # CSR-pending row: private key + CSR exist, signed cert doesn't.
            raise HTTPException(
                422,
                f"Certificate '{cert.name}' is still awaiting a signed certificate "
                "(CSR pending) and cannot be served yet.",
            )

    # Both listeners are additive to the plain :53 one, which is always up,
    # and both bind ``any`` — so they also collide with the loopback-only
    # ports the agent hardcodes into every named.conf. Rejecting these here
    # keeps the "every path degrades to Do53" promise honest: a listener on
    # one of them would break the daemon outright, not fall back.
    for label, enabled, port in (
        ("dot_port", opts.dot_enabled, opts.dot_port),
        ("doh_port", opts.doh_enabled, opts.doh_port),
    ):
        if not enabled:
            continue
        reason = _RESERVED_DNS_PORTS.get(port)
        if reason:
            raise HTTPException(422, f"{label} cannot be {port} — {reason}")

    if opts.dot_enabled and opts.doh_enabled and opts.dot_port == opts.doh_port:
        raise HTTPException(422, "dot_port and doh_port must differ")

    # DoQ (#741) is UDP where DoT/DoH are TCP, so it may legitimately share
    # a port number with DoT — 853 is the RFC-default for both. Only the
    # reserved-port check applies.
    if opts.doq_enabled:
        reason = _RESERVED_DNS_PORTS.get(opts.doq_port)
        if reason:
            raise HTTPException(422, f"doq_port cannot be {opts.doq_port} — {reason}")

    # On an appliance the frontend already serves HTTPS on 443/80, and the
    # DNS workload runs with hostNetwork — so a listener there would fight
    # the web UI for the port. Applies to BOTH listeners: nothing stops an
    # operator putting DoT on 443. Operators on docker / k8s own their own
    # topology, so only the appliance case is refused.
    if settings.appliance_mode:
        for label, enabled, port in (
            ("dot_port", opts.dot_enabled, opts.dot_port),
            ("doh_port", opts.doh_enabled, opts.doh_port),
        ):
            if enabled and port in (80, 443):
                raise HTTPException(
                    422,
                    f"{label} {port} conflicts with the appliance web UI on this "
                    "install. Pick another port (8443 is the usual choice) and "
                    "publish it to clients via DoH bootstrap configuration.",
                )

    # Driver gates for the transports only Technitium speaks (#741).
    #
    # EVERY driver in the group has to support the setting, not merely one
    # of them — same subset semantics as ``_check_driver_gated_record_type``.
    # An "any driver matches" test would let a mixed bind9 + technitium
    # group save forward_transport="https", and bind9 would then quietly
    # keep forwarding in cleartext on :53 while the UI claimed DoH.
    drivers = set(await _group_driver_names(db, opts.group_id))
    allowed = _TRANSPORT_DRIVER_GATE.get(opts.forward_transport)
    if allowed is not None and drivers:
        incompatible = drivers - allowed
        if incompatible:
            raise HTTPException(
                422,
                f"forward_transport {opts.forward_transport!r} is not supported by "
                f"{', '.join(sorted(incompatible))} in this group. BIND9 has no "
                "client-side HTTP or QUIC transport, so it can only forward over "
                "do53 or tls — move those servers to their own group, or pick a "
                "transport every driver in this group can speak.",
            )
    if opts.allow_transfer_tls_only:
        # XoT (#3568): ``allow-transfer ... transport tls`` is served by the
        # DoT listener, so it needs DoT on, and only BIND9 renders it.
        if not opts.dot_enabled:
            raise HTTPException(
                422,
                "allow_transfer_tls_only needs DoT enabled (dot_enabled): zone transfers "
                "over TLS are served by the DoT listener",
            )
        if drivers - {"bind9"}:
            raise HTTPException(
                422,
                "allow_transfer_tls_only is rendered by BIND9 only, but this group also runs "
                f"{', '.join(sorted(drivers - {'bind9'}))}.",
            )
    if opts.doq_enabled and drivers:
        incompatible = drivers - {"technitium"}
        if incompatible:
            raise HTTPException(
                422,
                "DNS-over-QUIC is only supported by the Technitium driver, but "
                f"this group also runs {', '.join(sorted(incompatible))}.",
            )

    # Every encrypted transport needs a name, not just DoT.
    #
    # For bind9 (tls) it is what ``remote-hostname`` validates against, so
    # the requirement is conditional on verification being on. Technitium
    # validates the upstream certificate against the name unconditionally and
    # pairs it with each forwarder IP as "name (ip)" (#1764), so for a group
    # with a Technitium server the name is required for tls whatever
    # ``forward_tls_verify`` says (the agent refuses to send bare IPs over
    # Tls, since they fail wherever the certificate has no IP SAN).
    if (
        opts.forward_transport == "tls"
        and not opts.forward_tls_hostname
        and "technitium" in drivers
    ):
        raise HTTPException(
            422,
            "forward_tls_hostname is required when forwarding over TLS in a group "
            "with a Technitium server: Technitium always validates the upstream "
            "certificate, against that name. Set the provider's DoT hostname (e.g. "
            "dns.quad9.net).",
        )
    if opts.forward_transport in ("https", "quic") and not opts.forward_tls_hostname:
        raise HTTPException(
            422,
            f"forward_tls_hostname is required when forwarding over "
            f"{opts.forward_transport} — the upstream is addressed by name, not "
            "by IP. Set the provider's hostname (e.g. cloudflare-dns.com).",
        )
    if (
        opts.forward_transport == "tls"
        and opts.forward_tls_verify
        and not opts.forward_tls_hostname
    ):
        raise HTTPException(
            422,
            "forward_tls_hostname is required when forwarding over TLS with "
            "verification on — there is no name to check the upstream "
            "certificate against. Set the provider's DoT hostname (e.g. "
            "cloudflare-dns.com) or turn verification off for opportunistic DoT.",
        )

    # Forwarders drawn from upstreams that present DIFFERENT certificate
    # names cannot all validate against the group's single hostname, so at
    # least one would SERVFAIL every query (issue #877). The trap is not
    # only "Cloudflare plus Google" — a brand's filtering variants sit on
    # adjacent addresses with different names, so 1.1.1.1 alongside 1.1.1.3
    # breaks the same way while looking deliberate.
    #
    # Only checked when verification is actually on: opportunistic DoT
    # authenticates nothing, so a mixed set is odd but functional, and
    # do53 does not care at all. Unrecognised addresses are never a
    # conflict — see find_forwarder_conflict.
    if (
        opts.forward_transport in ("tls", "https", "quic")
        and opts.forward_tls_verify
        and (conflict := find_forwarder_conflict(list(opts.forwarders or [])))
    ):
        raise HTTPException(422, conflict.message)

    # Some upstreams are published for encrypted transport only and answer
    # REFUSED on plaintext 53 (Mullvad). Pointing a do53 group at one does
    # not degrade — it fails every query — so refuse the combination here
    # rather than let it look configured and resolve nothing.
    if opts.forward_transport == "do53" and (
        encrypted_only := encrypted_only_presets(list(opts.forwarders or []))
    ):
        names = ", ".join(sorted(p.name for p in encrypted_only))
        raise HTTPException(
            422,
            f"{names} only answers over an encrypted transport and returns "
            "REFUSED on plaintext port 53, so forwarding to it over do53 would "
            "fail every query. Set forward_transport to tls (with the "
            "provider's hostname), or choose an upstream that serves do53.",
        )


class ResolverPresetResponse(BaseModel):
    id: str
    name: str
    provider: str
    description: str
    ipv4: list[str]
    ipv6: list[str]
    tls_hostname: str
    filtering: str
    blocking_method: str
    requires_encrypted: bool
    homepage: str
    notes: str | None


class ResolverPresetCatalogResponse(BaseModel):
    version: str
    presets: list[ResolverPresetResponse]


@router.get("/forwarder-presets", response_model=ResolverPresetCatalogResponse)
async def get_forwarder_presets(_: CurrentUser) -> ResolverPresetCatalogResponse:
    """Curated public upstream resolvers, with the DoT hostname each one
    presents (issue #877).

    Served from the backend rather than hardcoded in the frontend so the
    API, the Copilot and any future CLI all read the same table — and so
    the same data backs the server-side conflict check that refuses a
    forwarder set spanning two certificate names.
    """
    return ResolverPresetCatalogResponse(
        version=catalog_version(),
        presets=[
            ResolverPresetResponse(
                id=p.id,
                name=p.name,
                provider=p.provider,
                description=p.description,
                ipv4=list(p.ipv4),
                ipv6=list(p.ipv6),
                tls_hostname=p.tls_hostname,
                filtering=p.filtering,
                blocking_method=p.blocking_method,
                requires_encrypted=p.requires_encrypted,
                homepage=p.homepage,
                notes=p.notes,
            )
            for p in all_presets()
        ],
    )


async def _load_options(group_id: uuid.UUID, db: DB) -> DNSServerOptions | None:
    result = await db.execute(
        select(DNSServerOptions)
        .where(DNSServerOptions.group_id == group_id)
        .options(selectinload(DNSServerOptions.trust_anchors))
    )
    return result.scalar_one_or_none()


def _default_options(group_id: uuid.UUID) -> DNSServerOptions:
    """A transient, never-persisted options row holding the column defaults,
    for a group that has no row yet. SQLAlchemy fills ``default=`` only at
    INSERT, so they are applied here by hand."""
    opts = DNSServerOptions(group_id=group_id, trust_anchors=[])
    for col in DNSServerOptions.__table__.columns:
        default = col.default
        if default is None or getattr(opts, col.key) is not None:
            continue
        if getattr(default, "is_scalar", False):
            setattr(opts, col.key, default.arg)
        elif getattr(default, "is_callable", False):
            # SQLAlchemy wraps a column default callable to take the exec context.
            setattr(opts, col.key, default.arg(None))
    return opts


async def _dnstap_capability(db: DB, group_id: uuid.UUID) -> tuple[list[str], bool]:
    """The group's BIND9 servers whose image cannot run dnstap (#5974), and
    whether that is every BIND9 server it has."""
    rows = (
        await db.execute(
            select(DNSServer.name, DNSServer.agent_lacks_dnstap)
            .where(DNSServer.group_id == group_id, DNSServer.driver == "bind9")
            .order_by(DNSServer.name)
        )
    ).all()
    lacking = [name for name, lacks in rows if lacks]
    return lacking, bool(rows) and len(lacking) == len(rows)


def _dnstap_missing_note(lacking: list[str]) -> str:
    return (
        f"dnstap does not run on {', '.join(lacking)}: the image's named is built "
        "without it (the UBI / OpenShift image)"
    )


async def _options_response(
    db: DB, group_id: uuid.UUID, opts: DNSServerOptions
) -> ServerOptionsResponse:
    out = ServerOptionsResponse.model_validate(opts)
    out.forwarder_warnings = _stored_forwarder_warnings(opts)
    # #4562: the real members, not ``_group_driver_names``' bind9 fallback: an
    # empty group has no driver that would ignore an option.
    members = (await _drivers_by_group(db, [group_id])).get(group_id, [])
    out.option_support = {
        field: OptionSupportEntry(**entry)
        for field, entry in option_support.group_support(members, opts).items()
    }
    out.options_unmanaged_note = option_support.unmanaged_note(members)
    lacking, none_can = await _dnstap_capability(db, group_id)
    stored_on = bool(opts.dnstap and opts.dnstap.get("enabled"))
    if lacking and "dnstap" not in out.option_support:
        out.option_support["dnstap"] = OptionSupportEntry(
            state=option_support.NOT_APPLIED if none_can else option_support.PARTIAL,
            drivers=[option_support.label("bind9")],
            note=_dnstap_missing_note(lacking),
            locked=none_can and not stored_on,
        )
    if out.options_unmanaged_note is None:
        out.unapplied_warnings = [
            f"{option_support.label(driver)} does not apply {warning}"
            for driver in sorted(members)
            if driver != "technitium"
            for warning in option_support.stored_warnings(driver, opts)
        ]
    if lacking and stored_on:
        out.unapplied_warnings.append(_dnstap_missing_note(lacking) + ".")
    drivers = await _group_driver_names(db, group_id)
    if opts.dnssec_validation == "yes" and not opts.trust_anchors and "bind9" in drivers:
        out.dnssec_warnings.append(
            "dnssec_validation is 'yes' but no trust anchor is configured: BIND 9.20 "
            "refuses that config, so it is rendered as 'auto' (BIND's built-in root key) "
            "until you add a trust anchor or set 'auto' here."
        )
    if "bind9" in drivers and has_static_root_anchor(opts.trust_anchors or ()):
        out.dnssec_warnings.append(
            "The root ('.') trust anchor is stored as static, which BIND refuses beside "
            "'auto' and which fails at the next root key rollover in any mode, so it is "
            "rendered as initial-key (RFC 5011). Re-add it as an initial-key anchor to "
            "make the stored row match (#3609)."
        )
    if "technitium" in drivers:
        acls = await _group_acl_definitions(db, group_id)
        out.technitium_warnings = technitium_stored_warnings(opts, acls)
        # Zone-level overrides saved before the gate (#1765).
        zones = (
            await db.execute(
                select(DNSZone.name, DNSZone.allow_transfer, DNSZone.allow_query).where(
                    DNSZone.group_id == group_id,
                    or_(DNSZone.allow_transfer.is_not(None), DNSZone.allow_query.is_not(None)),
                )
            )
        ).all()
        for name, allow_transfer, allow_query in zones:
            if allow_transfer is not None and (
                problem := technitium_transfer_problem(allow_transfer, acls)
            ):
                out.technitium_warnings.append(
                    f"zone {name}: {problem}; zone transfer is left as the daemon has it"
                )
            # #2263 — the zone's own allow_query, saved before the gate.
            if allow_query is not None and (problem := technitium_query_problem(allow_query, acls)):
                out.technitium_warnings.append(
                    f"zone {name}: {problem}; query access is left as the daemon has it"
                )
    return out


async def _group_acl_definitions(db: DB, group_id: uuid.UUID) -> dict[str, list[tuple[str, bool]]]:
    """The group's named ACLs as ``name -> [(value, negate)]``, for the
    Technitium address-match translation (#1765)."""
    rows = (
        (
            await db.execute(
                select(DNSAcl)
                .where(DNSAcl.group_id == group_id)
                .options(selectinload(DNSAcl.entries))
            )
        )
        .scalars()
        .all()
    )
    return {
        a.name: [(e.value, bool(e.negate)) for e in sorted(a.entries, key=lambda x: x.order)]
        for a in rows
    }


@router.get("/groups/{group_id}/options", response_model=ServerOptionsResponse)
async def get_options(group_id: uuid.UUID, db: DB, _: CurrentUser) -> ServerOptionsResponse:
    await _require_group(group_id, db)
    opts = await _load_options(group_id, db)
    if not opts:
        # No row yet (a group made before options were created with the group):
        # answer with the column defaults WITHOUT keeping them. A GET must not
        # write (a ``read`` token reaches it), and a persisted default row would
        # move this group's rendered config for every agent (#3302). The row is
        # built in memory and never added to the session, and ``id`` /
        # ``modified_at`` are null because no row exists; the PUT creates it
        # when the operator saves.
        opts = _default_options(group_id)
        out = await _options_response(db, group_id, opts)
        out.id = None
        return out
    return await _options_response(db, group_id, opts)


async def _validated_option_changes(
    group_id: uuid.UUID, changes: dict[str, Any], opts: Any, db: DB
) -> dict[str, Any]:
    """Validate the options about to reach named.conf (#1244).

    Only a field whose value CHANGES is checked. The options form sends
    every field on every save, so checking them all would turn a value
    stored before this gate existed into a 422 on an unrelated edit — the
    operator changing the RRL window would be told their query-log path is
    wrong, with no way to save until they fixed a field they never touched.
    A new row has no previous values, so everything on it is checked —
    ``opts`` may be ``None`` for that case (zone create, #1316).

    Raises 422 naming the field and the offending element, the same shape
    as the view and ACL validators.
    """
    acl_names, known_keys = await _group_symbol_names(group_id, db)
    cleaned: dict[str, Any] = {}
    try:
        for field, value in changes.items():
            if value is None or value == getattr(opts, field, None):
                continue
            cleaned[field] = validate_server_option(
                field, value, known_acls=acl_names, known_keys=known_keys
            )
    except ViewValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"field": exc.field, "value": exc.value, "message": str(exc)},
        ) from exc
    return cleaned


#: Zone fields written into the zone's own ``zone { … }`` statement (#1316).
#: ``forwarders`` is checked separately, and only on a BIND9 group (#1357): a
#: Technitium forward zone may carry a hostname or DoH URL there, which the
#: BIND ``ip[@port]`` grammar refuses.
_ZONE_NAMED_CONF_FIELDS = (
    "allow_query",
    "allow_transfer",
    "also_notify",
    "notify_enabled",
    "allow_update_forwarding",
)
#: Zone options only a BIND9 server applies (#3582), refused on any other driver.
_ZONE_BIND_ONLY_FIELDS = ("check_names", "max_records_per_type")


async def _validated_zone_named_conf_fields(
    group_id: uuid.UUID, changes: dict[str, Any], zone: DNSZone | None, db: DB
) -> dict[str, Any]:
    """Validate a zone's named.conf clauses before they are stored (#1316).

    The zone half of #1244: the agent renders a zone's ``allow-transfer``
    (and the control-plane template all four) verbatim into the zone
    statement, so one bad element makes BIND refuse the file and the WHOLE
    group stops converging, not just this zone.

    Zone ``forwarders`` join them on a BIND9 group (#1357), normalised to
    the ``ip@port`` wire shape, but only for a forward zone: no other type
    renders them, so a value there never reaches ``named.conf`` and stays
    accepted as before. A zone becoming a forward zone has its stored
    forwarders checked, since they start rendering then.

    On update (``zone`` given) only a changed value is checked, for the
    same reason as the options form: a value stored before this gate must
    not block an unrelated edit. Raises 422 naming the field and element.
    """
    fields = {
        k: v
        for k, v in changes.items()
        if k in _ZONE_NAMED_CONF_FIELDS
        and v is not None
        and (zone is None or v != getattr(zone, k, None))
    }
    cleaned = await _validated_option_changes(group_id, fields, zone, db) if fields else {}
    # check-names / max-records-per-type are BIND zone options (#3582): no
    # other driver applies them, so a value there would be stored and ignored.
    for f in _ZONE_BIND_ONLY_FIELDS:
        v = changes.get(f)
        if v is None or (zone is not None and v == getattr(zone, f, None)):
            continue
        others = sorted(set(await _group_driver_names(db, group_id)) - {"bind9"})
        if others:
            raise HTTPException(
                422,
                f"{f} is a BIND9 zone option. This group has a "
                f"{', '.join(others)} server, which cannot apply it. "
                "Move that server to its own group, or leave the field empty.",
            )
    if (
        "allow_transfer" in cleaned
        and "technitium" in await _group_driver_names(db, group_id)
        and (
            problem := technitium_transfer_problem(
                cleaned["allow_transfer"], await _group_acl_definitions(db, group_id)
            )
        )
    ):
        raise HTTPException(
            422,
            "This group has a Technitium server, which cannot apply this zone's "
            f"{problem}. Move the Technitium server to its own group, or use addresses, "
            "'!' exclusions, 'key <name>' on its own, or a defined ACL.",
        )
    # The zone's own allow_query (#2263): the Technitium agent applies it as
    # the zone's ``queryAccess``, through the same translation as the group's
    # list (#1763), and leaves the zone as the daemon has it when an element
    # has no equivalent — which, for a zone meant to be restricted, means
    # left open. Refused here rather than stored and ignored.
    if (
        "allow_query" in cleaned
        and "technitium" in await _group_driver_names(db, group_id)
        and (
            problem := technitium_query_problem(
                cleaned["allow_query"], await _group_acl_definitions(db, group_id)
            )
        )
    ):
        raise HTTPException(
            422,
            "This group has a Technitium server, which cannot apply this zone's "
            f"{problem}. Move the Technitium server to its own group, or use addresses, "
            "'!' exclusions, 'localhost' or a defined ACL.",
        )
    if (
        "also_notify" in cleaned
        and "technitium" in await _group_driver_names(db, group_id)
        and (problem := technitium_also_notify_problem(cleaned["also_notify"]))
    ):
        raise HTTPException(
            422,
            f"This group has a Technitium server, which cannot apply this zone's {problem}.",
        )
    # #3570: only the BIND9 agent renders a zone's ``allow-update-forwarding``;
    # a PowerDNS or Technitium member would store the grant and ignore it.
    if "allow_update_forwarding" in cleaned and (
        other := sorted(set(await _group_driver_names(db, group_id)) - {"bind9"})
    ):
        raise HTTPException(
            422,
            "allow_update_forwarding is applied by BIND9 only; this group has a "
            f"{', '.join(other)} server. Move that server to its own group.",
        )
    zone_type = changes.get("zone_type") or (zone.zone_type if zone is not None else None)
    # BIND's named-checkconf refuses the clause in any zone but a secondary.
    if "allow_update_forwarding" in cleaned and zone_type not in ("secondary", "slave"):
        raise HTTPException(
            422,
            "allow_update_forwarding applies to secondary zones only: it lets a "
            "secondary forward dynamic updates to its primary.",
        )
    if zone_type != "forward":
        return cleaned
    stored = list(zone.forwarders or []) if zone is not None else None
    becomes_forward = zone is not None and zone.zone_type != "forward"
    forwarders = changes.get("forwarders")
    if forwarders is None and becomes_forward:
        forwarders = stored
    if forwarders and (stored is None or becomes_forward or forwarders != stored):
        checked = await _bind9_zone_forwarders(group_id, list(forwarders), db)
        if checked is not None:
            cleaned["forwarders"] = checked
    return cleaned


async def _bind9_zone_forwarders(
    group_id: uuid.UUID, forwarders: list[str], db: DB
) -> list[str] | None:
    """Check a zone's forwarders against a BIND9 group's grammar (#1357).

    The BIND9 agent renders them into the zone's ``forwarders { … };``.
    Returns the canonical list, or ``None`` when the group runs no BIND9
    server (a Technitium zone may carry a hostname or DoH URL). An empty
    group reads as BIND9, the flagship driver, as every other driver gate
    does. Raises 422 naming the offending element.
    """
    if not forwarders or "bind9" not in await _group_driver_names(db, group_id):
        return None
    try:
        return validate_zone_forwarders(forwarders)
    except ViewValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"field": exc.field, "value": exc.value, "message": str(exc)},
        ) from exc


async def _refuse_if_alias_records_lose_resolver(group_id: uuid.UUID, db: DB) -> None:
    """422 when an options change leaves live ALIAS records with no resolver.

    A PowerDNS group expands ALIAS through its plain-DNS forwarders (#1353),
    so clearing them, or moving them to an encrypted transport, would leave
    every ALIAS record in the group answering nothing. Create refuses an
    ALIAS on such a group; this keeps the same state from being reached the
    other way round. Only the transition is checked, so a group already in
    that state (an upgrade) can still save unrelated options.
    """
    drivers = set(
        (await db.execute(select(DNSServer.driver).where(DNSServer.group_id == group_id))).scalars()
    )
    if "powerdns" not in drivers:
        return
    count = (
        await db.execute(
            select(func.count())
            .select_from(DNSRecord)
            .join(DNSZone, DNSZone.id == DNSRecord.zone_id)
            .where(DNSZone.group_id == group_id, DNSRecord.record_type == "ALIAS")
        )
    ).scalar_one()
    if count:
        raise HTTPException(
            status_code=422,
            detail=(
                f"This group serves {count} ALIAS record(s), which PowerDNS resolves "
                "through the group's plain-DNS (Do53) forwarders. Removing them, or "
                "switching forwarding to an encrypted transport, would leave those "
                "records answering nothing. Replace or delete the ALIAS records first."
            ),
        )


def _plain_port_forwarders(entries: list[str] | None) -> list[str]:
    """The entries of ``entries`` that pin port 53 (#2128).

    Compared as a number, not a string: the validator takes any digits, so
    ``1.2.3.4@053`` is stored as written and BIND reads it as port 53.
    """
    out = []
    for entry in entries or []:
        port = str(entry).partition("@")[2].strip()
        if port.isascii() and port.isdigit() and int(port) == 53:
            out.append(entry)
    return out


def _stored_forwarder_warnings(opts: DNSServerOptions) -> list[str]:
    """Stored group forwarders pinned to port 53 in an encrypted group (#2128).

    A value saved before the refusal below still renders as TLS to port 53,
    so that forwarder never answers. The renderer is left as it is on
    purpose: rendering it plain would send cleartext from a group the
    operator set to an encrypted transport, and dropping it could leave the
    group with no forwarders. It fails closed (BIND tries the other
    forwarders), and this makes it visible on the options GET.
    """
    if (opts.forward_transport or "do53") == "do53":
        return []
    return [
        f"forwarder {f!r} pins port 53 (plain DNS), but this group forwards over "
        f"{opts.forward_transport}: it is sent TLS on port 53 and never answers. "
        "Remove the port or change it to the upstream's encrypted port."
        for f in _plain_port_forwarders(opts.forwarders)
    ]


def _refuse_plain_port_forwarders_on_encrypted(
    opts: DNSServerOptions, forwarders_before: list[str], transport_before: str | None
) -> None:
    """422 a group forwarder pinned to port 53 when the group forwards encrypted (#2128).

    ``1.2.3.4@53`` rendered as ``port 53 tls …``: a TLS handshake against a
    plaintext port, which can never work. Refused rather than silently
    rendered plain, because a group that asked for DoT must not quietly send
    cleartext. Only entries the request introduces are checked (all of them
    when it switches the group to an encrypted transport), so a value stored
    before this check does not block an unrelated save.
    """
    if opts.forward_transport == "do53":
        return
    now = list(opts.forwarders or [])
    if transport_before == opts.forward_transport:
        candidates = [f for f in now if f not in forwarders_before]
    else:
        candidates = now
    bad = _plain_port_forwarders(candidates)
    if bad:
        raise HTTPException(
            422,
            f"forwarders {', '.join(repr(f) for f in bad)} pin port 53, which is plain "
            f"DNS, but this group forwards over {opts.forward_transport}: the TLS "
            "handshake would go to a port that cannot answer it. Drop the "
            "port (the transport's own default is used, 853 for tls) or set "
            "forward_transport to do53.",
        )


#: Option fields whose change also alters the appliance firewall's role
#: assignment, so the update wakes the appliance channel (#50). Shared with the
#: MCP ``update_dns_group_options`` apply.
ENCRYPTED_LISTENER_OPTION_FIELDS = (
    "dot_enabled",
    "dot_port",
    "doh_enabled",
    "doh_port",
    "doq_enabled",
    "doq_port",
    "tls_certificate_id",
)

#: Option fields where an explicit null means "clear back to the default", which
#: ``update_options`` re-injects past ``exclude_none``.
NULLABLE_OPTION_FIELDS = (
    "dnstap",
    "rrl_qps_scale",
    "tcp_clients",
    "clients_per_query",
    "max_clients_per_query",
    "recursive_clients",
    "stale_answer_ttl",
    "max_stale_ttl",
    "ixfr_from_differences",
    "max_journal_size",
    "notify_defer",
    "stale_refresh_time",
    "max_recursion_queries",
    "max_query_count",
    "dnsdist_max_qps_per_client",
    "dnsdist_dynblock_qps",
    "tls_certificate_id",
    "forward_tls_hostname",
)


async def _stage_options_update(
    group_id: uuid.UUID, body: ServerOptionsUpdate, db: DB
) -> tuple[DNSServerOptions, dict[str, Any], dict[str, Any]]:
    """Validate ``body`` against the group and stage it on the options row.

    Everything the PUT refuses (per-driver gates, transport sanity, the
    #3560 anchor rule, response logging) is decided here, so the MCP
    ``update_dns_group_options`` operation previews and applies through the
    same code. Flushes a new row but never audits or commits: the caller
    does, or rolls the session back for a dry run. Returns the row, the
    changes applied and the values they replaced.
    """
    await _require_group(group_id, db)
    # #7485 — before the row and the names are read.
    if body.model_fields_set & {*ADDRESS_MATCH_LIST_OPTIONS, "also_notify"}:
        await lock_dns_group_names(db, [group_id], exclusive=False)
    opts = await _load_options(group_id, db)
    stored_opts = opts
    if not opts:
        opts = DNSServerOptions(group_id=group_id)
        db.add(opts)
        await db.flush()  # column-default id must exist before the audit row reads it (#2006)

    changes = body.model_dump(exclude_none=True)
    # #1817: a blank allow_recursion means "the default", not "nobody". An
    # empty list would render ``allow-recursion { none; }`` / Technitium
    # ``Deny`` and lock every client out of recursion, which is not what
    # clearing the field in the UI looks like. ``["none"]`` is how to refuse
    # everyone.
    if "allow_recursion" in changes and not any(str(e).strip() for e in changes["allow_recursion"]):
        changes["allow_recursion"] = list(DEFAULT_ALLOW_RECURSION)
    # #3572: the same for allow_query_cache. An empty list renders
    # ``allow-query-cache { none; }`` and refuses recursion to every client,
    # while the Options box shows its empty state as the default.
    if "allow_query_cache" in changes and not any(
        str(e).strip() for e in changes["allow_query_cache"]
    ):
        changes["allow_query_cache"] = list(DEFAULT_ALLOW_QUERY_CACHE)
    # NULL is a meaningful "clear back to BIND default" for the optional RRL /
    # amplification knobs, but exclude_none drops it — so re-inject when the
    # operator explicitly sent null (mirrors the update_zone color /
    # dnssec_policy_id pattern). Without this an amplification limit can never
    # be removed via the UI/API once set (issue #146 review finding).
    # (Issue #50 — clearing the cert, to unlink it before deleting the cert
    # row, and the upstream hostname are in the list for the same reason.)
    for field in NULLABLE_OPTION_FIELDS:
        if field in body.model_fields_set and getattr(body, field) is None:
            changes[field] = None
    # #5974 — "off" on a group that never set dnstap stores nothing, so the
    # Options page's round trip of an off block is not a change on a driver
    # that has no dnstap.
    if changes.get("dnstap") and not changes["dnstap"]["enabled"] and opts.dnstap is None:
        changes["dnstap"] = None
    if await technitium_api_scope.group_is_technitium_api(db, group_id):
        technitium_api_scope.refuse_unapplied_option_changes(changes, stored_opts)
    changes.update(await _validated_option_changes(group_id, changes, opts, db))
    # #4562: an option a driver in the group does not apply is refused rather
    # than stored and ignored. ``option_support`` is the one per-driver table;
    # the blackhole (#2263), allow_query_cache (#2264), Technitium (#1763) and
    # PowerDNS recursion gates are rows of it. Transition-only: re-saving a
    # stored value, or putting an option back to a value at which it does
    # nothing, stays allowed, so a value stored before the gate does not block
    # an unrelated save. ``recursion_enabled`` defaults to on, so "off" is that
    # value where the server never recurses. A mixed group gets what every
    # driver applies. A server joining a group that already stores a value is
    # not refused here; the options response warns instead. An empty group has
    # no driver to contradict.
    for driver in sorted((await _drivers_by_group(db, [group_id])).get(group_id, [])):
        refused = option_support.refusals(driver, changes, opts)
        if driver == "technitium":
            # Value-specific limits of options Technitium applies in part.
            refused += [
                r
                for r in technitium_option_refusals(
                    changes, opts, await _group_acl_definitions(db, group_id)
                )
                if r not in refused
            ]
        if refused:
            raise HTTPException(422, option_support.refusal_message(driver, refused))
    # #5974 — switching dnstap on where no BIND9 server could run it is
    # refused; with only some of them unable, the options response says which.
    if (changes.get("dnstap") or {}).get("enabled") and not (opts.dnstap or {}).get("enabled"):
        lacking, none_can = await _dnstap_capability(db, group_id)
        if none_can:
            raise HTTPException(422, _dnstap_missing_note(lacking) + ".")
    resolver_before = alias_resolver(opts.forwarders, opts.forward_transport)
    forwarders_before = list(opts.forwarders or [])
    transport_before = opts.forward_transport
    before = {k: getattr(opts, k, None) for k in changes}
    for k, v in changes.items():
        setattr(opts, k, v)

    # #3560: BIND9 refuses ``dnssec-validation yes`` with no trust anchor.
    # Transition-only, so a row stored before this check still saves other options.
    if (
        changes.get("dnssec_validation") == "yes"
        and before.get("dnssec_validation") != "yes"
        and "bind9" in await _group_driver_names(db, group_id)
        and not await count_anchors(db, group_id)
    ):
        raise HTTPException(status_code=422, detail=NEEDS_ANCHOR_MESSAGE)
    _refuse_plain_port_forwarders_on_encrypted(opts, forwarders_before, transport_before)
    await _assert_encrypted_transport_sane(opts, db)
    if resolver_before and not alias_resolver(opts.forwarders, opts.forward_transport):
        await _refuse_if_alias_records_lose_resolver(group_id, db)
    # Response logging (#914) has nowhere to go without the query-log
    # channel: the ``responses`` category is routed to ``queries_channel``,
    # which is only defined inside the query-log block, and the agent's
    # shipper tails the file that channel writes.
    #
    # Which of the two things to do about that depends on what the caller
    # ASKED for, not on the merged row. Someone explicitly requesting the
    # impossible pair is refused, because a toggle that reports success
    # and produces no rcodes is the "configured but does nothing" failure
    # this codebase keeps finding. But someone simply turning query
    # logging off has not asked for anything impossible, and 422ing them
    # over a field they never sent would leave no single call that
    # disables query logging at all — so response logging is cleared with
    # it, which is the only coherent resulting state.
    if opts.response_log_enabled and not opts.query_log_enabled:
        if body.response_log_enabled:
            raise HTTPException(
                status_code=422,
                detail=(
                    "response_log_enabled requires query_log_enabled — response "
                    "lines are written to the query-log channel."
                ),
            )
        opts.response_log_enabled = False
        changes["response_log_enabled"] = False
    return opts, changes, before


@router.put("/groups/{group_id}/options", response_model=ServerOptionsResponse)
async def update_options(
    group_id: uuid.UUID, body: ServerOptionsUpdate, db: DB, current_user: SuperAdmin
) -> ServerOptionsResponse:
    opts, changes, before = await _stage_options_update(group_id, body, db)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="update",
            resource_type="dns_server_options",
            resource_id=str(opts.id),
            resource_display=f"options for group {group_id}",
            **audit_diff(before, changes),
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    # Issue #50 — a DoT/DoH toggle or port change also alters the supervisor's
    # role assignment (dns_encrypted_tcp_ports), and therefore the rendered
    # firewall. Without this the DNS agent re-renders within a second while
    # the firewall waits for the next heartbeat interval, leaving the listener
    # up on a port nftables still drops. Cross-cutting pattern #2: a
    # per-appliance desired-state change wakes the appliance channel too.
    if any(f in changes for f in ENCRYPTED_LISTENER_OPTION_FIELDS):
        await _collect_appliance_wakes_for_dns_group(db, group_id)
    await db.commit()
    reloaded = await _load_options(group_id, db)
    assert reloaded is not None
    return await _options_response(db, group_id, reloaded)


async def _check_trust_anchor_add(group_id: uuid.UUID, body: TrustAnchorCreate, db: DB) -> None:
    """The refusals of ``POST …/options/trust-anchors``, shared with the MCP
    ``add_dns_trust_anchor`` operation so a proposal is refused for what the
    route refuses. Raises HTTPException; writes nothing."""
    await _require_group(group_id, db)
    # #3609: a static root anchor is never right — BIND refuses it under
    # ``auto`` and it breaks at the next root key rollover under ``yes``.
    if is_root_zone(body.zone_name) and not body.is_initial_key:
        raise HTTPException(status_code=422, detail=STATIC_ROOT_ANCHOR_MESSAGE)
    # Only the BIND9 agent renders ``trust-anchors`` (#2266). Storing one for a
    # group another driver serves would be accepted and ignored.
    others = sorted(d for d in await _group_driver_names(db, group_id) if d != "bind9")
    if others:
        raise HTTPException(
            422,
            "Trust anchors are only applied by BIND9; this group has a "
            + ", ".join(others)
            + " server, which would ignore them. Use a group of BIND9 servers.",
        )


@router.post(
    "/groups/{group_id}/options/trust-anchors",
    response_model=TrustAnchorResponse,
    status_code=201,
)
async def add_trust_anchor(
    group_id: uuid.UUID, body: TrustAnchorCreate, db: DB, current_user: SuperAdmin
) -> DNSTrustAnchor:
    anchor = await _stage_trust_anchor_add(group_id, body, db, current_user)
    await db.commit()
    await db.refresh(anchor)
    return anchor


async def _stage_trust_anchor_add(
    group_id: uuid.UUID, body: TrustAnchorCreate, db: DB, current_user: User
) -> DNSTrustAnchor:
    """Refuse or add the anchor, audit it and queue the wake; the caller commits."""
    await _check_trust_anchor_add(group_id, body, db)
    result = await db.execute(select(DNSServerOptions).where(DNSServerOptions.group_id == group_id))
    opts = result.scalar_one_or_none()
    if not opts:
        opts = DNSServerOptions(group_id=group_id)
        db.add(opts)
        await db.flush()

    anchor = DNSTrustAnchor(
        **body.model_dump(),
        server_options_id=opts.id,
        added_at=datetime.now(UTC),
        added_by_user_id=current_user.id,
    )
    db.add(anchor)
    await db.flush()
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="create",
            resource_type="dns_trust_anchor",
            resource_id=str(anchor.id),
            resource_display=f"{anchor.zone_name} (key tag {anchor.key_tag})",
            new_value={
                "group_id": str(group_id),
                "zone_name": anchor.zone_name,
                "key_tag": anchor.key_tag,
                "algorithm": anchor.algorithm,
                "is_initial_key": anchor.is_initial_key,
            },
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    return anchor


async def _load_deletable_trust_anchor(
    group_id: uuid.UUID, anchor_id: uuid.UUID, db: DB
) -> DNSTrustAnchor:
    """Find the anchor and apply the refusals of ``DELETE …/trust-anchors/{id}``,
    shared with the MCP ``delete_dns_trust_anchor`` operation. Raises
    HTTPException; writes nothing."""
    await _require_group(group_id, db)
    result = await db.execute(
        select(DNSTrustAnchor)
        .join(DNSServerOptions)
        .where(DNSServerOptions.group_id == group_id, DNSTrustAnchor.id == anchor_id)
    )
    anchor = result.scalar_one_or_none()
    if not anchor:
        raise HTTPException(status_code=404, detail="Trust anchor not found")
    # #3560: removing the last anchor under ``yes`` would leave BIND9 with a
    # config it refuses to load.
    if (
        await stored_validation(db, group_id) == "yes"
        and "bind9" in await _group_driver_names(db, group_id)
        and not await count_anchors(db, group_id, exclude_id=anchor.id)
    ):
        raise HTTPException(
            status_code=422,
            detail=(
                "This is the group's last trust anchor and dnssec_validation is 'yes', "
                "which BIND9 refuses to load without one. Set dnssec_validation to 'auto' "
                "first (BIND's built-in root key), or add another trust anchor before "
                "removing this one."
            ),
        )
    return anchor


@router.delete("/groups/{group_id}/options/trust-anchors/{anchor_id}", status_code=204)
async def delete_trust_anchor(
    group_id: uuid.UUID, anchor_id: uuid.UUID, db: DB, current_user: SuperAdmin
) -> None:
    await _stage_trust_anchor_delete(group_id, anchor_id, db, current_user)
    await db.commit()


async def _stage_trust_anchor_delete(
    group_id: uuid.UUID, anchor_id: uuid.UUID, db: DB, current_user: User
) -> DNSTrustAnchor:
    """Refuse or delete the anchor, audit it and queue the wake; the caller commits."""
    anchor = await _load_deletable_trust_anchor(group_id, anchor_id, db)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="delete",
            resource_type="dns_trust_anchor",
            resource_id=str(anchor.id),
            resource_display=f"{anchor.zone_name} (key tag {anchor.key_tag})",
            old_value={
                "group_id": str(group_id),
                "zone_name": anchor.zone_name,
                "key_tag": anchor.key_tag,
                "algorithm": anchor.algorithm,
                "is_initial_key": anchor.is_initial_key,
            },
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    await db.delete(anchor)
    return anchor


# ── ACL endpoints ───────────────────────────────────────────────────────────


def _acl_query(group_id: uuid.UUID):  # type: ignore[no-untyped-def]
    return (
        select(DNSAcl)
        .where(DNSAcl.group_id == group_id)
        .options(selectinload(DNSAcl.entries))
        .order_by(DNSAcl.name)
    )


async def _load_acl(group_id: uuid.UUID, acl_id: uuid.UUID, db: DB) -> DNSAcl | None:
    result = await db.execute(
        select(DNSAcl)
        .where(DNSAcl.id == acl_id, DNSAcl.group_id == group_id)
        .options(selectinload(DNSAcl.entries))
    )
    return result.scalar_one_or_none()


async def _group_symbol_names(
    group_id: uuid.UUID, db: DB, *, exclude_acl_id: uuid.UUID | None = None
) -> tuple[frozenset[str], frozenset[str]]:
    """(ACL names, TSIG key names) an address-match-list in this group may cite.

    Both are symbols in the rendered ``named.conf``; citing one that isn't
    defined makes BIND refuse the file, which fails the entire bundle rather
    than the one statement. ``exclude_acl_id`` drops the ACL currently being
    edited, so a self-reference is reported as an undefined name at the field
    the operator is looking at rather than surfacing later as a cycle.
    """
    acl_stmt = select(DNSAcl.name).where(DNSAcl.group_id == group_id)
    if exclude_acl_id is not None:
        acl_stmt = acl_stmt.where(DNSAcl.id != exclude_acl_id)
    acl_names = frozenset((await db.execute(acl_stmt)).scalars().all())
    # Operator keys plus the group's legacy loopback key, which is a real
    # ``key {}`` in the rendered config too and so citable like any other.
    return acl_names, await group_key_names(db, group_id)


async def _assert_acl_graph_is_acyclic(group_id: uuid.UUID, db: DB) -> None:
    """Refuse a commit that would leave the group's ACLs circular.

    Per-field validation catches a *self*-reference, but not A→B→A: each
    edge is individually legal and only the pair is not. The bundle builder
    orders ACLs by dependency and raises on a cycle, so without this check
    an operator could save a config that makes every later bundle build
    fail — breaking the group long after the edit that caused it.
    """
    # ``populate_existing`` is load-bearing, not defensive. The ACL being
    # edited is already in the identity map with the entry collection it had
    # on load, and a plain SELECT hands that cached object back — so the
    # graph check would run against the PRE-edit entries and wave through
    # the very cycle the edit just created. Caught by
    # ``test_a_two_acl_cycle_is_refused_at_the_commit``.
    rows = (
        (
            await db.execute(
                select(DNSAcl)
                .where(DNSAcl.group_id == group_id)
                .options(selectinload(DNSAcl.entries))
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    try:
        order_acls_for_render(
            [
                {
                    "name": a.name,
                    "entries": [{"value": e.value, "negate": e.negate} for e in a.entries],
                }
                for a in rows
            ]
        )
    except AclCycleError as exc:
        raise HTTPException(
            status_code=422,
            detail={"field": exc.field, "value": exc.value, "message": str(exc)},
        ) from exc


#: Way out of a delete / rename refused because a zone in the Trash cites the
#: name (#4226).
_TRASHED_ZONE_HINT = (
    " A zone marked 'in the Trash' comes back with its citations on restore: purge it "
    "from Administration > Trash, or restore it and clear the citation first."
)


async def _assert_acl_is_unreferenced(
    group_id: uuid.UUID, acl: DNSAcl, db: DB, *, action: str
) -> None:
    """Refuse to delete or rename an ACL that something still cites.

    Write-time validation stops an operator *creating* a dangling
    reference. It does nothing about removing the target of one that
    already resolves — and the consequence is identical: ``named.conf``
    carries an undefined symbol, ``named-checkconf`` fails, and the agent
    declines the whole bundle, so the group stops converging rather than
    losing one statement.

    Checks every place a name can be cited: another ACL's entries, any
    view's ``match_clients`` / ``match_destinations`` / ``allow_query`` /
    ``allow_query_cache``, the group's server options (``allow_query``,
    ``allow_recursion``, …) and every zone's ``allow_query`` /
    ``allow_transfer`` / ``also_notify`` (#2283).
    """
    citing_acls = [
        a.name
        for a in (
            await db.execute(
                select(DNSAcl)
                .where(DNSAcl.group_id == group_id, DNSAcl.id != acl.id)
                .options(selectinload(DNSAcl.entries))
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
        if any(is_name_reference(e.value) == acl.name for e in a.entries)
    ]
    citing_views = [
        v.name
        for v in (await db.execute(select(DNSView).where(DNSView.group_id == group_id)))
        .scalars()
        .all()
        if any(
            is_name_reference(el) == acl.name
            for el in (
                (v.match_clients or [])
                + (v.match_destinations or [])
                + (v.allow_query or [])
                + (v.allow_query_cache or [])
            )
        )
    ]
    # The group's server options are address-match lists too, rendered
    # verbatim into ``options {}`` (allow-recursion since #1786).
    opts = (
        await db.execute(select(DNSServerOptions).where(DNSServerOptions.group_id == group_id))
    ).scalar_one_or_none()
    citing_options = (
        sorted(
            field
            for field in ADDRESS_MATCH_LIST_OPTIONS
            if any(
                is_name_reference(str(el)) == acl.name for el in getattr(opts, field, None) or []
            )
        )
        if opts is not None
        else []
    )
    # A zone in the Trash counts (#4226): its Restore brings the citation back.
    citing_zones = sorted(
        (f"{z.name} {f}", z.deleted_at is not None)
        for z in (
            await db.execute(
                select(DNSZone)
                .where(DNSZone.group_id == group_id)
                .execution_options(include_deleted=True)
            )
        )
        .scalars()
        .all()
        for f in ZONE_CITING_FIELDS
        if any(is_name_reference(str(el)) == acl.name for el in getattr(z, f) or [])
    )
    if not citing_acls and not citing_views and not citing_options and not citing_zones:
        return
    cited_by = ", ".join(
        [
            *(f"ACL '{n}'" for n in sorted(citing_acls)),
            *(f"view '{n}'" for n in sorted(citing_views)),
            *(f"server option '{n}'" for n in citing_options),
            *(f"zone '{n}'" + (" in the Trash" if t else "") for n, t in citing_zones),
        ]
    )
    hint = _TRASHED_ZONE_HINT if any(t for _n, t in citing_zones) else ""
    raise HTTPException(
        status_code=409,
        detail={
            "field": "name",
            "value": acl.name,
            "message": (
                f"Cannot {action} ACL '{acl.name}' — it is still referenced by "
                f"{cited_by}. BIND would refuse the whole server group's config "
                f"with that name undefined. Remove the references first." + hint
            ),
        },
    )


@router.get("/groups/{group_id}/acls", response_model=list[AclResponse])
async def list_acls(group_id: uuid.UUID, db: DB, _: CurrentUser) -> list[DNSAcl]:
    await _require_group(group_id, db)
    result = await db.execute(_acl_query(group_id))
    return list(result.scalars().all())


@router.post(
    "/groups/{group_id}/acls",
    response_model=AclResponse,
    status_code=201,
    dependencies=[Depends(require_permission("write", "dns_group"))],
)
async def create_acl(
    group_id: uuid.UUID, body: AclCreate, db: DB, current_user: CurrentUser
) -> DNSAcl:
    await _require_group(group_id, db)
    await lock_dns_group_names(db, [group_id], exclusive=True)  # #7485

    acl_names, key_names = await _group_symbol_names(group_id, db)
    try:
        name = validate_acl_name(body.name)
        values = validate_acl_entries(
            [e.value for e in body.entries], known_acls=acl_names, known_keys=key_names
        )
    except ViewValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"field": exc.field, "value": exc.value, "message": str(exc)},
        ) from exc

    existing = await db.execute(
        select(DNSAcl).where(DNSAcl.group_id == group_id, DNSAcl.name == name)
    )
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=409, detail="An ACL with that name already exists in this group"
        )

    acl = DNSAcl(group_id=group_id, name=name, description=body.description)
    db.add(acl)
    await db.flush()

    for e, value in zip(body.entries, values, strict=True):
        payload = e.model_dump()
        payload["value"] = value
        db.add(DNSAclEntry(acl_id=acl.id, **payload))
    await db.flush()
    await _assert_acl_graph_is_acyclic(group_id, db)

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="create",
            resource_type="dns_acl",
            resource_id=str(acl.id),
            resource_display=acl.name,
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    await db.commit()
    return await _load_acl(group_id, acl.id, db)  # type: ignore[return-value]


@router.put(
    "/groups/{group_id}/acls/{acl_id}",
    response_model=AclResponse,
    dependencies=[Depends(require_permission("write", "dns_group"))],
)
async def update_acl(
    group_id: uuid.UUID,
    acl_id: uuid.UUID,
    body: AclUpdate,
    db: DB,
    current_user: CurrentUser,
) -> DNSAcl:
    # #7485 — before the ACL is read: its name and entries are judged below.
    await lock_dns_group_names(db, [group_id], exclusive=True)
    acl = await _require_acl(group_id, acl_id, db)
    # Exclude this ACL from the citable set: an entry naming its own ACL is
    # a self-reference, and reporting it as an undefined name points at the
    # field the operator is editing.
    acl_names, key_names = await _group_symbol_names(group_id, db, exclude_acl_id=acl_id)
    changes = body.model_dump(exclude_none=True, exclude={"entries", "acknowledge_refused_clients"})
    try:
        if body.name is not None:
            changes["name"] = validate_acl_name(body.name)
        values = (
            validate_acl_entries(
                [e.value for e in body.entries],
                known_acls=acl_names,
                known_keys=key_names,
            )
            if body.entries is not None
            else []
        )
    except ViewValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"field": exc.field, "value": exc.value, "message": str(exc)},
        ) from exc
    if "name" in changes and changes["name"] != acl.name:
        # A rename orphans every reference to the OLD name, exactly as a
        # delete would.
        await _assert_acl_is_unreferenced(group_id, acl, db, action="rename")
    before = {k: getattr(acl, k, None) for k in changes}
    # #7378 — the views that cite this ACL match what its entries say.
    if body.entries is not None and not body.acknowledge_refused_clients:
        acls = await view_coverage.acl_map(db, group_id)
        views = (await view_coverage.view_lists(db, group_id)).values()
        edited = [
            (e.negate, value)
            for e, value in sorted(
                zip(body.entries, values, strict=True), key=lambda pair: pair[0].order
            )
        ]
        # A renamed ACL is unreferenced (checked above), so the old name serves.
        await view_coverage.refuse_lost_clients(
            db, group_id, (views, acls), (views, {**acls, acl.name: edited})
        )
    for k, v in changes.items():
        setattr(acl, k, v)

    if body.entries is not None:
        result = await db.execute(select(DNSAclEntry).where(DNSAclEntry.acl_id == acl.id))
        old_acl_entries = list(result.scalars().all())
        before["entries"] = [
            {"value": e.value, "negate": e.negate}
            for e in sorted(old_acl_entries, key=lambda r: r.order)
        ]
        changes["entries"] = [
            {"value": v, "negate": e.negate} for e, v in zip(body.entries, values, strict=True)
        ]
        for entry in old_acl_entries:
            await db.delete(entry)
        await db.flush()
        for e, value in zip(body.entries, values, strict=True):
            payload = e.model_dump()
            payload["value"] = value
            db.add(DNSAclEntry(acl_id=acl.id, **payload))
        await db.flush()
        await _assert_acl_graph_is_acyclic(group_id, db)

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="update",
            resource_type="dns_acl",
            resource_id=str(acl.id),
            resource_display=acl.name,
            **audit_diff(before, changes),
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    await db.commit()
    return await _load_acl(group_id, acl_id, db)  # type: ignore[return-value]


@router.delete(
    "/groups/{group_id}/acls/{acl_id}",
    status_code=204,
    dependencies=[Depends(require_permission("delete", "dns_group"))],
)
async def delete_acl(
    group_id: uuid.UUID, acl_id: uuid.UUID, db: DB, current_user: CurrentUser
) -> None:
    await lock_dns_group_names(db, [group_id], exclusive=True)  # #7485
    acl = await _require_acl(group_id, acl_id, db)
    await _assert_acl_is_unreferenced(group_id, acl, db, action="delete")
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="delete",
            resource_type="dns_acl",
            resource_id=str(acl.id),
            resource_display=acl.name,
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    await db.delete(acl)
    await db.commit()


# ── TSIG key endpoints ──────────────────────────────────────────────────────


_TSIG_ALGO_LENGTHS = {
    "hmac-sha1": 20,
    "hmac-sha224": 28,
    "hmac-sha256": 32,
    "hmac-sha384": 48,
    "hmac-sha512": 64,
}
_TSIG_NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9.\-]*[a-z0-9])?\.?$")


async def _tsig_name_refusal(
    db: AsyncSession, group_id: uuid.UUID, name: str, *, exclude_id: uuid.UUID | None = None
) -> HTTPException | None:
    """Refuse a TSIG key name that would render a second ``key {}`` for one name (#2295).

    Names are compared the way BIND does (case-folded, trailing dot dropped),
    and against the group's own generated key too. ``spatium-`` is reserved for
    that generated key.
    """
    norm = normalize_tsig_name(name)
    if norm.startswith(RESERVED_TSIG_PREFIX):
        return HTTPException(
            status_code=422,
            detail=f"TSIG key name '{name}' uses the reserved '{RESERVED_TSIG_PREFIX}' prefix "
            "(it is the group's generated key); choose another name",
        )
    group = await db.get(DNSServerGroup, group_id)
    if group is not None and normalize_tsig_name(group.tsig_key_name) == norm:
        return HTTPException(
            status_code=422,
            detail=f"TSIG key name '{name}' clashes with this group's generated key "
            f"'{group.tsig_key_name}'",
        )
    rows = (
        await db.execute(
            select(DNSTSIGKey.id, DNSTSIGKey.name).where(DNSTSIGKey.group_id == group_id)
        )
    ).all()
    for rid, rname in rows:
        if rid != exclude_id and normalize_tsig_name(rname) == norm:
            return HTTPException(
                status_code=409,
                detail=f"A TSIG key named '{rname}' already exists in this group "
                "(names are compared case-insensitively, ignoring a trailing dot)",
            )
    return None


def _generate_tsig_secret(algorithm: str) -> str:
    import base64
    import secrets

    nbytes = _TSIG_ALGO_LENGTHS.get(algorithm.lower(), 32)
    return base64.b64encode(secrets.token_bytes(nbytes)).decode("ascii")


class TSIGKeyCreate(BaseModel):
    name: str
    algorithm: str = "hmac-sha256"
    # Empty/missing secret → generate one server-side. Operator-supplied
    # secrets must already be base64.
    secret: str | None = None
    purpose: str | None = None
    notes: str = ""

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        v = v.strip().lower()
        if not _TSIG_NAME_RE.match(v):
            raise ValueError(
                "name must be a dotted-ASCII label (a-z, 0-9, '.', '-'); e.g. tsig-update.spatium.local."
            )
        return v

    @field_validator("algorithm")
    @classmethod
    def validate_algo(cls, v: str) -> str:
        v = v.strip().lower()
        if v not in _TSIG_ALGO_LENGTHS:
            raise ValueError(f"algorithm must be one of {sorted(_TSIG_ALGO_LENGTHS)}")
        return v

    @field_validator("secret")
    @classmethod
    def validate_secret(cls, v: str | None) -> str | None:
        # The secret is written verbatim into ``secret "…";`` in the agent's
        # key file, so it must be one base64 string of a usable length.
        # Empty / whitespace-only still means "generate one".
        if v is None or not v.strip():
            return None
        v = v.strip()
        if problem := tsig_secret_problem(v):
            raise ValueError(f"secret {problem}")
        return v


class TSIGKeyUpdate(BaseModel):
    name: str | None = None
    algorithm: str | None = None
    purpose: str | None = None
    notes: str | None = None
    # Accepted only so a request carrying one is refused rather than silently
    # ignored: the secret changes through /rotate, never through update.
    secret: str | None = None

    @field_validator("secret")
    @classmethod
    def refuse_secret(cls, v: str | None) -> None:
        if v is not None:
            raise ValueError("secret cannot be set on update; use the rotate action to replace it")
        return None

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str | None) -> str | None:
        if v is None:
            return v
        v = v.strip().lower()
        if not _TSIG_NAME_RE.match(v):
            raise ValueError("name must be a dotted-ASCII label")
        return v

    @field_validator("algorithm")
    @classmethod
    def validate_algo(cls, v: str | None) -> str | None:
        if v is None:
            return v
        v = v.strip().lower()
        if v not in _TSIG_ALGO_LENGTHS:
            raise ValueError(f"algorithm must be one of {sorted(_TSIG_ALGO_LENGTHS)}")
        return v


class TSIGKeyResponse(BaseModel):
    id: uuid.UUID
    group_id: uuid.UUID
    name: str
    algorithm: str
    purpose: str | None
    notes: str
    last_rotated_at: datetime | None
    created_at: datetime
    modified_at: datetime
    # Plaintext secret. Populated *only* on the create / rotate responses.
    # List + get endpoints return null so secrets never persist outside
    # postgres in plaintext.
    secret: str | None = None

    model_config = {"from_attributes": True}


class TSIGGenerateSecretResponse(BaseModel):
    algorithm: str
    secret: str


@router.get(
    "/groups/{group_id}/tsig-keys/generate-secret",
    response_model=TSIGGenerateSecretResponse,
)
async def generate_tsig_secret(
    group_id: uuid.UUID,
    db: DB,
    _: CurrentUser,
    algorithm: str = "hmac-sha256",
) -> TSIGGenerateSecretResponse:
    """Return a freshly-generated random base64 secret of the right size.

    Helper for the create-form pre-fill. No DB write — the operator can
    discard or regenerate before submitting.
    """
    await _require_group(group_id, db)
    algo = algorithm.strip().lower()
    if algo not in _TSIG_ALGO_LENGTHS:
        raise HTTPException(status_code=422, detail=f"unsupported algorithm: {algorithm}")
    return TSIGGenerateSecretResponse(algorithm=algo, secret=_generate_tsig_secret(algo))


async def _assert_tsig_key_is_unreferenced(
    group_id: uuid.UUID, key: DNSTSIGKey, db: DB, *, action: str
) -> None:
    """Refuse to rename or delete a TSIG key that something still cites (#2282).

    ``key <name>`` appears in ACL entries, view match lists, the group's
    address-match options / ``also_notify`` and zone ``allow_*`` /
    ``also_notify``; a secondary zone's per-primary ``master_options`` names
    one too (#5685). Removing the name leaves an undefined symbol:
    ``named-checkconf`` fails and the agent declines the whole bundle, so the
    group stops converging. Dynamic-update grants are not listed here — they
    hold a foreign key, not a name, and a delete reports them separately.
    """
    name = key.name
    # BIND compares key names as DNS names — case-insensitively, with or
    # without the trailing dot — so a citation of ``Foo.`` still names ``foo``.
    norm = name.rstrip(".").lower()

    def cites(elements: Any) -> bool:
        return any(
            (ref := key_reference(str(el))) is not None and ref.rstrip(".").lower() == norm
            for el in (elements or [])
        )

    cited: list[str] = []
    for a in (
        await db.execute(
            select(DNSAcl)
            .where(DNSAcl.group_id == group_id)
            .options(selectinload(DNSAcl.entries))
            .execution_options(populate_existing=True)
        )
    ).scalars():
        if cites([e.value for e in a.entries]):
            cited.append(f"ACL '{a.name}'")
    for v in (await db.execute(select(DNSView).where(DNSView.group_id == group_id))).scalars():
        for f in ("match_clients", "match_destinations", "allow_query", "allow_query_cache"):
            if cites(getattr(v, f)):
                cited.append(f"view '{v.name}' {f}")
    opts = (
        await db.execute(select(DNSServerOptions).where(DNSServerOptions.group_id == group_id))
    ).scalar_one_or_none()
    if opts is not None:
        for f in (*ADDRESS_MATCH_LIST_OPTIONS, "also_notify"):
            if cites(getattr(opts, f, None)):
                cited.append(f"server option '{f}'")
    # A zone in the Trash counts (#4226): its Restore brings the citation back.
    trashed_zone = False
    for z in (
        await db.execute(
            select(DNSZone)
            .where(DNSZone.group_id == group_id)
            .execution_options(include_deleted=True)
        )
    ).scalars():
        for f in ZONE_CITING_FIELDS:
            if cites(getattr(z, f)):
                in_trash = z.deleted_at is not None
                trashed_zone = trashed_zone or in_trash
                cited.append(f"zone '{z.name}' {f}" + (" in the Trash" if in_trash else ""))
        # A secondary / stub zone's per-primary TSIG key is held by name (#5685).
        if any(normalize_tsig_name(n) == norm for n in zone_master_key_names(z.master_options)):
            in_trash = z.deleted_at is not None
            trashed_zone = trashed_zone or in_trash
            cited.append(f"zone '{z.name}' master_options" + (" in the Trash" if in_trash else ""))
    if not cited:
        return
    raise HTTPException(
        status_code=409,
        detail={
            "field": "name",
            "value": name,
            "references": cited,
            "message": (
                f"Cannot {action} TSIG key '{name}' — it is still referenced by "
                f"{', '.join(cited)}. BIND would refuse the whole server group's "
                f"config with that key undefined. Remove the references first."
                + (_TRASHED_ZONE_HINT if trashed_zone else "")
            ),
        },
    )


@router.get("/groups/{group_id}/tsig-keys", response_model=list[TSIGKeyResponse])
async def list_tsig_keys(group_id: uuid.UUID, db: DB, _: CurrentUser) -> list[TSIGKeyResponse]:
    await _require_group(group_id, db)
    res = await db.execute(
        select(DNSTSIGKey).where(DNSTSIGKey.group_id == group_id).order_by(DNSTSIGKey.name)
    )
    keys = list(res.scalars().all())
    return [TSIGKeyResponse.model_validate(k) for k in keys]


@router.post(
    "/groups/{group_id}/tsig-keys",
    response_model=TSIGKeyResponse,
    status_code=201,
)
async def create_tsig_key(
    group_id: uuid.UUID,
    body: TSIGKeyCreate,
    db: DB,
    current_user: SuperAdmin,
) -> TSIGKeyResponse:
    """Create a TSIG key. Secret is returned in the response *exactly once*."""
    await _require_group(group_id, db)
    # #1858 — an algorithm a driver in the group cannot use is refused, not
    # installed and left to fail every signed transfer with BADKEY.
    if refusal := tsig_key_refusal(body.algorithm, await _group_driver_names(db, group_id)):
        raise HTTPException(status_code=422, detail=refusal)
    if refusal_exc := await _tsig_name_refusal(db, group_id, body.name):
        raise refusal_exc

    plaintext = body.secret.strip() if body.secret else _generate_tsig_secret(body.algorithm)
    key = DNSTSIGKey(
        group_id=group_id,
        name=body.name,
        algorithm=body.algorithm,
        secret_encrypted=encrypt_str(plaintext),
        purpose=body.purpose,
        notes=body.notes,
    )
    db.add(key)
    await db.flush()  # column-default id must exist before the audit row reads it (#2006)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="create",
            resource_type="dns_tsig_key",
            resource_id=str(key.id),
            resource_display=f"{key.name} ({key.algorithm})",
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    await db.commit()
    await db.refresh(key)
    out = TSIGKeyResponse.model_validate(key)
    out.secret = plaintext
    return out


@router.get("/groups/{group_id}/tsig-keys/{key_id}", response_model=TSIGKeyResponse)
async def get_tsig_key(
    group_id: uuid.UUID, key_id: uuid.UUID, db: DB, _: CurrentUser
) -> TSIGKeyResponse:
    key = await db.get(DNSTSIGKey, key_id)
    if key is None or key.group_id != group_id:
        raise HTTPException(status_code=404, detail="TSIG key not found")
    return TSIGKeyResponse.model_validate(key)


@router.put("/groups/{group_id}/tsig-keys/{key_id}", response_model=TSIGKeyResponse)
async def update_tsig_key(
    group_id: uuid.UUID,
    key_id: uuid.UUID,
    body: TSIGKeyUpdate,
    db: DB,
    current_user: SuperAdmin,
) -> TSIGKeyResponse:
    """Update metadata (name / algorithm / purpose / notes). Does not rotate the
    secret — use /rotate for that, since rotating returns the new secret in
    the response body."""
    if body.name is not None:
        await lock_dns_group_names(db, [group_id], exclusive=True)  # #7485
    key = await db.get(DNSTSIGKey, key_id)
    if key is None or key.group_id != group_id:
        raise HTTPException(status_code=404, detail="TSIG key not found")
    changes = body.model_dump(exclude_unset=True)
    changes.pop("secret", None)  # never a column write; see TSIGKeyUpdate
    # #1858 — only a CHANGE of algorithm is refused: re-saving a key the group
    # already holds (the form posts every field) must keep working.
    new_algo = changes.get("algorithm")
    if new_algo and new_algo != key.algorithm:
        if refusal := tsig_key_refusal(
            new_algo, await _group_driver_names(db, group_id), key=key.name
        ):
            raise HTTPException(status_code=422, detail=refusal)
    if changes.get("name") and changes["name"] != key.name:
        if refusal_exc := await _tsig_name_refusal(
            db, group_id, changes["name"], exclude_id=key_id
        ):
            raise refusal_exc
        await _assert_tsig_key_is_unreferenced(group_id, key, db, action="rename")
    before = {k: getattr(key, k, None) for k in changes}
    for k, v in changes.items():
        setattr(key, k, v)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="update",
            resource_type="dns_tsig_key",
            resource_id=str(key.id),
            resource_display=key.name,
            **audit_diff(before, changes),
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    await db.commit()
    await db.refresh(key)
    return TSIGKeyResponse.model_validate(key)


@router.post("/groups/{group_id}/tsig-keys/{key_id}/rotate", response_model=TSIGKeyResponse)
async def rotate_tsig_key(
    group_id: uuid.UUID, key_id: uuid.UUID, db: DB, current_user: SuperAdmin
) -> TSIGKeyResponse:
    """Generate a fresh secret of the same algorithm and replace the stored
    one. Returns the new secret in the response body — show it to the
    operator once and let them copy it into consuming clients."""
    key = await db.get(DNSTSIGKey, key_id)
    if key is None or key.group_id != group_id:
        raise HTTPException(status_code=404, detail="TSIG key not found")
    plaintext = _generate_tsig_secret(key.algorithm)
    key.secret_encrypted = encrypt_str(plaintext)
    key.last_rotated_at = datetime.now(UTC)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="rotate",
            resource_type="dns_tsig_key",
            resource_id=str(key.id),
            resource_display=key.name,
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    await db.commit()
    await db.refresh(key)
    out = TSIGKeyResponse.model_validate(key)
    out.secret = plaintext
    return out


@router.delete("/groups/{group_id}/tsig-keys/{key_id}", status_code=204)
async def delete_tsig_key(
    group_id: uuid.UUID, key_id: uuid.UUID, response: Response, db: DB, current_user: SuperAdmin
) -> None:
    await lock_dns_group_names(db, [group_id], exclusive=True)  # #7485
    key = await db.get(DNSTSIGKey, key_id)
    if key is None or key.group_id != group_id:
        raise HTTPException(status_code=404, detail="TSIG key not found")
    await _assert_tsig_key_is_unreferenced(group_id, key, db, action="delete")
    # The update-grant rows cascade with the key (fail-closed, but the
    # operator should hear about it).
    grants = (
        (
            await db.execute(
                select(DNSZoneUpdateAcl.zone_id).where(DNSZoneUpdateAcl.tsig_key_id == key.id)
            )
        )
        .scalars()
        .all()
    )
    if grants:
        response.headers["X-Removed-Update-Grants"] = str(len(grants))
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="delete",
            resource_type="dns_tsig_key",
            resource_id=str(key.id),
            resource_display=key.name,
            new_value={"removed_update_grants": len(grants)} if grants else None,
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    await db.delete(key)
    await db.commit()


# ── View endpoints ──────────────────────────────────────────────────────────


@router.get("/groups/{group_id}/views", response_model=list[ViewResponse])
async def list_views(group_id: uuid.UUID, db: DB, _: CurrentUser) -> list[ViewResponse]:
    await _require_group(group_id, db)
    result = await db.execute(
        select(DNSView).where(DNSView.group_id == group_id).order_by(DNSView.order, DNSView.name)
    )
    views = [ViewResponse.model_validate(v) for v in result.scalars().all()]
    if views:
        est = await group_memory_estimate(db, group_id)
        if est is not None and est.assessment.warn:
            for v in views:
                v.memory_warning = est.message
    return views


async def _validated_view_fields(
    group_id: uuid.UUID,
    body: ViewCreate | ViewUpdate,
    db: DB,
    view: DNSView | None = None,
) -> dict[str, Any]:
    """Validate the free-text halves of a view before they reach named.conf.

    ``name``, ``match_clients`` and ``match_destinations`` are interpolated
    verbatim into the rendered config (and the name additionally becomes a
    directory on the agent), so they are checked here rather than trusted.
    Until #876 these fields were API-only and effectively unvalidated; now
    that a form writes them, one typo would otherwise stop the whole
    group's config converging when the agent's ``named-checkconf`` refuses
    the bundle.

    Returns only the fields present on ``body`` — an update leaves the rest
    alone. Raises 422 naming the exact offending element.
    """
    changes: dict[str, Any] = {}
    # #7485 — held from before the names are read until the view is committed.
    await lock_dns_group_names(db, [group_id], exclusive=False)
    # Group-scoped ACLs only. Both bundle builders
    # (``services/dns/{agent_config,config_bundle}.py``) select ACLs with
    # ``group_id == server.group_id``, so a global (NULL-group) row is never
    # rendered — accepting its name here would pass validation and then
    # produce a named.conf referencing an ACL that isn't defined.
    # Shared with the ACL endpoints — one definition of "what symbols exist
    # in this group's rendered config", so the two cannot drift.
    acl_names, known_keys = await _group_symbol_names(group_id, db)
    try:
        name = getattr(body, "name", None)
        if name is not None:
            changes["name"] = validate_view_name(name)
        # ``allow_query`` / ``allow_query_cache`` (#430) land in the same
        # kind of address-match-list statement, so they get the same gate.
        for attr in (
            "match_clients",
            "match_destinations",
            "allow_query",
            "allow_query_cache",
        ):
            value = getattr(body, attr, None)
            if value is not None:
                changes[attr] = validate_address_match_list(
                    value, field=attr, known_acls=acl_names, known_keys=known_keys
                )
        if getattr(body, "forwarders", None):
            # Same grammar as the group's forwarders (#1244), in the canonical
            # ``ip[@port]`` spelling the agent splits on.
            changes["forwarders"] = validate_zone_forwarders(body.forwarders)
        # #4728 — both lists reach named.conf, so a closed grammar each.
        if getattr(body, "deny_answer_ranges", None):
            changes["deny_answer_ranges"] = answer_filter.validate_answer_ranges(
                body.deny_answer_ranges or []
            )
        if getattr(body, "deny_answer_except_from", None):
            changes["deny_answer_except_from"] = answer_filter.validate_except_from(
                body.deny_answer_except_from or []
            )
    except ViewValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"field": exc.field, "value": exc.value, "message": str(exc)},
        ) from exc
    await _check_view_forwarders(group_id, body, changes, view, db)
    await _check_view_answer_filter(group_id, body, changes, view, db)
    return changes


async def _check_view_answer_filter(
    group_id: uuid.UUID,
    body: ViewCreate | ViewUpdate,
    changes: dict[str, Any],
    view: DNSView | None,
    db: DB,
) -> None:
    """422 rebinding protection a group cannot render faithfully (#4728).

    Only BIND9 has ``deny-answer-addresses``: PowerDNS authoritative does not
    recurse, Technitium has no equivalent, and the agentless drivers write
    zones only. Turning it on in a group holding any other driver would store
    a setting that does nothing, so it is refused. Empty lists are stored as
    NULL (the preset / no exceptions). Only a change to one of the three
    fields is held to the gate, so a view stored before it stays editable.
    """
    fields = ("deny_answer_private", "deny_answer_ranges", "deny_answer_except_from")
    touched = {f for f in fields if f in body.model_fields_set}
    for f in ("deny_answer_ranges", "deny_answer_except_from"):
        if f in touched and not changes.get(f):
            changes[f] = None
    if not touched:
        return
    on = body.deny_answer_private if "deny_answer_private" in touched else None
    if on is None:
        on = bool(getattr(view, "deny_answer_private", False)) if view is not None else False
    if not on:
        return
    others = sorted(set(await _group_driver_names(db, group_id)) - {"bind9"})
    if others:
        raise HTTPException(
            422,
            "Rebinding protection is only supported by BIND9, but this group also runs "
            f"{', '.join(others)}, which has no equivalent. Move those servers to their "
            "own group, or leave it off.",
        )


async def _check_view_forwarders(
    group_id: uuid.UUID,
    body: ViewCreate | ViewUpdate,
    changes: dict[str, Any],
    view: DNSView | None,
    db: DB,
) -> None:
    """422 a view's default forwarders the group cannot render faithfully (#3523).

    Per-view forwarders are a BIND9 feature: PowerDNS, Technitium and the
    Windows / cloud drivers have no per-view forwarding, so a group holding any
    of them refuses rather than quietly serving every view the group's.
    An empty list is stored as NULL: both mean "inherit the group's".
    The transport is the view's own (do53 | tls, as BIND can speak), checked with
    the forward-zone rules: a certificate name for TLS, one name per forwarder
    set (#877), no encrypted-only upstream over do53.

    Only a change to one of the four fields is held to it, so a view stored
    before this gate stays editable.
    """
    fields = ("forwarders", "forward_policy", "forward_transport", "forward_tls_hostname")
    touched = {f for f in fields if f in body.model_fields_set}
    if "forwarders" in touched and not changes.get("forwarders"):
        changes["forwarders"] = None
    transport = getattr(body, "forward_transport", None)
    if transport is not None and transport not in ("do53", "tls"):
        raise HTTPException(
            422,
            f"A view's forward_transport must be do53 or tls, not {transport!r}: BIND9 "
            "has no client-side HTTP or QUIC transport.",
        )
    if not touched:
        return

    def effective(field: str, default: Any = None) -> Any:
        if field in changes:
            return changes[field]
        if field in body.model_fields_set:
            return getattr(body, field)
        return getattr(view, field, default) if view is not None else default

    forwarders = list(effective("forwarders") or [])
    if not forwarders:
        return
    drivers = await _group_driver_names(db, group_id)
    others = sorted(set(drivers) - {"bind9"})
    if others:
        raise HTTPException(
            422,
            f"Per-view forwarders are only supported by BIND9, but this group also runs "
            f"{', '.join(others)}, which cannot forward per view. Leave the view's "
            "forwarders empty to inherit the group's, or move those servers to their own group.",
        )
    name = effective("name") or ""
    refusal = zone_forward_transport_refusal(
        zone_name=name,
        transport=effective("forward_transport") or "do53",
        hostname=effective("forward_tls_hostname"),
        forwarders=forwarders,
        drivers=drivers,
    )
    if refusal:
        raise HTTPException(422, f"View {name!r}: {refusal}")


@router.post(
    "/groups/{group_id}/views",
    response_model=ViewResponse,
    status_code=201,
    dependencies=[Depends(require_permission("write", "dns_group"))],
)
async def create_view(
    group_id: uuid.UUID, body: ViewCreate, db: DB, current_user: CurrentUser
) -> DNSView:
    await _require_group(group_id, db)
    await _refuse_views_on_group(db, group_id)  # #4565
    payload = body.model_dump(exclude={"acknowledge_refused_clients"})
    # Validate BEFORE the duplicate check: the validator strips the name, so
    # checking ``body.name`` would let " guest" past a pre-check that "guest"
    # would have caught, and the answer would come from the DB's unique
    # violation as a generic 409 instead of the message naming the field.
    payload.update(await _validated_view_fields(group_id, body, db))
    existing = await db.execute(
        select(DNSView).where(DNSView.group_id == group_id, DNSView.name == payload["name"])
    )
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=409, detail="A view with that name already exists in this group"
        )

    if not body.acknowledge_refused_clients:
        acls = await view_coverage.acl_map(db, group_id)
        views = await view_coverage.view_lists(db, group_id)
        new = (payload["match_clients"], payload["match_destinations"])
        await view_coverage.refuse_lost_clients(
            db, group_id, (views.values(), acls), ([*views.values(), new], acls)
        )

    view = DNSView(group_id=group_id, **payload)
    db.add(view)
    await db.flush()  # column-default id must exist before the audit row reads it (#2006)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="create",
            resource_type="dns_view",
            resource_id=str(view.id),
            resource_display=view.name,
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    await db.commit()
    await db.refresh(view)
    return view


@router.put(
    "/groups/{group_id}/views/{view_id}",
    response_model=ViewResponse,
    dependencies=[Depends(require_permission("write", "dns_group"))],
)
async def update_view(
    group_id: uuid.UUID,
    view_id: uuid.UUID,
    body: ViewUpdate,
    db: DB,
    current_user: CurrentUser,
) -> DNSView:
    view = await _require_view(group_id, view_id, db)
    # #1563 — explicit null clears allow_query / allow_query_cache (null
    # = inherit server options, #430); null for a NOT NULL column is a 422.
    changes = resolve_update_changes(
        body,
        clearable={
            "allow_query",
            "allow_query_cache",
            "forwarders",
            "forward_policy",
            "forward_tls_hostname",
            "deny_answer_ranges",
            "deny_answer_except_from",
        },
        non_nullable={
            "name",
            "description",
            "match_clients",
            "match_destinations",
            "recursion",
            "order",
            "forward_transport",
            "deny_answer_private",
        },
        exclude={"acknowledge_refused_clients"},
    )
    changes.update(await _validated_view_fields(group_id, body, db, view))
    if not body.acknowledge_refused_clients and (
        {"match_clients", "match_destinations"} & changes.keys()
    ):
        acls = await view_coverage.acl_map(db, group_id)
        views = await view_coverage.view_lists(db, group_id)
        edited = (
            changes.get("match_clients", view.match_clients),
            changes.get("match_destinations", view.match_destinations),
        )
        await view_coverage.refuse_lost_clients(
            db, group_id, (views.values(), acls), ({**views, view.id: edited}.values(), acls)
        )
    before = {k: getattr(view, k, None) for k in changes}
    for k, v in changes.items():
        setattr(view, k, v)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="update",
            resource_type="dns_view",
            resource_id=str(view.id),
            resource_display=view.name,
            **audit_diff(before, changes),
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    await db.commit()
    await db.refresh(view)
    return view


@router.delete(
    "/groups/{group_id}/views/{view_id}",
    status_code=204,
    dependencies=[Depends(require_permission("delete", "dns_group"))],
)
async def delete_view(
    group_id: uuid.UUID,
    view_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
    acknowledge_blocklist_detach: bool = Query(
        default=False,
        description=(
            "Delete the view even though blocking lists are scoped to it. Their "
            "assignment to this view is removed with it; a list scoped to "
            "nothing else stops filtering anywhere."
        ),
    ),
    acknowledge_refused_clients: bool = Query(
        default=False,
        description=(
            "Delete the view although clients it alone matches are then refused "
            "by the group's other views."
        ),
    ),
) -> None:
    """Delete a view that no longer owns zones or records (#2275).

    ``view_id`` on zones and records is ``ON DELETE SET NULL``, and NULL means
    *shared*: rendered into every remaining view. Deleting a view that still
    scopes anything would therefore serve its zones and records in every
    other view (internal data answered on ``external``), and a zone with a
    same-name twin in another view would be declared twice there, which makes
    BIND refuse the whole group. So the delete is refused (409, naming them)
    until the operator moves or deletes them, including rows in the Trash,
    which keep their ``view_id`` and would come back shared on restore.

    A blocking list assigned to the view loses that assignment (the
    association row cascades); the delete asks for
    ``acknowledge_blocklist_detach=true`` rather than doing it silently.
    """
    view = await _require_view(group_id, view_id, db)
    await _assert_view_is_unowned(view, db)

    bl_rows = (
        (
            await db.execute(
                select(DNSBlockList)
                .join(
                    dns_blocklist_view_assoc,
                    dns_blocklist_view_assoc.c.blocklist_id == DNSBlockList.id,
                )
                .where(dns_blocklist_view_assoc.c.view_id == view.id)
                .options(selectinload(DNSBlockList.views), selectinload(DNSBlockList.server_groups))
                .order_by(DNSBlockList.name)
            )
        )
        .scalars()
        .all()
    )
    orphaned = [
        b.name for b in bl_rows if not b.server_groups and all(v.id == view.id for v in b.views)
    ]
    if bl_rows and not acknowledge_blocklist_detach:
        names = ", ".join(b.name for b in bl_rows)
        tail = (
            f" Of those, {', '.join(orphaned)} would be scoped to nothing and stop "
            "filtering anywhere."
            if orphaned
            else ""
        )
        raise HTTPException(
            status_code=409,
            detail=(
                f"View {view.name!r} has blocking lists scoped to it ({names}). "
                "Deleting it removes that scope, so the clients it matched are no "
                f"longer filtered by them.{tail} Re-scope them first, or delete with "
                "acknowledge_blocklist_detach=true."
            ),
        )
    if not acknowledge_refused_clients:
        acls = await view_coverage.acl_map(db, group_id)
        views = await view_coverage.view_lists(db, group_id)
        left = [lists for view_id_, lists in views.items() if view_id_ != view.id]
        await view_coverage.refuse_lost_clients(db, group_id, (views.values(), acls), (left, acls))

    guard = await RenderGuard.capture(db, group_id, None)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="delete",
            resource_type="dns_view",
            resource_id=str(view.id),
            resource_display=view.name,
            old_value=(
                {
                    "blocklists_detached": [b.name for b in bl_rows],
                    "blocklists_left_unscoped": orphaned,
                }
                if bl_rows
                else None
            ),
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    await db.delete(view)
    await guard.check(db, f"delete view {view.name!r}")
    await db.commit()


async def _assert_view_is_unowned(view: DNSView, db: DB) -> None:
    """409 while any zone or record, live or in the Trash, is scoped to ``view``."""
    zone_rows = (
        await db.execute(
            select(DNSZone.name, DNSZone.deleted_at)
            .where(DNSZone.view_id == view.id)
            .order_by(DNSZone.name)
            .execution_options(include_deleted=True)
        )
    ).all()
    rec_rows = (
        await db.execute(
            select(DNSRecord.fqdn, DNSRecord.record_type, DNSRecord.deleted_at)
            .where(DNSRecord.view_id == view.id)
            .order_by(DNSRecord.fqdn, DNSRecord.record_type)
            .execution_options(include_deleted=True)
        )
    ).all()
    if not zone_rows and not rec_rows:
        return

    def _shown(labels: list[str]) -> str:
        more = f" and {len(labels) - 5} more" if len(labels) > 5 else ""
        return ", ".join(labels[:5]) + more

    parts: list[str] = []
    if zone_rows:
        labels = [f"{n}{' (in Trash)' if d is not None else ''}" for n, d in zone_rows]
        parts.append(f"{len(zone_rows)} zone(s): {_shown(labels)}")
    if rec_rows:
        labels = [f"{f} {t}{' (in Trash)' if d is not None else ''}" for f, t, d in rec_rows]
        parts.append(f"{len(rec_rows)} record(s): {_shown(labels)}")
    raise HTTPException(
        status_code=409,
        detail=(
            f"Cannot delete view {view.name!r}: it still scopes {'; '.join(parts)}. "
            "Deleting the view would make them shared, served in every other view. "
            "Move them to another view (or the zone to another group) or delete them "
            "first; rows in the Trash must be purged or restored and moved."
        ),
    )


# ── Zone endpoints ──────────────────────────────────────────────────────────


@router.get("/groups/{group_id}/zones", response_model=list[ZoneResponse])
async def list_zones(
    group_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
    customer_id: uuid.UUID | None = None,
    tag: list[str] = Query(default_factory=list),
) -> list[ZoneResponse]:
    await _require_group(group_id, db)
    stmt = (
        select(DNSZone)
        .where(DNSZone.group_id == group_id)
        .order_by(DNSZone.name, DNSZone.view_id, DNSZone.id)
    )
    if customer_id is not None:
        stmt = stmt.where(DNSZone.customer_id == customer_id)
    stmt = apply_tag_filter(stmt, DNSZone.tags, tag)
    # SECURITY (#400 / C3 — IDOR): a dns_zone-scoped token must only enumerate
    # the zone(s) it's bound to; otherwise it could list every zone in the
    # group. No-op (None) for sessions / unscoped / wildcard-grant tokens.
    zone_ids = _zone_token_id_filter(current_user)
    if zone_ids is not None:
        stmt = stmt.where(DNSZone.id.in_(zone_ids))
    result = await db.execute(stmt)
    return await _zones_out(db, list(result.scalars().all()))


async def _assert_forward_zone_serviceable(
    group_id: uuid.UUID, zone_type: str, forwarders: list[str] | None, db: DB
) -> None:
    """Reject a forwarders-less forward zone on a Technitium group.

    BIND9 treats ``type forward;`` with no ``forwarders`` as legal — it
    falls back to the global forwarder list — so the shared ZoneCreate
    validator deliberately allows it. Technitium does not: its
    ``zones/create type=Forwarder`` requires a ``forwarder`` param, so the
    agent has nothing to send and skips the zone with a warning. Without
    this check the operator gets a 201 and a zone that silently never
    exists on the daemon, which is the same failure mode the
    secondary/stub masters check exists to prevent (issue #743).
    """
    if zone_type != "forward" or forwarders:
        return
    drivers = set(await _group_driver_names(db, group_id))
    if "technitium" in drivers:
        raise HTTPException(
            status_code=422,
            detail=(
                "a forward zone on a Technitium group requires at least one "
                "forwarder — Technitium has no global-forwarder fallback for "
                "forward zones, so the zone would never be created on the "
                "server. BIND9 groups may omit it."
            ),
        )


async def _refuse_unserved_zone_type(
    db: DB, group_id: uuid.UUID, zone_type: str, current: DNSZone | None = None
) -> None:
    """422 a zone type the group's servers cannot serve: forward / stub on
    PowerDNS (#4570), anything but primary at a hosted provider (#7086).

    PowerDNS Authoritative has no forward-zone type, so the agent logs and
    drops the zone (clients get REFUSED), and it creates a ``stub`` as a
    full ``Slave``. A hosted provider is given an ordinary zone whatever the
    type says. Refused on the transition only: a zone already stored with
    that type (``current``) stays editable and re-saveable.
    """
    if current is not None and current.zone_type == zone_type:
        return
    if zone_type == "primary":
        return
    refusal = served_zone_type_refusal(await _group_driver_names(db, group_id), zone_type)
    if refusal is not None:
        raise HTTPException(status_code=422, detail=refusal)


async def windows_zone_type_refusal(
    db: AsyncSession, group_id: uuid.UUID, zone_type: str
) -> str | None:
    """Why a new ``zone_type`` zone is refused on this group, or None (#6159).

    A Windows DNS server SpatiumDDI writes to gets primary zones only, so any
    other type would be answered there as an empty primary, or not at all.
    Without credentials the zone is only recorded. Shared with the Copilot's
    create."""
    from app.drivers.dns.windows import zone_type_refusal  # noqa: PLC0415

    refusal = zone_type_refusal(zone_type)
    if refusal is None or group_id not in await _groups_with_windows_writes(db, [group_id]):
        return None
    return refusal


async def _refuse_windows_unsupported_zone_type(
    db: DB, group_id: uuid.UUID, zone_type: str, current: DNSZone | None = None
) -> None:
    """422 :func:`windows_zone_type_refusal`, on the transition only, as for
    PowerDNS above."""
    if current is not None and current.zone_type == zone_type:
        return
    refusal = await windows_zone_type_refusal(db, group_id, zone_type)
    if refusal is not None:
        raise HTTPException(status_code=422, detail=refusal)


async def _refuse_zone_statistics(db: DB, group_id: uuid.UUID, zone_type: str) -> None:
    """422 per-zone statistics where nothing would keep them (#5974).

    Only BIND9 has ``zone-statistics``, and only for a zone it holds: a
    forward or stub zone has no counters. Refused when switching it on; a
    zone already stored with it stays editable.
    """
    if zone_type in {"forward", "stub"}:
        raise HTTPException(
            status_code=422, detail=f"a {zone_type} zone keeps no per-zone statistics"
        )
    others = sorted(d for d in await _group_driver_names(db, group_id) if d != "bind9")
    if others:
        raise HTTPException(
            status_code=422,
            detail=(
                "Per-zone statistics are kept by BIND9 only; this group has a "
                + ", ".join(others)
                + " server, which would keep none."
            ),
        )


async def _check_zone_forward_transport(
    group_id: uuid.UUID,
    changes: dict[str, Any],
    zone: DNSZone | None,
    db: DB,
) -> None:
    """422 a forward zone's upstream transport the group cannot serve (#2121).

    The transport is the zone's own setting; this checks it against the
    group's drivers and the zone's own forwarders. Only a forward zone is
    checked, since no other type renders forwarders. On update (``zone``
    given) only a change to the type, the forwarders, the transport or the
    hostname is held to it, so a zone stored before this gate stays editable.
    The check itself is ``zone_forward_transport_refusal``, which the #935
    zone move plan runs against the target group as the zone stands.
    """
    zone_type = changes.get("zone_type") or (zone.zone_type if zone is not None else "primary")
    if zone_type != "forward":
        return
    transport = changes.get("forward_transport") or (
        zone.forward_transport if zone is not None else "do53"
    )
    hostname = (
        changes["forward_tls_hostname"]
        if "forward_tls_hostname" in changes
        else (zone.forward_tls_hostname if zone is not None else None)
    )
    forwarders = list(
        changes["forwarders"]
        if changes.get("forwarders") is not None
        else (zone.forwarders if zone is not None else []) or []
    )
    if (
        zone is not None
        and zone.zone_type == "forward"
        and transport == (zone.forward_transport or "do53")
        and hostname == zone.forward_tls_hostname
        and forwarders == list(zone.forwarders or [])
    ):
        return

    name = changes.get("name") or (zone.name if zone is not None else "")
    refusal = zone_forward_transport_refusal(
        zone_name=name,
        transport=transport,
        hostname=hostname,
        forwarders=forwarders,
        drivers=await _group_driver_names(db, group_id),
    )
    if refusal:
        raise HTTPException(422, refusal)


async def _enforce_technitium_api_zone_scope(
    db: DB, group_id: uuid.UUID, changes: dict[str, Any], current: DNSZone | None
) -> None:
    """422 zone settings the experimental ``technitium_api`` driver can't apply (#1784).

    No-op for every other driver. ``current`` is the stored zone on update,
    so only a CHANGED value is refused and an unchanged re-save passes.
    """
    if not await technitium_api_scope.group_is_technitium_api(db, group_id):
        return
    if current is None or ("zone_type" in changes and changes["zone_type"] != current.zone_type):
        technitium_api_scope.refuse_non_primary(changes.get("zone_type", "primary"))
    technitium_api_scope.refuse_unapplied_zone_changes(changes, current)


@router.post(
    "/groups/{group_id}/zones",
    response_model=ZoneResponse,
    status_code=201,
    dependencies=[Depends(require_permission("write", "dns_zone"))],
)
async def create_zone(
    group_id: uuid.UUID, body: ZoneCreate, db: DB, current_user: CurrentUser
) -> ZoneResponse:
    await _require_group(group_id, db)
    await _enforce_zone_view_in_group(db, group_id, body.view_id)  # #2917
    # #3087 — an omitted TTL takes Settings → DNS "Default Zone TTL". Resolved
    # before the gates so they judge the value the zone will actually carry.
    zone_fields = body.model_dump()
    zone_fields["master_options"] = _master_options_dump(body.master_options)
    # #7485 — before the ACL / TSIG key names the zone cites are read.
    if any(zone_fields.get(f) for f in (*ZONE_CITING_FIELDS, "master_options")):
        await lock_dns_group_names(db, [group_id], exclusive=False)
    await _check_zone_master_options(
        db, group_id, body.zone_type, list(body.masters), zone_fields["master_options"]
    )
    if zone_fields["ttl"] is None:
        zone_fields["ttl"] = await default_zone_ttl(db, group_id)
    _refuse_superadmin_zone_fields(current_user, zone_fields, None)
    await _enforce_technitium_api_zone_scope(db, group_id, zone_fields, None)
    await _refuse_unserved_zone_type(db, group_id, body.zone_type)
    await _refuse_windows_unsupported_zone_type(db, group_id, body.zone_type)
    if body.statistics_enabled:
        await _refuse_zone_statistics(db, group_id, body.zone_type)
    await _assert_forward_zone_serviceable(
        group_id, body.zone_type, list(body.forwarders or []), db
    )
    await _check_zone_forward_transport(group_id, zone_fields, None, db)
    await _check_classless_zone_name(group_id, body.name, db)
    if body.zone_type == "primary":
        # #3672 — a name too long to carry the apex defaults is never served.
        apex_err = apex_name_length_error(body.name, body.primary_ns, body.admin_email)
        if apex_err is not None:
            raise HTTPException(status_code=422, detail=apex_err)
    if await zone_name_taken(db, group_id, body.view_id, body.name):
        raise HTTPException(
            status_code=409,
            detail="A zone with that name already exists in this group/view",
        )

    # DNSSEC at create (#811). Gate first — without this the flag was
    # accepted on e.g. a windows_dns group, where nothing will ever sign it
    # and the sign/unsign endpoints both 422 (the gate lived two functions
    # away). Same subset semantics as the sign endpoint.
    if body.dnssec_enabled:
        await _check_driver_gated_operation("dnssec_sign", group_id, db)

    payload = zone_fields
    payload.update(await _validated_zone_named_conf_fields(group_id, payload, None, db))
    guard = await RenderGuard.capture(db, group_id, [body.name])
    zone = DNSZone(group_id=group_id, **payload)
    db.add(zone)
    await db.flush()  # column-default id must exist before the audit row reads it (#2006)
    # #2275 — the constraint above cannot see a shared zone landing in a view
    # that already holds a pinned zone of the same name.
    await guard.check(db, f"create zone {body.name!r}")

    # Write-through: push the create to any windows_dns-with-creds server
    # in this group *before* we commit. If the Windows push fails we don't
    # want an orphan DB row claiming a zone the authoritative server has
    # never heard of. BIND9 zones still get applied via the agent's next
    # ConfigBundle poll — that's a separate path and untouched here.
    adopted_on = await _push_zone_to_agentless_servers(db, zone, "create")

    # ... and the sign op itself (#811). BIND9 signs inline from the config
    # bundle and ignores this; PowerDNS + Technitium sign only in response
    # to it — without the enqueue the zone read as DNSSEC-enabled in the UI
    # and was unsigned on the wire until someone clicked Sign. Ordering is
    # safe: the agent applies the structural bundle (creating the zone)
    # before draining pending ops in the same sync cycle.
    if body.dnssec_enabled:
        await enqueue_dnssec_op(db, zone, "dnssec_sign")

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="create",
            resource_type="dns_zone",
            resource_id=str(zone.id),
            resource_display=zone.name,
            new_value={"adopted_existing_on": adopted_on} if adopted_on else None,
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    await db.commit()
    await db.refresh(zone)
    out = await _zone_out(db, zone)
    out.adopted_existing_on = list(adopted_on or [])
    return out


@router.get(
    "/groups/{group_id}/zones/export",
    # ``response_class`` REPLACES the documented application/json (#921);
    # a ``responses={200: {"content": ...}}`` entry merges with it instead,
    # leaving the route declaring a JSON body it never produces.
    response_class=ZipResponse,
    responses={200: {"description": "Zone files as a zip archive"}},
)
async def export_all_zones(
    group_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
    view_id: uuid.UUID | None = None,
) -> StreamingResponse:
    """Return all zones in a group (optionally filtered by view) as a zip.

    Registered *before* the parametric ``/zones/{zone_id}`` routes below so
    FastAPI matches the static ``export`` literal; otherwise the request
    falls into the UUID-typed ``{zone_id}`` route and returns 422.
    """
    await _require_group(group_id, db)

    stmt = select(DNSZone).where(DNSZone.group_id == group_id)
    if view_id is not None:
        stmt = stmt.where(DNSZone.view_id == view_id)
    # SECURITY (#400 / C3 — IDOR): bulk export must respect a dns_zone-scoped
    # token's binding — without this a single-zone token could zip-export every
    # zone in the group. No-op for sessions / unscoped / wildcard-grant tokens.
    zone_ids = _zone_token_id_filter(current_user)
    if zone_ids is not None:
        stmt = stmt.where(DNSZone.id.in_(zone_ids))
    result = await db.execute(stmt.order_by(DNSZone.name, DNSZone.view_id, DNSZone.id))
    zones = list(result.scalars().all())

    # #5663 — a split-horizon zone lives once per view under the same name, so
    # the entry name carries the view ("<view>/<zone>.zone") or the copies
    # collide in the archive. Zones with no view keep the bare name.
    view_ids = {z.view_id for z in zones if z.view_id is not None}
    view_names: dict[uuid.UUID, str] = {}
    if view_ids:
        vres = await db.execute(select(DNSView.id, DNSView.name).where(DNSView.id.in_(view_ids)))
        raw = {vid: vname for vid, vname in vres.all()}
        # A view name is free text: keep it a single, non-traversing path
        # segment, and keep two names that sanitize alike apart by id.
        seen: set[str] = set()
        for vid, vname in sorted(raw.items(), key=lambda kv: str(kv[0])):
            seg = vname.replace("/", "_").replace("\\", "_").strip()
            if seg in ("", ".", "..") or seg in seen:
                seg = f"{seg or 'view'}-{vid}"
            seen.add(seg)
            view_names[vid] = seg

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for zone in zones:
            records = await _load_zone_records(zone.id, db)
            text = await write_zone_file_served(db, zone, records)
            entry = zone.name.rstrip(".") + ".zone"
            if zone.view_id is not None and zone.view_id in view_names:
                entry = view_names[zone.view_id] + "/" + entry
            zf.writestr(entry, text)
    buf.seek(0)

    # UTC timestamp so repeated exports on the same day don't overwrite
    # and file managers sort them in order.
    ts = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    filename = f"dns-zones-{group_id}-{ts}.zip"
    return StreamingResponse(
        buf,
        media_type="application/zip",
        headers={"Content-Disposition": content_disposition(filename)},
    )


@router.get("/groups/{group_id}/zones/{zone_id}", response_model=ZoneResponse)
async def get_zone(
    group_id: uuid.UUID, zone_id: uuid.UUID, db: DB, current_user: CurrentUser
) -> ZoneResponse:
    return await _zone_out(db, await _require_zone(group_id, zone_id, db, current_user))


class RefusedChange(BaseModel):
    """A record change a server has not taken: it answered with an error and
    the change is retried, or (the apex NS only) gave up (#6242)."""

    name: str
    record_type: str
    op: str
    error: str
    state: str


class ServerZoneStateEntry(BaseModel):
    server_id: uuid.UUID
    server_name: str
    server_status: str
    current_serial: int | None
    reported_at: datetime | None
    # #2042 — ops for this zone the server has not acknowledged yet (pending
    # or in flight). Non-zero means not in sync whatever the serial says.
    pending_ops: int = 0
    # #2316 — how the server's report is weighed. ``ok``: the server is
    # active, so its serial counts. ``unreachable``: it is not active (down,
    # errored, disabled), so a serial it reported earlier is not evidence it
    # serves the zone now and it is never counted as in sync. ``paused``:
    # the operator put it in maintenance — excluded from the count and shown
    # separately. ``disabled`` (#2853): the operator disabled the server —
    # excluded from the verdict like ``paused``.  ``counted`` is True only
    # for ``ok``.
    freshness: Literal["ok", "unreachable", "paused", "disabled"] = "ok"
    counted: bool = True
    # The verdict on this server's report: a primary zone serves our serial, a
    # secondary / stub zone holds a copy (its serial is its primary's, not
    # ours) and no op is pending. False when it has not reported.
    in_sync: bool = False
    # #6242 — ``last_good`` / ``not_served`` when the server's last apply held
    # this zone back (BIND9), ``unknown`` when its report was cut short before
    # it could say, else null.
    held: Literal["last_good", "not_served", "unknown"] | None = None
    refused_changes: list[RefusedChange] = []


class ServerZoneStateResponse(BaseModel):
    zone_id: uuid.UUID
    zone_name: str
    zone_type: str = "primary"
    target_serial: int
    servers: list[ServerZoneStateEntry]
    in_sync: bool


@router.get(
    "/groups/{group_id}/zones/{zone_id}/server-state",
    response_model=ServerZoneStateResponse,
)
async def get_zone_server_state(
    group_id: uuid.UUID, zone_id: uuid.UUID, db: DB, current_user: CurrentUser
) -> ServerZoneStateResponse:
    """Per-server serial snapshot for a zone.

    Returns one entry per server in the zone's group, joined with the
    latest ``DNSServerZoneState.current_serial`` that server reported.
    Servers with no state row yet report ``current_serial=None`` — the
    agent hasn't applied a bundle containing this zone yet, or not since the
    database was restored (#7319). ``in_sync``
    is True when every server that's reported matches the zone's
    target serial (``DNSZone.last_serial``) and none has an unacknowledged
    op for the zone (#2042): a serial an agent reports from its cached
    bundle can reach the target while a record op is still undelivered.
    """
    from app.models.dns import DNSServer, DNSServerZoneState  # noqa: PLC0415

    zone = await _require_zone(group_id, zone_id, db, current_user)

    # All servers in the group.
    servers_res = await db.execute(
        select(DNSServer).where(DNSServer.group_id == group_id).order_by(DNSServer.name)
    )
    servers = list(servers_res.scalars().all())

    # Latest state for each server/zone pair.
    state_res = await db.execute(
        select(DNSServerZoneState).where(DNSServerZoneState.zone_id == zone_id)
    )
    state_by_server: dict[uuid.UUID, DNSServerZoneState] = {
        s.server_id: s for s in state_res.scalars().all()
    }

    queued = await queued_op_counts(db, server_ids=[s.id for s in servers], zone_names=[zone.name])
    # These name records, so they also need ``read`` on ``dns_record``, which
    # the route's own types (zone, group) do not ask for.
    refused = (
        await refused_zone_changes(db, [s.id for s in servers], zone.name)
        if type_level_allows(current_user, "read", "dns_record")
        else {}
    )

    entries: list[ServerZoneStateEntry] = []
    all_in_sync = True
    target = int(zone.last_serial or 0)
    any_reported = False
    for srv in servers:
        st = state_by_server.get(srv.id)
        current = st.reported_serial if st else None
        reported = st.reported_at if st and current is not None else None
        pending = queued.get((srv.id, zone.name), 0)
        freshness: Literal["ok", "unreachable", "paused", "disabled"]
        if not srv.is_enabled:
            freshness = "disabled"
        elif srv.maintenance_mode:
            freshness = "paused"
        elif srv.status != "active":
            freshness = "unreachable"
        else:
            freshness = "ok"
        entry_in_sync = (
            current is not None
            and not pending
            and zone_state_in_sync(
                zone, current, target, srv.driver, srv.agent_reports_served_serials
            )
        )
        entries.append(
            ServerZoneStateEntry(
                server_id=srv.id,
                server_name=srv.name,
                server_status=srv.status,
                current_serial=current,
                reported_at=reported,
                pending_ops=pending,
                freshness=freshness,
                counted=freshness == "ok",
                in_sync=entry_in_sync,
                held=held_zone_state(srv.config_apply_status, srv.config_apply_error, zone.name),
                refused_changes=[
                    RefusedChange(
                        name=(op.record or {}).get("name") or "@",
                        record_type=(op.record or {}).get("type") or "",
                        op=op.op,
                        error=op.last_error or "",
                        state=op.state,
                    )
                    for op in refused.get(srv.id, [])
                ],
            )
        )
        if freshness in ("paused", "disabled"):
            continue
        if freshness == "unreachable":
            all_in_sync = False
            continue
        if current is None:
            all_in_sync = False
        else:
            any_reported = True
            if not entry_in_sync:
                all_in_sync = False

    return ServerZoneStateResponse(
        zone_id=zone.id,
        zone_name=zone.name,
        zone_type=zone.zone_type or "primary",
        target_serial=target,
        servers=entries,
        in_sync=all_in_sync and any_reported,
    )


# ── Config-drift report (#61) ───────────────────────────────────────


class DriftRecordEntry(BaseModel):
    name: str
    record_type: str
    value: str
    ttl: int | None = None
    priority: int | None = None
    weight: int | None = None
    port: int | None = None


class ServerDriftEntry(BaseModel):
    server_id: str
    server_name: str
    driver: str
    # "ok" | "syncing" | "behind" | "drift" | "error" | "unsupported" — see
    # ServerDrift.
    status: Literal["ok", "syncing", "behind", "drift", "error", "unsupported"]
    error: str | None = None
    # Why a transferred server is "syncing" / "behind" / "drift" (#3198).
    reason: str | None = None
    current_serial: int | None = None
    target_serial: int = 0
    in_sync: int
    drift_count: int
    extra_on_server: list[DriftRecordEntry]
    missing_on_server: list[DriftRecordEntry]


class ZoneDriftResponse(BaseModel):
    zone_id: str
    zone_name: str
    db_record_count: int
    servers: list[ServerDriftEntry]
    # Caveats that make the diff less trustworthy (e.g. split-horizon views);
    # the UI renders these above the per-server results.
    warnings: list[str] = []


@router.get(
    "/groups/{group_id}/zones/{zone_id}/drift",
    response_model=ZoneDriftResponse,
)
@token_outbound
async def get_zone_drift(
    group_id: uuid.UUID, zone_id: uuid.UUID, db: DB, current_user: CurrentUser
) -> ZoneDriftResponse:
    """Per-server record-level config-drift report (#61).

    AXFRs / pulls the live zone from every server in the group and diffs
    it against the DB source of truth, surfacing per server what's *extra
    on the server* (manual on-host changes) and *missing on the server*
    (DB rows not being served). Read-only — never applies. A record whose
    value changed shows as a missing+extra pair (the identity key includes
    the value, matching the additive-sync path).
    """
    from app.services.dns.drift import compute_zone_drift  # noqa: PLC0415

    zone = await _require_zone(group_id, zone_id, db, current_user)
    report = await compute_zone_drift(db, group_id=group_id, zone=zone)
    return ZoneDriftResponse(
        zone_id=report.zone_id,
        zone_name=report.zone_name,
        db_record_count=report.db_record_count,
        warnings=list(report.warnings),
        servers=[
            ServerDriftEntry(
                server_id=s.server_id,
                server_name=s.server_name,
                driver=s.driver,
                status=s.status,
                error=s.error,
                reason=s.reason,
                current_serial=s.current_serial,
                target_serial=s.target_serial,
                in_sync=s.in_sync,
                drift_count=s.drift_count,
                extra_on_server=[
                    DriftRecordEntry(
                        name=r.name,
                        record_type=r.record_type,
                        value=r.value,
                        ttl=r.ttl,
                        priority=r.priority,
                        weight=r.weight,
                        port=r.port,
                    )
                    for r in s.extra_on_server
                ],
                missing_on_server=[
                    DriftRecordEntry(
                        name=r.name,
                        record_type=r.record_type,
                        value=r.value,
                        ttl=r.ttl,
                        priority=r.priority,
                        weight=r.weight,
                        port=r.port,
                    )
                    for r in s.missing_on_server
                ],
            )
            for s in report.servers
        ],
    )


# ── Per-server detail endpoints (powering the Server Detail modal) ──


class PerServerZoneStateEntry(BaseModel):
    zone_id: uuid.UUID
    zone_name: str
    zone_type: str
    target_serial: int
    current_serial: int | None
    reported_at: datetime | None
    in_sync: bool
    # #2042 — see ``ServerZoneStateEntry.pending_ops``.
    pending_ops: int = 0


class PerServerZoneStateResponse(BaseModel):
    server_id: uuid.UUID
    server_name: str
    zones: list[PerServerZoneStateEntry]
    summary: dict[str, int]


@router.get(
    "/servers/{server_id}/zone-state",
    response_model=PerServerZoneStateResponse,
)
async def get_server_zone_state(
    server_id: uuid.UUID, db: DB, current_user: CurrentUser
) -> PerServerZoneStateResponse:
    """Per-zone state from this server's perspective.

    For every zone in the server's group, joins the zone's
    ``last_serial`` (target) with this server's
    ``DNSServerZoneState.current_serial`` (what the agent reported).
    Drives the "Zones" tab on the Server Detail modal.
    """
    from app.models.dns import DNSServerZoneState  # noqa: PLC0415

    server = await db.get(DNSServer, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Server not found")

    zone_stmt = select(DNSZone).where(DNSZone.group_id == server.group_id)
    # GHSA-46mq-mpwf-xxwv: a dns_zone-scoped token sees only its bound zones.
    token_zone_ids = _zone_token_id_filter(current_user)
    if token_zone_ids is not None:
        zone_stmt = zone_stmt.where(DNSZone.id.in_(token_zone_ids))
    zones_res = await db.execute(zone_stmt.order_by(DNSZone.name, DNSZone.view_id, DNSZone.id))
    zones = list(zones_res.scalars().all())

    state_res = await db.execute(
        select(DNSServerZoneState).where(DNSServerZoneState.server_id == server_id)
    )
    state_by_zone: dict[uuid.UUID, DNSServerZoneState] = {
        s.zone_id: s for s in state_res.scalars().all()
    }

    queued = await queued_op_counts(db, server_ids=[server.id])

    entries: list[PerServerZoneStateEntry] = []
    in_sync_count = 0
    drift_count = 0
    ahead_count = 0
    not_reported_count = 0
    for z in zones:
        st = state_by_zone.get(z.id)
        target = int(z.last_serial or 0)
        current = st.reported_serial if st else None
        pending = queued.get((server.id, z.name), 0)
        # #2042 — an unacknowledged op is drift whatever the serial says.
        in_sync = (
            current is not None
            and zone_state_in_sync(
                z, current, target, server.driver, server.agent_reports_served_serials
            )
            and not pending
        )
        if current is None:
            not_reported_count += 1
        elif in_sync:
            in_sync_count += 1
        else:
            drift_count += 1
            # #5297 — out of step the other way: the server serves a primary
            # zone at a LATER serial than ours with nothing queued (a signed
            # zone, a third-party update, a server past the group's floor).
            # Counted inside ``drift`` too, so a reader that knows only
            # ``drift`` reads what it always did.
            if (
                not pending
                and (z.zone_type or "primary") == "primary"
                and 0 < (current - target) % 2**32 < 2**31
            ):
                ahead_count += 1
        entries.append(
            PerServerZoneStateEntry(
                zone_id=z.id,
                zone_name=z.name,
                zone_type=z.zone_type or "primary",
                target_serial=target,
                current_serial=current,
                reported_at=st.reported_at if st and current is not None else None,
                in_sync=in_sync,
                pending_ops=pending,
            )
        )

    return PerServerZoneStateResponse(
        server_id=server.id,
        server_name=server.name,
        zones=entries,
        summary={
            "total": len(entries),
            "in_sync": in_sync_count,
            "drift": drift_count,
            "ahead": ahead_count,
            "not_reported": not_reported_count,
        },
    )


class SecondaryHealthEntry(BaseModel):
    """One secondary server's copy of one zone (#4732)."""

    server_id: uuid.UUID
    server_name: str
    zone_id: uuid.UUID
    zone_name: str
    # in_sync | lagging | stale | failing | expiring | expired | never_transferred
    state: str
    detail: str
    serial: int | None
    lag_serials: int | None
    last_refresh_at: datetime | None
    next_refresh_at: datetime | None
    expires_at: datetime | None
    expires_in_seconds: int | None
    failed_attempts: int
    soa_refresh: int | None
    reported_at: datetime


class SecondaryHealthResponse(BaseModel):
    items: list[SecondaryHealthEntry]
    summary: dict[str, int]


def _secondary_health_response(rows: list[Any]) -> SecondaryHealthResponse:
    items = [
        SecondaryHealthEntry(**{k: getattr(h, k) for k in SecondaryHealthEntry.model_fields})
        for h in rows
    ]
    summary: dict[str, int] = {"total": len(items)}
    for it in items:
        summary[it.state] = summary.get(it.state, 0) + 1
    return SecondaryHealthResponse(items=items, summary=summary)


@router.get(
    "/groups/{group_id}/zones/{zone_id}/secondary-health",
    response_model=SecondaryHealthResponse,
)
async def get_zone_secondary_health(
    group_id: uuid.UUID, zone_id: uuid.UUID, db: DB, current_user: CurrentUser
) -> SecondaryHealthResponse:
    """Per-secondary health of one zone: the serial each server holds, when it
    last refreshed, when it expires, and whether it is in sync, lagging,
    stale, failing or expiring (#4732). Read-only; from what each secondary's
    agent reports. An empty list means no server has reported the zone."""
    from app.services.dns.secondary_health import load_health  # noqa: PLC0415

    zone = await _require_zone(group_id, zone_id, db, current_user)
    return _secondary_health_response(await load_health(db, zone_id=zone.id))


class ZoneTransferEntry(BaseModel):
    id: int
    ts: datetime
    server_id: uuid.UUID | None
    server_name: str | None
    zone_name: str
    view: str | None
    client_ip: str | None
    client_port: int | None
    transfer_type: str | None
    result: str
    tsig_key: str | None
    serial: int | None
    bytes_sent: int | None


class ZoneTransferListResponse(BaseModel):
    items: list[ZoneTransferEntry]
    total: int
    limit: int
    offset: int


def zone_transfer_entry(row: Any) -> ZoneTransferEntry:
    return ZoneTransferEntry(
        id=row.id,
        ts=row.ts,
        server_id=row.server_id,
        server_name=row.server_name,
        zone_name=row.zone_name,
        view=row.view,
        client_ip=str(row.client_ip) if row.client_ip is not None else None,
        client_port=row.client_port,
        transfer_type=row.transfer_type,
        result=row.result,
        tsig_key=row.tsig_key,
        serial=row.serial,
        bytes_sent=row.bytes_sent,
    )


@router.get(
    "/groups/{group_id}/zones/{zone_id}/transfers",
    response_model=ZoneTransferListResponse,
)
async def list_zone_transfers(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
    result: Literal["started", "completed", "refused", "failed"] | None = Query(
        None, description="only transfers with this outcome"
    ),
    client_ip: str | None = Query(None, description="only this client address"),
    hours: int = Query(168, ge=1, le=24 * 30, description="trailing window"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> ZoneTransferListResponse:
    """Zone-transfer requests this zone's servers served or refused, newest
    first (#4495). From each BIND9 server's own ``xfer-out`` / ``security``
    log; a zone nobody has asked to transfer has an empty list, and a server
    whose agent predates the feature has contributed nothing. Kept 30 days."""
    from app.models.dns_zone_transfer import DNSZoneTransferEvent as Ev  # noqa: PLC0415

    zone = await _require_zone(group_id, zone_id, db, current_user)
    conds = [Ev.zone_id == zone.id, Ev.ts >= datetime.now(UTC) - timedelta(hours=hours)]
    if result is not None:
        conds.append(Ev.result == result)
    if client_ip:
        try:
            conds.append(Ev.client_ip == str(ipaddress.ip_address(client_ip.strip())))
        except ValueError:
            raise HTTPException(status_code=422, detail="client_ip is not an IP address") from None
    total = int((await db.execute(select(func.count()).select_from(Ev).where(*conds))).scalar_one())
    rows = (
        (
            await db.execute(
                select(Ev)
                .where(*conds)
                .order_by(Ev.ts.desc(), Ev.id.desc())
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return ZoneTransferListResponse(
        items=[zone_transfer_entry(r) for r in rows], total=total, limit=limit, offset=offset
    )


@router.get(
    "/servers/{server_id}/secondary-health",
    response_model=SecondaryHealthResponse,
)
async def get_server_secondary_health(
    server_id: uuid.UUID, db: DB, current_user: CurrentUser
) -> SecondaryHealthResponse:
    """Health of every secondary zone this server holds (#4732)."""
    from app.services.dns.secondary_health import load_health  # noqa: PLC0415

    server = await db.get(DNSServer, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Server not found")
    rows = await load_health(db, server_id=server_id)
    # GHSA-46mq-mpwf-xxwv: a dns_zone-scoped token sees only its bound zones.
    token_zone_ids = _zone_token_id_filter(current_user)
    if token_zone_ids is not None:
        rows = [r for r in rows if r.zone_id in set(token_zone_ids)]
    return _secondary_health_response(rows)


class DelegationFindingOut(BaseModel):
    code: str
    severity: str
    subject: str
    message: str


class DelegationHealthOut(BaseModel):
    """The latest delegation check of one zone (#4736). ``status`` is
    ``never_checked`` when no check has run; ``skipped`` carries why in
    ``summary`` and is not healthy."""

    zone_id: uuid.UUID
    group_id: uuid.UUID
    zone_name: str
    # never_checked | healthy | warning | unhealthy | skipped | error
    status: str
    summary: str
    source: str | None
    parent_name: str | None
    findings: list[DelegationFindingOut]
    parent_ns: list[str] | None
    child_ns: list[str] | None
    checked_at: datetime | None


def _delegation_out(zone: DNSZone, row: Any | None) -> DelegationHealthOut:
    if row is None:
        return DelegationHealthOut(
            zone_id=zone.id,
            group_id=zone.group_id,
            zone_name=zone.name,
            status="never_checked",
            summary="Not checked yet.",
            source=None,
            parent_name=None,
            findings=[],
            parent_ns=None,
            child_ns=None,
            checked_at=None,
        )
    return DelegationHealthOut(
        zone_id=zone.id,
        group_id=zone.group_id,
        zone_name=zone.name,
        status=row.status,
        summary=row.summary,
        source=row.source,
        parent_name=row.parent_name,
        findings=[DelegationFindingOut(**f) for f in row.findings or []],
        parent_ns=row.parent_ns,
        child_ns=row.child_ns,
        checked_at=row.checked_at,
    )


@router.get("/delegation-health", response_model=Page[DelegationHealthOut])
async def list_delegation_health(
    db: DB,
    current_user: CurrentUser,
    status: str | None = Query(None, description="healthy | warning | unhealthy | skipped | error"),
    group_id: uuid.UUID | None = Query(None),
    search: str | None = Query(None, description="substring of the zone name"),
    page: int = Query(1, ge=1, le=MAX_PAGE),
    page_size: int = Query(DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
) -> Page[DelegationHealthOut]:
    """Delegation health of every checked zone, worst first (#4736)."""
    from app.models.dns import DNSDelegationCheck  # noqa: PLC0415

    stmt = select(DNSDelegationCheck, DNSZone).join(
        DNSZone, DNSZone.id == DNSDelegationCheck.zone_id
    )
    if status:
        stmt = stmt.where(DNSDelegationCheck.status == status)
    if group_id:
        stmt = stmt.where(DNSZone.group_id == group_id)
    if search and search.strip():
        stmt = stmt.where(DNSZone.name.ilike(f"%{search.strip()}%"))
    token_zone_ids = _zone_token_id_filter(current_user)
    if token_zone_ids is not None:
        stmt = stmt.where(DNSZone.id.in_(token_zone_ids))
    severity = case(
        (DNSDelegationCheck.status == "unhealthy", 0),
        (DNSDelegationCheck.status == "error", 1),
        (DNSDelegationCheck.status == "warning", 2),
        else_=3,
    )
    stmt = stmt.order_by(severity, DNSZone.name)
    total = (
        await db.execute(select(func.count()).select_from(stmt.order_by(None).subquery()))
    ).scalar_one()
    rows = (await db.execute(stmt.limit(page_size).offset((page - 1) * page_size))).all()
    return Page(
        items=[_delegation_out(z, chk) for chk, z in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/groups/{group_id}/zones/{zone_id}/delegation-health",
    response_model=DelegationHealthOut,
)
async def get_zone_delegation_health(
    group_id: uuid.UUID, zone_id: uuid.UUID, db: DB, current_user: CurrentUser
) -> DelegationHealthOut:
    """The zone's latest stored delegation check (#4736). Read-only, no traffic."""
    from app.models.dns import DNSDelegationCheck  # noqa: PLC0415

    zone = await _require_zone(group_id, zone_id, db, current_user)
    row = await db.scalar(select(DNSDelegationCheck).where(DNSDelegationCheck.zone_id == zone.id))
    return _delegation_out(zone, row)


@router.post(
    "/groups/{group_id}/zones/{zone_id}/delegation-health/check",
    response_model=DelegationHealthOut,
)
@token_write(
    "Runs a delegation check (probes nameservers, and the public DNS when enabled) and stores the result"
)
async def check_zone_delegation_health(
    group_id: uuid.UUID, zone_id: uuid.UUID, db: DB, current_user: CurrentUser
) -> DelegationHealthOut:
    """Run the delegation check now and store the result (#4736).

    A zone whose parent is in the same group is compared against that parent's
    records and its nameservers probed. A public zone's parent is looked up in
    the public DNS only when ``dns_delegation_public_lookup_enabled`` is on;
    otherwise the result is ``skipped`` and says so.
    """
    from app.models.settings import PlatformSettings  # noqa: PLC0415
    from app.services.dns import delegation_health  # noqa: PLC0415

    zone = await _require_zone(group_id, zone_id, db, current_user)
    ps = await db.get(PlatformSettings, 1)
    public = bool(ps and ps.dns_delegation_public_lookup_enabled)
    result = await delegation_health.run_check(db, zone, public_lookup=public)
    row = await delegation_health.store_result(db, zone, result)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="delegation_check",
            resource_type="dns_zone",
            resource_id=str(zone.id),
            resource_display=zone.name,
            result="success",
            new_value={
                "status": result.status,
                "findings": [f.code for f in result.findings if f.severity != "info"],
            },
        )
    )
    await db.commit()
    return _delegation_out(zone, row)


class PendingOpEntry(BaseModel):
    op_id: uuid.UUID
    zone_name: str
    op: str
    state: str
    record: dict[str, Any]
    target_serial: int | None
    attempts: int
    last_error: str | None
    created_at: datetime
    applied_at: datetime | None
    # #1232 — when a backing-off op may ship again (NULL = now), and the
    # newer op a ``superseded`` one was retired in favour of.
    next_attempt_at: datetime | None = None
    superseded_by: uuid.UUID | None = None


class PendingOpsResponse(BaseModel):
    server_id: uuid.UUID
    counts: dict[str, int]
    items: list[PendingOpEntry]


@router.get(
    "/servers/{server_id}/pending-ops",
    response_model=PendingOpsResponse,
)
async def get_server_pending_ops(
    server_id: uuid.UUID, db: DB, current_user: CurrentUser, limit: int = 50
) -> PendingOpsResponse:
    """Pending / in-flight / recently-applied / failed record ops.

    Drives the Server Detail modal's "Sync" tab. The counts dict has
    one key per state value (``pending``, ``in_flight``, ``applied``,
    ``failed``, ``superseded``). Items are ordered by ``created_at DESC`` and capped
    at ``limit``.
    """
    from app.models.dns import DNSRecordOp  # noqa: PLC0415

    server = await db.get(DNSServer, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Server not found")

    op_filter: list[Any] = [DNSRecordOp.server_id == server_id]
    # A dns_zone-scoped token sees only its bound zones' ops, matched by zone
    # id. A name is not enough: two views of one group can serve the same
    # name, and an op for the other view's zone would match it. Ops queued
    # before ops carried a zone id (``zone_id IS NULL``) fall back to the
    # name, but only where no zone outside the token's grant in this group
    # shares it.
    token_zone_ids = _zone_token_id_filter(current_user)
    if token_zone_ids is not None:
        group_zones = (
            await db.execute(
                select(DNSZone.id, DNSZone.name).where(DNSZone.group_id == server.group_id)
            )
        ).all()
        bound_names = {z.name for z in group_zones if z.id in token_zone_ids}
        other_names = {z.name for z in group_zones if z.id not in token_zone_ids}
        op_filter.append(
            or_(
                DNSRecordOp.zone_id.in_(list(token_zone_ids)),
                and_(
                    DNSRecordOp.zone_id.is_(None),
                    DNSRecordOp.zone_name.in_(sorted(bound_names - other_names)),
                ),
            )
        )

    # The create of a zone in the Trash is listed with words of its own and
    # counted nowhere (#7178).
    in_trash = zone_create_in_trash_where()
    counts_res = await db.execute(
        select(DNSRecordOp.state, func.count())
        .where(*op_filter, not_(in_trash))
        .group_by(DNSRecordOp.state)
    )
    counts: dict[str, int] = {row[0]: int(row[1]) for row in counts_res.all()}

    ops_res = await db.execute(
        select(DNSRecordOp)
        .where(*op_filter)
        .order_by(DNSRecordOp.created_at.desc(), DNSRecordOp.seq.desc().nulls_last())
        .limit(limit)
    )
    rows = ops_res.scalars().all()
    trashed = set(
        await db.scalars(
            select(DNSRecordOp.id).where(DNSRecordOp.id.in_([op.id for op in rows]), in_trash)
        )
    )
    items = [
        PendingOpEntry(
            op_id=op.id,
            zone_name=op.zone_name,
            op=op.op,
            state=op.state,
            # A held zone delete carries the zone's records (#7084): the
            # sender's input, far too long for a list row.
            record={k: v for k, v in (op.record or {}).items() if k != "managed"},
            target_serial=op.target_serial,
            attempts=op.attempts,
            last_error=agentless_held.IN_TRASH if op.id in trashed else op.last_error,
            created_at=op.created_at,
            applied_at=op.applied_at,
            next_attempt_at=op.next_attempt_at,
            superseded_by=op.superseded_by,
        )
        for op in rows
    ]
    return PendingOpsResponse(
        server_id=server.id,
        counts=counts,
        items=items,
    )


class ServerEventEntry(BaseModel):
    id: str
    timestamp: datetime
    user_display_name: str
    action: str
    resource_type: str
    resource_display: str
    result: str

    @field_validator("id", mode="before")
    @classmethod
    def coerce_id(cls, v: object) -> str:
        return str(v)


class ServerEventsResponse(BaseModel):
    server_id: uuid.UUID
    items: list[ServerEventEntry]


def _refuse_resource_scoped_token(user: Any) -> None:
    """Server-level reads are not any token grant's resource (GHSA-c4v7-2235-v88h).

    A resource-scoped token passes the router's DNS gate on its ``dns_zone``
    grant, but a server's audit history and ``rndc status`` belong to no zone,
    so there is nothing to narrow them to. Refuse them for such a token;
    sessions, unscoped tokens and wildcard-granted tokens are unaffected
    (``token_scoped_resource_ids`` answers ``None`` for those).
    """
    if token_scoped_resource_ids(user, "dns_server") is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="API token is not scoped to this DNS server",
        )


@router.get(
    "/servers/{server_id}/recent-events",
    response_model=ServerEventsResponse,
)
async def get_server_recent_events(
    server_id: uuid.UUID, db: DB, current_user: CurrentUser, limit: int = 50
) -> ServerEventsResponse:
    """Audit-log rows where ``resource_id`` matches this server.

    The audit log keys ``resource_id`` as text, so we filter on the
    string form of the UUID. Drives the "Events" tab on the Server
    Detail modal. Refused for a resource-scoped API token.
    """
    _refuse_resource_scoped_token(current_user)
    server = await db.get(DNSServer, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Server not found")

    rows = (
        (
            await db.execute(
                select(AuditLog)
                .where(AuditLog.resource_id == str(server_id))
                .order_by(AuditLog.timestamp.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    items = [
        ServerEventEntry(
            id=str(r.id),
            timestamp=r.timestamp,
            user_display_name=r.user_display_name,
            action=r.action,
            resource_type=r.resource_type,
            resource_display=r.resource_display,
            result=r.result,
        )
        for r in rows
    ]
    return ServerEventsResponse(server_id=server.id, items=items)


@router.get("/servers/{server_id}/memory-history", response_model=MemoryHistory)
async def get_server_memory_history(
    server_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
    hours: int = Query(6, ge=1, le=MAX_HISTORY_HOURS),
) -> MemoryHistory:
    """#4193 — the agent's memory samples (container used / peak, daemon and
    agent RSS), one per minute, for the Server modal's sparkline. Empty for an
    agent that does not report memory. Refused for a resource-scoped token."""
    _refuse_resource_scoped_token(current_user)
    if await db.get(DNSServer, server_id) is None:
        raise HTTPException(status_code=404, detail="Server not found")
    return await memory_history(db, DNSMetricSample, server_id, hours)


# ── Server runtime-state read endpoints (rendered config + rndc) ─────


class RenderedConfigFileEntry(BaseModel):
    path: str
    content: str


class RenderedConfigResponse(BaseModel):
    server_id: uuid.UUID
    rendered_at: datetime | None
    files: list[RenderedConfigFileEntry]


@router.get(
    "/servers/{server_id}/rendered-config",
    response_model=RenderedConfigResponse,
)
async def get_server_rendered_config(
    server_id: uuid.UUID, db: DB, _: SuperAdmin
) -> RenderedConfigResponse:
    """Latest agent-pushed snapshot of the on-disk rendered config.

    BIND9 only — Windows DNS has no equivalent on-disk config. Returns
    an empty file list with ``rendered_at=None`` when the agent hasn't
    pushed yet (fresh server, never reloaded). The UI shows a "no
    snapshot yet" placeholder in that case.

    **Superadmin, not CurrentUser (#869).** This returns a server's whole
    rendered configuration. The agent redacts known credential values before
    pushing, but a full config dump is a reconnaissance surface in its own
    right (ACLs, view match rules, forwarders, every zone name), and the
    redaction is a denylist — it protects the secrets we know how to spot.
    The router-level gate is satisfied by read on any dns_* resource, so
    without this a Viewer could read it. No UI consumes this endpoint today,
    so tightening it breaks no shipped workflow.
    """
    server = await db.get(DNSServer, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Server not found")

    state = await db.get(DNSServerRuntimeState, server_id)
    files: list[RenderedConfigFileEntry] = []
    rendered_at: datetime | None = None
    if state is not None and state.rendered_files:
        files = [
            RenderedConfigFileEntry(path=f["path"], content=f["content"])
            for f in state.rendered_files
            if isinstance(f, dict) and "path" in f and "content" in f
        ]
        rendered_at = state.rendered_at
    return RenderedConfigResponse(server_id=server.id, rendered_at=rendered_at, files=files)


class RndcStatusResponse(BaseModel):
    server_id: uuid.UUID
    observed_at: datetime | None
    text: str | None


@router.get(
    "/servers/{server_id}/rndc-status",
    response_model=RndcStatusResponse,
)
async def get_server_rndc_status(
    server_id: uuid.UUID, db: DB, current_user: CurrentUser
) -> RndcStatusResponse:
    """Latest agent-pushed ``rndc status`` output for this server. Refused for
    a resource-scoped API token."""
    _refuse_resource_scoped_token(current_user)
    server = await db.get(DNSServer, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Server not found")
    state = await db.get(DNSServerRuntimeState, server_id)
    if state is None:
        return RndcStatusResponse(server_id=server.id, observed_at=None, text=None)
    return RndcStatusResponse(
        server_id=server.id,
        observed_at=state.rndc_observed_at,
        text=state.rndc_status_text,
    )


@router.put(
    "/groups/{group_id}/zones/{zone_id}",
    response_model=ZoneResponse,
    dependencies=[Depends(require_permission("write", "dns_zone"))],
)
async def update_zone(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: ZoneUpdate,
    db: DB,
    current_user: CurrentUser,
) -> ZoneResponse:
    # #3688: the zone row first, as the record writes take it (#3535). A change
    # to name or view_id rewrites a key column of UNIQUE (group_id, view_id,
    # name), which takes FOR UPDATE anyway, so take that lock up front; every
    # other edit takes the FOR NO KEY UPDATE its serial bump takes. Read
    # plainly, an edit caught by a permanent delete died with StaleDataError
    # (a bare 500), and one caught by a soft delete wrote into the trashed zone.
    # #7485: an edit that cites ACL / TSIG key names takes the group's names
    # lock before the zone row.
    if any(getattr(body, f) for f in (*ZONE_CITING_FIELDS, "master_options")):
        await lock_dns_group_names(db, [group_id], exclusive=False)
    zone = await _require_zone(
        group_id,
        zone_id,
        db,
        current_user,
        lock="delete" if {"name", "view_id"} & body.model_fields_set else "write",
    )
    _reject_if_synthesised_zone(zone, "edit")
    # #1563 — explicit null CLEARS the nullable zone fields: view_id,
    # linked_subnet_id, domain_id, customer_id and notify_enabled (the
    # UI's unlink / "none" actions sent null and exclude_none silently
    # kept the old value), plus color / dnssec_policy_id, whose
    # NULL-is-meaningful re-injections this replaces (issue #49), and the
    # nullable named.conf ACL lists. Null for a NOT NULL column is a 422.
    changes = resolve_update_changes(
        body,
        clearable={
            "view_id",
            "linked_subnet_id",
            "domain_id",
            "customer_id",
            "notify_enabled",
            "color",
            "dnssec_policy_id",
            "allow_query",
            "allow_transfer",
            "also_notify",
            "allow_update_forwarding",
            "forward_tls_hostname",
            "check_names",
            "max_records_per_type",
        },
        non_nullable={
            "name",
            "zone_type",
            "kind",
            "ttl",
            "refresh",
            "retry",
            "expire",
            "minimum",
            "primary_ns",
            "admin_email",
            "dnssec_enabled",
            "statistics_enabled",
            "auto_tls_probe",
            "dynamic_update_enabled",
            "forward_only",
            "forward_transport",
            "master_options",
            "tags",
        },
    )
    # Secondary / stub zones need at least one master to render loadable
    # BIND9 config (issue #336). Validate against the *effective* state —
    # the new zone_type/masters from this payload OR what's already on the
    # row — so an operator can't flip a zone to secondary without masters,
    # nor empty the masters on an existing secondary.
    _refuse_superadmin_zone_fields(current_user, changes, zone)
    if changes.get("statistics_enabled") and not zone.statistics_enabled:
        await _refuse_zone_statistics(db, zone.group_id, changes.get("zone_type", zone.zone_type))
    _refuse_bound_token_zone_move(current_user, changes, zone)
    # #2075 — a Primary NS that is not a host name makes BIND refuse the zone.
    # Only a changed value is held to it (the #1784 / #1310 rule): the Edit
    # dialog and a GET-then-PUT client re-send the stored value on every save,
    # and a row written before this check must not block an edit to its TTL.
    # The agent renders a fallback for such a row, so keeping it breaks nothing.
    if "primary_ns" in changes and (changes["primary_ns"] or "") != (zone.primary_ns or ""):
        ns_err = primary_ns_error(changes["primary_ns"])
        if ns_err is not None:
            raise HTTPException(status_code=422, detail=f"Primary NS (primary_ns) {ns_err}")
    # #2916 — the same for the Admin Email (SOA RNAME), checked by BIND too.
    if "admin_email" in changes and (changes["admin_email"] or "") != (zone.admin_email or ""):
        mail_err = admin_email_error(changes["admin_email"])
        if mail_err is not None:
            raise HTTPException(status_code=422, detail=f"Admin Email (admin_email) {mail_err}")
    await _enforce_apex_name_length(db, zone, changes)  # #3672
    # #2917 — a changed view must be a view of this zone's own server group.
    if changes.get("view_id") is not None and changes["view_id"] != zone.view_id:
        await _enforce_zone_view_in_group(db, zone.group_id, changes["view_id"])
        await _enforce_no_records_in_other_view(
            db, zone.id, changes["view_id"], already_pinned=zone.view_id is not None
        )  # #3839
    if "masters" in changes:
        changes["masters"] = [m.strip() for m in changes["masters"] if m and m.strip()]
    # #3568 — per-primary options. An explicit value is validated against the
    # effective masters; a masters edit that leaves them out prunes the
    # options of a primary the zone no longer has.
    if "master_options" in changes:
        changes["master_options"] = _master_options_dump(body.master_options)
        await _check_zone_master_options(
            db,
            group_id,
            changes.get("zone_type", zone.zone_type),
            list(changes.get("masters", zone.masters) or []),
            changes["master_options"],
        )
    elif "masters" in changes and zone.master_options:
        kept = {k: v for k, v in zone.master_options.items() if k in set(changes["masters"])}
        if kept != zone.master_options:
            changes["master_options"] = kept
    await _enforce_technitium_api_zone_scope(db, zone.group_id, changes, zone)
    await _refuse_unserved_zone_type(
        db, zone.group_id, changes.get("zone_type", zone.zone_type), zone
    )
    await _refuse_windows_unsupported_zone_type(
        db, zone.group_id, changes.get("zone_type", zone.zone_type), zone
    )
    changes.update(await _validated_zone_named_conf_fields(zone.group_id, changes, zone, db))
    # #3582 — a tightened check-names / max-records-per-type that the zone's
    # records break would only show at named's next start, as a lost zone.
    if settings_err := await zone_settings_refusal(db, zone, changes):
        raise HTTPException(status_code=422, detail=settings_err)
    effective_zone_type = changes.get("zone_type", zone.zone_type)
    await _assert_forward_zone_serviceable(
        zone.group_id,
        effective_zone_type,
        list(changes.get("forwarders", zone.forwarders) or []),
        db,
    )
    await _check_zone_forward_transport(zone.group_id, changes, zone, db)
    if effective_zone_type in {"secondary", "stub"}:
        effective_masters = changes.get("masters", zone.masters) or []
        if not effective_masters:
            raise HTTPException(
                status_code=422,
                detail=(
                    f"a {effective_zone_type} zone requires at least one master "
                    "(primary server IP) to transfer from"
                ),
            )
    # #1310 — a request that sets the kind, the name or the type must leave a
    # primary zone with a reverse-lookup name kind "reverse"
    # (``resolved_zone_kind``). A zone stored forward before that check stays
    # editable by a request that touches none of them; the Edit dialog sends
    # the kind it shows, so a save there asks for Reverse lookup, which
    # repairs the zone.
    if {"kind", "name", "zone_type"} & changes.keys():
        try:
            resolved_zone_kind(
                changes.get("name", zone.name),
                changes.get("kind", zone.kind),
                effective_zone_type,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    if "name" in changes:
        await _check_classless_zone_name(zone.group_id, changes["name"] or "", db)
    # #3265 — a record's fqdn, the fqdn IPAM keeps on each address and every PTR
    # value IPAM published are stored absolute under the zone's name, so a rename
    # of a zone that holds records leaves all of them on the old name (and can put
    # an A owner under an underscore label BIND refuses). The console disables the
    # name in Edit Zone; the API now agrees. Empty the zone, or create the new zone
    # and move the records. Records in the Trash count too: a restore brings a
    # record back with the fqdn it was deleted under, i.e. on the old name.
    if (
        "name" in changes
        and (changes["name"] or "").rstrip(".").lower() != zone.name.rstrip(".").lower()
    ):
        held, trashed = (
            await db.execute(
                select(
                    func.count(),
                    func.count().filter(DNSRecord.deleted_at.is_not(None)),
                )
                .select_from(DNSRecord)
                .where(DNSRecord.zone_id == zone.id)
                .execution_options(include_deleted=True)
            )
        ).one()
        if held:
            in_trash = f", {trashed} of them in the Trash" if trashed else ""
            raise HTTPException(
                status_code=409,
                detail=(
                    f"zone {zone.name!r} holds {held} record(s){in_trash}, and a zone's name "
                    "cannot be changed while it does: each record's name, the name IPAM keeps "
                    "on its addresses and the PTR values it published would stay on the old "
                    "name. Create a zone under the new name and move the records (Export "
                    "CSV here, then Import CSV there with the id column cleared), or delete "
                    "them first (and purge them from the Trash)."
                ),
            )
    # #4257 — #3838 refuses a record written into a zone SpatiumDDI does not
    # serve as primary, but Edit Zone could still turn a primary zone that holds
    # records into a secondary / stub / forward one, leaving them stored, listed
    # and served by nobody. Refused like the rename above, Trash included (a
    # restore brings the record back).
    # #4261 — the other direction: a secondary / stub holds none of its data in
    # SpatiumDDI, and a type change imports nothing, so promoting one that holds
    # no records makes the agent render it from nothing and serve it empty.
    new_type = changes.get("zone_type")
    old_type = zone.zone_type or "primary"
    if new_type is not None and new_type != "primary" and new_type != old_type:
        # #4390 — a pool holds no row while it is disabled or its members are
        # down, so the record count below misses it; once it renders again it
        # would write into a zone nobody serves as primary. Refuse by name.
        pool_names = (
            (await db.execute(select(DNSPool.name).where(DNSPool.zone_id == zone.id)))
            .scalars()
            .all()
        )
        if pool_names:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"zone {zone.name!r} is the zone of DNS pool(s) {', '.join(sorted(pool_names))}"
                    f", and its type cannot be changed to {new_type} while they target it: a "
                    f"{new_type} zone is not one SpatiumDDI serves records from, so the pool's "
                    "records would be listed but served by nobody. A superadmin can delete the "
                    "pool (or move it to a primary zone) first."
                ),
            )
    if new_type is not None and new_type != old_type:
        held, trashed = (
            await db.execute(
                select(
                    func.count(),
                    func.count().filter(DNSRecord.deleted_at.is_not(None)),
                )
                .select_from(DNSRecord)
                .where(DNSRecord.zone_id == zone.id)
                .execution_options(include_deleted=True)
            )
        ).one()
        if new_type != "primary" and held:
            in_trash = f", {trashed} of them in the Trash" if trashed else ""
            raise HTTPException(
                status_code=409,
                detail=(
                    f"zone {zone.name!r} holds {held} record(s){in_trash}, and its type "
                    f"cannot be changed to {new_type} while it does: a {new_type} zone is "
                    "not one SpatiumDDI serves records from, so they would be stored and "
                    "listed but served by nobody. Delete them first (and purge them from "
                    "the Trash), or delete the zone and create it again under the new type; "
                    "the old zone stays in the Trash with its records until it is purged."
                ),
            )
        if new_type == "primary" and old_type in {"secondary", "stub"} and held == trashed:
            how = (
                "Pull them first with Sync with server, then change the type."
                if old_type == "secondary"
                else (
                    "Delete the zone and create it again as a primary zone; the old one "
                    "stays in the Trash until it is purged."
                )
            )
            raise HTTPException(
                status_code=409,
                detail=(
                    f"This {old_type} zone's records come from its masters and SpatiumDDI "
                    f"holds none, so as a primary it would be served empty. {how}"
                ),
            )
    if changes.get("dnssec_policy_id") is not None:
        await _refuse_policy_on_powerdns(db, group_id, zone, changes["dnssec_policy_id"])
    # DNSSEC flag flips through the generic update path (#811). Same
    # behaviour as the dedicated sign/unsign endpoints — before this,
    # PATCHing dnssec_enabled set the flag and nothing ever signed (or
    # unsigned) on PowerDNS / Technitium. Only the ON direction is gated
    # (before mutating, so an incompatible group refuses the whole update);
    # the OFF direction is deliberately ungated — see _flip_dnssec_off.
    dnssec_flip: str | None = None
    unsign_old_value: dict[str, Any] | None = None
    if "dnssec_enabled" in changes and changes["dnssec_enabled"] != zone.dnssec_enabled:
        dnssec_flip = "dnssec_sign" if changes["dnssec_enabled"] else "dnssec_unsign"
        if dnssec_flip == "dnssec_sign":
            await _check_driver_gated_operation(dnssec_flip, group_id, db)
    # #1153 — the agent renders the SOA MNAME / RNAME (and, for a zone with no
    # NS records of its own, the apex NS) from these two fields. #1171 — and the
    # zone file's $TTL and the SOA's REFRESH / RETRY / EXPIRE / MINIMUM from
    # these. A change to any of them served under the old serial never reaches
    # a secondary: it transfers only when the serial moves.
    soa_changed = any(
        k in changes and (changes[k] or "") != (getattr(zone, k) or "")
        for k in ("primary_ns", "admin_email")
    ) or any(k in changes and changes[k] != getattr(zone, k) for k in _ZONE_FILE_TIMER_FIELDS)
    # #2275 — re-pinning or renaming can put the zone into a view that already
    # renders a zone of that name (clearing view_id makes it shared: every view).
    # #5147 — the reverse zones IPAM made for the subnets bound to this zone sit
    # in its view (#4941), so they move with it: left behind, the PTRs are served
    # only to the old view's clients. The guard covers their names too, so a move
    # onto a reverse zone already there is refused whole.
    rehome: list[DNSZone] = []
    if "view_id" in changes and changes["view_id"] != zone.view_id:
        rehome, shared = await auto_reverse_zones_in_view_of(db, zone, changes["view_id"])
        if shared:
            rev, other = shared[0]
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Reverse zone {rev.name} moves with this zone, but it also holds "
                    f"the PTR records of subnets whose forward zone {other.name} stays "
                    "in this view. Move that zone too, or move this one to no view."
                ),
            )
        if rehome:
            target = changes["view_id"]
            taken = (
                (
                    await db.execute(
                        select(DNSZone.name).where(
                            DNSZone.group_id == zone.group_id,
                            DNSZone.name.in_([r.name for r in rehome]),
                            DNSZone.id.not_in([r.id for r in rehome]),
                            (
                                DNSZone.view_id.is_(None)
                                if target is None
                                else DNSZone.view_id == target
                            ),
                        )
                    )
                )
                .scalars()
                .first()
            )
            if taken is not None:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        f"Reverse zone {taken} moves with this zone, and the target "
                        f"{'(no view)' if target is None else 'view'} already holds a zone "
                        f"named {taken}. Delete or move that zone first."
                    ),
                )
        for rev in rehome:
            if changes["view_id"] is None:
                continue
            try:
                await _enforce_no_records_in_other_view(
                    db, rev.id, changes["view_id"], already_pinned=True
                )
            except HTTPException as exc:
                raise HTTPException(
                    status_code=exc.status_code,
                    detail=f"Reverse zone {rev.name} moves with this zone. {exc.detail}",
                ) from exc
    render_guard = (
        await RenderGuard.capture(
            db,
            group_id,
            [zone.name, changes.get("name") or zone.name, *(r.name for r in rehome)],
        )
        if {"view_id", "name"} & changes.keys()
        else None
    )
    before = {k: getattr(zone, k, None) for k in changes}
    for k, v in changes.items():
        setattr(zone, k, v)
    if rehome:
        await rehome_auto_reverse_zones(db, rehome, changes["view_id"], zone, current_user)
    if render_guard is not None:
        await render_guard.check(db, f"update zone {zone.name!r}")
    if soa_changed:
        bump_zone_serial(zone)
    if dnssec_flip == "dnssec_sign":
        await enqueue_dnssec_op(db, zone, "dnssec_sign")
    elif dnssec_flip == "dnssec_unsign":
        unsign_old_value = await _flip_dnssec_off(db, zone)
    # #3389: write the zone row before the audit row, so this request takes
    # the zone row before the audit-chain lock, as every record writer does.
    # Left for the commit, this UPDATE ran after the lock and deadlocked with
    # a record writer holding the row (see ``_replace_update_acl_rows``).
    await db.flush()
    if soa_changed:
        # #1774: a technitium_api server holds the zone in a daemon the bundle
        # never reaches, so a changed SOA / NS / TTL is written to it now, before
        # the commit, as the create is. A refusal is a 502 and the row rolls back.
        for api_server in await technitium_api_apex.technitium_api_servers(db, zone.group_id):
            try:
                await technitium_api_apex.sync_zone_apex(
                    db, zone, api_server, get_driver(api_server.driver)
                )
            except Exception as exc:  # noqa: BLE001 — surfaced verbatim
                raise HTTPException(
                    status_code=502,
                    detail=(
                        f"Failed to update zone {zone.name} on {api_server.name}: "
                        f"{_exc_text(exc).rstrip('. ')}. The change was not saved in SpatiumDDI."
                    ),
                ) from exc
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="update",
            resource_type="dns_zone",
            resource_id=str(zone.id),
            resource_display=zone.name,
            # ``unsign_old_value``: the DS set an unsign cleared (#7391).
            **(
                audit_diff(before, changes)
                if unsign_old_value is None
                else {
                    **audit_diff(before, changes),
                    "old_value": {
                        **(audit_diff(before, changes)["old_value"] or {}),
                        **unsign_old_value,
                    },
                }
            ),
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    # #3688: answer from the transaction's own state. A zone delete queued
    # behind the zone-row lock runs the moment we commit, so a refresh or
    # read AFTER the commit finds the row gone and 500s a committed edit.
    await db.flush()
    await db.refresh(zone)
    out = await _zone_out(db, zone)
    await db.commit()
    return out


# ── Dynamic-update (RFC 2136) ACLs (issue #641) ─────────────────────────────

_ACL_MATCH_KINDS = frozenset({"tsig_key", "ip"})
_ACL_ACTIONS = frozenset({"grant", "deny"})
# ``selfsub`` / ``selfwild`` (#3582) take no name: BIND ignores the name field
# for the ``self`` family and refuses one that is not the identity, so the
# renderers write ``.``. ``tcp-self`` / ``6to4-self`` trust a TCP source
# address and ``external`` needs a daemon, so they are deliberately absent.
_ACL_NAME_SCOPES = frozenset(
    {"self", "selfsub", "selfwild", "subdomain", "zonesub", "wildcard", "name"}
)


class UpdateAclEntryIn(BaseModel):
    """One dynamic-update ACL grant/deny in a full-replace payload."""

    match_kind: str  # tsig_key | ip
    action: str = "grant"
    ip_cidr: str | None = None
    tsig_key_id: uuid.UUID | None = None
    name_scope: str | None = None
    name_pattern: str | None = None
    record_types: list[str] | None = None

    @field_validator("match_kind")
    @classmethod
    def _v_kind(cls, v: str) -> str:
        if v not in _ACL_MATCH_KINDS:
            raise ValueError(f"match_kind must be one of {sorted(_ACL_MATCH_KINDS)}")
        return v

    @field_validator("action")
    @classmethod
    def _v_action(cls, v: str) -> str:
        if v not in _ACL_ACTIONS:
            raise ValueError(f"action must be one of {sorted(_ACL_ACTIONS)}")
        return v

    @field_validator("name_scope")
    @classmethod
    def _v_scope(cls, v: str | None) -> str | None:
        if v is not None and v not in _ACL_NAME_SCOPES:
            raise ValueError(f"name_scope must be one of {sorted(_ACL_NAME_SCOPES)}")
        return v

    @model_validator(mode="after")
    def _v_rendered_fields(self) -> UpdateAclEntryIn:
        # #1357 — both reach the zone's ``update-policy`` rule verbatim, and
        # a rule BIND refuses fails the whole group's config. Checked here so
        # REST and the MCP apply path (which builds this model) share it.
        try:
            self.name_pattern, self.record_types = validate_update_acl_entry(
                self.name_scope, self.name_pattern, self.record_types
            )
        except ViewValidationError as exc:
            raise ValueError(f"{exc.field}: {exc}") from exc
        return self

    @model_validator(mode="after")
    def _v_identity(self) -> UpdateAclEntryIn:
        # Exactly one identity column, matching the DB CHECK constraint.
        if self.match_kind == "tsig_key":
            if self.tsig_key_id is None or self.ip_cidr is not None:
                raise ValueError("a tsig_key entry requires tsig_key_id and no ip_cidr")
        else:  # ip
            if self.ip_cidr is None or self.tsig_key_id is not None:
                raise ValueError("an ip entry requires ip_cidr and no tsig_key_id")
            try:
                # Normalise + validate. strict=False accepts host bits set
                # (a bare host becomes /32 or /128).
                self.ip_cidr = str(parse_network(self.ip_cidr))
            except ValueError as exc:
                raise ValueError(f"invalid ip_cidr: {exc}") from exc
        return self


class UpdateAclEntryOut(BaseModel):
    id: uuid.UUID
    seq: int
    action: str
    match_kind: str
    ip_cidr: str | None
    tsig_key_id: uuid.UUID | None
    tsig_key_name: str | None
    name_scope: str | None
    name_pattern: str | None
    record_types: list[str] | None


class DynamicUpdateCapsOut(BaseModel):
    supports_ip_acl: bool
    supports_tsig_acl: bool
    supports_name_scoping: bool
    supports_per_type: bool
    coarse_enum_only: bool
    supported: bool  # any surface at all — else the feature 422s for this group


class ZoneUpdateAclReplace(BaseModel):
    # Optionally flip the zone's dynamic_update_enabled flag in the same
    # call so the UI can toggle + set the ACL atomically. None = leave as-is.
    dynamic_update_enabled: bool | None = None
    entries: list[UpdateAclEntryIn] = Field(default_factory=list)
    # Optimistic-concurrency token (#3381): the ``version`` the caller read
    # from GET / a previous PUT. A mismatch against the stored ACL answers
    # 409 and changes nothing. Omitted = replace unconditionally.
    expected_version: str | None = None
    # #7389 — what to write on a Windows DNS server's own zone setting.
    # ``refuse_all`` sets it to None: the computers and domain controllers of
    # the domain can then no longer register their names in the zone. Nothing
    # else ever writes None; ``dynamic_update_enabled: false`` alone leaves
    # the server's setting as it is.
    windows_updates: Literal["allow", "refuse_all"] | None = None

    @model_validator(mode="after")
    def _windows_updates_sets_flag(self) -> ZoneUpdateAclReplace:
        if self.windows_updates is not None:
            enabled = self.windows_updates == "allow"
            if self.dynamic_update_enabled not in (None, enabled):
                raise ValueError(
                    f"windows_updates={self.windows_updates!r} contradicts "
                    f"dynamic_update_enabled={self.dynamic_update_enabled}"
                )
            self.dynamic_update_enabled = enabled
        return self


class WindowsDynamicUpdateOut(BaseModel):
    """One Windows DNS server's own dynamic-update setting of the zone."""

    server_name: str
    mode: Literal["none", "secure", "nonsecure_and_secure"] | None = None
    error: str | None = None


class ZoneUpdateAclResponse(BaseModel):
    zone_id: uuid.UUID
    # Opaque hash of the stored ACL state (flag + ordered entries).
    version: str = ""
    dynamic_update_enabled: bool
    driver_names: list[str]
    caps: DynamicUpdateCapsOut
    entries: list[UpdateAclEntryOut]
    # Non-fatal warnings from the driver (e.g. "IP entries are UDP-spoofable").
    warnings: list[str] = Field(default_factory=list)
    # #7389 — read from each Windows DNS server of the group.
    windows_servers: list[WindowsDynamicUpdateOut] = Field(default_factory=list)


async def _windows_update_states(
    db: DB, group_id: uuid.UUID, zone: DNSZone
) -> list[WindowsDynamicUpdateOut]:
    """What the zone's ``DynamicUpdate`` is on each Windows server (#7389). The
    stored flag says what SpatiumDDI was asked, not what the server does."""
    from app.services.cutover.readiness import normalize_dynamic_update  # noqa: PLC0415

    if zone.zone_type != "primary":
        return []
    servers = (
        await db.scalars(
            select(DNSServer)
            .where(DNSServer.group_id == group_id, DNSServer.driver == "windows_dns")
            .order_by(DNSServer.name)
        )
    ).all()
    drv: Any = get_driver("windows_dns")

    async def _read(server: DNSServer) -> WindowsDynamicUpdateOut:
        out = WindowsDynamicUpdateOut(server_name=server.name)
        if server.credentials_encrypted is None:
            out.error = "No WinRM credentials: SpatiumDDI cannot read or change its setting."
        elif not server.is_enabled:
            out.error = "The server is turned off."
        else:
            try:
                raw = await drv.read_dynamic_update_mode(server, zone.name)
                out.mode = cast(Any, normalize_dynamic_update(raw))
            except Exception as exc:  # noqa: BLE001 — shown, never fails the read
                out.error = f"Could not be read: {ps_error_text(str(exc), 200)}"
        return out

    return list(await asyncio.gather(*(_read(s) for s in servers)))


def _acl_version(enabled: bool, entries: list[UpdateAclEntryOut]) -> str:
    """Version token for a zone's dynamic-update ACL (#3381).

    A hash of the canonical state — the enable flag plus the ordered entries,
    excluding row ids (a replace re-creates every row, so ids would change
    the token on a no-op save). Derived, so it needs no column.
    """
    canon = [
        bool(enabled),
        [
            [
                e.action,
                e.match_kind,
                e.ip_cidr,
                str(e.tsig_key_id) if e.tsig_key_id else None,
                e.name_scope,
                e.name_pattern,
                sorted(e.record_types) if e.record_types else None,
            ]
            for e in entries
        ],
    ]
    return hashlib.sha256(json.dumps(canon, separators=(",", ":")).encode()).hexdigest()[:32]


# Advisory-lock namespace for a zone's dynamic-update ACL replace (#3381).
_LOCK_NS_ZONE_UPDATE_ACL = 0x3381_0AC1


async def _lock_acl_and_check_version(db: DB, zone: DNSZone, expected_version: str | None) -> None:
    """Serialise ACL replaces on one zone, then refuse a stale one (#3381).

    Every ACL writer (the REST PUT and the MCP apply) calls this before
    touching the rows, so the version compare and the write are one step
    against any other writer. A per-zone advisory lock, not ``FOR UPDATE``
    on the zone row: only ACL writers take it, and they take it before
    anything else, so it cannot close a cycle. A zone-row lock would — a
    record or zone edit holds the audit-chain lock and then updates the
    zone row, while this request would hold the row and then want the
    audit lock at commit. ``expected_version=None`` replaces
    unconditionally (still serialised).
    """
    key = zlib.crc32(str(zone.id).encode("utf-8"))
    if key >= 2**31:
        key -= 2**32
    await db.execute(select(func.pg_advisory_xact_lock(_LOCK_NS_ZONE_UPDATE_ACL, key)))
    if expected_version is None:
        return
    await db.refresh(zone, ["dynamic_update_enabled"])
    current = _acl_version(zone.dynamic_update_enabled, await _load_acl_out(db, zone.id))
    if current != expected_version:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "ACL_VERSION_CONFLICT",
                "message": (
                    "Someone changed this ACL since you opened it. "
                    "Reload to see the current entries."
                ),
                "current_version": current,
            },
        )


async def _group_driver_names(db: DB, group_id: uuid.UUID) -> list[str]:
    """Distinct driver names among a group's servers.

    Defaults to ``["bind9"]`` when the group has no servers yet (the
    flagship backend — the operator hasn't added a server to say
    otherwise). The dynamic-update caps + validation are computed against
    every driver in this set, so a mixed-driver group only gets what all
    of its drivers can express.
    """
    rows = (
        (
            await db.execute(
                select(DNSServer.driver).where(DNSServer.group_id == group_id).distinct()
            )
        )
        .scalars()
        .all()
    )
    names = sorted({d for d in rows if d})
    return names or ["bind9"]


def _effective_dynamic_update_caps(driver_names: list[str]) -> DynamicUpdateCaps:
    """AND the per-driver caps across a group's drivers (conservative)."""
    per = [get_driver(n).dynamic_update_caps for n in driver_names]
    if not per:
        return DynamicUpdateCaps()
    return DynamicUpdateCaps(
        supports_ip_acl=all(c.supports_ip_acl for c in per),
        supports_tsig_acl=all(c.supports_tsig_acl for c in per),
        supports_name_scoping=all(c.supports_name_scoping for c in per),
        supports_per_type=all(c.supports_per_type for c in per),
        coarse_enum_only=any(c.coarse_enum_only for c in per),
    )


def _caps_out(caps: DynamicUpdateCaps) -> DynamicUpdateCapsOut:
    return DynamicUpdateCapsOut(
        supports_ip_acl=caps.supports_ip_acl,
        supports_tsig_acl=caps.supports_tsig_acl,
        supports_name_scoping=caps.supports_name_scoping,
        supports_per_type=caps.supports_per_type,
        coarse_enum_only=caps.coarse_enum_only,
        supported=(
            caps.supports_ip_acl
            or caps.supports_tsig_acl
            or caps.supports_name_scoping
            or caps.coarse_enum_only
        ),
    )


async def _load_acl_out(db: DB, zone_id: uuid.UUID) -> list[UpdateAclEntryOut]:
    rows = (
        await db.execute(
            select(DNSZoneUpdateAcl, DNSTSIGKey.name)
            .outerjoin(DNSTSIGKey, DNSZoneUpdateAcl.tsig_key_id == DNSTSIGKey.id)
            .where(DNSZoneUpdateAcl.zone_id == zone_id)
            # ``id`` breaks a ``seq`` tie (the index is not unique), so two
            # reads of an unchanged ACL list it, and version it, alike (#3381).
            .order_by(DNSZoneUpdateAcl.seq, DNSZoneUpdateAcl.id)
        )
    ).all()
    return [
        UpdateAclEntryOut(
            id=acl.id,
            seq=acl.seq,
            action=acl.action,
            match_kind=acl.match_kind,
            ip_cidr=acl.ip_cidr,
            tsig_key_id=acl.tsig_key_id,
            tsig_key_name=key_name,
            name_scope=acl.name_scope,
            name_pattern=acl.name_pattern,
            record_types=acl.record_types,
        )
        for acl, key_name in rows
    ]


@router.get(
    "/groups/{group_id}/dynamic-update-caps",
    response_model=DynamicUpdateCapsOut,
    dependencies=[Depends(require_module("dns.dynamic_update_acl"))],
)
async def get_group_dynamic_update_caps(
    group_id: uuid.UUID, db: DB, _: CurrentUser
) -> DynamicUpdateCapsOut:
    """What dynamic-update ACL controls this group's driver(s) can express.

    The UI reads this to render only the supported controls (and to grey
    the whole feature out for a cloud-driver group, where ``supported`` is
    False and any PUT 422s).
    """
    await _require_group(group_id, db)
    driver_names = await _group_driver_names(db, group_id)
    return _caps_out(_effective_dynamic_update_caps(driver_names))


@router.get(
    "/groups/{group_id}/zones/{zone_id}/update-acl",
    response_model=ZoneUpdateAclResponse,
    dependencies=[Depends(require_module("dns.dynamic_update_acl"))],
)
async def get_zone_update_acl(
    group_id: uuid.UUID, zone_id: uuid.UUID, db: DB, current_user: CurrentUser
) -> ZoneUpdateAclResponse:
    zone = await _require_zone(group_id, zone_id, db, current_user)
    driver_names = await _group_driver_names(db, group_id)
    caps = _effective_dynamic_update_caps(driver_names)
    entries = await _load_acl_out(db, zone.id)
    # Re-validate current state so the UI can surface standing warnings
    # (e.g. an IP entry that predates a driver change) without a write.
    warnings: list[str] = []
    if entries:
        neutral = [
            UpdateAclEntry(
                match_kind=e.match_kind,
                action=e.action,
                ip_cidr=e.ip_cidr,
                tsig_key_name=e.tsig_key_name,
                name_scope=e.name_scope,
                name_pattern=e.name_pattern,
                record_types=tuple(e.record_types) if e.record_types else None,
            )
            for e in entries
        ]
        for name in driver_names:
            try:
                warnings.extend(get_driver(name).validate_update_acl(zone.name, neutral))
            except UpdateAclConflictError as exc:
                # Stored before the driver refused the combination (#4569):
                # it still renders, as the driver documents, and an untouched
                # save is accepted, so say what it does rather than "re-save".
                warnings.append(f"{name}: {exc}")
            except ValueError:
                # A standing entry the current driver can't honour — surface
                # it as a warning rather than 500 the read.
                warnings.append(
                    f"{name}: the current ACL contains entries this driver cannot "
                    "render; re-save to reconcile."
                )
    return ZoneUpdateAclResponse(
        zone_id=zone.id,
        version=_acl_version(zone.dynamic_update_enabled, entries),
        dynamic_update_enabled=zone.dynamic_update_enabled,
        driver_names=driver_names,
        caps=_caps_out(caps),
        entries=entries,
        warnings=sorted(set(warnings)),
        windows_servers=await _windows_update_states(db, group_id, zone),
    )


async def _push_windows_dynamic_update(
    db: DB,
    group_id: uuid.UUID,
    zone: DNSZone,
    enabled: bool,
    has_ip: bool,
    *,
    was_enabled: bool,
    had_ip: bool,
    asked: str | None = None,
) -> list[str]:
    """Push the mapped Windows ``-DynamicUpdate`` enum to every Windows-driver
    server in the group over WinRM (issue #641). Windows is agentless, so the
    coarse zone enum (None/Secure/NonsecureAndSecure) is pushed here rather
    than via the config bundle. Best-effort — returns warnings, never raises.

    #7389 — the server has a setting of its own (Secure on a domain, which its
    computers register through), so it is written only when this save changes
    what SpatiumDDI asks of it, and ``None`` only for ``asked="refuse_all"``.
    Switched off otherwise, the server is left alone; except where SpatiumDDI
    had opened it to any client for an address entry, which is taken back.
    ``Nonsecure and secure`` that SpatiumDDI did not set is never narrowed.
    """
    from app.drivers.dns.windows import windows_dynamic_update_mode  # noqa: PLC0415
    from app.services.cutover.readiness import normalize_dynamic_update  # noqa: PLC0415

    servers = (
        (
            await db.execute(
                select(DNSServer).where(
                    DNSServer.group_id == group_id,
                    DNSServer.driver == "windows_dns",
                    DNSServer.credentials_encrypted.isnot(None),
                )
            )
        )
        .scalars()
        .all()
    )
    if not servers:
        return []
    mode: str | None = windows_dynamic_update_mode(enabled, has_ip)
    closing = False
    if asked != "refuse_all":
        if not enabled:
            closing = was_enabled and had_ip
            mode = "Secure" if closing else None
        elif asked is None and was_enabled and had_ip == has_ip:
            return []
    drv: Any = get_driver("windows_dns")
    warnings: list[str] = []
    for s in servers:
        target = mode
        try:
            if target == "Secure" and (closing or not had_ip):
                current = await drv.read_dynamic_update_mode(s, zone.name)
                opened = normalize_dynamic_update(current) == "nonsecure_and_secure"
                # Closing takes back only what is open; switching on leaves a
                # server alone that already takes more than Secure does.
                if opened != closing:
                    target = None
            if target is not None:
                await drv.apply_dynamic_update_mode(s, zone.name, target)
        except Exception as exc:  # noqa: BLE001 — WinRM push is best-effort
            warnings.append(
                f"Windows server {s.name!r}: could not set DynamicUpdate={target} ({exc})"
                + (". It may still accept updates from ANY client." if closing else "")
            )
            continue
        if target is None:
            if not enabled:
                warnings.append(
                    f"Windows server {s.name!r} was not changed: it keeps its own dynamic "
                    "update setting, which may accept updates from the computers of its domain. "
                    'To refuse every update there, send windows_updates="refuse_all".'
                )
        elif target == "None":
            warnings.append(
                f"Windows server {s.name!r} now refuses all dynamic updates of this zone: "
                "computers and domain controllers of the domain can no longer register their "
                "names in it."
            )
    if mode == "NonsecureAndSecure":
        warnings.append(
            "Windows maps this ACL to 'NonsecureAndSecure' — the zone accepts "
            "dynamic updates from ANY nonsecure client, not just the configured "
            "IP range. Prefer a TSIG/secure grant on Windows."
        )
    return warnings


async def _validate_update_acl_body(
    db: DB,
    group_id: uuid.UUID,
    zone: DNSZone,
    body: ZoneUpdateAclReplace,
    *,
    tolerate_conflict: bool = False,
) -> tuple[list[str], list[str]]:
    """Validate a full-replace ACL payload without writing (#3738).

    Verifies every referenced TSIG key belongs to the group and runs the
    driver capability gate (422 on a hard-unsupported entry). Returns
    ``(driver_names, warnings)``. Run before the no-op shortcut so an
    unchanged save is refused exactly as it was before, except for an ACL
    whose entries conflict with each other on a driver (#4569): that is refused
    only when the save changes the ACL (``tolerate_conflict`` turns it into a
    warning), so an install that stored one can still save the rest.
    """
    driver_names = await _group_driver_names(db, group_id)

    key_ids = [e.tsig_key_id for e in body.entries if e.tsig_key_id is not None]
    key_name_by_id: dict[uuid.UUID, str] = {}
    if key_ids:
        krows = (
            (
                await db.execute(
                    select(DNSTSIGKey).where(
                        DNSTSIGKey.group_id == group_id, DNSTSIGKey.id.in_(key_ids)
                    )
                )
            )
            .scalars()
            .all()
        )
        key_name_by_id = {k.id: k.name for k in krows}
        missing = [str(kid) for kid in key_ids if kid not in key_name_by_id]
        if missing:
            raise HTTPException(
                status_code=422,
                detail=f"TSIG key(s) not found in this group: {', '.join(missing)}",
            )

    neutral = [
        UpdateAclEntry(
            match_kind=e.match_kind,
            action=e.action,
            ip_cidr=e.ip_cidr,
            tsig_key_name=(key_name_by_id.get(e.tsig_key_id) if e.tsig_key_id else None),
            name_scope=e.name_scope,
            name_pattern=e.name_pattern,
            record_types=tuple(e.record_types) if e.record_types else None,
        )
        for e in body.entries
    ]
    warnings: list[str] = []
    for name in driver_names:
        try:
            warnings.extend(get_driver(name).validate_update_acl(zone.name, neutral))
        except UpdateAclConflictError as exc:
            if not tolerate_conflict:
                raise HTTPException(
                    status_code=422,
                    detail={"code": "DYNAMIC_UPDATE_UNSUPPORTED", "message": str(exc)},
                ) from exc
            warnings.append(f"{name}: {exc}")
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail={"code": "DYNAMIC_UPDATE_UNSUPPORTED", "message": str(exc)},
            ) from exc
    return driver_names, warnings


async def _replace_update_acl_rows(
    db: DB,
    group_id: uuid.UUID,
    zone: DNSZone,
    body: ZoneUpdateAclReplace,
    *,
    tolerate_conflict: bool = False,
) -> tuple[list[str], list[str]]:
    """Validate + replace a zone's ACL rows in the session (no audit/commit).

    Shared by the REST PUT endpoint and the MCP ``set_zone_update_acl``
    apply. Validates (see ``_validate_update_acl_body``), then drops +
    re-inserts the ordered set and optionally flips
    ``dynamic_update_enabled``. Returns ``(driver_names, warnings)``; the
    caller writes the audit row + commits.
    """
    driver_names, warnings = await _validate_update_acl_body(
        db, group_id, zone, body, tolerate_conflict=tolerate_conflict
    )

    # Replace: drop existing rows, insert the new ordered set (seq = position).
    await db.execute(sa_delete(DNSZoneUpdateAcl).where(DNSZoneUpdateAcl.zone_id == zone.id))
    # #1111 — a Core delete is invisible to the bundle dirty-mark listener.
    # Clearing the ACL to an empty list writes nothing else, so without this
    # the agents keep serving the revoked ``allow-update``.
    await mark_bundles_dirty(db, zone_ids=[zone.id])
    for seq, e in enumerate(body.entries):
        db.add(
            DNSZoneUpdateAcl(
                zone_id=zone.id,
                seq=seq,
                action=e.action,
                match_kind=e.match_kind,
                tsig_key_id=e.tsig_key_id,
                ip_cidr=e.ip_cidr,
                name_scope=e.name_scope,
                name_pattern=e.name_pattern,
                record_types=e.record_types,
            )
        )
    if body.dynamic_update_enabled is not None:
        zone.dynamic_update_enabled = body.dynamic_update_enabled
        # #3389: write the zone row now, before the caller adds its audit row.
        # The flush that carries an audit row takes the audit-chain lock first
        # (``compute_audit_hashes`` runs in ``before_flush``), so a flag change
        # left for the commit waited for the zone row while holding that lock,
        # and a record writer, which holds the row from its serial-bump flush
        # on, waited for the lock at its own commit: Postgres aborted one (500).
        await db.flush()
    return driver_names, warnings


@router.put(
    "/groups/{group_id}/zones/{zone_id}/update-acl",
    response_model=ZoneUpdateAclResponse,
    dependencies=[Depends(require_module("dns.dynamic_update_acl"))],
)
async def replace_zone_update_acl(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: ZoneUpdateAclReplace,
    db: DB,
    current_user: SuperAdmin,
) -> ZoneUpdateAclResponse:
    """Full ordered replace of a zone's dynamic-update ACL (issue #641).

    Validates every entry against the group's driver(s) *before* touching
    the DB: a hard-unsupported entry (e.g. any entry on a cloud driver, or
    a name-scoped entry on coarse-only BIND9-P1) 422s with
    ``DYNAMIC_UPDATE_UNSUPPORTED``; lossy-but-accepted mappings come back as
    ``warnings``. Secrets never appear in the response — TSIG entries carry
    a ``tsig_key_name`` only.
    """
    zone = await _require_zone(group_id, zone_id, db, current_user)
    _reject_if_synthesised_zone(zone, "edit")
    await _lock_acl_and_check_version(db, zone, body.expected_version)

    # #3738 — audit only what changed; a save that changes nothing writes no
    # audit row, no wake and no Windows push, and answers with the stored state.
    old_entries = await _load_acl_out(db, zone.id)

    # Entry order is meaningful (seq = first-match order in update-policy),
    # so entries compare as an ordered list; only record_types is a set.
    def _canon(rows: Any) -> list[Any]:
        return [
            (
                r.action,
                r.match_kind,
                r.ip_cidr,
                str(r.tsig_key_id) if r.tsig_key_id else None,
                r.name_scope,
                r.name_pattern,
                sorted(r.record_types) if r.record_types else None,
            )
            for r in rows
        ]

    changed_fields: list[str] = []
    if _canon(old_entries) != _canon(body.entries):
        changed_fields.append("update_acl")
    if (
        body.dynamic_update_enabled is not None
        and body.dynamic_update_enabled != zone.dynamic_update_enabled
    ):
        changed_fields.append("dynamic_update_enabled")
    # #7389 — asked of the servers, so it is a change whatever is stored.
    if body.windows_updates is not None:
        changed_fields.append("windows_dynamic_update")
    # Validate before the no-op shortcut so an unchanged save is refused as it
    # always was, bar a stored conflict (#4569), which only a change refuses.
    await _validate_update_acl_body(
        db, group_id, zone, body, tolerate_conflict="update_acl" not in changed_fields
    )
    if not changed_fields:
        # Ends the ACL lock: the read below asks the Windows servers.
        await db.commit()
        return await get_zone_update_acl(group_id, zone_id, db, current_user)

    # #883 — old -> new for revert: the ACL as its canonical rows, the flag as is.
    acl_old: dict[str, Any] = {}
    acl_new: dict[str, Any] = {}
    if "update_acl" in changed_fields:
        acl_old["update_acl"] = audit_value(_canon(old_entries))
        acl_new["update_acl"] = audit_value(_canon(body.entries))
    if "dynamic_update_enabled" in changed_fields:
        acl_old["dynamic_update_enabled"] = zone.dynamic_update_enabled
        acl_new["dynamic_update_enabled"] = body.dynamic_update_enabled

    was_enabled = zone.dynamic_update_enabled
    had_ip = any(e.match_kind == "ip" for e in old_entries)
    driver_names, warnings = await _replace_update_acl_rows(
        db, group_id, zone, body, tolerate_conflict="update_acl" not in changed_fields
    )

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="update",
            resource_type="dns_zone",
            resource_id=str(zone.id),
            resource_display=f"{zone.name} dynamic-update ACL",
            changed_fields=changed_fields,
            old_value=acl_old,
            new_value=acl_new,
            result="success",
        )
    )
    collect_wake(dns_group_channel(group_id))
    await db.commit()
    await db.refresh(zone)

    # Windows DNS is agentless — push the coarse zone enum over WinRM now
    # (BIND9 / PowerDNS pick the ACL up via the config bundle long-poll).
    win_warnings = await _push_windows_dynamic_update(
        db,
        group_id,
        zone,
        zone.dynamic_update_enabled,
        any(e.match_kind == "ip" for e in body.entries),
        was_enabled=was_enabled,
        had_ip=had_ip,
        asked=body.windows_updates,
    )

    caps = _effective_dynamic_update_caps(driver_names)
    new_entries = await _load_acl_out(db, zone.id)
    return ZoneUpdateAclResponse(
        zone_id=zone.id,
        version=_acl_version(zone.dynamic_update_enabled, new_entries),
        dynamic_update_enabled=zone.dynamic_update_enabled,
        driver_names=driver_names,
        caps=_caps_out(caps),
        entries=new_entries,
        warnings=sorted(set(warnings + win_warnings)),
        windows_servers=await _windows_update_states(db, group_id, zone),
    )


# ── DNSSEC policies (issue #49) ─────────────────────────────────────────────


class DNSSECPolicyCreate(BaseModel):
    name: str
    description: str = ""
    algorithm: str = "ecdsap256sha256"
    ksk_lifetime_days: int = 0
    zsk_lifetime_days: int = 90
    nsec3: bool = False
    nsec3_iterations: int = 0
    nsec3_salt_length: int = 0
    nsec3_optout: bool = False

    @field_validator("algorithm")
    @classmethod
    def _algo(cls, v: str) -> str:
        if v not in DNSSEC_ALGORITHMS:
            raise ValueError(f"algorithm must be one of {sorted(DNSSEC_ALGORITHMS)}")
        return v

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = (v or "").strip()
        if not v or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", v):
            raise ValueError("name must be 1-64 chars of [A-Za-z0-9_-]")
        return v

    @field_validator("ksk_lifetime_days")
    @classmethod
    def _ksk_lifetime(cls, v: int) -> int:
        return validate_key_lifetime_days(v, key="ksk")

    @field_validator("zsk_lifetime_days")
    @classmethod
    def _zsk_lifetime(cls, v: int) -> int:
        return validate_key_lifetime_days(v, key="zsk")

    @field_validator("nsec3_iterations")
    @classmethod
    def _iterations(cls, v: int) -> int:
        return validate_nsec3_iterations(v)

    @field_validator("nsec3_salt_length")
    @classmethod
    def _salt(cls, v: int) -> int:
        return validate_nsec3_salt_length(v)


class DNSSECPolicyUpdate(BaseModel):
    description: str | None = None
    algorithm: str | None = None
    ksk_lifetime_days: int | None = None
    zsk_lifetime_days: int | None = None
    nsec3: bool | None = None
    nsec3_iterations: int | None = None
    nsec3_salt_length: int | None = None
    nsec3_optout: bool | None = None

    @field_validator("algorithm")
    @classmethod
    def _algo(cls, v: str | None) -> str | None:
        if v is not None and v not in DNSSEC_ALGORITHMS:
            raise ValueError(f"algorithm must be one of {sorted(DNSSEC_ALGORITHMS)}")
        return v

    @field_validator("ksk_lifetime_days")
    @classmethod
    def _ksk_lifetime(cls, v: int | None) -> int | None:
        return None if v is None else validate_key_lifetime_days(v, key="ksk")

    @field_validator("zsk_lifetime_days")
    @classmethod
    def _zsk_lifetime(cls, v: int | None) -> int | None:
        return None if v is None else validate_key_lifetime_days(v, key="zsk")

    @field_validator("nsec3_iterations")
    @classmethod
    def _iterations(cls, v: int | None) -> int | None:
        return None if v is None else validate_nsec3_iterations(v)

    @field_validator("nsec3_salt_length")
    @classmethod
    def _salt(cls, v: int | None) -> int | None:
        return None if v is None else validate_nsec3_salt_length(v)


class DNSSECPolicyResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    is_builtin: bool
    algorithm: str
    ksk_lifetime_days: int
    zsk_lifetime_days: int
    nsec3: bool
    nsec3_iterations: int
    nsec3_salt_length: int
    nsec3_optout: bool
    created_at: datetime
    modified_at: datetime

    model_config = {"from_attributes": True}


@router.get("/dnssec-policies", response_model=list[DNSSECPolicyResponse])
async def list_dnssec_policies(db: DB, _: CurrentUser) -> list[DNSSECPolicy]:
    rows = (await db.execute(select(DNSSECPolicy).order_by(DNSSECPolicy.name))).scalars().all()
    return list(rows)


@router.post("/dnssec-policies", response_model=DNSSECPolicyResponse, status_code=201)
async def create_dnssec_policy(
    body: DNSSECPolicyCreate, db: DB, current_user: SuperAdmin
) -> DNSSECPolicy:
    existing = (
        await db.execute(select(DNSSECPolicy).where(DNSSECPolicy.name == body.name))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail=f"Policy '{body.name}' already exists")
    pol = DNSSECPolicy(**body.model_dump())
    db.add(pol)
    await db.flush()  # populate pol.id so the audit row can correlate
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="create",
            resource_type="dnssec_policy",
            resource_id=str(pol.id),
            resource_display=body.name,
            new_value=body.model_dump(),
            result="success",
        )
    )
    await db.commit()
    await db.refresh(pol)
    return pol


@router.put("/dnssec-policies/{policy_id}", response_model=DNSSECPolicyResponse)
async def update_dnssec_policy(
    policy_id: uuid.UUID, body: DNSSECPolicyUpdate, db: DB, current_user: SuperAdmin
) -> DNSSECPolicy:
    pol = await db.get(DNSSECPolicy, policy_id)
    if pol is None:
        raise HTTPException(status_code=404, detail="Policy not found")
    if pol.is_builtin:
        raise HTTPException(status_code=422, detail="Built-in policies cannot be edited")
    changes = body.model_dump(exclude_none=True)
    before = {k: getattr(pol, k, None) for k in changes}
    for k, v in changes.items():
        setattr(pol, k, v)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="update",
            resource_type="dnssec_policy",
            resource_id=str(pol.id),
            resource_display=pol.name,
            **audit_diff(before, changes),
            result="success",
        )
    )
    # A DNSSEC policy is shared across zones; wake every group that has a
    # zone referencing it so its agents re-render with the new params.
    affected_groups = (
        await db.execute(
            select(DNSZone.group_id).distinct().where(DNSZone.dnssec_policy_id == pol.id)
        )
    ).scalars()
    for gid in affected_groups:
        collect_wake(dns_group_channel(gid))
    await db.commit()
    await db.refresh(pol)
    return pol


@router.delete("/dnssec-policies/{policy_id}", status_code=204)
async def delete_dnssec_policy(policy_id: uuid.UUID, db: DB, current_user: SuperAdmin) -> None:
    pol = await db.get(DNSSECPolicy, policy_id)
    if pol is None:
        raise HTTPException(status_code=404, detail="Policy not found")
    if pol.is_builtin:
        raise HTTPException(status_code=422, detail="Built-in policies cannot be deleted")
    # Zones referencing it fall back to the built-in default (FK SET NULL).
    in_use = (
        await db.execute(
            select(func.count()).select_from(DNSZone).where(DNSZone.dnssec_policy_id == policy_id)
        )
    ).scalar_one()
    # Collect affected groups BEFORE the delete — the FK is SET NULL on
    # delete, so the references won't resolve afterward. Each such group's
    # zone falls back to the built-in default policy, changing its render.
    affected_groups = list(
        (
            await db.execute(
                select(DNSZone.group_id).distinct().where(DNSZone.dnssec_policy_id == policy_id)
            )
        ).scalars()
    )
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="delete",
            resource_type="dnssec_policy",
            resource_id=str(pol.id),
            resource_display=pol.name,
            new_value={"zones_reset_to_default": int(in_use)},
            result="success",
        )
    )
    for gid in affected_groups:
        collect_wake(dns_group_channel(gid))
    await db.delete(pol)
    await db.commit()


# ── Typed report envelopes (issue #917) ──────────────────────────────


class DNSSECKeyState(BaseModel):
    """One key's state as last reported by the agent.

    BIND owns the private keys under inline-signing; this is a read-only
    mirror, so ``reported_at`` being stale is the signal that the agent has
    stopped reporting rather than that the key stopped rotating.
    """

    key_tag: int | None = None
    key_type: str | None = None
    #: IANA DNSSEC algorithm number (13 = ECDSAP256SHA256) — #1812.
    algorithm: int | None = None
    #: IANA mnemonic for ``algorithm``; None for a number we do not know.
    algorithm_name: str | None = None
    state: str | None = None
    ds_records: list[str] = []
    timing: dict[str, Any] = {}
    reported_at: datetime | None = None


class ZoneDNSSECInfo(BaseModel):
    zone_id: uuid.UUID
    zone_name: str
    dnssec_enabled: bool
    dnssec_policy_id: uuid.UUID | None = None
    dnssec_ds_records: list[str] = []
    dnssec_synced_at: datetime | None = None
    # #4566 — when the DS set above replaced an earlier one (the server
    # regenerated or rolled its keys), so it has to be published at the
    # parent again. None for the first DS after signing.
    dnssec_ds_changed_at: datetime | None = None
    # #7391 — the DS records unsigns of the zone cleared: what to look for, and
    # remove, at the parent. While the zone is signed, only those of a key
    # that is not in use again (#7605).
    unsigned_ds_records: list[str] = []
    # #7605 — the ones among them that are not of the last unsign.
    earlier_ds_records: list[str] = []
    keys: list[DNSSECKeyState] = []
    # #1762 — the zone is signed and its group has more than one DNS server,
    # each signing with its own keys; ``signing_servers`` is that count.
    dnssec_multi_signer: bool = False
    signing_servers: int = 0
    # The group runs a driver SpatiumDDI does not sign on (the agentless
    # Technitium API driver); sign / re-sign are refused there. With
    # ``dnssec_enabled`` this is a zone signed before the refusal.
    signing_unmanaged: bool = False
    dnssec_unmanaged_warning: bool = False
    # #4623 — the zone holds a custom policy its PowerDNS group ignores.
    unapplied_warning: str | None = None


class ZoneTemplateParameter(BaseModel):
    key: str
    label: str
    type: str
    required: bool
    default: Any = None
    placeholder: str | None = None
    hint: str | None = None
    #: The text becomes a record's target name, relative to the zone unless it
    #: ends with a dot (#6425).
    name_target: bool = False


class ZoneTemplate(BaseModel):
    model_config = {"extra": "allow"}

    id: str
    name: str
    category: str
    description: str
    parameters: list[ZoneTemplateParameter] = []
    #: How many records the template stamps — rendered by the wizard, so it
    #: has to be on the schema and not left to ``extra``.
    record_count: int | None = None
    version: str | None = None
    source: str | None = None


class ZoneTemplateCatalog(BaseModel):
    templates: list[ZoneTemplate]


class DelegationRecordPreview(BaseModel):
    name: str
    record_type: str
    value: str
    ttl: int | None = None


class DelegationPreviewResponse(BaseModel):
    """What stamping a delegation into the parent zone would change.

    ``has_parent`` false means no managed primary parent zone exists, so there
    is nothing to delegate *from* — every other field is absent, and a client
    must not read that as "nothing to do".
    """

    has_parent: bool
    # #4258 — set with has_parent false when the nearest parent zone exists but
    # is a secondary / stub: why it cannot take the delegation.
    reason: str | None = None
    parent_zone_id: uuid.UUID | None = None
    parent_zone_name: str | None = None
    child_zone_id: uuid.UUID | None = None
    child_zone_name: str | None = None
    child_label: str | None = None
    ns_records_to_create: list[DelegationRecordPreview] = []
    glue_records_to_create: list[DelegationRecordPreview] = []
    existing_ns_records: list[DelegationRecordPreview] = []
    existing_glue_records: list[DelegationRecordPreview] = []
    warnings: list[str] = []
    child_apex_ns_count: int | None = None
    # #4389 — the view the parent zone is pinned to (None: every view).
    parent_view_name: str | None = None
    # #4388 — rows the delegation would write beside a CNAME in the parent: the
    # apply refuses (409) while any is listed.
    cname_conflicts: list[str] = []


@router.get("/groups/{group_id}/zones/{zone_id}/dnssec/info", response_model=ZoneDNSSECInfo)
async def get_zone_dnssec_info(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
) -> ZoneDNSSECInfo:
    """DNSSEC state + DS records for the zone-edit DNSSEC card.

    Reads the cached ``dnssec_ds_records`` + ``dnssec_synced_at`` the
    agent populates after a successful sign. No live agent round
    trip — the cache is refreshed every time the agent applies a
    sign / unsign op, so it tracks ground truth within one config
    sync cycle (typically <30s after the operator clicks Sign).
    """
    zone = await _require_zone(group_id, zone_id, db, current_user)
    keys = (
        (
            await db.execute(
                select(DNSKey)
                .where(DNSKey.zone_id == zone.id)
                .order_by(DNSKey.key_type, DNSKey.key_tag)
            )
        )
        .scalars()
        .all()
    )
    signers = await dnssec_signers.signing_server_count(db, zone.group_id)
    unmanaged = bool(await dnssec_signers.unmanaged_signing_group_ids(db, {zone.group_id}))
    left_ds, earlier_ds = await dnssec_signers.unsigned_ds_records(db, zone)
    return ZoneDNSSECInfo.model_validate(
        {
            "dnssec_ds_changed_at": await dnssec_signers.ds_changed_at(db, zone),
            "unsigned_ds_records": left_ds,
            "earlier_ds_records": earlier_ds,
            "dnssec_multi_signer": bool(zone.dnssec_enabled) and signers > 1,
            "signing_servers": signers,
            "signing_unmanaged": unmanaged,
            "dnssec_unmanaged_warning": bool(zone.dnssec_enabled) and unmanaged,
            "unapplied_warning": await dnssec_policy_support.stored_policy_warning(db, zone),
            "zone_id": str(zone.id),
            "zone_name": zone.name,
            "dnssec_enabled": zone.dnssec_enabled,
            "dnssec_policy_id": (str(zone.dnssec_policy_id) if zone.dnssec_policy_id else None),
            "dnssec_ds_records": zone.dnssec_ds_records or [],
            "dnssec_synced_at": (
                zone.dnssec_synced_at.isoformat() if zone.dnssec_synced_at else None
            ),
            "keys": [
                {
                    "key_tag": k.key_tag,
                    "key_type": k.key_type,
                    "algorithm": k.algorithm,
                    "algorithm_name": dnssec_algorithm_name(k.algorithm),
                    "state": k.state,
                    "ds_records": k.ds_records or [],
                    "timing": k.timing or {},
                    "reported_at": k.reported_at.isoformat() if k.reported_at else None,
                }
                for k in keys
            ],
        }
    )


@router.post(
    "/groups/{group_id}/zones/{zone_id}/dnssec/ack-ds-change",
    response_model=ZoneDNSSECInfo,
)
@token_write("Records the operator's DS-published acknowledgement as an audit row")
async def acknowledge_zone_dnssec_ds_change(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    db: DB,
    current_user: SuperAdmin,
) -> ZoneDNSSECInfo:
    """The operator published the zone's current DS set at the parent (#4566).

    Clears the "DS records changed" warning on the DNSSEC card. SpatiumDDI
    cannot see the parent zone, so this is the operator's word, recorded in the
    audit log with the DS set it covers; a later DS change warns again.
    """
    zone = await _require_zone(group_id, zone_id, db, current_user)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action=dnssec_signers.DS_ACK_AUDIT_ACTION,
            resource_type="dns_zone",
            resource_id=str(zone.id),
            resource_display=zone.name,
            new_value={"ds_records": [str(d) for d in zone.dnssec_ds_records or []]},
            result="success",
        )
    )
    await db.commit()
    return await get_zone_dnssec_info(group_id, zone_id, db, current_user)


class DNSSECRemovedDSRequest(BaseModel):
    #: The records the operator was shown, so one that an unsign adds
    #: meanwhile is not dropped with them.
    ds_records: list[str]


@router.post(
    "/groups/{group_id}/zones/{zone_id}/dnssec/ds-removed",
    response_model=ZoneDNSSECInfo,
)
@token_write("Records the operator's DS-removed-at-parent statement as an audit row")
async def acknowledge_zone_dnssec_ds_removed(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: DNSSECRemovedDSRequest,
    db: DB,
    current_user: SuperAdmin,
) -> ZoneDNSSECInfo:
    """The operator removed these DS records of an unsign at the parent (#7605).

    They leave the DNSSEC card. SpatiumDDI cannot see the parent zone, so this
    is the operator's word, recorded in the audit log; a later unsign that
    clears one of them names it again.
    """
    zone = await _require_zone(group_id, zone_id, db, current_user)
    left, _ = await dnssec_signers.unsigned_ds_records(db, zone)
    removed = [d for d in left if d in set(body.ds_records)]
    if removed:
        db.add(
            AuditLog(
                user_id=current_user.id,
                user_display_name=current_user.display_name,
                auth_source=current_user.auth_source,
                action=dnssec_signers.DS_REMOVED_AUDIT_ACTION,
                resource_type="dns_zone",
                resource_id=str(zone.id),
                resource_display=zone.name,
                new_value={"ds_records": removed},
                result="success",
            )
        )
        await db.commit()
    return await get_zone_dnssec_info(group_id, zone_id, db, current_user)


class DNSSECSignRequest(BaseModel):
    # Optional signing policy. null ⇒ BIND9 built-in "default". Ignored by
    # the PowerDNS path (online signing uses its own defaults), so a custom
    # policy on a PowerDNS group is refused with a 422 (#4567).
    policy_id: uuid.UUID | None = None


async def _flip_dnssec_off(db: DB, zone: DNSZone) -> dict[str, Any]:
    """Turn DNSSEC off for a zone: flag, cached key state, driver-side op.

    Returns the ``old_value`` the caller puts on its audit row: the DS set this
    clears, so it stays readable for the registrar (#7391). The parent zone is
    not asked, so nothing here refuses on a published DS.

    Deliberately UNGATED (#811 review): a flip-off on a group whose drivers
    could never have signed has nothing to unsign on the wire, and gating it
    would permanently trap the pre-#811 zones whose flag was accepted on
    e.g. a windows_dns group — "signed" in the UI, unsigned on the wire,
    with this the only API path that can clear the lie. The driver-side
    unsign op is enqueued only when every driver in the group can honour it
    (same subset the sign gate uses); on any other group there is nothing
    queued — the enqueue path's agentless immediate-apply could not process
    the DNSSEC_OP sentinel anyway.

    Shared by the unsign endpoint, the update-zone flag flip, and the
    Copilot's unsign apply, so their choreography (flag + DS/key cleanup +
    conditional enqueue) cannot drift apart.
    """
    old_value = {
        dnssec_signers.UNSIGNED_DS_AUDIT_KEY: [str(d) for d in zone.dnssec_ds_records or []]
    }
    zone.dnssec_enabled = False
    # Clear cached DS + per-key state now — the BIND9 agent only reports
    # signed zones, so it won't send a keys=[] report to clear these.
    await clear_dnssec_key_state(db, zone)
    res = await db.execute(select(DNSServer.driver).where(DNSServer.group_id == zone.group_id))
    drivers = {d for d in res.scalars().all() if d}
    if drivers and drivers <= _DRIVER_GATED_OPERATIONS["dnssec_unsign"]:
        await enqueue_dnssec_op(db, zone, "dnssec_unsign")
    return old_value


@router.post("/groups/{group_id}/zones/{zone_id}/dnssec/sign", response_model=ZoneResponse)
async def sign_zone_dnssec(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    db: DB,
    current_user: SuperAdmin,
    body: DNSSECSignRequest | None = None,
) -> ZoneResponse:
    """Enable DNSSEC signing for the zone (PowerDNS online signing #127 /
    BIND9 inline-signing #49).

    Driver-aware (``_check_driver_gated_operation``): allowed on PowerDNS +
    BIND9 groups, refused on Windows DNS. For BIND9 the signing is
    config-driven — flipping ``dnssec_enabled`` (+ optional ``policy_id``)
    reshapes the agent ConfigBundle, the agent re-renders the zone with
    ``dnssec-policy`` + ``inline-signing yes``, BIND auto-generates keys and
    signs, then reports DS + per-key state back. The enqueued op is a no-op
    on BIND9 (PowerDNS consumes it to drive its REST sign). The
    ``dnssec_enabled`` flag flips synchronously so the UI reflects intent
    immediately.
    """
    zone = await _require_zone(group_id, zone_id, db, current_user)
    _reject_if_synthesised_zone(zone, "dnssec_sign")
    await _check_driver_gated_operation("dnssec_sign", group_id, db)
    # #6541 — also on a re-sign, which the flush check does not see.
    refusal = await signed_zone_ttl.signing_refusal(db, zone)
    if refusal is not None:
        raise HTTPException(status_code=422, detail=refusal)
    zone.dnssec_enabled = True
    # Policy semantics: field present + value → set; field present + null →
    # reset to BIND's built-in ``default``; field omitted → leave unchanged
    # (so a re-sign that doesn't touch the picker keeps the current policy).
    if body is not None and "policy_id" in body.model_fields_set:
        if body.policy_id is None:
            zone.dnssec_policy_id = None
        else:
            pol = await db.get(DNSSECPolicy, body.policy_id)
            if pol is None:
                raise HTTPException(status_code=404, detail="DNSSEC policy not found")
            await _refuse_policy_on_powerdns(db, group_id, zone, body.policy_id)
            zone.dnssec_policy_id = body.policy_id
    await enqueue_dnssec_op(db, zone, "dnssec_sign")
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="dnssec_sign",
            resource_type="dns_zone",
            resource_id=str(zone.id),
            resource_display=zone.name,
            result="success",
        )
    )
    await db.commit()
    await db.refresh(zone)
    return await _zone_out(db, zone)


@router.post("/groups/{group_id}/zones/{zone_id}/dnssec/unsign", response_model=ZoneResponse)
async def unsign_zone_dnssec(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    db: DB,
    current_user: SuperAdmin,
) -> ZoneResponse:
    """Disable DNSSEC signing for the zone (issue #127, Phase 3c).

    Remove the zone's DS record at the parent (registrar) and wait for its TTL
    first. The call does not ask the parent and does not refuse on it (#7391);
    the DS set it clears is kept on the audit row and in ``dnssec/info``.

    Mirrors :func:`sign_zone_dnssec`, minus the driver gate: turning the
    flag OFF is allowed on any group (see :func:`_flip_dnssec_off` — a hard
    gate here would leave pre-#811 flagged-but-unsignable zones with no API
    remediation). On signing-capable groups the agent deletes the
    cryptokeys via REST, removes the ``PRESIGNED`` metadata, and the zone
    reverts to unsigned answers. A parent that still holds the old DS makes
    validating resolvers answer SERVFAIL.
    """
    zone = await _require_zone(group_id, zone_id, db, current_user)
    _reject_if_synthesised_zone(zone, "dnssec_unsign")
    old_value = await _flip_dnssec_off(db, zone)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="dnssec_unsign",
            resource_type="dns_zone",
            resource_id=str(zone.id),
            resource_display=zone.name,
            old_value=old_value,
            result="success",
        )
    )
    await db.commit()
    await db.refresh(zone)
    return await _zone_out(db, zone)


class DNSSECRolloverRequest(BaseModel):
    key_tag: int


@router.post("/groups/{group_id}/zones/{zone_id}/dnssec/rollover")
async def rollover_zone_dnssec_key(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: DNSSECRolloverRequest,
    db: DB,
    current_user: SuperAdmin,
) -> dict[str, Any]:
    """Force a manual KSK/ZSK rollover for a signed BIND9 or Technitium zone
    (issue #49, #1767).

    BIND9 (``rndc dnssec -rollover``) and Technitium
    (``zones/dnssec/properties/rolloverDnsKey``); PowerDNS does not roll keys
    and Windows DNS isn't supported. Enqueues a ``dnssec_rollover``
    op carrying the key tag; the agent runs the rollover and reports the new
    key set back on its next sync. The zone must already be signed.
    """
    zone = await _require_zone(group_id, zone_id, db, current_user)
    _reject_if_synthesised_zone(zone, "dnssec_rollover")
    if not zone.dnssec_enabled:
        raise HTTPException(status_code=409, detail="Zone is not DNSSEC-signed")
    await _check_driver_gated_operation("dnssec_rollover", group_id, db)
    op = await enqueue_record_op(
        db,
        zone,
        "dnssec_rollover",
        {"name": "@", "type": "DNSSEC_OP", "key_tag": body.key_tag},
    )
    if op is None:
        # #1946 — no row was written (no servers in the group, or no enabled
        # agent-based server; a missing primary flag no longer stops it,
        # #2276): answering ``queued`` would claim a rollover nobody runs.
        raise HTTPException(
            status_code=409,
            detail=("Nothing to run the rollover: the group has no enabled " "agent-based server"),
        )
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="dnssec_rollover",
            resource_type="dns_zone",
            resource_id=str(zone.id),
            resource_display=zone.name,
            new_value={"key_tag": body.key_tag},
            result="success",
        )
    )
    await db.commit()
    return {"status": "queued", "zone_id": str(zone.id), "key_tag": body.key_tag}


# ── Zone move between server groups (issue #935) ────────────────────────────
#
# Preview → commit, like the IPAM block move, because none of the
# consequences are guessable from the request. The heavy lifting lives in
# ``app.services.dns.zone_move``; the handlers parse, call, audit, commit.


class ZoneMovePreviewRequest(BaseModel):
    target_group_id: uuid.UUID
    #: #7392 — copy the TSIG keys the zone uses, and the target lacks, into the
    #: target group (name, algorithm and secret). Never overwrites a key.
    copy_tsig_keys: bool = False


class ZoneMovePreviewResponse(BaseModel):
    zone_id: uuid.UUID
    zone_name: str
    source_group_id: uuid.UUID
    source_group_name: str
    target_group_id: uuid.UUID
    target_group_name: str
    source_has_views: bool
    target_has_views: bool
    zone_view_action: str
    zone_view_from: str | None
    records_total: int
    records_trashed: int = 0
    records_trashed_widened: int = 0
    records_remapped: int
    records_widened: int
    records_cleared_inert: int
    records_widened_by_view: dict[str, int]
    acl_rows_remapped: int
    acl_keys_lost: list[str]
    #: #7604 — TSIG key names the target's ACL of the same name does not let in
    #: (needs the ``lost_update_grants`` acknowledgement).
    acl_list_keys_lost: list[str] = []
    pools_repointed: int
    zone_state_rows: int
    pending_ops: int
    scheduled_changes: int = 0
    dnssec_signed: bool
    dnssec_key_count: int
    acme_accounts: int
    source_drivers: list[str]
    target_drivers: list[str]
    name_collision: bool
    dnssec_unsupported_drivers: list[str]
    acl_names_remapped: list[str]
    acl_names_lost: list[str]
    key_names_lost: list[str]
    #: #7392 — TSIG key names only. ``keys_differ``: the target's key of that
    #: name has another secret or algorithm (needs the ``tsig_key_differs``
    #: acknowledgement). ``keys_copyable``: missing in the target and can be
    #: copied. ``keys_to_copy``: the ones this request copies.
    keys_differ: list[str] = []
    keys_copyable: list[str] = []
    keys_to_copy: list[str] = []
    #: #1784 — the experimental technitium_api target refuses this zone;
    #: non-null means the commit refuses, not waivable by acknowledgement.
    technitium_api_refusal: str | None = None
    #: #1858 — a TSIG key the zone uses resolves in the target to an
    #: algorithm a target driver cannot use; non-null means the commit
    #: refuses, not waivable by acknowledgement.
    tsig_algorithm_refusal: str | None = None
    #: #2121 — the forward zone's own upstream transport is one the target
    #: group cannot serve; non-null means the commit refuses, not waivable
    #: by acknowledgement.
    forward_transport_refusal: str | None = None
    #: #2263 — the zone's own allow_query / allow_transfer cannot be applied
    #: by a Technitium server in the target; non-null means the commit
    #: refuses, not waivable by acknowledgement.
    technitium_acl_refusal: str | None = None
    classless_refusal: str | None = None
    #: #4623 — a custom DNSSEC policy the PowerDNS target would ignore.
    dnssec_policy_refusal: str | None = None
    powerdns_refusal: str | None = None
    #: #4565 — a view the zone or its records would keep in a target group
    #: that cannot serve views; non-null means the commit refuses.
    views_refusal: str | None = None
    #: #5827 — records of a type the target's driver cannot serve; non-null
    #: means the commit refuses.
    record_type_refusal: str | None = None
    #: #5427 — IPAM subnets bound to the zone; non-null means the commit refuses.
    bound_subnets_refusal: str | None = None
    warnings: list[str]
    required_acknowledgements: list[str]

    @classmethod
    def from_plan(cls, plan: ZoneMovePlan) -> Self:
        return cls(
            zone_id=plan.zone_id,
            zone_name=plan.zone_name,
            source_group_id=plan.source_group_id,
            source_group_name=plan.source_group_name,
            target_group_id=plan.target_group_id,
            target_group_name=plan.target_group_name,
            source_has_views=plan.source_has_views,
            target_has_views=plan.target_has_views,
            zone_view_action=plan.zone_view_action,
            zone_view_from=plan.zone_view_from,
            records_total=plan.records_total,
            records_trashed=plan.records_trashed,
            records_trashed_widened=plan.records_trashed_widened,
            records_remapped=plan.records_remapped,
            records_widened=plan.records_widened,
            records_cleared_inert=plan.records_cleared_inert,
            records_widened_by_view=plan.records_widened_by_view,
            acl_rows_remapped=plan.acl_rows_remapped,
            acl_keys_lost=plan.acl_keys_lost,
            acl_list_keys_lost=plan.acl_list_keys_lost,
            pools_repointed=plan.pools_repointed,
            zone_state_rows=plan.zone_state_rows,
            pending_ops=plan.pending_ops,
            scheduled_changes=plan.scheduled_changes,
            dnssec_signed=plan.dnssec_signed,
            dnssec_key_count=plan.dnssec_key_count,
            acme_accounts=plan.acme_accounts,
            source_drivers=plan.source_drivers,
            target_drivers=plan.target_drivers,
            name_collision=plan.name_collision,
            dnssec_unsupported_drivers=plan.dnssec_unsupported_drivers,
            acl_names_remapped=plan.acl_names_remapped,
            acl_names_lost=plan.acl_names_lost,
            key_names_lost=plan.key_names_lost,
            keys_differ=plan.keys_differ,
            keys_copyable=plan.keys_copyable,
            keys_to_copy=plan.keys_to_copy,
            technitium_api_refusal=plan.technitium_api_refusal,
            tsig_algorithm_refusal=plan.tsig_algorithm_refusal,
            forward_transport_refusal=plan.forward_transport_refusal,
            technitium_acl_refusal=plan.technitium_acl_refusal,
            classless_refusal=plan.classless_refusal,
            dnssec_policy_refusal=plan.dnssec_policy_refusal,
            powerdns_refusal=plan.powerdns_refusal,
            views_refusal=plan.views_refusal,
            record_type_refusal=plan.record_type_refusal,
            bound_subnets_refusal=plan.bound_subnets_refusal,
            warnings=plan.warnings,
            required_acknowledgements=plan.required_acknowledgements,
        )


class ZoneMoveCommitRequest(ZoneMovePreviewRequest):
    #: Must equal the zone name. Guards against a mis-clicked row, the
    #: same way the IPAM block move takes a typed CIDR.
    confirmation_zone_name: str
    #: Consequences the operator has accepted — the keys the preview
    #: returned in ``required_acknowledgements``. Anything the plan
    #: demands and this omits is a 422 rather than a silent apply.
    acknowledgements: list[str] = []


class ZoneMoveCommitResponse(ZoneMovePreviewResponse):
    moved: bool = True
    target_tsig_key_generated: bool = False


@router.post(
    "/groups/{group_id}/zones/{zone_id}/move/preview",
    response_model=ZoneMovePreviewResponse,
)
@read_only_post
async def move_zone_preview(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: ZoneMovePreviewRequest,
    db: DB,
    current_user: SuperAdmin,
) -> ZoneMovePreviewResponse:
    """Report exactly what moving this zone to another group would do.

    Pure read — nothing is written, so it is safe to call repeatedly while
    the operator decides. The commit re-derives the same plan inside its
    lock rather than trusting this one.
    """
    zone = await _require_zone(group_id, zone_id, db, current_user)
    # Refused here as well as on commit: an operator should learn that an
    # integration owns this zone while reading the plan, not after filling
    # the modal in.
    _reject_if_synthesised_zone(zone, "move")
    target_group = await _require_group(body.target_group_id, db)
    try:
        plan = await preview_zone_move(db, zone, target_group, copy_tsig_keys=body.copy_tsig_keys)
    except ZoneMoveError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    return ZoneMovePreviewResponse.from_plan(plan)


@router.post(
    "/groups/{group_id}/zones/{zone_id}/move/commit",
    response_model=ZoneMoveCommitResponse,
)
async def move_zone_commit(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: ZoneMoveCommitRequest,
    db: DB,
    current_user: SuperAdmin,
) -> ZoneMoveCommitResponse:
    # #3688: FOR UPDATE first (group_id is a key column), before the move's
    # sweep of the zone's queued ops and every other write, so a record write
    # that held the row first has committed its op by the time the sweep runs
    # and a zone delete meets the move in the same order it takes everything.
    # #7485: the target group's names lock comes before that row lock: the move
    # checks that the target defines what the zone cites, and stores it there.
    await lock_dns_group_names(db, [body.target_group_id], exclusive=False)
    zone = await _require_zone(group_id, zone_id, db, current_user, lock="delete")
    # A reconciler-owned zone is not the operator's to re-home — the next
    # sync would recreate it in the group the integration is bound to.
    _reject_if_synthesised_zone(zone, "move")
    target_group = await _require_group(body.target_group_id, db)
    # #7392 — copying a key reads it in one group and creates it in the other,
    # which a token bound to the zone alone may not do.
    if body.copy_tsig_keys and not (
        user_has_permission(current_user, "read", "dns_group", zone.group_id)
        and user_has_permission(current_user, "write", "dns_group", target_group.id)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Copying TSIG keys needs read on the source dns_group and write on the target",
        )
    # The same serviceability guard every create / update runs, applied to
    # the group the zone is landing in: a forwarders-less forward zone on a
    # Technitium group is accepted and then silently never created on the
    # daemon (#743). A move is just another way to arrive there.
    await _assert_forward_zone_serviceable(target_group.id, zone.zone_type, zone.forwarders, db)
    # And the forwarder grammar (#1357): a Technitium zone's hostname or DoH
    # URL is fine where it is, but a BIND9 group would drop it at render and
    # the zone would quietly stop forwarding. Refused, not rewritten.
    if zone.zone_type == "forward":
        await _bind9_zone_forwarders(target_group.id, list(zone.forwarders or []), db)
        # The zone's own transport (#2121) is checked by the move plan
        # (``forward_transport_refusal``), so the preview reports the same
        # refusal commit_zone_move raises below.
    source_group_id = zone.group_id
    # The deletes still queued for retry against the source group's servers.
    # The move discards those ops (``sweep_zone_ops``), so they are read first:
    # a server that adopts the provider's existing copy (#3805) may still hold
    # the records they were to remove, and the additive record push never
    # removes anything.
    queued_deletes = await _queued_delete_changes(db, zone, source_group_id)
    try:
        # #7084 — where the zone's create is still owed, a zone of this name is
        # not SpatiumDDI's: neither adopted by the target nor deleted. Read
        # before the move drops the ops that say so.
        never_made = await agentless_held.never_created_on(db, zone)
        owed = await agentless_held.creates_owed(db, zone.id)
        plan = await commit_zone_move(
            db,
            zone,
            target_group,
            confirmation_zone_name=body.confirmation_zone_name,
            acknowledgements=set(body.acknowledgements),
            copy_tsig_keys=body.copy_tsig_keys,
        )
    except ZoneMoveError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

    # Agentless drivers (windows_dns / cloud / technitium_api) hold the zone
    # in a system the ConfigBundle never reaches, so the move has to be
    # driven at both ends or the zone is left live-and-unmanaged on the old
    # server and absent from the new one.
    #
    # CREATE FIRST, then delete. Either call failing raises 502 before the
    # commit below, so the DB rolls back — and on that path a create-then-
    # fail leaves the zone existing in both places (visible, fixable) where
    # delete-then-fail would have removed it from the old server with the
    # database still saying it lives there.
    #
    # A source server that may reach the same provider as a target server
    # is NOT deleted from (#3805): the create adopted the provider's one copy,
    # and deleting through the source would remove it. Decided AFTER the
    # create, because a target that already held the zone is the evidence
    # that does not depend on the credentials naming the provider correctly.
    # #3888: the name gate, before the source-copy check below reads other
    # groups' zones (the target push takes it too; this covers a target with no
    # agentless server, whose source delete still shares a provider).
    from app.services.lock_order import lock_provider_zone_name  # noqa: PLC0415

    await lock_provider_zone_name(db, zone.name)
    try:
        adopted_on = await _push_zone_to_agentless_servers(
            db,
            zone,
            "create",
            group_id=target_group.id,
            adopt_existing_server_ids=await same_provider_target_ids(
                db, source_group_id, target_group.id, never_made
            ),
        )
        # The create gives each NEW target server an empty zone (SOA + NS), so the
        # zone's saved records are pushed too (#3815) — or every one of them
        # answers NXDOMAIN while SpatiumDDI lists it as served. A server that
        # ADOPTED an existing copy is pushed to as well: the push is additive, so
        # it sends only what that copy lacks — on a shared provider (#3805),
        # exactly the record whose write was still queued for retry against the
        # source group. The push sends the zone's live rows as they stand now, so
        # a queued add / update is in the rows; a queued delete is applied to an
        # adopted copy first (and its record is soft-deleted, so never resurrected).
        pushed = await _push_moved_zone_records(
            db, zone, target_group.id, set(adopted_on), queued_deletes
        )
        shared = await shared_provider_sources(
            db, source_group_id, target_group.id, adopted_on=adopted_on
        )
        # A THIRD group's zone of the same name (or a sibling view's in the source
        # group) may use the same provider copy too (#3812).
        others = await shared_zone_copy_servers(db, zone, group_id=source_group_id)
        shared.keep_ids |= others.keep_ids
        shared.notes.extend(n for n in others.notes if n not in shared.notes)
        # #7084 — a target that is off may find the copy that stays there.
        kept = await db.scalars(
            select(DNSServer).where(DNSServer.id.in_(shared.keep_ids - never_made))
        )
        await agentless_held.remember_copies(db, zone, kept.all())
        await _push_zone_to_agentless_servers(
            db,
            zone,
            "delete",
            group_id=source_group_id,
            skip_server_ids=shared.keep_ids | never_made,
            kept_notes=shared.notes,
        )
        # A create still waiting at the group the zone left is never sent: the
        # delete above drops it only for the servers it goes to (#7178).
        await agentless_held.forget_zone_creates(db, zone, owed)

        for key_id, key_name, key_algorithm in plan.copied_keys:
            db.add(
                AuditLog(
                    user_id=current_user.id,
                    user_display_name=current_user.display_name,
                    auth_source=current_user.auth_source,
                    action="create",
                    resource_type="dns_tsig_key",
                    resource_id=str(key_id),
                    resource_display=f"{key_name} ({key_algorithm})",
                    new_value={"copied_from_group_id": str(plan.source_group_id)},
                    result="success",
                )
            )
        db.add(
            AuditLog(
                user_id=current_user.id,
                user_display_name=current_user.display_name,
                auth_source=current_user.auth_source,
                action="move",
                resource_type="dns_zone",
                resource_id=str(zone.id),
                resource_display=zone.name,
                old_value={"group_id": str(plan.source_group_id)},
                new_value={
                    "group_id": str(plan.target_group_id),
                    "zone_view_action": plan.zone_view_action,
                    "records_remapped": plan.records_remapped,
                    "records_widened": plan.records_widened,
                    "records_cleared_inert": plan.records_cleared_inert,
                    "acl_rows_remapped": plan.acl_rows_remapped,
                    "acl_keys_lost": plan.acl_keys_lost,
                    "acl_list_keys_lost": plan.acl_list_keys_lost,
                    "tsig_keys_copied": plan.keys_to_copy,
                    "tsig_keys_differ": plan.keys_differ,
                    "pools_repointed": plan.pools_repointed,
                    "dnssec_signed": plan.dnssec_signed,
                    "acknowledgements": sorted(body.acknowledgements),
                    "adopted_existing_on": adopted_on,
                    "source_copies_kept": shared.notes,
                    "records_pushed": pushed["pushed"],
                    "record_types_not_served": pushed["unsupported_types"],
                },
                result="success",
            )
        )
        await db.commit()
    except HTTPException as exc:
        # The provider push (or the commit) failed and the request answers an
        # error: nothing is saved and the zone stays where it was (#3832). Say
        # so under its own name rather than leaving the planned move's line.
        logger.warning(
            "dns_zone_move_rolled_back",
            zone_id=str(zone.id),
            zone_name=zone.name,
            old_group_id=str(plan.source_group_id),
            target_group_id=str(plan.target_group_id),
            status_code=exc.status_code,
        )
        raise
    logger.info(
        "dns_zone_moved_group",
        zone_id=str(zone.id),
        zone_name=zone.name,
        old_group_id=str(plan.source_group_id),
        new_group_id=str(plan.target_group_id),
        records_widened=plan.records_widened,
        acl_keys_lost=len(plan.acl_keys_lost),
        dnssec_signed=plan.dnssec_signed,
    )
    # No refresh after the commit (#3688): a delete queued behind the zone
    # lock runs right after it, and the response is built from the plan.
    resp = ZoneMoveCommitResponse.from_plan(plan)
    resp.target_tsig_key_generated = plan.target_tsig_key_generated
    # What the move actually kept (#3805) — the plan's notes were written
    # before the create, when whether the target already held the zone
    # was not yet known.
    resp.warnings.extend(n for n in shared.notes if n not in resp.warnings)
    for name, types in pushed["unsupported_types"].items():
        resp.warnings.append(
            f"{name} cannot serve record type(s) {', '.join(types)}; those records of the zone "
            "were not written there."
        )
    return resp


@router.delete(
    "/groups/{group_id}/zones/{zone_id}",
    status_code=204,
    response_model=None,
    dependencies=[Depends(require_permission("delete", "dns_zone"))],
)
async def delete_zone(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
    request: Request,
    permanent: bool = False,
) -> Any:
    """Delete a DNS zone.

    Default behavior is soft-delete: the zone + every live record in it gets
    stamped with the same ``deletion_batch_id`` (a record already in the
    trash keeps its own batch). Records cascade alongside
    the zone, so a single restore brings them all back atomically. The
    Windows write-through (``apply_zone_change(..., "delete")``) is
    deliberately skipped on the soft-delete path — the zone hasn't actually
    been removed from BIND9 / the agent's bundle yet, so we don't yank the
    serving zone out from under live clients. Permanent delete still pushes
    the write-through first.

    ``?permanent=true`` runs the legacy hard-delete path (super-admin only);
    the default soft-delete takes ``delete`` on ``dns_zone`` (#1861).

    Two-person approval (#62): when the ``governance.approvals`` module is on
    and a ``delete:dns_zone`` policy matches, returns ``202`` with a pending
    change-request; otherwise executes inline via ``operation.apply`` exactly
    as before.
    """
    # 404 before 403, and a zone-bound API token (#374) may only delete its
    # own zone.
    await _require_zone(group_id, zone_id, db, current_user)
    if permanent:
        # Refused before a change request could be queued for it.
        ensure_superadmin(current_user)
    op = get_operation("delete_zone")
    assert op is not None  # registered at import
    args = DeleteZoneArgs(group_id=group_id, zone_id=zone_id, permanent=permanent)
    pending = await gate_or_execute(db, current_user, request, operation=op, args=args)
    if pending is not None:
        return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content=pending.as_dict())
    result = await op.apply(db, current_user, args)
    kept = result.get("provider_copies_kept") if isinstance(result, dict) else None
    if kept:
        # #3812: 204 has no body; say so in a header.
        return Response(
            status_code=204,
            headers={"X-Provider-Copies-Kept": provider_copies_kept_header(kept)},
        )
    return None


# ── Zone template wizard ────────────────────────────────────────────────────


class FromTemplateRequest(BaseModel):
    template_id: str
    zone_name: str
    params: dict[str, str] = {}
    view_id: uuid.UUID | None = None
    zone_type: str = "primary"
    # #1310 — omitted ⇒ ``resolved_zone_kind``: a primary zone's is taken
    # from its name.
    kind: str | None = None

    @field_validator("zone_name")
    @classmethod
    def validate_zone_name(cls, v: str) -> str:
        # #2915 — the rule zone create applies (ZoneCreate.validate_zone_name).
        return validate_fqdn(v, field="zone name") + "."

    @field_validator("zone_type")
    @classmethod
    def validate_zone_type(cls, v: str) -> str:
        if v not in VALID_ZONE_TYPES:
            raise ValueError(f"zone_type must be one of {sorted(VALID_ZONE_TYPES)}")
        # A template writes records, which only a primary zone serves. A
        # secondary / stub zone also needs masters this request cannot carry
        # (zone create refuses one without, #336), and a forward zone holds
        # no records at all.
        if v != "primary":
            raise ValueError(
                "zone_type must be 'primary': a template writes records, which "
                "only a primary zone serves"
            )
        return v

    @model_validator(mode="after")
    def kind_follows_name(self) -> FromTemplateRequest:
        self.kind = resolved_zone_kind(self.zone_name, self.kind, self.zone_type)
        return self


@router.get("/zone-templates", response_model=ZoneTemplateCatalog)
async def list_zone_templates(_: CurrentUser) -> ZoneTemplateCatalog:
    """Return the static catalog of zone templates."""
    templates = list_templates()
    return ZoneTemplateCatalog.model_validate(
        {
            "templates": [
                {
                    "id": t.id,
                    "name": t.name,
                    "category": t.category,
                    "description": t.description,
                    "parameters": [
                        {
                            "key": p.key,
                            "label": p.label,
                            "type": p.type,
                            "required": p.required,
                            "default": p.default,
                            "placeholder": p.placeholder,
                            "hint": p.hint,
                            "name_target": p.key in t.name_target_keys,
                        }
                        for p in t.parameters
                    ],
                    "record_count": t.max_record_count,
                    "version": t.version,
                    "source": t.source,
                }
                for t in templates
            ]
        }
    )


@router.post(
    "/groups/{group_id}/zones/from-template",
    response_model=ZoneResponse,
    status_code=201,
    dependencies=[Depends(require_permission("write", "dns_zone"))],
)
async def create_zone_from_template(
    group_id: uuid.UUID, body: FromTemplateRequest, db: DB, current_user: CurrentUser
) -> ZoneResponse:
    """Create a zone + materialise the template's records in one transaction."""
    await _require_group(group_id, db)
    template = get_template(body.template_id)
    if template is None:
        raise HTTPException(status_code=404, detail=f"Unknown template: {body.template_id}")

    errors = validate_params(template, body.params)
    if errors:
        raise HTTPException(status_code=422, detail="; ".join(errors))

    await _enforce_zone_view_in_group(db, group_id, body.view_id)  # #2917
    await _check_classless_zone_name(group_id, body.zone_name, db)  # #4435

    # #2915 — every record the template would write goes through the record
    # API's rules before anything is written or pushed.
    record_payloads = materialize(template, body.zone_name, body.params)
    probe_zone = DNSZone(group_id=group_id, name=body.zone_name)  # never added
    for r in record_payloads:
        if r["record_type"] not in VALID_RECORD_TYPES:
            # Catalog-author bug — refuse rather than write garbage records.
            raise HTTPException(
                status_code=500,
                detail=f"Template {body.template_id} produced invalid record type {r['record_type']}",
            )
        try:
            checked = RecordCreate(
                name=r["name"],
                record_type=r["record_type"],
                value=r["value"],
                ttl=r["ttl"],
                priority=r["priority"],
                weight=r["weight"],
                port=r["port"],
            )
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=_validation_message(exc)) from exc
        await _require_superadmin_for_lua(
            db, current_user, [checked.record_type], what="create a LUA record"
        )
        await _check_driver_gated_record_type(checked.record_type, group_id, db)
        checked.priority, checked.weight, checked.port = _normalize_record_struct_fields(
            checked.record_type, checked.priority, checked.weight, checked.port
        )
        _validate_address_record_value(
            checked.record_type,
            checked.value,
            priority=checked.priority,
            weight=checked.weight,
            port=checked.port,
            origin=body.zone_name,
        )
        await _enforce_absolute_target(db, probe_zone, checked.record_type, checked.value)
        owner = f"{checked.name}.{body.zone_name}" if checked.name != "@" else body.zone_name
        _enforce_bind_check_names(checked.record_type, owner, checked.value, body.zone_name)
        r.update(
            name=checked.name,
            priority=checked.priority,
            weight=checked.weight,
            port=checked.port,
        )

    # #3672 — the template's apex NS records stand in for the placeholder.
    apex_err = apex_name_length_error(
        body.zone_name,
        None,
        None,
        [(r["name"], r["record_type"], r["value"]) for r in record_payloads],
    )
    if apex_err is not None:
        raise HTTPException(status_code=422, detail=apex_err)

    existing = await db.execute(
        select(DNSZone).where(
            DNSZone.group_id == group_id,
            DNSZone.view_id == body.view_id,
            DNSZone.name == body.zone_name,
        )
    )
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=409,
            detail="A zone with that name already exists in this group/view",
        )

    # Every provider-refusal gate runs on the whole record set BEFORE the zone
    # exists or is pushed anywhere, so a refusal is atomic (#3007); the
    # per-type gate already ran in the loop above. This is the list checked
    # there, whose owners were written back in the record API's stored form
    # (#3266) — never re-materialise it from the raw parameters, or the rows
    # below store the names as typed.
    await _check_driver_refusals(
        [(r["record_type"], r["value"], r["ttl"]) for r in record_payloads], group_id, db
    )

    guard = await RenderGuard.capture(db, group_id, [body.zone_name])
    zone = DNSZone(
        group_id=group_id,
        view_id=body.view_id,
        name=body.zone_name,
        zone_type=body.zone_type,
        kind=body.kind,
        ttl=await default_zone_ttl(db, group_id),  # #3087
    )
    db.add(zone)
    await guard.check(db, f"create zone {body.zone_name!r}")  # #2275
    adopted_on = await _push_zone_to_agentless_servers(db, zone, "create")
    await db.flush()

    created_records: list[DNSRecord] = []
    for r in record_payloads:
        fqdn = (f"{r['name']}.{zone.name}" if r["name"] != "@" else zone.name).rstrip(".") + "."
        rec = DNSRecord(
            zone_id=zone.id,
            fqdn=fqdn,
            name=r["name"],
            record_type=r["record_type"],
            value=r["value"],
            ttl=r["ttl"],
            priority=r["priority"],
            weight=r["weight"],
            port=r["port"],
            created_by_user_id=current_user.id,
        )
        db.add(rec)
        created_records.append(rec)

    target_serial = bump_zone_serial(zone) if record_payloads else None
    await db.flush()
    for rec in created_records:
        await enqueue_record_op(
            db,
            zone,
            "create",
            {
                "name": rec.name,
                "type": rec.record_type,
                "value": rec.value,
                "ttl": rec.ttl,
                "priority": rec.priority,
                "weight": rec.weight,
                "port": rec.port,
            },
            target_serial=target_serial,
        )

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="create",
            resource_type="dns_zone",
            resource_id=str(zone.id),
            resource_display=zone.name,
            new_value={
                "from_template": template.id,
                "records_created": len(created_records),
                "adopted_existing_on": adopted_on,
            },
            result="success",
        )
    )
    await db.commit()
    await db.refresh(zone)
    out = await _zone_out(db, zone)
    out.adopted_existing_on = list(adopted_on or [])
    return out


# ── Apply a template to an existing zone (#2183) ───────────────────────────
# Preview classifies every record the template would write; apply writes the
# ones classified ``add`` through the bulk-create path (one serial bump, one
# dispatch, one audit row) and nothing else.

#: TXT values of which a name may publish only one (RFC 7208 section 3.2 SPF,
#: RFC 7489 DMARC, RFC 8461 MTA-STS, RFC 8460 TLS-RPT): a second one makes the
#: policy undefined, so a different value at the name is a conflict, never a
#: second record.
_SINGLETON_TXT_VERSIONS = ("v=spf1", "v=dmarc1", "v=stsv1", "v=tlsrptv1")


def _singleton_txt_tag(value: str) -> str | None:
    text = value.strip().strip('"').strip().lower()
    for tag in _SINGLETON_TXT_VERSIONS:
        if text == tag or text.startswith(tag + " ") or text.startswith(tag + ";"):
            return tag
    return None


class ApplyTemplateRequest(BaseModel):
    template_id: str
    params: dict[str, str] = {}
    view_id: uuid.UUID | None = None
    #: Apply: write the records classified ``add`` even though others are
    #: ``conflict`` / ``unsupported`` (which are left alone). Off, any such
    #: record refuses the whole apply with a 409.
    skip_conflicts: bool = False


class ApplyTemplateItem(BaseModel):
    name: str
    record_type: str
    value: str
    ttl: int | None = None
    priority: int | None = None
    weight: int | None = None
    port: int | None = None
    #: add | present | conflict | unsupported
    status: str
    reason: str | None = None
    existing_id: str | None = None


class ApplyTemplatePreview(BaseModel):
    zone_id: uuid.UUID
    zone_name: str
    template_id: str
    template_name: str
    template_version: str | None = None
    source: str | None = None
    items: list[ApplyTemplateItem]
    add: int
    present: int
    conflict: int
    unsupported: int


class ApplyTemplateResult(BaseModel):
    zone_id: uuid.UUID
    template_id: str
    created: int
    present: int
    skipped: list[ApplyTemplateItem]
    target_serial: int | None
    # #6242 — see ``RecordResponse.zone_warning``.
    zone_warning: str | None = None


async def _classify_template_for_zone(
    db: DB,
    zone: DNSZone,
    body: ApplyTemplateRequest,
    current_user: Any,
) -> tuple[ZoneTemplateDef, list[tuple[ApplyTemplateItem, RecordCreate]]]:
    """Resolve the template against *zone* and classify each record. Writes
    nothing. Parameter and rdata problems are a 422 for the whole template
    (the operator's input is wrong); a clash with what the zone holds, or a
    record the group's drivers cannot carry, is per-record."""
    template = get_template(body.template_id)
    if template is None:
        raise HTTPException(status_code=404, detail=f"Unknown template: {body.template_id}")
    errors = validate_params(template, body.params)
    if errors:
        raise HTTPException(status_code=422, detail="; ".join(errors))
    await _enforce_views_in_zone_group(db, zone, [body.view_id])

    payloads = materialize(template, zone.name, body.params)
    out: list[tuple[ApplyTemplateItem, RecordCreate]] = []
    seen: set[tuple[Any, ...]] = set()
    needs_absolute = await group_needs_absolute_targets(db, zone.group_id)
    for r in payloads:
        if r["record_type"] not in VALID_RECORD_TYPES:
            raise HTTPException(
                status_code=500,
                detail=f"Template {template.id} produced invalid record type {r['record_type']}",
            )
        try:
            rec = RecordCreate(
                name=r["name"],
                record_type=r["record_type"],
                value=r["value"],
                ttl=r["ttl"],
                priority=r["priority"],
                weight=r["weight"],
                port=r["port"],
                view_id=body.view_id,
            )
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=_validation_message(exc)) from exc
        rec.priority, rec.weight, rec.port = _normalize_record_struct_fields(
            rec.record_type, rec.priority, rec.weight, rec.port
        )
        _validate_address_record_value(
            rec.record_type,
            rec.value,
            priority=rec.priority,
            weight=rec.weight,
            port=rec.port,
            origin=zone.name,
        )
        if needs_absolute:
            target_err = dotless_target_error(rec.record_type, rec.value, zone.name)
            if target_err is not None:
                raise HTTPException(status_code=422, detail=f"{rec.name}: {target_err}")
        fqdn = f"{rec.name}.{zone.name}" if rec.name != "@" else zone.name
        _enforce_bind_check_names(rec.record_type, fqdn, rec.value, zone.name, zone=zone)
        item = ApplyTemplateItem(
            name=rec.name,
            record_type=rec.record_type,
            value=rec.value,
            ttl=rec.ttl,
            priority=rec.priority,
            weight=rec.weight,
            port=rec.port,
            status="add",
        )
        key = (rec.name.lower(), rec.record_type.upper(), rec.value.strip(), rec.priority)
        status_, reason, existing_id = await _classify_one_template_record(
            db, zone, rec, fqdn, current_user, seen_in_template=key in seen
        )
        seen.add(key)
        item.status, item.reason, item.existing_id = status_, reason, existing_id
        out.append((item, rec))
    return template, out


async def _classify_one_template_record(
    db: DB,
    zone: DNSZone,
    rec: RecordCreate,
    fqdn: str,
    current_user: Any,
    *,
    seen_in_template: bool,
) -> tuple[str, str | None, str | None]:
    if seen_in_template:
        return "present", "listed twice by the template", None
    try:
        await _require_superadmin_for_lua(
            db, current_user, [rec.record_type], what="create a LUA record"
        )
        await _check_driver_gated_record_type(rec.record_type, zone.group_id, db)
        await _check_driver_refusals([(rec.record_type, rec.value, rec.ttl)], zone.group_id, db)
        refusal = await signed_zone_ttl.record_refusal(db, zone, rec.name, rec.record_type, rec.ttl)
        if refusal is not None:
            return "unsupported", refusal, None
    except HTTPException as exc:
        return "unsupported", str(exc.detail), None
    same = await find_identical_record(
        db,
        zone.id,
        view_id=rec.view_id,
        name=rec.name,
        record_type=rec.record_type,
        value=rec.value,
        priority=rec.priority,
        weight=rec.weight,
        port=rec.port,
    )
    if same is not None:
        return "present", "an identical record already exists", str(same.id)
    if rec.record_type.upper() == "CNAME" and is_apex(rec.name):
        return "conflict", APEX_CNAME_DETAIL, None
    other = await find_cname_conflict(
        db, zone.id, view_id=rec.view_id, name=rec.name, record_type=rec.record_type
    )
    if other is not None:
        return "conflict", describe_cname_conflict(rec.record_type, fqdn, other), str(other.id)
    tag = _singleton_txt_tag(rec.value) if rec.record_type.upper() == "TXT" else None
    if tag is not None:
        rows = (
            await db.execute(
                select(DNSRecord).where(
                    DNSRecord.zone_id == zone.id,
                    func.lower(DNSRecord.name) == rec.name.strip().lower(),
                    func.upper(DNSRecord.record_type) == "TXT",
                )
            )
        ).scalars()
        for row in rows:
            if views_overlap(row.view_id, rec.view_id) and _singleton_txt_tag(row.value) == tag:
                return (
                    "conflict",
                    f"{fqdn} already publishes a {tag} record ({row.value.strip()!r}); a name "
                    "may publish only one. Edit that record to merge the two.",
                    str(row.id),
                )
    return "add", None, None


def _template_preview(
    zone: DNSZone,
    template: ZoneTemplateDef,
    classified: list[tuple[ApplyTemplateItem, RecordCreate]],
) -> ApplyTemplatePreview:
    items = [i for i, _ in classified]

    def n(status_: str) -> int:
        return sum(1 for i in items if i.status == status_)

    return ApplyTemplatePreview(
        zone_id=zone.id,
        zone_name=zone.name,
        template_id=template.id,
        template_name=template.name,
        template_version=template.version,
        source=template.source,
        items=items,
        add=n("add"),
        present=n("present"),
        conflict=n("conflict"),
        unsupported=n("unsupported"),
    )


@router.post(
    "/groups/{group_id}/zones/{zone_id}/apply-template/preview",
    response_model=ApplyTemplatePreview,
    dependencies=[Depends(_dns_records_read), _RECORD_WRITE_FOR_PREVIEW],
)
@read_only_post
async def apply_template_preview(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: ApplyTemplateRequest,
    db: DB,
    current_user: CurrentUser,
) -> ApplyTemplatePreview:
    """What applying a template to this zone would do. Writes nothing."""
    zone = await _require_zone(group_id, zone_id, db, current_user)
    _reject_if_synthesised_zone(zone, "add")
    _reject_if_unauthored_zone(zone, "add")
    template, classified = await _classify_template_for_zone(db, zone, body, current_user)
    return _template_preview(zone, template, classified)


@token_write("Creates the template's missing records in the zone and queues their DNS ops")
@router.post(
    "/groups/{group_id}/zones/{zone_id}/apply-template",
    response_model=ApplyTemplateResult,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(_dns_records_read)],
)
async def apply_template(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: ApplyTemplateRequest,
    db: DB,
    current_user: CurrentUser,
) -> ApplyTemplateResult:
    """Write a template's new records into an existing zone, as one audited
    operation. Re-applying writes nothing twice: a record the zone already
    holds is ``present`` and skipped."""
    zone = await _require_zone(group_id, zone_id, db, current_user, lock="write")
    _reject_if_synthesised_zone(zone, "add")
    _reject_if_unauthored_zone(zone, "add")
    template, classified = await _classify_template_for_zone(db, zone, body, current_user)
    blocked = [i for i, _ in classified if i.status in ("conflict", "unsupported")]
    if blocked and not body.skip_conflicts:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "; ".join(f"{i.name} {i.record_type}: {i.reason}" for i in blocked)
            + " Resolve them, or apply with skip_conflicts to write only the rest.",
        )
    to_add = [rec for item, rec in classified if item.status == "add"]
    present = sum(1 for i, _ in classified if i.status == "present")
    skipped = [i for i, _ in classified if i.status != "add"]
    if not to_add:
        return ApplyTemplateResult(
            zone_id=zone.id,
            template_id=template.id,
            created=0,
            present=present,
            skipped=skipped,
            target_serial=None,
        )
    result = await _bulk_create_records(
        group_id,
        zone_id,
        BulkCreateRecordsRequest(records=to_add),
        db,
        current_user,
        template_audit={
            "template_id": template.id,
            "template_version": template.version,
            "params": body.params,
            "already_present": present,
            "skipped_conflicts": len(blocked),
        },
    )
    return ApplyTemplateResult(
        zone_id=zone.id,
        template_id=template.id,
        created=result.created,
        present=present,
        skipped=skipped,
        target_serial=result.target_serial,
        zone_warning=result.zone_warning,
    )


# ── Zone delegation wizard ──────────────────────────────────────────────────


@router.get(
    "/groups/{group_id}/zones/{zone_id}/delegation-preview",
    response_model=DelegationPreviewResponse,
)
async def get_delegation_preview(
    group_id: uuid.UUID, zone_id: uuid.UUID, db: DB, current_user: CurrentUser
) -> DelegationPreviewResponse:
    """Compute the NS + glue records needed to delegate this zone from its parent.

    Returns ``{has_parent: false}`` when no eligible parent zone exists in
    the same group and view; otherwise the dict is the full preview shape from
    ``preview_to_dict`` plus ``has_parent: true``.
    """
    child = await _require_zone(group_id, zone_id, db, current_user)
    parent = await find_parent_zone(db, group_id, child.name, child.view_id)
    if parent is None:
        return DelegationPreviewResponse(has_parent=False)
    # #4258 — only a primary parent can take the NS + glue records; a secondary
    # or stub parent is named with the reason, and has_parent stays false.
    reason = unauthored_parent_reason(parent)
    if reason is not None:
        return DelegationPreviewResponse(
            has_parent=False,
            parent_zone_id=parent.id,
            parent_zone_name=parent.name,
            reason=reason,
        )
    # The preview reads the parent's records and the apply writes them: a
    # zone-bound token must be bound to the parent as well as the child.
    _enforce_zone_token_scope(current_user, parent.id, "read")
    preview = await compute_delegation(db, parent, child)
    return DelegationPreviewResponse.model_validate(
        {"has_parent": True, **preview_to_dict(preview)}
    )


@router.post(
    "/groups/{group_id}/zones/{zone_id}/delegate-from-parent",
    response_model=list[RecordResponse],
    status_code=201,
)
async def apply_delegation(
    group_id: uuid.UUID, zone_id: uuid.UUID, db: DB, current_user: CurrentUser
) -> list[DNSRecord]:
    """Materialise the delegation records into the parent zone.

    The parent is the one in the child's own view (#4389). A row that would sit
    beside a CNAME in the parent is refused with 409 (#4388).

    Idempotent — records that already exist in the parent are skipped, so a
    second call after the first succeeds is a no-op. Each created record
    flows through ``enqueue_record_op`` so the parent zone's serial bumps
    once and the agent / Windows-driver push happens uniformly.
    """
    # #3688: the child and its parent are both written (the parent's records
    # and serial), so lock both in ascending id order (``lock_order``) before
    # anything is read for the write. The parent is found by name, so it is
    # probed first, locked, and re-found: a parent that changed meanwhile is a
    # 409, not a write into the wrong zone.
    child = await _require_zone(group_id, zone_id, db, current_user)
    parent = await find_parent_zone(db, group_id, child.name, child.view_id)
    if parent is None:
        raise HTTPException(
            status_code=404,
            detail=f"No parent zone found in this group for {child.name.rstrip('.')}",
        )
    _enforce_zone_token_scope(current_user, parent.id, "write")
    reason = unauthored_parent_reason(parent)
    if reason is not None:
        raise HTTPException(status_code=409, detail=reason)
    parent_id = parent.id
    await lock_zone_rows(db, [child.id, parent_id])
    child = await _require_zone(group_id, zone_id, db, current_user, lock="write")
    parent = await find_parent_zone(db, group_id, child.name, child.view_id)
    if parent is None:
        raise HTTPException(
            status_code=404,
            detail=f"No parent zone found in this group for {child.name.rstrip('.')}",
        )
    if parent.id != parent_id:
        raise HTTPException(
            status_code=409, detail="The zone hierarchy changed during the request; retry"
        )
    reason = unauthored_parent_reason(parent)
    if reason is not None:
        raise HTTPException(status_code=409, detail=reason)
    await db.refresh(parent)
    preview = await compute_delegation(db, parent, child)
    if preview.cname_conflicts:
        # #4388 — the record API's CNAME rule: the parent keeps its CNAME and
        # nothing is written beside it.
        raise HTTPException(status_code=409, detail=" ".join(preview.cname_conflicts))
    pending = preview.ns_records_to_create + preview.glue_records_to_create
    if not pending:
        return []
    if preview.child_apex_ns_count == 0:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Cannot delegate {child.name.rstrip('.')} — it has no NS records at "
                "the apex. Add at least one NS record before delegating."
            ),
        )

    created: list[DNSRecord] = []
    for r in pending:
        fqdn = (f"{r.name}.{parent.name}" if r.name != "@" else parent.name).rstrip(".") + "."
        record = DNSRecord(
            zone_id=parent.id,
            fqdn=fqdn,
            name=r.name,
            record_type=r.record_type,
            value=r.value,
            ttl=r.ttl,
            created_by_user_id=current_user.id,
        )
        db.add(record)
        created.append(record)

    target_serial = bump_zone_serial(parent)
    await db.flush()
    # #3582 — the parent's own check-names and limit apply to the copied rows.
    for record in created:
        _enforce_bind_check_names(
            record.record_type,
            record.fqdn.rstrip("."),
            record.value,
            parent.name,
            zone=parent,
        )
    if limit_err := await written_records_limit_refusal(db, parent, created):
        raise HTTPException(status_code=422, detail=limit_err)
    for record in created:
        await enqueue_record_op(
            db,
            parent,
            "create",
            {
                "name": record.name,
                "type": record.record_type,
                "value": record.value,
                "ttl": record.ttl,
                "priority": record.priority,
                "weight": record.weight,
                "port": record.port,
            },
            target_serial=target_serial,
        )

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="delegate",
            resource_type="dns_zone",
            resource_id=str(parent.id),
            resource_display=parent.name,
            new_value={
                "child_zone": child.name,
                "ns_created": len(preview.ns_records_to_create),
                "glue_created": len(preview.glue_records_to_create),
            },
            result="success",
        )
    )
    # #3688: load server-generated columns BEFORE the commit. A delete of the
    # parent zone queued behind the zone-row lock runs the instant we commit,
    # so a refresh after it finds the records gone and 500s a committed
    # delegation. ``expire_on_commit=False`` keeps the loaded values.
    for record in created:
        await db.refresh(record)
    await db.commit()
    return created


async def _push_zone_to_agentless_servers(
    db: DB,
    zone: DNSZone,
    op: str,
    group_id: uuid.UUID | None = None,
    skip_server_ids: set[uuid.UUID] | None = None,
    adopt_existing_server_ids: set[uuid.UUID] | None = None,
    kept_notes: list[str] | None = None,
) -> list[str]:
    """Push ``create`` / ``delete`` to every agentless-with-creds server.

    ``kept_notes`` (delete): what was left on a server, for the caller's audit
    row and response. A delete leaves out the servers whose provider copy
    another group's live zone of the same name still uses (#3812; not with a
    ``group_id`` override), and a Windows server keeps a zone that is not the
    one deleted (#6164, #7388).

    ``adopt_existing_server_ids`` (create only): servers whose existing copy
    of the zone is SpatiumDDI's own, reached through the source group's server
    of the same provider (#3805). Their driver adopts it without refusing for
    the records it holds. Every other caller leaves it empty, so the
    foreign-records guard still runs.

    Returns the names of the servers that were already in the requested
    state (#1537): on a create, the servers that already held a zone of
    this name, which SpatiumDDI has now adopted. The create handlers record
    that in the audit entry and the response, because a later delete removes
    the zone from those servers too.

    "Agentless" means ``windows_dns`` (WinRM Path B), the cloud DNS drivers
    (issue #37) and ``technitium_api`` (issue #810) — every driver in
    ``AGENTLESS_DRIVERS`` implements ``apply_zone_change``. "With creds"
    means a credential blob is configured. Those are the servers with an
    admin channel the control plane can drive directly — agent-based
    drivers (bind9 / powerdns / technitium) get zone changes through the
    ConfigBundle long-poll, not here.

    Disabled servers are excluded (#1537): the record path deliberately
    skips a paused agentless server, and a paused zone target must not
    receive writes — or, when unreachable, block every zone create,
    delete and move in the group with its 502.

    Failure surfaces as a 502 (409 when every failure was a provider
    conflict, #1607 — raised only after the compensation below) so the
    caller's ``db.commit()`` never runs — the DB row stays in an uncommitted state and the session rollback
    cleans it up. Matches the DHCP write-through pattern. The rollback
    only covers the DB, though: a server that already applied the change
    keeps it. So before raising, the servers that succeeded get the
    inverse op as compensation (create → delete, delete → create),
    best-effort, so a partial fan-out converges back instead of leaving
    the zone live on some servers and absent on others (#1537). Rolling
    back a delete re-creates the zone AND pushes its records back, since a
    re-created zone is otherwise empty; a record that cannot be restored is
    named in the 502 rather than reported as a clean rollback (#1613).
    The zone move's source-group delete goes through here too.
    """
    from app.drivers.dns import get_driver, is_agentless  # noqa: PLC0415
    from app.drivers.dns._cloud_base import (  # noqa: PLC0415
        CloudDNSConflictError,
        CloudDNSDriverBase,
    )
    from app.drivers.dns.windows import ZoneLeft, zone_type_refusal  # noqa: PLC0415

    # ``group_id`` overrides the zone's own when the caller needs to drive
    # a group the zone is not (yet / no longer) in — the #935 move pushes a
    # create into the TARGET and a delete into the SOURCE, and the row can
    # only be in one of them at a time.
    target_group_id = group_id if group_id is not None else zone.group_id
    servers_res = await db.execute(
        select(DNSServer).where(
            DNSServer.group_id == target_group_id,
            DNSServer.credentials_encrypted.isnot(None),
        )
    )
    # ``skip_server_ids``: servers the caller has decided not to drive (the
    # move keeps a source copy that shares a provider with the target, #3805).
    skip = set(skip_server_ids or set())
    group_servers = list(servers_res.scalars().all())
    if any(is_agentless(s.driver) for s in group_servers):
        # #3888: one zone name at a time per provider, before the shared-copy
        # check reads other groups' rows and until this transaction commits.
        from app.services.lock_order import lock_provider_zone_name  # noqa: PLC0415

        await lock_provider_zone_name(db, zone.name)
    if op == "delete" and group_id is None:
        # #3812: the zone's own group is being deleted from; the move passes
        # ``group_id`` and decides its keeps itself (#3805).
        shared = await shared_zone_copy_servers(db, zone)
        skip |= shared.keep_ids
        if kept_notes is not None:
            kept_notes.extend(shared.notes)
        for note in shared.notes:
            logger.warning("dns.zone.delete_kept_shared_provider_copy", zone=zone.name, note=note)
    reachable = [s for s in group_servers if is_agentless(s.driver) and s.id not in skip]
    in_place: set[uuid.UUID] = set()
    if op == "delete" and reachable:
        # #7084 — a zone made while a server was off and refused there (one of
        # this name is already at the provider) is not SpatiumDDI's to delete.
        never = await agentless_held.never_created_on(db, zone)
        _moved, in_place = await agentless_held.known_copies(db, zone.id)
        await agentless_held.forget_zone_creates(db, zone, [s.id for s in reachable])
        if kept_notes is not None:
            kept_notes.extend(
                f"{s.name}: SpatiumDDI never created {zone.name} there, "
                "so nothing was deleted there."
                for s in reachable
                if s.id in never
            )
        reachable = [s for s in reachable if s.id not in never]
    if op == "delete" and group_id is None:
        # A server left out for its provider copy has nothing left to be given
        # either (#7178).
        await agentless_held.forget_zone_creates(db, zone, skip)
    if not reachable:
        return []
    targets = [s for s in reachable if agentless_held.held_reason(s) is None]
    held = [s for s in reachable if agentless_held.held_reason(s) is not None]
    # #6170 — refused here with a 422; the driver refuses it again for the
    # paths that do not come through this function.
    if op == "create" and any(s.driver == "windows_dns" for s in reachable):
        refusal = zone_type_refusal(zone.zone_type)
        if refusal:
            raise HTTPException(status_code=422, detail=refusal)

    # On delete, cloud providers that must empty a zone before deleting
    # it scope that emptying to the records SpatiumDDI manages — the
    # zone's DB rows, loaded NOW while they still exist in every delete
    # flow (permanent delete pushes before the row delete; the trash
    # purge's record pass deliberately skips in-zone records so they
    # are still here; a zone move keeps its rows). ``include_deleted``
    # because the purge path works on soft-deleted rows by definition.
    # An empty list is meaningful: "we manage nothing here — remove
    # nothing"; only a non-delete op leaves this as None.
    managed_records: list[RecordData] | None = None
    if op == "delete":
        managed_records = await _managed_zone_records(db, zone)

    # #7084 — a server that is turned off is owed the change. Queued here, in
    # the caller's transaction, so a push that fails below takes it back.
    if held and op == "create":
        await agentless_held.queue_zone_create(
            db,
            zone,
            held,
            moved_copy_on=adopt_existing_server_ids or (),
            in_place_on=[s.id for s in targets],
        )
    elif held and op == "delete":
        await agentless_held.queue_zone_delete(
            db,
            zone,
            target_group_id,
            held,
            managed_records or [],
            in_place_on=in_place,
            deleted_on=targets,
        )
    if not targets:
        return []

    async def _apply(server: DNSServer, driver: Any, this_op: str) -> bool:
        """Apply ``this_op``; True when the server was changed.

        False means the driver found the server already in the requested
        state (#1537): the zone already existed on create, or was already
        gone on delete. A driver that does not report it (returns None)
        counts as changed — the pre-#1537 assumption.
        """
        if isinstance(driver, CloudDNSDriverBase):
            # The compensating delete of a rolled-back create needs the
            # same scoping as a real delete, or a cloud driver would empty
            # nothing and the provider refuse a zone holding our records.
            records = managed_records
            if this_op == "delete" and records is None:
                records = await _managed_zone_records(db, zone)
            result = await driver.apply_zone_change(
                server,
                zone,
                this_op,
                managed_records=records,
                adopt_existing=(
                    this_op == "create" and server.id in (adopt_existing_server_ids or set())
                ),
            )
            if this_op == "create" and server.driver == technitium_api_apex.DRIVER:
                # #1774: the create gives Technitium's own SOA and NS; the
                # zone's apex goes in before the zone counts as created.
                try:
                    await technitium_api_apex.sync_zone_apex(db, zone, server, driver)
                except Exception:
                    if result is not False:
                        # This request made the zone: take it back out, or the
                        # failure leaves it live on the server and absent here.
                        try:
                            await driver.apply_zone_change(
                                server, zone, "delete", managed_records=[]
                            )
                        except Exception as undo_exc:  # noqa: BLE001 — reported by the raise below
                            logger.warning(
                                "dns.zone.apex_failure_rollback_failed",
                                server=str(server.id),
                                zone=zone.name,
                                error=_exc_text(undo_exc),
                            )
                    raise
        else:
            result = await driver.apply_zone_change(server, zone, this_op)
        if isinstance(result, ZoneLeft):
            # #7388 — say what was left, and where.
            if kept_notes is not None:
                kept_notes.append(f"{server.name}: {result}")
            return False
        return result is not False

    errors: list[str] = []
    failed_drivers: set[str] = set()
    succeeded: list[DNSServer] = []
    # Servers that were already in the requested state: the op succeeded
    # there without changing anything, so there is nothing to roll back.
    # Compensating them would delete a zone this request did not create
    # (records and all — a pre-existing zone the create merely found), or
    # re-create one that was already gone before the delete (#1537).
    unchanged: list[DNSServer] = []
    # A CloudDNSConflictError is recorded like any other failure rather
    # than raised from inside the loop: raising here would skip the
    # compensation below, leaving servers that already took the change
    # holding it while SpatiumDDI reports that nothing was saved. The 409
    # is chosen once every server has been tried and rolled back.
    conflicts = 0
    for server in targets:
        driver = get_driver(server.driver)
        if not hasattr(driver, "apply_zone_change"):
            continue
        try:
            changed = await _apply(server, driver, op)
        except Exception as exc:  # noqa: BLE001 — surface error verbatim to user
            if isinstance(exc, CloudDNSConflictError):
                # The provider already holds a zone/record this op would
                # have to take over (e.g. a same-name Route 53 hosted zone
                # SpatiumDDI did not create). The remedy is the explicit
                # import flow named in the message.
                conflicts += 1
            errors.append(f"{server.name}: {_exc_text(exc)}")
            failed_drivers.add(server.driver)
            logger.warning(
                "dns.zone.push_agentless_failed",
                server=str(server.id),
                zone=zone.name,
                op=op,
                error=_exc_text(exc),
            )
            continue
        (succeeded if changed else unchanged).append(server)

    if not errors:
        if unchanged and op == "create":
            logger.info(
                "dns.zone.adopted_existing",
                zone=zone.name,
                servers=[s.name for s in unchanged],
            )
        return [s.name for s in unchanged]

    from app.services.dns.pull_from_server import (  # noqa: PLC0415
        restore_zone_records_to_server,
    )

    compensated: list[str] = []
    records_unrestored: list[str] = []
    compensation_failed: list[str] = []
    inverse = {"create": "delete", "delete": "create"}.get(op)
    if inverse is not None:
        for server in succeeded:
            driver = get_driver(server.driver)
            try:
                await _apply(server, driver, inverse)
            except Exception as exc:  # noqa: BLE001 — best effort; reported below
                compensation_failed.append(f"{server.name}: {_exc_text(exc)}")
                logger.warning(
                    "dns.zone.push_agentless_compensation_failed",
                    server=str(server.id),
                    zone=zone.name,
                    op=inverse,
                    error=_exc_text(exc),
                )
                continue
            if inverse != "create":
                compensated.append(server.name)
                continue
            # The inverse of a delete is a create, and a create gives back an
            # EMPTY zone — so the records go back too, or the server that
            # did nothing wrong is left answering for the zone with none of
            # its data until someone runs Sync with Servers (#1613 QA).
            try:
                restored = await restore_zone_records_to_server(db, server, driver, zone)
                problems = list(restored.push_errors)
                if restored.pushed < restored.candidates and not problems:
                    problems = [f"{restored.candidates - restored.pushed} record(s) not written"]
            except Exception as exc:  # noqa: BLE001 — reported below
                problems = [_exc_text(exc)]
            if problems:
                records_unrestored.append(f"{server.name} ({'; '.join(problems)})")
                logger.warning(
                    "dns.zone.push_agentless_record_restore_failed",
                    server=str(server.id),
                    zone=zone.name,
                    errors=problems,
                )
            else:
                compensated.append(server.name)

    kinds = ", ".join(sorted(_agentless_driver_label(d) for d in failed_drivers))
    detail = (
        f"Failed to {op} zone {zone.name} on {kinds}: {'; '.join(errors).rstrip('. ')}. "
        "The change was not saved in SpatiumDDI."
    )
    if compensated:
        detail += f" Rolled back on: {', '.join(compensated)}."
    if unchanged:
        state = "already held" if op == "create" else "already lacked"
        detail += (
            f" Left as found on: {', '.join(s.name for s in unchanged)} "
            f"(those servers {state} the zone before this request)."
        )
    if records_unrestored:
        detail += (
            f" Zone re-created on {'; '.join(records_unrestored)}, but its records "
            "could not all be restored — run Sync with Servers on the zone."
        )
    if compensation_failed:
        state = "still hold" if op == "create" else "no longer hold"
        detail += (
            f" Rollback failed on: {'; '.join(compensation_failed)} — "
            f"those servers may {state} the zone; reconcile manually."
        )
    # 409 only when every failure was a conflict — the remedy is then the
    # import flow the message names. A mix with a provider / network
    # failure is still a 502: the conflict text rides in the detail, but
    # resolving it alone would not make a retry succeed.
    status_code = 409 if conflicts == len(errors) else 502
    raise HTTPException(status_code=status_code, detail=detail)


async def _queued_delete_changes(db: DB, zone: DNSZone, group_id: uuid.UUID) -> list[Any]:
    """The record deletes still queued for ``zone`` on ``group_id``'s servers,
    as driver changes, deduplicated by record (#3805)."""
    from app.models.dns import DNSRecordOp  # noqa: PLC0415
    from app.services.dns.record_ops import (  # noqa: PLC0415
        _change_from_op_row,
        queued_zone_ops_where,
    )

    rows = (
        (
            await db.execute(
                select(DNSRecordOp).where(
                    *queued_zone_ops_where(zone, group_id), DNSRecordOp.op == "delete"
                )
            )
        )
        .scalars()
        .all()
    )
    out: dict[tuple[Any, ...], Any] = {}
    for row in rows:
        change = _change_from_op_row(row)
        if change is not None:
            r = change.record
            out[_record_identity(r.name, r.record_type, r.value, r.priority, r.weight, r.port)] = (
                change
            )
    return list(out.values())


def _record_identity(
    name: str, rtype: str, value: str, priority: Any, weight: Any, port: Any
) -> tuple[Any, ...]:
    """The fields that tell one RR from another (#3805). ``priority`` /
    ``weight`` / ``port`` are part of it: ``MX 10 mail`` and ``MX 20 mail``
    share a value and are two records, so a key without them would collapse
    two queued deletes into one, or skip a delete because its sibling is live.
    """
    return (name, rtype.upper(), value, priority, weight, port)


async def _queue_moved_zone_records(db: DB, zone: DNSZone) -> None:
    """A zone moved to a group whose agentless server is turned off or paused: its
    records are queued for it, as a change of each would be (#7084, #7092)."""
    primary = await resolve_primary_server(db, zone)
    if primary is None or agentless_held.held_reason(primary) is None:
        return
    records = (
        (await db.execute(select(DNSRecord).where(DNSRecord.zone_id == zone.id))).scalars().all()
    )
    await enqueue_record_ops_batch(
        db, zone, [{"op": "create", "record": record_op_payload(r)} for r in records]
    )


async def _push_moved_zone_records(
    db: DB,
    zone: DNSZone,
    group_id: uuid.UUID,
    adopted_names: set[str],
    queued_deletes: list[Any] | None = None,
) -> dict[str, Any]:
    """Push a moved zone's saved records to the target group's agentless
    servers (#3815), through the additive push the create rollback and Sync
    with Servers use: each server's copy is read first and only what it
    lacks is sent.

    Every target server is pushed to, including one whose create ADOPTED an
    existing copy: that copy is usually the source's own (one provider, #3805)
    and already holds the records, so the push sends nothing — except a
    record whose write was still queued for retry against the source group,
    which the move drops and which only this push delivers.

    The push never removes anything, so a record DELETE still queued against
    the source group (``queued_deletes``) is applied to an adopted copy first
    (#3805): the provider answered the caller's delete as queued, and the move
    discards that op, so without this the record stays live there for good.
    A delete is skipped when SpatiumDDI holds the same record live again, and
    a failure to deliver one fails the move like a failed record write.

    A record that cannot be written is a 502 naming it, like a failed create,
    so the move is never reported clean while the target answers NXDOMAIN.
    Before raising, the zone is deleted again from each server whose create
    made a FRESH copy — the compensation a failed create gets — so a retry
    does not adopt a half-filled copy. An adopted copy is never deleted: the
    move did not create it.

    Returns what was pushed, per server, and the record types a target
    driver cannot serve (those rows are not sent and are reported, not
    failed: the move preview's driver-change warning already names it)."""
    from app.drivers.dns import get_driver, is_agentless  # noqa: PLC0415
    from app.drivers.dns._cloud_base import CloudDNSDriverBase  # noqa: PLC0415
    from app.services.dns.pull_from_server import (  # noqa: PLC0415
        _PUSHABLE_TYPES,
        _syncable_types,
        restore_zone_records_to_server,
    )

    res = await db.execute(
        select(DNSServer).where(
            DNSServer.group_id == group_id,
            DNSServer.credentials_encrypted.isnot(None),
            DNSServer.is_enabled.is_(True),
            DNSServer.maintenance_mode.is_(False),
        )
    )
    servers = [s for s in res.scalars().all() if is_agentless(s.driver)]
    summary: dict[str, Any] = {"pushed": {}, "unsupported_types": {}}
    if not servers:
        await _queue_moved_zone_records(db, zone)
        return summary
    live_types = {
        t.upper()
        for t in (
            await db.execute(
                select(DNSRecord.record_type).where(DNSRecord.zone_id == zone.id).distinct()
            )
        )
        .scalars()
        .all()
    }
    stale = list(queued_deletes or [])
    if stale and adopted_names:
        live_keys = {
            _record_identity(r.name, r.record_type, r.value, r.priority, r.weight, r.port)
            for r in (await db.execute(select(DNSRecord).where(DNSRecord.zone_id == zone.id)))
            .scalars()
            .all()
        }
        stale = [
            c
            for c in stale
            if _record_identity(
                c.record.name,
                c.record.record_type,
                c.record.value,
                c.record.priority,
                c.record.weight,
                c.record.port,
            )
            not in live_keys
        ]
    deletes_applied_on: list[str] = []
    failures: list[str] = []
    for server in servers:
        driver = get_driver(server.driver)
        unsupported = sorted(live_types - _syncable_types(driver, _PUSHABLE_TYPES))
        if unsupported:
            summary["unsupported_types"][server.name] = unsupported
        try:
            problems = []
            if stale and server.name in adopted_names:
                results = await driver.apply_record_changes(server, stale)
                problems = [
                    f"delete of {res.change.record.name} {res.change.record.record_type} "
                    f"failed: {res.error or 'unknown'}"
                    for res in results
                    if not res.ok
                ]
                if any(res.ok for res in results):
                    deletes_applied_on.append(server.name)
            restored = await restore_zone_records_to_server(db, server, driver, zone)
            problems += list(restored.push_errors)
            if restored.pushed < restored.candidates and not problems:
                problems = [f"{restored.candidates - restored.pushed} record(s) not written"]
            summary["pushed"][server.name] = restored.pushed
        except Exception as exc:  # noqa: BLE001 — reported below
            problems = [_exc_text(exc)]
        if problems:
            failures.append(f"{server.name} ({'; '.join(problems)})")
            logger.warning(
                "dns.zone.move_record_push_failed",
                server=str(server.id),
                zone=zone.name,
                errors=problems,
            )
    if not failures:
        return summary

    removed: list[str] = []
    left: list[str] = []
    for server in servers:
        if server.name in adopted_names:
            continue
        driver = get_driver(server.driver)
        try:
            if isinstance(driver, CloudDNSDriverBase):
                await driver.apply_zone_change(
                    server,
                    zone,
                    "delete",
                    managed_records=await _managed_zone_records(db, zone),
                )
            else:
                await driver.apply_zone_change(server, zone, "delete")
            removed.append(server.name)
        except Exception as exc:  # noqa: BLE001 — best effort; reported below
            left.append(f"{server.name}: {_exc_text(exc)}")
            logger.warning(
                "dns.zone.move_record_push_compensation_failed",
                server=str(server.id),
                zone=zone.name,
                error=_exc_text(exc),
            )
    detail = (
        f"Zone {zone.name}'s records could not all be written to the target group: "
        f"{'; '.join(failures)}. The move was not saved in SpatiumDDI."
    )
    if removed:
        detail += f" The zone created for the move was removed again from: {', '.join(removed)}."
    if adopted_names:
        detail += (
            f" Left as found on: {', '.join(sorted(adopted_names))} "
            "(those servers already held the zone)."
        )
        if deletes_applied_on:
            detail += (
                " Except that the record deletes still queued for this zone, for records "
                f"SpatiumDDI no longer holds, were applied on: {', '.join(deletes_applied_on)}."
            )
    if left:
        detail += (
            f" Removing the zone created for the move failed on: {'; '.join(left)} — "
            "those servers may still hold a partial copy; delete it there before retrying."
        )
    raise HTTPException(status_code=502, detail=detail)


async def _managed_zone_records(db: DB, zone: DNSZone) -> list[Any]:
    """The zone's DB records as driver ``RecordData`` — the set a cloud
    driver may remove when it empties a zone before deleting it (#1607).
    ``include_deleted`` because the trash purge works on soft-deleted rows."""

    rec_res = await db.execute(
        select(DNSRecord)
        .where(DNSRecord.zone_id == zone.id)
        .execution_options(include_deleted=True)
    )
    return [
        RecordData(
            name=r.name,
            record_type=r.record_type,
            value=r.value,
            ttl=r.ttl,
            priority=r.priority,
            weight=r.weight,
            port=r.port,
        )
        for r in rec_res.scalars().all()
    ]


# Display names for the agentless drivers, so a failure names the system
# that refused rather than calling every one of them "Windows DNS".
_AGENTLESS_DRIVER_LABELS: dict[str, str] = {
    "windows_dns": "Windows DNS",
    "technitium_api": "Technitium",
    "cloudflare": "Cloudflare",
    "route53": "Route 53",
    "azure_dns": "Azure DNS",
    "google_dns": "Google Cloud DNS",
    "digitalocean": "DigitalOcean",
    "hetzner": "Hetzner DNS",
    "linode": "Linode",
    "vultr": "Vultr",
}


def _agentless_driver_label(driver: str) -> str:
    return _AGENTLESS_DRIVER_LABELS.get(driver, driver)


def _exc_text(exc: BaseException) -> str:
    """``str(exc)``, or the exception's class name when that is empty —
    an ``httpx.ConnectError`` for a refused connection stringifies to ``""``
    and would otherwise leave the cause blank in the 502."""
    return str(exc) or type(exc).__name__


# ── Record endpoints ────────────────────────────────────────────────────────


class GroupRecordResponse(BaseModel):
    """Record list item for the group-wide Records tab.

    Includes zone + view name context so the UI doesn't have to join, and
    all DNSRecord fields so the existing RecordModal can edit in place.
    """

    id: uuid.UUID
    zone_id: uuid.UUID
    zone_name: str
    view_id: uuid.UUID | None
    view_name: str | None
    name: str
    fqdn: str
    record_type: str
    value: str
    ttl: int | None
    priority: int | None
    weight: int | None
    port: int | None
    auto_generated: bool
    tailscale_tenant_id: uuid.UUID | None = None
    pool_member_id: uuid.UUID | None = None
    created_at: datetime
    modified_at: datetime


class DanglingRecord(BaseModel):
    record_id: str
    group_id: str
    zone_id: str
    zone_name: str
    view_id: str | None
    view_name: str | None
    name: str
    fqdn: str
    record_type: str
    value: str
    # no_subnet | unallocated | decommissioned | dead
    reason: str
    ip_address_id: str | None
    subnet_id: str | None
    subnet: str | None
    ip_status: str | None
    decom_date: str | None
    last_seen_at: str | None
    days_stale: int | None


class DanglingRecordReport(BaseModel):
    generated_at: str
    stale_days: int
    include_never_seen: bool
    counts: dict[str, int]
    total: int
    page: int
    page_size: int
    items: list[DanglingRecord]


@router.get("/dangling-records", response_model=DanglingRecordReport)
async def get_dangling_records(
    db: DB,
    current_user: CurrentUser,
    group_id: uuid.UUID | None = Query(None),
    zone_id: uuid.UUID | None = Query(None),
    reason: Literal["no_subnet", "unallocated", "decommissioned", "dead"] | None = Query(None),
    stale_days: int = Query(90, ge=1, le=3650),
    include_never_seen: bool = Query(False),
    page: int = Query(1, ge=1, le=MAX_PAGE),
    page_size: int = Query(100, ge=1, le=MAX_PAGE_SIZE),
) -> DanglingRecordReport:
    """A / AAAA records pointing at an IP IPAM says nobody holds (#4723).

    Reasons: ``no_subnet`` (in no subnet), ``unallocated`` (no row or
    ``available``), ``decommissioned`` (``deprecated`` or ``decom_date``
    reached) and ``dead`` (``allocated`` but not seen for ``stale_days``;
    never-seen rows only with ``include_never_seen``). Read-only: this is the
    cleanup preview. Delete a zone's flagged records with that zone's
    ``POST .../records/bulk-delete``, which soft-deletes to Trash, retracts the
    records from the servers and audits. Records mirrored from an integration
    or managed by a DNS pool are not listed.
    """
    return DanglingRecordReport.model_validate(
        await build_dangling_record_report(
            db,
            stale_days=stale_days,
            include_never_seen=include_never_seen,
            group_id=group_id,
            zone_id=zone_id,
            reason=reason,
            # A zone-bound token's report covers its own zones only.
            zone_ids=_zone_token_id_filter(current_user),
            # The IPAM evidence is IPAM data: without read on addresses and
            # subnets the caller gets the reason only.
            include_ipam_detail=type_level_allows(current_user, "read", "ip_address")
            and type_level_allows(current_user, "read", "subnet"),
            page=page,
            page_size=page_size,
        )
    )


@router.get(
    "/groups/{group_id}/records",
    response_model=Page[GroupRecordResponse],
)
async def list_group_records(
    group_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
    search: str | None = Query(
        None, description="substring over name / fqdn / value / type / zone"
    ),
    record_type: str | None = Query(None, description="exact record type filter (A, MX, …)"),
    page: int = Query(1, ge=1, le=MAX_PAGE),
    page_size: int = Query(DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
) -> Page[GroupRecordResponse]:
    """Every record across every zone in the group, with zone + view context,
    server-side paginated (#455). ``search`` matches name / fqdn / value / type
    / zone name; ``record_type`` is an exact filter for the type dropdown.
    """
    await _require_group(group_id, db)

    zone_stmt = select(DNSZone).where(DNSZone.group_id == group_id)
    # GHSA-wr8j-6r46-pj7g: like list_zones, a dns_zone-scoped token sees only
    # its bound zones' records, not every zone in the group. No-op (None) for
    # sessions / unscoped / wildcard-grant tokens.
    token_zone_ids = _zone_token_id_filter(current_user)
    if token_zone_ids is not None:
        zone_stmt = zone_stmt.where(DNSZone.id.in_(token_zone_ids))
    zones = list((await db.execute(zone_stmt)).scalars().all())
    empty: Page[GroupRecordResponse] = Page(items=[], total=0, page=page, page_size=page_size)
    if not zones:
        return empty
    zone_by_id = {z.id: z for z in zones}

    views = list(
        (await db.execute(select(DNSView).where(DNSView.group_id == group_id))).scalars().all()
    )
    view_name_by_id = {v.id: v.name for v in views}

    stmt = select(DNSRecord).where(DNSRecord.zone_id.in_(list(zone_by_id.keys())))
    if record_type:
        stmt = stmt.where(func.upper(DNSRecord.record_type) == record_type.upper())
    if search and search.strip():
        term = search.strip()
        like = f"%{term}%"
        # Zone names live on the (few) DNSZone rows already in memory — resolve
        # the matching zone ids here so the record query stays a single filter.
        zone_hits = [zid for zid, z in zone_by_id.items() if term.lower() in z.name.lower()]
        conds = [
            DNSRecord.name.ilike(like),
            DNSRecord.fqdn.ilike(like),
            DNSRecord.value.ilike(like),
            DNSRecord.record_type.ilike(like),
        ]
        if zone_hits:
            conds.append(DNSRecord.zone_id.in_(zone_hits))
        stmt = stmt.where(or_(*conds))
    stmt = stmt.order_by(DNSRecord.fqdn, DNSRecord.record_type)
    records, total = await paginate(db, stmt, page=page, page_size=page_size)

    out: list[GroupRecordResponse] = []
    for rec in records:
        zone = zone_by_id.get(rec.zone_id)
        if zone is None:
            continue
        out.append(
            GroupRecordResponse(
                id=rec.id,
                zone_id=zone.id,
                zone_name=zone.name.rstrip("."),
                view_id=rec.view_id,
                view_name=(view_name_by_id.get(rec.view_id) if rec.view_id else None),
                name=rec.name,
                fqdn=rec.fqdn,
                record_type=rec.record_type,
                value=rec.value,
                ttl=rec.ttl,
                priority=rec.priority,
                weight=rec.weight,
                port=rec.port,
                auto_generated=rec.auto_generated,
                tailscale_tenant_id=rec.tailscale_tenant_id,
                pool_member_id=rec.pool_member_id,
                created_at=rec.created_at,
                modified_at=rec.modified_at,
            )
        )
    return Page[GroupRecordResponse](items=out, total=total, page=page, page_size=page_size)


@router.get(
    "/groups/{group_id}/zones/{zone_id}/records",
    response_model=RecordPage,
)
async def list_records(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    db: DB,
    _: CurrentUser,
    tag: list[str] = Query(default_factory=list),
    search: str | None = Query(None, description="substring over name / fqdn / value / type"),
    record_type: str | None = Query(None, description="exact record type filter (A, MX, …)"),
    page: int = Query(1, ge=1, le=MAX_PAGE),
    page_size: int = Query(DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
) -> RecordPage:
    """Records in a zone, server-side paginated (#455).

    A large zone (the perf seed reaches 20k+ records) used to return its whole
    record set on every poll. ``search`` matches name / fqdn / value / type so
    a row is findable without paging; ``record_type`` is an exact filter for
    the type dropdown.

    ``served_apex`` (#3518) carries the SOA and apex NS the zone serves from
    its settings, which no stored record holds. It is not part of ``items`` or
    ``total``. It comes from the zone's settings, so it is returned only to a
    caller who may read the zone itself; a record-only reader gets null.
    """
    zone = await _require_zone(group_id, zone_id, db)
    _enforce_zone_token_scope(_, zone_id, "read")
    stmt = select(DNSRecord).where(DNSRecord.zone_id == zone_id)
    if record_type:
        stmt = stmt.where(func.upper(DNSRecord.record_type) == record_type.upper())
    if search and search.strip():
        like = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                DNSRecord.name.ilike(like),
                DNSRecord.fqdn.ilike(like),
                DNSRecord.value.ilike(like),
                DNSRecord.record_type.ilike(like),
            )
        )
    stmt = apply_tag_filter(stmt, DNSRecord.tags, tag)
    stmt = stmt.order_by(DNSRecord.name, DNSRecord.record_type)
    rows, total = await paginate(db, stmt, page=page, page_size=page_size)
    await attach_record_icons(db, rows)
    return RecordPage(
        items=[RecordResponse.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        served_apex=(
            await _served_apex(db, zone)
            if user_has_permission(_, "read", "dns_zone", zone.id)
            else None
        ),
    )


async def _enforce_apex_name_length(db: DB, zone: DNSZone, changes: dict[str, Any]) -> None:
    """422 an edit that leaves a primary zone's apex names past 253 (#3672).

    Only an edit that moves one of the inputs (the name, the type, the Primary
    NS or the Admin Email) is checked, so a zone stored before the rule stays
    editable by a request that re-sends what it holds. The zone's own apex NS
    records count, as they replace the placeholder name server.
    """
    keys = ("name", "zone_type", "primary_ns", "admin_email")
    if not any(k in changes and changes[k] != getattr(zone, k) for k in keys):
        return
    if changes.get("zone_type", zone.zone_type) != "primary":
        return
    ns_rows = (
        await db.execute(
            select(DNSRecord.name, DNSRecord.record_type, DNSRecord.value).where(
                DNSRecord.zone_id == zone.id,
                DNSRecord.record_type == "NS",
                DNSRecord.name.in_(("@", "")),
                DNSRecord.deleted_at.is_(None),
            )
        )
    ).all()
    err = apex_name_length_error(
        changes.get("name", zone.name),
        changes.get("primary_ns", zone.primary_ns),
        changes.get("admin_email", zone.admin_email),
        [(r.name, r.record_type, r.value) for r in ns_rows],
    )
    if err is not None:
        raise HTTPException(status_code=422, detail=err)


async def _served_apex(db: DB, zone: DNSZone) -> ServedApex | None:
    """The apex a primary zone is served with (#3518), or None for a zone that
    is not primary (a secondary, stub or forward zone has no apex of ours)."""
    view = (await served_apex_for_zones(db, [zone])).get(zone.id)
    if view is None:
        return None
    return ServedApex(
        driver_applies=view.driver_applies,
        soa=ServedApexSoa(mname=view.apex.soa_mname, rname=view.apex.soa_rname),
        ns=list(view.apex.ns),
        source=view.apex.source,
        placeholder_glue_loopback=view.apex.placeholder_glue,
        placeholder_reason=view.apex.placeholder_reason,
        unaddressed_primary_ns=view.apex.unaddressed_primary_ns,
        unaddressed_ns=list(view.apex.unaddressed_ns),
        by_view=[
            ServedApexInView(
                view=name,
                soa=ServedApexSoa(mname=a.soa_mname, rname=a.soa_rname),
                ns=list(a.ns),
                source=a.source,
                placeholder_glue_loopback=a.placeholder_glue,
                placeholder_reason=a.placeholder_reason,
                unaddressed_primary_ns=a.unaddressed_primary_ns,
                unaddressed_ns=list(a.unaddressed_ns),
            )
            for name, a in view.by_view
        ],
    )


def _identical_record_conflict(existing: DNSRecord) -> HTTPException:
    return HTTPException(status.HTTP_409_CONFLICT, describe_identical(existing))


async def _refuse_cname_conflict(
    db: DB,
    zone_id: uuid.UUID,
    *,
    view_id: uuid.UUID | None,
    name: str,
    record_type: str,
    fqdn: str,
    exclude_id: uuid.UUID | None = None,
) -> None:
    """#1381 — a CNAME stands alone at its name; see
    ``app.services.dns.cname_conflict``. 422 for a CNAME at the apex (never
    valid), 409 for a clash with a row the zone holds."""
    if record_type.upper() == "CNAME" and is_apex(name):
        raise HTTPException(status_code=422, detail=APEX_CNAME_DETAIL)
    other = await find_cname_conflict(
        db, zone_id, view_id=view_id, name=name, record_type=record_type, exclude_id=exclude_id
    )
    if other is not None:
        raise HTTPException(
            status.HTTP_409_CONFLICT, describe_cname_conflict(record_type, fqdn, other)
        )
    # #4260 — a pool owns its name even while none of its members is healthy
    # (no row yet), and would write its A / AAAA beside the CNAME later.
    if record_type.upper() == "CNAME":
        pool = (
            (
                await db.execute(
                    select(DNSPool)
                    .where(
                        DNSPool.zone_id == zone_id,
                        func.lower(DNSPool.record_name) == name.strip().lower(),
                    )
                    .limit(1)
                )
            )
            .scalars()
            .first()
        )
        if pool is not None:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"{fqdn.rstrip('.')} is owned by the DNS pool {pool.name!r}, so it can "
                "hold no CNAME. A CNAME must be the only record at its name (RFC 1034 "
                "section 3.6.2, RFC 2181 section 10.1); PowerDNS and BIND both refuse "
                "a zone that breaks this, and the server stops applying it.",
            )


async def _refuse_views_on_group(db: DB, group_id: uuid.UUID) -> None:
    """422 a new view, or a zone or record newly scoped to one, in a group
    whose servers cannot serve views (#4565).

    Read from each driver's ``capabilities()["views"]``; only BIND9 offers
    them. Every caller checks a value being written, never one already stored,
    so a group that held views before this refusal can still be edited (and
    its views removed).
    """
    refusal = views_refusal(await _group_driver_names(db, group_id))
    if refusal is not None:
        raise HTTPException(status_code=422, detail=refusal)


async def _enforce_zone_view_in_group(
    db: DB, group_id: uuid.UUID, view_id: uuid.UUID | None
) -> None:
    """422 a zone ``view_id`` that is not a view of the zone's own group (#2917).

    The record API's rule (``_enforce_views_in_zone_group``) for the zone paths:
    a zone pinned to another group's view renders in none of this group's views,
    so it is never served while the server row still reads ok.
    """
    if view_id is None:
        return
    found = (
        await db.execute(
            select(DNSView.id).where(DNSView.group_id == group_id, DNSView.id == view_id)
        )
    ).scalar_one_or_none()
    if found is None:
        raise HTTPException(
            status_code=422,
            detail="view_id does not name a view in this zone's server group",
        )
    await _refuse_views_on_group(db, group_id)  # #4565


async def _enforce_no_records_in_other_view(
    db: DB, zone_id: uuid.UUID, pin: uuid.UUID, *, already_pinned: bool = False
) -> None:
    """422 pinning a zone while it holds a record scoped to another view (#3839).

    A pinned zone renders into its pin alone, so a record scoped to a different
    view is served in no view. The record API refuses writing that state
    (``_enforce_views_in_zone_group``); a change of the zone's pin is held to
    the same rule, naming the records and their views. While the zone is still
    pinned, the record API takes no view but that pin, so moving a record to the
    new view is refused too (#3943): the remedy then is removing the records'
    view first, and the words say only that.
    """
    rows = (
        await db.execute(
            select(DNSRecord.name, DNSRecord.record_type, DNSRecord.value, DNSView.name)
            .join(DNSView, DNSView.id == DNSRecord.view_id)
            .where(DNSRecord.zone_id == zone_id, DNSRecord.view_id != pin)
            .order_by(DNSRecord.name, DNSRecord.record_type)
            .limit(6)
        )
    ).all()
    if not rows:
        return
    shown = ", ".join(f"{n} {t} {v} (view '{vn}')" for n, t, v, vn in rows[:5])
    more = ", and more" if len(rows) > 5 else ""
    remedy = (
        "Remove their view first (the zone is pinned to its current view, so a "
        "record cannot be moved to the new one until the zone is), then scope "
        "them to the new view."
        if already_pinned
        else "Move those records to the new view or remove their view first."
    )
    raise HTTPException(
        status_code=422,
        detail=(
            "Cannot pin this zone to that view: it holds records scoped to another "
            f"view, which would then be rendered in no view: {shown}{more}. {remedy}"
        ),
    )


def _zone_pin_view_error(zone: DNSZone, view_ids: Iterable[uuid.UUID | None]) -> str | None:
    """The refusal for a record view a pinned zone never serves, else None.

    A pinned zone renders into its pin alone, so a record scoped to any other
    view is served nowhere (#3839). The one rule behind the record API, the
    zone-file import and the spreadsheet import (#3942).
    """
    wanted = {v for v in view_ids if v is not None}
    if zone.view_id is not None and wanted and wanted != {zone.view_id}:
        return (
            "view_id differs from the view this zone is pinned to, so the "
            "record would never be rendered"
        )
    return None


async def _enforce_views_in_zone_group(
    db: DB, zone: DNSZone, view_ids: Iterable[uuid.UUID | None]
) -> None:
    """422 a record ``view_id`` that is not a view of the zone's own group (#2501).

    A record carrying another group's view id puts an id into the set the
    renderer matches the group's views against, so every operator view of the
    group then skips the zone: it stops being served, silently. A record in a
    different view from the zone's own pinned one is never rendered either.
    The zone-file import's check (``_diff_zone_file``) is the same rule.
    """
    wanted = {v for v in view_ids if v is not None}
    if not wanted:
        return
    found = set(
        (
            await db.execute(
                select(DNSView.id).where(DNSView.group_id == zone.group_id, DNSView.id.in_(wanted))
            )
        )
        .scalars()
        .all()
    )
    if wanted - found:
        raise HTTPException(
            status_code=422,
            detail="view_id does not name a view in this zone's server group",
        )
    pin_error = _zone_pin_view_error(zone, wanted)
    if pin_error is not None:
        raise HTTPException(status_code=422, detail=pin_error)
    await _refuse_views_on_group(db, zone.group_id)  # #4565


@router.post(
    "/groups/{group_id}/zones/{zone_id}/records",
    response_model=RecordResponse,
    status_code=201,
)
async def create_record(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: RecordCreate,
    db: DB,
    current_user: CurrentUser,
) -> DNSRecord:
    zone = await _require_zone(group_id, zone_id, db, lock="write")
    _enforce_zone_token_scope(current_user, zone_id, "write")
    _reject_if_synthesised_zone(zone, "add")
    _reject_if_unauthored_zone(zone, "add")
    await _require_superadmin_for_lua(
        db, current_user, [body.record_type], what="create a LUA record"
    )
    await _check_driver_gated_record_type(body.record_type, group_id, db)
    await _check_driver_refusals([(body.record_type, body.value, body.ttl)], group_id, db)
    await _enforce_views_in_zone_group(db, zone, [body.view_id])
    # #424 — per-type structured-field rules (SRV needs priority+weight+port,
    # MX takes only priority and defaults it to 10, others take none).
    body.priority, body.weight, body.port = _normalize_record_struct_fields(
        body.record_type, body.priority, body.weight, body.port
    )
    _validate_address_record_value(
        body.record_type,
        body.value,
        priority=body.priority,
        weight=body.weight,
        port=body.port,
        origin=zone.name,
    )
    await _enforce_absolute_target(db, zone, body.record_type, body.value)
    fqdn = f"{body.name}.{zone.name}" if body.name != "@" else zone.name
    _enforce_bind_check_names(body.record_type, fqdn, body.value, zone.name, zone=zone)
    # #3582 — a name past BIND's max-records-per-type would stop the zone loading.
    if limit_err := await record_limit_error(
        db, zone, body.record_type, body.name, view_id=body.view_id
    ):
        raise HTTPException(status_code=422, detail=limit_err)
    # #1230 — a client retry (Ansible, a flaky network, a double click) must
    # not store the same RR twice.
    existing = await find_identical_record(
        db,
        zone_id,
        view_id=body.view_id,
        name=body.name,
        record_type=body.record_type,
        value=body.value,
        priority=body.priority,
        weight=body.weight,
        port=body.port,
    )
    if existing is not None:
        raise _identical_record_conflict(existing)
    await _refuse_cname_conflict(
        db,
        zone_id,
        view_id=body.view_id,
        name=body.name,
        record_type=body.record_type,
        fqdn=fqdn,
    )

    # #2275 — a view-scoped record also places its zone in that view.
    render_guard = (
        await RenderGuard.capture(db, group_id, [zone.name]) if body.view_id is not None else None
    )
    record = DNSRecord(
        zone_id=zone_id,
        fqdn=fqdn,
        created_by_user_id=current_user.id,
        **body.model_dump(),
    )
    db.add(record)
    target_serial = bump_zone_serial(zone)
    await db.flush()
    if render_guard is not None:
        await render_guard.check(db, f"add a record scoped to that view in {zone.name!r}")
    op = await enqueue_record_op(
        db,
        zone,
        "create",
        {
            "name": record.name,
            "type": record.record_type,
            "value": record.value,
            "ttl": record.ttl,
            "priority": record.priority,
            "weight": record.weight,
            "port": record.port,
        },
        target_serial=target_serial,
    )
    # #1538 — an agentless op that did not land must not read as a clean
    # success: surface it on the response and audit it as an error (the op
    # itself is rescheduled with backoff; see record_ops).
    provider_warning = _agentless_op_warning(op)
    record.provider_warning = provider_warning  # type: ignore[attr-defined]
    zone_warning = await apex_ns_warning(db, zone, [(record.name, record.record_type)])
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="create",
            resource_type="dns_record",
            resource_id=str(record.id),
            resource_display=fqdn,
            new_value={"icon": record.icon} if record.icon else None,
            result="error" if provider_warning else "success",
        )
    )
    await db.commit()
    await _refresh_record_or_404(db, record)
    # #1539 — an agentless op is dispatched by the commit above, so its
    # outcome is only known now.
    provider_warning = provider_warning or _agentless_op_warning(op)
    record.provider_warning = provider_warning  # type: ignore[attr-defined]
    record.zone_warning = zone_warning  # type: ignore[attr-defined]
    await attach_record_icons(db, [record])
    return record


@router.put(
    "/groups/{group_id}/zones/{zone_id}/records/{record_id}",
    response_model=RecordResponse,
)
async def update_record(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    record_id: uuid.UUID,
    body: RecordUpdate,
    db: DB,
    current_user: CurrentUser,
) -> DNSRecord:
    _enforce_zone_token_scope(current_user, zone_id, "write")
    # #7082 — nor an edit of a record the provider will not delete: the row
    # would read as changed while the provider kept it, and a later delete
    # would not find it. Asked before the locks: it is a call to the provider.
    sent = body.model_dump(exclude_unset=True)
    fields = ("name", "value", "ttl", "priority", "weight", "port")
    edit: dict[str, Any] = {k: sent[k] for k in fields if k in sent}
    refused = await _provider_delete_refusals(db, group_id, zone_id, [record_id], edit=edit)
    if refused:
        raise HTTPException(status_code=422, detail=refused[record_id])
    record = await _require_record(group_id, zone_id, record_id, db, lock=True)
    _reject_if_synthesised_record(record, "edit")
    zone = await db.get(DNSZone, record.zone_id)
    if zone is not None:
        _reject_if_unauthored_zone(zone, "edit")
    # #1563 — explicit null clears view_id and ttl (ttl null = inherit
    # the zone TTL; exclude_none dropped both, so the clear never
    # landed); null for a NOT NULL column is a 422.
    # #4557 — an explicit null priority/weight/port is kept too, not dropped:
    # MX turns a null priority into the create default (10), SRV refuses it
    # (422, via _normalize_record_struct_fields), other types hold no value.
    changes = resolve_update_changes(
        body,
        clearable={"view_id", "ttl", "priority", "weight", "port", "icon"},
        non_nullable={"name", "value", "tags"},
    )
    if record.record_type.upper() == "MX" and "priority" in changes and changes["priority"] is None:
        changes["priority"] = 10
    if "value" in changes and changes["value"] is not None:
        changes["value"] = dns_form_target(record.record_type, changes["value"])
    # An untouched Save sends every field the dialog shows; only a field whose
    # value differs is a change (#2463). Nothing changed → nothing to bump,
    # queue or audit.
    changes = {k: v for k, v in changes.items() if not json_equal(getattr(record, k), v)}
    if not changes:
        record.provider_warning = None  # type: ignore[attr-defined]
        await attach_record_icons(db, [record])
        return record
    before_icon = record.icon
    if set(changes) == {"icon"}:
        # #5022 — an icon is a display attribute, not DNS data: no zone serial
        # bump, no op for the agent or provider, and no LUA gate.
        record.icon = changes["icon"]
        db.add(
            AuditLog(
                user_id=current_user.id,
                user_display_name=current_user.display_name,
                auth_source=current_user.auth_source,
                action="update",
                resource_type="dns_record",
                resource_id=str(record.id),
                resource_display=record.fqdn,
                changed_fields=["icon"],
                old_value={"icon": before_icon},
                new_value={"icon": record.icon},
                result="success",
            )
        )
        await db.commit()
        await _refresh_record_or_404(db, record)
        record.provider_warning = None  # type: ignore[attr-defined]
        await attach_record_icons(db, [record])
        return record
    if set(changes) - {"ttl", "icon"}:
        await _require_superadmin_for_lua(
            db, current_user, [record.record_type], what="change a LUA record other than its TTL"
        )
    if "view_id" in changes and zone is not None:
        await _enforce_views_in_zone_group(db, zone, [changes["view_id"]])
    if "value" in changes or "ttl" in changes:
        # #2959 / #2942 — before the row is touched, so a refusal leaves it as
        # it was. Only what the request changes is checked.
        await _check_driver_refusals(
            [(record.record_type, changes.get("value"), changes.get("ttl"))], group_id, db
        )
    before_name = record.name
    before_value = canonical_record_fields(record.record_type, record.value).value
    before_view = record.view_id
    before_op = record_op_payload(record)
    # #2275 — moving a record between views moves its zone's placement too.
    render_guard = (
        await RenderGuard.capture(db, group_id, [zone.name])
        if zone is not None and "view_id" in changes and changes["view_id"] != before_view
        else None
    )
    before_fields = {k: getattr(record, k, None) for k in changes}
    # #6749 / #6797 — a saved record is stored in the form it is served in; a
    # row from before is brought to it by any edit. Without a new value the
    # row is converted first, so a number this edit names is the one stored;
    # numbers in a new value win over the fields sent beside it.
    if "value" not in changes:
        record.value, record.priority, record.weight, record.port = canonical_record_fields(
            record.record_type, record.value, record.priority, record.weight, record.port
        )
    for k, v in changes.items():
        setattr(record, k, v)
    record.value, record.priority, record.weight, record.port = canonical_record_fields(
        record.record_type, record.value, record.priority, record.weight, record.port
    )
    if render_guard is not None and zone is not None:
        await render_guard.check(db, f"move this record's view in {zone.name!r}")
    # #424 — validate the merged per-type fields (record_type is immutable on
    # update, so this checks the final priority/weight/port against the row's
    # type and normalizes, e.g. defaulting MX priority to 10).
    record.priority, record.weight, record.port = _normalize_record_struct_fields(
        record.record_type,
        *_drop_stray_struct_fields(
            record.record_type, record.priority, record.weight, record.port, changes
        ),
    )
    # Only validate the value when it's actually being changed (issue #597
    # review): re-validating the merged value on an unrelated edit (e.g. TTL
    # only) would 422 a pre-existing row whose value predates the rule —
    # blocking edits to legacy data, contrary to the validate-on-write stance.
    if "value" in changes:
        _validate_address_record_value(
            record.record_type,
            record.value,
            priority=record.priority,
            weight=record.weight,
            port=record.port,
            origin=zone.name if zone is not None else None,
        )
        # Resubmitting a row's own value (a TTL edit) does not re-judge a row
        # that predates the rule, as for check-names below.
        if zone is not None and (record.value or "").strip() != (before_value or "").strip():
            await _enforce_absolute_target(db, zone, record.record_type, record.value)
    if "name" in changes and zone:
        record.fqdn = f"{record.name}.{zone.name}" if record.name != "@" else zone.name
    # #1378 — what the edit actually changes is checked against BIND's
    # check-names (validate-on-write, as above), so resubmitting a row's own
    # name or value with a TTL edit does not re-judge a row that predates it.
    name_changed = (record.name or "").lower() != (before_name or "").lower()
    if zone is not None:
        _enforce_bind_check_names_on_edit(
            record.record_type,
            zone.name,
            before_name=before_name,
            after_name=record.name,
            before_value=before_value,
            after_value=record.value,
            zone=zone,
        )
    # #3582 — a rename or move to another view adds to the new owner's count.
    if zone is not None and (name_changed or record.view_id != before_view):
        if limit_err := await record_limit_error(
            db,
            zone,
            record.record_type,
            record.name,
            view_id=record.view_id,
            exclude_id=record.id,
        ):
            raise HTTPException(status_code=422, detail=limit_err)
    # #1230 — an edit must not turn this row into a twin of another. Only
    # checked when a field that makes up the record's identity changed, so a
    # TTL edit on a twin that predates the rule still goes through.
    if changes.keys() & {"name", "value", "priority", "weight", "port", "view_id"}:
        existing = await find_identical_record(
            db,
            record.zone_id,
            view_id=record.view_id,
            name=record.name,
            record_type=record.record_type,
            value=record.value,
            priority=record.priority,
            weight=record.weight,
            port=record.port,
            exclude_id=record.id,
        )
        if existing is not None:
            raise _identical_record_conflict(existing)
    # #1381 — a rename or a move to another view must not land on a CNAME's
    # name (or put a CNAME beside a name's data).
    if name_changed or record.view_id != before_view:
        await _refuse_cname_conflict(
            db,
            record.zone_id,
            view_id=record.view_id,
            name=record.name,
            record_type=record.record_type,
            fqdn=record.fqdn,
            exclude_id=record.id,
        )
    target_serial = bump_zone_serial(zone) if zone is not None else None
    op = None
    rename_ops: list[Any] = []
    if zone is not None:
        new_payload = {
            "name": record.name,
            "type": record.record_type,
            "value": record.value,
            "ttl": record.ttl,
            "priority": record.priority,
            "weight": record.weight,
            "port": record.port,
        }
        # #6156 — Windows never replaces its apex NS set, so an edited apex NS
        # value has to be retracted by name, like a renamed record.
        apex_ns_repoint = (
            record.record_type == "NS" and record.name == "@" and record.value != before_value
        )
        if name_changed or apex_ns_repoint:
            # #1773 — a rename is delete-at-old-name + create-at-new-name: an
            # "update" replaces the RRset AT the new name and never touches
            # the old one, so the old name stayed served (#492 fixed only the
            # IPAM path). One batch, delete first (#1489): agentless drivers
            # get both in one apply_record_changes call, agents get two
            # ordered rows. record_type is immutable on update, so a rename is
            # the only identity change an edit can make.
            ops = await enqueue_record_ops_batch(
                db,
                zone,
                [
                    {"op": "delete", "record": before_op, "target_serial": target_serial},
                    {
                        "op": "create",
                        "record": {**new_payload, "record_id": str(record.id)},
                        "target_serial": target_serial,
                    },
                ],
            )
            # Surface a failure of either half: a failed delete leaves the old
            # name live, which is the very bug being fixed.
            rename_ops = [o for o in ops if o is not None]
            op = next((o for o in rename_ops if o.last_error), None) or (ops[-1] if ops else None)
        else:
            op = await enqueue_record_op(
                db, zone, "update", new_payload, target_serial=target_serial
            )
    # #1538 — as create: a failed first agentless attempt is surfaced, not
    # silently audited as success.
    provider_warning = _agentless_op_warning(op)
    record.provider_warning = provider_warning  # type: ignore[attr-defined]
    zone_warning = (
        await apex_ns_warning(
            db, zone, [(before_name, record.record_type), (record.name, record.record_type)]
        )
        if zone is not None
        else None
    )

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="update",
            resource_type="dns_record",
            resource_id=str(record.id),
            resource_display=record.fqdn,
            # #883 — old -> new of the fields that moved; the new side is the
            # stored row, so a defaulted MX priority is what is recorded.
            **audit_diff(before_fields, {k: getattr(record, k, None) for k in changes}),
            result="error" if provider_warning else "success",
        )
    )
    await db.commit()
    await _refresh_record_or_404(db, record)
    # #1539 — an agentless op is dispatched by the commit above, so its
    # outcome is only known now (either half of a rename may have failed).
    provider_warning = provider_warning or _agentless_op_warning(
        next((o for o in rename_ops if o.last_error), None) or op
    )
    record.provider_warning = provider_warning  # type: ignore[attr-defined]
    record.zone_warning = zone_warning  # type: ignore[attr-defined]
    await attach_record_icons(db, [record])
    return record


async def _provider_delete_refusals(
    db: AsyncSession,
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    record_ids: Sequence[uuid.UUID],
    *,
    edit: dict[str, Any] | None = None,
) -> dict[uuid.UUID, str]:
    """The records of ``record_ids`` the zone's hosted provider will not delete,
    each with why (#7082). Asked before anything is deleted or locked, so a
    refused record stays listed.

    ``edit`` is the body of a record edit: a row it would leave as it is, is not
    asked about.

    A provider that cannot be asked refuses nothing here: the delete is queued,
    and the driver refuses it when it is sent.
    """
    zone = (
        await db.execute(
            select(DNSZone.name, DNSZone.group_id).where(
                DNSZone.id == zone_id, DNSZone.group_id == group_id
            )
        )
    ).one_or_none()
    if zone is None:
        return {}
    # Columns, not rows: nothing stale is left in the session for the locked
    # read that follows.
    rows = (
        await db.execute(
            select(
                DNSRecord.id,
                DNSRecord.name,
                DNSRecord.record_type,
                DNSRecord.value,
                DNSRecord.ttl,
                DNSRecord.priority,
                DNSRecord.weight,
                DNSRecord.port,
            ).where(DNSRecord.zone_id == zone_id, DNSRecord.id.in_(list(record_ids)))
        )
    ).all()
    if edit is not None:
        rows = [r for r in rows if any(getattr(r, k) != v for k, v in edit.items())]
    if not rows:
        return {}
    server = await resolve_primary_server(db, zone)  # type: ignore[arg-type]
    if server is None or agentless_held.held_reason(server) is not None:
        return {}
    ask = getattr(_DNS_DRIVERS.get(server.driver), "delete_refusals", None)
    if ask is None:
        return {}
    records = []
    for row in rows:
        fields = canonical_record_fields(
            row.record_type, row.value, row.priority, row.weight, row.port
        )
        records.append(
            RecordData(
                name=row.name,
                record_type=row.record_type,
                value=fields.value,
                ttl=row.ttl,
                priority=fields.priority,
                weight=fields.weight,
                port=fields.port,
            )
        )
    try:
        reasons = await get_driver(server.driver).delete_refusals(  # type: ignore[attr-defined]
            server, zone.name, records
        )
    except Exception as exc:  # noqa: BLE001 — the queued op reports it
        logger.warning(
            "dns_delete_refusal_check_failed",
            zone=zone.name,
            server=str(server.id),
            error=str(exc),
        )
        return {}
    return {row.id: reason for row, reason in zip(rows, reasons, strict=True) if reason}


@router.delete("/groups/{group_id}/zones/{zone_id}/records/{record_id}", status_code=204)
async def delete_record(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    record_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
    permanent: bool = False,
) -> None:
    """Delete a DNS record.

    Default soft-delete stamps the record with a fresh ``deletion_batch_id``
    so it can be individually restored from /admin/trash, and — on both the
    soft and permanent paths — pushes the retraction to the provider (#632):
    agentless drivers (Cloudflare / Route 53 / Azure / Google / Windows DNS)
    have no ConfigBundle to re-render from live DB state, so without the push
    the record keeps resolving until — and past — the 30-day purge. Agent-based
    BIND9 / PowerDNS also converge via the bundle drop; the enqueued op is an
    idempotent delete there. Restore re-pushes ``create`` (admin/trash.py).

    A record the provider will not delete (a Route 53 alias or routing-policy
    record) is a 422 and stays (#7082).
    """
    _enforce_zone_token_scope(current_user, zone_id, "delete")
    if permanent:
        ensure_superadmin(current_user)
    refused = await _provider_delete_refusals(db, group_id, zone_id, [record_id])
    if refused:
        raise HTTPException(status_code=422, detail=refused[record_id])
    if permanent:
        # #3691: the delete nulls ``ip_address.dns_record_id`` (ON DELETE SET
        # NULL), which locks those rows; they come before the zone row, as a
        # lease batch takes them (``app.services.lock_order``).
        record = await lock_addresses_before(
            db,
            lambda: address_ids_of_records(db, [record_id]),
            lambda: _require_record(group_id, zone_id, record_id, db, lock=True),
        )
    else:
        record = await _require_record(group_id, zone_id, record_id, db, lock=True)
    _reject_if_synthesised_record(record, "delete")

    # Zone + field snapshot captured before the soft-delete stamp so both paths
    # push the provider retraction with the record's pre-delete values.
    zone = await db.get(DNSZone, record.zone_id)
    rec_snapshot = record_op_payload(record)
    # #2275 — the last view-scoped record leaving a shared zone makes it shared
    # again, rendered into every view.
    render_guard = (
        await RenderGuard.capture(db, group_id, [zone.name])
        if zone is not None and record.view_id is not None
        else None
    )

    async def _check_render() -> None:
        if render_guard is not None and zone is not None:
            await render_guard.check(db, f"delete this view-scoped record in {zone.name!r}")

    async def _push_delete() -> None:
        # enqueue_record_op dispatches per-driver: agentless is sent once the
        # commit below lands (#1539) and a provider refusal is retried from
        # the op row with backoff;
        # agent-based enqueues a delete op the bundle drop also covers
        # (idempotent against an already-absent record). Kept in one closure so
        # the soft and permanent paths retract identically (#632).
        if zone is not None:
            target_serial = bump_zone_serial(zone)
            # #3503: the zone row before the audit-chain lock, which the audit
            # rows added after this take at their flush (see
            # ``_replace_update_acl_rows``).
            await db.flush()
            await enqueue_record_op(db, zone, "delete", rec_snapshot, target_serial=target_serial)

    if not permanent:
        batch = await collect_soft_delete_batch(db, record)
        await apply_soft_delete(db, batch, current_user.id)
        await _check_render()
        await _push_delete()
        for row in batch.rows:
            db.add(
                AuditLog(
                    user_id=current_user.id,
                    user_display_name=current_user.display_name,
                    auth_source=current_user.auth_source,
                    action="soft_delete",
                    resource_type=row.resource_type,
                    resource_id=str(row.obj.id),
                    resource_display=row.display,
                    old_value=batch.audit_old_value(row),
                    result="success",
                )
            )
        await db.commit()
        return

    await db.delete(record)
    await _check_render()
    await _push_delete()
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="delete",
            resource_type="dns_record",
            resource_id=str(record.id),
            resource_display=record.fqdn,
            result="success",
        )
    )
    await db.commit()


# ── Scheduled record changes (#4830) ─────────────────────────────────────────
#
# A create / update / delete held until a set time. Nothing touches dns_record
# until it runs: ``app.tasks.dns_scheduled_changes`` replays it through
# ``create_record`` / ``update_record`` / ``delete_record`` above, so the record
# rules, the op queue and the record's audit row are unchanged.

# How far ahead a change may be scheduled.
SCHEDULED_CHANGE_MAX_DAYS = 366


def _utc_aware(v: datetime) -> datetime:
    if v.tzinfo is None or v.utcoffset() is None:
        raise ValueError("scheduled_at needs a UTC offset, e.g. 2026-12-01T02:00:00Z")
    return v.astimezone(UTC)


def _check_schedule_time(when: datetime) -> None:
    now = datetime.now(UTC)
    if when <= now:
        raise HTTPException(status_code=422, detail="scheduled_at must be in the future")
    if when > now + timedelta(days=SCHEDULED_CHANGE_MAX_DAYS):
        raise HTTPException(
            status_code=422,
            detail=f"scheduled_at is more than {SCHEDULED_CHANGE_MAX_DAYS} days ahead",
        )


class ScheduledChangeCreate(BaseModel):
    """What to change, and when (a UTC offset is required). ``create`` takes
    ``record``; ``update`` takes ``record_id`` + ``changes`` (only the fields to
    change); ``delete`` takes ``record_id``."""

    action: Literal["create", "update", "delete"]
    scheduled_at: datetime
    record_id: uuid.UUID | None = None
    record: RecordCreate | None = None
    changes: RecordUpdate | None = None

    @field_validator("scheduled_at")
    @classmethod
    def _v_when(cls, v: datetime) -> datetime:
        return _utc_aware(v)

    @model_validator(mode="after")
    def _v_shape(self) -> Self:
        if self.action == "create":
            if self.record is None or self.record_id is not None or self.changes is not None:
                raise ValueError("a create takes 'record' only")
        elif self.action == "update":
            if self.record_id is None or self.changes is None or self.record is not None:
                raise ValueError("an update takes 'record_id' and 'changes'")
            if not self.changes.model_fields_set:
                raise ValueError("'changes' names no field")
        elif self.record_id is None or self.record is not None or self.changes is not None:
            raise ValueError("a delete takes 'record_id' only")
        return self


class ScheduledChangeUpdate(BaseModel):
    """Reschedule and/or replace the pending change's content."""

    scheduled_at: datetime | None = None
    record: RecordCreate | None = None
    changes: RecordUpdate | None = None

    @field_validator("scheduled_at")
    @classmethod
    def _v_when(cls, v: datetime | None) -> datetime | None:
        return None if v is None else _utc_aware(v)


class ScheduledChangeResponse(BaseModel):
    id: uuid.UUID
    zone_id: uuid.UUID
    record_id: uuid.UUID | None
    action: str
    payload: dict[str, Any]
    record_label: str
    scheduled_at: datetime
    state: str
    result_message: str | None
    started_at: datetime | None
    finished_at: datetime | None
    created_by_user_id: uuid.UUID | None
    created_by_display: str
    created_at: datetime
    modified_at: datetime

    model_config = {"from_attributes": True}


async def _validate_scheduled_create(
    db: DB, group_id: uuid.UUID, zone: DNSZone, body: RecordCreate, user: Any
) -> dict[str, Any]:
    """The checks of ``create_record`` that need no existing row, so a bad
    payload is refused now and not at 02:00. The rest (twin / CNAME conflicts)
    are judged against the zone as it is when the change runs."""
    await _require_superadmin_for_lua(db, user, [body.record_type], what="schedule a LUA record")
    await _check_driver_gated_record_type(body.record_type, group_id, db)
    await _check_driver_refusals([(body.record_type, body.value, body.ttl)], group_id, db)
    await _enforce_views_in_zone_group(db, zone, [body.view_id])
    body.priority, body.weight, body.port = _normalize_record_struct_fields(
        body.record_type, body.priority, body.weight, body.port
    )
    _validate_address_record_value(
        body.record_type,
        body.value,
        priority=body.priority,
        weight=body.weight,
        port=body.port,
        origin=zone.name,
    )
    fqdn = f"{body.name}.{zone.name}" if body.name != "@" else zone.name
    _enforce_bind_check_names(body.record_type, fqdn, body.value, zone.name, zone=zone)
    refusal = await signed_zone_ttl.record_refusal(db, zone, body.name, body.record_type, body.ttl)
    if refusal is not None:
        raise HTTPException(status_code=422, detail=refusal)
    return body.model_dump(mode="json")


async def _validate_scheduled_update(
    db: DB, group_id: uuid.UUID, zone: DNSZone, record: DNSRecord, body: RecordUpdate, user: Any
) -> dict[str, Any]:
    payload = body.model_dump(mode="json", exclude_unset=True)
    for non_null in ("name", "value", "tags"):
        if non_null in payload and payload[non_null] is None:
            raise HTTPException(status_code=422, detail=f"{non_null} cannot be null")
    if set(payload) - {"ttl"}:
        await _require_superadmin_for_lua(
            db, user, [record.record_type], what="schedule a change to a LUA record"
        )
    if payload.get("view_id") is not None:
        await _enforce_views_in_zone_group(db, zone, [body.view_id])
    if "value" in payload or "ttl" in payload:
        await _check_driver_refusals(
            [(record.record_type, payload.get("value"), payload.get("ttl"))], group_id, db
        )
    if "ttl" in payload:
        refusal = await signed_zone_ttl.record_refusal(
            db, zone, record.name, record.record_type, payload["ttl"]
        )
        if refusal is not None:
            raise HTTPException(status_code=422, detail=refusal)
    # #6797 — judged as ``update_record`` will store it.
    stored = canonical_record_fields(
        record.record_type, record.value, record.priority, record.weight, record.port
    )
    merged = canonical_record_fields(
        record.record_type,
        payload.get("value", stored.value),
        payload.get("priority", stored.priority),
        payload.get("weight", stored.weight),
        payload.get("port", stored.port),
    )
    if set(payload) - {"icon"}:
        # #5762 — the same per-type check the immediate edit runs, on the
        # merged fields, so what it will refuse is refused now and not when
        # the change is due. A number that only echoes the stored one is not
        # a change, as there (#7117). The payload stays as sent.
        named = {
            k
            for k in ("priority", "weight", "port")
            if k in payload and payload[k] != getattr(record, k)
        }
        _normalize_record_struct_fields(
            record.record_type,
            *_drop_stray_struct_fields(
                record.record_type, merged.priority, merged.weight, merged.port, named
            ),
        )
    if "value" in payload:
        _validate_address_record_value(
            record.record_type,
            merged.value,
            priority=merged.priority,
            weight=merged.weight,
            port=merged.port,
            origin=zone.name,
        )
    # #1378 — BIND's check-names, as the immediate edit and a scheduled create
    # apply it, on the record's name and value with the payload's over them.
    _enforce_bind_check_names_on_edit(
        record.record_type,
        zone.name,
        before_name=record.name,
        after_name=payload.get("name", record.name),
        before_value=stored.value,
        after_value=merged.value,
        zone=zone,
    )
    return payload


async def _scheduled_change_or_404(
    db: DB,
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    change_id: uuid.UUID,
    user: Any,
    *,
    lock: bool = False,
) -> DNSScheduledChange:
    await _require_zone(group_id, zone_id, db, user)
    stmt = select(DNSScheduledChange).where(
        DNSScheduledChange.id == change_id, DNSScheduledChange.zone_id == zone_id
    )
    if lock:
        stmt = stmt.with_for_update().execution_options(populate_existing=True)
    change = (await db.execute(stmt)).scalar_one_or_none()
    if change is None:
        raise HTTPException(status_code=404, detail="Scheduled change not found")
    return change


def _scheduled_audit(
    user: Any, change: DNSScheduledChange, action: str, new_value: dict[str, Any]
) -> AuditLog:
    return AuditLog(
        user_id=user.id,
        user_display_name=user.display_name,
        auth_source=user.auth_source,
        action=action,
        resource_type="dns_scheduled_change",
        resource_id=str(change.id),
        resource_display=f"{change.action} {change.record_label}",
        new_value=new_value,
        result="success",
    )


@router.post(
    "/groups/{group_id}/zones/{zone_id}/scheduled-changes",
    response_model=ScheduledChangeResponse,
    status_code=201,
)
@token_write("schedules a DNS record change that the worker applies later")
async def create_scheduled_change(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: ScheduledChangeCreate,
    db: DB,
    current_user: CurrentUser,
) -> DNSScheduledChange:
    """Hold a record create / update / delete until ``scheduled_at``."""
    zone = await _require_zone(group_id, zone_id, db, current_user)
    _reject_if_synthesised_zone(zone, "schedule")
    _reject_if_unauthored_zone(zone, "schedule")
    _check_schedule_time(body.scheduled_at)
    record: DNSRecord | None = None
    fingerprint: str | None = None
    if body.action == "create":
        assert body.record is not None
        payload = await _validate_scheduled_create(db, group_id, zone, body.record, current_user)
        label = scheduled_record_label(body.record.name, body.record.record_type, zone.name)
    else:
        assert body.record_id is not None
        record = await _require_record(group_id, zone_id, body.record_id, db)
        _reject_if_synthesised_record(record, "schedule a change to")
        needed = "delete" if body.action == "delete" else "write"
        if not user_has_permission(current_user, needed, "dns_record", record.id):
            raise HTTPException(
                status_code=403, detail=f"Permission denied: need '{needed}' on this record"
            )
        fingerprint = record_fingerprint(record)
        label = scheduled_record_label(record.name, record.record_type, zone.name)
        if body.action == "update":
            assert body.changes is not None
            payload = await _validate_scheduled_update(
                db, group_id, zone, record, body.changes, current_user
            )
        else:
            payload = {}
    change = DNSScheduledChange(
        zone_id=zone_id,
        record_id=record.id if record is not None else None,
        action=body.action,
        payload=payload,
        record_label=label,
        base_fingerprint=fingerprint,
        scheduled_at=body.scheduled_at,
        state="pending",
        created_by_user_id=current_user.id,
        created_by_display=current_user.display_name,
    )
    db.add(change)
    await db.flush()
    db.add(
        _scheduled_audit(
            current_user,
            change,
            "schedule",
            {
                "action": change.action,
                "scheduled_at": change.scheduled_at.isoformat(),
                "zone_id": str(zone_id),
                "record_id": str(change.record_id) if change.record_id else None,
            },
        )
    )
    await db.commit()
    await db.refresh(change)
    return change


@router.get(
    "/groups/{group_id}/zones/{zone_id}/scheduled-changes",
    response_model=Page[ScheduledChangeResponse],
)
async def list_scheduled_changes(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
    state: str | None = Query(
        None, description="pending | running | executed | failed | cancelled"
    ),
    action: str | None = Query(None, description="create | update | delete"),
    record_id: uuid.UUID | None = Query(None, description="changes aimed at one record"),
    newest_first: bool = Query(False, description="latest scheduled time first (default: soonest)"),
    page: int = Query(1, ge=1, le=MAX_PAGE),
    page_size: int = Query(DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
) -> Page[ScheduledChangeResponse]:
    """A zone's scheduled changes, soonest first (``newest_first`` reverses it):
    pending, running and finished alike; filter by ``state``. Changes due at the
    same instant are listed in the order they run: removals before updates
    before creations (#5921)."""
    await _require_zone(group_id, zone_id, db, current_user)
    if state is not None and state not in SCHEDULED_CHANGE_STATES:
        raise HTTPException(
            status_code=422, detail=f"state must be one of {list(SCHEDULED_CHANGE_STATES)}"
        )
    if action is not None and action not in SCHEDULED_CHANGE_ACTIONS:
        raise HTTPException(
            status_code=422, detail=f"action must be one of {list(SCHEDULED_CHANGE_ACTIONS)}"
        )
    stmt = select(DNSScheduledChange).where(DNSScheduledChange.zone_id == zone_id)
    if state:
        stmt = stmt.where(DNSScheduledChange.state == state)
    if action:
        stmt = stmt.where(DNSScheduledChange.action == action)
    if record_id:
        stmt = stmt.where(DNSScheduledChange.record_id == record_id)
    stmt = stmt.order_by(*scheduled_run_order(descending=newest_first))
    rows, total = await paginate(db, stmt, page=page, page_size=page_size)
    return Page[ScheduledChangeResponse](
        items=[ScheduledChangeResponse.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/groups/{group_id}/zones/{zone_id}/scheduled-changes/{change_id}",
    response_model=ScheduledChangeResponse,
)
async def get_scheduled_change(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    change_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
) -> DNSScheduledChange:
    return await _scheduled_change_or_404(db, group_id, zone_id, change_id, current_user)


@router.put(
    "/groups/{group_id}/zones/{zone_id}/scheduled-changes/{change_id}",
    response_model=ScheduledChangeResponse,
)
async def update_scheduled_change(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    change_id: uuid.UUID,
    body: ScheduledChangeUpdate,
    db: DB,
    current_user: CurrentUser,
) -> DNSScheduledChange:
    """Reschedule a pending change, or replace what it will do."""
    change = await _scheduled_change_or_404(
        db, group_id, zone_id, change_id, current_user, lock=True
    )
    if change.state != "pending":
        raise HTTPException(
            status_code=409,
            detail=f"Only a pending change can be edited (this one is {change.state})",
        )
    if not body.model_fields_set:
        raise HTTPException(status_code=422, detail="Nothing to change")
    zone = await _require_zone(group_id, zone_id, db, current_user)
    if body.scheduled_at is not None:
        _check_schedule_time(body.scheduled_at)
        change.scheduled_at = body.scheduled_at
    if body.record is not None or body.changes is not None:
        if change.action == "create" and body.record is not None and body.changes is None:
            change.payload = await _validate_scheduled_create(
                db, group_id, zone, body.record, current_user
            )
            change.record_label = scheduled_record_label(
                body.record.name, body.record.record_type, zone.name
            )
        elif change.action == "update" and body.changes is not None and body.record is None:
            if not body.changes.model_fields_set:
                raise HTTPException(status_code=422, detail="'changes' names no field")
            record = (
                await db.get(DNSRecord, change.record_id) if change.record_id is not None else None
            )
            if record is None:
                raise HTTPException(status_code=409, detail="The record no longer exists")
            change.payload = await _validate_scheduled_update(
                db, group_id, zone, record, body.changes, current_user
            )
            change.base_fingerprint = record_fingerprint(record)
        else:
            takes = {"create": "'record'", "update": "'changes'", "delete": "no content"}
            raise HTTPException(
                status_code=422, detail=f"a {change.action} change takes {takes[change.action]}"
            )
    db.add(
        _scheduled_audit(
            current_user,
            change,
            "update",
            {"scheduled_at": change.scheduled_at.isoformat(), "payload": change.payload},
        )
    )
    await db.commit()
    await db.refresh(change)
    return change


@router.post(
    "/groups/{group_id}/zones/{zone_id}/scheduled-changes/{change_id}/cancel",
    response_model=ScheduledChangeResponse,
)
@token_write("cancels a pending scheduled DNS record change")
async def cancel_scheduled_change(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    change_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
) -> DNSScheduledChange:
    """Cancel a change before it runs. One that has started or finished cannot
    be cancelled (409)."""
    change = await _scheduled_change_or_404(
        db, group_id, zone_id, change_id, current_user, lock=True
    )
    if change.state != "pending":
        raise HTTPException(
            status_code=409,
            detail=f"Only a pending change can be cancelled (this one is {change.state})",
        )
    change.state = "cancelled"
    change.finished_at = datetime.now(UTC)
    change.result_message = f"Cancelled by {current_user.display_name}."
    db.add(_scheduled_audit(current_user, change, "scheduled_cancel", {"state": "cancelled"}))
    await db.commit()
    await db.refresh(change)
    return change


# Cap on ids per bulk-delete call — the bulk-create cap's twin. Each id costs
# a wire op per agent-based server plus an audit row inside ONE transaction
# that holds the zone's serial-bump row lock; callers with more loop in
# chunks of this size (the UI does).
BULK_DELETE_RECORDS_MAX = 2000


class BulkDeleteRecordsRequest(BaseModel):
    """IDs of auto- or manually-created records to delete in one shot.

    All IDs must belong to the zone in the URL — cross-zone deletion
    isn't allowed here (the UI scopes bulk ops to a single zone). Any
    record ID that doesn't belong to the zone is skipped with a reason
    so a partial payload doesn't fail the whole batch. Duplicate ids count
    once: ``[X, X]`` must not enqueue two ops, write two audit rows and
    report ``deleted: 2`` for one row.
    """

    record_ids: list[uuid.UUID]

    @field_validator("record_ids")
    @classmethod
    def _validate_record_ids(cls, v: list[uuid.UUID]) -> list[uuid.UUID]:
        if len(v) > BULK_DELETE_RECORDS_MAX:
            raise ValueError(f"at most {BULK_DELETE_RECORDS_MAX} record ids per bulk-delete call")
        return list(dict.fromkeys(v))  # de-duplicate, order-preserving


class BulkDeleteRecordsResponse(BaseModel):
    deleted: int
    skipped: list[dict[str, str]]  # each: {record_id, reason}
    # Set on the default soft-delete path: every record in the batch shares
    # it, so "undo that bulk delete" is ONE restore from /admin/trash (the
    # per-record singular route cannot offer that). ``None`` when
    # ``permanent=true`` — there is nothing to restore.
    deletion_batch_id: uuid.UUID | None = None
    # #1539 — set when an agentless provider did not accept the retraction
    # on its first attempt. The provider is called after the DB commit, so
    # the records ARE deleted here and the provider delete is retried from
    # its op row with backoff; until it lands the provider keeps serving
    # them. Always None for agent-based groups.
    provider_warning: str | None = None
    # #6242 — see ``RecordResponse.zone_warning``: the delete took the last
    # address an apex NS record needs.
    zone_warning: str | None = None


@router.post(
    "/groups/{group_id}/zones/{zone_id}/records/bulk-delete",
    response_model=BulkDeleteRecordsResponse,
)
async def bulk_delete_records(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: BulkDeleteRecordsRequest,
    db: DB,
    current_user: CurrentUser,
    permanent: bool = False,
) -> BulkDeleteRecordsResponse:
    """Delete many records from one zone in a single transaction.

    Avoids the N-round-trip cost of the UI fanning out N singular
    DELETEs — groups every op into one ``enqueue_record_ops_batch`` call
    so agentless Windows DNS sees one WinRM round trip for the whole
    batch instead of one per record. BIND9 still writes N queued rows
    (the agent will batch-ship on its next poll).

    Same contract as the singular ``DELETE .../records/{id}`` (#963): the
    default is a **soft** delete — every record stamped with ONE shared
    ``deletion_batch_id`` so the whole batch restores from /admin/trash in
    one action — and ``?permanent=true`` is superadmin-only. Before #963
    this route hard-deleted under a plain ``CurrentUser`` while the
    singular route soft-deleted, so the same rows had two authorization
    bars and two retention outcomes depending on which button was pressed.
    Both paths push the wire retraction (#632). A row whose wire delete came
    back ``failed`` stays live — which only an agentless driver can answer
    inline; an agent-based server queues ``pending`` and a later NACK marks
    the op ``failed`` after the row is already in the trash (restorable) or
    gone (permanent). Same window the singular route accepts.

    No ``propose_*`` copilot tool for this route (explicit decision per
    non-negotiable #13): a bulk delete is the broad-blast-radius shape that
    guidance keeps off the chat window.
    """
    if not body.record_ids:
        return BulkDeleteRecordsResponse(deleted=0, skipped=[])

    _enforce_zone_token_scope(current_user, zone_id, "read")
    if permanent:
        ensure_superadmin(current_user)
    # #7082 — asked before the zone is locked: it is a call to the provider.
    refused = await _provider_delete_refusals(db, group_id, zone_id, body.record_ids)

    if permanent:
        # #3691 — see delete_record: the addresses linked to the records first.
        zone = await lock_addresses_before(
            db,
            lambda: address_ids_of_records(db, body.record_ids),
            lambda: _require_zone(group_id, zone_id, db, current_user, lock="write"),
        )
    else:
        zone = await _require_zone(group_id, zone_id, db, current_user, lock="write")

    res = await db.execute(select(DNSRecord).where(DNSRecord.id.in_(body.record_ids)))
    records = list(res.scalars().all())
    by_id = {r.id: r for r in records}

    skipped: list[dict[str, str]] = []
    targets: list[DNSRecord] = []
    for rid in body.record_ids:
        rec = by_id.get(rid)
        if rec is None:
            skipped.append({"record_id": str(rid), "reason": "not found"})
            continue
        if rec.zone_id != zone_id:
            skipped.append({"record_id": str(rid), "reason": "wrong zone"})
            continue
        # The singular route's gate, verbatim — Tailscale / NetBird synthesised
        # records AND pool-managed ones. A pool member's record is re-created
        # by the next health pass, which would then make the trashed copy
        # unrestorable ("identical record already exists"). Skip with the
        # gate's own reason instead of 422-ing the whole batch.
        try:
            _reject_if_synthesised_record(rec, "delete")
        except HTTPException as exc:
            skipped.append({"record_id": str(rid), "reason": str(exc.detail)})
            continue
        if rid in refused:
            skipped.append({"record_id": str(rid), "reason": refused[rid]})
            continue
        targets.append(rec)

    if not targets:
        return BulkDeleteRecordsResponse(deleted=0, skipped=skipped)

    # #2275 — see delete_record.
    render_guard = (
        await RenderGuard.capture(db, group_id, [zone.name])
        if any(r.view_id is not None for r in targets)
        else None
    )

    # Bump the zone serial once for the whole batch — same zone, same
    # serial bump. N singular deletes used to bump N times, which is
    # wasteful and produces confusing serial jumps in SOA queries.
    target_serial = bump_zone_serial(zone)

    ops = [
        {
            "op": "delete",
            # record_op_payload carries the row id, so deleting one of two
            # identical rows keeps the value on the wire (#1230).
            "record": record_op_payload(r),
            "target_serial": target_serial,
        }
        for r in targets
    ]

    # One driver round trip per chunk for agentless; N queued rows for
    # agent-based (the agent flushes them on its next long-poll).
    try:
        op_rows = await enqueue_record_ops_batch(db, zone, ops)
    except Exception as exc:  # noqa: BLE001 — whole-batch wire / auth failure
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Bulk delete dispatch failed on zone {zone.name}: {exc}",
        ) from exc

    # #1539 — an agentless provider is called AFTER the commit, so no op is
    # ``failed`` at this point: the delete commits — exactly as the singular
    # DELETE route always has — and a provider refusal is retried from the op
    # row (audited as ``agentless_push_failed``, terminally alerted by
    # ``dns_op_failed``) and reported on the response as
    # ``provider_warning``, read after the commit below.
    #
    # Per-op state determines the DB delete. A wire delete that came back
    # failed must NOT remove the DB row — if we delete blindly the user
    # sees "deleted" in the UI but the record is still published, and
    # the next "Sync with server" pulls the zombie back.
    #
    # Only ``failed`` blocks, though. Agent-based servers never answer
    # inline: ``enqueue_record_ops_batch`` queues their rows as ``pending``
    # and the agent applies them on its next long-poll — exactly what the
    # singular DELETE route relies on. Gating on ``!= "applied"`` treated
    # every one of those as a failure, so bulk delete on an agent-based
    # zone skipped every record and returned ``deleted: 0`` while the
    # singular route deleted the same rows (appliance sizing campaign,
    # 2026-09-02).
    # Rows whose wire delete was DISPATCHED (queued or applied) or had no
    # server to go to — the ones about to leave the live table. Not "kept in
    # the DB": that is the ``failed`` branch above.
    dispatched: list[DNSRecord] = []
    for rec, op_row in zip(targets, op_rows, strict=True):
        # ``None`` = no wire op was queued (a group with no server, #2276, or a
        # paused agentless primary): nothing is published, so there is nothing
        # to retract. The singular route deletes in that case too (#4368).
        if op_row is not None and op_row.state == "failed":
            skipped.append(
                {
                    "record_id": str(rec.id),
                    "reason": f"wire delete failed: {op_row.last_error or 'unknown'}",
                }
            )
            continue
        dispatched.append(rec)

    if permanent:
        for rec in dispatched:
            db.add(
                AuditLog(
                    user_id=current_user.id,
                    user_display_name=current_user.display_name,
                    auth_source=current_user.auth_source,
                    action="delete",
                    resource_type="dns_record",
                    resource_id=str(rec.id),
                    resource_display=rec.fqdn,
                    result="success",
                )
            )
            await db.delete(rec)
        if render_guard is not None:
            await render_guard.check(db, f"delete these view-scoped records in {zone.name!r}")
        await db.flush()
        zone_warning = await apex_ns_warning(
            db, zone, [(r.name, r.record_type) for r in dispatched]
        )
        await db.commit()
        return BulkDeleteRecordsResponse(
            deleted=len(dispatched),
            skipped=skipped,
            zone_warning=zone_warning,
            provider_warning=_agentless_batch_warning([o for o in op_rows if o is not None]),
        )

    # One batch id across the whole selection. ``collect_soft_delete_batch``
    # mints a fresh id per root, so append each record's cascade set to a
    # single batch instead.
    batch = SoftDeleteBatch(batch_id=uuid.uuid4())
    for rec in dispatched:
        await add_to_batch(db, batch, rec)
    await apply_soft_delete(db, batch, current_user.id)
    for row in batch.rows:
        db.add(
            AuditLog(
                user_id=current_user.id,
                user_display_name=current_user.display_name,
                auth_source=current_user.auth_source,
                action="soft_delete",
                resource_type=row.resource_type,
                resource_id=str(row.obj.id),
                resource_display=row.display,
                old_value=batch.audit_old_value(row),
                result="success",
            )
        )
    if render_guard is not None:
        await render_guard.check(db, f"delete these view-scoped records in {zone.name!r}")
    await db.flush()
    zone_warning = await apex_ns_warning(db, zone, [(r.name, r.record_type) for r in dispatched])
    await db.commit()
    return BulkDeleteRecordsResponse(
        deleted=len(dispatched),
        skipped=skipped,
        zone_warning=zone_warning,
        deletion_batch_id=batch.batch_id if dispatched else None,
        provider_warning=_agentless_batch_warning([o for o in op_rows if o is not None]),
    )


# Cap on records per bulk-create call. Keeps the single transaction (and the
# fan-out of one DNSRecordOp row per record per agent-based server) bounded;
# callers seeding more loop in chunks of this size.
BULK_CREATE_RECORDS_MAX = 2000


class BulkCreateRecordsRequest(BaseModel):
    """Create many records in one zone in a single transaction.

    The fast-path counterpart to N singular ``POST .../records`` calls. Each
    singular create runs its own transaction — commit + zone-SOA-serial bump +
    audit-chain hash — and every create UPDATEs the one zone row, so concurrent
    singular creates serialize on that row lock (~6 records/s observed while
    seeding, perf #454). This bumps the serial once, enqueues all record ops in
    one batch, writes one audit row, and commits once.

    A record identical to another in the batch, or to a live record already
    in the zone, is skipped and reported in ``skipped`` (#1230): a stored twin
    means deleting either copy retracts the record from the server while the
    other still lists it. Identical means the same view, owner name (compared
    case-insensitively), type, value and structured fields. Re-submitting a
    batch is therefore idempotent.

    A record that would share its name with a CNAME, or a CNAME at a name that
    already holds a record — in the zone or earlier in the batch, in an
    overlapping view — is skipped the same way (#1381); a CNAME at the zone
    apex fails the whole batch with a 422.
    """

    records: list[RecordCreate]

    @field_validator("records")
    @classmethod
    def _validate_records(cls, v: list[RecordCreate]) -> list[RecordCreate]:
        if not v:
            raise ValueError("records must be a non-empty list")
        if len(v) > BULK_CREATE_RECORDS_MAX:
            raise ValueError(f"at most {BULK_CREATE_RECORDS_MAX} records per bulk-create call")
        return v


class BulkCreateRecordsResponse(BaseModel):
    created: int
    skipped: list[dict[str, str]]  # each: {name, record_type, value, reason}
    target_serial: int | None
    # #6242 — see ``RecordResponse.zone_warning``.
    zone_warning: str | None = None


@router.post(
    "/groups/{group_id}/zones/{zone_id}/records/bulk-create",
    response_model=BulkCreateRecordsResponse,
    status_code=status.HTTP_201_CREATED,
)
async def bulk_create_records(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: BulkCreateRecordsRequest,
    db: DB,
    current_user: CurrentUser,
) -> BulkCreateRecordsResponse:
    """Bulk-create records in one zone — one serial bump, one commit, one dispatch."""
    return await _bulk_create_records(group_id, zone_id, body, db, current_user)


async def _bulk_create_records(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: BulkCreateRecordsRequest,
    db: DB,
    current_user: Any,
    *,
    template_audit: dict[str, Any] | None = None,
) -> BulkCreateRecordsResponse:
    """The bulk create, shared with applying a template (#2183).

    ``template_audit`` marks the call as a template apply: the one summary
    audit row is then ``apply_template`` and carries it, so the apply is one
    audited operation in the same transaction as the records.
    """
    zone = await _require_zone(group_id, zone_id, db, lock="write")
    _enforce_zone_token_scope(current_user, zone_id, "write")
    _reject_if_synthesised_zone(zone, "add")
    _reject_if_unauthored_zone(zone, "add")

    await _require_superadmin_for_lua(
        db, current_user, [r.record_type for r in body.records], what="create a LUA record"
    )
    # Driver gating is per record-type — check each distinct type once.
    for rtype in {r.record_type for r in body.records}:
        await _check_driver_gated_record_type(rtype, group_id, db)
    await _check_driver_refusals(
        [(r.record_type, r.value, r.ttl) for r in body.records], group_id, db
    )

    # Normalise first: MX defaults its priority to 10, so an MX with and one
    # without an explicit 10 are the same record and must compare equal.
    for r in body.records:
        r.priority, r.weight, r.port = _normalize_record_struct_fields(
            r.record_type, r.priority, r.weight, r.port
        )

    def _identity(
        view_id: uuid.UUID | None,
        name: str,
        rtype: str,
        value: str,
        priority: int | None,
        weight: int | None,
        port: int | None,
    ) -> tuple[Any, ...]:
        # #6749 — as served, for a row stored before values were normalised.
        fields = canonical_record_fields(rtype, value, priority, weight, port)
        return (view_id, name.lower(), rtype.upper(), fields.value.strip(), *fields[1:])

    # #1230 — the zone's live records at the submitted names, so a record the
    # zone already holds is skipped rather than stored a second time.
    if any(r.record_type == "CNAME" and is_apex(r.name) for r in body.records):
        raise HTTPException(status_code=422, detail=APEX_CNAME_DETAIL)

    await _enforce_views_in_zone_group(db, zone, {r.view_id for r in body.records})

    names = sorted({r.name.lower() for r in body.records})
    existing_keys: set[tuple[Any, ...]] = set()
    # #1381 — what each submitted name already holds (view, type), for the
    # CNAME rule below: against the zone, and within the batch as it is kept.
    occupants: dict[str, list[tuple[uuid.UUID | None, str]]] = {}
    for start in range(0, len(names), 5000):
        rows = (
            await db.execute(
                select(
                    DNSRecord.view_id,
                    DNSRecord.name,
                    DNSRecord.record_type,
                    DNSRecord.value,
                    DNSRecord.priority,
                    DNSRecord.weight,
                    DNSRecord.port,
                ).where(
                    DNSRecord.zone_id == zone_id,
                    func.lower(DNSRecord.name).in_(names[start : start + 5000]),
                )
            )
        ).all()
        existing_keys.update(_identity(*row) for row in rows)
        for row in rows:
            occupants.setdefault(row.name.lower(), []).append(
                (row.view_id, row.record_type.upper())
            )

    seen: set[tuple[Any, ...]] = set()
    skipped: list[dict[str, str]] = []
    accepted: list[RecordCreate] = []
    for r in body.records:
        key = _identity(r.view_id, r.name, r.record_type, r.value, r.priority, r.weight, r.port)
        reason = (
            "identical record already exists"
            if key in existing_keys
            else "duplicate within batch" if key in seen else None
        )
        here = occupants.setdefault(r.name.lower(), [])
        if reason is None and any(
            views_overlap(v, r.view_id) and types_conflict(r.record_type, t) for v, t in here
        ):
            reason = CNAME_CONFLICT_REASON
        if reason is not None:
            skipped.append(
                {"name": r.name, "record_type": r.record_type, "value": r.value, "reason": reason}
            )
            continue
        seen.add(key)
        here.append((r.view_id, r.record_type.upper()))
        accepted.append(r)

    if not accepted:
        return BulkCreateRecordsResponse(created=0, skipped=skipped, target_serial=None)

    # #3582 — max-records-per-type, judged on what each name will hold once the
    # batch lands: ``occupants`` already carries the stored rows and the
    # accepted ones, so this costs no further query.
    checked_limits: set[tuple[str, str, uuid.UUID | None]] = set()
    for r in accepted:
        lkey = (r.name.lower(), r.record_type.upper(), r.view_id)
        if lkey in checked_limits:
            continue
        checked_limits.add(lkey)
        per_view: dict[uuid.UUID | None, int] = {}
        for v, t in occupants.get(lkey[0], []):
            if t == lkey[1]:
                per_view[v] = per_view.get(v, 0) + 1
        limit_err = limit_message(zone, r.record_type, r.name, r.view_id, per_view)
        if limit_err and await group_applies_zone_options(db, zone.group_id):
            raise HTTPException(status_code=422, detail=limit_err)

    records: list[DNSRecord] = []
    needs_absolute = any(
        dotless_target(r.record_type, r.value) is not None for r in accepted
    ) and await group_needs_absolute_targets(db, zone.group_id)
    for r in accepted:
        _validate_address_record_value(
            r.record_type,
            r.value,
            priority=r.priority,
            weight=r.weight,
            port=r.port,
            origin=zone.name,
        )
        if needs_absolute:
            target_err = dotless_target_error(r.record_type, r.value, zone.name)
            if target_err is not None:
                raise HTTPException(status_code=422, detail=f"{r.name}: {target_err}")
        fqdn = f"{r.name}.{zone.name}" if r.name != "@" else zone.name
        _enforce_bind_check_names(r.record_type, fqdn, r.value, zone.name, zone=zone)
        records.append(
            DNSRecord(
                zone_id=zone_id,
                fqdn=fqdn,
                created_by_user_id=current_user.id,
                **r.model_dump(),
            )
        )
    render_guard = (
        await RenderGuard.capture(db, group_id, [zone.name])
        if any(r.view_id is not None for r in records)
        else None
    )
    db.add_all(records)
    target_serial = bump_zone_serial(zone)
    await db.flush()
    if render_guard is not None:  # #2275 — see create_record
        await render_guard.check(db, f"add records scoped to a view in {zone.name!r}")

    ops = [
        {
            "op": "create",
            "record": {
                "name": rec.name,
                "type": rec.record_type,
                "value": rec.value,
                "ttl": rec.ttl,
                "priority": rec.priority,
                "weight": rec.weight,
                "port": rec.port,
            },
            "target_serial": target_serial,
        }
        for rec in records
    ]
    await enqueue_record_ops_bulk(db, zone, ops)
    zone_warning = await apex_ns_warning(db, zone, [(r.name, r.record_type) for r in records])

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="apply_template" if template_audit else "bulk_create",
            resource_type="dns_record",
            # One summary row keyed on the zone (the bulk op's target) — a
            # per-record audit row would reintroduce the audit-chain hash cost
            # this fast-path exists to avoid. resource_id is NOT NULL.
            resource_id=str(zone_id),
            resource_display=f"{len(records)} records in {zone.name}",
            new_value={
                "created": len(records),
                "zone": zone.name,
                "target_serial": target_serial,
                **(template_audit or {}),
            },
            result="success",
        )
    )
    await db.commit()
    return BulkCreateRecordsResponse(
        created=len(records),
        skipped=skipped,
        target_serial=target_serial,
        zone_warning=zone_warning,
    )


# ── Bulk zone import / export ───────────────────────────────────────────────
# Zone-file parsing and rendering live in app.services.dns_io so this router
# stays thin (CLAUDE.md non-negotiable #10: driver / service logic does not
# leak into the API layer).


VALID_CONFLICT_STRATEGIES = {"merge", "replace", "append"}


class ImportPreviewRequest(BaseModel):
    """Zone-file import preview payload.

    ``zone_name`` is used as the $ORIGIN if the zone file does not set one.
    Either ``zone_id`` (import into existing zone) or (``group_id`` + zone_name
    for a zone that does not exist yet) must be resolvable from the URL path.
    """

    zone_file: str
    zone_name: str | None = None
    view_id: uuid.UUID | None = None
    # The preview needs the strategy to know which existing records survive
    # (a ``replace`` deletes the ones the file lacks), for the CNAME rule (#2089).
    conflict_strategy: str = "merge"

    @field_validator("conflict_strategy")
    @classmethod
    def validate_strategy(cls, v: str) -> str:
        if v not in VALID_CONFLICT_STRATEGIES:
            raise ValueError(
                f"conflict_strategy must be one of {sorted(VALID_CONFLICT_STRATEGIES)}"
            )
        return v


class ImportCommitRequest(ImportPreviewRequest):
    pass


class RecordChangeResponse(BaseModel):
    op: str
    name: str
    record_type: str
    value: str
    ttl: int | None = None
    priority: int | None = None
    weight: int | None = None
    port: int | None = None
    existing_id: str | None = None


class ImportPreviewResponse(BaseModel):
    zone_id: uuid.UUID | None
    zone_name: str
    to_create: list[RecordChangeResponse]
    to_update: list[RecordChangeResponse]
    to_delete: list[RecordChangeResponse]
    unchanged: list[RecordChangeResponse]
    soa_detected: bool
    record_count: int
    # Records the file carries that are not offered, each with its reason (#2089).
    skipped: list[str] = Field(default_factory=list)


class ImportCommitResponse(BaseModel):
    zone_id: uuid.UUID
    batch_id: uuid.UUID
    created: int
    updated: int
    deleted: int
    unchanged: int
    conflict_strategy: str
    # #1683 — as on RecordResponse (#1538): set when the zone's agentless
    # provider did not take every change on the first attempt (rescheduled
    # with backoff, or failed for good). The import saved; the provider does
    # not hold all of it yet. Always None for an agent-served zone, whose
    # ops apply asynchronously by design.
    provider_warning: str | None = None
    skipped: list[str] = Field(default_factory=list)
    # #6242 — see ``RecordResponse.zone_warning``.
    zone_warning: str | None = None


def _resolve_zone_name(body: ImportPreviewRequest, existing_zone: DNSZone | None) -> str:
    if existing_zone is not None:
        return existing_zone.name
    if not body.zone_name:
        raise HTTPException(
            status_code=422,
            detail="zone_name is required when importing into a zone that does not exist yet",
        )
    return body.zone_name if body.zone_name.endswith(".") else body.zone_name + "."


async def _load_zone_records(zone_id: uuid.UUID, db: DB) -> list[DNSRecord]:
    result = await db.execute(select(DNSRecord).where(DNSRecord.zone_id == zone_id))
    return list(result.scalars().all())


async def _diff_zone_file(
    db: DB,
    zone: DNSZone,
    body: ImportPreviewRequest,
    parsed: list[ParsedRecord],
    existing: list[DNSRecord],
) -> ZoneDiff:
    """The zone-file import's diff, shared by preview and commit so the two
    cannot disagree (#2167): scoped to ``body.view_id`` (None = the shared
    records), with IPAM- and integration-owned rows protected."""
    views = (
        (await db.execute(select(DNSView).where(DNSView.group_id == zone.group_id))).scalars().all()
    )
    view_names = {v.id: v.name for v in views}
    await _enforce_views_in_zone_group(db, zone, [body.view_id])
    replace = body.conflict_strategy == "replace"
    diff = diff_records(
        parsed,
        existing,
        zone_default_ttl=zone.ttl,
        view_id=body.view_id,
        view_names=view_names,
        replace=replace,
        zone_name=zone.name,
    )
    # #2913 — a TTL past what a server can serve is refused like the
    # spreadsheet import refuses it, not stored as "no TTL" (which a merge then
    # wrote over an explicit one). The row still goes through the diff, so a
    # ``replace`` reads the record it names as present in the file and leaves
    # it alone rather than deleting it; only its create / update is withheld.
    unservable = _withhold_unservable_ttls(diff, parsed)
    # #2912 — a new row meets the record API's own rules (the ones the
    # spreadsheet import runs), or it is left out with the reason.
    await _apply_record_rules_to_import(db, zone, diff)
    apply_cname_rule(diff, existing, replace=replace)
    diff.skipped = unservable + diff.skipped
    return diff


def _withhold_unservable_ttls(diff: ZoneDiff, parsed: list[ParsedRecord]) -> list[str]:
    """Take every create / update / unchanged entry whose file row carries a
    TTL past ``DNS_TTL_MAX`` out of ``diff`` (#2913), and return one skipped
    line per such row."""
    bad = {(p.name, p.record_type, p.value): p.bad_ttl for p in parsed if p.bad_ttl is not None}
    if not bad:
        return []

    def keep(c: RecordChange) -> bool:
        return (c.name, c.record_type, c.value) not in bad

    diff.to_create = [c for c in diff.to_create if keep(c)]
    diff.to_update = [c for c in diff.to_update if keep(c)]
    diff.unchanged = [c for c in diff.unchanged if keep(c)]
    return [
        f"{name} {rtype} {value}: skipped - TTL {ttl} is above the maximum of {DNS_TTL_MAX}"
        for (name, rtype, value), ttl in bad.items()
    ]


# The longest ``skipped`` list a zone-file import returns (and audits). A file
# of nothing but refused rows is bounded only by the request body cap, and
# the list is echoed in the response AND stored in the audit row.
_IMPORT_SKIPPED_MAX = 500


def _cap_skipped(skipped: list[str]) -> list[str]:
    if len(skipped) <= _IMPORT_SKIPPED_MAX:
        return skipped
    more = len(skipped) - _IMPORT_SKIPPED_MAX
    return [*skipped[:_IMPORT_SKIPPED_MAX], f"... and {more} more row(s) left alone"]


async def _apply_record_rules_to_import(db: DB, zone: DNSZone, diff: ZoneDiff) -> None:
    """Move every ``to_create`` row the record API would refuse into
    ``diff.skipped`` (#2912).

    Uses ``_sheet_row_validator`` — the record API's own checks (owner rule,
    TTL bounds, value rules, BIND's check-names) as a per-row verdict — rather
    than a second copy. BIND refuses a zone holding one bad owner whole and
    keeps serving the last good copy, so storing such a row also held back
    every good row imported beside it. An update names a record that already
    exists, so its name, type and value are unchanged and are not re-judged
    (the record API's update re-judges only what changes); an update writes
    only the TTL and priority / weight / port, which the parser bounds
    (``bad_ttl``; the wire format caps the others at 16 bits). The exception
    is a signed zone's longest TTL (#6541): a create or an update over it is
    skipped too.
    """
    ttl_limited = await _ttl_limited(db, zone)
    if ttl_limited:
        _withhold_signed_zone_ttl_updates(zone, diff)
    if not diff.to_create:
        return
    needs_absolute = any(
        dotless_target(c.record_type, c.value) is not None for c in diff.to_create
    ) and await group_needs_absolute_targets(db, zone.group_id)
    check = _sheet_row_validator(zone, {}, needs_absolute, ttl_limited)
    keep: list[RecordChange] = []
    for i, c in enumerate(diff.to_create, start=1):
        verdict = check(
            sheet_io.SheetRow(
                row=i,
                name=c.name,
                type=c.record_type,
                value=c.value,
                ttl=c.ttl,
                priority=c.priority,
                weight=c.weight,
                port=c.port,
            ),
            c.view_id,
            None,
        )
        if isinstance(verdict, str):
            diff.skipped.append(f"{c.name} {c.record_type} {c.value}: skipped - {verdict}")
        else:
            keep.append(c)
    diff.to_create = keep


async def _ttl_limited(db: DB, zone: DNSZone) -> bool:
    """Whether ``zone`` is held to a signed zone's longest TTL (#6541)."""
    return bool(zone.dnssec_enabled) and await signed_zone_ttl.limit_applies(db, zone.group_id)


def _withhold_signed_zone_ttl_updates(zone: DNSZone, diff: ZoneDiff) -> None:
    """Take every update that would give a signed zone a TTL named refuses
    out of ``diff``, each with a skipped line (#6541)."""
    keep: list[RecordChange] = []
    for c in diff.to_update:
        if c.ttl is not None and c.ttl > signed_zone_ttl.SIGNED_ZONE_TTL_MAX:
            why = signed_zone_ttl.record_refusal_text(zone.name, c.name, c.record_type, c.ttl)
            diff.skipped.append(f"{c.name} {c.record_type} {c.value}: skipped - {why}")
        else:
            keep.append(c)
    diff.to_update = keep


def _skipped_notes(parsed: ParsedZone, zone_name: str) -> list[str]:
    """One line per record type the file carries that SpatiumDDI does not
    store (#2914), and one for the records outside the zone (#7404), so the
    preview and the result name what is not imported."""
    outside = parsed.outside_note(zone_name)
    return ([outside] if outside else []) + [
        f"{rtype}: {n} record(s) skipped - SpatiumDDI does not store {rtype} records"
        for rtype, n in sorted(parsed.skipped_types.items())
    ]


def _change_to_response(c: RecordChange) -> RecordChangeResponse:
    return RecordChangeResponse(
        op=c.op,
        name=c.name,
        record_type=c.record_type,
        value=c.value,
        ttl=c.ttl,
        priority=c.priority,
        weight=c.weight,
        port=c.port,
        existing_id=c.existing_id,
    )


async def _queue_import_ops(
    db: DB,
    zone: DNSZone,
    *,
    deletes: list[dict[str, Any]],
    updates: list[DNSRecord],
    creates: list[DNSRecord],
) -> tuple[int | None, list[Any], str | None]:
    """Queue an import's record changes, shared by the zone-file and the
    spreadsheet import (#1683, #2139). Rows are already written (``deletes``
    are the payloads of rows already removed, taken before they went).

    One serial bump and one batch for the whole import, as
    bulk_create_records does. Deletes go first, in the order the agent
    drains them: a CNAME that replaces an A at one name can only land once
    the A is gone. Each op carries the RRset as the whole import leaves it
    (#773), read after the flush. Returns ``(target_serial, op rows,
    provider warning)``.
    """
    if not (creates or updates or deletes):
        return None, [], None
    target_serial = bump_zone_serial(zone)
    await db.flush()
    ops = [
        *({"op": "delete", "record": p} for p in deletes),
        *({"op": "update", "record": record_op_payload(r)} for r in updates),
        *({"op": "create", "record": record_op_payload(r)} for r in creates),
    ]
    op_rows = await enqueue_record_ops_batch(
        db, zone, [{**o, "target_serial": target_serial} for o in ops]
    )
    # #1538 — a change the agentless provider did not take is surfaced,
    # not audited as a clean success.
    return target_serial, op_rows, _agentless_batch_warning(op_rows)


@router.post(
    "/groups/{group_id}/zones/{zone_id}/import/preview",
    response_model=ImportPreviewResponse,
    dependencies=[Depends(_dns_records_read), _RECORD_WRITE_FOR_PREVIEW],
)
@read_only_post
async def import_zone_preview(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: ImportPreviewRequest,
    db: DB,
    current_user: CurrentUser,
) -> ImportPreviewResponse:
    """Parse a zone file and return the diff against an existing zone.

    Non-mutating: this endpoint never writes to the database.
    """
    zone = await _require_zone(group_id, zone_id, db, current_user)
    # #3838 — preview and commit agree: the commit refuses this zone.
    _reject_if_unauthored_zone(zone, "import")
    zone_name = _resolve_zone_name(body, zone)

    try:
        parsed = await asyncio.to_thread(parse_zone_file, body.zone_file, zone_name)
    except ZoneParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    existing = await _load_zone_records(zone_id, db)
    diff = await _diff_zone_file(db, zone, body, parsed.records, existing)
    diff.skipped = _cap_skipped(_skipped_notes(parsed, zone.name) + diff.skipped)

    return ImportPreviewResponse(
        zone_id=zone.id,
        zone_name=zone.name,
        to_create=[_change_to_response(c) for c in diff.to_create],
        to_update=[_change_to_response(c) for c in diff.to_update],
        to_delete=[_change_to_response(c) for c in diff.to_delete],
        unchanged=[_change_to_response(c) for c in diff.unchanged],
        soa_detected=parsed.soa is not None,
        record_count=len(parsed.records),
        skipped=diff.skipped,
    )


@router.post(
    "/groups/{group_id}/zones/{zone_id}/import/commit",
    response_model=ImportCommitResponse,
    dependencies=[
        Depends(require_permission("write", "dns_record")),
        Depends(_dns_records_read),
    ],
)
async def import_zone_commit(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: ImportCommitRequest,
    db: DB,
    current_user: CurrentUser,
) -> ImportCommitResponse:
    """Apply a parsed zone file to the existing zone in a single transaction.

    ``conflict_strategy`` controls how conflicts are resolved:

    * ``merge``   — create new, update changed, keep records that are absent
                    from the zone file (additive)
    * ``replace`` — create new, update changed, delete records absent from the
                    zone file (the operator-owned records in the import's
                    scope come to match the file)
    * ``append``  — only create new records; existing records are left alone

    The import works on ONE view scope (#2167): ``view_id``, or the shared
    records when it is null. Records in other scopes are never changed or
    deleted, nor are records IPAM, an integration, an ACME challenge or a
    dynamic-update client owns (``managed_by``); both are reported in
    ``skipped``.

    Auditing: one summary ``AuditLog`` entry is written under
    ``resource_type='dns_zone_import'`` tagged with a ``batch_id``.
    Per-record changes are encoded in the ``new_value`` JSONB payload so
    per-record history is recoverable without generating N audit rows.
    """
    # #3535: the zone row first, as every record writer takes it, so an import
    # caught behind a zone delete answers 404. Its serial bump used to fail on
    # the deleted row (a 500). With a view, its record edits went out before
    # the bump and could deadlock with a delete that took the zone row first.
    zone = await _require_zone(group_id, zone_id, db, current_user, lock="write")
    _reject_if_unauthored_zone(zone, "import")  # #3838, before any parsing
    zone_name = _resolve_zone_name(body, zone)

    try:
        parsed = await asyncio.to_thread(parse_zone_file, body.zone_file, zone_name)
    except ZoneParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    existing = await _load_zone_records(zone_id, db)
    diff = await _diff_zone_file(db, zone, body, parsed.records, existing)
    diff.skipped = _cap_skipped(_skipped_notes(parsed, zone.name) + diff.skipped)

    # #1861 — the route takes ``write`` on ``dns_record``; a ``replace`` that
    # would remove records also takes ``delete``, as the record DELETE does.
    if diff.to_delete and body.conflict_strategy == "replace":
        if not user_has_permission(current_user, "delete", "dns_record"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Permission denied: need 'delete' on 'dns_record'",
            )

    # #1683 — now that the import's changes reach the servers, it is refused
    # where the record API refuses them: a reconciler-owned zone (the next sync
    # would overwrite the change, after it was pushed to the wire), and a
    # record type the group's drivers cannot serve (the provider would reject
    # the op and keep retrying it, rather than the operator getting a 422).
    _reject_if_synthesised_zone(zone, "import")
    await _require_superadmin_for_lua(
        db,
        current_user,
        [c.record_type for c in diff.to_create] + [c.record_type for c in diff.to_update],
        what="import a LUA record",
    )
    for rtype in sorted({c.record_type for c in diff.to_create}):
        await _check_driver_gated_record_type(rtype, group_id, db)
    await _check_driver_refusals(
        [(c.record_type, c.value, c.ttl) for c in diff.to_create]
        + [(c.record_type, None, c.ttl) for c in diff.to_update],
        group_id,
        db,
    )

    # #2275 — a view-scoped import creates or deletes records in that view,
    # which moves where the zone renders.
    render_guard = (
        await RenderGuard.capture(db, group_id, [zone.name]) if body.view_id is not None else None
    )
    batch_id = uuid.uuid4()
    created = 0
    updated = 0
    deleted = 0
    unchanged_count = len(diff.unchanged)

    existing_by_id: dict[str, DNSRecord] = {str(r.id): r for r in existing}

    # #1683 — the rows alone never reach a server. Records are not part of
    # an agent bundle's structural etag (in a group without views), so a
    # committed record only reaches the daemon as a record op (#707), and
    # an agentless provider only through its driver. Every change below is
    # queued once the rows are written, as the record API does it.
    create_rows: list[DNSRecord] = []
    update_rows: list[DNSRecord] = []
    delete_payloads: list[dict[str, Any]] = []

    # Creates run under merge, replace, and append.
    for change in diff.to_create:
        fqdn = f"{change.name}.{zone.name}" if change.name != "@" else zone.name
        row = DNSRecord(
            zone_id=zone.id,
            name=change.name,
            fqdn=fqdn,
            record_type=change.record_type,
            value=dns_form_target(change.record_type, change.value),
            ttl=change.ttl,
            priority=change.priority,
            weight=change.weight,
            port=change.port,
            view_id=change.view_id,
            created_by_user_id=current_user.id,
        )
        db.add(row)
        create_rows.append(row)
        created += 1

    # Updates only under merge + replace.
    if body.conflict_strategy in {"merge", "replace"}:
        for change in diff.to_update:
            row = existing_by_id.get(change.existing_id or "")
            if row is None:
                continue
            row.value = canonical_record_fields(row.record_type, row.value).value
            row.ttl = change.ttl
            row.priority = change.priority
            row.weight = change.weight
            row.port = change.port
            update_rows.append(row)
            updated += 1

    # Deletes only under replace.
    if body.conflict_strategy == "replace":
        for change in diff.to_delete:
            row = existing_by_id.get(change.existing_id or "")
            if row is None:
                continue
            # The payload before the row goes: it names the row (#1230).
            delete_payloads.append(record_op_payload(row))
            await db.delete(row)
            deleted += 1

    await db.flush()
    if limit_err := await written_records_limit_refusal(db, zone, create_rows):
        raise HTTPException(status_code=422, detail=limit_err)
    if render_guard is not None:
        await render_guard.check(db, f"import this zone file into {zone.name!r}")
    target_serial, op_rows, provider_warning = await _queue_import_ops(
        db, zone, deletes=delete_payloads, updates=update_rows, creates=create_rows
    )
    await db.flush()
    zone_warning = await apex_ns_warning(db, zone)

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="import",
            resource_type="dns_zone_import",
            resource_id=str(zone.id),
            resource_display=zone.name,
            new_value={
                "batch_id": str(batch_id),
                "conflict_strategy": body.conflict_strategy,
                "created": created,
                "updated": updated,
                "deleted": deleted,
                "unchanged": unchanged_count,
                "skipped": diff.skipped,
                "target_serial": target_serial,
                "changes": {
                    "create": [
                        {"name": c.name, "type": c.record_type, "value": c.value}
                        for c in diff.to_create
                    ],
                    "update": (
                        [
                            {"name": c.name, "type": c.record_type, "value": c.value}
                            for c in diff.to_update
                        ]
                        if body.conflict_strategy in {"merge", "replace"}
                        else []
                    ),
                    "delete": (
                        [
                            {"name": c.name, "type": c.record_type, "value": c.value}
                            for c in diff.to_delete
                        ]
                        if body.conflict_strategy == "replace"
                        else []
                    ),
                },
            },
            result="error" if provider_warning else "success",
        )
    )

    collect_wake(dns_group_channel(zone.group_id))
    await db.commit()
    # #1539 — agentless ops are dispatched by the commit; read the outcome now.
    provider_warning = provider_warning or _agentless_batch_warning(op_rows)

    logger.info(
        "dns_zone_import",
        batch_id=str(batch_id),
        zone_id=str(zone.id),
        zone_name=zone.name,
        conflict_strategy=body.conflict_strategy,
        created=created,
        updated=updated,
        deleted=deleted,
        unchanged=unchanged_count,
        target_serial=target_serial,
    )

    return ImportCommitResponse(
        zone_id=zone.id,
        batch_id=batch_id,
        created=created,
        updated=updated,
        deleted=deleted,
        unchanged=unchanged_count,
        conflict_strategy=body.conflict_strategy,
        provider_warning=provider_warning,
        skipped=diff.skipped,
        zone_warning=zone_warning,
    )


class SyncWithServerRequest(BaseModel):
    """Body for the zone's ``sync-with-server`` action. ``apply=False`` runs
    preview-only (neither the DB nor the authoritative server is touched)."""

    apply: bool = True


class SyncWithServerResponse(BaseModel):
    # Pull (server → DB)
    server_records: int
    existing_in_db: int
    imported: int
    skipped_unsupported: int
    imported_records: list[dict]
    # #6168 — rows stored damaged that were repaired or removed.
    repaired_records: list[dict] = []
    # Push (DB → server)
    push_candidates: int
    # #3671 — the zone's records the server already holds, so none was pushed.
    push_skipped_matching: int = 0
    pushed: int
    pushed_records: list[dict]
    push_errors: list[str]
    # #7309 — things to look at; not failures.
    notes: list[str] = []
    # #2667 — agent-managed server: pushed rows were queued for the agent.
    queued_for_agent: bool = False


@router.post(
    "/groups/{group_id}/zones/{zone_id}/sync-with-server",
    response_model=SyncWithServerResponse,
    dependencies=[Depends(_dns_records_read)],
)
async def sync_zone_with_server_endpoint(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    body: SyncWithServerRequest,
    db: DB,
    current_user: CurrentUser,
) -> SyncWithServerResponse:
    """Bi-directional additive sync between SpatiumDDI's DB and the zone's
    primary authoritative server.

    Phase 1 (pull): AXFR the server, create DB rows for anything present
    on the wire but missing from our DB.
    Phase 2 (push): for every DB row that isn't on the wire, send an RFC
    2136 add so it lands on the server.

    Never deletes on either side. Destructive reconciliation is a future
    iteration.
    """
    from app.services.dns.pull_from_server import sync_zone_with_server

    zone = await _require_zone(group_id, zone_id, db, current_user)
    # #7266 — a zone still owed to its provider is taken over by this sync: the
    # group's decision, as with Sync with Servers.
    takes_over = False
    primary: DNSServer | None = None
    if body.apply and zone.agentless_create_due_at is not None:
        primary = await resolve_primary_server(db, zone)
        # About the server that is read: another one of the group may still wait.
        takes_over = primary is not None and await agentless_held.waits_for_create(
            db, zone, primary
        )
        if takes_over and not user_has_permission(current_user, "write", "dns_group", group_id):
            raise HTTPException(
                status_code=403,
                detail=(
                    "This zone is not in use at its provider yet, and the sync would take over "
                    "the zone that is live there. That needs 'write' on 'dns_group': ask somebody "
                    "who manages the server group."
                ),
            )
    try:
        result = await sync_zone_with_server(db, zone, apply=body.apply)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.warning(
            "dns.sync_with_server_failed",
            zone=zone.name,
            error=str(exc),
        )
        raise HTTPException(
            status_code=502,
            detail=(
                f"Sync with authoritative server failed: {exc}. "
                "Check that the server allows zone transfers and dynamic "
                "updates from this host."
            ),
        ) from exc

    if takes_over and primary is not None:
        # #7266 — its records were read, so the zone is there, and the operator
        # has asked for it: taken over, as by the group's Sync with Servers.
        await note_zones_seen_at_provider(db, primary, [(zone, None, False)])
        await db.commit()

    if body.apply and (
        result.pull.imported
        or result.pull.repaired
        or result.pull.repaired_records
        or result.push.pushed
        or result.push.push_errors
    ):
        db.add(
            AuditLog(
                user_id=current_user.id,
                user_display_name=current_user.display_name,
                auth_source=current_user.auth_source,
                action="sync_with_server",
                resource_type="dns_zone",
                resource_id=str(zone.id),
                resource_display=zone.name,
                result="error" if result.push.push_errors else "success",
                new_value={
                    "imported": result.pull.imported,
                    "repaired": len(result.pull.repaired_records),
                    "pushed": result.push.pushed,
                    "push_errors": len(result.push.push_errors),
                    "server_records": result.pull.server_records,
                },
            )
        )
        collect_wake(dns_group_channel(group_id))
        await db.commit()
    return SyncWithServerResponse(
        server_records=result.pull.server_records,
        existing_in_db=result.pull.existing_in_db,
        imported=result.pull.imported,
        skipped_unsupported=result.pull.skipped_unsupported,
        imported_records=result.pull.imported_records,
        repaired_records=result.pull.repaired_records,
        push_candidates=result.push.candidates,
        push_skipped_matching=result.push.already_matched,
        pushed=result.push.pushed,
        pushed_records=result.push.pushed_records,
        push_errors=result.push.push_errors,
        notes=result.notes,
        queued_for_agent=result.push.queued_for_agent,
    )


# ── Spreadsheet import / export (#2139) ─────────────────────────────────────
# The format and the import plan live in app.services.dns_io.spreadsheet; the
# per-row checks are the record API's own (below), and the commit queues its
# changes through ``_queue_import_ops``, the zone-file import's path.

_SHEET_MAX_UPLOAD_BYTES = 10 * 1024 * 1024
_SHEET_MODES = ("merge", "replace")
_SPREADSHEET_CONTENT: dict[int | str, dict[str, Any]] = {
    200: {
        "description": "Zone file, CSV or XLSX, by ``format``",
        "content": {"text/csv": {}, sheet_io.XLSX_MEDIA_TYPE: {}},
    }
}


def _sheet_filename(zone: DNSZone, ext: str, *, template: bool = False) -> str:
    ts = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    stem = zone.name.rstrip(".") or "root"
    kind = "dns-zone-template" if template else "dns-zone"
    return f"{kind}-{stem}-{ts}.{ext}"


def _sheet_response(rows: list[dict[str, Any]], fmt: str, filename: str) -> Response:
    disposition = {"Content-Disposition": content_disposition(filename)}
    if fmt == "xlsx":
        return Response(
            content=sheet_io.to_xlsx(rows),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers=disposition,
        )
    return Response(content=sheet_io.to_csv(rows), media_type="text/csv", headers=disposition)


async def _group_views(db: DB, group_id: uuid.UUID) -> list[DNSView]:
    res = await db.execute(select(DNSView).where(DNSView.group_id == group_id))
    return list(res.scalars().all())


@router.get(
    "/groups/{group_id}/zones/{zone_id}/export",
    # ``response_class`` REPLACES the documented application/json (#921);
    # a ``responses={200: {"content": ...}}`` entry merges with it instead,
    # which is what adds the two spreadsheet types to text/dns here.
    response_class=DnsZoneResponse,
    responses=_SPREADSHEET_CONTENT,
)
async def export_zone(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
    format: Literal["zone", "csv", "xlsx"] = Query(default="zone"),
) -> Response:
    """Return the zone as an RFC 1035 zone file (``format=zone``, the default),
    or its records as a CSV / XLSX sheet for bulk editing (#2139)."""
    zone = await _require_zone(group_id, zone_id, db, current_user)
    if format in ("csv", "xlsx"):
        rows = await sheet_io.zone_record_rows(db, zone)
        return _sheet_response(rows, format, _sheet_filename(zone, format))
    records = await _load_zone_records(zone_id, db)
    text = await write_zone_file_served(db, zone, records)
    ts = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    filename = f"{zone.name.rstrip('.')}-{ts}.zone"
    return Response(
        content=text,
        media_type="text/dns",
        headers={"Content-Disposition": content_disposition(filename)},
    )


@router.get(
    "/groups/{group_id}/zones/{zone_id}/import/template",
    response_class=CsvResponse,
    responses={200: {"content": {sheet_io.XLSX_MEDIA_TYPE: {}}}},
)
async def zone_import_template(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
    format: Literal["csv", "xlsx"] = Query(default="csv"),
) -> Response:
    """A blank records sheet: the header row and one example per common type.
    The examples carry ``id=EXAMPLE``, which import ignores (#2139)."""
    zone = await _require_zone(group_id, zone_id, db, current_user)
    filename = _sheet_filename(zone, format, template=True)
    return _sheet_response(sheet_io.template_rows(), format, filename)


class SheetRecordChange(BaseModel):
    row: int | None = None
    op: str
    name: str
    record_type: str
    value: str
    ttl: int | None = None
    priority: int | None = None
    weight: int | None = None
    port: int | None = None
    view: str | None = None
    comment: str | None = None
    existing_id: str | None = None
    changed_fields: list[str] = Field(default_factory=list)
    # Set on an unchanged row for a record an integration owns (IPAM, a pool):
    # the import leaves it alone whatever the row says.
    read_only: bool = False


class SheetRowIssue(BaseModel):
    row: int | None = None
    reason: str
    name: str | None = None
    record_type: str | None = None
    value: str | None = None


class SheetImportPreviewResponse(BaseModel):
    zone_id: uuid.UUID
    zone_name: str
    format: str
    mode: str
    row_count: int
    examples_ignored: int
    to_create: list[SheetRecordChange]
    to_update: list[SheetRecordChange]
    to_delete: list[SheetRecordChange]
    unchanged: list[SheetRecordChange]
    # A row with an error blocks the whole commit (never a partial import).
    errors: list[SheetRowIssue]
    # Rows / records left alone on purpose, each with its reason.
    skipped: list[SheetRowIssue]
    # #7275 — what the file's columns mean for the zone, in words: a heading
    # that was not read, what the records keep, new records without a view.
    notes: list[str] = Field(default_factory=list)


class SheetImportCommitResponse(BaseModel):
    zone_id: uuid.UUID
    batch_id: uuid.UUID
    format: str
    mode: str
    created: int
    updated: int
    deleted: int
    unchanged: int
    skipped: list[SheetRowIssue] = Field(default_factory=list)
    # As in the preview (#7275).
    notes: list[str] = Field(default_factory=list)
    target_serial: int | None = None
    provider_warning: str | None = None
    # #6242 — see ``RecordResponse.zone_warning``.
    zone_warning: str | None = None


def _validation_message(exc: ValidationError) -> str:
    parts = []
    for err in exc.errors():
        loc = ".".join(str(p) for p in err.get("loc", ()) if p != "__root__")
        msg = str(err.get("msg", "invalid")).removeprefix("Value error, ")
        parts.append(f"{loc}: {msg}" if loc else msg)
    return "; ".join(parts)


def _same_int(cell: Any, current: int | None) -> bool:
    """Whether a sheet cell holds *current* (blank is None; ``"300"`` is 300)."""
    if cell is None or current is None:
        return cell is None and current is None
    try:
        return int(str(cell).strip()) == current
    except ValueError:
        return False


def _sheet_row_validator(
    zone: DNSZone, gated: dict[str, str], needs_absolute: bool, ttl_limited: bool
) -> sheet_io.RowValidator:
    """The record API's checks for one spreadsheet row, as a per-row verdict.

    The same functions ``create_record`` / ``update_record`` call: the
    ``RecordCreate`` schema (type, the RFC 2181 owner rule, the #2073 TTL
    bounds), the per-type structured fields (#424), the value checks (#467 /
    #597), absolute targets on PowerDNS (#2060), and BIND's check-names plus
    the #2072 lengths (#1378). A refusal becomes the row's error message
    instead of a 422. For a row that edits an existing record only what it
    changes is re-judged, as on the record API, so a row that predates a rule
    can still be re-saved with a new TTL.
    """

    def check(
        row: sheet_io.SheetRow, view_id: uuid.UUID | None, target: DNSRecord | None
    ) -> sheet_io.Candidate | str:
        rtype = row.type or (target.record_type if target is not None else None)
        if not row.name and target is None:
            return "name is required"
        if not rtype:
            return "type is required"
        if row.value is None:
            return "value is required"
        name = row.name if row.name is not None else target.name  # type: ignore[union-attr]
        # #3942 — the record API's pin rule; a row that leaves an existing
        # record's view as it is is not re-judged.
        if target is None or target.view_id != view_id:
            pin_error = _zone_pin_view_error(zone, [view_id])
            if pin_error is not None:
                return pin_error
        # A trailing dot makes a name absolute, as in a zone file: it must sit
        # in this zone, and is stored relative. Without it the name is relative
        # to the zone, as on the record API. (The record API strips a trailing
        # dot and keeps the rest, so ``www.example.com.`` typed into a sheet
        # would otherwise become ``www.example.com.example.com.``.)
        stripped = name.strip()
        if stripped.endswith(".") and stripped not in (".", "@."):
            absolute = stripped.lower()
            zone_abs = zone.name.lower() if zone.name.endswith(".") else zone.name.lower() + "."
            if absolute == zone_abs:
                name = "@"
            elif absolute.endswith("." + zone_abs):
                name = stripped[: -(len(zone_abs) + 1)]
            else:
                return (
                    f"name {stripped!r} is not in the zone {zone_abs!r}; give the name "
                    "relative to the zone, or end it with the zone's name"
                )
        # As the record API's update: what the row does not change is not
        # re-judged, so a record whose TTL predates the #2073 bounds can still
        # be re-imported with its TTL as it is.
        ttl = row.ttl
        keep_ttl = target is not None and _same_int(row.ttl, target.ttl)
        try:
            body = RecordCreate(
                name=name,
                record_type=rtype,
                value=row.value,
                ttl=None if keep_ttl else ttl,
                priority=row.priority,
                weight=row.weight,
                port=row.port,
                view_id=view_id,
            )
        except ValidationError as exc:
            return _validation_message(exc)
        if body.record_type in gated:
            return gated[body.record_type]
        # #6541 — ``ttl_limited``: the zone is signed and on BIND9.
        if ttl_limited and (body.ttl or 0) > signed_zone_ttl.SIGNED_ZONE_TTL_MAX:
            return signed_zone_ttl.record_refusal_text(
                zone.name, body.name, body.record_type, body.ttl or 0
            )
        name_changed = target is None or body.name.lower() != (target.name or "").lower()
        value_changed = (
            target is None
            or body.value.strip()
            != canonical_record_fields(rtype, target.value or "").value.strip()
        )
        try:
            prio, weight, port = _normalize_record_struct_fields(
                body.record_type, body.priority, body.weight, body.port
            )
            if value_changed:
                _validate_address_record_value(
                    body.record_type,
                    body.value,
                    priority=prio,
                    weight=weight,
                    port=port,
                    origin=zone.name,
                )
                if needs_absolute:
                    err = dotless_target_error(body.record_type, body.value, zone.name)
                    if err is not None:
                        return err
            fqdn = f"{body.name}.{zone.name}" if body.name != "@" else zone.name
            if name_changed or value_changed:
                _enforce_bind_check_names(
                    body.record_type,
                    fqdn,
                    body.value,
                    zone.name,
                    check_owner=name_changed,
                    check_target=value_changed,
                    zone=zone,
                )
        except HTTPException as exc:
            return str(exc.detail)
        return sheet_io.Candidate(
            row=row.row,
            name=body.name,
            record_type=body.record_type,
            value=body.value,
            ttl=target.ttl if keep_ttl and target is not None else body.ttl,
            priority=prio,
            weight=weight,
            port=port,
            view_id=view_id,
            view=row.view,
            comment=row.comment,
        )

    return check


async def _plan_sheet_import(
    db: DB, zone: DNSZone, file: UploadFile, mode: str
) -> tuple[str, sheet_io.ImportPlan, dict[uuid.UUID, str]]:
    if mode not in _SHEET_MODES:
        raise HTTPException(status_code=422, detail=f"mode must be one of {list(_SHEET_MODES)}")
    data = await file.read(_SHEET_MAX_UPLOAD_BYTES + 1)
    if len(data) > _SHEET_MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Upload exceeds {_SHEET_MAX_UPLOAD_BYTES // (1024 * 1024)} MB",
        )
    try:
        fmt, rows = sheet_io.parse_spreadsheet(data, file.filename or "", file.content_type)
    except sheet_io.SpreadsheetError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    existing = await _load_zone_records(zone.id, db)
    views = await _group_views(db, zone.group_id)
    # The async checks run once per distinct type, as bulk_create_records does.
    gated: dict[str, str] = {}
    for rtype in sorted({(r.type or "").strip().upper() for r in rows if r.type}):
        try:
            await _check_driver_gated_record_type(rtype, zone.group_id, db)
        except HTTPException as exc:
            gated[rtype] = str(exc.detail)
    needs_absolute = any(
        r.type and r.value and dotless_target(r.type.strip().upper(), r.value) is not None
        for r in rows
    ) and await group_needs_absolute_targets(db, zone.group_id)

    plan = sheet_io.plan_import(
        rows,
        existing,
        views_by_name={v.name: v.id for v in views},
        mode=mode,
        validate=_sheet_row_validator(zone, gated, needs_absolute, await _ttl_limited(db, zone)),
        view_descs=await group_view_descriptors(db, zone.group_id),
        zone_view_id=zone.view_id,
    )
    return fmt, plan, {v.id: v.name for v in views}


def _sheet_change(
    op: str, rec: DNSRecord | sheet_io.Candidate, views: dict[uuid.UUID, str], **extra: Any
) -> SheetRecordChange:
    fields: dict[str, Any] = {
        "op": op,
        "name": rec.name,
        "record_type": rec.record_type,
        "value": rec.value,
        "ttl": rec.ttl,
        "priority": rec.priority,
        "weight": rec.weight,
        "port": rec.port,
        "view": views.get(rec.view_id) if rec.view_id else None,
    }
    if isinstance(rec, DNSRecord):
        fields["comment"] = sheet_io.record_comment(rec)
        fields["existing_id"] = str(rec.id)
    else:
        fields["comment"] = rec.comment
    fields.update(extra)
    return SheetRecordChange(**fields)


def _sheet_issue(i: sheet_io.RowIssue) -> SheetRowIssue:
    return SheetRowIssue(
        row=i.row, reason=i.reason, name=i.name, record_type=i.record_type, value=i.value
    )


@router.post(
    "/groups/{group_id}/zones/{zone_id}/import/spreadsheet/preview",
    response_model=SheetImportPreviewResponse,
    dependencies=[Depends(_dns_records_read), _RECORD_WRITE_FOR_PREVIEW],
)
@read_only_post
async def import_zone_spreadsheet_preview(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
    file: UploadFile = File(...),
    mode: str = Form(default="merge"),
) -> SheetImportPreviewResponse:
    """Diff a CSV / XLSX records sheet against the zone (#2139). Writes nothing.

    Each row is checked as the record API checks it; a bad row is an entry in
    ``errors`` with its row number, never a 500. See ``docs/features/DNS.md``
    for the columns and the match rule.
    """
    zone = await _require_zone(group_id, zone_id, db, current_user)
    _reject_if_unauthored_zone(zone, "import")  # #3838, as the commit
    fmt, plan, views = await _plan_sheet_import(db, zone, file, mode)
    return SheetImportPreviewResponse(
        zone_id=zone.id,
        zone_name=zone.name,
        format=fmt,
        mode=mode,
        row_count=plan.row_count,
        examples_ignored=plan.examples_ignored,
        to_create=[_sheet_change("create", c, views, row=c.row) for c in plan.creates],
        to_update=[
            _sheet_change(
                "update",
                u.candidate,
                views,
                row=u.candidate.row,
                existing_id=str(u.record.id),
                changed_fields=["view" if f == "view_id" else f for f in u.changed],
            )
            for u in plan.updates
        ],
        to_delete=[_sheet_change("delete", r, views) for r in plan.deletes],
        unchanged=[
            _sheet_change(
                "unchanged",
                r,
                views,
                row=rownum,
                read_only=sheet_io.managed_by(r) is not None,
            )
            for rownum, r in plan.unchanged
        ],
        errors=[_sheet_issue(i) for i in plan.errors],
        skipped=[_sheet_issue(i) for i in plan.skipped],
        notes=plan.notes,
    )


@router.post(
    "/groups/{group_id}/zones/{zone_id}/import/spreadsheet/commit",
    response_model=SheetImportCommitResponse,
    dependencies=[
        Depends(require_permission("write", "dns_record")),
        Depends(_dns_records_read),
    ],
)
async def import_zone_spreadsheet_commit(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    db: DB,
    current_user: CurrentUser,
    file: UploadFile = File(...),
    mode: str = Form(default="merge"),
    confirm_zone: str | None = Form(default=None),
) -> SheetImportCommitResponse:
    """Apply a CSV / XLSX records sheet to the zone in one transaction (#2139).

    Re-plans from the file (the preview is advisory) and refuses the whole
    file while any row has an error. ``mode=replace`` deletes the records no
    row matched and needs ``confirm_zone`` typed as the zone's name. Changes
    are queued as record ops in one batch on one serial bump, like the
    zone-file import, and audited as one ``dns_zone_import`` row.
    """
    # #3535: the zone row first, as every record writer takes it, so an import
    # caught behind a zone delete answers 404. Its record edits go out before
    # its serial bump, and a delete that took the zone row between them
    # deadlocked with it.
    zone = await _require_zone(group_id, zone_id, db, current_user, lock="write")
    if mode == "replace" and (confirm_zone or "").strip().rstrip(".").lower() != (
        zone.name.rstrip(".").lower()
    ):
        raise HTTPException(
            status_code=422,
            detail=(
                "A replace deletes every record the file does not list: type the "
                f"zone's name ({zone.name.rstrip('.')}) in confirm_zone to go ahead."
            ),
        )
    _reject_if_synthesised_zone(zone, "import")
    _reject_if_unauthored_zone(zone, "import")
    fmt, plan, views = await _plan_sheet_import(db, zone, file, mode)
    if plan.errors:
        raise HTTPException(
            status_code=422,
            detail={
                "message": (
                    f"{len(plan.errors)} row(s) have errors; nothing was imported. "
                    "Fix them and preview again."
                ),
                "errors": [_sheet_issue(i).model_dump() for i in plan.errors],
            },
        )
    if plan.deletes and not user_has_permission(current_user, "delete", "dns_record"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permission denied: need 'delete' on 'dns_record'",
        )
    await _require_superadmin_for_lua(
        db,
        current_user,
        [c.record_type for c in plan.creates]
        + [
            rt
            for u in plan.updates
            if set(u.changed) - {"ttl", "comment"}
            for rt in (u.candidate.record_type, u.record.record_type)
        ],
        what="import a LUA record",
    )

    await _check_driver_refusals(
        [(c.record_type, c.value, c.ttl) for c in plan.creates]
        + [
            (
                u.candidate.record_type,
                u.candidate.value if "value" in u.changed else None,
                u.candidate.ttl if "ttl" in u.changed else None,
            )
            for u in plan.updates
        ],
        group_id,
        db,
    )

    # #2275 — rows carry a view, and a record's view places its zone there.
    render_guard = await RenderGuard.capture(db, group_id, [zone.name])
    batch_id = uuid.uuid4()
    delete_payloads: list[dict[str, Any]] = []
    update_rows: list[DNSRecord] = []
    create_rows: list[DNSRecord] = []
    audit_changes: dict[str, list[dict[str, Any]]] = {"create": [], "update": [], "delete": []}

    for rec in plan.deletes:
        # The payload before the row goes: it names the row (#1230).
        delete_payloads.append(record_op_payload(rec))
        audit_changes["delete"].append(
            {"name": rec.name, "type": rec.record_type, "value": rec.value}
        )
        await db.delete(rec)

    for u in plan.updates:
        rec, c = u.record, u.candidate
        before = record_op_payload(rec)
        rec.name = c.name
        rec.fqdn = f"{c.name}.{zone.name}" if c.name != "@" else zone.name
        rec.value = c.value
        rec.ttl = c.ttl
        rec.priority, rec.weight, rec.port = c.priority, c.weight, c.port
        rec.view_id = c.view_id
        if "comment" in u.changed:
            tags = dict(rec.tags or {})
            if c.comment:
                tags[sheet_io.COMMENT_TAG] = c.comment
            else:
                tags.pop(sheet_io.COMMENT_TAG, None)
            rec.tags = tags
        audit_changes["update"].append(
            {
                "id": str(rec.id),
                "name": c.name,
                "type": c.record_type,
                "value": c.value,
                "fields": u.changed,
            }
        )
        if not u.wire_changed:
            continue  # a comment is ours alone; no server serves it
        if u.renamed:
            # #1773 — a rename is delete-at-old-name + create-at-new-name.
            delete_payloads.append(before)
            create_rows.append(rec)
        else:
            update_rows.append(rec)

    for c in plan.creates:
        rec = DNSRecord(
            zone_id=zone.id,
            view_id=c.view_id,
            name=c.name,
            fqdn=f"{c.name}.{zone.name}" if c.name != "@" else zone.name,
            record_type=c.record_type,
            value=c.value,
            ttl=c.ttl,
            priority=c.priority,
            weight=c.weight,
            port=c.port,
            tags={sheet_io.COMMENT_TAG: c.comment} if c.comment else {},
            created_by_user_id=current_user.id,
        )
        db.add(rec)
        create_rows.append(rec)
        audit_changes["create"].append({"name": c.name, "type": c.record_type, "value": c.value})

    # Comment-only edits are written without a serial bump; everything a
    # server serves goes out as record ops on one bump.
    await db.flush()
    # #3582 — new rows, and rows renamed or moved to another view.
    grown = create_rows + [u.record for u in plan.updates if u.renamed or "view_id" in u.changed]
    if limit_err := await written_records_limit_refusal(db, zone, grown):
        raise HTTPException(status_code=422, detail=limit_err)
    await render_guard.check(db, f"import this sheet into {zone.name!r}")
    target_serial, op_rows, provider_warning = await _queue_import_ops(
        db, zone, deletes=delete_payloads, updates=update_rows, creates=create_rows
    )
    await db.flush()
    zone_warning = await apex_ns_warning(db, zone)

    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="import",
            resource_type="dns_zone_import",
            resource_id=str(zone.id),
            resource_display=zone.name,
            new_value={
                "batch_id": str(batch_id),
                "source": "spreadsheet",
                "format": fmt,
                "mode": mode,
                "created": len(plan.creates),
                "updated": len(plan.updates),
                "deleted": len(plan.deletes),
                "unchanged": len(plan.unchanged),
                "skipped": [i.reason for i in plan.skipped],
                "target_serial": target_serial,
                "changes": audit_changes,
            },
            result="error" if provider_warning else "success",
        )
    )
    collect_wake(dns_group_channel(zone.group_id))
    await db.commit()
    # #1539 — agentless ops are dispatched by the commit; read the outcome now.
    provider_warning = provider_warning or _agentless_batch_warning(op_rows)
    logger.info(
        "dns_zone_spreadsheet_import",
        batch_id=str(batch_id),
        zone_id=str(zone.id),
        format=fmt,
        mode=mode,
        created=len(plan.creates),
        updated=len(plan.updates),
        deleted=len(plan.deletes),
        target_serial=target_serial,
    )
    return SheetImportCommitResponse(
        zone_id=zone.id,
        batch_id=batch_id,
        format=fmt,
        mode=mode,
        created=len(plan.creates),
        updated=len(plan.updates),
        deleted=len(plan.deletes),
        unchanged=len(plan.unchanged),
        skipped=[_sheet_issue(i) for i in plan.skipped],
        notes=plan.notes,
        target_serial=target_serial,
        provider_warning=provider_warning,
        zone_warning=zone_warning,
    )


# ── Helper functions ────────────────────────────────────────────────────────


def _url_key(value: Any) -> str:
    """An API URL as compared for "did the destination change": case and a
    trailing slash do not move it."""
    return str(value or "").strip().rstrip("/").lower()


async def _require_group(group_id: uuid.UUID, db: DB) -> DNSServerGroup:
    group = await db.get(DNSServerGroup, group_id)
    if not group:
        raise HTTPException(status_code=404, detail="Server group not found")
    return group


async def _require_server(group_id: uuid.UUID, server_id: uuid.UUID, db: DB) -> DNSServer:
    result = await db.execute(
        select(DNSServer).where(DNSServer.id == server_id, DNSServer.group_id == group_id)
    )
    server = result.scalar_one_or_none()
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    return server


async def _require_acl(group_id: uuid.UUID, acl_id: uuid.UUID, db: DB) -> DNSAcl:
    acl = await _load_acl(group_id, acl_id, db)
    if not acl:
        raise HTTPException(status_code=404, detail="ACL not found")
    return acl


async def _require_view(group_id: uuid.UUID, view_id: uuid.UUID, db: DB) -> DNSView:
    result = await db.execute(
        select(DNSView).where(DNSView.id == view_id, DNSView.group_id == group_id)
    )
    view = result.scalar_one_or_none()
    if not view:
        raise HTTPException(status_code=404, detail="View not found")
    return view


def _enforce_zone_token_scope(user: Any, zone_id: uuid.UUID, action: str) -> None:
    """403 when a resource-scoped API token (#374) isn't granted ``action`` on
    this DNS zone.

    No-op for sessions / unscoped tokens — only a zone-bound token is
    constrained, so record list / create / edit / delete in any other zone
    403s while its own zone works.
    """
    if not token_scope_allows(user, "dns_zone", zone_id, action):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="API token is not scoped to this DNS zone",
        )


def _uuids_of(ids: set[str]) -> list[uuid.UUID]:
    """The ids that parse as UUIDs; a malformed grant id matches nothing."""
    out: list[uuid.UUID] = []
    for raw in ids:
        try:
            out.append(uuid.UUID(raw))
        except ValueError:
            continue  # a malformed grant id names no group
    return out


def _zone_token_id_filter(user: Any) -> set[uuid.UUID] | None:
    """Zone-ids a resource-scoped API token (#374) may enumerate, or ``None``.

    SECURITY (#400 / C3 — IDOR): list / export-all handlers don't run through
    ``_require_zone``, so the per-row gate never fires for them. Without this a
    ``dns_zone``-scoped token could enumerate / bulk-export EVERY zone. Returns:

    * ``None`` — caller is a session / unscoped token, OR holds a wildcard
      ``dns_zone`` grant (resource_id ``*``/missing): no id-narrowing needed.
    * a (possibly empty) set — the concrete zone-ids the token is bound to.
      An empty set means a scoped token with no ``dns_zone`` binding at all, so
      the list must come back empty rather than leaking every zone.
    """
    grants = _token_grants_for(user)
    if not grants:
        return None  # session / unscoped token — full visibility
    bound: set[uuid.UUID] = set()
    for g in grants:
        if g.get("resource_type") != "dns_zone":
            continue
        rid = g.get("resource_id")
        if rid in (None, "", "*"):
            return None  # wildcard dns_zone grant — every zone in scope
        try:
            bound.add(uuid.UUID(str(rid)))
        except (ValueError, TypeError):
            continue
    return bound


# #1861 — zone fields that stay superadmin-only although the zone itself is
# editable on ``write`` on ``dns_zone``: DNSSEC key / policy management, the
# dynamic-update switch (it lets a key or address rewrite the zone, like the
# superadmin-only update-ACL route), and TLS probing (it arms outbound
# connections). A request is refused only when it CHANGES one of them, so an
# edit dialog that sends the current values back still saves.
_SUPERADMIN_ZONE_FIELDS: dict[str, str] = {
    "dnssec_enabled": "DNSSEC signing",
    "dnssec_policy_id": "a zone's DNSSEC policy",
    "dynamic_update_enabled": "dynamic updates",
    "auto_tls_probe": "TLS certificate probing",
}


def _refuse_superadmin_zone_fields(
    user: Any, changes: dict[str, Any], zone: DNSZone | None
) -> None:
    """403 when a non-superadmin changes a superadmin-only zone field.

    ``zone`` is ``None`` on create, where a field counts as changed when it is
    set at all (each defaults to off / unset).
    """
    if is_effective_superadmin(user):
        return
    for field, label in _SUPERADMIN_ZONE_FIELDS.items():
        if field not in changes:
            continue
        new = changes[field]
        changed = bool(new) if zone is None else new != getattr(zone, field)
        if changed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Superadmin required to change {label}",
            )


# The zone fields that say which names a zone answers for, or what it is
# attached to. A token bound to the zone (#374) is bound to the zone as it was
# named when the token was made: under another name, reverse names included, it
# would answer for names its grant never covered.
_BOUND_TOKEN_FIXED_ZONE_FIELDS = (
    "name",
    "kind",
    "view_id",
    "zone_type",
    "linked_subnet_id",
    "domain_id",
    "customer_id",
)


def _refuse_bound_token_zone_move(user: Any, changes: dict[str, Any], zone: DNSZone) -> None:
    """403 when a resource-bound token changes one of
    :data:`_BOUND_TOKEN_FIXED_ZONE_FIELDS`. A request that sends the stored
    value back changes nothing and passes, so a read-then-write client still
    saves its other edits."""
    if not _token_grants_for(user):
        return
    for field in _BOUND_TOKEN_FIXED_ZONE_FIELDS:
        if field not in changes:
            continue
        new, old = changes[field], getattr(zone, field)
        if field == "name":
            new = (new or "").rstrip(".").lower()
            old = old.rstrip(".").lower()
        if new != old:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"API token is bound to specific DNS zones and cannot change a zone's {field}"
                ),
            )


async def _require_zone(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    db: DB,
    user: Any | None = None,
    *,
    lock: Literal["write", "delete"] | None = None,
) -> DNSZone:
    stmt = select(DNSZone).where(DNSZone.id == zone_id, DNSZone.group_id == group_id)
    if lock is not None:
        # #3535: a writer of the zone's records takes the zone row first, as it
        # reads it: FOR NO KEY UPDATE ("write"), the lock its serial bump takes
        # anyway. A zone delete takes it too, FOR UPDATE ("delete") or FOR NO
        # KEY UPDATE for a soft delete, before it touches the zone's records
        # (``_apply_delete_zone``). Whichever comes second waits here for the
        # first, and none waits for the zone row while it holds a record. A
        # writer that waited on a delete then reads no zone (gone, or in the
        # trash): 404, as a request sent after the delete gets. Read plainly,
        # the writer went on, and its serial bump matched no row once a
        # permanent delete committed (StaleDataError), or held the zone row
        # while it waited on a record the delete held (a deadlock): a bare
        # 500 either way. The lock is its own ``SELECT dns_zone.id``, the form
        # the audit-chain hook and its test guard know (#3503); the read below
        # then sees the row as the lock found it.
        await db.execute(
            select(DNSZone.id)
            .where(DNSZone.id == zone_id, DNSZone.group_id == group_id)
            .with_for_update(key_share=lock == "write")
        )
        stmt = stmt.execution_options(populate_existing=True)
    result = await db.execute(stmt)
    zone = result.scalar_one_or_none()
    if not zone:
        raise HTTPException(status_code=404, detail="Zone not found")
    # SECURITY (#400 / C3 — IDOR): when the caller is supplied, enforce the
    # per-row API-token binding here so every single-zone consumer (get/export/
    # server-state/dnssec/delegation-preview) inherits the scope check. The
    # coarse router gate only matches on type (req_rid=None), so without this a
    # dns_zone-scoped token could read/export ANY zone. No-op for sessions /
    # unscoped tokens. 404-before-403 keeps zone-existence non-leaky.
    if user is not None:
        _enforce_zone_token_scope(user, zone_id, "read")
    return zone


async def _refuse_policy_on_powerdns(
    db: DB, group_id: uuid.UUID, zone: DNSZone, policy_id: uuid.UUID | None
) -> None:
    """422 a custom DNSSEC policy on a group that has a PowerDNS server (#4567).

    The rule lives in :mod:`app.services.dns.dnssec_policy_support`, shared
    with the Copilot apply, the zone move and the server move (#4623).
    """
    msg = await dnssec_policy_support.set_policy_refusal(db, group_id, zone, policy_id)
    if msg:
        raise HTTPException(status_code=422, detail=msg)


async def _check_driver_gated_operation(op: str, group_id: uuid.UUID, db: DB) -> None:
    """Reject driver-specific zone-level operations on groups whose
    servers can't serve them. Used by Phase 3c DNSSEC sign/unsign
    (PowerDNS-only). Empty groups (no servers configured yet) pass
    with the same fail-soft semantics as
    ``_check_driver_gated_record_type``.
    """
    allowed = _DRIVER_GATED_OPERATIONS.get(op)
    if allowed is None:
        return
    res = await db.execute(select(DNSServer.driver).where(DNSServer.group_id == group_id))
    drivers = {d for d in res.scalars().all() if d}
    if not drivers:
        return
    incompatible = drivers - allowed
    if op == "dnssec_sign" and incompatible & dnssec_signers.SIGN_REFUSED_TECHNITIUM_DRIVERS:
        raise HTTPException(
            status_code=422,
            detail=(
                "DNSSEC signing is not supported on the agentless Technitium "
                "API driver: there is no agent to keep the zone signed on a "
                "new server, a re-created zone or a lost volume. Use an "
                "agent-managed Technitium, BIND9 or PowerDNS group for "
                "signed zones."
            ),
        )
    if not incompatible and op == "dnssec_sign":
        # #1762 — every engine signs per server with its own keys. Counts
        # disabled servers too (they still serve the bundle) and locks the
        # group so a concurrent server add cannot slip in.
        refusal = await dnssec_signers.sign_refusal(db, group_id)
        if refusal is not None:
            raise HTTPException(status_code=422, detail=refusal)
    if incompatible:
        raise HTTPException(
            status_code=422,
            detail=(
                f"Operation '{op}' requires every server in the zone's "
                f"group to run one of {sorted(allowed)}; this group also "
                f"has {sorted(incompatible)}. Move the zone to a "
                f"{sorted(allowed)[0]}-only group, or use a driver that "
                f"supports manual DNSSEC key management (#49)."
            ),
        )


# LUA records are code PowerDNS runs inside pdns_server at query time, and the
# snippet menu offers TCP / HTTP(S) probes made from the DNS server's address.
# That is infrastructure authority, so writing one is superadmin-only (like the
# GSLB pools' health checks), on top of the ``write`` on ``dns_record`` the
# routes take. Reading, serving and deleting an existing LUA record are not
# affected: a delete removes code rather than adding it.
_SUPERADMIN_ONLY_RECORD_TYPES = frozenset({"LUA"})


async def _require_superadmin_for_lua(
    db: DB, user: Any, record_types: Iterable[str | None], *, what: str
) -> None:
    """403 (audited) unless ``user`` is a superadmin, when ``record_types``
    holds a type whose records run code on the DNS server.

    Call before anything is written: the refusal commits its audit row.
    """
    gated = sorted(
        {(t or "").strip().upper() for t in record_types} & _SUPERADMIN_ONLY_RECORD_TYPES
    )
    if not gated or is_effective_superadmin(user):
        return
    names = ", ".join(gated)
    await refuse_and_audit(
        db,
        user,
        None,
        action="write",
        resource_type="dns_record",
        resource_id="",
        resource_display=f"{names} record ({what})",
        reason=f"{names} record write refused: superadmin only",
        detail=(
            f"Permission denied: {names} records run code inside the DNS server "
            f"at query time, so only a superadmin may {what}."
        ),
    )


async def _check_driver_gated_record_type(record_type: str, group_id: uuid.UUID, db: DB) -> None:
    """Reject driver-specific record types on groups whose servers
    can't actually serve them.

    Currently used for ALIAS (PowerDNS-only — Phase 3a). If any
    server in the zone's group runs a driver outside the allow-set,
    raise 422 so operators get a clear error up front rather than a
    confusing per-server apply failure later. Empty groups (no
    servers configured yet) pass — no one to disagree, and the gate
    re-runs at apply time once a driver is known.
    """
    allowed = _DRIVER_GATED_RECORD_TYPES.get(record_type.upper())
    if allowed is None:
        return
    res = await db.execute(select(DNSServer.driver).where(DNSServer.group_id == group_id))
    drivers = {d for d in res.scalars().all() if d}
    if not drivers:
        return
    incompatible = drivers - allowed
    if incompatible:
        raise HTTPException(
            status_code=422,
            detail=(
                f"{record_type.upper()} records require every server in "
                f"the zone's group to run one of {sorted(allowed)}; this "
                f"group also has {sorted(incompatible)}. Move the zone "
                f"to a {sorted(allowed)[0]}-only group or replace the "
                f"record with a CNAME (off-apex) / explicit A+AAAA pair."
            ),
        )
    if record_type.upper() == "ALIAS":
        # PowerDNS expands an ALIAS through the group's own plain-DNS
        # forwarders and nothing else (#1353); without them the record would
        # be stored and answer nothing.
        if not await group_can_resolve_alias(db, group_id):
            raise HTTPException(
                status_code=422,
                detail=ALIAS_NO_FORWARDER_MESSAGE,
            )


async def _check_classless_zone_name(group_id: uuid.UUID, name: str, db: DB) -> None:
    """422 an RFC 2317 classless zone name in a group whose driver cannot serve
    one (#4435). A name without a ``/`` costs no query."""
    if "/" not in name:
        return
    refusal = classless_zone_refusal(await _group_driver_names(db, group_id), name)
    if refusal is not None:
        raise HTTPException(status_code=422, detail=refusal)


async def _check_driver_refusals(
    records: Iterable[tuple[str, str | None, int | None]], group_id: uuid.UUID, db: DB
) -> None:
    """422 a record a driver in the zone's group would refuse (#2942, #2959).

    ``records`` is ``(record_type, value, ttl)``; a ``None`` value or TTL is
    not checked (an update that leaves it alone, or a TTL that inherits). One
    gate, one query, for both things a driver can refuse about a record:

    * its **value** — through the driver's optional
      ``record_value_refusal(record_type, value) -> str | None`` (Linode
      cannot carry non-zero CAA flags, for example; #2959). Without it the
      record would be stored and then fail on every push.
    * its **TTL** — :func:`app.drivers.dns.ttl_refusal` against
      ``PROVIDER_TTL_RANGES`` (#2942). Without it a TTL of 0 reaches
      Cloudflare (refused, so the stored record never publishes) or Vultr /
      Linode (read as "automatic", so a different TTL publishes).

    Values are checked before TTLs, and the first refusal is the 422, in the
    provider's own words. Same fail-soft semantics as
    ``_check_driver_gated_record_type``: an empty group passes, and the
    driver re-checks at apply time.
    """
    rows = list(records)
    values = [(rtype, value) for rtype, value, _ in rows if value is not None]
    ttls = sorted({ttl for _, _, ttl in rows if ttl is not None})
    if not values and not ttls:
        return
    res = await db.execute(select(DNSServer.driver).where(DNSServer.group_id == group_id))
    drivers = sorted({d for d in res.scalars().all() if d})
    for driver in drivers:
        check = getattr(_DNS_DRIVERS.get(driver), "record_value_refusal", None)
        if check is None:
            continue
        for record_type, value in values:
            refusal = check(record_type, value)
            if refusal:
                raise HTTPException(status_code=422, detail=refusal)
    for driver in drivers:
        for ttl in ttls:
            reason = ttl_refusal(driver, ttl)
            if reason is not None:
                raise HTTPException(status_code=422, detail=reason)


async def _require_record(
    group_id: uuid.UUID,
    zone_id: uuid.UUID,
    record_id: uuid.UUID,
    db: DB,
    *,
    lock: bool = False,
) -> DNSRecord:
    # Verify zone belongs to group first. A writer of the record (``lock``)
    # takes the zone row first, before the record (#3535, see _require_zone).
    await _require_zone(group_id, zone_id, db, lock="write" if lock else None)
    result = await db.execute(
        select(DNSRecord).where(DNSRecord.id == record_id, DNSRecord.zone_id == zone_id)
    )
    record = result.scalar_one_or_none()
    if not record:
        raise HTTPException(status_code=404, detail="Record not found")
    return record


def _reject_if_synthesised_zone(zone: DNSZone, op: str) -> None:
    """Refuse writes against a Tailscale- or NetBird-synthesised zone.

    Phase 2 materialises the mesh's domain from the device list and the
    reconciler is the only authorised writer — operator edits would be
    silently overwritten on the next sync, so we block them at the API
    instead. Unbinding the DNS group on the tenant / instance (or choosing
    another one) releases the zone to the operator (#7395).
    """
    msg = synthesised_zone_error(zone, op)
    if msg is not None:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=msg)


def _reject_if_unauthored_zone(zone: DNSZone, op: str) -> None:
    """Refuse a record write into a secondary, stub or forward zone (#3838)."""
    msg = unauthored_zone_error(zone, op)
    if msg is not None:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=msg)


_PAST_TENSE = {
    "edit": "edited",
    "delete": "deleted",
    "add": "added",
    "create": "created",
    "schedule a change to": "changed on a schedule",
}


def _reject_if_synthesised_record(record: DNSRecord, op: str) -> None:
    """Same gate, applied to records belonging to a synthesised zone."""
    done = _PAST_TENSE.get(op, f"{op}ed")
    if record.tailscale_tenant_id is not None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                f"Record {record.fqdn!r} is synthesised by the Tailscale "
                f"integration and cannot be {done} manually. Edits would be "
                f"overwritten on the next sync."
            ),
        )
    if record.netbird_instance_id is not None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                f"Record {record.fqdn!r} is synthesised by the NetBird "
                f"integration and cannot be {done} manually. Edits would be "
                f"overwritten on the next sync."
            ),
        )
    if record.pool_member_id is not None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                f"Record {record.fqdn!r} is managed by a DNS pool and cannot "
                f"be {done} manually. Edits would be overwritten on the next "
                f"health-check pass — a superadmin manages the pool or its member."
            ),
        )


# ── TLD registry (#986) ─────────────────────────────────────────────────────
# The list behind ``ZoneResponse.name_scope``. Read by anyone who can read
# DNS (it is public reference data, not configuration); refreshed only by a
# superadmin, because the refresh is the one outbound call this router can
# make and a bad payload would reclassify the whole estate.

# Past this, the card nudges the operator to refresh. TLD churn is a handful
# of entries a year, so half a year is generous rather than tight.
_TLD_SNAPSHOT_STALE_DAYS = 180


class TLDRegistryResponse(BaseModel):
    """State of the effective TLD list, plus both candidates.

    Both are reported, not just the winner: an operator who has just
    refreshed and sees no change needs to be told that the *bundled* list
    is still newer, rather than left wondering whether the button worked.
    """

    origin: str  # "bundled" | "snapshot"
    version: str
    fetched_at: datetime | None
    source: str
    count: int
    age_days: int | None
    # ``age_days`` past the threshold. Advisory only — a stale list still
    # classifies every TLD that existed when it was fetched.
    stale: bool

    bundled_version: str
    bundled_count: int
    snapshot_version: str | None
    snapshot_fetched_at: datetime | None
    snapshot_count: int | None


def _tld_registry_response(
    effective: TldRegistry, bundled: TldRegistry, snapshot: TldRegistry | None
) -> TLDRegistryResponse:
    age = effective.age_days
    return TLDRegistryResponse(
        origin=effective.origin,
        version=effective.version,
        fetched_at=effective.fetched_at,
        source=effective.source,
        count=effective.count,
        age_days=age,
        stale=age is not None and age > _TLD_SNAPSHOT_STALE_DAYS,
        bundled_version=bundled.version,
        bundled_count=bundled.count,
        snapshot_version=snapshot.version if snapshot else None,
        snapshot_fetched_at=snapshot.fetched_at if snapshot else None,
        snapshot_count=snapshot.count if snapshot else None,
    )


@router.get("/tld-registry", response_model=TLDRegistryResponse)
async def get_tld_registry(db: DB, current_user: CurrentUser) -> TLDRegistryResponse:
    """Which TLD list zone classification is currently using."""
    bundled = load_bundled()
    snapshot = await load_snapshot(db)
    return _tld_registry_response(resolve_effective(bundled, snapshot), bundled, snapshot)


@router.get("/tld-registry/classify", response_model=ZoneNameScopeDetail)
async def classify_name(
    db: DB,
    current_user: CurrentUser,
    name: str = Query(..., min_length=1, max_length=255),
) -> ZoneNameScopeDetail:
    """Classify a candidate zone name without creating anything.

    Backs the live hint under the name field in the create / edit zone
    modal. It is a round trip per keystroke-burst rather than a copy of the
    rules in TypeScript **on purpose**: a second implementation of the
    ordering (reverse before reserved before public) and of the special-use
    table would drift from this one, and the two disagreeing is worse than
    either being wrong — the operator would be warned in the form and not in
    the table, or the reverse.

    Deliberately does **not** validate the name: it is called while the
    operator is still typing, so a half-finished FQDN must classify, not
    422.
    """
    scope = classify_zone_name(name, tlds=(await effective_registry(db)).tlds)
    return ZoneNameScopeDetail(
        scope=scope.scope,
        reason=scope.reason,
        matched_suffix=scope.matched_suffix,
        rfc=scope.rfc,
        mdns_conflict=scope.mdns_conflict,
    )


@router.post("/tld-registry/refresh", response_model=TLDRegistryResponse)
async def refresh_tld_registry(db: DB, current_user: SuperAdmin) -> TLDRegistryResponse:
    """Download IANA's root-zone list and store it as the snapshot.

    The only outbound call in this router, and operator-triggered — there
    is deliberately no scheduled fetch (non-negotiable #17; TLD churn is a
    handful of entries a year, which does not justify a standing
    connection to a third party).

    A download that fails, or that fails the shape guard, answers 502 and
    **writes nothing**: the previous snapshot stays in force, and failing
    that the bundled list does. Storing a truncated payload would relabel
    every public zone in the estate as "undelegated" in one action, which
    is a far worse outcome than a refresh that did not happen.
    """
    try:
        version, tlds = await fetch_remote_payload()
    except TldPayloadError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=(
                f"IANA returned an unusable TLD list ({exc}). Nothing was stored — "
                "the previous list is still in effect."
            ),
        ) from exc
    except TldFetchError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=(
                f"Could not download the TLD list ({exc}). Nothing was stored — "
                "the previous list is still in effect."
            ),
        ) from exc

    bundled = load_bundled()
    snapshot = await store_snapshot(db, version, tlds)
    db.add(
        AuditLog(
            user_id=current_user.id,
            user_display_name=current_user.display_name,
            auth_source=current_user.auth_source,
            action="refresh",
            resource_type="tld_registry",
            resource_id="1",
            resource_display=f"IANA TLD registry v{version}",
            new_value={"version": version, "count": len(tlds), "source": SOURCE_URL},
            result="success",
        )
    )
    await db.commit()
    # Only now — see the note in ``store_snapshot``. Invalidating before the
    # commit lets a concurrent request re-cache the pre-refresh list for a
    # further 60 s, so the card would report the new version while every
    # pill still classified against the old one.
    invalidate_effective_cache()
    # The stored snapshot only wins if it is newer than what we ship.
    return _tld_registry_response(resolve_effective(bundled, snapshot), bundled, snapshot)
