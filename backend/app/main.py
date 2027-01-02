import asyncio
import gc
import re
import uuid
from collections.abc import AsyncGenerator, Sequence
from contextlib import asynccontextmanager, suppress
from typing import Any

import structlog
import structlog.contextvars
from fastapi import Depends, FastAPI, Request, Response
from fastapi.exception_handlers import http_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.acme_well_known import router as acme_well_known_router
from app.api.docs import install_api_docs
from app.api.health import router as health_router
from app.api.v1.e911.held_router import router as e911_held_router
from app.api.v1.router import api_v1_router
from app.config import settings
from app.core.body_limit import RequestBodyLimitMiddleware
from app.core.denial_audit import (
    AgentAuthRefused,
    audit_agent_refusal,
    audit_unrecorded_denial,
)
from app.core.maintenance_mode import MaintenanceModeMiddleware
from app.core.openapi_compat import collapse_nullable_unions
from app.core.request_meta import (
    LoggingTrustedHostMiddleware,
    RequestOriginMiddleware,
    TrustedProxyMiddleware,
)
from app.core.route_state import build_route_state
from app.log import configure_logging
from app.metrics import PrometheusMiddleware, metrics_endpoint
from app.services.feature_modules import require_module
from app.services.session_listeners import install_session_listeners

# SQLAlchemy session listeners (audit forwarding, the typed-event outbox, the
# DNS bundle dirty-mark) register on import, so they must be installed before
# any request handler writes a row. ``app.celery_app`` installs the same list
# for the worker and beat (#1168, #1111).
install_session_listeners()

logger = structlog.get_logger(__name__)


async def _assert_demo_mode_not_on_prod_data() -> None:
    """SECURITY (#400 / M7): DEMO_MODE seeds an unlocked admin/admin
    superadmin (``force_password_change`` skipped) and unlocks abusable
    surfaces — it must NEVER land on a production image. Detect the
    tell-tale signs of a real deployment (configured backup targets,
    integration mirror targets, or external auth providers) and fail
    fast so the demo flag can't silently leak onto prod.

    No-op unless ``DEMO_MODE=1``. On a genuine demo image these tables
    are empty, so the legitimate demo flow is untouched. Failure-tolerant
    on the pre-migration / missing-table case — we can't assert against a
    schema that isn't there yet, and that's not a prod install anyway.
    """
    if not settings.demo_mode:
        return

    from sqlalchemy import text  # noqa: PLC0415

    from app.db import AsyncSessionLocal  # noqa: PLC0415

    # Tables whose presence of ANY row means "this is a real deployment".
    # Fixed allow-list of literal identifiers (no user input) — the only
    # values ever interpolated below are these constants, so the count
    # query carries no injection surface. A missing table (pre-migration)
    # degrades to the failure-tolerant skip path rather than crashing boot.
    prod_signal_tables = (
        "backup_target",
        "audit_forward_target",
        "auth_provider",
        "kubernetes_cluster",
        "docker_host",
        "proxmox_node",
        "tailscale_tenant",
        "unifi_controller",
        "cloud_endpoint",
    )
    offenders: list[str] = []
    try:
        async with AsyncSessionLocal() as session:
            for table in prod_signal_tables:
                try:
                    # ``table`` is a hardcoded constant from the tuple
                    # above, never request-derived — safe to interpolate.
                    n = await session.scalar(text(f"SELECT count(*) FROM {table}"))  # noqa: S608
                except Exception as exc:  # noqa: BLE001
                    # Table missing (pre-migration) or unreadable — can't
                    # be a populated prod install; skip this signal.
                    logger.debug("demo_mode_prod_check_skipped", table=table, reason=str(exc))
                    continue
                if n and n > 0:
                    offenders.append(f"{table}={n}")
    except RuntimeError:
        raise
    except Exception as exc:  # noqa: BLE001
        # DB unreachable at boot — can't prove prod data either way.
        # Don't crash the (possibly legitimate) demo boot on transient
        # connectivity; the offender check below simply finds nothing.
        logger.debug("demo_mode_prod_check_db_unavailable", reason=str(exc))

    if offenders:
        # SECURITY (#400 / M7): a demo image with real deployment data is
        # a leaked demo flag on prod — refuse to boot rather than serve an
        # unlocked admin/admin superadmin.
        raise RuntimeError(
            "DEMO_MODE=1 is set but real configured deployment data was "
            "found ("
            + ", ".join(offenders)
            + "). DEMO_MODE seeds an unlocked admin/admin superadmin and "
            "must NOT run against a production install. Unset DEMO_MODE "
            "(or wipe the demo data) before booting."
        )


_BCRYPT_HASH_RE = re.compile(r"\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}")


def _initial_admin_hash(value: str) -> str:
    """The configured initial admin hash when it is a well-formed bcrypt hash,
    else ``""`` (the default account). A malformed value must not become an
    account nobody can log into."""
    value = (value or "").strip()
    return value if _BCRYPT_HASH_RE.fullmatch(value) else ""


async def _seed_default_admin() -> None:
    """Create the default admin user if no users exist yet."""
    from sqlalchemy import func, select

    from app.core.security import hash_password
    from app.db import AsyncSessionLocal
    from app.models.auth import User

    # SECURITY (#400 / M7): hard-stop the demo flag from booting on a real
    # install BEFORE we (possibly) seed an unlocked admin. Raises on a
    # prod-data collision; no-op otherwise.
    await _assert_demo_mode_not_on_prod_data()

    async with AsyncSessionLocal() as session:
        try:
            count = await session.scalar(select(func.count()).select_from(User))
            if count == 0:
                # Demo deployments lock the password (admin/admin
                # sticks for the next visitor); skip the
                # force-password-change flag so the demo lands on the
                # dashboard instead of a redirect to a 403'd form.
                # #4548 — an install that was handed a password hash (the
                # appliance installer) starts on it, with no forced change.
                # The hash is never logged.
                preset = _initial_admin_hash(settings.initial_admin_password_hash)
                if settings.initial_admin_password_hash.strip() and not preset:
                    # Never the value itself.
                    logger.warning(
                        "initial_admin_password_hash_ignored",
                        message="INITIAL_ADMIN_PASSWORD_HASH is not a bcrypt hash; "
                        "using the default admin account",
                    )
                admin = User(
                    username="admin",
                    email="admin@localhost",
                    display_name="Administrator",
                    hashed_password=preset or hash_password("admin"),
                    is_superadmin=True,
                    is_active=True,
                    auth_source="local",
                    force_password_change=False if preset else not settings.demo_mode,
                )
                session.add(admin)
                await session.commit()
                if preset:
                    logger.info(
                        "default_admin_created",
                        username="admin",
                        message="Admin created with the password set at install",
                    )
                else:
                    logger.warning(
                        "default_admin_created",
                        username="admin",
                        message="Default admin created with password 'admin' — change it immediately",
                    )
        except Exception as exc:
            # Table may not exist yet (pre-migration). Skip silently.
            logger.debug("default_admin_seed_skipped", reason=str(exc))


# Built-in roles installed on first boot. Shape matches docs/PERMISSIONS.md.
# Keys are the role names; the tuple is (description, permissions).
_BUILTIN_ROLES: dict[str, tuple[str, list[dict[str, object]]]] = {
    "Superadmin": (
        "Full control — wildcard on all actions and resources.",
        [{"action": "*", "resource_type": "*"}],
    ),
    "Viewer": (
        "Read-only access to every resource, apart from what takes a "
        "superadmin whatever a role grants: among them users, sign-in "
        "providers, webhooks, the Trash, backups, tenants, AI providers, "
        "Platform Insights, diagnostics, the Windows cutover and the server "
        "lists of the DNS and DHCP importers.",
        [{"action": "read", "resource_type": "*"}],
    ),
    "IPAM Editor": (
        "Full CRUD on IPAM objects (spaces, blocks, subnets, addresses, VLANs, "
        "NAT mappings, custom fields, IPAM templates) plus the logical "
        "ownership tags (customer / site / provider) IPAM rows reference and "
        "the customer-deliverable services (#94) those bundles belong to.",
        [
            {"action": "admin", "resource_type": "ip_space"},
            {"action": "admin", "resource_type": "ip_block"},
            {"action": "admin", "resource_type": "subnet"},
            {"action": "admin", "resource_type": "ip_address"},
            {"action": "admin", "resource_type": "address_set"},
            {"action": "admin", "resource_type": "vlan"},
            {"action": "admin", "resource_type": "nat_mapping"},
            {"action": "admin", "resource_type": "custom_field"},
            {"action": "admin", "resource_type": "manage_ipam_templates"},
            {"action": "admin", "resource_type": "customer"},
            {"action": "admin", "resource_type": "site"},
            {"action": "admin", "resource_type": "provider"},
            {"action": "admin", "resource_type": "network_service"},
            {"action": "read", "resource_type": "alert"},
        ],
    ),
    "Address Set Editor": (
        "Admin on address sets — delegated edit of a named IP slice within a "
        "subnet (its own range) without subnet-wide write. Grant on a specific "
        "address-set id to scope a department admin to just their slice. Note: "
        "creating a set or resizing its range additionally requires write on the "
        "parent subnet (carving/widening a delegation slice is a subnet-owner "
        "operation); set-scoped admins may still edit name / description / tags / "
        "ownership without subnet write.",
        [
            {"action": "admin", "resource_type": "address_set"},
            {"action": "read", "resource_type": "alert"},
        ],
    ),
    "Change Approver": (
        "Approve or reject queued change requests in the two-person approval "
        "workflow (#62). Grants ``approve`` + ``read`` on the synthetic "
        "``change_request`` resource_type. Note: this role only confers the "
        "second-person decision capability — to approve a specific request the "
        "operator must ALSO hold the underlying operation's permission (e.g. "
        "``delete,subnet`` to approve a subnet delete), enforced server-side at "
        "the approve endpoint, and may never approve their own request. A permanent "
        "delete, a DHCP server group delete, a Trash purge or a change to the "
        "approval workflow itself needs an approver who is a superadmin.",
        [
            {"action": "approve", "resource_type": "change_request"},
            {"action": "read", "resource_type": "change_request"},
            {"action": "read", "resource_type": "alert"},
        ],
    ),
    "Findings Analyst": (
        "Read and triage Copilot Watch findings (#4405): see the Findings inbox "
        "and the run history, and acknowledge, dismiss, reopen or leave feedback "
        "on a finding. A holder sees every finding, including ones that quote "
        "objects their other roles do not let them read, so grant it to people "
        "who may see the whole install's problems. It confers nothing else: no "
        "access to the Copilot Watch settings (superadmin only), and no change "
        "to any DNS, DHCP or IPAM object.",
        [
            {"action": "read", "resource_type": "ai_finding"},
            {"action": "write", "resource_type": "ai_finding"},
            {"action": "read", "resource_type": "alert"},
        ],
    ),
    "Requester": (
        "Submit self-service requests for IP addresses, subnets, DNS records and "
        "DHCP reservations (#696). This is the LOW-privilege half of the workflow "
        "and is meant to be granted broadly — to a whole department, not just the "
        "network team. Holding it confers no ability to provision anything: a "
        "submitted request only becomes a change when a *different* operator who "
        "holds the underlying operation's own permission (e.g. ``write,subnet`` to "
        "approve a subnet request) approves it, enforced server-side by the shared "
        "#62 approve spine. Requesters see only their own requests.",
        [
            {"action": "write", "resource_type": "provisioning_request"},
            {"action": "read", "resource_type": "provisioning_request"},
            {"action": "read", "resource_type": "alert"},
        ],
    ),
    "DNS Editor": (
        "Create, edit and delete DNS zones, records, views and ACLs, and the "
        "entries and exceptions of existing blocklists; manage the TLS "
        "certificate store DoT / DoH / DoQ serve from (upload, CSR, Let's "
        "Encrypt, delete — not activating one as the Web UI certificate); "
        "read DNS server groups and their servers and options, TSIG keys "
        "(never their secrets), DNSSEC policies, zones, records, views, ACLs, "
        "blocklists and GSLB pools. Not readable without read on servers, "
        "which this role does not hold: the DNS query log and its analytics, "
        "Top DNS clients, the DNS threat views and the Windows event log. "
        "Changes to infrastructure stay superadmin-only: server groups, "
        "servers and their options, TSIG keys, DNSSEC signing and policies, "
        "dynamic-update ACLs, blocklist subscriptions and assignments, GSLB "
        "pools (their health checks probe the network), zone moves and the "
        "importers.",
        [
            {"action": "admin", "resource_type": "dns_group"},
            {"action": "admin", "resource_type": "dns_zone"},
            {"action": "admin", "resource_type": "dns_record"},
            {"action": "admin", "resource_type": "dns_blocklist"},
            {"action": "admin", "resource_type": "certificate_store"},
            {"action": "read", "resource_type": "manage_dns_pools"},
            {"action": "read", "resource_type": "alert"},
        ],
    ),
    "DHCP Editor": (
        "Create, edit and delete DHCP scopes, pools, static assignments, "
        "client classes and device policies, option templates, phone and PXE "
        "profiles, and MAC blocks; acknowledge rogue-responder and "
        "router-advertisement findings; read DHCP servers, server groups, "
        "scopes, pools, static assignments, leases and lease history. Not "
        "readable without read on servers, which this role does not hold: "
        "the DHCP activity log, the Windows DHCP audit log and the Windows "
        "event log. Changes to infrastructure stay superadmin-only: DHCP "
        "servers and server groups, failover relationships, server sync / "
        "pause / approval, lease deletion and the importers. Read IPAM "
        "subnets, which scopes are made on.",
        [
            {"action": "admin", "resource_type": "dhcp_server"},
            {"action": "admin", "resource_type": "dhcp_scope"},
            {"action": "admin", "resource_type": "dhcp_pool"},
            {"action": "admin", "resource_type": "dhcp_static"},
            {"action": "admin", "resource_type": "dhcp_client_class"},
            {"action": "admin", "resource_type": "dhcp_option_template"},
            {"action": "admin", "resource_type": "dhcp_mac_block"},
            # #6795 — the console names each scope by its subnet's network, and
            # offers the subnets to serve. Read only.
            {"action": "read", "resource_type": "subnet"},
            {"action": "read", "resource_type": "alert"},
        ],
    ),
    "Network Editor": (
        "Full CRUD on SNMP-polled network devices (routers, switches, APs), "
        "on-demand nmap scans, the ASN registry, VRFs, WAN circuits, "
        "SD-WAN overlay topology + routing policies + the application "
        "catalog (#95), the customer-deliverable services (#94) those "
        "resources bundle into, the vertical network-awareness registries "
        "(AV-over-IP flows, BACnet/IP devices, industrial-OT devices, "
        "DICOM application entities), and "
        "the logical ownership tags (customer / site / provider) those "
        "entities reference; read IP spaces, subnets and addresses, which "
        "those registries anchor to.",
        [
            {"action": "admin", "resource_type": "manage_network_devices"},
            {"action": "admin", "resource_type": "manage_nmap_scans"},
            {"action": "admin", "resource_type": "manage_packet_capture"},
            {"action": "admin", "resource_type": "manage_block_sync"},
            {"action": "admin", "resource_type": "use_network_tools"},
            {"action": "admin", "resource_type": "manage_asns"},
            {"action": "admin", "resource_type": "vrf"},
            {"action": "admin", "resource_type": "circuit"},
            {"action": "admin", "resource_type": "multicast"},
            {"action": "admin", "resource_type": "av_flow"},
            {"action": "admin", "resource_type": "bacnet_device"},
            {"action": "admin", "resource_type": "dicom_ae"},
            {"action": "admin", "resource_type": "e911_location"},
            {"action": "admin", "resource_type": "ot_device"},
            {"action": "admin", "resource_type": "lorawan_gateway"},
            {"action": "admin", "resource_type": "network_service"},
            {"action": "admin", "resource_type": "overlay_network"},
            {"action": "admin", "resource_type": "routing_policy"},
            {"action": "admin", "resource_type": "application_category"},
            {"action": "admin", "resource_type": "customer"},
            {"action": "admin", "resource_type": "site"},
            {"action": "admin", "resource_type": "provider"},
            {"action": "admin", "resource_type": "tls_cert"},
            {"action": "admin", "resource_type": "dnsbl"},
            # The IP space, subnet and address its multicast, AV range, OT and
            # BACnet creates anchor to are chosen from the IPAM lists; without
            # these reads every one of those dialogs offers an empty choice
            # (#4635). Read only: no IPAM write comes with it.
            {"action": "read", "resource_type": "ip_space"},
            {"action": "read", "resource_type": "subnet"},
            {"action": "read", "resource_type": "ip_address"},
            {"action": "read", "resource_type": "alert"},
        ],
    ),
    "Auditor": (
        "Read-only on conformity evaluations (issue #106) plus read on "
        "audit log + classifications. Suitable for an external auditor "
        "account that should be able to pull the conformity PDF and "
        "verify the underlying evidence without making changes.",
        [
            {"action": "read", "resource_type": "conformity"},
            {"action": "read", "resource_type": "audit_log"},
            # The spaces and blocks a subnet sits in: until #3058 any IPAM
            # read opened them, and the IPAM tree starts there.
            {"action": "read", "resource_type": "ip_space"},
            {"action": "read", "resource_type": "ip_block"},
            {"action": "read", "resource_type": "subnet"},
            {"action": "read", "resource_type": "ip_address"},
            # The group a zone sits in and the records it holds: until #3073
            # any DNS read opened them, and the DNS tree starts at the group.
            {"action": "read", "resource_type": "dns_group"},
            {"action": "read", "resource_type": "dns_zone"},
            {"action": "read", "resource_type": "dns_record"},
            {"action": "read", "resource_type": "dhcp_scope"},
            # The pools a scope holds (#4637): the subnet's DHCP card read them
            # as "0 pools" without it.
            {"action": "read", "resource_type": "dhcp_pool"},
            {"action": "read", "resource_type": "tls_cert"},
            # The network handbook (#6031), which an auditor asks for. It
            # holds only the chapters the reads above allow.
            {"action": "read", "resource_type": "handbook"},
            {"action": "read", "resource_type": "alert"},
        ],
    ),
    "Compliance Editor": (
        "Full CRUD on conformity policies (issue #106) plus read on the "
        "underlying resources (spaces / blocks / subnets / IPs / zones / "
        "scopes / pools) so the "
        "compliance team can author + tune policies without touching "
        "operational config.",
        [
            {"action": "admin", "resource_type": "conformity"},
            {"action": "read", "resource_type": "audit_log"},
            # The spaces and blocks a subnet sits in: until #3058 any IPAM
            # read opened them, and the IPAM tree starts there.
            {"action": "read", "resource_type": "ip_space"},
            {"action": "read", "resource_type": "ip_block"},
            {"action": "read", "resource_type": "subnet"},
            {"action": "read", "resource_type": "ip_address"},
            # The group a zone sits in and the records it holds: until #3073
            # any DNS read opened them, and the DNS tree starts at the group.
            {"action": "read", "resource_type": "dns_group"},
            {"action": "read", "resource_type": "dns_zone"},
            {"action": "read", "resource_type": "dns_record"},
            {"action": "read", "resource_type": "dhcp_scope"},
            # The pools a scope holds (#4637): the subnet's DHCP card read them
            # as "0 pools" without it.
            {"action": "read", "resource_type": "dhcp_pool"},
            {"action": "read", "resource_type": "alert"},
        ],
    ),
    "Appliance Operator": (
        "Runs the SpatiumDDI OS appliance on this node: TLS cert upload "
        "and ACME, the read-only releases catalogue, node-local slot "
        "apply and rollback, container start/stop/restart + live logs, "
        "host network + firewall config, maintenance mode, diagnostic "
        "bundle download. Fleet management is NOT included and still "
        "needs a superadmin: the upgrade-image store, every Fleet member "
        "action (approve, role assignment, OS upgrade, reboot), "
        "MetalLB, the kube-api CIDRs and pairing codes. Intended for ops "
        "staff who manage a node's lifecycle without superadmin over the "
        "DDI data plane. Granted ``admin`` on resource_type=appliance; "
        "superadmin always bypasses anyway. Also granted ``admin`` on "
        "resource_type=certificate_store, which the TLS store's routes now "
        "check (#3067) — ``admin`` on ``appliance`` still opens them too.",
        [
            {"action": "admin", "resource_type": "appliance"},
            {"action": "admin", "resource_type": "certificate_store"},
            {"action": "read", "resource_type": "alert"},
        ],
    ),
}


async def _seed_builtin_roles() -> None:
    """Insert built-in roles on first start; refresh their permissions on every boot.

    The permissions on built-in roles are owned by the code, not the admin UI —
    if the role already exists we still overwrite `permissions` and `description`
    so upgrades ship new resource types without a manual edit. `name` is used
    as the stable identity; admins who want to tweak built-in permission sets
    should clone the role first.
    """
    from sqlalchemy import select

    from app.db import AsyncSessionLocal
    from app.models.auth import Role

    async with AsyncSessionLocal() as session:
        try:
            for name, (description, perms) in _BUILTIN_ROLES.items():
                existing = await session.scalar(select(Role).where(Role.name == name))
                if existing is None:
                    session.add(
                        Role(
                            name=name,
                            description=description,
                            is_builtin=True,
                            permissions=perms,
                        )
                    )
                else:
                    existing.description = description
                    existing.permissions = perms
                    existing.is_builtin = True
            await session.commit()
        except Exception as exc:
            logger.debug("builtin_roles_seed_skipped", reason=str(exc))


def _log_backup_section_catalog_gap() -> None:
    """Report tables the selective-restore section catalog doesn't classify.

    ``assert_catalog_covers_models`` was written to run here and never wired
    up, so the catalog silently fell behind the models: a table nobody
    classified cannot be *chosen* for a selective restore.
    ``tests/test_rewrap_coverage.py`` keeps the gap from *growing*; this makes
    the current gap visible to an operator reading the logs rather than only
    to someone running the suite (#781).

    Note this is now a usability gap, not a data-loss one. Uncatalogued
    tables used to be cascade-truncated and left empty; since the same issue
    taught selective restore to restore the whole FK-cascade closure, they
    are repopulated from the archive — reverted along with the selection
    rather than emptied.

    Synchronous + non-fatal on purpose: it reads mapped metadata only, touches
    no database, and must never be able to keep the api from starting.
    """
    try:
        from app.models.base import Base  # noqa: PLC0415
        from app.services.backup.sections import (  # noqa: PLC0415
            assert_catalog_covers_models,
        )

        missing = assert_catalog_covers_models({t.name for t in Base.metadata.tables.values()})
        if missing:
            logger.warning(
                "backup_section_catalog_incomplete",
                missing_count=len(missing),
                missing=missing,
                impact=(
                    "these tables cannot be explicitly selected for a selective "
                    "restore; they are still reverted to the archive's state "
                    "whenever a selected section's FK-cascade closure reaches them"
                ),
            )
    except Exception as exc:  # noqa: BLE001
        logger.debug("backup_section_catalog_check_skipped", reason=str(exc))


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    configure_logging()
    # #3015 — startup runs inside uvicorn's Server.capture_signals, so its
    # SIGTERM handler is installed by now: wrap it so long-polls end the
    # moment a stop begins rather than after uvicorn's graceful-shutdown cut.
    from app.core import shutdown as _shutdown  # noqa: PLC0415

    _shutdown.reset()
    _shutdown.install_signal_hook()
    logger.info("startup", service="api", version=settings.version, debug=settings.debug)
    # #5763: FastAPI builds an included router's routes the first time a
    # request's match walks past them, on the event loop. The first request
    # to a late route held a new pod silent for seconds just after it turned
    # Ready. Build them all here, before uvicorn listens and the pod can be
    # Ready (app/core/route_state.py).
    build_route_state(app.routes)
    await _seed_default_admin()
    await _seed_builtin_roles()
    _log_backup_section_catalog_gap()
    # #5111 — an assigned DNS / DHCP role with an empty agent key stays off.
    from app.services.appliance.agent_key_gap import log_agent_key_gaps  # noqa: PLC0415

    await log_agent_key_gaps()
    # #4738 — record on an open key change that this process has the new key.
    from app.services.agent_psk import note_configured_keys_at_startup  # noqa: PLC0415

    await note_configured_keys_at_startup()
    # Standard / well-known BGP communities (RFC 1997 / 7611 / 7999).
    # Idempotent; failure-tolerant.
    try:
        from app.services.bgp_communities import (  # noqa: PLC0415
            seed_standard_communities,
        )

        await seed_standard_communities()
    except Exception as exc:  # noqa: BLE001
        logger.debug("bgp_communities_seed_skipped", reason=str(exc))
    # Curated SD-WAN application catalog (Office365, Zoom, Slack,
    # GitHub, …). Idempotent; failure-tolerant.
    try:
        from app.services.applications import (  # noqa: PLC0415
            seed_builtin_applications,
        )

        await seed_builtin_applications()
    except Exception as exc:  # noqa: BLE001
        logger.debug("builtin_applications_seed_skipped", reason=str(exc))
    # Compliance-change alert rules — three disabled stubs (PCI /
    # HIPAA / internet-facing). Issue #105. Idempotent;
    # failure-tolerant. The seeder only inserts a row when no rule
    # of the matching ``rule_type + classification`` already exists,
    # so operators who toggled / customised one are never overridden.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_builtin_compliance_alert_rules,
        )

        await seed_builtin_compliance_alert_rules()
    except Exception as exc:  # noqa: BLE001
        logger.debug("compliance_alert_rules_seed_skipped", reason=str(exc))
    # Conformity policies — eight starter rows covering PCI / HIPAA /
    # internet-facing / SOC2 (issue #106). Disabled by default so
    # they don't burn cycles until the operator opts in.
    # Idempotent; failure-tolerant.
    try:
        from app.services.conformity import (  # noqa: PLC0415
            seed_builtin_conformity_policies,
        )

        await seed_builtin_conformity_policies()
    except Exception as exc:  # noqa: BLE001
        logger.debug("conformity_policies_seed_skipped", reason=str(exc))
    # Audit-chain-broken alert rule — singleton, enabled by default
    # (issue #73). Idempotent; if an operator has disabled it the
    # seeder doesn't re-flip the toggle.
    try:
        from app.services.alerts import seed_audit_chain_alert_rule  # noqa: PLC0415

        await seed_audit_chain_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("audit_chain_alert_rule_seed_skipped", reason=str(exc))
    # schema-behind-head alert rule — singleton, enabled by default
    # (issue #565). Fires when the Celery worker/beat finds the DB
    # schema behind the bundled Alembic head. Idempotent seed.
    try:
        from app.services.alerts import seed_schema_behind_head_alert_rule  # noqa: PLC0415

        await seed_schema_behind_head_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("schema_behind_head_alert_rule_seed_skipped", reason=str(exc))
    # acme-manual-renewal alert rule — singleton, enabled by default
    # (#1529). Fires when the ACME renewal sweep must skip a cert whose
    # issuance shape needs a person (manual DNS-01). Idempotent seed.
    try:
        from app.services.alerts import seed_acme_manual_renewal_alert_rule  # noqa: PLC0415

        await seed_acme_manual_renewal_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("acme_manual_renewal_alert_rule_seed_skipped", reason=str(exc))
    # Record the schema head this release runs at (#1227), so a later
    # rollback to it can be checked before the switch rather than after.
    # Only once the schema is at head; never blocks startup.
    try:
        from app.services.upgrades.schema_rollback import record_this_release  # noqa: PLC0415

        await record_this_release()
    except Exception as exc:  # noqa: BLE001
        logger.warning("release_schema_head_record_failed", error=str(exc))
    # cluster-upgrade-failed alert rule — singleton, enabled by default
    # (issue #296 Phase F). Fires when the rolling-upgrade orchestrator
    # flips a SystemUpgradeRun to ``state='failed'``.
    try:
        from app.services.upgrades.alerts import (  # noqa: PLC0415
            seed_cluster_upgrade_failed_alert_rule,
        )

        await seed_cluster_upgrade_failed_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("cluster_upgrade_failed_alert_rule_seed_skipped", reason=str(exc))
    # Firewall-apply-stalled alert rule — singleton, DISABLED by default
    # (issue #285 Phase 2d). Fires when a node's control-plane-rendered
    # firewall ruleset goes un-applied past a grace window. Idempotent.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_firewall_apply_stalled_alert_rule,
        )

        await seed_firewall_apply_stalled_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("firewall_apply_stalled_alert_rule_seed_skipped", reason=str(exc))
    # Agent config-apply-rejected alert rule — singleton, ENABLED by default
    # (issue #882). Fires when an agent reverts to its last-known-good config
    # because the one we sent would not apply. Idempotent.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_agent_config_rejected_alert_rule,
        )

        await seed_agent_config_rejected_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("agent_config_rejected_alert_rule_seed_skipped", reason=str(exc))
    # Agent push-spool-trimmed alert rule — singleton, ENABLED by default
    # (issue #1077). Silent unless an agent's outage spool hit its byte cap
    # and discarded data. Idempotent.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_agent_spool_trimmed_alert_rule,
        )

        await seed_agent_spool_trimmed_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("agent_spool_trimmed_alert_rule_seed_skipped", reason=str(exc))
    # DNS group memory-pressure alert rule — singleton, ENABLED by default
    # (issue #3551). Silent unless a BIND9 group's estimated named memory
    # nears its agents' limit. Idempotent.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_dns_memory_pressure_alert_rule,
        )

        await seed_dns_memory_pressure_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dns_memory_pressure_alert_rule_seed_skipped", reason=str(exc))
    # DNSSEC multi-signer alert rule — singleton, ENABLED by default
    # (issue #1762). Silent unless a signed zone sits on a group with more than
    # one DNS server, each signing with its own keys. Idempotent.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_dnssec_multi_signer_alert_rule,
        )

        await seed_dnssec_multi_signer_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dnssec_multi_signer_alert_rule_seed_skipped", reason=str(exc))
    # Uncoordinated DHCP scope alert rule — singleton, ENABLED by default
    # (issue #1110). Silent unless two servers already serve one scope
    # without coordinating. Idempotent.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_dhcp_scope_uncoordinated_alert_rule,
        )

        await seed_dhcp_scope_uncoordinated_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dhcp_scope_uncoordinated_alert_rule_seed_skipped", reason=str(exc))
    # Relay-VIP direct-socket alert rule — singleton, ENABLED by default
    # (issue #2899). Silent unless a MetalLB DHCP relay VIP fronts a group in
    # direct (raw socket) mode. Idempotent.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_dhcp_relay_vip_direct_socket_alert_rule,
        )

        await seed_dhcp_relay_vip_direct_socket_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dhcp_relay_vip_direct_socket_alert_rule_seed_skipped", reason=str(exc))
    # Stale blocklist feed alert rule — singleton, ENABLED by default
    # (issue #2313). Silent unless a feed list stopped refreshing. Idempotent.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_dns_blocklist_feed_stale_alert_rule,
        )

        await seed_dns_blocklist_feed_stale_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dns_blocklist_feed_stale_alert_rule_seed_skipped", reason=str(exc))
    # Stale DNS pool health alert rule — singleton, ENABLED by default
    # (issue #2312). Silent unless a pool's health checks stopped. Idempotent.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_dns_pool_health_stale_alert_rule,
        )

        await seed_dns_pool_health_stale_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dns_pool_health_stale_alert_rule_seed_skipped", reason=str(exc))
    # Secondary zone transfer alert rules — DISABLED by default (issue #4732).
    # The operator opts in and sets the thresholds. Idempotent.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_dns_secondary_alert_rules,
        )

        await seed_dns_secondary_alert_rules()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dns_secondary_alert_rules_seed_skipped", reason=str(exc))
    # Zone-transfer alert rules — DISABLED by default (issue #4495). Idempotent.
    try:
        from app.services.alerts import seed_dns_transfer_alert_rules  # noqa: PLC0415

        await seed_dns_transfer_alert_rules()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dns_transfer_alert_rules_seed_skipped", reason=str(exc))
    # Delegation health alert rule — DISABLED by default (issue #4736). Idempotent.
    try:
        from app.services.alerts import seed_dns_delegation_alert_rule  # noqa: PLC0415

        await seed_dns_delegation_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dns_delegation_alert_rule_seed_skipped", reason=str(exc))
    # The ``log_forward_dropping`` rule (#4545) is NOT seeded here either: it is
    # inserted once by migration e5a2c8d4f7b1, so deleting it is final.
    # The ``secret_expiring`` rule (#2138) is NOT seeded here: it is inserted
    # once by migration c8e2a5f71d39, so an operator who deletes it keeps it
    # deleted. A startup seed would re-create it on every restart.
    # Agent daemon-not-serving alert rule — singleton, ENABLED by default
    # (issue #1067). Fires when an agent has reported a daemon that is not
    # ``ok`` for longer than a bundle normally takes to arrive. Idempotent.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_agent_daemon_degraded_alert_rule,
        )

        await seed_agent_daemon_degraded_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("agent_daemon_degraded_alert_rule_seed_skipped", reason=str(exc))
    # #1111 — the mirror image: the control plane could not RENDER a DNS
    # agent's bundle. Singleton, ENABLED by default. Idempotent.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_agent_bundle_render_failed_alert_rule,
        )

        await seed_agent_bundle_render_failed_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("agent_bundle_render_failed_alert_rule_seed_skipped", reason=str(exc))
    # #1232 — a DNS record change an agent gave up on after every retry.
    # Singleton, ENABLED by default. Idempotent.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_dns_record_op_failed_alert_rule,
        )

        await seed_dns_record_op_failed_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dns_record_op_failed_alert_rule_seed_skipped", reason=str(exc))
    # The ``dns_agent_duplicate_instance`` rule (#2044) is NOT seeded here: it
    # is inserted once by migration f4c2a8e61b93, so an operator who deletes
    # it keeps it deleted (the #2138 pattern). Its DHCP twin,
    # ``dhcp_agent_duplicate_instance`` (#3143), is seeded the same way, by
    # migration 833ee80c8c6b.
    # Node resource-pressure (PSI) alert rule — singleton, ENABLED by default
    # (issue #983 Phase 2). Cannot fire on a kubelet below 1.36, which reports
    # no PSI at all, so enabling it everywhere is silent until it is real.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_appliance_disk_health_alert_rules,
            seed_appliance_disk_usage_alert_rule,
            seed_appliance_heartbeat_alert_rule,
            seed_appliance_storage_alert_rule,
            seed_cluster_dns_alert_rule,
            seed_node_pressure_alert_rule,
            seed_postgres_instance_alert_rule,
        )

        await seed_node_pressure_alert_rule()
        await seed_cluster_dns_alert_rule()
        # Storage redundancy (#999 Part A) — cannot fire on an appliance
        # with no arrays, or on a supervisor too old to report them.
        await seed_appliance_storage_alert_rule()
        # /var filling (#2240): silent below 80%, and on a supervisor that
        # does not report /var.
        await seed_appliance_disk_usage_alert_rule()
        # Disk SMART / wear (#4731) — seeded DISABLED.
        await seed_appliance_disk_health_alert_rules()
        # Silent supervisor (#2259) — cannot fire with no appliances.
        await seed_appliance_heartbeat_alert_rule()
        # PostgreSQL instance not Ready / not streaming (#2856) — inert off
        # the appliance and on a healthy cluster.
        await seed_postgres_instance_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("node_pressure_alert_rule_seed_skipped", reason=str(exc))
    # DHCP packet-loss alert rule — singleton, ENABLED by default (issue
    # #980). Reads counters every Kea agent reports unconditionally; a server
    # whose agent is too old to report them is skipped, not alarmed on, so
    # enabling it everywhere is silent until it is real. Idempotent.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_dhcp_packets_dropped_alert_rule,
        )

        await seed_dhcp_packets_dropped_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dhcp_packets_dropped_alert_rule_seed_skipped", reason=str(exc))
    # DHCP DISCOVER-flood alert rule — singleton, DISABLED by default (issue
    # #4737). Reads the per-source counts of the agent's opt-in DISCOVER
    # watch; discoverable in the Alerts UI. Idempotent.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_dhcp_discover_flood_alert_rule,
        )

        await seed_dhcp_discover_flood_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dhcp_discover_flood_alert_rule_seed_skipped", reason=str(exc))
    # DNS query-anomaly alert rules — NXDOMAIN-spike + query-rate-spike,
    # singletons, DISABLED by default (issue #371). Discoverable in the
    # Alerts UI; fire only on agent-based BIND9 installs with metric data.
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_dns_query_anomaly_alert_rules,
        )

        await seed_dns_query_anomaly_alert_rules()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dns_query_anomaly_alert_rule_seed_skipped", reason=str(exc))
    # IP-reconciliation hygiene alert rules — free-but-responding /
    # stale-reservation / unknown-MAC-in-static-range, DISABLED by default
    # (issue #369). Fire only on installs running subnet discovery.
    try:
        from app.services.alerts import seed_ip_hygiene_alert_rules  # noqa: PLC0415

        await seed_ip_hygiene_alert_rules()
    except Exception as exc:  # noqa: BLE001
        logger.debug("ip_hygiene_alert_rule_seed_skipped", reason=str(exc))
    # Rogue DHCP server alert rule — singleton, DISABLED by default (issue
    # #370). Fires only on segments running the agent's active DHCP probe.
    try:
        from app.services.alerts import seed_rogue_dhcp_alert_rule  # noqa: PLC0415

        await seed_rogue_dhcp_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("rogue_dhcp_alert_rule_seed_skipped", reason=str(exc))
    # Rogue IPv6 RA alert rule — singleton, DISABLED by default (issue #524).
    # Fires only on segments running the agent's passive RA sniffer.
    try:
        from app.services.alerts import seed_rogue_ra_alert_rule  # noqa: PLC0415

        await seed_rogue_ra_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("rogue_ra_alert_rule_seed_skipped", reason=str(exc))
    # Wake-on-LAN verify-failed alert rule — singleton, DISABLED by default
    # (issue #596). Fires only for schedules that arm post-wake verify.
    try:
        from app.services.alerts import seed_wol_wake_failed_alert_rule  # noqa: PLC0415

        await seed_wol_wake_failed_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("wol_wake_failed_alert_rule_seed_skipped", reason=str(exc))
    # New-device (arpwatch) alert rule — singleton, DISABLED by default (issue
    # #459). Fires on never-before-seen MACs once new-device watch is on.
    try:
        from app.services.alerts import seed_new_mac_seen_alert_rule  # noqa: PLC0415

        await seed_new_mac_seen_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("new_mac_seen_alert_rule_seed_skipped", reason=str(exc))
    # TLS certificate monitoring alert rules — four, DISABLED by default
    # (issue #118). Opt-in once the operator adds probe targets.
    try:
        from app.services.alerts import seed_tls_cert_alert_rules  # noqa: PLC0415

        await seed_tls_cert_alert_rules()
    except Exception as exc:  # noqa: BLE001
        logger.debug("tls_cert_alert_rules_seed_skipped", reason=str(exc))
    # Certificate Transparency watch rule — DISABLED by default (#4735).
    try:
        from app.services.alerts import seed_ct_watch_alert_rule  # noqa: PLC0415

        await seed_ct_watch_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("ct_watch_alert_rule_seed_skipped", reason=str(exc))
    # BGP prefix-hijack alert rules — two, DISABLED by default (issue
    # #527). Fire only once BGP monitoring (bgp_monitoring_enabled) is on
    # and the operator has curated tracked prefixes.
    try:
        from app.services.alerts import seed_bgp_hijack_alert_rules  # noqa: PLC0415

        await seed_bgp_hijack_alert_rules()
    except Exception as exc:  # noqa: BLE001
        logger.debug("bgp_hijack_alert_rules_seed_skipped", reason=str(exc))
    # BGP Looking Glass troubleshooting alert rules — six, DISABLED by
    # default (issue #566 Phase 5). Fire only once peers are configured
    # (session_down / rpki_invalid_route / route_flap / a peer's own
    # feed) and, for unexpected_origin / more_specific, at least one
    # BGPTrackedPrefix owned-prefix row exists via the #527 UI; for
    # missing_advertisement, at least one Subnet has
    # bgp_should_advertise=true.
    try:
        from app.services.alerts import seed_bgp_lg_alert_rules  # noqa: PLC0415

        await seed_bgp_lg_alert_rules()
    except Exception as exc:  # noqa: BLE001
        logger.debug("bgp_lg_alert_rules_seed_skipped", reason=str(exc))
    # DNSBL / RBL reputation catalog + alert rule (issue #528). The catalog
    # seeds the curated blocklists as platform rows (all disabled); the
    # ip_blocklisted alert rule seeds disabled. No off-prem calls at seed time.
    try:
        from app.services.dnsbl import seed_dnsbl_catalog  # noqa: PLC0415

        await seed_dnsbl_catalog()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dnsbl_catalog_seed_skipped", reason=str(exc))
    try:
        from app.services.alerts import seed_ip_blocklisted_alert_rule  # noqa: PLC0415

        await seed_ip_blocklisted_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("ip_blocklisted_alert_rule_seed_skipped", reason=str(exc))
    try:
        from app.services.alerts import seed_restore_drill_failed_alert_rule  # noqa: PLC0415

        await seed_restore_drill_failed_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("restore_drill_alert_rule_seed_skipped", reason=str(exc))
    # Scheduled-backup failed / stale alert rules (#1262), ENABLED. Silent
    # until a backup target has a schedule.
    try:
        from app.services.alerts import seed_backup_alert_rules  # noqa: PLC0415

        await seed_backup_alert_rules()
    except Exception as exc:  # noqa: BLE001
        logger.debug("backup_alert_rules_seed_skipped", reason=str(exc))
    try:
        from app.services.alerts import (  # noqa: PLC0415
            seed_change_request_pending_alert_rule,
        )

        await seed_change_request_pending_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("change_request_pending_alert_rule_seed_skipped", reason=str(exc))
    try:
        from app.services.alerts import seed_dns_tunneling_alert_rule  # noqa: PLC0415

        await seed_dns_tunneling_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dns_tunneling_alert_rule_seed_skipped", reason=str(exc))
    try:
        from app.services.alerts import seed_dns_beaconing_alert_rule  # noqa: PLC0415

        await seed_dns_beaconing_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dns_beaconing_alert_rule_seed_skipped", reason=str(exc))
    try:
        from app.services.alerts import seed_dns_dga_alert_rule  # noqa: PLC0415

        await seed_dns_dga_alert_rule()
    except Exception as exc:  # noqa: BLE001
        logger.debug("dns_dga_alert_rule_seed_skipped", reason=str(exc))
    # Appliance Web UI cert bootstrap (issue #134, Phase 4b.5). On
    # appliance installs without an active row in appliance_certificate,
    # generate a self-signed default + deploy it to /etc/nginx/certs
    # so the frontend container has something to serve from the very
    # first HTTPS hit. No-op on plain Docker / K8s deploys (gated on
    # settings.appliance_mode). Failure-tolerant — the appliance must
    # still come up on a non-TLS path even if cert bootstrap fails.
    try:
        from app.services.appliance.bootstrap import ensure_self_signed_cert  # noqa: PLC0415

        await ensure_self_signed_cert()
    except Exception as exc:  # noqa: BLE001
        logger.warning("appliance_self_signed_bootstrap_failed", error=str(exc))
    # Backfill enclosing IPBlocks for any pre-existing multicast
    # groups (issue #126 — IPAM-side rendering). Idempotent; only
    # creates blocks where missing. Cheap enough to run on every
    # boot since it's a single pass over ``multicast_group``.
    try:
        from app.db import AsyncSessionLocal  # noqa: PLC0415
        from app.services.multicast.auto_block import (  # noqa: PLC0415
            backfill_blocks_for_existing_groups,
        )

        async with AsyncSessionLocal() as session:
            n = await backfill_blocks_for_existing_groups(session)
        if n > 0:
            logger.info("multicast_blocks_backfilled", created=n)
    except Exception as exc:  # noqa: BLE001
        logger.debug("multicast_block_backfill_skipped", reason=str(exc))
    # Demo-mode lockdown — force the restricted feature modules off,
    # which stops the integration beat reconcilers (they gate on the
    # module, #2196). Idempotent; failure-tolerant. The PATCH
    # endpoint refuses to re-enable any restricted module while
    # ``DEMO_MODE=1`` is in effect (see app.core.demo_mode).
    if settings.demo_mode:
        try:
            from app.core.demo_mode import (  # noqa: PLC0415
                DEMO_RESTRICTED_MODULES,
            )
            from app.db import AsyncSessionLocal  # noqa: PLC0415
            from app.services import feature_modules as fm_svc  # noqa: PLC0415

            async with AsyncSessionLocal() as session:
                for module_id in DEMO_RESTRICTED_MODULES:
                    if not fm_svc.is_known(module_id):
                        continue
                    await fm_svc.set_module_enabled(session, module_id, False, user_id=None)
                await session.commit()
            fm_svc.invalidate_cache()
            logger.info(
                "demo_mode_lockdown_applied",
                restricted_modules=sorted(DEMO_RESTRICTED_MODULES),
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("demo_mode_lockdown_skipped", reason=str(exc))

    # #2196 — bring the derived ``PlatformSettings.integration_*_enabled``
    # copy in line with the feature modules that own those switches. An
    # install upgraded from a build where the two drifted (a module turned on
    # before the settings row existed; Fortinet / Meraki never mirrored) is
    # corrected here. Nothing in the app reads the columns any more, so this
    # is housekeeping, not a gate: idempotent, failure-tolerant.
    try:
        from app.db import AsyncSessionLocal  # noqa: PLC0415
        from app.services import feature_modules as fm_svc  # noqa: PLC0415

        async with AsyncSessionLocal() as session:
            if await fm_svc.sync_integration_settings_mirror(session):
                await session.commit()
                logger.info("integration_settings_mirror_reconciled")
    except Exception as exc:  # noqa: BLE001
        logger.warning("integration_settings_mirror_reconcile_skipped", reason=str(exc))

    # #272 Phase 7c — periodic self-signed cert SAN reconcile. On a
    # multi-node appliance control plane the shared Web UI cert must
    # cover every cluster member's hostname + node IP (and the VIP), so
    # the UI validates on any node. This loop grows the self-signed cert
    # as nodes join (no-op on operator-uploaded certs + once converged).
    # All api replicas run it; a Postgres advisory lock + coverage check
    # keep it to one cheap query per tick + a single regenerate per
    # membership change. Appliance-mode only.
    cert_reconcile_task: asyncio.Task[None] | None = None
    cert_deploy_task: asyncio.Task[None] | None = None
    if settings.appliance_mode:

        async def _cert_reconcile_loop() -> None:
            from app.services.appliance.bootstrap import (  # noqa: PLC0415
                reconcile_cluster_cert_sans,
            )

            while True:
                try:
                    await asyncio.sleep(90)
                    result = await reconcile_cluster_cert_sans()
                    if result.get("status") == "regenerated":
                        logger.info("appliance_cluster_cert_reconciled", **result)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    logger.warning("appliance_cert_reconcile_failed", error=str(exc))

        cert_reconcile_task = asyncio.create_task(_cert_reconcile_loop())

        # #1895 — the Celery worker cannot patch the TLS Secret, so a
        # Let's Encrypt cert it issues / renews is deployed here: on a
        # Redis wake from the worker, and on a 60 s tick as the safety net
        # for a missed wake (or an api that was down when it fired).
        async def _cert_deploy_loop() -> None:
            from app.core.agent_wake import (  # noqa: PLC0415
                APPLIANCE_CERT_DEPLOY,
                WakeResult,
                wake_subscription,
            )
            from app.db import AsyncSessionLocal  # noqa: PLC0415
            from app.services.appliance.bootstrap import (  # noqa: PLC0415
                retry_bootstrap_if_no_active_cert,
                sync_active_cert_to_secret,
            )
            from app.services.appliance.tls_pins import (  # noqa: PLC0415
                publish_served_certs,
            )

            while True:
                try:
                    async with wake_subscription([APPLIANCE_CERT_DEPLOY]) as sub:
                        result = await sub.wait(60.0)
                    if result is WakeResult.UNAVAILABLE:
                        await asyncio.sleep(30)  # Redis down: tick-only
                    out = await sync_active_cert_to_secret()
                    # #7255 — keep the copy this cluster's own supervisors read
                    # in step with what is served.
                    async with AsyncSessionLocal() as db:
                        published = await publish_served_certs(db)
                    if published not in ("published", "current", "no-certs"):
                        logger.warning("appliance_served_certs_unpublished", reason=published)
                    if out.get("status") == "no-active-cert":
                        # The startup bootstrap lost the reconcile lock to a
                        # sibling and nothing else issues the first cert (#4442).
                        await retry_bootstrap_if_no_active_cert()
                    elif out.get("status") not in ("in-sync", "locked", "no-active-cert"):
                        logger.info("appliance_cert_deploy_sync", **out)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    logger.warning("appliance_cert_deploy_sync_failed", error=str(exc))
                    await asyncio.sleep(30)

        cert_deploy_task = asyncio.create_task(_cert_deploy_loop())

    # #2868 — orphan sweep of THIS pod's pcaps directory. A capture file
    # sits on the node (hostPath) or in the pod (no hostPath) that wrote
    # it, while delete / prune unlink only where they happen to run, so a
    # file held elsewhere outlives its row. The api writes appliance-vantage
    # uploads; the worker runs its own pass for the captures it writes
    # (``start_worker_sweep``). Not appliance-gated: the sweep only deletes
    # files no packet_capture row names, which is correct on every shape.
    async def _pcap_orphan_loop() -> None:
        from app.db import AsyncSessionLocal  # noqa: PLC0415
        from app.services.pcap.orphan_sweep import (  # noqa: PLC0415
            INITIAL_DELAY_SECONDS,
            SWEEP_INTERVAL_SECONDS,
            sweep_orphans,
        )

        await asyncio.sleep(INITIAL_DELAY_SECONDS)
        while True:
            try:
                async with AsyncSessionLocal() as sweep_db:
                    await sweep_orphans(sweep_db)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.warning("pcap_orphan_sweep_failed", where="api", error=str(exc))
            await asyncio.sleep(SWEEP_INTERVAL_SECONDS)

    pcap_orphan_task: asyncio.Task[None] = asyncio.create_task(_pcap_orphan_loop())

    # #6716 — what the start built (modules, models, routes: over a million
    # objects) stays until the process ends. Leave it out of the garbage
    # collector: a full collection holds the event loop, for more than a
    # second on a slow machine, and would walk all of it each time.
    gc.collect()
    gc.freeze()

    yield
    _shutdown.request_shutdown()

    if cert_reconcile_task is not None:
        cert_reconcile_task.cancel()
        with suppress(asyncio.CancelledError):
            await cert_reconcile_task
    if cert_deploy_task is not None:
        cert_deploy_task.cancel()
        with suppress(asyncio.CancelledError):
            await cert_deploy_task
    pcap_orphan_task.cancel()
    with suppress(asyncio.CancelledError):
        await pcap_orphan_task
    from app.services import after_commit_dispatch, log_stream_forward  # noqa: PLC0415

    await log_stream_forward.shutdown()
    await after_commit_dispatch.shutdown()
    from app.db import dispose_probe_engine  # noqa: PLC0415

    await dispose_probe_engine()
    logger.info("shutdown", service="api")


_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


def _client_request_id(value: str | None) -> str | None:
    """A caller's ``X-Request-ID``, when it is safe to log and echo.

    Only a short id of plain characters is kept — it goes into every log
    line and back out as a response header — and anything else is dropped
    rather than truncated, since a truncated id would no longer match the
    caller's. ``fullmatch``, not ``match``: ``$`` also matches before a
    trailing newline.
    """
    if value and _REQUEST_ID_RE.fullmatch(value):
        return value
    return None


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Attach a request_id to structlog context for every request.

    ``request_id`` is ALWAYS generated here. It is what the log lines, the
    Diagnostics row and ``audit_log.request_id`` carry (#1245), and the audit
    column sits inside the tamper-evidence hash: an id the caller chose would
    let a caller make its audit rows claim another request's id. A caller's
    own ``X-Request-ID`` is kept as ``client_request_id`` on the log lines,
    which is how a report quoting it finds the ``request_id``, and it is what
    the response echoes back, so a caller still gets its own id (#1201).
    """

    async def dispatch(self, request: Request, call_next: object) -> Response:
        request_id = str(uuid.uuid4())
        client_request_id = _client_request_id(request.headers.get("X-Request-ID"))
        # For the unhandled-exception handler (#1201): it runs in Starlette's
        # ServerErrorMiddleware, outside this one, so neither the header set
        # below nor this frame's locals reach its response. ``request.state``
        # lives on the ASGI scope, which that handler's Request shares.
        request.state.request_id = request_id
        request.state.client_request_id = client_request_id
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(request_id=request_id, service="api")
        if client_request_id:
            structlog.contextvars.bind_contextvars(client_request_id=client_request_id)
        response: Response = await call_next(request)  # type: ignore[arg-type]
        response.headers["X-Request-ID"] = client_request_id or request_id
        return response


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_title,
        description="Open-source DDI — DNS, DHCP, and IP Address Management",
        # #903 — the RUNNING version, not a literal. This was hardcoded
        # ``"0.1.0"`` while ``settings.version`` (from the ``VERSION`` env var
        # the compose file and Helm chart both already set) carried the real
        # one, so ``/api/docs`` and ``/api/openapi.json`` misreported every
        # deployment since the first release. It matters more now that the
        # document is published as a release asset and used to generate
        # clients: a spec that always claims 0.1.0 cannot be pinned against.
        # Falls back to ``"dev"`` for unversioned local builds, same as every
        # other consumer of ``settings.version``. The ``or`` is load-bearing:
        # pydantic-settings honours an EMPTY ``VERSION`` (so ``settings.version``
        # becomes ``""`` rather than defaulting), and FastAPI asserts on a falsy
        # version in ``__init__`` — which would turn a harmless misconfiguration
        # into an api container that dies at import with a bare AssertionError,
        # before logging is even configured.
        version=settings.version or "dev",
        # /api/docs and /api/redoc are registered by install_api_docs()
        # below, with their assets served by the api (#1157). FastAPI's own
        # pages load them from a CDN, which the web tier's CSP refuses.
        docs_url=None,
        redoc_url=None,
        # #2935 — /api/openapi.json is served by install_api_docs() too, to
        # signed-in callers only. FastAPI's own route would serve the whole
        # API surface and the exact version to anyone. ``app.openapi()`` is
        # unaffected, so the release asset (#903) is generated as before.
        openapi_url=None,
        lifespan=lifespan,
    )

    # Middleware (outermost first). Note Starlette wraps in REVERSE add
    # order: the LAST-added middleware runs outermost. So the request
    # flows in as RequestBodyLimit → TrustedProxy → RequestOrigin →
    # TrustedHost → CORS →
    # Prometheus → Maintenance → RequestContext, and the response unwinds
    # the other way.
    app.add_middleware(RequestContextMiddleware)

    # Maintenance mode (issue #57). Added AFTER RequestContextMiddleware so
    # it sits OUTSIDE it in the add list but — given the reverse wrap —
    # runs just before RequestContext on the way in; that's fine, the 503
    # short-circuit doesn't need request_id bound. Mutating requests are
    # 503'd while maintenance is on (superadmin + exempt-path bypass);
    # reads + the maintenance-off common case pass through with no DB hit.
    app.add_middleware(MaintenanceModeMiddleware)

    if settings.prometheus_metrics_enabled:
        app.add_middleware(PrometheusMiddleware)

    # CORS — origins come from ``CORS_ORIGINS`` (comma-separated; default
    # "*"). With a wildcard we MUST NOT enable credentials: Starlette
    # would otherwise reflect the request Origin back with
    # Access-Control-Allow-Credentials: true, effectively trusting every
    # site. The API authenticates via the Bearer Authorization header
    # (not cookies), so wildcard-without-credentials is correct + safe.
    # When the operator pins explicit origins we enable credentials for
    # them (future cookie-based flows / withCredentials fetches).
    #
    # SECURITY (#400 / M6): ``cors_origins_list`` collapses to ``["*"]``
    # whenever a wildcard is present — even mixed with explicit origins
    # ("*,https://app.example.com"). So ``allow_credentials`` below can
    # never be True while any wildcard is in play; the dangerous
    # "reflect every Origin + send credentials" combo is impossible.
    _cors_origins = settings.cors_origins_list
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,
        allow_credentials=_cors_origins != ["*"],
        allow_methods=["*"],
        allow_headers=["*"],
        # Custom response headers the browser must be allowed to read via
        # fetch(). ``X-Total-Count`` backs server-side pagination on the IPAM
        # address list + cross-subnet search (issues #517 / #520);
        # ``X-Adoption-Required`` marks the cloud-driver adoption 409 so the
        # scope modal can offer an adopt-and-retry instead of the generic
        # error (#865). Without this the header is present on the wire but
        # the JS layer can't read it under CORS — for a cross-origin
        # frontend the feature would silently degrade to the dead end it
        # fixes. ``X-Stepup-Required`` marks a 403 that wants the operator
        # step-up, so a dialog can prompt and resubmit (#1412).
        # ``X-Provider-Copies-Kept`` is what a permanent delete says about
        # zones left at a DNS provider (#7180).
        expose_headers=[
            "X-Total-Count",
            "X-Result-Truncated",
            "X-Adoption-Required",
            "X-Stepup-Required",
            "X-Provider-Copies-Kept",
        ],
    )

    # SECURITY (#400 / L3): Host-header allow-list. Added LAST so — given
    # Starlette's reverse wrap — it runs OUTERMOST and rejects a forged /
    # unexpected Host header (Host-header injection, DNS-rebinding, cache
    # poisoning) before any other middleware or handler sees the request.
    # Default ``["*"]`` accepts any host so existing reverse-proxy /
    # appliance deploys are unaffected; operators set TRUSTED_HOSTS to
    # lock the API to their real hostnames. (TrustedHostMiddleware
    # short-circuits ``["*"]`` so there's no per-request cost when open.)
    app.add_middleware(
        LoggingTrustedHostMiddleware,
        allowed_hosts=settings.trusted_hosts_list,
    )

    # #6076 — remember the caller's address and user agent for the audit rows
    # the request writes. Added before TrustedProxy so it runs just inside it
    # and reads the resolved address.
    app.add_middleware(RequestOriginMiddleware)

    # #1221 — resolve the client address and scheme from X-Real-IP /
    # X-Forwarded-Proto ONLY when the TCP peer is a trusted proxy. Added after
    # TrustedHost so it runs outermost: everything below (request id, the
    # login throttle, audit rows, the refresh cookie's Secure flag) sees the
    # resolved values. uvicorn runs with --no-proxy-headers for this to see
    # the real peer (backend/Dockerfile).
    app.add_middleware(TrustedProxyMiddleware, trusted=settings.trusted_proxy_networks)

    # #2780 — cap every request body. Added last so it runs outermost: an
    # oversized body is refused (413) before any other middleware, route or
    # dependency reads a byte of it. See app.core.body_limit.
    app.add_middleware(RequestBodyLimitMiddleware, max_bytes=settings.max_request_body_bytes)

    # Routes
    app.include_router(health_router)
    # Unauthenticated ACME http-01 well-known endpoint (issue #438 Phase 4),
    # mounted at root so the public CA can fetch it anonymously.
    app.include_router(acme_well_known_router)
    # HELD (RFC 5985) at the application root, not under /api/v1: a HELD
    # client is configured with a whole URL and the protocol names this
    # path. Module-gated like the JSON surface; the third-party route is
    # permission-gated on its own dependency and the self-query route is
    # unauthenticated by design and off by default (#972).
    app.include_router(
        e911_held_router,
        dependencies=[Depends(require_module("network.e911"))],
    )
    app.include_router(api_v1_router, prefix="/api/v1")
    # The interactive API docs, with self-hosted assets (#1157).
    install_api_docs(app)

    if settings.prometheus_metrics_enabled:
        app.add_route("/metrics", metrics_endpoint)

    # Transient-DB-connection handler (issue #117). When a backup
    # restore disposes the engine + ``pg_terminate_backend``s every
    # connection, requests that had ALREADY checked one out get
    # their underlying socket killed mid-flight. ``pool_pre_ping``
    # only fires at checkout, so it can't recover those — they
    # surface as ``InterfaceError: cannot call PreparedStatement
    # .fetch(): the underlying connection is closed`` (or
    # ``OperationalError`` for similar pool-level failures).
    #
    # Same self-healing logic applies: the very next request from
    # the same caller will go through pool_pre_ping and succeed.
    # Convert to a clean 503 + ``Retry-After: 1`` so agent
    # long-polls back off and retry instead of cascading the
    # failure into the diagnostics surface.
    #
    # Registered BEFORE the broader Exception handler so connection-
    # closed errors take this path and skip the unhandled-exception
    # capture (they're transient noise, not real bugs).
    from sqlalchemy.exc import (  # noqa: PLC0415
        InterfaceError as SAInterfaceError,
    )
    from sqlalchemy.exc import (
        OperationalError as SAOperationalError,
    )

    from app.services.appliance.ca import ApplianceCAKeyUnreadable  # noqa: PLC0415

    @app.exception_handler(StarletteHTTPException)
    async def _http_exception_audited(request: Request, exc: StarletteHTTPException) -> Response:
        """The stock HTTPException response, plus (#3644) a ``denied`` audit row
        for a 403 decided inside a handler, which writes none of its own. The
        row is skipped when a gate or ``refuse_and_audit`` already wrote one.
        A refused agent or supervisor credential (401 / 403 / 404) is
        recorded here too, with repeats folded."""
        if isinstance(exc, AgentAuthRefused):
            await audit_agent_refusal(request, exc)
        elif exc.status_code == 403:
            await audit_unrecorded_denial(request, exc.detail)
        return await http_exception_handler(request, exc)

    @app.exception_handler(ApplianceCAKeyUnreadable)
    async def _appliance_ca_key_unreadable(
        request: Request, exc: ApplianceCAKeyUnreadable
    ) -> Response:
        """#5169: a stored CA key that no longer decrypts is an operator
        problem with a documented recovery, not a 500."""
        from fastapi.responses import JSONResponse  # noqa: PLC0415

        return JSONResponse(status_code=409, content={"detail": exc.detail()})

    @app.exception_handler(SAInterfaceError)
    @app.exception_handler(SAOperationalError)
    async def _transient_db_connection(request: Request, exc: Exception) -> Response:
        from fastapi.responses import JSONResponse  # noqa: PLC0415

        text = str(exc).lower()
        is_connection_closed = (
            "connection is closed" in text
            or "connection was closed" in text
            or "connection lost" in text
            or "server closed the connection unexpectedly" in text
        )
        if not is_connection_closed:
            from app.core.dependency_down import (  # noqa: PLC0415
                dependency_down_response,
                is_dependency_down,
            )

            # A disconnect SQLAlchemy flagged (``connection_invalidated``) or
            # the old primary's "shutting down" during a failover (#3017),
            # in words this message match does not know: the same 503 every
            # other dependency-down path answers.
            if is_dependency_down(exc):
                return dependency_down_response(request.method, request.url.path, exc, logger)
            # Some other InterfaceError — let it fall through to
            # the unhandled-exception path so it gets captured.
            raise exc
        logger.info(
            "db_connection_closed_transient",
            method=request.method,
            path=request.url.path,
            error=str(exc)[:200],
        )
        return JSONResponse(
            status_code=503,
            content={
                "detail": (
                    "Database connection was closed mid-request "
                    "(likely a backup restore in progress). Retry."
                )
            },
            headers={"Retry-After": "1"},
        )

    # A dependency that did not answer (issue #1083). asyncpg raises the
    # bare ``TimeoutError`` for a connect or a command that ran past the
    # ``connect_args`` bounds db.py sets (5 s / 30 s), and SQLAlchemy's
    # asyncpg adapter re-raises anything that is not an asyncpg error class
    # untranslated — so the handler above never sees it. During a CNPG
    # failover (the primary's node partitioned or lost) every request whose
    # session lookup or query needed a fresh connection answered ``500
    # Internal Server Error`` for the 60-90 s the promotion took, beside the
    # 503s the connection-closed shape of the same outage already got, and a
    # client could not tell the failover from a bug. A dependency that did
    # not answer in time is the 503 case: same Retry-After. The same holds
    # for the connect a fresh checkout makes while the new primary's socket
    # is not yet listening (``ConnectionError``) and for the pool's own
    # checkout timeout (``sqlalchemy.exc.TimeoutError`` — every pooled
    # connection parked on a dead peer).
    #
    # Not captured to the diagnostics surface on purpose: the capture opens
    # a database session, and during the outage that is another 5 s connect
    # timeout in front of the 503. The warning line carries the route.
    from kombu.exceptions import OperationalError as BrokerOperationalError  # noqa: PLC0415
    from sqlalchemy.exc import PendingRollbackError as SAPendingRollbackError  # noqa: PLC0415
    from sqlalchemy.exc import TimeoutError as SAPoolTimeoutError  # noqa: PLC0415

    from app.core.dependency_down import (  # noqa: PLC0415
        dependency_down_response,
        first_leaf,
        is_dependency_down,
        is_only_dependency_down,
    )

    # The classification (timeouts, connection errors, the pool checkout
    # timeout, network-unreachable OSErrors by errno, an invalidated-connection
    # PendingRollbackError) lives in ``app.core.dependency_down`` so the
    # maintenance-mode middleware and ``get_db``'s cleanup, which run outside
    # these handlers, agree with it (#3017).
    async def _dependency_down_response(request: Request, exc: BaseException) -> Response:
        response: Response = dependency_down_response(request.method, request.url.path, exc, logger)
        # #6152 — a change that timed out on a row a running DHCP import holds
        # is not a database fault, and is told so.
        leaf = first_leaf(exc)
        if request.method not in ("GET", "HEAD", "OPTIONS") and isinstance(leaf, TimeoutError):
            from app.services.dns import zone_delete_hold  # noqa: PLC0415

            # #6259 — nor is a wait for a zone a large address delete holds.
            if detail := await zone_delete_hold.zone_delete_hold_detail(leaf):
                from fastapi.responses import JSONResponse  # noqa: PLC0415

                # An agent sends a report again after a 503. Any 4xx it does not
                # know is a verdict on the report, and it drops the whole batch.
                from_agent = request.url.path.startswith(
                    ("/api/v1/dhcp/agents", "/api/v1/dns/agents", "/api/v1/appliance/supervisor")
                )
                return JSONResponse(
                    status_code=503 if from_agent else 423,
                    content={"detail": detail},
                    headers={"Retry-After": zone_delete_hold.RETRY_AFTER_S},
                )

            from app.services.dhcp_import.runs import import_hold_detail  # noqa: PLC0415

            if detail := await import_hold_detail(leaf):
                from fastapi.responses import JSONResponse  # noqa: PLC0415

                return JSONResponse(
                    status_code=503,
                    content={"detail": detail},
                    headers={"Retry-After": "30"},
                )
        return response

    @app.exception_handler(TimeoutError)
    @app.exception_handler(ConnectionError)
    @app.exception_handler(SAPoolTimeoutError)
    @app.exception_handler(BrokerOperationalError)
    async def _dependency_unavailable(request: Request, exc: Exception) -> Response:
        return await _dependency_down_response(request, exc)

    # A plain OSError is dependency-down only for an unreachable host or
    # network (EHOSTUNREACH / ENETUNREACH are not ConnectionError subclasses)
    # AND only when the database driver raised it; any other OSError, a disk
    # error or an outbound call's unreachable target, re-raises to the 500
    # path it had before #3017.
    @app.exception_handler(OSError)
    async def _dependency_unavailable_oserror(request: Request, exc: OSError) -> Response:
        if not is_dependency_down(exc):
            raise exc
        return await _dependency_down_response(request, exc)

    # A session whose connection was invalidated mid-request. Only that shape;
    # the flush-failure PendingRollbackError is a logic error and re-raises.
    @app.exception_handler(SAPendingRollbackError)
    async def _dependency_unavailable_pending_rollback(
        request: Request, exc: SAPendingRollbackError
    ) -> Response:
        if not is_dependency_down(exc):
            raise exc
        return await _dependency_down_response(request, exc)

    # The same errors sometimes arrive WRAPPED. SQLAlchemy's asyncpg driver
    # runs the connection on an anyio task group, so they can surface as an
    # ``ExceptionGroup`` rather than bare (observed on ``GET
    # /appliance/cluster/health``). A group whose leaves are ALL dependency-down
    # is the same 503; a group carrying anything else re-raises unchanged so a
    # real bug still reaches the 500 path and the diagnostics capture.
    @app.exception_handler(ExceptionGroup)
    async def _dependency_unavailable_group(request: Request, exc: ExceptionGroup) -> Response:
        if not is_only_dependency_down(exc):
            raise exc
        return await _dependency_down_response(request, exc)

    from sqlalchemy.exc import DBAPIError as SADBAPIError  # noqa: PLC0415
    from sqlalchemy.exc import IntegrityError as SAIntegrityError  # noqa: PLC0415

    from app.core.integrity_errors import (  # noqa: PLC0415
        FOREIGN_KEY_VIOLATION,
        classify_foreign_key_violation,
        extract_detail,
        unique_violation_constraint,
        unique_violation_message,
    )

    # A unique violation (SQLSTATE 23505) is the data conflicting.
    #
    # NOT NULL (23502) and CHECK (23514) violations are OUR code being wrong,
    # and answering 409 would blame the client for a server bug — worse, it
    # would hide it: a 4xx is invisible to the conformance fuzz's no-5xx
    # assertion. That is not hypothetical here. Item 3 of the change that
    # added this handler was a NOT NULL violation (the delete denial path
    # writing an AuditLog without resource_display); a blanket handler would
    # answer 409 for it, and the suite that caught it would sail straight
    # past the regression. A handler must not blind the test that guards the
    # bug class it sits on.
    #
    # Foreign key (23503) is the one arm that splits (#922). A dangling
    # reference the CLIENT sent — a stale group id in a request body — is an
    # ordinary client error; the same violation on a value the SERVER
    # computed is exactly the bug the paragraph above protects. Postgres
    # names the offending column and value in DETAIL, so
    # ``classify_foreign_key_violation`` answers 4xx only when that value is
    # one the request actually carried, and returns None — re-raise, 500 —
    # otherwise.
    unique_violation = "23505"

    @app.exception_handler(SAIntegrityError)
    async def _integrity_conflict(request: Request, exc: Exception) -> Response:
        """A UNIQUE violation is the DATA conflicting, and 409 is its answer.

        Handlers that pre-check (SELECT then INSERT — asns, agent register's
        group auto-create) race between the check and the flush; the loser's
        unique violation surfaced as a 500 where the pre-check's own answer
        would have been 409.

        A foreign-key violation carrying a value THIS REQUEST supplied is a
        client error too (#922): 422 for a reference to a row that does not
        exist, 409 for a delete of a row still referenced. Every other
        integrity error re-raises to the 500 path, because it means the
        server sent something it shouldn't.
        """
        from fastapi.responses import JSONResponse  # noqa: PLC0415

        orig = getattr(exc, "orig", None)
        sqlstate = str(getattr(orig, "sqlstate", "") or "")

        if sqlstate == FOREIGN_KEY_VIOLATION:
            # ``request._body`` rather than ``await request.body()``: the
            # receive channel is already consumed by the time a handler has
            # flushed, and re-reading it would block. FastAPI caches the
            # bytes there when it parsed the JSON body, which is every route
            # that can carry a client-supplied reference; a route with no
            # body simply has nothing to match and re-raises.
            classified = classify_foreign_key_violation(
                extract_detail(exc),
                getattr(request, "_body", None),
                dict(request.path_params or {}),
                request.url.query,
            )
            if classified is None:
                raise exc
            status_code, message = classified
            logger.info(
                "integrity_foreign_key",
                method=request.method,
                path=request.url.path,
                sqlstate=sqlstate,
                status=status_code,
                error=str(orig or exc)[:200],
            )
            return JSONResponse(status_code=status_code, content={"detail": message})

        if sqlstate != unique_violation:
            raise exc
        logger.info(
            "integrity_conflict",
            method=request.method,
            path=request.url.path,
            sqlstate=sqlstate,
            error=str(orig or exc)[:200],
        )
        return JSONResponse(
            status_code=409,
            content={
                "detail": unique_violation_message(
                    extract_detail(exc), unique_violation_constraint(exc)
                )
            },
        )

    @app.exception_handler(SADBAPIError)
    async def _unstorable_value(request: Request, exc: Exception) -> Response:
        """A value Postgres refuses as DATA (over-length string, NUL byte,
        malformed macaddr/uuid/inet literal, out-of-range number) is the
        CLIENT's input, same class as a pydantic 422 — it reached the driver
        only because a request model didn't bound it.

        The asyncpg dialect wraps most driver errors as the GENERIC
        DBAPIError, not sqlalchemy.exc.DataError (observed live:
        InvalidTextRepresentationError and UntranslatableCharacterError both
        arrive as bare DBAPIError), so the discriminator is the error itself:
        SQLSTATE class 22 is "data exception" by definition, and asyncpg's
        client-side bind failures subclass asyncpg.exceptions.DataError.
        A database that went away mid-statement (a disconnect, or the old
        primary's 57P01 / 25006 during a failover, which the asyncpg adapter
        hands up as a bare DBAPIError) is the dependency-down 503 (#3017).
        Anything else (ProgrammingError — OUR query is wrong) re-raises
        unchanged."""
        from fastapi.responses import JSONResponse  # noqa: PLC0415

        # A connection SQLAlchemy flagged as a disconnect, or the old
        # primary's "shutting down" / read-only answer, is the database
        # being away mid-statement (#3017): the 503, not a 500. It is checked
        # first because this handler is the one Starlette picks for every
        # DBAPIError subclass, OperationalError and InterfaceError included.
        if is_dependency_down(exc):
            return await _dependency_down_response(request, exc)
        orig = getattr(exc, "orig", None)
        sqlstate = str(getattr(orig, "sqlstate", "") or "")
        is_data = sqlstate.startswith("22") or any(
            c.__name__ == "DataError" for c in type(orig).__mro__
        )
        if not is_data:
            raise exc
        logger.info(
            "unstorable_value",
            method=request.method,
            path=request.url.path,
            error=str(orig or exc)[:200],
        )
        return JSONResponse(
            status_code=422,
            content={"detail": "A supplied value cannot be stored as sent."},
        )

    # Unhandled-exception capture (issue #123). Registered last so it
    # only catches what slipped past every other handler — auth /
    # permission / validation errors raise typed HTTPException
    # subclasses that FastAPI's own machinery turns into 4xx
    # responses without ever hitting this path.
    # FastAPI's stock 422 handler runs ``jsonable_encoder(exc.errors())``, and
    # for a body that is not valid JSON the error's ``input`` is the raw
    # ``bytes``, which the encoder decodes strictly as UTF-8 - so a body that
    # is not UTF-8 (sent with a non-JSON or empty Content-Type) raised
    # UnicodeDecodeError inside the handler: a 500 and a Diagnostics row for
    # what is a client error (#2677). Same response as the stock handler;
    # only ``bytes`` are decoded leniently (identical for valid UTF-8).
    def _safe_errors(value: Any) -> Any:
        if isinstance(value, bytes | bytearray):
            return bytes(value).decode("utf-8", errors="backslashreplace")
        if isinstance(value, dict):
            return {k: _safe_errors(v) for k, v in value.items()}
        if isinstance(value, list | tuple):
            return [_safe_errors(v) for v in value]
        return value

    # The submitted value is never echoed back (#3639): ``input`` carries
    # whatever the client sent for the failing field - a passphrase, key or
    # token among them - and ``ctx.error`` is the validator's exception, which
    # can quote it. Neither is part of the documented 422 shape (``loc`` /
    # ``msg`` / ``type`` say what is wrong and where), and no client reads them.
    def _without_submitted_values(errors: Sequence[Any]) -> list[Any]:
        cleaned: list[Any] = []
        for err in errors:
            item = {k: v for k, v in err.items() if k != "input"}
            ctx = item.get("ctx")
            if isinstance(ctx, dict):
                item["ctx"] = {k: v for k, v in ctx.items() if k != "error"}
            cleaned.append(item)
        return cleaned

    @app.exception_handler(RequestValidationError)
    async def _request_validation_422(request: Request, exc: RequestValidationError) -> Response:
        from fastapi.encoders import jsonable_encoder  # noqa: PLC0415
        from fastapi.responses import JSONResponse  # noqa: PLC0415

        return JSONResponse(
            status_code=422,
            content={
                "detail": jsonable_encoder(_safe_errors(_without_submitted_values(exc.errors())))
            },
        )

    @app.exception_handler(Exception)
    async def _capture_unhandled(request: Request, exc: Exception) -> Response:
        # Lazy imports — keep app boot-time import graph small + avoid
        # circulars (services/diagnostics imports models which imports
        # base which Alembic also imports at migration time).
        from fastapi.responses import JSONResponse  # noqa: PLC0415

        from app.core.dependency_down import (  # noqa: PLC0415
            dependency_down_response,
            is_only_dependency_down,
        )
        from app.db import AsyncSessionLocal  # noqa: PLC0415
        from app.services.diagnostics import (  # noqa: PLC0415
            record_unhandled_exception_async,
        )

        # Anything that reaches the last-resort handler from OUTSIDE the
        # ExceptionMiddleware (a middleware's own database read) and is purely
        # a dependency-down error is still the 503, and must not try a
        # diagnostics capture: that needs the database that is away (#3017).
        # A fault in the check itself counts as "no": this is the last handler,
        # and the error still has to be answered, logged and recorded (#7556).
        try:
            dependency_down = is_only_dependency_down(exc)
        except Exception:
            logger.exception("dependency_down_check_failed")
            dependency_down = False
        if dependency_down:
            return dependency_down_response(request.method, request.url.path, exc, logger)

        # The id RequestContextMiddleware generated, not only one the client
        # sent (#1201): this used to read the request header alone, so a
        # client that sent none got a 500 with no X-Request-ID and a log line
        # and Diagnostics row carrying ``request_id: null``.
        #
        # When the exception came from a middleware OUTSIDE that one, nothing
        # is on ``request.state``: generate the id here rather than adopting
        # the raw header, which is unvalidated — a long one would fail the
        # Diagnostics row's 64-character column and lose the record.
        request_id = getattr(request.state, "request_id", None) or str(uuid.uuid4())
        echo_id = getattr(request.state, "client_request_id", None) or _client_request_id(
            request.headers.get("X-Request-ID")
        )
        try:
            sanitised_headers = {
                k: v
                for k, v in request.headers.items()
                if k.lower() not in {"authorization", "cookie", "x-api-token"}
            }
        except Exception:
            sanitised_headers = {}
        context = {
            "method": request.method,
            "path": request.url.path,
            "query": dict(request.query_params),
            "headers": sanitised_headers,
            "client": request.client.host if request.client else None,
        }
        try:
            async with AsyncSessionLocal() as db:
                await record_unhandled_exception_async(
                    db,
                    service="api",
                    exc=exc,
                    route_or_task=f"{request.method} {request.url.path}",
                    request_id=request_id,
                    context=context,
                )
        except Exception:
            # Capture failures must never replace the original
            # exception's response. Eat it.
            pass
        logger.exception(
            "unhandled_exception",
            method=request.method,
            path=request.url.path,
            request_id=request_id,
        )
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal Server Error"},
            headers={"X-Request-ID": echo_id or request_id},
        )

    # The 422 the document declares is not the only 422 the API returns.
    #
    # FastAPI auto-declares ``HTTPValidationError`` (detail: array of
    # ValidationError) on every operation that validates a parameter, and that
    # is honest for the 422s its own request validation produces. But 270 call
    # sites across ``backend/app/api/v1`` — 57 router files, led by
    # ipam/router.py (24), dns/router.py (22), cutover/router.py (18) — raise
    # ``HTTPException(status_code=422, detail="...")`` by hand for semantic
    # validation a signature cannot express ("invalid classification"), and
    # FastAPI serialises those as ``{"detail": "<string>"}``. The document said
    # array, the wire said string, and nothing reconciled them: every one of
    # those responses violated the API's own published contract.
    #
    # Found by the conformance fuzz, which validates live responses against
    # this very document —
    #   GET /api/v1/new-devices/sightings?classification=null
    #   -> 422 {"detail":"invalid classification"}
    # — where the declared schema demands an array. 29 of 39 red conformance
    # rows on one build were this single defect.
    #
    # Widening the DOCUMENT rather than rewriting the BODIES is deliberate. The
    # string form is the established contract: the frontend's ``formatApiError``
    # normalises string, array and object shapes (issues #31 / #186), so both
    # already render correctly. Rewriting 270 response bodies to chase the
    # schema would break clients outside this repo in order to fix what is a
    # documentation defect.
    #
    # The wrapper below carries a second rewrite too (#907, nullable unions);
    # both exist for the same reason — the document is generated FOR consumers
    # we do not control, so a defect in it breaks a client somewhere else with
    # no local symptom.
    #
    # Wraps FastAPI's own ``openapi()`` rather than re-deriving the document
    # with ``get_openapi``, so every generation setting the app carries
    # (webhooks, separate input/output schemas, servers) keeps applying. That
    # call caches into ``app.openapi_schema`` and returns the cached object, so
    # this patches it in place, once.
    _generate_openapi = app.openapi
    _normalised: dict | None = None

    def _openapi_for_generators() -> dict:
        nonlocal _normalised

        schema = _generate_openapi()
        # ``_generate_openapi`` caches into ``app.openapi_schema`` and hands
        # back the same object every time, so the rewrites below have already
        # been applied to it — re-walking a 1.8 MB document on every
        # ``/api/docs`` load would be pure waste. Identity, not a marker key:
        # the published document must carry nothing that is not OpenAPI.
        if _normalised is not None and schema is _normalised:
            return schema

        props = (
            schema.get("components", {})
            .get("schemas", {})
            .get("HTTPValidationError", {})
            .get("properties", {})
        )
        detail = props.get("detail")
        # Absent when no operation validates anything — nothing to widen.
        if isinstance(detail, dict) and "anyOf" not in detail:
            props["detail"] = {
                "anyOf": [detail, {"type": "string"}],
                "title": detail.get("title", "Detail"),
            }

        # #907 — FastAPI's 3.1 ``anyOf: [X, {"type": "null"}]`` nullable idiom
        # makes strict generators DROP the property (a warning, not an error),
        # so a generated client is silently missing thousands of fields. Runs
        # after the widening above so the union it just added — which has no
        # null arm — is left alone.
        collapse_nullable_unions(schema)

        _normalised = schema
        return schema

    app.openapi = _openapi_for_generators  # type: ignore[method-assign]

    return app


app = create_app()
