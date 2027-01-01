"""Assemble a neutral ``ConfigBundle`` for a DHCP server.

Scopes + client classes live on ``DHCPServerGroup`` — every server in
a group renders the same config. HA tuning also lives on the group;
an HA-mode group with ≥ 2 Kea members that carry a peer URL emits a
``FailoverConfig`` for each of them (the first two sorted are the
primary + secondary/standby partners, any 3rd+ are ``backup`` peers); a
URL-less Kea member beside them is sidelined with no hook and no scopes
(#3151, ``services/dhcp/ha_members``). Peer URLs are per-server
(``DHCPServer.ha_peer_url``) — Kea uses them to reach the other peers
for heartbeats + lease updates.

Mirrors ``app.services.dns.config_bundle``.
"""

from __future__ import annotations

import ipaddress
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import structlog
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.drivers.dhcp.base import (
    IPXE_USER_CLASS_TEST,
    ClientClassDef,
    ConfigBundle,
    DevicePolicyClassDef,
    FailoverConfig,
    MACBlockDef,
    PhoneClassDef,
    PoolDef,
    PXEClassDef,
    RAConfigDef,
    ScopeDef,
    ServerOptionsDef,
    StaticAssignmentDef,
)
from app.models.dhcp import (
    DHCPClientClass,
    DHCPMACBlock,
    DHCPPhoneProfile,
    DHCPPhoneProfileScope,
    DHCPPXEArchMatch,
    DHCPScope,
    DHCPServer,
    DHCPServerGroup,
)
from app.models.dhcp_device_policy import DHCPDevicePolicy
from app.models.ipam import Subnet
from app.models.kea_subnet_id import fallback_clashes
from app.services.dhcp import discover_rates
from app.services.dhcp.class_refs import (
    dangling_changed,
    dangling_restrictions,
    phone_class_name,
)
from app.services.dhcp.device_policy import (
    compile_device_policy,
    load_fingerprint_snapshot,
)
from app.services.dhcp.ha_members import kea_ha_members, kea_peer_names
from app.services.dhcp.ha_peer_auth import current_peer_credential
from app.services.dhcp.kea_limits import (
    BOOT_FILE_KEA_REFUSES_ABOVE,
    is_ipv4,
    is_member_builtin,
    loadable_pools,
    member_refs,
    order_client_classes,
    test_structure_problem,
)
from app.services.dhcp.option_validation import (
    canonical_domain_options,
    option_key_code,
    options_for_family,
    phone_options_loadable,
    pxe_vendor_class_match,
    relay_info_retention,
    vendor_class_match_renderable,
    vendor_class_match_test,
)
from app.services.dhcp.pool_ranges import cut_pools
from app.services.dhcp.radvd import (
    build_ra_config,
    render_radvd_conf,
    resolve_dnssl,
    validate_dnssl_name,
)
from app.services.e911 import effective_subnet_erls
from app.services.e911.dhcp_options import kea_option_data
from app.services.feature_modules import is_module_enabled

log = structlog.get_logger(__name__)

# #844 — log-dedupe for the duplicate-prefix drop below (see comment at the
# call site). Log suppression only — never consulted for logic.
_dup_prefix_logged: set[tuple[str, str]] = set()

# Items left out because Kea would refuse the whole configuration for them
# (#6542, #6543, #6544). Said once per process; log suppression only.
_left_out_logged: set[tuple[str, str, str]] = set()


def _log_left_out(kind: str, item: str, why: str) -> None:
    if (kind, item, why) in _left_out_logged:
        return
    _left_out_logged.add((kind, item, why))
    log.warning("dhcp_bundle_value_left_out", kind=kind, item=item, reason=why)


def _loadable_threshold(value: float | None, kind: str, item: str) -> float | None:
    if value is not None and value >= 1.0:
        _log_left_out(kind, item, f"lease_cache_threshold {value} is not below 1")
        return None
    return value


async def _resolve_failover(
    db: AsyncSession, server: DHCPServer, group: DHCPServerGroup | None
) -> FailoverConfig | None:
    """Return the FailoverConfig for ``server`` if it takes part in its group's HA.

    An HA group is a DHCPServerGroup in an HA mode with >= 2 Kea members
    that carry an ``ha_peer_url`` (``services/dhcp/ha_members``). The
    ``peers`` array carries an entry for every such participant regardless
    of this server's role; ``this_server_name`` tells Kea which one is
    "us". Both are the names Kea can take (``kea_peer_names``, #6272), not
    always the server's own. Non-Kea servers in the group (e.g. Windows DHCP)
    are ignored for HA purposes — Kea HA only speaks to Kea.

    Kea's ``libdhcp_ha.so`` requires ``this-server-name`` to match an
    entry in the ``peers`` array. The first sorted participant plays the
    ``primary`` role, the second plays ``secondary`` (load-balancing) /
    ``standby`` (hot-standby), and every additional one (3rd, 4th, …)
    plays the ``backup`` role. Backup servers don't partner in the
    heartbeat but receive lease updates — this keeps a group's 3rd+
    member valid instead of rendering a config whose own name is absent
    from its 2-entry peers list (issue #332).

    Peer URLs come from ``DHCPServer.ha_peer_url`` on each member. A Kea
    member with no URL is not a participant: with fewer than two
    participants nothing renders HA; otherwise the URL-less member is
    sidelined (no hook here, and ``build_config_bundle`` gives it no
    scopes), so a third member joining a working pair leaves the pair's
    HA in place (#3151).
    """
    if group is None:
        return None
    # A standalone group never renders HA, whatever peer URLs its members
    # carry (#2969) — ``kea_ha_members`` returns no participants for it.
    # Stable ordering (by id) so every member renders the same peers array
    # regardless of which server is asking for its bundle — the concept of
    # "primary" in a group is not a model field today.
    kea_peers = kea_ha_members(group.mode, group.servers).participants
    if not any(s.id == server.id for s in kea_peers):
        return None

    names = kea_peer_names(kea_peers)
    secondary_role = "standby" if group.mode == "hot-standby" else "secondary"
    peers: list[dict] = []
    for index, peer in enumerate(kea_peers):
        if index == 0:
            role = "primary"
        elif index == 1:
            role = secondary_role
        else:
            role = "backup"
        peers.append(
            {
                "name": names[peer.id],
                "url": peer.ha_peer_url,
                "role": role,
                "auto-failover": group.auto_failover,
            }
        )
    # The peer credential, only once every participant's agent renders it:
    # Kea's listener cannot accept TLS and plaintext at once, so switching one
    # peer before its partner's agent understands the fields would stop the
    # pair talking for the length of the upgrade (ha_peer_auth module doc).
    # Read fresh from the database, not off ``group`` / ``kea_peers``: a caller
    # holding a long-lived session gets identity-map objects a re-query does
    # not overwrite (``current_peer_credential`` says why that matters). The
    # agent long-poll expires its session on every pass since #2040, so this is
    # now belt-and-braces for any other caller.
    tls = await current_peer_credential(db, group, kea_peers)
    return FailoverConfig(
        tls_ca_pem=tls["ca_pem"] if tls else None,
        tls_cert_pem=tls["cert_pem"] if tls else None,
        tls_key_pem=tls["key_pem"] if tls else None,
        channel_id=str(group.id),
        channel_name=group.name,
        mode=group.mode,
        this_server_name=names[server.id],
        peers=tuple(peers),
        heartbeat_delay_ms=group.heartbeat_delay_ms,
        max_response_delay_ms=group.max_response_delay_ms,
        max_ack_delay_ms=group.max_ack_delay_ms,
        max_unacked_clients=group.max_unacked_clients,
    )


async def build_config_bundle(db: AsyncSession, server: DHCPServer) -> ConfigBundle:
    """Build a fully-populated ``ConfigBundle`` for the given DHCP server."""
    # Resolve the server's group. Groupless servers are allowed but render
    # an empty bundle (no scopes, no HA) — the server is registered but
    # not yet attached to a logical service.
    group: DHCPServerGroup | None = None
    if server.server_group_id is not None:
        group = (
            await db.execute(
                select(DHCPServerGroup)
                .where(DHCPServerGroup.id == server.server_group_id)
                .options(selectinload(DHCPServerGroup.servers))
            )
        ).scalar_one_or_none()

    scope_rows: list[DHCPScope] = []
    cc_rows: list[DHCPClientClass] = []
    mb_rows: list[DHCPMACBlock] = []
    if group is not None:
        scope_rows = list(
            (
                await db.execute(
                    select(DHCPScope)
                    .where(
                        DHCPScope.group_id == group.id,
                        DHCPScope.is_active.is_(True),
                    )
                    .options(
                        # Soft-deleted pools / reservations cannot reach the
                        # bundle: these are selectin-loaded, so the global
                        # deleted_at filter applies to each child statement in its
                        # own right (see the note on DHCPScope.pools, #617).
                        selectinload(DHCPScope.pools),
                        selectinload(DHCPScope.statics),
                    )
                )
            )
            .scalars()
            .all()
        )
        cc_rows = list(
            (await db.execute(select(DHCPClientClass).where(DHCPClientClass.group_id == group.id)))
            .scalars()
            .all()
        )
        # MAC blocks: group-global, enabled + not expired only. Expired
        # rows stay in the DB for history but are stripped from the
        # bundle so a re-render naturally drops them from the live
        # config — the expiry beat task just forces the re-push.
        now = datetime.now(UTC)
        mb_rows = list(
            (
                await db.execute(
                    select(DHCPMACBlock)
                    .where(
                        DHCPMACBlock.group_id == group.id,
                        DHCPMACBlock.enabled.is_(True),
                        or_(
                            DHCPMACBlock.expires_at.is_(None),
                            DHCPMACBlock.expires_at > now,
                        ),
                    )
                    .order_by(DHCPMACBlock.mac_address)
                )
            )
            .scalars()
            .all()
        )

    # #3151 — a Kea member with no HA peer URL in a group whose other Kea
    # members run HA is sidelined: no HA hook (``_resolve_failover``) and no
    # scopes, so no pools, reservations or RAs. Serving the group's pools
    # beside the running pair, with no lease sync between them, would hand one
    # address to two clients. It serves again once it has a URL (and joins the
    # relationship) or the group stops rendering HA. Never true in a group of
    # one or two Kea members (``services/dhcp/ha_members``).
    if group is not None and any(
        s.id == server.id for s in kea_ha_members(group.mode, group.servers).sidelined
    ):
        scope_rows = []

    # Pre-fetch subnet CIDRs
    subnet_ids = [s.subnet_id for s in scope_rows]
    subnet_map: dict = {}
    if subnet_ids:
        res = await db.execute(select(Subnet).where(Subnet.id.in_(subnet_ids)))
        for s in res.scalars().all():
            subnet_map[s.id] = s

    # #844 belt-and-braces: IPAM allows the same CIDR in different IP spaces,
    # and if two such subnets both carry an active scope in this group the
    # rendered config holds two identical subnet4/subnet6 entries — Kea
    # rejects the WHOLE config at load, taking down every scope on the
    # server. Overlapping-but-unequal prefixes (a subnet resize can produce
    # them — resize has no scope-aware guard) are dropped too, so the last
    # line of defense is at least as wide as the API guard. The API refuses
    # new collisions (create/activate 409 in scopes.py); this keeps a
    # pre-existing or raced-in collision from reaching agents: ship the
    # oldest scope per overlap cluster, drop the rest, and log so the
    # operator sees which subnet isn't being served.
    kept_nets: list[tuple[DHCPScope, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
    dropped: list[tuple[DHCPScope, DHCPScope]] = []
    # Oldest row wins — deterministic across rebuilds, and the newer scope
    # is the one that slipped in against the API guard.
    for sc in sorted(
        scope_rows,
        key=lambda s: (s.created_at or datetime.max.replace(tzinfo=UTC), str(s.id)),
    ):
        subnet = subnet_map.get(sc.subnet_id)
        if subnet is None or not subnet.network:
            continue
        try:
            net = ipaddress.ip_network(str(subnet.network), strict=False)
        except ValueError:
            continue
        winner = next(
            (k for k, knet in kept_nets if knet.version == net.version and knet.overlaps(net)),
            None,
        )
        if winner is None:
            kept_nets.append((sc, net))
        else:
            dropped.append((sc, winner))
    if dropped:
        for sc, winner in dropped:
            # This runs inside the agent /config long-poll loop, so an
            # unfixed pre-existing collision would emit ERROR every wake /
            # safety tick forever. Error once per pair per process, then
            # demote to debug. Log suppression only — never drives logic.
            key = (str(sc.id), str(winner.id))
            log_fn = log.debug if key in _dup_prefix_logged else log.error
            _dup_prefix_logged.add(key)
            log_fn(
                "dhcp_bundle_duplicate_prefix_dropped",
                group_id=str(group.id) if group else None,
                scope_id=str(sc.id),
                subnet_id=str(sc.subnet_id),
                prefix=str(subnet_map[sc.subnet_id].network),
                kept_scope_id=str(winner.id),
                note="duplicate/overlapping prefix would make Kea reject " "the whole config",
            )
        dropped_ids = {sc.id for sc, _ in dropped}
        scope_rows = [sc for sc in scope_rows if sc.id not in dropped_ids]

    # #972 Phase 2 — one lookup for every scope's subnet, before the loop.
    #
    # Gated on the feature module: without it, disabling `network.e911` would
    # hide every surface for inspecting bindings while the scopes kept shipping
    # the options, which is the worst of both. The RA feature in this same
    # function gates the same way.
    #
    # Batched because this runs inside the agent /config long-poll: three
    # queries per scope is 600 round trips on a 200-scope server that has no
    # ERL bindings at all.
    location_erls: dict[uuid.UUID, Any] = {}
    if await is_module_enabled(db, "network.e911"):
        try:
            location_erls = await effective_subnet_erls(
                db,
                [subnet_map[sc.subnet_id] for sc in scope_rows if sc.subnet_id in subnet_map],
            )
        except Exception as exc:  # noqa: BLE001 — a location option is never
            # worth risking the lease service for.
            log.warning("dhcp_bundle_e911_lookup_failed", error=str(exc))

    # #2731: assembled ahead of the scopes, because each v4 scope lists the
    # classes of its own profile and Kea evaluates them for that scope alone.
    pxe_classes, pxe_class_names = await _assemble_pxe_classes(db, scope_rows)
    # #6420: ahead of the scopes too. Each v4 scope lists the phone profiles
    # without a match that are attached to it.
    phone_classes, phone_class_names = await _assemble_phone_classes(db, scope_rows)

    # #6867 — a scope with no stored number (an older release wrote it) is
    # rendered under its CIDR's hash, which another scope may keep.
    moved_ids = fallback_clashes(
        (sc.id, sc.address_family, sc.kea_subnet_id, str(subnet_map[sc.subnet_id].network))
        for sc in scope_rows
        if sc.subnet_id in subnet_map and subnet_map[sc.subnet_id].network
    )

    scopes: list[ScopeDef] = []
    for sc in scope_rows:
        subnet = subnet_map.get(sc.subnet_id)
        if subnet is None:
            continue
        subnet_cidr = str(subnet.network) if subnet.network else ""
        kept_pools, bad_pools = loadable_pools(sc.pools)
        for p, why in bad_pools:
            _log_left_out("pd_pool", f"{p.pd_prefix} (pool {p.id})", why)
        stored_pools = tuple(
            PoolDef(
                start_ip=str(p.start_ip),
                end_ip=str(p.end_ip),
                pool_type=p.pool_type,
                name=p.name or "",
                class_restriction=p.class_restriction,
                lease_time_override=p.lease_time_override,
                options_override=canonical_domain_options(p.options_override) or None,
                pd_prefix=getattr(p, "pd_prefix", None),
                delegated_length=getattr(p, "delegated_length", None),
                excluded_prefix=getattr(p, "excluded_prefix", None),
            )
            for p in kept_pools
        )
        # #6198 — cut here and not only in the renderers, so an agent older
        # than the control plane (and an HA partner of a newer one) does not
        # lease from an excluded range.
        pools = tuple(cut_pools(stored_pools))
        statics = tuple(
            StaticAssignmentDef(
                ip_address=str(s.ip_address),
                mac_address=str(s.mac_address) if s.mac_address is not None else None,
                hostname=s.hostname or "",
                # #6199 — one identifier per reservation. Dropped here too, so
                # an agent older than the renderer fix gets a config Kea loads,
                # and the ETag moves off a bundle it has already refused.
                client_id=None if s.mac_address is not None else s.client_id,
                options_override=canonical_domain_options(s.options_override) or None,
                duid=getattr(s, "duid", None),
            )
            for s in sc.statics
        )
        scopes.append(
            ScopeDef(
                subnet_cidr=subnet_cidr,
                kea_subnet_id=moved_ids.get(sc.id, sc.kea_subnet_id),
                lease_time=sc.lease_time,
                min_lease_time=sc.min_lease_time,
                max_lease_time=sc.max_lease_time,
                options=_with_v4_domain_name(
                    _with_v6_domain_search(
                        _with_location_options(
                            location_erls,
                            subnet,
                            canonical_domain_options(sc.options),
                            address_family=getattr(sc, "address_family", "ipv4") or "ipv4",
                        ),
                        subnet,
                        address_family=getattr(sc, "address_family", "ipv4") or "ipv4",
                        v6_address_mode=getattr(sc, "v6_address_mode", "stateful") or "stateful",
                    ),
                    subnet,
                    address_family=getattr(sc, "address_family", "ipv4") or "ipv4",
                ),
                pools=pools,
                statics=statics,
                is_active=sc.is_active,
                address_family=getattr(sc, "address_family", "ipv4") or "ipv4",
                v6_address_mode=getattr(sc, "v6_address_mode", "stateful") or "stateful",
                relay_addresses=tuple(getattr(sc, "relay_addresses", None) or ()),
                # #637 — per-scope lease-cache override. NULL in the DB means
                # "inherit the group", so pass None through verbatim; 0.0 is a
                # real value (caching explicitly off) and must not be coalesced.
                lease_cache_threshold=_loadable_threshold(
                    sc.lease_cache_threshold, "scope", str(sc.id)
                ),
                lease_cache_max_age=getattr(sc, "lease_cache_max_age", None),
                # #2731: PXE classes are Dhcp4-only, so a v6 scope lists none.
                pxe_class_names=(
                    pxe_class_names.get(sc.pxe_profile_id, ())
                    if sc.pxe_profile_id is not None
                    and (getattr(sc, "address_family", "ipv4") or "ipv4") != "ipv6"
                    else ()
                ),
                phone_class_names=(
                    phone_class_names.get(sc.id, ())
                    if (getattr(sc, "address_family", "ipv4") or "ipv4") != "ipv6"
                    else ()
                ),
            )
        )

    # #6544 — every class after the ones its test names; #6543 — without the
    # ones Kea cannot load at all.
    ordered, bad_classes = order_client_classes(cc_rows)
    for name, why in bad_classes:
        _log_left_out("client_class", f"'{name}' (group {group.id if group else '-'})", why)
    client_classes = tuple(_client_class_def(o.row, o.families) for o in ordered)

    mac_blocks = tuple(
        MACBlockDef(
            mac_address=str(m.mac_address).lower(),
            reason=m.reason or "other",
            description=m.description or "",
        )
        for m in mb_rows
    )

    device_policy_classes = _loadable_policy_classes(
        await _assemble_device_policy_classes(db, group.id if group else None),
        {c.name for c in client_classes if c.in_family("ipv4")}
        | {p.name for p in pxe_classes}
        | {p.name for p in phone_classes},
    )

    # #2285 — defence in depth for a pool bound to a class nothing renders.
    # Deliberately NOT repaired: dropping the restriction would open a
    # quarantine / allow-list pool to every client, and skipping the pool
    # changes the scope's capacity. The restriction ships as stored (the pool
    # matches nobody, which is what Kea does with it anyway) and we say so
    # loudly, since Kea itself accepts the config without a word.
    # Logged when the dangling set changes, not on every long-poll rebuild.
    dangling = dangling_restrictions(
        [(f"{p.start_ip}-{p.end_ip}", p.class_restriction or "") for s in scopes for p in s.pools],
        {c.name for c in client_classes} | {d.name for d in device_policy_classes},
    )
    if dangling_changed(str(server.id), dangling):
        for label, cls in dangling:
            log.warning(
                "dhcp_pool_restricted_to_undefined_class",
                server_id=str(server.id),
                pool=label,
                client_class=cls,
            )

    # IPv6 Router Advertisements (issue #524) — one radvd stanza per
    # RA-enabled IPv6 subnet in the group. The rendered radvd.conf ships in
    # the bundle for the DHCP agent to write + run radvd. Gated on the
    # ``ipv6.router_advertisements`` feature module (non-negotiable #14): when
    # the operator toggles the module off we ship an empty ra_configs /
    # radvd_conf so the ETag shifts and the agent stops radvd (feature goes
    # dormant) rather than continuing to advertise the last-good config.
    ra_configs: list[RAConfigDef] = []
    if await is_module_enabled(db, "ipv6.router_advertisements"):
        for sc in scope_rows:
            subnet = subnet_map.get(sc.subnet_id)
            if subnet is None:
                continue
            ra = build_ra_config(sc, subnet)
            if ra is not None:
                ra_configs.append(ra)
    radvd_conf = render_radvd_conf(ra_configs)

    failover = await _resolve_failover(db, server, group)
    # Issue #365 — Kea socket type. ``direct`` (default) → ``raw`` sockets
    # so Kea hears broadcast DISCOVERs from directly-attached clients;
    # ``relay`` → ``udp`` for relay-only deployments. Groupless servers
    # render an empty bundle anyway, but default them to ``raw`` too.
    socket_mode = getattr(group, "dhcp_socket_mode", "direct") if group else "direct"
    dhcp_socket_type = "udp" if socket_mode == "relay" else "raw"

    # Issue #637 — Kea lease cache, group-wide default. 0.0 (disabled) both when
    # there is no group and when the column is unset, so the 2.6 → 3.0 jump keeps
    # the old write-through behaviour instead of inheriting Kea 3.0's 0.25.
    #
    # Note the explicit ``is None`` test rather than ``or 0.0``: 0.0 is a REAL
    # value for this column (caching deliberately off), and every other layer is
    # written to distinguish it from "unset". A truthiness coalesce happens to be
    # harmless while the column is NOT NULL, but it would silently swallow a NULL
    # into 0.0 the moment it becomes nullable — breaking the one invariant this
    # feature's tests exist to protect.
    _group_threshold = getattr(group, "lease_cache_threshold", None) if group else None
    lease_cache_threshold = 0.0 if _group_threshold is None else float(_group_threshold)
    if group is not None:
        # Off, our default, rather than Kea's 0.25.
        _loadable = _loadable_threshold(lease_cache_threshold, "server_group", str(group.id))
        lease_cache_threshold = 0.0 if _loadable is None else _loadable
    lease_cache_max_age = getattr(group, "lease_cache_max_age", None) if group else None

    # #980 — Kea packet-worker pool size. ``is None`` rather than ``or``: 0 is
    # a real value here (it means "let Kea auto-size"), so a truthiness
    # coalesce would silently rewrite the one setting an operator uses to opt
    # back out of this change into the default they were opting out of.
    _pool = getattr(group, "kea_thread_pool_size", None) if group else None
    kea_thread_pool_size = 1 if _pool is None else int(_pool)
    _pktlog = getattr(group, "kea_packet_logging", None) if group else None
    kea_packet_logging = True if _pktlog is None else bool(_pktlog)

    # #54 — a Dhcp4 class that tests option 82 needs Kea to keep the relay
    # agent information on the lease, or every unicast renewal from a pool
    # restricted to it is NAKed. PXE / phone / device-policy classes never
    # test option 82, so only the operator's classes are inspected.
    relay_info = relay_info_retention(client_classes)

    bundle = ConfigBundle(
        server_id=str(server.id),
        server_name=server.name,
        driver=server.driver,
        roles=tuple(server.roles or ()),
        options=ServerOptionsDef(options={}, lease_time=86400),
        scopes=tuple(scopes),
        client_classes=client_classes,
        mac_blocks=mac_blocks,
        pxe_classes=pxe_classes,
        phone_classes=phone_classes,
        device_policy_classes=device_policy_classes,
        generated_at=datetime.now(UTC),
        failover=failover,
        dhcp_socket_type=dhcp_socket_type,
        lease_cache_threshold=lease_cache_threshold,
        lease_cache_max_age=lease_cache_max_age,
        kea_thread_pool_size=kea_thread_pool_size,
        kea_packet_logging=kea_packet_logging,
        relay_info_retention=relay_info,
        ra_configs=tuple(ra_configs),
        radvd_conf=radvd_conf,
        incremental=_incremental_block(server, group, failover),
        # #5704 — the alert rule is the switch; agentless drivers cannot watch.
        discover_watch=server.driver == "kea" and await discover_rates.watch_wanted(db),
    )
    bundle.etag = bundle.compute_etag()
    return bundle


# #3790 — capability a Kea agent advertises when its image carries the
# subnet_cmds + host_cmds hooks.
INCREMENTAL_CAPABILITY = "kea-incremental-subnets"
# #7209 — capability of an agent that never puts a peer's name in Kea's file,
# so it can re-render while its partner's name is gone.
HA_PEER_STAND_IN_CAPABILITY = "ha_peer_stand_in"
# A partner that has not heartbeated this recently is treated as unreachable:
# with no partner there is nothing to protect, and waiting on a set that can
# never change would hold a subnet change back forever.
PARTNER_REPORT_MAX_AGE = timedelta(minutes=2)


def _survives_absent_partner(server: DHCPServer, failover: FailoverConfig) -> bool:
    """Whether this member's Kea still loads a new render while its partner is
    gone. An agent from before #7209 writes a peer's name into Kea's file when
    DNS no longer has it, and Kea then refuses the whole configuration."""
    if HA_PEER_STAND_IN_CAPABILITY in (server.agent_capabilities or []):
        return True
    for peer in failover.peers:
        try:
            ipaddress.ip_address(urlsplit(peer["url"]).hostname or "")
        except ValueError:
            return False
    return True


# Kea states in which a hot-standby member is still exchanging leases with its
# partner. ``hot-standby`` also covers the time before Kea notices a loss
# (``max-response-delay``); ``waiting`` does not count, a lone server sits there.
_LIVE_PAIR_STATES = frozenset(
    {"hot-standby", "ready", "syncing", "partner-in-maintenance", "in-maintenance"}
)


def _reports_live_pair(server: DHCPServer) -> bool:
    """Whether this member itself says, recently, that it talks to its partner."""
    at = server.ha_last_heartbeat_at
    if server.ha_state not in _LIVE_PAIR_STATES or at is None:
        return False
    return datetime.now(UTC) - at <= PARTNER_REPORT_MAX_AGE


def _incremental_block(
    server: DHCPServer, group: DHCPServerGroup | None, failover: FailoverConfig | None
) -> dict | None:
    """Whether this member may apply subnet-only changes in memory (#3790).

    ``None`` keeps today's behaviour (full ``config-reload`` on every change).

    * Standalone (no HA hook for this member): allowed once the agent advertises
      the capability.
    * ``hot-standby`` pair: allowed when both members advertise it and the
      partner has reported its applied subnet ids. The ids ride in the bundle
      so the agent applies the ordering rule: a member only carries subnets its
      partner also has, or the partner rejects its lease updates and both go to
      TERMINATED. A primary's list also holds the ids it reported itself, so it
      never gives up a subnet it serves (#7221).
    * The same pair with a partner that has not heartbeated for
      ``PARTNER_REPORT_MAX_AGE``, while this member does not itself report a
      live pair (:func:`_reports_live_pair`): the list is ``None``, no ordering
      (#7221). While it does, only the partner's agent is silent and its Kea
      would reject lease updates for a subnet it lacks, so the list stays.
    * Load-balancing, or an HA group of more than two: full reload.
    """
    if INCREMENTAL_CAPABILITY not in (server.agent_capabilities or []):
        return None
    if failover is None:
        return {"ok": True, "role": "standalone", "partner_applied_subnet_ids": None}
    if group is None or failover.mode != "hot-standby" or len(failover.peers) != 2:
        return None
    participants = kea_ha_members(group.mode, group.servers).participants
    partner = next((s for s in participants if s.id != server.id), None)
    if partner is None or INCREMENTAL_CAPABILITY not in (partner.agent_capabilities or []):
        return None
    role = next(p["role"] for p in failover.peers if p["name"] == failover.this_server_name)
    role = "primary" if role == "primary" else "standby"
    # The agent's own heartbeat: ``last_health_check_at`` is stamped by the
    # health sweep every minute, also for a server it cannot reach.
    seen = partner.agent_last_seen
    silent = seen is None or datetime.now(UTC) - seen > PARTNER_REPORT_MAX_AGE
    away = silent and not _reports_live_pair(server)
    if away and _survives_absent_partner(server, failover):
        return {"ok": True, "role": role, "partner_applied_subnet_ids": None}
    reported = partner.applied_subnet_ids
    if reported is None:
        return None
    ids = set(reported)
    if role == "primary":
        ids.update(server.applied_subnet_ids or [])
    return {"ok": True, "role": role, "partner_applied_subnet_ids": sorted(ids)}


def _build_pxe_match_expression(
    vendor_class_match: str | None,
    arch_codes: list[int] | None,
    match_kind: str = "first_stage",
) -> str:
    """Compose the Kea ``test`` expression for a PXE arch-match row.

    Rules:
      * vendor-class: ``substring(option[60].hex,0,N)=='<lit>'`` —
        Kea's ``hex`` repr is the raw bytes; option 60 carries
        ``PXEClient`` / ``HTTPClient`` as plain ASCII so a substring
        compare is the right shape.
      * ``ipxe_chain``: the user class (option 77) is ``iPXE``, so the
        rule answers iPXE and nobody else (#6539).
      * arch-code: ``option[93].hex == '0007'`` — option 93 is a
        2-byte big-endian unsigned int. We zero-pad to 4 hex chars.
        A list of arch codes joins with ``or``.
      * Both null = empty string (always-match — pair with low
        priority for a fallthrough). A chain rule is never empty.
      * Both set = ``(vendor_test) and (arch_test)``.
    """
    parts: list[str] = []
    if match_kind == "ipxe_chain":
        parts.append(IPXE_USER_CLASS_TEST)
    vendor_class_match = pxe_vendor_class_match(vendor_class_match, match_kind)
    if vendor_class_match:
        # Bytes, not characters (#1357): Kea's `hex` for option 60 is the
        # literal byte string. The caller has already dropped a match that
        # cannot sit inside the literal.
        parts.append(vendor_class_match_test(vendor_class_match))
    if arch_codes:
        arch_or = " or ".join(f"option[93].hex == 0x{code:04X}" for code in arch_codes)
        if len(arch_codes) > 1:
            arch_or = f"({arch_or})"
        parts.append(arch_or)
    return " and ".join(parts)


async def _assemble_pxe_classes(
    db: AsyncSession, scope_rows: list[DHCPScope]
) -> tuple[tuple[PXEClassDef, ...], dict[uuid.UUID, tuple[str, ...]]]:
    """Walk every scope with a bound PXE profile and emit one class
    per arch-match. Disabled profiles render no classes.

    Class names are deterministic: ``pxe-{profile_id8}-{match_id8}``
    where the suffixes are the first 8 hex chars of each UUID. Stable
    across runs, unique across profiles.

    Chain rules come first, then (priority ASC, profile_id ASC,
    match_id ASC), so Kea's declared-order evaluation puts most-specific
    matches first when the operator orders priorities right. iPXE also
    matches the first-stage rules, so a chain rule goes before them
    whatever its priority says, and they are marked ``excludes_ipxe``
    (#6539). Only iPXE matches a chain rule, so no other client sees the
    order.

    Also returns each profile's class names, in that same order (#2731).
    The scopes bound to a profile list them, and Kea evaluates them for
    those scopes' clients only.
    """
    profile_ids = {sc.pxe_profile_id for sc in scope_rows if sc.pxe_profile_id is not None}
    if not profile_ids:
        return (), {}

    matches = (
        (
            await db.execute(
                select(DHCPPXEArchMatch)
                .where(DHCPPXEArchMatch.profile_id.in_(profile_ids))
                .options(selectinload(DHCPPXEArchMatch.profile))
                .order_by(
                    DHCPPXEArchMatch.priority,
                    DHCPPXEArchMatch.profile_id,
                    DHCPPXEArchMatch.id,
                )
            )
        )
        .scalars()
        .all()
    )

    out: list[PXEClassDef] = []
    names: dict[uuid.UUID, list[str]] = {}
    seen_names: set[str] = set()
    chained: set[uuid.UUID] = set()
    # Stable sort: priority order holds within each kind. An agent from
    # before ``excludes_ipxe`` follows this order too.
    for m in sorted(matches, key=lambda m: m.match_kind != "ipxe_chain"):
        prof = m.profile
        if prof is None or not prof.enabled:
            continue
        name = f"pxe-{str(prof.id)[:8]}-{str(m.id)[:8]}"
        if name in seen_names:
            continue
        if not vendor_class_match_renderable(m.vendor_class_match):
            # #1357 — a ``'`` ends Kea's string literal and a control
            # character is refused inside one; either rejects the WHOLE
            # config. Refused on write now; a match stored before that is
            # left out of the render rather than breaking every scope. The
            # class is dropped, not rendered without its vendor test, which
            # would widen it to every client of the matching arch.
            log.warning(
                "dhcp_pxe_match_skipped_bad_vendor_match",
                profile=prof.name,
                profile_id=str(prof.id),
                match_id=str(m.id),
            )
            continue
        seen_names.add(name)
        out.append(
            PXEClassDef(
                name=name,
                match_expression=_build_pxe_match_expression(
                    m.vendor_class_match, m.arch_codes, m.match_kind
                ),
                next_server=_loadable_next_server(prof),
                boot_file_name=_loadable_boot_file(prof, m),
                is_ipxe_chain=(m.match_kind == "ipxe_chain"),
                # Chain rules sort first, so ``chained`` is complete here.
                excludes_ipxe=(m.match_kind != "ipxe_chain" and prof.id in chained),
            )
        )
        if m.match_kind == "ipxe_chain":
            chained.add(prof.id)
        names.setdefault(prof.id, []).append(name)
    return tuple(out), {pid: tuple(n) for pid, n in names.items()}


def _loadable_next_server(prof: Any) -> str:
    """The profile's next-server if Kea can be given it (#6554), else ""."""
    value = str(prof.next_server).strip()
    if is_ipv4(value):
        return value
    _log_left_out("pxe_next_server", f"{prof.name} ({prof.id})", f"{value!r} is no IPv4 address")
    return ""


def _loadable_boot_file(prof: Any, match: Any) -> str:
    """The rule's boot file, or "" when Kea cannot take it (#6543). The class
    stays, so a pool restricted to it keeps serving."""
    if len(match.boot_filename.encode("utf-8")) <= BOOT_FILE_KEA_REFUSES_ABOVE:
        return str(match.boot_filename)
    _log_left_out("pxe_boot_filename", f"{prof.name} ({match.id})", "longer than Kea's field")
    return ""


async def _assemble_phone_classes(
    db: AsyncSession, scope_rows: list[DHCPScope]
) -> tuple[tuple[PhoneClassDef, ...], dict[uuid.UUID, tuple[str, ...]]]:
    """Walk phone profiles attached to any of the bundle's scopes and
    emit one Kea client-class per enabled profile (issue #112).

    A phone profile with a vendor-class match, attached to *any* scope,
    drives lease-time options for matching clients group-wide — Kea
    evaluates classes globally, and the match is the fence (a Polycom phone
    matches the Polycom class regardless of which voice VLAN it landed in).

    A profile without a match answers every client of the scopes it is
    attached to, and of no other (#6420). Its ``match_expression`` is empty
    here; the second value maps each scope id to the names of those classes,
    and the renderers scope them (``_render_phone_class``).

    Class name: ``voip-{profile_id[:8]}``. Stable across runs so the
    bundle ETag doesn't churn on rebuild.
    """
    if not scope_rows:
        return (), {}
    scope_ids = [s.id for s in scope_rows]

    attached = (
        await db.execute(
            select(DHCPPhoneProfileScope.profile_id, DHCPPhoneProfileScope.scope_id).where(
                DHCPPhoneProfileScope.scope_id.in_(scope_ids)
            )
        )
    ).all()
    profile_ids = list({row[0] for row in attached})
    if not profile_ids:
        return (), {}

    profiles_res = await db.execute(
        select(DHCPPhoneProfile)
        .where(DHCPPhoneProfile.id.in_(profile_ids))
        .order_by(DHCPPhoneProfile.name)
    )
    profiles = list(profiles_res.scalars().all())

    out: list[PhoneClassDef] = []
    by_scope: dict[uuid.UUID, list[str]] = {}
    for prof in profiles:
        if not prof.enabled:
            continue
        match_expr = ""
        if prof.vendor_class_match:
            if not vendor_class_match_renderable(prof.vendor_class_match):
                # #1294 — a ``'`` ends Kea's string literal, and Kea's lexer
                # refuses a newline inside one; either rejects the whole
                # config. Refused on write now; a profile stored before that
                # is left out of the render rather than breaking every scope.
                log.warning(
                    "dhcp_phone_profile_skipped_bad_match",
                    profile=prof.name,
                    profile_id=str(prof.id),
                )
                continue
            # Bytes, not characters: ``option[60].hex`` is the raw option, so
            # a non-ASCII prefix measured in characters never matched.
            match_expr = vendor_class_match_test(prof.vendor_class_match)
        # #1294 — keyed by CODE (``phone_option_key``): the catalogue names a
        # profile carries (``polycom-config-url``) are unknown to the agent,
        # which dropped them, so option 160 never reached a phone. And only
        # what Kea can load: a profile stored before its options were checked
        # may hold a value Kea would reject (the starter pack's CHANGE-ME in
        # binary option 43), and one bad option rejects the WHOLE config.
        # Dropped here with a warning rather than rendered.
        options, dropped = phone_options_loadable(prof.option_set)
        for key in dropped:
            log.warning(
                "dhcp_phone_option_dropped_invalid",
                profile=prof.name,
                profile_id=str(prof.id),
                option=key,
            )

        name = phone_class_name(prof.id)
        out.append(PhoneClassDef(name=name, match_expression=match_expr, options=options))
        if not match_expr:
            for profile_id, scope_id in attached:
                if profile_id == prof.id:
                    by_scope.setdefault(scope_id, []).append(name)
    return tuple(out), {sid: tuple(n) for sid, n in by_scope.items()}


async def _assemble_device_policy_classes(
    db: AsyncSession, group_id: uuid.UUID | None
) -> tuple[DevicePolicyClassDef, ...]:
    """Compile each enabled device policy into a Kea client-class (#700).

    Two properties worth stating because both are load-bearing:

    **A policy that compiles to nothing is dropped, not emitted empty.**
    Kea assigns a class with no ``test`` to no packet (#3404), so such a
    class would do nothing, and nothing here may stand in ``member('ALL')``
    for the empty expression: that would apply a quarantine option-set and
    lease time to the entire network. "Compiles to nothing" is the normal
    state for a freshly-created policy whose device classes have not been
    observed yet, so this is a routine path rather than an error one.

    **The expression depends on observed fingerprints, so the bundle
    changes without an operator edit.** That is the feature — a newly
    classified device joins the policy on its next renewal — but it means
    the ETag legitimately shifts when the fingerprint store grows. It is
    bounded by *distinct signatures*, not device count, so it settles once
    the estate has been seen; a fleet of 500 identical handsets adds one
    term, not 500.
    """
    if group_id is None:
        return ()
    rows = list(
        (
            await db.execute(
                select(DHCPDevicePolicy)
                .where(DHCPDevicePolicy.group_id == group_id)
                .order_by(DHCPDevicePolicy.priority, DHCPDevicePolicy.name)
            )
        )
        .scalars()
        .all()
    )
    enabled = [p for p in rows if p.enabled]
    if not enabled:
        return ()
    # One read of the fingerprint store for the whole group. This runs on
    # every agent long-poll tick, so a per-policy scan would multiply the
    # hottest read path in the subsystem by the policy count.
    snapshot = await load_fingerprint_snapshot(db)
    out: list[DevicePolicyClassDef] = []
    for policy in enabled:
        compiled = await compile_device_policy(db, policy, snapshot=snapshot)
        if not compiled.expression:
            log.info(
                "dhcp_device_policy_no_match",
                policy_id=str(policy.id),
                policy=policy.name,
                reason=compiled.source,
            )
            continue
        out.append(
            DevicePolicyClassDef(
                name=policy.class_name,
                match_expression=compiled.expression,
                options=canonical_domain_options(policy.options),
                lease_time=policy.lease_time,
            )
        )
    return tuple(out)


__all__ = ["ConfigBundle", "build_config_bundle"]


def _with_v6_domain_search(
    options: dict[str, Any],
    subnet: Subnet,
    *,
    address_family: str,
    v6_address_mode: str,
) -> dict[str, Any]:
    """Default a DHCPv6 scope's domain-search list (option 24) the way the
    router advertisement's DNSSL already is (#1141).

    ``radvd.resolve_dnssl`` falls back from the scope's ``domain-search`` to
    its ``domain-name`` to the subnet's ``domain_name``; DHCPv6 had only the
    first, so a v6 client using stateful or stateless DHCPv6 got no search
    list from the server while the RA on the same link carried one. Using the
    same function means the two can never disagree about what the list is.

    A scope that sets ``domain-search`` itself — under either key spelling
    the renderers accept — keeps it untouched. ``slaac`` scopes render no
    option-data at all, so nothing is added there (and the bundle stays
    byte-identical for them).
    """
    if address_family != "ipv6" or v6_address_mode == "slaac":
        return options
    if options.get("domain-search") or options.get("domain_search"):
        return options
    search = resolve_dnssl(options, getattr(subnet, "domain_name", None))
    if not search:
        return options
    return {**options, "domain-search": search}


def _scope_sets_option_15(options: dict[str, Any]) -> bool:
    """True when a scope already carries a non-empty option 15, in any
    spelling the renderers accept: ``domain-name`` / ``domain_name``, a raw
    ``code:15`` / ``opt-15`` key, or a ``{"code": 15}`` / ``{"name":
    "domain-name"}`` entry in the raw ``option_data`` list. Injecting a second
    copy next to one of these would hand Kea a duplicate option-data entry.
    """
    for key, val in options.items():
        if key == "option_data":
            continue
        if val in (None, "", []):
            continue
        if key in ("domain-name", "domain_name") or option_key_code(key) == 15:
            return True
    raw = options.get("option_data")
    if isinstance(raw, list):
        for entry in raw:
            if isinstance(entry, dict) and (
                entry.get("code") == 15 or entry.get("name") == "domain-name"
            ):
                return True
    return False


def _with_v4_domain_name(
    options: dict[str, Any],
    subnet: Subnet,
    *,
    address_family: str,
) -> dict[str, Any]:
    """Default a DHCPv4 scope's ``domain-name`` (option 15) to its subnet's
    domain name (#5895), the v4 counterpart of ``_with_v6_domain_search``.

    The docs said the subnet's ``domain_name`` was served as option 15, but
    only the v6 path read it, so a v4 client got a DNS suffix only when the
    scope set ``domain-name`` itself. A scope that sets ``domain-name`` (any
    spelling the renderers accept) keeps it untouched. The subnet value is
    validated again here, since it is written by non-superadmins and ends up
    in Kea's config; one that fails is not served.
    """
    if address_family == "ipv6":
        return options
    if _scope_sets_option_15(options):
        return options
    domain = (getattr(subnet, "domain_name", None) or "").strip()
    if not domain:
        return options
    try:
        domain = validate_dnssl_name(domain)
    except ValueError:
        log.warning("dhcp_subnet_domain_name_dropped", subnet_id=str(subnet.id))
        return options
    return {**options, "domain-name": domain}


def _loadable_policy_classes(
    classes: tuple[DevicePolicyClassDef, ...], defined: set[str]
) -> tuple[DevicePolicyClassDef, ...]:
    """Device-policy classes Kea can load, in the order given (#6544). Only a
    hand-written override can be wrong; ``defined`` is what comes before them."""
    known = set(defined)
    kept: list[DevicePolicyClassDef] = []
    for c in classes:
        why = test_structure_problem(c.match_expression)
        if why is None and any(
            not is_member_builtin(r) and r not in known for r in member_refs(c.match_expression)
        ):
            why = "its test names a class that is not defined before it"
        if why:
            _log_left_out("device_policy_class", c.name, why)
            continue
        known.add(c.name)
        kept.append(c)
    return tuple(kept)


def _client_class_def(c: DHCPClientClass, families: frozenset[str] | None = None) -> ClientClassDef:
    """A client class with the options each daemon gets (#1229, #1295).
    ``families`` is narrower than the row's when a class its test names is not
    defined in one of the daemons (#6544)."""
    options = canonical_domain_options(c.options)
    family = c.address_family or "ipv4"
    if families is not None:
        family = "dual" if len(families) > 1 else next(iter(families))
    if family == "dual":
        v4, v6 = options_for_family(options, "ipv4"), options_for_family(options, "ipv6")
    elif family == "ipv6":
        v4, v6 = {}, options
    else:
        v4, v6 = options, {}
    return ClientClassDef(
        name=c.name,
        # Kea refuses a test of spaces; without one the key is left out.
        match_expression=c.match_expression if (c.match_expression or "").strip() else "",
        description=c.description or "",
        options=options,
        address_family=family,
        options_v4=v4,
        options_v6=v6,
    )


def _with_location_options(
    location_erls: dict[uuid.UUID, Any],
    subnet: Subnet,
    options: dict[str, Any],
    *,
    address_family: str,
) -> dict[str, Any]:
    """Merge the #972 DHCP location options into a scope's option mapping.

    A phone that supports RFC 4776 / RFC 6225 learns its own civic address at
    lease time, with no HELD exchange and no LLDP-MED. Rendered per SCOPE,
    which is the floor-level answer — DHCP cannot know the room.

    **IPv4 only, and that is a correctness gate rather than a limitation.**
    Options 99 and 123 are DHCPv4 codes in the ``dhcp4`` option space; the v6
    equivalents are 36 and 63 and are not implemented. Emitting these into a
    ``Dhcp6`` scope is not a harmless no-op — the agent's v6 renderer passes
    the raw passthrough through verbatim and kea-dhcp6 then rejects the WHOLE
    config, which is the "DHCP stops for every client" outcome this feature is
    otherwise careful to avoid. An ERL reached by a ``vlan`` or
    ``site_default`` binding applies to both families, so that case is real
    rather than hypothetical.

    Otherwise: additive and append-only (phone profiles and the importers use
    the same raw passthrough, so this never displaces an operator's option),
    and silent when there is nothing to say, so the rendered config stays
    byte-identical to one without the feature and an unchanged bundle never
    triggers a spurious Kea reload.
    """
    if address_family != "ipv4":
        return options
    erl = location_erls.get(subnet.id)
    if erl is None:
        return options
    entries = kea_option_data(erl)
    if not entries:
        return options
    existing = options.get("option_data")
    merged = list(existing) if isinstance(existing, list) else []
    merged.extend(entries)
    return {**options, "option_data": merged}
