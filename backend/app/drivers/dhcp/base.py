"""Abstract DHCP driver base class and neutral data structures.

Mirrors ``app.drivers.dns.base``. The control-plane DHCP driver is a thin
translator: it renders DB state into a canonical backend-neutral
``ConfigBundle``, hash-keyed by SHA-256 ETag for agent long-poll. Per
CLAUDE.md non-negotiable #10, no daemon specifics leak into the service
layer — the service only touches ``DHCPDriver``.
"""

from __future__ import annotations

import hashlib
import json
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

# ── Neutral record / scope data shapes ──────────────────────────────────────


# Canonical DHCP options SpatiumDDI models as first-class.
# Standard options use their RFC 2132 / IANA names; Kea names map 1:1.
STANDARD_OPTION_NAMES: frozenset[str] = frozenset(
    {
        "routers",  # option 3
        "dns-servers",  # option 6  (domain-name-servers)
        "domain-name",  # option 15
        "broadcast-address",  # option 28
        "ntp-servers",  # option 42  (NTP servers — requested explicitly)
        "tftp-server-name",  # option 66
        "bootfile-name",  # option 67
        "tftp-server-address",  # option 150 (TFTP via address, Cisco IP phones)
        "domain-search",  # option 119
        "mtu",  # option 26
        "time-offset",  # option 2
    }
)


@dataclass(frozen=True)
class PoolDef:
    """A pool (range) inside a scope."""

    start_ip: str
    end_ip: str
    pool_type: str = "dynamic"  # dynamic | excluded | reserved | pd
    name: str = ""
    class_restriction: str | None = None
    # Reserved, never rendered (#1689): Kea has no per-pool lifetime and no
    # driver reads this. The API refuses a non-null value; the field stays
    # so old rows still load and the bundle ETag does not shift on upgrade.
    lease_time_override: int | None = None
    options_override: dict[str, Any] | None = None
    # DHCPv6 prefix delegation (issue #368) — only for pool_type == "pd".
    # ``pd_prefix`` is the delegatable prefix CIDR, ``delegated_length`` the
    # per-client delegated prefix size, ``excluded_prefix`` an optional
    # RFC 6603 excluded sub-prefix.
    pd_prefix: str | None = None
    delegated_length: int | None = None
    excluded_prefix: str | None = None


@dataclass(frozen=True)
class StaticAssignmentDef:
    """A reservation (MAC/client-id → IP) inside a scope."""

    ip_address: str
    # ``None`` for a DUID-only DHCPv6 reservation (#3900).
    mac_address: str | None
    hostname: str = ""
    client_id: str | None = None
    options_override: dict[str, Any] | None = None
    # DHCPv6 DUID (issue #368) — when set on a v6 scope the Kea driver keys
    # the reservation on ``duid`` instead of ``hw-address``.
    duid: str | None = None


@dataclass(frozen=True)
class ClientClassDef:
    """A client class with a match expression and option overrides.

    ``address_family`` (``ipv4`` | ``ipv6`` | ``dual``) says which daemons the
    class renders into (#1229). ``options_v4`` / ``options_v6`` are the parts
    of ``options`` each daemon gets — all of them for a single-family class,
    split by what each option is valid in for a ``dual`` one (#1295). The
    control plane computes the split because only it holds the option tables.
    """

    name: str
    match_expression: str = ""
    description: str = ""
    options: dict[str, Any] = field(default_factory=dict)
    address_family: str = "ipv4"
    options_v4: dict[str, Any] = field(default_factory=dict)
    options_v6: dict[str, Any] = field(default_factory=dict)

    def in_family(self, family: str) -> bool:
        return self.address_family in (family, "dual")


# #6539: true for iPXE and nothing else (it sends the four letters as its
# user class, option 77, with no length byte). The agent renderer has a copy.
IPXE_USER_CLASS_TEST = "substring(option[77].hex,0,4) == 'iPXE'"


@dataclass(frozen=True)
class PXEClassDef:
    """A rendered PXE / iPXE client class (issue #51).

    Distinct shape from :class:`ClientClassDef` because PXE classes
    carry per-class ``next_server`` + ``boot_file_name`` rather than
    relying on Kea's global option-data — the boot file the client
    pulls is what differentiates BIOS / UEFI / HTTP-boot
    architectures, so each match must override these fields. Kea
    evaluates classes in declared order; we render chain rules first
    (#6539), then in (priority ASC, profile_id ASC, match_id ASC) so
    config diffs stay stable.

    ``match_expression`` is the Kea ``test`` expression composed
    from the operator's ``vendor_class_match`` (option 60 substring)
    and ``arch_codes`` (option 93 enumeration) on
    ``DHCPPXEArchMatch``, plus the iPXE user class for a chain rule.
    Empty match = always match (paired with a low priority so it acts
    as a fallthrough).

    ``excludes_ipxe`` is set on a first-stage rule of a profile that has
    a chain rule: its boot fields are not for iPXE (#6539).
    """

    name: str
    match_expression: str
    next_server: str
    boot_file_name: str
    is_ipxe_chain: bool = False
    excludes_ipxe: bool = False


@dataclass(frozen=True)
class PhoneClassDef:
    """A rendered VoIP phone client-class (issue #112 phase 1).

    Same shape as :class:`ClientClassDef` — a name, a Kea ``test``
    expression, and an option-data dict — but kept as a separate type
    so the assembler / driver can layer phone-specific logic later
    (subnet-scoped class evaluation, vendor-class chip rendering in
    config diff, etc) without disturbing the generic client-classes
    pipeline.

    The ``options`` dict carries Kea ``option-data`` entries keyed by
    the SpatiumDDI option-name lookup (same map the renderer applies
    to scope-level options). Entries with no ``name`` mapping fall
    back to ``code: <int>`` form which Kea also accepts.
    """

    name: str
    match_expression: str
    options: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class DevicePolicyClassDef:
    """A rendered fingerprint-driven device-policy class (issue #700).

    Kept distinct from :class:`ClientClassDef` because it carries a
    ``lease_time`` that becomes Kea's per-class ``valid-lifetime`` — the
    "short leases for unknown devices" half of the issue's NAC-lite
    outcome, which a plain client class has no field for.

    ``match_expression`` is already compiled (see
    ``services.dhcp.device_policy``) and is never empty here: the
    assembler drops a policy that compiles to nothing rather than
    emitting a testless class, which Kea assigns to no packet (#3404).
    """

    name: str
    match_expression: str
    options: dict[str, Any] = field(default_factory=dict)
    lease_time: int | None = None


@dataclass(frozen=True)
class MACSyncResult:
    """What one :meth:`DHCPDriver.sync_mac_blocks` changed and saw."""

    added: int = 0
    removed: int = 0
    #: Whether the server enforces its deny list now. ``None`` when the
    #: driver has no such list, so nothing was read.
    deny_enabled: bool | None = None
    #: True when this sync switched the deny list on.
    enabled_now: bool = False
    #: Deny entries that are not SpatiumDDI's, as ``{"mac", "description"}``.
    #: They are never removed.
    others: tuple[dict[str, str], ...] = ()
    #: Rows of ``DHCPServer.deny_legacy_blocks`` whose entry the server still
    #: has to accept a change for; the caller keeps only these.
    legacy_pending: tuple[dict[str, str], ...] = ()


class MACSyncError(RuntimeError):
    """A deny-list change the server refused; ``result`` is what did happen."""

    def __init__(self, message: str, result: MACSyncResult) -> None:
        super().__init__(message)
        self.result = result


@dataclass(frozen=True)
class MACBlockDef:
    """A blocked MAC address — group-global deny entry.

    Rendered into Kea's reserved ``DROP`` client class and into the
    Windows DHCP server-level deny-filter list. ``mac_address`` is
    normalized to colon-separated lowercase (``aa:bb:cc:dd:ee:ff``)
    before it reaches the agent.
    """

    mac_address: str
    reason: str = "other"
    description: str = ""


@dataclass(frozen=True)
class ScopeDef:
    """A DHCP scope — one subnet configuration."""

    subnet_cidr: str
    lease_time: int = 86400
    min_lease_time: int | None = None
    max_lease_time: int | None = None
    options: dict[str, Any] = field(default_factory=dict)
    pools: tuple[PoolDef, ...] = ()
    statics: tuple[StaticAssignmentDef, ...] = ()
    is_active: bool = True
    # "ipv4" → Dhcp4 rendering, "ipv6" → Dhcp6 rendering. Defaults to "ipv4"
    # so legacy bundles (before address_family existed) keep working.
    address_family: str = "ipv4"
    # DHCPv6 operating mode (issue #52) — "stateful" | "stateless" | "slaac".
    # Only consulted when ``address_family == "ipv6"``; drives whether the
    # Kea driver renders address pools and/or option-data for the subnet6.
    # Defaults to "stateful" so v4 scopes + pre-#52 bundles render unchanged.
    v6_address_mode: str = "stateful"
    # DHCP relay-agent IPs (issue #337). When non-empty the Kea driver
    # emits ``relay: {"ip-addresses": [...]}`` on the rendered subnet so a
    # centralized server selects this scope for traffic forwarded by a
    # relay (matched on ``giaddr``). Empty tuple (default) → no relay
    # block, preserving direct-attach subnet selection + legacy bundles.
    relay_addresses: tuple[str, ...] = ()
    # Kea lease cache (issue #637) — per-scope override. ``None`` = inherit the
    # group-wide ``ConfigBundle.lease_cache_threshold`` / ``_max_age``. Note
    # 0.0 is a MEANINGFUL value (caching explicitly disabled), so every consumer
    # must test ``is not None`` rather than truthiness.
    lease_cache_threshold: float | None = None
    lease_cache_max_age: int | None = None
    # #2731: the names (in ``ConfigBundle.pxe_classes``) of the classes of the
    # PXE profile bound to this scope, in evaluation order. Kea evaluates them
    # for this subnet's clients only. Rendered for the whole server instead, a
    # profile bound to one scope booted the PXE clients of every scope on it.
    # Empty (the default) = no PXE class answers this scope. v4 scopes only,
    # like the classes themselves.
    pxe_class_names: tuple[str, ...] = ()
    # #6420: the names (in ``ConfigBundle.phone_classes``) of the phone profiles
    # without an option 60 match that are attached to this scope. Such a profile
    # answers every client of its scopes and of no other. v4 scopes only.
    phone_class_names: tuple[str, ...] = ()
    # #6867 — the id Kea files the subnet's leases under, stored on the scope so
    # that it outlives a change of the CIDR. ``None`` = the agent makes it from
    # the CIDR.
    kea_subnet_id: int | None = None


@dataclass(frozen=True)
class RAConfigDef:
    """One IPv6 Router-Advertisement stanza for an RA-enabled subnet (#524).

    The control plane resolves the M/O flags (from the scope's DHCPv6 mode
    or the operator override) and the RDNSS/DNSSL from effective DNS
    settings, then ships this to the DHCP agent which renders + runs radvd.
    ``interface`` may be empty — the agent falls back to its
    ``RADVD_DEFAULT_IFACE`` env in that case.
    """

    subnet_cidr: str
    interface: str = ""
    managed_flag: bool = False  # RA M flag
    other_flag: bool = False  # RA O flag
    router_lifetime: int = 1800
    max_interval: int = 600
    prefix_on_link: bool = True
    prefix_autonomous: bool = True
    prefix_valid_lifetime: int = 86400
    prefix_preferred_lifetime: int = 14400
    rdnss: tuple[str, ...] = ()  # RDNSS (RFC 8106) IPv6 resolver addresses
    dnssl: tuple[str, ...] = ()  # DNSSL search domains


@dataclass(frozen=True)
class ServerOptionsDef:
    """Global server options (inherited by scopes unless overridden)."""

    options: dict[str, Any] = field(default_factory=dict)
    lease_time: int = 86400


@dataclass(frozen=True)
class FailoverConfig:
    """Kea HA (``libdhcp_ha.so``) configuration for one peer.

    Carried on ``ConfigBundle.failover`` when the server is a member of
    a ``DHCPServerGroup`` that contains another Kea peer. HA tuning
    comes from the group's columns; per-peer URLs come from each
    ``DHCPServer.ha_peer_url``. ``this_server_name`` tells the local
    peer which of the two entries in ``peers`` refers to itself — Kea
    keys HA rules off the matching ``name``.

    ``channel_id`` / ``channel_name`` retain their names for wire
    compatibility with the agent, but under the group-centric model
    they carry the group's id / name.
    """

    channel_id: str
    channel_name: str
    mode: str  # load-balancing | hot-standby
    this_server_name: str  # name used in the local peer's "this-server-name"
    peers: tuple[dict[str, Any], ...]  # [{name, url, role, auto-failover}, ...]
    heartbeat_delay_ms: int = 2000
    max_response_delay_ms: int = 60000
    max_ack_delay_ms: int = 10000
    max_unacked_clients: int = 5
    # The group's HA peer credential (PEM), present only once every Kea
    # member's agent renders it — see ``services/dhcp/ha_peer_auth.py``. Part
    # of the ETag via ``asdict``, so a rotation (or the gate opening) reaches
    # every peer. ``repr=False`` keeps the key out of any repr of the bundle.
    tls_ca_pem: str | None = field(default=None, repr=False)
    tls_cert_pem: str | None = field(default=None, repr=False)
    tls_key_pem: str | None = field(default=None, repr=False)


def _scope_payload(scope: ScopeDef) -> dict[str, Any]:
    """``asdict(scope)`` for the ETag, without ``phone_class_names`` (#6420)
    when it is empty, so a scope that does not use it keeps its etag."""
    payload = asdict(scope)
    if not scope.phone_class_names:
        del payload["phone_class_names"]
    return payload


def _pxe_payload(p: PXEClassDef) -> dict[str, Any]:
    """``asdict(p)`` for the ETag, without ``excludes_ipxe`` (#6539) when it is
    false, so a profile with no chain rule keeps its etag."""
    payload = asdict(p)
    if not p.excludes_ipxe:
        del payload["excludes_ipxe"]
    return payload


@dataclass
class ConfigBundle:
    """Everything an agent needs to configure and run a DHCP daemon.

    Hash-keyed (``etag``) so the agent long-poll endpoint can return
    ``304 Not Modified`` when nothing has changed.
    """

    server_id: str
    server_name: str
    driver: str  # kea | windows_dhcp
    roles: tuple[str, ...]
    options: ServerOptionsDef
    scopes: tuple[ScopeDef, ...]
    client_classes: tuple[ClientClassDef, ...]
    generated_at: datetime
    mac_blocks: tuple[MACBlockDef, ...] = ()
    pxe_classes: tuple[PXEClassDef, ...] = ()
    phone_classes: tuple[PhoneClassDef, ...] = ()
    # #700 — fingerprint-driven device policies, already compiled to Kea
    # match expressions. Ordered by (priority, name) at assembly time;
    # Kea evaluates client-classes in declaration order, so the ordering
    # is behaviour rather than presentation.
    device_policy_classes: tuple[DevicePolicyClassDef, ...] = ()
    etag: str = ""
    # Populated when the server's group has ≥ 2 Kea members. The
    # agent's Kea renderer injects ``libdhcp_ha.so`` + the ``high-
    # availability`` config block when this is present.
    failover: FailoverConfig | None = None
    # Issue #365 — Kea ``dhcp-socket-type`` for the Dhcp4 daemon, derived
    # from ``DHCPServerGroup.dhcp_socket_mode`` (``direct`` → ``raw``,
    # ``relay`` → ``udp``). Defaults to ``raw`` so a bundle built without a
    # group (or by an older control plane) still serves directly-attached
    # clients. v6 is unaffected — DHCPv6 has no socket-type concept.
    dhcp_socket_type: str = "raw"
    # Issue #637 — Kea lease cache, group-wide default (per-scope overrides ride
    # on ScopeDef). ``cache-threshold`` 0.0 disables caching, which is what Kea
    # 2.6 did implicitly; Kea 3.0 defaults it to 0.25. We default to 0.0 so the
    # 2.6 → 3.0 jump does not silently suppress the memfile writes that drive
    # lease-events → DDNS + the IPAM lease mirror. ``cache-max-age`` None = uncapped.
    lease_cache_threshold: float = 0.0
    lease_cache_max_age: int | None = None
    # #980 — Kea ``multi-threading.thread-pool-size``, from
    # ``DHCPServerGroup.kea_thread_pool_size``. 0 = Kea's own auto-sizing
    # (one worker per host CPU, ignoring the cgroup share), which measured
    # 2.9x worse than a single worker on a CPU-constrained node. Defaults to
    # 1 here as well as in the column so a bundle built without a group is
    # not silently handed the auto behaviour this exists to replace.
    kea_thread_pool_size: int = 1
    # #980 — render ``kea-dhcp4.packets`` / ``kea-dhcp6.packets`` at INFO
    # (True, today's behaviour) or WARN (False, ~1.30x more packets served,
    # at the cost of the two per-packet log codes that carry the source
    # address and interface). See DHCPServerGroup.kea_packet_logging.
    kea_packet_logging: bool = True
    # #54 — keep each client's relay agent information (option 82) on its
    # lease, so a unicast renewal, which never carries option 82, still
    # matches the class its pool is restricted to. Set when a Dhcp4 client
    # class of the group tests option 82 (``option_validation.
    # relay_info_retention``). Kea renders it as ``stash-agent-options`` +
    # ``store-extended-info``; the Windows driver ignores it. Hashed into the
    # ETag only when True, so a group with no such class keeps its ETag.
    relay_info_retention: bool = False
    # IPv6 Router-Advertisement config (issue #524) — one entry per
    # RA-enabled IPv6 subnet the server's group serves. ``radvd_conf`` is
    # the pre-rendered radvd.conf text the agent writes verbatim; the
    # structured ``ra_configs`` rides along for the etag + debug/MCP view.
    ra_configs: tuple[RAConfigDef, ...] = ()
    radvd_conf: str = ""
    # #3790 — incremental subnet apply. ``None`` = the agent reloads the whole
    # config on every change, as before. Otherwise ``{"ok": True, "role":
    # "standalone" | "primary" | "standby", "partner_applied_subnet_ids":
    # [...] | None}``: the agent may apply a subnet-only change through Kea's
    # subnet_cmds / host_cmds hooks, and in an HA pair applies the ordering
    # rule (the standby carries desired + what the primary has, the primary
    # carries desired limited to what the standby has).
    incremental: dict[str, Any] | None = None
    # #5704 — run the agent's DISCOVER watch. True while an enabled
    # ``dhcp_discover_flood`` alert rule exists and this is a Kea agent server.
    # Hashed into the ETag only when True (so every other bundle keeps its
    # etag); the wire bundle carries it either way, so an agent told to stop
    # hears it rather than inferring it from a missing key.
    discover_watch: bool = False

    def compute_etag(self) -> str:
        """Compute a stable SHA-256 of the bundle contents (excluding etag/timestamp)."""
        payload = {
            "server_id": self.server_id,
            "server_name": self.server_name,
            "driver": self.driver,
            "roles": sorted(self.roles),
            "options": asdict(self.options),
            "scopes": [_scope_payload(s) for s in self.scopes],
            "client_classes": [asdict(c) for c in self.client_classes],
            "mac_blocks": [asdict(m) for m in self.mac_blocks],
            "pxe_classes": [_pxe_payload(p) for p in self.pxe_classes],
            "phone_classes": [asdict(c) for c in self.phone_classes],
            "device_policy_classes": [asdict(c) for c in self.device_policy_classes],
            "failover": asdict(self.failover) if self.failover else None,
            "dhcp_socket_type": self.dhcp_socket_type,
            "lease_cache_threshold": self.lease_cache_threshold,
            "lease_cache_max_age": self.lease_cache_max_age,
            "kea_thread_pool_size": self.kea_thread_pool_size,
            "kea_packet_logging": self.kea_packet_logging,
            "ra_configs": [asdict(r) for r in self.ra_configs],
            "radvd_conf": self.radvd_conf,
        }
        # #54 — only when set: adding the key unconditionally would move the
        # ETag of every group on upgrade and re-push a config nothing changed.
        if self.relay_info_retention:
            payload["relay_info_retention"] = True
        # Only when set, so every bundle that does not use it keeps its etag.
        if self.incremental is not None:
            payload["incremental"] = self.incremental
        if self.discover_watch:
            payload["discover_watch"] = True
        blob = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
        return "sha256:" + hashlib.sha256(blob).hexdigest()


# ── Batch write items / results ─────────────────────────────────────────────
#
# These mirror the DNS side (``RecordChange`` / ``RecordChangeResult``) —
# neutral input + output shapes so the service layer can dispatch many
# ops as one call to the driver and the driver decides whether to ship
# them one at a time (ABC default) or as a single chunked WinRM round
# trip (Windows DHCP override).


@dataclass(frozen=True)
class ReservationItem:
    """One reservation to upsert. Matches ``apply_reservation`` args."""

    scope_id: str
    ip_address: str
    mac_address: str
    hostname: str = ""
    description: str = ""


@dataclass(frozen=True)
class RemoveReservationItem:
    """One reservation to delete by (scope_id, mac_address)."""

    scope_id: str
    mac_address: str


@dataclass(frozen=True)
class ExclusionItem:
    """One exclusion range to add."""

    scope_id: str
    start_ip: str
    end_ip: str


@dataclass(frozen=True)
class ReservationResult:
    """Per-op result from ``apply_reservations`` / ``remove_reservations``.

    ``item`` is the input echoed back so callers can zip results with
    their source list without re-tracking identity. Per-op failures
    surface as ``ok=False`` with ``error`` populated; whole-batch
    failures raise from the driver (auth, connection refused, PS
    parse error) and never land here.
    """

    ok: bool
    item: ReservationItem | RemoveReservationItem
    error: str | None = None


@dataclass(frozen=True)
class ExclusionResult:
    """Per-op result from ``apply_exclusions``."""

    ok: bool
    item: ExclusionItem
    error: str | None = None


# ── Relay-agent (option 82) match, backend-neutral (#54) ────────────────────


@dataclass(frozen=True)
class RelayMatchCondition:
    """One test on a DHCPv4 relay agent information (option 82) sub-option.

    ``value`` is the decoded bytes (never text), so no driver ever sees an
    operator-typed character. ``op`` is one of ``exists`` / ``not_exists`` /
    ``equals`` / ``not_equals`` / ``starts_with`` / ``ends_with`` / ``slice``;
    ``offset`` is set only for ``slice``. The service layer validates all of
    it; a driver compiles it and does not re-check ranges.
    """

    sub_option: int
    op: str
    value: bytes | None = None
    offset: int | None = None


@dataclass(frozen=True)
class RelayMatchSpec:
    """An option-82 client-class match: ``combine`` (``all`` | ``any``) of conditions."""

    combine: str
    conditions: tuple[RelayMatchCondition, ...]


# ── Driver abstract base ────────────────────────────────────────────────────


class DHCPDriver(ABC):
    """Abstract base class for DHCP backend drivers.

    Drivers are pure renderers + single-op appliers. Daemon lifecycle runs in
    the agent container; the control plane only formulates config. Stateless.
    """

    name: str = "abstract"
    # #1347 — how this driver spells a raw option code, and so which raw keys
    # it serves: ``"code"`` reads ``code:NN`` and drops ``opt-NN``; ``"opt"``
    # (Windows) reads ``opt-NN`` and drops ``code:NN``. Declared here rather
    # than decided in a router, so a new driver states its own spelling
    # instead of silently getting Kea's.
    raw_option_spelling: str = "code"
    # #7468 — whether a server of this driver is ever told of its group's MAC
    # blocks, by the ConfigBundle or by ``sync_mac_blocks``. False unless the
    # driver says so, so a new one is reported as not enforcing them rather
    # than shown as if it did.
    enforces_mac_blocks: bool = False

    @abstractmethod
    def render_config(self, bundle: ConfigBundle) -> str:
        """Render the daemon's top-level config (JSON for Kea, text for ISC)."""

    def compile_relay_match(self, spec: RelayMatchSpec) -> str:
        """The backend's client-class test for an option-82 ``spec`` (#54).

        Only drivers that render client classes implement it; the default
        refuses so a caller cannot get an empty (match-everything) test.
        """
        raise NotImplementedError(f"{self.name} cannot render option 82 matches")

    def relay_match_support(self, spec: RelayMatchSpec) -> tuple[bool, str]:
        """Can this backend carry ``spec``? ``(supported, reason)`` (#54)."""
        return (False, f"{self.name} does not support option 82 matching")

    @abstractmethod
    async def apply_config(self, server: Any, bundle: ConfigBundle) -> None:
        """Push and activate a full config bundle (agent-side)."""

    @abstractmethod
    async def reload(self, server: Any) -> None:
        """Instruct the daemon to re-read its config."""

    @abstractmethod
    async def restart(self, server: Any) -> None:
        """Restart the daemon (used on unrecoverable config changes)."""

    @abstractmethod
    async def get_leases(self, server: Any) -> list[dict[str, Any]]:
        """Fetch the current lease list from the daemon."""

    @abstractmethod
    async def health_check(self, server: Any) -> tuple[bool, str]:
        """Return (ok, message)."""

    @abstractmethod
    def validate_config(self, bundle: ConfigBundle) -> tuple[bool, list[str]]:
        """Validate a bundle before apply. Returns (ok, errors)."""

    @abstractmethod
    def capabilities(self) -> dict[str, Any]:
        """Return a dict describing what this driver supports."""

    # ── Optional per-object write APIs (Windows DHCP today) ────────────
    #
    # Agent-based drivers (Kea, ISC) configure the daemon through a
    # full-bundle ``apply_config`` — per-object CRUD doesn't apply. Only
    # the Windows driver overrides these. The default implementations
    # raise ``NotImplementedError`` so a caller misrouting a write
    # against a non-Windows server surfaces a clear error instead of
    # silently no-oping.
    #
    # Batch counterparts (``apply_reservations`` etc.) default to a
    # sequential loop over the singular method — so any driver that
    # implements the singular method automatically inherits correct (if
    # slow) bulk behaviour. Windows overrides these to ship each chunk
    # in one WinRM round trip.

    async def apply_reservations(
        self, server: Any, *, items: Sequence[ReservationItem]
    ) -> list[ReservationResult]:
        """Upsert many DHCP reservations against ``server``.

        Default: sequential loop over ``apply_reservation``. Windows DHCP
        overrides to use a single chunked PowerShell script per WinRM
        round trip.
        """
        results: list[ReservationResult] = []
        for item in items:
            try:
                await self.apply_reservation(  # type: ignore[attr-defined]
                    server,
                    scope_id=item.scope_id,
                    ip_address=item.ip_address,
                    mac_address=item.mac_address,
                    hostname=item.hostname,
                    description=item.description,
                )
                results.append(ReservationResult(ok=True, item=item))
            except Exception as exc:  # noqa: BLE001 — per-op isolation
                results.append(ReservationResult(ok=False, item=item, error=str(exc)))
        return results

    async def remove_reservations(
        self, server: Any, *, items: Sequence[RemoveReservationItem]
    ) -> list[ReservationResult]:
        """Delete many DHCP reservations by (scope_id, mac_address)."""
        results: list[ReservationResult] = []
        for item in items:
            try:
                await self.remove_reservation(  # type: ignore[attr-defined]
                    server, scope_id=item.scope_id, mac_address=item.mac_address
                )
                results.append(ReservationResult(ok=True, item=item))
            except Exception as exc:  # noqa: BLE001 — per-op isolation
                results.append(ReservationResult(ok=False, item=item, error=str(exc)))
        return results

    async def apply_exclusions(
        self, server: Any, *, items: Sequence[ExclusionItem]
    ) -> list[ExclusionResult]:
        """Add many exclusion ranges."""
        results: list[ExclusionResult] = []
        for item in items:
            try:
                await self.apply_exclusion(  # type: ignore[attr-defined]
                    server,
                    scope_id=item.scope_id,
                    start_ip=item.start_ip,
                    end_ip=item.end_ip,
                )
                results.append(ExclusionResult(ok=True, item=item))
            except Exception as exc:  # noqa: BLE001 — per-op isolation
                results.append(ExclusionResult(ok=False, item=item, error=str(exc)))
        return results

    async def sync_mac_blocks(
        self, server: Any, *, desired: Sequence[MACBlockDef]
    ) -> MACSyncResult:
        """Reconcile the server's MAC deny-list against ``desired``.

        Windows DHCP has a server-level deny filter list that we keep in
        sync with the SpatiumDDI group's ``DHCPMACBlock`` rows. Kea-based
        drivers do NOT implement this: their blocklist ships via the
        ConfigBundle + rendered DROP class, not as a per-object write.

        Drivers that push no per-object MAC filter inherit this default no-op.
        Whether the blocks reach their servers by another way is what
        ``enforces_mac_blocks`` says: they do for Kea (the bundle), and not
        for FortiGate (#7468).
        """
        return MACSyncResult()


__all__ = [
    "STANDARD_OPTION_NAMES",
    "ClientClassDef",
    "ConfigBundle",
    "DHCPDriver",
    "ExclusionItem",
    "ExclusionResult",
    "MACBlockDef",
    "MACSyncError",
    "MACSyncResult",
    "PXEClassDef",
    "PhoneClassDef",
    "PoolDef",
    "RAConfigDef",
    "RelayMatchCondition",
    "RelayMatchSpec",
    "RemoveReservationItem",
    "ReservationItem",
    "ReservationResult",
    "ScopeDef",
    "ServerOptionsDef",
    "StaticAssignmentDef",
]
