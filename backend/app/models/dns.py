"""DNS data models: server groups, servers, views, zones, records, ACLs, blocking lists."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    DDL,
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    ColumnElement,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    Sequence,
    String,
    Table,
    Text,
    UniqueConstraint,
    event,
    func,
)
from sqlalchemy import text as sa_text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates

from app.models.base import Base, SoftDeleteMixin, TimestampMixin, UUIDPrimaryKeyMixin

#: Stored default of ``DNSServerOptions.allow_recursion`` (#1817).
#: Stored default for ``DNSServerOptions.allow_query_cache``. Not rendered
#: into named.conf (#2264): only a value that differs from it is shipped.
DEFAULT_ALLOW_QUERY_CACHE: tuple[str, ...] = ("localhost", "localnets")

DEFAULT_ALLOW_RECURSION: tuple[str, ...] = (
    "localhost",
    "localnets",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "fe80::/10",
)


class DNSServerZoneState(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Per-server zone-loaded-serial snapshot.

    Each agent posts back the serial it *actually rendered* after a
    successful config apply — the "ground truth" of what's live on
    that particular server, as distinct from ``DNSZone.last_serial`` which
    is the value the control plane most-recently pushed.

    Unique on ``(server_id, zone_id)`` so the evaluator can drive a
    single row per pair — upserts replace the previous snapshot
    rather than accumulating history.

    Drift detection: for every zone in a group, compare each server's
    ``current_serial`` to the others. Equal → in sync. Different →
    surface "N of M on serial X, rest on Y" on the zone detail page
    and (optionally, via the alerts framework) as a ``zone_serial_drift``
    alert rule.

    **After a restore** (#7319) the row of each agent server and primary zone
    says instead which serial the server is awaited at: ``current_serial``
    holds MINUS that serial until the server, sent the restored zones, reports
    it or a later one. Until then it has reported nothing. A sign rather than
    a column of its own, because the replay writes it into the archive's
    schema, and no archive taken so far has such a column. So nothing reads
    ``current_serial`` itself: ``reported_serial`` is what the server reported,
    ``awaited_serial`` what it is awaited at, and one of them is None.
    """

    __tablename__ = "dns_server_zone_state"
    __table_args__ = (
        UniqueConstraint("server_id", "zone_id", name="uq_dns_server_zone_state"),
        Index("ix_dns_server_zone_state_zone", "zone_id"),
    )

    server_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_server.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    zone_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_zone.id", ondelete="CASCADE"),
        nullable=False,
    )
    current_serial: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    reported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    @property
    def reported_serial(self) -> int | None:
        return None if self.current_serial < 0 else int(self.current_serial)

    @property
    def awaited_serial(self) -> int | None:
        return -int(self.current_serial) if self.current_serial < 0 else None

    @classmethod
    def is_awaited(cls) -> ColumnElement[bool]:
        """For a query: the rows with an ``awaited_serial``."""
        return cls.current_serial < 0


class DNSDelegationCheck(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """The latest delegation health check of one zone (#4736).

    A zone can be served correctly and still be unreachable because what its
    parent publishes (NS set, glue, DS) is wrong. One row per zone, replaced
    by each check, cascading with the zone.

    ``status`` is ``healthy`` | ``warning`` | ``unhealthy`` | ``skipped`` |
    ``error``. ``skipped`` means there was nothing to compare against (no
    parent in the group, or a public parent and the outbound lookup is off)
    and says so in ``summary``; it is never read as healthy. ``findings`` is a
    list of ``{code, severity, subject, message}``. ``source`` is where the
    parent's side came from: ``group`` (the parent zone in the same server
    group) or ``public`` (the parent's own nameservers).
    """

    __tablename__ = "dns_delegation_check"
    __table_args__ = (
        UniqueConstraint("zone_id", name="uq_dns_delegation_check_zone"),
        Index("ix_dns_delegation_check_status", "status"),
    )

    zone_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("dns_zone.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    source: Mapped[str | None] = mapped_column(String(16), nullable=True)
    parent_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    findings: Mapped[list] = mapped_column(
        JSONB, nullable=False, default=list, server_default=sa_text("'[]'::jsonb")
    )
    parent_ns: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    child_ns: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class DNSSecondaryZoneState(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """What one secondary's own daemon says about one secondary zone (#4732).

    ``DNSServerZoneState`` holds the serial a server serves; this holds the
    rest of what the receiving side knows: when the zone expires and is next
    due a refresh, and the SOA timers the secondary is running on. Every
    time column is NULL until the agent reports it, and NULL means unknown,
    never "fine" (a zone that has not transferred yet has no ``expires_at``).

    One row per ``(server_id, zone_id)``, replaced by each report. The rows
    cascade with the server and the zone, so purging either clears them.
    """

    __tablename__ = "dns_secondary_zone_state"
    __table_args__ = (
        UniqueConstraint("server_id", "zone_id", name="uq_dns_secondary_zone_state"),
        Index("ix_dns_secondary_zone_state_zone", "zone_id"),
    )

    server_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_server.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    zone_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_zone.id", ondelete="CASCADE"),
        nullable=False,
    )
    serial: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_refresh_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_loaded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    soa_refresh: Mapped[int | None] = mapped_column(Integer, nullable=True)
    soa_retry: Mapped[int | None] = mapped_column(Integer, nullable=True)
    soa_expire: Mapped[int | None] = mapped_column(Integer, nullable=True)
    reported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class DNSIngestSnapshot(Base):
    """What one agent last reported for one dynamic zone's external records (#2654).

    The ingest-back loop (#641) mirrors records an RFC 2136 writer injected
    into a live daemon. In a group with several agent servers each one is an
    independent primary and the writer usually talks to only one of them, so
    "absent from this server's report" cannot mean "the writer withdrew it":
    the other servers may simply not have it yet. The reconcile therefore
    works on CHANGE (what appeared on or vanished from a server since its
    previous report), and this row is that previous report: the external
    ``(name, type, value)`` keys the server held, after the managed-name and
    daemon-owned filters. See ``app.services.dns.ingest``.

    One row per ``(server, zone)``, replaced on every report from an enabled
    server (a paused one keeps its pre-pause row). Purged with the other
    per-server zone state when a server or zone changes group. Never aged
    out: however long a server was away, what it held when it left is the
    right baseline for what changed on it since.
    """

    __tablename__ = "dns_ingest_snapshot"

    server_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_server.id", ondelete="CASCADE"),
        primary_key=True,
    )
    zone_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_zone.id", ondelete="CASCADE"),
        primary_key=True,
        index=True,
    )
    # ``[[name_lower, TYPE, value], ...]``: the ingest ``_key`` of each record.
    record_keys: Mapped[list] = mapped_column(
        JSONB, nullable=False, server_default=sa_text("'[]'::jsonb")
    )
    reported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class DNSServerRuntimeState(Base):
    """Latest agent-pushed runtime snapshot for a single DNS server.

    Two pieces of operator-facing diagnostics live here, both pushed
    from the BIND9 agent:

    - ``rendered_files``: the actual ``named.conf`` + zone files the
      agent wrote to disk during its most recent successful structural
      apply, so operators can answer "is the server actually running
      the config we sent?" without SSHing in.
    - ``rndc_status_text``: stdout of ``rndc status`` from a periodic
      poll. Confirms the daemon is up + which zones are loaded.

    One row per server; the agent overwrites both fields independently
    on its own cadence. Windows DNS servers never write here — they
    have no on-disk rendered config to surface and no rndc.
    """

    __tablename__ = "dns_server_runtime_state"

    server_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_server.id", ondelete="CASCADE"),
        primary_key=True,
    )
    rendered_files: Mapped[list[dict] | None] = mapped_column(JSONB, nullable=True)
    rendered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rndc_status_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    rndc_observed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class DNSServerGroup(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Logical cluster of DNS servers sharing configuration (e.g. internal-resolvers, external-auth)."""

    __tablename__ = "dns_server_group"

    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # group_type values: internal | external | dmz | custom
    group_type: Mapped[str] = mapped_column(String(50), nullable=False, default="internal")
    default_view: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_recursive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    # TSIG key shared by all servers in this group, used to authenticate
    # RFC 2136 dynamic updates from the agent over loopback. Auto-generated
    # on first server registration. The BIND9 agent grants it allow-update
    # and allow-transfer on every primary zone the group serves, so the
    # secret is Fernet-encrypted like every other credential (#1364); read
    # and write it through ``group_tsig_secret`` / ``set_group_tsig_secret``
    # in ``app.services.dns.tsig``.
    tsig_key_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    tsig_key_secret_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    tsig_key_algorithm: Mapped[str] = mapped_column(
        String(50), nullable=False, default="hmac-sha256"
    )

    # ── BIND9 catalog zones (RFC 9432) — the group's `is_primary=True`
    # server publishes one catalog of the group's primary zones, for
    # secondaries OUTSIDE the group. BIND 9.18+ only. Other members never
    # consume it: each already gets every zone in its bundle, and consuming
    # would load every zone twice (#3764). The agent stamps the catalog's
    # serial each time the membership in its bundle changes.
    catalog_zones_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    catalog_zone_name: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        default="catalog.spatium.invalid.",
        server_default="catalog.spatium.invalid.",
    )

    # Split-horizon safety flag (issue #25). When True, publishing a
    # private-IP record into a zone in this group requires typed-CIDR
    # confirmation — the safety net catches an operator accidentally
    # exposing internal IPs through a publicly-facing resolver. Off by
    # default; existing groups stay unaffected.
    is_public_facing: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )

    # #1171 — the group's bundles carry each zone's own SOA timers. False while
    # any BIND9 agent of the group writes the literal 3600 600 86400 300 (an
    # older release): the bundles then carry that literal, so every agent
    # serves one SOA under each serial. ``services.dns.soa_timers`` switches it
    # and moves the serial of each zone whose timers differ, in one
    # transaction.
    serves_soa_timers: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="true"
    )

    # #1932 — whether IPAM / DDNS auto-create a subnet's reverse zones in this
    # group when it runs a cloud DNS driver (``CLOUD_DNS_DRIVERS``). Off by
    # default: a cloud provider bills per hosted zone and a /17 makes 128 of
    # them (#1840). Groups on any other driver ignore it.
    auto_reverse_zones_at_provider: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )

    # #4185 — BIND ``max-cache-size`` for each recursive view's cache (``64m``,
    # ``512m``, ``1g``). NULL = the agent's own default. Validated by the
    # server-group API; ``unlimited`` / ``0`` are never stored (#3565).
    max_cache_size: Mapped[str | None] = mapped_column(String(16), nullable=True)

    servers: Mapped[list["DNSServer"]] = relationship(
        "DNSServer", back_populates="group", cascade="all, delete-orphan"
    )
    views: Mapped[list["DNSView"]] = relationship(
        "DNSView", back_populates="group", cascade="all, delete-orphan"
    )
    zones: Mapped[list["DNSZone"]] = relationship(
        "DNSZone", back_populates="group", cascade="all, delete-orphan"
    )
    acls: Mapped[list["DNSAcl"]] = relationship(
        "DNSAcl", back_populates="group", cascade="all, delete-orphan"
    )
    options: Mapped["DNSServerOptions | None"] = relationship(
        "DNSServerOptions",
        back_populates="group",
        uselist=False,
        cascade="all, delete-orphan",
    )
    blocklists: Mapped[list["DNSBlockList"]] = relationship(
        "DNSBlockList",
        secondary="dns_blocklist_group_assoc",
        back_populates="server_groups",
    )


class DNSServer(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Individual physical/virtual DNS server managed by SpatiumDDI."""

    __tablename__ = "dns_server"

    group_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_server_group.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    # driver: bind9 | powerdns | technitium | windows | cloudflare | route53 |
    # azuredns | googledns — see app/drivers/dns/ for the registry.
    driver: Mapped[str] = mapped_column(String(50), nullable=False, default="bind9")
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=53)
    # api_port: used for rndc (BIND9)
    api_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Issue #210 — Fernet-encrypted at rest, matching the rest of the
    # codebase's encrypted-column convention (LargeBinary + encrypt_str
    # / decrypt_str). Pre-#210 this was a ``Text`` column written with
    # plaintext and a ``# TODO: encrypt`` marker. The migration scrubs
    # any pre-existing plaintext into NULL (no consumer existed yet,
    # so no operator-visible loss; column was effectively decorative).
    api_key_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    # roles: authoritative | recursive | forwarder (JSON array of strings)
    roles: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    # User-controlled "pause" — when False, this server is skipped by the
    # health-check sweep, the bi-directional sync task, and the record-op
    # dispatcher. Separate from ``status`` (which tracks reachability —
    # derived, not user-editable). Default True so existing rows keep
    # their current behaviour post-migration.
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="true"
    )
    # status: active | unreachable | syncing | error | disabled
    status: Mapped[str] = mapped_column(String(50), nullable=False, default="active")
    # #4173 — set when the operator asked for the server to be deleted; the
    # heavy cascade runs in a worker task (``dns_server_removal``). While set the
    # row shows as "Removing…" and its agent is refused. Not ``status``: the
    # heartbeat and health sweep rewrite that every cycle.
    removing_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_health_check_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")

    # Agent bookkeeping (see docs/deployment/DNS_AGENT.md §2, §6)
    agent_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), nullable=True, unique=True
    )
    agent_jwt_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    agent_fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True)
    #: Fingerprint of the pre-shared key the agent is configured with, from
    #: registration and heartbeats (#4738). Never returned by the API.
    agent_key_id: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Source IP of the most recent agent heartbeat — visible in the UI
    # so operators can identify which host an agent is actually on
    # (the operator-set ``host``/``name`` is just a label; a NAT'd
    # agent in a different subnet would otherwise be invisible).
    last_seen_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    # #638 — the running DNS DAEMON's version (e.g. "5.0.5" for pdns,
    # "9.20.26" for BIND), reported on each agent heartbeat. Distinct from the
    # python agent's own version. The rolling-upgrade preflight reads it:
    # PowerDNS 5.0 performs a one-way LMDB schema migration on first open, so
    # a fleet still on pdns 4.x has to be warned before a rolling upgrade
    # crosses that boundary. NULL = not reported yet (agentless drivers never
    # report one) and must be treated as UNKNOWN, never as "old".
    daemon_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    # #2078 — the python AGENT's own version (the image's stamped release, or
    # ``dev`` for an unstamped build), reported on register and each heartbeat.
    # Distinct from ``daemon_version`` above. NULL = never reported (an older
    # agent, or an agentless driver): UNKNOWN, never a made-up value.
    agent_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # #5941 — since when an alert pass has found ``agent_version`` to be
    # another release than the control plane's; NULL while it is not (or is
    # not known). The clock of the ``agent_version_skew`` rule.
    version_skew_since: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # #1171 — this server's agent writes each zone's own SOA timers into its
    # SOA: it sent ``soa-timers`` in ``X-Spatium-Agent-Features`` on its last
    # register or heartbeat. False for an agent of an older release, which
    # writes 3600 600 86400 300 for every zone. A group serves the zones' own
    # timers only while every BIND9 agent in it does
    # (``services.dns.soa_timers``).
    agent_renders_soa_timers: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # #3940 — this server's agent reports a secondary / stub zone's SERVED
    # serial (``served-serials`` in ``X-Spatium-Agent-Features``) and nothing
    # for a zone named holds no copy of. An older agent reports the bundle's
    # serial, 0, whatever named holds, so a serving-0 secondary is "not
    # synced" only for an agent that says so (``zone_state_in_sync``).
    agent_reports_served_serials: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # #4040 — this server's agent reads blocklist entries packed as gzip +
    # base64 runs of domains: it sent ``packed-blocklists`` in
    # ``X-Spatium-Agent-Features`` on its last register or heartbeat. False for
    # an agent of an older release, which is sent one JSON object per entry.
    # #5974 — the agent says its ``named`` is built without dnstap (the UBI
    # image), so the group's dnstap setting does nothing on this server.
    agent_lacks_dnstap: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=sa_text("false")
    )
    agent_renders_packed_blocklists: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )

    # ── #882 last config-apply verdict ────────────────────────────────────
    #
    # Reported by the agent on every heartbeat. Distinct from ``status`` /
    # ``last_seen_at``, which only say whether the agent is TALKING to us:
    # a server can be reachable, healthy and answering queries while running
    # a config the operator never approved, because the one they saved was
    # rejected and the agent reverted to its last-known-good.
    #
    # ``config_apply_status`` values, mirroring the agent's
    # ``config_apply.py``:
    #   ok            — converged; the live config is the saved one
    #   reverted      — the saved bundle failed; running the previous one
    #   revert_failed — the saved bundle failed AND the revert failed
    #   no_previous   — failed with nothing to fall back to (first bundle)
    #
    # NULL means the agent has never reported (a pre-#882 agent, or an
    # agentless driver that has no apply loop at all). Treat NULL as
    # UNKNOWN, never as ``ok``.
    config_apply_status: Mapped[str | None] = mapped_column(String(20), nullable=True)
    # The daemon's own words about why it refused — ``named-checkconf``
    # output, Kea's config-test text. Truncated agent-side to 2000 chars.
    config_apply_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # etag of the bundle that was rejected, so the operator can tell whether
    # the failure is still current or predates the config now saved.
    config_failed_etag: Mapped[str | None] = mapped_column(String(128), nullable=True)
    config_apply_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # #1077 — the agent's durable push spool, as last reported on the
    # heartbeat: bytes / entries queued, oldest entry, and cumulative trim
    # counters (``SpoolManager.status()`` on the agent). NULL means the agent
    # has never reported one — a pre-#1077 agent or an agentless driver — and
    # is UNKNOWN, never "empty spool". Only overwritten when a heartbeat
    # carries the field. Read by the server-list chip and the
    # ``agent_spool_trimmed`` alert.
    spool_status: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    # #3551 — the agent container's own memory limit in bytes (its cgroup
    # ``memory.max``), as last reported on the heartbeat. named and the agent
    # share it, so it is what a group's RPZ and zone data must fit inside.
    # NULL means UNKNOWN: an agent too old to report, an agentless driver, or
    # a container with no limit at all. Only overwritten when a heartbeat
    # carries the field. Read by ``services/dns/memory_estimate``.
    memory_limit_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    # #4193 — the agent's actual memory use as last reported on the heartbeat
    # (``services/agents/memory_status``): container used / peak / limit and the
    # daemon's and the agent's own RSS, plus ``reported_at``. NULL = never
    # reported (an older agent, an agentless driver): UNKNOWN, never 0.
    memory_status: Mapped[dict | None] = mapped_column(JSONB, nullable=True)

    # ── #1067 daemon state ──
    #
    # The agent's own word about its daemon, reported on every heartbeat
    # (``daemon: {status, reason}``; agent supervisor.py DEFERRED_DAEMON_STATUS,
    # sync.py on a failed apply). Distinct from ``status`` / ``last_seen_at``
    # (is the agent talking to us) and from ``config_apply_status`` (is the
    # live config the saved one): a DNS agent waiting for its first bundle
    # heartbeats every 30 s with ``degraded`` while ``named`` never starts,
    # and until #1067 nothing here kept that. Any word other than ``ok`` is
    # stored as sent; whether it means *not serving* is
    # ``daemon_state.is_not_serving`` (a ``degraded`` that echoes a failed
    # config apply is #882's, via ``config_apply_status``). NULL = never
    # reported (a pre-#1061 agent, or an agentless driver): UNKNOWN, never
    # ``ok``. ``daemon_status_since`` is the stamp of the heartbeat that
    # began the current state (a repeated report never moves it), so the row
    # can say how long a daemon has been degraded; ``last_seen_at`` says
    # whether the report is current.
    daemon_status: Mapped[str | None] = mapped_column(String(20), nullable=True)
    daemon_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    daemon_status_since: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Issue #197 — link back to the parent Application appliance
    # (when the row was registered through the supervisor's role-
    # assignment flow). ``ON DELETE CASCADE`` does the orphan-row
    # cleanup automatically when the operator deletes the appliance,
    # so the operator never has to manually prune ghost server rows
    # from the DNS → Server Groups view. Nullable because operators
    # ALSO register DNS servers manually (a remote BIND9 / PowerDNS
    # pointing at an off-fleet box) — those rows stay NULL forever.
    appliance_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("appliance.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    last_config_etag: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # ── #2044 which agent PROCESS owns this server identity ──
    #
    # A DNS agent names its process on every config poll
    # (``X-Spatium-Agent-Instance``, #2042). Only the owner is served record
    # ops; ``services.dns.agent_instance.claim_poll`` decides who that is. A new
    # instance takes over at once (an agent was replaced) and the one it
    # replaced goes into ``agent_instances_displaced``; a displaced instance
    # that polls again while the owner is live is a SECOND live agent on one
    # identity (a cloned VM, two containers on one state dir) and is refused
    # with 409, so the two do not pass record ops back and forth until the
    # ops' retries run out. NULL = no agent that sends an instance id has
    # polled yet.
    agent_instance: Mapped[str | None] = mapped_column(String(64), nullable=True)
    agent_instance_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    agent_instances_displaced: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    # The current duplicate episode: the first and latest refused poll and
    # where the latest came from. Read through
    # ``agent_instance.duplicate_active`` by the server row and the
    # ``dns_agent_duplicate_instance`` alert.
    duplicate_agent_first_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    duplicate_agent_last_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    duplicate_agent_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)

    pending_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_primary: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    # Per-server maintenance mode (issue #182). Operator-set intent —
    # NOT derived from heartbeat staleness. When true:
    #   * pending DNSRecordOp rows aren't shipped to the agent
    #   * heartbeat-stale alerts auto-resolve + skip re-emission
    #   * the server is excluded from is_primary cluster-math
    # ``maintenance_started_at`` stamps the UI's "Paused Nh ago" badge;
    # ``maintenance_reason`` carries the operator's free-text reason.
    maintenance_mode: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=sa_text("false")
    )
    maintenance_started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    maintenance_reason: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Phase 8f fleet upgrade orchestration (issue #138). Operator-intent
    # fields (``desired_*``) are set from the Fleet view in /appliance and
    # carried to the agent via ConfigBundle long-poll; agent-reality
    # fields are written from the heartbeat path with values from
    # ``spatium-upgrade-slot status`` on the agent host. All nullable so
    # pre-8f rows + docker / k8s deployments keep working unchanged —
    # the agent populates them on its next check-in.
    desired_appliance_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    desired_slot_image_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    # ``appliance`` / ``docker`` / ``k8s`` / NULL. Agent reports this on
    # registration based on environment introspection (presence of
    # ``/etc/spatiumddi/role-config`` ⇒ appliance, ``KUBERNETES_SERVICE_HOST``
    # ⇒ k8s, else docker / unknown).
    deployment_kind: Mapped[str | None] = mapped_column(String(20), nullable=True)
    installed_appliance_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    current_slot: Mapped[str | None] = mapped_column(String(16), nullable=True)
    durable_default: Mapped[str | None] = mapped_column(String(16), nullable=True)
    is_trial_boot: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    last_upgrade_state: Mapped[str | None] = mapped_column(String(20), nullable=True)
    last_upgrade_state_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # Phase 8f-8 — operator-triggered reboot. Set from the Fleet
    # view's per-row Reboot button; carried to the agent via the
    # ConfigBundle fleet_upgrade block; cleared by the heartbeat
    # handler once the agent reconnects with a timestamp newer than
    # ``reboot_requested_at`` (which proves the box actually rebooted
    # without the agent needing to send a separate "I rebooted"
    # signal).
    reboot_requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    reboot_requested_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # ── #1111 stored config bundle ────────────────────────────────────────
    #
    # The agent's config bundle is rendered ONCE per (server, watermark) —
    # by the worker (``app.tasks.agent_bundles``), or inline by the api
    # during the migration release — and stored in ``dns_agent_bundle``;
    # the long-poll serves the stored bytes. Two integers make "is the
    # stored bundle current?" one comparison on this row, which the
    # long-poll already refreshes on every wake:
    #
    #   bundle_dirty_seq  — bumped IN the transaction of every change that
    #                       feeds the bundle (``services.dns.bundle_dirty``),
    #                       so it cannot be lost to a Redis outage and a new
    #                       mutation site cannot forget it the way a
    #                       ``collect_wake`` site can.
    #   bundle_watermark  — the ``bundle_dirty_seq`` the newest stored
    #                       bundle was rendered at. Current ⇔ watermark ≥ seq.
    #
    # ``bundle_etag`` / ``bundle_built_at`` / ``bundle_render_count`` mirror
    # the newest stored row so the server list shows them without a join.
    # ``bundle_render_*`` is the CONTROL PLANE's verdict on its last render
    # — deliberately not ``config_failed_etag``, which is the AGENT's
    # verdict (#882) and is cleared by its next healthy heartbeat, so a
    # render failure written there would hide inside the mechanism meant
    # to expose it.
    bundle_dirty_seq: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=sa_text("0")
    )
    bundle_watermark: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    bundle_etag: Mapped[str | None] = mapped_column(String(128), nullable=True)
    bundle_built_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # ``worker`` / ``api`` — who rendered the bundle being served; the number
    # that says whether the worker path is carrying the load.
    bundle_rendered_by: Mapped[str | None] = mapped_column(String(16), nullable=True)
    bundle_render_count: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=sa_text("0")
    )
    # ``ok`` / ``failed`` / NULL (never rendered).
    bundle_render_status: Mapped[str | None] = mapped_column(String(20), nullable=True)
    bundle_render_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    bundle_render_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # The release (``settings.version``) that rendered the stored bundle.
    # Diagnostic only since #1185: ``bundle_renderer_revision`` decides.
    bundle_app_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # ``RENDERER_REVISION`` of the code that rendered the stored bundle
    # (#1185). A process treats a bundle as current only when this is at
    # least its own revision, so an upgrade that changes the renderer's
    # output re-renders every server once, a release that doesn't
    # re-renders nothing, and an older process never replaces a newer
    # render. NULL (rendered before #1185) reads as stale.
    bundle_renderer_revision: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # When the stored bundle first fell behind ``bundle_dirty_seq``: set by
    # the dirty mark, cleared by a render that catches up, restarted by one
    # that finishes still behind. NULL while current. The stalled-render
    # alert measures from here.
    bundle_dirty_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # #2281 — bumped when the server is re-enabled. A disabled server gets no
    # record ops and no renders while its agent keeps serving the old config,
    # and in a group without views records are left out of the structural
    # etag, so the next bundle would carry the current records and the agent
    # would never re-render them. Folded into the structural fingerprint
    # (``agent_config``) when non-zero, so a bump forces one full re-render
    # of every zone on that server. Zero adds nothing, so a server that was
    # never re-enabled keeps the structural etag it had.
    zone_resync_seq: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=sa_text("0")
    )
    # #2654 — set instead of bumping ``zone_resync_seq`` when a server that
    # reads dynamic zones back (BIND9 / PowerDNS agent ingest) is re-enabled:
    # the re-render would replace each zone with the database's copy and drop
    # whatever an RFC 2136 writer added on it while it was disabled, before
    # its next ingest report could mirror it. The bump happens once that
    # server has reported every dynamic zone of its group since this time
    # (``server_resync.complete_deferred_resync``), or after
    # ``RESYNC_INGEST_WAIT`` regardless. Never rendered. NULL = nothing owed.
    zone_resync_pending_since: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Fernet-encrypted JSON blob for driver-specific admin credentials.
    # windows_dns Path B stores a dict:
    #   {"username", "password", "winrm_port", "transport", "use_tls",
    #    "verify_tls"}
    # Agent-based drivers (bind9) leave this NULL — they authenticate via
    # the agent JWT. Path A (RFC 2136 record CRUD) also leaves this NULL
    # and signs updates with the group-level TSIG key instead.
    credentials_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)

    group: Mapped["DNSServerGroup"] = relationship("DNSServerGroup", back_populates="servers")

    __table_args__ = (UniqueConstraint("group_id", "name", name="uq_dns_server_group_name"),)


# #1489 — the order ops were queued in. ``created_at`` is the transaction
# START, so every op one transaction queues ties on it, and ``id`` is a random
# UUID: a delete + create of one record could reach each server in either
# order. Rows queued before the column existed keep NULL (no table rewrite on
# upgrade) and the old ``id`` tie-break.
DNS_RECORD_OP_SEQ = Sequence("dns_record_op_seq_seq", metadata=Base.metadata)


# Lifecycle of a ``DNSScheduledChange`` (#4830). ``pending`` is the only state a
# change can be edited or cancelled from; ``running`` is the claim a worker
# holds while it applies the change; the other three are terminal.
SCHEDULED_CHANGE_STATES = ("pending", "running", "executed", "failed", "cancelled")
SCHEDULED_CHANGE_ACTIONS = ("create", "update", "delete")


class DNSScheduledChange(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A record create / update / delete held until ``scheduled_at`` (#4830).

    Activating a record at a set time is a scheduled ``create``, deactivating
    one a scheduled ``delete``; an ``update`` changes the fields named in
    ``payload``. Nothing is written to ``dns_record`` until the change runs:
    the executor (``app.services.dns.scheduled_changes``) replays it through
    the same record handlers an operator's request goes through, so every
    driver rule, the record-op queue and the audit row apply unchanged.
    """

    __tablename__ = "dns_scheduled_change"
    __table_args__ = (
        # The due sweep reads pending rows by time.
        Index("ix_dns_scheduled_change_state_due", "state", "scheduled_at"),
    )

    # Gone with the zone; a trashed zone cancels its pending changes instead
    # (``cancel_for_trashed``), so a restore never re-arms one.
    zone_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_zone.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # The record an update / delete targets; set on a create once it has run.
    # NULL after the record is purged (an update / delete then fails).
    record_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_record.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    action: Mapped[str] = mapped_column(String(10), nullable=False)
    # create: the full record fields; update: only the fields to change;
    # delete: empty.
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    # "name type" of the target, frozen when scheduled so the row still reads
    # after the record is renamed or purged.
    record_label: Mapped[str] = mapped_column(String(600), nullable=False, default="")
    # Hash of the target's fields when an update / delete was scheduled; the
    # change refuses to run over a record that has changed since.
    base_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scheduled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    state: Mapped[str] = mapped_column(
        String(10), nullable=False, default="pending", server_default="pending"
    )
    # Why it failed or was cancelled; the outcome note of an executed change.
    result_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("user.id", ondelete="SET NULL"), nullable=True
    )
    created_by_display: Mapped[str] = mapped_column(String(255), nullable=False, default="")


class DNSRecordOp(UUIDPrimaryKeyMixin, Base):
    """Per-record mutation queued for an agent to apply via RFC 2136."""

    __tablename__ = "dns_record_op"
    # #1232 — the successor lookup (``record_ops._successors``) and the page
    # query both read a server's ops from a point in time onward; the table
    # is never pruned, so without this they scan every op the server ever had.
    #
    # #2289 — every op page looks up the ops still backing off for its RRsets
    # (``agent_config._backed_off_candidates``); without this it read every
    # queued op the server had, so its cost grew with the whole backlog.
    # Partial: only the ops actually waiting out a backoff.
    #
    # #5317 — the page itself reads a server's PENDING ops in
    # ``(created_at, seq, id)`` order. Through ``server_created`` alone it
    # passed every op the server had ever applied that is older than its first
    # pending one (applied rows are never pruned); this partial index holds
    # the pending rows only, so the page seeks straight to them and stops at
    # the LIMIT. ``agent_config.page_pending_ops`` spells ``state = 'pending'``
    # as a literal so the planner can match the predicate.
    __table_args__ = (
        Index("ix_dns_record_op_server_created", "server_id", "created_at"),
        # #1254 — terminal-row age prune.
        Index(
            "ix_dns_record_op_terminal_updated",
            "updated_at",
            postgresql_where=sa_text("state IN ('applied', 'superseded', 'failed')"),
        ),
        Index(
            "ix_dns_record_op_server_pending",
            "server_id",
            "created_at",
            "seq",
            "id",
            postgresql_where=sa_text("state = 'pending'"),
        ),
        Index(
            "ix_dns_record_op_server_backoff",
            "server_id",
            "next_attempt_at",
            postgresql_where=sa_text("state = 'pending' AND next_attempt_at IS NOT NULL"),
        ),
    )

    server_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_server.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    zone_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    # The zone the op was queued for. ``zone_name`` alone is ambiguous where
    # two views of one group serve the same name, so the pending-ops list
    # narrowed to a token's zones keys on this, and so do the queued-op sweeps
    # (#7274, see ``record_ops.queued_zone_ops_where``). NULL
    # on ops queued before the column existed, and after the zone row itself
    # is purged.
    zone_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_zone.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    op: Mapped[str] = mapped_column(String(20), nullable=False)  # create | update | delete
    record: Mapped[dict] = mapped_column(JSONB, nullable=False)
    target_serial: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    state: Mapped[str] = mapped_column(String(20), nullable=False, default="pending", index=True)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # #1232 — a failed attempt returns the op to ``pending`` with this set to
    # when it may ship again (exponential backoff); NULL = ship now. Before,
    # every retry went out on the next heartbeat and a ~2.5 min daemon outage
    # used all of them.
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # #1232 — state ``superseded``: a newer op for the same RRset exists, and
    # because every op carries the WHOLE desired RRset (#773) the newer one
    # already delivers this op's change. Retrying this one after it would
    # revert the newer state. Points at that newer op so a waiter (ACME
    # DNS-01) can follow the chain to the op that actually carries the change.
    superseded_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    # #1111 — the transaction that queued the op (``pg_current_xact_id()``).
    # ``created_at`` is that transaction's START, so it cannot say whether
    # the op had committed before a render read its records; visibility of
    # this id in the render's snapshot can (``agent_config._covered_by``).
    # NULL on ops queued before the column existed.
    xact_id: Mapped[int | None] = mapped_column(
        BigInteger,
        nullable=True,
        server_default=sa_text("(pg_current_xact_id()::text)::bigint"),
    )
    # #1489 — queue order; see ``DNS_RECORD_OP_SEQ``. Ops ship and supersede in
    # ``(created_at, seq)`` order, so one transaction's ops keep the order they
    # were queued in while ops of different transactions compare exactly as
    # before.
    seq: Mapped[int | None] = mapped_column(
        BigInteger,
        DNS_RECORD_OP_SEQ,
        server_default=DNS_RECORD_OP_SEQ.next_value(),
        nullable=True,
    )
    # #2042 — the agent PROCESS the op was last shipped to: the instance id the
    # agent sends on every config poll (``X-Spatium-Agent-Instance``). A
    # long-poll the API still holds for an agent that has since been replaced
    # can page an op into a connection nobody reads; the replacement's polls
    # carry a different id, which is how the op is recognised as undelivered
    # and returned to ``pending`` at once instead of after the 5-minute
    # unacknowledged reset. NULL = shipped to an agent too old to say, or
    # never shipped; NULL is never treated as "another instance".
    dispatched_to: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # #2042 — when the long-poll that shipped the op STARTED. Ranks two polls
    # the API holds at once for one server: only a poll that started after the
    # one that shipped an op may take it back, so a replaced agent's leftover
    # poll (the older one) never takes an op from its replacement's poll.
    dispatched_poll_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class DNSAgentBundle(UUIDPrimaryKeyMixin, Base):
    """One rendered config bundle for one agent-based DNS server (#1111).

    Rendered from the same payload ``build_config_bundle`` always produced,
    serialised once in the #958 wire shape (compact separators, raw UTF-8,
    no NaN) and gzip-compressed; the agent long-poll serves the stored bytes
    instead of assembling the group's whole record set on the request loop
    once per agent per change. ``etag`` / ``structural_etag`` are the values
    the agent compares — computed by the same ``_compute_etag`` over the
    same canonical payload, so a given state hashes to what it did before.

    ``body`` is the JSON object WITHOUT ``etag``, ``pending_record_ops`` and
    ``pending_ops_remaining``. Those are per-server, per-poll state and the
    long-poll splices them in per request — but only ops whose transaction
    had committed before the render read (``visible_xacts``) ride with this
    body. That gate is what keeps the invariant the inline build had by
    construction: every body an agent holds is a superset of every op it has
    applied, so a structural re-render (or a restart replaying the cached
    bundle) can never drop a record the agent already applied incrementally.

    The last ``settings.dns_agent_bundle_keep_versions`` rows per server
    are kept (the agent's own N-1 rule, #882); older ones are pruned on
    store. ``dirty_watermark`` is ``DNSServer.bundle_dirty_seq`` as the
    render observed it; ``(server_id, dirty_watermark)`` is unique, which
    is what makes a render idempotent however many pollers ask for it.
    """

    __tablename__ = "dns_agent_bundle"
    __table_args__ = (
        UniqueConstraint(
            "server_id", "dirty_watermark", name="uq_dns_agent_bundle_server_watermark"
        ),
        Index("ix_dns_agent_bundle_server_built", "server_id", "built_at"),
    )

    server_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_server.id", ondelete="CASCADE"),
        nullable=False,
    )
    dirty_watermark: Mapped[int] = mapped_column(BigInteger, nullable=False)
    # DB clock at the start of the render; the ops-page gate for ops queued
    # before ``dns_record_op.xact_id`` existed.
    snapshot_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # ``pg_current_snapshot()`` as the render read (its text form): an op is
    # covered by this body when its ``xact_id`` is visible in it. NULL on
    # bundles rendered before the column existed (the time gate applies).
    visible_xacts: Mapped[str | None] = mapped_column(Text, nullable=True)
    etag: Mapped[str] = mapped_column(String(128), nullable=False)
    structural_etag: Mapped[str] = mapped_column(String(128), nullable=False)
    # False under split-horizon (records are structural there and queued
    # ops are retired by the render), so the long-poll never pages ops for
    # such a server — the same rule the inline build applied.
    ships_ops: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # gzip of the compact JSON body. Deferred: the long-poll reads the row's
    # metadata on every wake and the body only when it answers 200.
    body: Mapped[bytes] = mapped_column(LargeBinary, nullable=False, deferred=True)
    body_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    body_gzip_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    records: Mapped[int] = mapped_column(Integer, nullable=False)
    render_ms: Mapped[int] = mapped_column(Integer, nullable=False)
    # ``worker`` / ``api`` (the migration-release inline fallback).
    rendered_by: Mapped[str] = mapped_column(String(16), nullable=False)
    # ``settings.version`` of the process that rendered it (diagnostic).
    app_version: Mapped[str] = mapped_column(
        String(64), nullable=False, default="", server_default=""
    )
    # ``RENDERER_REVISION`` of the code that rendered it (#1185); NULL on
    # bundles rendered before the column existed, which read as stale.
    renderer_revision: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # #4040 — the blocklist entries are packed runs (the server's agent read
    # them at render time). The long-poll serves a bundle only in the shape
    # THIS request's agent can read.
    packed_blocklists: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    built_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class DNSServerOptions(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Server-level options applied globally to all views/zones on the server group."""

    __tablename__ = "dns_server_options"

    group_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_server_group.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
    )

    # Forwarders
    forwarders: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    # forward_policy: first | only
    forward_policy: Mapped[str] = mapped_column(String(20), nullable=False, default="first")

    # Recursion
    recursion_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # #1817: local + private networks, not ``any`` — a group nobody
    # configured is not an open resolver. Rendered literally by every driver.
    allow_recursion: Mapped[list] = mapped_column(
        JSONB,
        nullable=False,
        default=lambda: list(DEFAULT_ALLOW_RECURSION),
    )

    # DNSSEC — auto | yes | no
    dnssec_validation: Mapped[str] = mapped_column(String(10), nullable=False, default="auto")
    # RFC 8145 trust-anchor telemetry (#5976): a validating BIND9 resolver
    # sends ``_ta-<key tags>`` queries toward the root about once a day.
    # BIND's own default is on; ours is off, opt-in per group.
    trust_anchor_telemetry: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )

    # No ``gss_tsig_*`` columns: they were stored and never rendered, unmapped
    # in #3561 and dropped in #3592 (migration ``d4a7c18e6b92``).

    # Notify — yes | no | explicit | master-only | primary-only
    notify_enabled: Mapped[str] = mapped_column(String(20), nullable=False, default="yes")
    also_notify: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    allow_notify: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)

    # #5974 — dnstap for the group's BIND9 servers, or NULL (never set). The
    # shape is ``services.dns.dnstap.DnstapSettings``; only ``enabled`` rows
    # reach the bundle.
    dnstap: Mapped[dict | None] = mapped_column(JSONB, nullable=True)

    # Query / Transfer ACLs
    allow_query: Mapped[list] = mapped_column(JSONB, nullable=False, default=lambda: ["any"])
    allow_query_cache: Mapped[list] = mapped_column(
        JSONB, nullable=False, default=lambda: list(DEFAULT_ALLOW_QUERY_CACHE)
    )
    allow_transfer: Mapped[list] = mapped_column(JSONB, nullable=False, default=lambda: ["none"])
    blackhole: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    # #3570: BIND ``allow-update-forwarding``, an address-match list naming who a
    # secondary may forward RFC 2136 updates for to the primary. Empty (the
    # default) renders nothing, so BIND keeps its own ``{ none; }``. It is a
    # security grant, hence off until an operator lists someone.
    allow_update_forwarding: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)

    # Query logging
    query_log_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # channel: file | syslog | stderr
    query_log_channel: Mapped[str] = mapped_column(String(20), nullable=False, default="file")
    query_log_file: Mapped[str] = mapped_column(
        String(500), nullable=False, default="/var/log/named/queries.log"
    )
    # severity: info | debug | notice | warning | error
    query_log_severity: Mapped[str] = mapped_column(String(20), nullable=False, default="info")
    # print-category / print-severity / print-time in `channel` block
    query_log_print_category: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    query_log_print_severity: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    query_log_print_time: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    # Response logging (issue #914). BIND 9.20's ``responselog`` adds a
    # second line per query carrying the RCODE and the section counts —
    # the only way, short of dnstap, to know what a client was actually
    # told. Opt-in and default-off because it doubles query-log volume,
    # and volume is the reason the query log is capped at a 24 h window
    # in the first place.
    response_log_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Query-log sampling (#4730): the agent ships one query in N. 1 = every
    # query (the default, and what every group did before). Exact counters
    # are kept for the queries not shipped.
    query_log_sample_rate: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=sa_text("1")
    )

    # ── Response Rate Limiting (RRL) + amplification defenses (issue #146) ──
    # All default to a no-op so an existing install renders byte-identical
    # named.conf until an operator opts in. The rate-limit{} block is emitted
    # only when rrl_enabled; the amplification knobs render only when set.
    rrl_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    rrl_responses_per_second: Mapped[int] = mapped_column(Integer, nullable=False, default=15)
    rrl_window: Mapped[int] = mapped_column(Integer, nullable=False, default=15)
    rrl_slip: Mapped[int] = mapped_column(Integer, nullable=False, default=2)
    rrl_qps_scale: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rrl_exempt_clients: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    # log-only: count + log would-be drops without actually dropping (dry run).
    rrl_log_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    # Amplification reduction (each renders only when set; null = BIND default).
    minimal_responses: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    tcp_clients: Mapped[int | None] = mapped_column(Integer, nullable=True)
    clients_per_query: Mapped[int | None] = mapped_column(Integer, nullable=True)
    max_clients_per_query: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Resolver limits (#3567). ``recursive-clients`` caps simultaneous recursive
    # lookups (BIND's own default is 1000, low for a busy campus resolver); null
    # renders nothing. Serve-stale answers from an expired cache entry when the
    # upstream is unreachable: ``stale-answer-enable`` is gated by
    # ``serve_stale_enabled`` and the two TTLs render only while it is on.
    recursive_clients: Mapped[int | None] = mapped_column(Integer, nullable=True)
    serve_stale_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    stale_answer_ttl: Mapped[int | None] = mapped_column(Integer, nullable=True)
    max_stale_ttl: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Transfer efficiency + NOTIFY batching (#3576). ``ixfr_from_differences``
    # (yes / no / primary / secondary) makes named build IXFR journals from the
    # zone-file diffs of a reload, so external secondaries get IXFR, not AXFR;
    # ``max_journal_size`` (bytes) caps the journal of a DDNS-heavy zone;
    # ``notify_defer`` (seconds) holds NOTIFY back so a bulk import sends one.
    # Null renders nothing (BIND's own defaults).
    ixfr_from_differences: Mapped[str | None] = mapped_column(String(20), nullable=True)
    max_journal_size: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    notify_defer: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # #3570: ``stale-refresh-time`` (rendered only while serve-stale is on),
    # ``max-recursion-queries`` (BIND default) and ``max-query-count``
    # (9.20.5+, default 200). Null renders nothing.
    stale_refresh_time: Mapped[int | None] = mapped_column(Integer, nullable=True)
    max_recursion_queries: Mapped[int | None] = mapped_column(Integer, nullable=True)
    max_query_count: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # ── dnsdist front for PowerDNS (#146 Phase 2) ──────────────────────────
    # PowerDNS Authoritative has no RRL equivalent, so the project's answer is
    # a dnsdist sidecar on :53 that forwards to pdns. These knobs compile to
    # the dnsdist config the sidecar runs. Default-off (opt-in per group) so
    # existing PowerDNS deployments don't get a surprise topology change.
    dnsdist_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Per-source-IP QPS cap (MaxQPSIPRule). null = no per-client cap.
    dnsdist_max_qps_per_client: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Action when the per-client cap is exceeded: truncate (TC=1, lets a legit
    # client retry over TCP) or drop.
    dnsdist_action: Mapped[str] = mapped_column(String(10), nullable=False, default="truncate")
    # Dynamic block: clients exceeding this QPS over 10s get blocked for
    # dnsdist_dynblock_seconds (exceedQRate). null = no dynamic blocking.
    dnsdist_dynblock_qps: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dnsdist_dynblock_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=60)

    # ── Encrypted DNS transports (issue #50) ───────────────────────────────
    # Inbound: serve DoT / DoH to local clients alongside Do53 (the plain
    # :53 listener always stays up — these are additive). Outbound: forward
    # to upstream resolvers over TLS instead of plaintext 53. Every knob
    # defaults to a no-op so an existing install renders a byte-identical
    # named.conf until an operator opts in (same discipline as the RRL
    # block above).
    dot_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    dot_port: Mapped[int] = mapped_column(Integer, nullable=False, default=853)
    # Offer zone transfers over TLS only (XoT, RFC 9103, #3568): the group's
    # ``allow-transfer`` is rendered ``transport tls``, so it names the DoT
    # listener above as the one way to pull a zone. Requires ``dot_enabled``.
    allow_transfer_tls_only: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=sa_text("false")
    )
    doh_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # 443 is the RFC 8484 default. On a full-stack appliance the frontend
    # already owns 443, so the API refuses to co-locate them (see
    # ``_assert_encrypted_transport_sane``) and operators pick another port.
    doh_port: Mapped[int] = mapped_column(Integer, nullable=False, default=443)
    doh_path: Mapped[str] = mapped_column(String(128), nullable=False, default="/dns-query")
    # DNS-over-QUIC (RFC 9250), issue #741. Technitium-only: BIND9 has no
    # DoQ listener and pdns-auth speaks none of these, so the API gates
    # this to technitium groups. UDP, unlike DoT/DoH — the firewall layer
    # has to open udp/<doq_port>, not tcp.
    doq_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    doq_port: Mapped[int] = mapped_column(Integer, nullable=False, default=853)

    # Cert served by BOTH listeners. SET NULL rather than CASCADE: deleting a
    # certificate must not delete the whole options row. A NULL id with a
    # listener still flagged on means the cert was deleted out from under
    # us — the renderer skips the listener and logs rather than emitting an
    # unloadable ``tls`` block that would take the whole daemon down.
    tls_certificate_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("appliance_certificate.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # Outbound forwarding transport — do53 | tls | https | quic.
    #
    # BIND 9.20 can forward over DoT but NOT over DoH (no client-side HTTP
    # transport), so for a bind9 group the API still refuses anything past
    # "tls". Technitium forwards over all four (verified live), which is a
    # capability neither other agent-managed driver has — hence the wider
    # column with a per-driver gate rather than a wider column for everyone.
    forward_transport: Mapped[str] = mapped_column(String(10), nullable=False, default="do53")
    # ``remote-hostname`` for strict upstream cert validation. Group-level
    # rather than per-forwarder because the common case is one provider's
    # anycast pair (1.1.1.1 + 1.0.0.1 both present cloudflare-dns.com).
    # Mixing providers in one group means one of them fails validation —
    # use one group per provider.
    forward_tls_hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Off = encrypt without authenticating the upstream (opportunistic DoT).
    # Still beats plaintext against a passive observer, but not against an
    # active MITM — hence default-on.
    forward_tls_verify: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    group: Mapped["DNSServerGroup"] = relationship("DNSServerGroup", back_populates="options")
    trust_anchors: Mapped[list["DNSTrustAnchor"]] = relationship(
        "DNSTrustAnchor", back_populates="server_options", cascade="all, delete-orphan"
    )


class DNSTrustAnchor(UUIDPrimaryKeyMixin, Base):
    """DNSSEC trust anchors (managed-keys / trust-anchors in BIND9)."""

    __tablename__ = "dns_trust_anchor"

    server_options_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_server_options.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    zone_name: Mapped[str] = mapped_column(String(255), nullable=False)
    algorithm: Mapped[int] = mapped_column(Integer, nullable=False)
    key_tag: Mapped[int] = mapped_column(Integer, nullable=False)
    public_key: Mapped[str] = mapped_column(Text, nullable=False)
    is_initial_key: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    added_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("user.id", ondelete="SET NULL"), nullable=True
    )

    server_options: Mapped["DNSServerOptions"] = relationship(
        "DNSServerOptions", back_populates="trust_anchors"
    )


class DNSAcl(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Named address match list reusable across options, views, and zones."""

    __tablename__ = "dns_acl"
    __table_args__ = (UniqueConstraint("group_id", "name", name="uq_dns_acl_group_name"),)

    group_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_server_group.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")

    group: Mapped["DNSServerGroup | None"] = relationship("DNSServerGroup", back_populates="acls")
    entries: Mapped[list["DNSAclEntry"]] = relationship(
        "DNSAclEntry",
        back_populates="acl",
        cascade="all, delete-orphan",
        order_by="DNSAclEntry.order",
    )


class DNSAclEntry(UUIDPrimaryKeyMixin, Base):
    """Single entry in a named ACL (CIDR, IP, key reference, or ACL reference)."""

    __tablename__ = "dns_acl_entry"

    acl_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_acl.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # value: CIDR, IP, literal (any/none/localhost/localnets), key name, or ACL reference
    value: Mapped[str] = mapped_column(String(255), nullable=False)
    negate: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    order: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    acl: Mapped["DNSAcl"] = relationship("DNSAcl", back_populates="entries")


class DNSTSIGKey(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Named TSIG key for RFC 2136 dynamic updates / AXFR auth.

    The legacy single key on ``DNSServerGroup.tsig_key_*`` is auto-generated
    on first server registration and used by the agent itself for loopback
    updates. These rows are operator-managed keys for things like granting
    an external nsupdate client write access to a zone, or authenticating
    a remote AXFR pull from a downstream secondary. Both kinds end up in
    the same ``key { … };`` block in named.conf — the agent doesn't care
    where they came from.
    """

    __tablename__ = "dns_tsig_key"
    __table_args__ = (UniqueConstraint("group_id", "name", name="uq_dns_tsig_key_group_name"),)

    group_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_server_group.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # RFC 1035 dotted name; convention is to end with a dot. The agent
    # quotes whatever string we give it, so trailing-dot is ignored at
    # the wire layer but kept here for operator readability.
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(50), nullable=False, default="hmac-sha256")
    # Base64-encoded raw key bytes, Fernet-encrypted at rest. Never logged
    # or returned in plaintext via the read endpoints — only the create
    # response surfaces the secret one time so the operator can copy it
    # into the consuming client's nsupdate / AXFR config.
    secret_encrypted: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    # Operator hint about intended use. Free-form; not enforced.
    purpose: Mapped[str | None] = mapped_column(String(50), nullable=True)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    last_rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    group: Mapped["DNSServerGroup"] = relationship("DNSServerGroup")


class DNSView(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Split-horizon DNS view — different clients see different zone data."""

    __tablename__ = "dns_view"
    __table_args__ = (UniqueConstraint("group_id", "name", name="uq_dns_view_group_name"),)

    group_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_server_group.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # match_clients / match_destinations: JSON arrays of CIDRs / ACL names
    match_clients: Mapped[list] = mapped_column(JSONB, nullable=False, default=lambda: ["any"])
    match_destinations: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    recursion: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # evaluation order (lower = first match)
    order: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    # View-level query control overrides — fall back to server options when null
    allow_query: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    allow_query_cache: Mapped[list | None] = mapped_column(JSONB, nullable=True)

    # View-level default forwarders (#3523): rendered as ``forwarders`` /
    # ``forward`` inside the view block. NULL or empty inherits the group's
    # (``DNSServerOptions.forwarders``). Like a forward zone's (#2121), the view's
    # transport is its OWN setting (do53 | tls) and does not inherit the
    # group's; ``forward_policy`` NULL inherits the group's. BIND9 only.
    forwarders: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    forward_policy: Mapped[str | None] = mapped_column(String(20), nullable=True)
    forward_transport: Mapped[str] = mapped_column(
        String(10), nullable=False, default="do53", server_default="do53"
    )
    forward_tls_hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Rebinding protection (#4728): refuse recursive answers that map a name
    # to a private address (BIND9 ``deny-answer-addresses``). Off by default.
    # ``ranges`` NULL = the built-in private/special-use preset; ``except_from``
    # lists the domains where a private answer is intended.
    deny_answer_private: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    deny_answer_ranges: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    deny_answer_except_from: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)

    group: Mapped["DNSServerGroup"] = relationship("DNSServerGroup", back_populates="views")
    zones: Mapped[list["DNSZone"]] = relationship("DNSZone", back_populates="view")
    blocklists: Mapped[list["DNSBlockList"]] = relationship(
        "DNSBlockList",
        secondary="dns_blocklist_view_assoc",
        back_populates="views",
    )


# The SOA timers a zone gets when none are given: REFRESH, RETRY, EXPIRE and
# MINIMUM (the negative-cache TTL). They are what the BIND9 agent served for
# every zone before it rendered the stored ones (#1171), so a new zone serves
# what every zone always has. The old defaults (86400 / 7200 / 3600000 / 3600)
# were stored but never served, and a one-hour negative TTL is long for a DDI:
# a name looked up before its DDNS record exists stays NXDOMAIN for the hour.
ZONE_DEFAULT_REFRESH = 3600
ZONE_DEFAULT_RETRY = 600
ZONE_DEFAULT_EXPIRE = 86400
ZONE_DEFAULT_MINIMUM = 300

# The largest TTL a zone ($TTL), a record or an SOA timer may carry: RFC 2181
# section 8 bounds a TTL at 2^31 - 1, and it is also what the int4 columns hold.
# A negative one is never servable: BIND refuses the whole zone file over it
# (#2073). Every API that stores an operator's TTL bounds it 0..DNS_TTL_MAX.
DNS_TTL_MAX = 2**31 - 1
# A zone's default TTL ($TTL) when none is given at create.
ZONE_DEFAULT_TTL = 3600


def _initial_zone_serial(context: Any) -> int:
    """A new zone's first ``last_serial`` (#2835).

    A primary zone starts at today's ``YYYYMMDD00``, like every later serial.
    At 0 the agents served it at their placeholder 1 (``serial or 1``) until
    its first change. A secondary / stub / forward zone's serial is not ours
    to number and stays 0 (``zone_state_in_sync``). Imported here, not at the
    top, so the models stay importable without the service layer.
    """
    zone_type = context.get_current_parameters().get("zone_type") or "primary"
    if zone_type != "primary":
        return 0
    from app.services.dns.serial import compute_next_serial

    return compute_next_serial(0)


def servable_ttl(ttl: int | None) -> int | None:
    """``ttl`` when a server can serve it, else ``None``.

    The API bounds every TTL it stores (#2073), but rows written before the
    bound can hold a negative one. Shipping it makes BIND refuse the whole
    zone file, so the senders map it to ``None``: a record then inherits the
    zone's ``$TTL``, and a zone falls back to ``ZONE_DEFAULT_TTL``.
    """
    if ttl is None or ttl < 0 or ttl > DNS_TTL_MAX:
        return None
    return ttl


class DNSZone(UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin, Base):
    """DNS zone — authoritative, secondary, stub, or forward."""

    __tablename__ = "dns_zone"
    __table_args__ = (
        # Partial: a trashed zone must not hold its name in a view (#3824).
        Index(
            "uq_dns_zone_group_view_name",
            "group_id",
            "view_id",
            "name",
            unique=True,
            postgresql_where=sa_text("deleted_at IS NULL"),
        ),
        Index("ix_dns_zone_name", "name"),
    )

    group_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_server_group.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    view_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_view.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    # name: FQDN with trailing dot, e.g. "example.com."
    name: Mapped[str] = mapped_column(String(255), nullable=False)

    @validates("name")
    def _check_name(self, _key: str, value: str) -> str:
        # Every path that creates a zone (REST, Copilot, importers,
        # reconcilers) lands here, so a name the DNS server cannot take
        # as a config statement / file name is refused at the row.
        from app.core.dns_names import zone_name_storage_error  # noqa: PLC0415

        err = zone_name_storage_error(value)
        if err is not None:
            raise ValueError(err)
        return value

    # zone_type values: primary | secondary | stub | forward
    zone_type: Mapped[str] = mapped_column(String(20), nullable=False, default="primary")
    # kind: forward | reverse
    kind: Mapped[str] = mapped_column(String(10), nullable=False, default="forward")

    # SOA fields
    ttl: Mapped[int] = mapped_column(Integer, nullable=False, default=ZONE_DEFAULT_TTL)
    refresh: Mapped[int] = mapped_column(Integer, nullable=False, default=ZONE_DEFAULT_REFRESH)
    retry: Mapped[int] = mapped_column(Integer, nullable=False, default=ZONE_DEFAULT_RETRY)
    expire: Mapped[int] = mapped_column(Integer, nullable=False, default=ZONE_DEFAULT_EXPIRE)
    minimum: Mapped[int] = mapped_column(Integer, nullable=False, default=ZONE_DEFAULT_MINIMUM)
    primary_ns: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    admin_email: Mapped[str] = mapped_column(String(255), nullable=False, default="")

    is_auto_generated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # #5974 — keep BIND9 per-zone counters (``zone-statistics full``) and
    # graph them in the server's Stats tab.
    statistics_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=sa_text("false")
    )
    linked_subnet_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("subnet.id", ondelete="SET NULL"), nullable=True
    )
    # Optional explicit link to the registered domain (issue #87). NULL
    # means "no domain pinned" — the Domain detail page falls back to a
    # name-match heuristic for backward-compat. Setting this lets
    # operators link "example.com." (zone) to a Domain row even when
    # the names don't match exactly (e.g. ``foo.example.com.`` zone
    # under ``example.com`` registration).
    domain_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("domain.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    # Set by the Tailscale reconciler when this zone synthesises
    # ``<tailnet>.ts.net`` from the device list (Phase 2). The FK
    # cascades on tenant delete so the synthetic zone + its records
    # disappear cleanly when the tenant row is removed. While
    # non-null the API blocks edits / deletes — the reconciler is
    # the only writer.
    tailscale_tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tailscale_tenant.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    # NetBird synthetic-DNS provenance (issue #603, Phase 2). Set on the
    # auto-created NetBird DNS-domain zone. While non-null the API blocks
    # edits / deletes — the reconciler is the only writer. Cascades on
    # instance delete.
    netbird_instance_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("netbird_instance.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    # Optional per-zone color key (from a curated swatch set) shown as a
    # dot/stripe in zone lists + tree nodes. Free-form hex is not accepted
    # so both light and dark themes remain legible. See API validator for
    # the allowed keys.
    color: Mapped[str | None] = mapped_column(String(20), nullable=True)
    dnssec_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # TLS certificate monitoring (#118) — when True, the discovery
    # reconciler auto-creates a tls_cert_target for every A/AAAA record
    # in this zone. Per-record opt-in lives on DNSRecord.auto_tls_probe.
    auto_tls_probe: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # Populated by the agent after a successful PowerDNS online-signing
    # apply. The DS rrset strings live here so the zone-edit page can
    # surface them for the operator to paste into their parent registrar
    # without round-tripping the agent on every render. Refreshed on every
    # sign / re-sign report (issue #127, Phase 3c.fe).
    dnssec_ds_records: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    dnssec_synced_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # BIND9 DNSSEC signing policy (issue #49). NULL while signing is off, or
    # when signing with BIND's built-in ``default`` policy. Set to a
    # ``DNSSECPolicy`` row to sign with a custom algorithm / NSEC3 / key
    # lifetimes. SET NULL on policy delete so the zone falls back to the
    # built-in default rather than orphaning. Only consulted by the BIND9
    # driver; PowerDNS uses its own online-signing defaults.
    dnssec_policy_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dnssec_policy.id", ondelete="SET NULL"),
        nullable=True,
    )
    # #2835 — a primary zone is numbered from the moment it exists.
    last_serial: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=_initial_zone_serial
    )
    last_pushed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # #1932 — set when SpatiumDDI auto-created this zone (a subnet's reverse
    # zone) in a group with agentless servers and has not yet confirmed the
    # zone at the provider; the value is when the agentless retry sweep may
    # next try. NULL means nothing is outstanding. It is what lets a record op
    # create its zone first without ever re-creating a zone that already
    # reached the provider once (an operator may have deleted it there).
    agentless_create_due_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # #6157 — what the server answered to the last attempt at that create,
    # prefixed with the server's name; NULL when none has failed. Shown on the
    # zone, in Sync DNS and in the answer to the request that needed the zone.
    agentless_create_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    # #1771 — ids (as strings) of the agentless servers where SpatiumDDI itself
    # created this auto-generated zone (the provider create reported a change).
    # Retiring the zone sends ``delete`` only to those: a same-named zone the
    # operator already had on a server is not ours to delete. NULL (every zone
    # that pre-dates the column) means none.
    agentless_created_server_ids: Mapped[list | None] = mapped_column(JSONB, nullable=True)

    # Zone-level ACL overrides (inherit from server options if null)
    allow_query: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    allow_transfer: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    also_notify: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    notify_enabled: Mapped[str | None] = mapped_column(String(20), nullable=True)
    # #3570: a secondary zone's own ``allow-update-forwarding``. Null inherits
    # the group's list; only a secondary zone renders it.
    allow_update_forwarding: Mapped[list | None] = mapped_column(JSONB, nullable=True)

    # Per-zone ``check-names`` (fail | warn | ignore) and
    # ``max-records-per-type`` (#3582). NULL renders no clause: BIND's own
    # defaults apply (check-names fail on a primary, 100 records per type).
    check_names: Mapped[str | None] = mapped_column(String(10), nullable=True)
    max_records_per_type: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Operator-configurable dynamic-update (RFC 2136) ACL (issue #641).
    # When True the zone accepts DDNS updates from the clients enumerated in
    # ``update_acl_entries`` (by TSIG key or source IP/CIDR), *in addition* to
    # the agent's own loopback writes (the group loopback key is always kept
    # so internal record ops keep flowing). False renders no operator ACL —
    # only the internal loopback grant, i.e. today's behaviour. Only the
    # BIND9 / PowerDNS drivers can express this; cloud drivers 422 the write
    # and Windows maps it coarsely to its enum (see the driver capability
    # descriptors). The ACL rows themselves live in ``dns_zone_update_acl``.
    dynamic_update_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )

    # Conditional-forwarder config. Only meaningful when ``zone_type == "forward"``.
    # ``forwarders`` is the upstream resolver list (IP or IP@port strings).
    # ``forward_only`` true → ``forward only;`` (don't fall through to recursion);
    # false → ``forward first;`` (fall through if all forwarders fail).
    forwarders: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=sa_text("'[]'::jsonb")
    )
    forward_only: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=sa_text("true")
    )
    # A forward zone's OWN upstream transport (#2121): ``do53`` | ``tls``, plus
    # ``https`` | ``quic`` on a Technitium group. It does NOT inherit the
    # group's ``DNSServerOptions.forward_transport`` — that one applies to the
    # group's resolver forwarders only. A conditional forwarder usually points
    # at something internal that speaks plain DNS (Tailscale MagicDNS, an AD
    # DC), and inheriting the group's DoT sent it TLS it never answers.
    # ``forward_tls_hostname`` is the name the upstream's certificate is
    # checked against; required for every encrypted transport.
    forward_transport: Mapped[str] = mapped_column(
        String(10), nullable=False, default="do53", server_default=sa_text("'do53'")
    )
    forward_tls_hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Primary (master) server IPs this zone transfers FROM (issue #336).
    # Required + non-empty for ``zone_type`` in {secondary, stub}: a
    # secondary / stub zone with no masters renders un-loadable BIND9
    # config (``named-checkconf`` rejects ``type slave;`` / ``type stub;``
    # with no ``primaries`` clause). Each entry is an ``ip`` or ``ip@port``
    # string — the renderer maps ``ip@port`` → ``ip port <n>;``. Ignored
    # for primary / forward zones (those don't pull from a master).
    masters: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=sa_text("'[]'::jsonb")
    )
    # Per-primary transfer options (#3568), keyed by the exact ``masters``
    # entry (``ip`` or ``ip@port``): ``{"10.0.0.1@853": {"tsig_key": "xfr.",
    # "tls_hostname": "ns1.example.com"}}``. ``tsig_key`` names a TSIG key of
    # the zone's server group the transfer is signed with; ``tls_hostname``
    # turns the transfer into XFR-over-TLS (RFC 9103), validated against that
    # certificate name. A master with no entry transfers unsigned over TCP,
    # as before. Kept beside ``masters`` rather than inside it so every
    # consumer of the plain list (Technitium, importers, older agents) is
    # unaffected.
    master_options: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=sa_text("'{}'::jsonb")
    )

    # Logical ownership (issue #91). DNS zones often map 1:1 to a
    # customer (managed-DNS engagements) or to a site (per-DC zones);
    # the FK keeps that visible without resorting to tags.
    customer_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("customer.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # Free-form ``key → value`` labels — same JSONB column shape every
    # other tagged resource type carries (issue #104). Indexed by the
    # default JSONB GIN so ``apply_tag_filter`` matches via ``?`` /
    # ``@>`` without an extra index.
    tags: Mapped[dict] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=sa_text("'{}'::jsonb")
    )

    # Provenance for the DNS configuration importer (issue #128).
    # ``bind9 | windows_dns | powerdns`` for rows that came in through
    # /dns/import; NULL for everything else. ``imported_at`` is the
    # wall-clock commit timestamp — re-imports of the same source key
    # off ``(import_source, name)`` to decide skip-vs-overwrite.
    import_source: Mapped[str | None] = mapped_column(String(20), nullable=True, index=True)
    imported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    group: Mapped["DNSServerGroup"] = relationship("DNSServerGroup", back_populates="zones")
    view: Mapped["DNSView | None"] = relationship("DNSView", back_populates="zones")
    records: Mapped[list["DNSRecord"]] = relationship(
        "DNSRecord", back_populates="zone", cascade="all, delete-orphan"
    )
    update_acl_entries: Mapped[list["DNSZoneUpdateAcl"]] = relationship(
        "DNSZoneUpdateAcl",
        back_populates="zone",
        cascade="all, delete-orphan",
        order_by="DNSZoneUpdateAcl.seq",
    )


class DNSRecord(UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin, Base):
    """Individual DNS resource record within a zone."""

    __tablename__ = "dns_record"
    __table_args__ = (
        Index("ix_dns_record_zone_name", "zone_id", "name"),
        # The DDNS name-holder check (#3807) matches ``lower(name)``.
        Index("ix_dns_record_zone_lower_name", "zone_id", sa_text("lower(name)")),
        Index("ix_dns_record_fqdn", "fqdn"),
        # The foreign key's own lookup when the row pointed at is deleted (#6277).
        Index(
            "ix_dns_record_ip_address_id",
            "ip_address_id",
            postgresql_where=sa_text("ip_address_id IS NOT NULL"),
        ),
    )

    zone_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_zone.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    view_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_view.id", ondelete="SET NULL"),
        nullable=True,
    )
    # name: relative label, e.g. "host1" (not "host1.example.com.")
    # "@" means zone apex
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    # fqdn: computed + stored for search
    fqdn: Mapped[str] = mapped_column(String(511), nullable=False, default="")
    # record_type values: A | AAAA | CNAME | MX | TXT | NS | PTR | SRV | CAA | TLSA | SSHFP | NAPTR | LOC
    record_type: Mapped[str] = mapped_column(String(10), nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    ttl: Mapped[int | None] = mapped_column(Integer, nullable=True)
    priority: Mapped[int | None] = mapped_column(Integer, nullable=True)
    weight: Mapped[int | None] = mapped_column(Integer, nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    auto_generated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # #2084 — True for a user-added alias (CNAME or secondary A/AAAA) of an IP
    # address, written by IPAM's alias paths; False for the address's own host
    # record(s) (one per forward zone it publishes into) and its PTR. Stored
    # rather than inferred from name / zone / ``IPAddress.dns_record_id``,
    # which cannot tell the two apart once a host record sits in an extra zone.
    ip_alias: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # TLS certificate monitoring (#118) — per-record opt-in for cert
    # probing (the parent zone's auto_tls_probe opts in the whole zone).
    auto_tls_probe: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    ip_address_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("ip_address.id", ondelete="SET NULL"),
        nullable=True,
    )
    # #2251 — registered dynamically (DDNS / DHCP) rather than written by a
    # person. True / False when the pull saw the Windows aging timestamp
    # (Path B); NULL = unknown (AXFR carries no timestamp, and rows pulled
    # before the column existed).
    dynamic: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    # #5022 — the operator's explicit icon (``mdi:<name>``). NULL = automatic:
    # the effective icon follows the linked IPAM address.
    icon: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("user.id", ondelete="SET NULL"), nullable=True
    )
    # Set by the Kubernetes reconciler when this record mirrors an
    # Ingress (or annotated Service) hostname from a cluster. FK
    # cascades on cluster delete.
    kubernetes_cluster_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("kubernetes_cluster.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    # Set by the Tailscale reconciler when the row mirrors a
    # tailnet device (Phase 2). The FK cascades on tenant delete.
    # API blocks edits / deletes while non-null.
    tailscale_tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tailscale_tenant.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    # Set by the NetBird reconciler when the row mirrors a NetBird peer
    # (Phase 2). The FK cascades on instance delete. API blocks edits /
    # deletes while non-null.
    netbird_instance_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("netbird_instance.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    # Set by the DNS pool health-check pipeline when the row was
    # auto-created for a healthy + enabled pool member. Cascades on
    # member delete so a removed member cleans up its rendered record.
    # API blocks operator edits / deletes while non-null — the row is
    # owned by the pool and only flips through the pool service.
    pool_member_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_pool_member.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )

    # Free-form ``key → value`` labels (issue #104).
    tags: Mapped[dict] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=sa_text("'{}'::jsonb")
    )

    # Provenance for the DNS configuration importer (issue #128). Same
    # shape as ``DNSZone.import_source`` / ``imported_at`` — the
    # importer stamps both on every row it creates so re-imports
    # dedupe and operators can answer "where did this record come
    # from" later. NULL on hand-created or auto-generated rows.
    import_source: Mapped[str | None] = mapped_column(String(20), nullable=True, index=True)
    imported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    zone: Mapped["DNSZone"] = relationship("DNSZone", back_populates="records")


class DNSZoneUpdateAcl(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """One entry in a zone's dynamic-update (RFC 2136) ACL (issue #641).

    Rows are ordered by ``seq`` (first-match, matching BIND9
    ``update-policy`` semantics) and authorize a dynamic-DNS writer to
    the parent zone — identified either by a named TSIG key
    (``match_kind="tsig_key"`` → ``tsig_key_id``) or by source
    address/prefix (``match_kind="ip"`` → ``ip_cidr``). The
    ``CHECK (num_nonnulls(...) = 1)`` constraint guarantees exactly one
    of the two identity columns is set per row.

    Secrets never live here — a TSIG entry references an operator-managed
    :class:`DNSTSIGKey` by FK, and the key's Fernet-encrypted secret is
    resolved to a *name* only when the ACL is rendered into the config
    bundle. ACL API responses expose ``tsig_key_name`` but never the
    secret (the ``*_set`` boolean pattern used elsewhere).

    P1 renders the coarse ``allow-update`` clause (IP + TSIG mixed) for
    BIND9. The fine-grained BIND9 ``update-policy`` fields
    (``action="deny"``, ``name_scope`` / ``name_pattern``,
    ``record_types``) are persisted but not yet rendered — the API
    rejects them until P2 via the driver capability descriptor, so the
    columns are forward-compatible storage, not live behaviour.
    """

    __tablename__ = "dns_zone_update_acl"
    __table_args__ = (
        CheckConstraint(
            "num_nonnulls(tsig_key_id, ip_cidr) = 1",
            name="ck_dns_zone_update_acl_one_identity",
        ),
        Index("ix_dns_zone_update_acl_zone_seq", "zone_id", "seq"),
    )

    zone_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_zone.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # First-match order. Lower = evaluated first (BIND update-policy).
    seq: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # grant | deny. ``deny`` is only meaningful for BIND update-policy
    # (P2); coarse allow-update has no deny concept, so a deny row on a
    # coarse-only driver is rejected at validation.
    action: Mapped[str] = mapped_column(String(10), nullable=False, default="grant")
    # tsig_key | ip — which identity column below is populated.
    match_kind: Mapped[str] = mapped_column(String(10), nullable=False)
    # Populated when match_kind="tsig_key". SET NULL would violate the
    # check constraint, so the FK cascades: deleting a referenced key
    # removes the ACL rows that point at it (the grant is meaningless
    # once its key is gone).
    tsig_key_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_tsig_key.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    # Populated when match_kind="ip". CIDR or bare IP, stored as text for
    # cross-backend portability (BIND address-match-list / PowerDNS
    # ALLOW-DNSUPDATE-FROM both take plain CIDR strings). Validated in
    # the API layer via ``ipaddress.ip_network``.
    ip_cidr: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # BIND update-policy name scoping (P2). self|subdomain|zonesub|wildcard|name.
    name_scope: Mapped[str | None] = mapped_column(String(20), nullable=True)
    name_pattern: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Restrict the grant to these RR types (["A","PTR",…]). NULL = all types.
    record_types: Mapped[list | None] = mapped_column(JSONB, nullable=True)

    zone: Mapped["DNSZone"] = relationship("DNSZone", back_populates="update_acl_entries")
    tsig_key: Mapped["DNSTSIGKey | None"] = relationship("DNSTSIGKey")


# ── DNS Pools (GSLB-lite) ───────────────────────────────────────────────────


class DNSPool(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A health-checked pool of A / AAAA targets sharing one DNS name.

    The pool name maps to a record in the bound zone (e.g. ``www`` →
    ``www.example.com``). Members render as **regular A / AAAA
    ``DNSRecord`` rows** with ``pool_member_id`` set, one per healthy +
    enabled member, so BIND9 / Windows DNS render unchanged.

    The health-check task fires on the per-pool ``hc_interval_seconds``
    cadence; member states flip in / out of the rendered record set via
    the pool apply-state service.

    **TTL caveat (operator-facing):** DNS is cached client-side. A
    member dropping out doesn't take effect until ``ttl`` expires, so
    this is **not** the same as a real L4/L7 load balancer — clients
    may still hit a dead box for up to ``ttl`` seconds. Default TTL is
    deliberately short (30 s).
    """

    __tablename__ = "dns_pool"
    __table_args__ = (
        UniqueConstraint("zone_id", "record_name", name="uq_dns_pool_zone_record"),
        Index("ix_dns_pool_zone", "zone_id"),
        Index("ix_dns_pool_next_check_at", "next_check_at"),
    )

    group_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_server_group.id", ondelete="CASCADE"),
        nullable=False,
    )
    zone_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_zone.id", ondelete="CASCADE"),
        nullable=False,
    )

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # Relative label (``"www"``, ``"@"``) — same convention as DNSRecord.name
    record_name: Mapped[str] = mapped_column(String(255), nullable=False)
    # A | AAAA — the only types that make sense for a pool of host targets
    record_type: Mapped[str] = mapped_column(String(10), nullable=False, default="A")
    ttl: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    # Health-check config — apply uniformly to every member.
    # hc_type: none | tcp | http | https
    # (icmp deferred — needs CAP_NET_RAW on the api container)
    hc_type: Mapped[str] = mapped_column(String(10), nullable=False, default="tcp")
    hc_target_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    hc_path: Mapped[str] = mapped_column(String(255), nullable=False, default="/")
    hc_method: Mapped[str] = mapped_column(String(10), nullable=False, default="GET")
    # HTTPS-only — when True the check fails fast on bad / self-signed
    # certs. Default False because internal pool members are commonly
    # self-signed; operators flip it on for public targets where a
    # bad cert is itself a signal worth alerting on.
    hc_verify_tls: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # Stored as a JSON array of int status codes; default = [200..399].
    hc_expected_status_codes: Mapped[list] = mapped_column(
        JSONB, nullable=False, default=lambda: [200, 201, 202, 204, 301, 302, 304]
    )
    hc_interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    hc_timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    hc_unhealthy_threshold: Mapped[int] = mapped_column(Integer, nullable=False, default=2)
    hc_healthy_threshold: Mapped[int] = mapped_column(Integer, nullable=False, default=2)

    # Beat dispatcher reads ``next_check_at`` to decide which pools to fire.
    next_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    members: Mapped[list["DNSPoolMember"]] = relationship(
        "DNSPoolMember",
        back_populates="pool",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class DNSPoolMember(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """One target IP within a ``DNSPool``."""

    __tablename__ = "dns_pool_member"
    __table_args__ = (
        UniqueConstraint("pool_id", "address", name="uq_dns_pool_member_addr"),
        Index("ix_dns_pool_member_pool", "pool_id"),
    )

    pool_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_pool.id", ondelete="CASCADE"),
        nullable=False,
    )
    address: Mapped[str] = mapped_column(String(45), nullable=False)
    # Per-member optional weight (advisory — not used by basic A/AAAA
    # rendering, but reserved for a future weighted-record-set follow-up).
    weight: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    # Operator-controlled "pause" — keeps the member out of the rendered
    # set regardless of health. Distinct from ``last_check_state``.
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    # ── Geo / topology-aware steering (issue #530) ──────────────────────
    # A member's *serving scope*. Empty ``serving_cidrs`` AND null
    # ``site_id`` ⇒ the member is a **default** target served to every
    # client (the historical health-only behaviour). When a scope is
    # set, the member is only served to clients whose resolver source IP
    # falls inside one of ``serving_cidrs`` OR inside a subnet linked to
    # ``site_id``. The two sources are UNIONed. Rendered on BIND9 as a
    # synthesized ``view { match-clients … }`` block (see
    # ``app.services.dns.pool_geo``); default members render as shared
    # records visible in every view + a catch-all.
    #
    # v1 keys purely on **resolver source IP**. EDNS Client Subnet (ECS)
    # is the future accuracy improvement for the recursive-resolver-in-
    # the-middle case — see ``pool_geo`` module docstring. NOT implemented.
    serving_cidrs: Mapped[list] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    # Optional Site whose linked subnets contribute client CIDRs to this
    # member's serving scope. ON DELETE SET NULL is a backstop only: the site
    # delete endpoints return 409 while a member references the site (#2292),
    # because the nulled member would revert to a default served to everyone.
    # A member whose site has no subnets left serves nobody (fail closed).
    site_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("site.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # Health-check state — populated by the pool health-check task.
    # last_check_state: unknown | healthy | unhealthy
    last_check_state: Mapped[str] = mapped_column(String(20), nullable=False, default="unknown")
    last_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_check_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    consecutive_successes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    pool: Mapped[DNSPool] = relationship("DNSPool", back_populates="members")


# ── Blocking Lists / RPZ ────────────────────────────────────────────────────

#: Values of ``DNSBlockList.feed_wildcard_mode`` (#4190).
FEED_WILDCARD_MODES = ("by_syntax", "always", "never")

# Association tables: a blocklist can be applied to many server groups and/or
# many views. A view or group can reference many blocklists.
dns_blocklist_group_assoc = Table(
    "dns_blocklist_group_assoc",
    Base.metadata,
    Column(
        "blocklist_id",
        UUID(as_uuid=True),
        ForeignKey("dns_blocklist.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "group_id",
        UUID(as_uuid=True),
        ForeignKey("dns_server_group.id", ondelete="CASCADE"),
        primary_key=True,
    ),
)


dns_blocklist_view_assoc = Table(
    "dns_blocklist_view_assoc",
    Base.metadata,
    Column(
        "blocklist_id",
        UUID(as_uuid=True),
        ForeignKey("dns_blocklist.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "view_id",
        UUID(as_uuid=True),
        ForeignKey("dns_view.id", ondelete="CASCADE"),
        primary_key=True,
    ),
)


class DNSBlockList(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A named collection of domains to be blocked via RPZ or equivalent backend mechanism.

    A blocklist is backend-neutral: the DNS driver consumes an effective list
    of entries + exceptions via the service layer and emits the appropriate
    BIND9 RPZ zone or BIND9 RPZ config. No driver specifics live on
    this model.
    """

    __tablename__ = "dns_blocklist"

    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # category: ads | malware | tracking | adult | custom | ...
    category: Mapped[str] = mapped_column(String(50), nullable=False, default="custom")
    # source_type: manual | url | file_upload
    source_type: Mapped[str] = mapped_column(String(20), nullable=False, default="manual")
    feed_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    # format: hosts | domains | adblock
    feed_format: Mapped[str] = mapped_column(String(20), nullable=False, default="hosts")
    # 0 = manual refresh only
    update_interval_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=24)
    # block_mode: nxdomain | sinkhole. ``refused`` was retired in #2124 —
    # BIND's RPZ has no REFUSED action — and stored rows were rewritten to
    # ``nxdomain``, which is what the agent always served for them.
    block_mode: Mapped[str] = mapped_column(String(20), nullable=False, default="nxdomain")
    # What a ``sinkhole`` list answers with. NULL = the unspecified
    # addresses (0.0.0.0 and ::); a v4 address replaces 0.0.0.0, a v6 one
    # replaces :: (#2124).
    sinkhole_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    # Per-list RPZ options (#3575), BIND9 only; NULL = not set, and a list with
    # none set renders exactly as before.
    #
    # ``rpz_policy`` (nxdomain | nodata | drop) overrides ``block_mode`` for
    # this list's ``block`` entries: it wins over a ``sinkhole`` mode (the
    # sinkhole address is then unused). A redirect entry is a rewrite, not a
    # block, and keeps its own answer.
    #
    # The rest are options of the ``zone`` element in ``response-policy``. One
    # RPZ zone merges every list a group or view draws on, so each is resolved
    # per zone: the first list, in name order, that sets it wins.
    rpz_policy: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # RFC 8914 Extended DNS Error attached to a rewritten answer (9.20.0+).
    rpz_ede: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # ``log`` : whether named logs this zone's hits (default yes).
    rpz_log: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    # ``max-policy-ttl`` seconds: caps the TTL of a rewritten answer.
    rpz_max_policy_ttl: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # ``recursive-only``: skip the rewrite for clients that sent RD=0.
    rpz_recursive_only: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    # Whether a feed-sourced entry blocks the named domain's SUBDOMAINS too
    # (#894, tri-state since #4190):
    #
    # * ``by_syntax`` (default) — each entry follows what its own source
    #   line says. An adblock ``||name^`` is "name and every subdomain"
    #   (wildcard); a hosts line (``0.0.0.0 name``) or a bare domain names
    #   exactly that host (exact trigger only), as AdGuard Home and every
    #   hosts-file resolver read them. A ``*.name`` line of a domains feed is
    #   wildcard. Halves the RPZ for a hosts-format list.
    # * ``always`` — every feed entry blocks subdomains too, whatever the
    #   syntax (the pre-#4190 behaviour). For a plain-domain feed whose
    #   publisher means "this domain and everything under it" (HaGeZi's
    #   ``wildcard/`` lists).
    # * ``never`` — apex only; suits a host-specific feed (a threat-intel
    #   drop of individual C2 FQDNs) where blocking the parent is over-blocking.
    #
    # Only feed entries consult it; a manual entry's ``is_wildcard`` is the
    # operator's own per-row choice and is never rewritten by this flag.
    feed_wildcard_mode: Mapped[str] = mapped_column(
        String(16), nullable=False, default="by_syntax", server_default="by_syntax"
    )

    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    # DEPRECATED (#4190), removed in a later release: the pre-tri-state
    # boolean, kept so an api pod still on the old release works during a
    # rolling upgrade (expand/contract, #296). Derived from
    # ``feed_wildcard_mode`` on every write (false only for ``never``); the
    # API still returns it for old clients.
    feed_entries_are_wildcard: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=sa_text("true")
    )

    @property
    def effective_block_mode(self) -> str:
        """What this list's ``block`` entries are answered with: the RPZ
        policy override (#3575) when set, else ``block_mode``."""
        return self.rpz_policy or self.block_mode

    @validates("feed_wildcard_mode")
    def _sync_legacy_wildcard(self, _key: str, value: str) -> str:
        self.feed_entries_are_wildcard = value != "never"
        return value

    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_sync_status: Mapped[str | None] = mapped_column(String(50), nullable=True)
    last_sync_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Moves on a SUCCESSFUL refresh only (#2313). ``last_synced_at`` is stamped
    # on failure too, so it cannot say how long a feed has been failing.
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    entry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Rules the last adblock-format refresh could not enforce, by category
    # (#2123): ``{"regex", "modifier", "badfilter", "malformed"}`` → count, where
    # ``malformed`` is the total of the reason buckets (#3519: ``star_in_name``,
    # ``no_anchor``, ``trailing_dot``, ``start_anchor``, ``bare_star``,
    # ``dotless``, ``other``); rows written before #3519 carry only the total.
    # NULL = no adblock refresh yet, or a format with no rule syntax to lose.
    feed_parse_skipped: Mapped[dict[str, int] | None] = mapped_column(JSONB, nullable=True)

    entries: Mapped[list["DNSBlockListEntry"]] = relationship(
        "DNSBlockListEntry",
        back_populates="blocklist",
        cascade="all, delete-orphan",
        # The FK is ON DELETE CASCADE; never load a (catalog-sized) child
        # collection into the session just to delete it (#1724).
        passive_deletes=True,
    )
    exceptions: Mapped[list["DNSBlockListException"]] = relationship(
        "DNSBlockListException",
        back_populates="blocklist",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    server_groups: Mapped[list["DNSServerGroup"]] = relationship(
        "DNSServerGroup",
        secondary=dns_blocklist_group_assoc,
        back_populates="blocklists",
    )
    views: Mapped[list["DNSView"]] = relationship(
        "DNSView",
        secondary=dns_blocklist_view_assoc,
        back_populates="blocklists",
    )


class DNSBlockListEntry(UUIDPrimaryKeyMixin, Base):
    """A single domain entry within a blocklist."""

    __tablename__ = "dns_blocklist_entry"
    __table_args__ = (
        UniqueConstraint("list_id", "domain", name="uq_dns_blocklist_entry_list_domain"),
        Index("ix_dns_blocklist_entry_domain", "domain"),
    )

    list_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_blocklist.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    domain: Mapped[str] = mapped_column(String(512), nullable=False)
    # block_mode values: block | redirect | nxdomain
    entry_type: Mapped[str] = mapped_column(String(20), nullable=False, default="block")
    # target: for redirect entries, the IP/hostname to return instead
    target: Mapped[str | None] = mapped_column(String(512), nullable=True)
    # source: manual | feed
    source: Mapped[str] = mapped_column(String(20), nullable=False, default="manual")
    is_wildcard: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    source_line: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Operator note — parallels DNSBlockListException.reason. Only meaningful
    # for manual entries; feed-sourced entries would overwrite it on refresh.
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    blocklist: Mapped["DNSBlockList"] = relationship("DNSBlockList", back_populates="entries")


class DNSBlockListException(UUIDPrimaryKeyMixin, Base):
    """Allow-list exception — domain is never blocked by the parent list."""

    __tablename__ = "dns_blocklist_exception"
    __table_args__ = (
        UniqueConstraint("list_id", "domain", name="uq_dns_blocklist_exception_list_domain"),
    )

    list_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_blocklist.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    domain: Mapped[str] = mapped_column(String(512), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # source: manual | feed. ``feed`` rows are an adblock feed's own ``@@``
    # rules (#2123), added and removed by the refresh; a manual row is
    # never touched by it.
    source: Mapped[str] = mapped_column(
        String(20), nullable=False, default="manual", server_default="manual"
    )
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("user.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    blocklist: Mapped["DNSBlockList"] = relationship("DNSBlockList", back_populates="exceptions")


# ── Content filtering (#3298) ───────────────────────────────────────────────
#
# Per-service blocking (YouTube, TikTok, gaming, ...). The per-service domain
# lists come from AdGuard's HostlistsRegistry ``services.json`` (GPL-3.0),
# fetched at RUNTIME by an install whose operator turned the feed on and
# cached here, never shipped with SpatiumDDI. A selected service materialises
# as ``source = "service"`` entries on an ordinary blocklist, so the existing
# RPZ rendering and view / group scoping carry it.


class DNSContentFilterCatalog(Base):
    """The cached services catalog. Exactly one row, ``id = 1``.

    ``enabled`` is the operator's opt-in for the outbound fetch (default off:
    docs/PRIVACY.md). ``services`` is the last SUCCESSFUL parse; a failed
    refresh only touches the ``last_*`` columns, so the cache and every
    materialised entry survive an unreachable feed.
    """

    __tablename__ = "dns_content_filter_catalog"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=sa_text("false")
    )
    # [{"id", "name", "group", "domains": [...], "literals": [...], "skipped": {...}}]
    services: Mapped[list[dict[str, Any]] | None] = mapped_column(JSONB, nullable=True)
    fetched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # success | error | NULL (never fetched)
    last_status: Mapped[str | None] = mapped_column(String(20), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class DNSContentFilterSelection(UUIDPrimaryKeyMixin, Base):
    """A service the operator picked for one blocklist."""

    __tablename__ = "dns_content_filter_selection"
    __table_args__ = (
        UniqueConstraint("list_id", "service_id", name="uq_dns_content_filter_selection"),
    )

    list_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_blocklist.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    service_id: Mapped[str] = mapped_column(String(100), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


# ── DNSSEC (issue #49) ──────────────────────────────────────────────────────
#
# BIND9 9.16+ inline signing via ``dnssec-policy``. BIND owns the private
# key material and rotates keys automatically per the policy; SpatiumDDI
# only stores the *public* state (DS rrsets + per-key status) the agent
# reports back, so there is no private-key custody here. A ``DNSSECPolicy``
# maps 1:1 to a BIND ``dnssec-policy { ... }`` block; a zone references one
# via ``DNSZone.dnssec_policy_id`` (NULL ⇒ BIND's built-in ``default``).

# Algorithms we expose in the policy editor → BIND dnssec-policy ``algorithm``
# token. ECDSAP256SHA256 is the modern default (small keys, fast, broad
# resolver support). The map is also the API validator's allow-list.
DNSSEC_ALGORITHMS: frozenset[str] = frozenset(
    {
        "ecdsap256sha256",
        "ecdsap384sha384",
        "ed25519",
        "ed448",
        "rsasha256",
        "rsasha512",
    }
)

# IANA "DNS Security Algorithm Numbers" registry → mnemonic, for every key
# algorithm a DNSKEY can carry (deprecated ones included: an old zone can still
# report them). ``DNSKey.algorithm`` stores the number (#1812); the mnemonic
# is derived for display, never stored. Reserved / unassigned → None.
DNSSEC_ALGORITHM_NAMES: dict[int, str] = {
    1: "RSAMD5",
    3: "DSA",
    5: "RSASHA1",
    6: "DSA-NSEC3-SHA1",
    7: "RSASHA1-NSEC3-SHA1",
    8: "RSASHA256",
    10: "RSASHA512",
    12: "ECC-GOST",
    13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384",
    15: "ED25519",
    16: "ED448",
    17: "SM2SM3",
    18: "MLDSA44",
    23: "ECC-GOST12",
    253: "PRIVATEDNS",
    254: "PRIVATEOID",
}


def dnssec_algorithm_name(algorithm: int | None) -> str | None:
    """IANA mnemonic for a DNSSEC algorithm number, or None when unknown."""
    return None if algorithm is None else DNSSEC_ALGORITHM_NAMES.get(algorithm)


# Per-key lifecycle states BIND reports via ``rndc dnssec -status`` (the
# RFC 7583 key-timing "states"). Stored verbatim on DNSKey.state.
DNSKEY_STATES: frozenset[str] = frozenset(
    {
        "generated",
        "published",
        "rumoured",
        "active",
        "omnipresent",
        "retired",
        "removed",
        "unknown",
    }
)


class DNSBlockListRevision(Base):
    """A value that changes with every write to a block list entry or exception.

    The DNS memory estimate keeps its entry counts under it (#7245), so a
    minute in which no list changed reads no entry. Only the database writes
    it, through the triggers below: an ORM flush, raw SQL, ``COPY``, a
    cascade and a ``TRUNCATE`` all move it, so no writer can forget to. The
    rows carry no meaning beyond the set of them being new after each commit.
    """

    __tablename__ = "dns_blocklist_revision"

    revision: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=sa_text("gen_random_uuid()")
    )


# One row per writing transaction (the flag is local to it, and a rollback to a
# savepoint takes it back with the row). Older rows are dropped unless another
# transaction holds them, so concurrent writers never wait on each other.
# ``public.`` because a restore's script runs with an empty ``search_path``.
# The migration that installs these carries its own copy.
BLOCKLIST_REVISION_FUNCTION = """
CREATE OR REPLACE FUNCTION dns_blocklist_bump_revision() RETURNS trigger AS $$
DECLARE
    fresh uuid := gen_random_uuid();
BEGIN
    IF current_setting('spatium.blocklist_changed', true) = 'on' THEN
        RETURN NULL;
    END IF;
    INSERT INTO public.dns_blocklist_revision (revision) VALUES (fresh);
    DELETE FROM public.dns_blocklist_revision WHERE revision IN (
        SELECT revision FROM public.dns_blocklist_revision
        WHERE revision <> fresh FOR UPDATE SKIP LOCKED
    );
    PERFORM set_config('spatium.blocklist_changed', 'on', true);
    RETURN NULL;
END
$$ LANGUAGE plpgsql
"""

for _table in (DNSBlockListEntry.__table__, DNSBlockListException.__table__):
    event.listen(_table, "after_create", DDL(BLOCKLIST_REVISION_FUNCTION))
    event.listen(
        _table,
        "after_create",
        DDL(
            f"CREATE TRIGGER {_table.name}_revision "
            f"AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON {_table.name} "
            "FOR EACH STATEMENT EXECUTE FUNCTION dns_blocklist_bump_revision()"
        ),
    )


class DNSSECPolicy(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A reusable BIND9 ``dnssec-policy`` definition (issue #49).

    Renders to a ``dnssec-policy "<name>" { ... };`` block in named.conf.
    Lifetimes are in days; 0 = unlimited (BIND ``lifetime unlimited``),
    which is the normal choice for a KSK (rolled manually via the parent
    DS update) paired with an auto-rolled ZSK.
    """

    __tablename__ = "dnssec_policy"
    __table_args__ = (UniqueConstraint("name", name="uq_dnssec_policy_name"),)

    name: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # Built-in seeds (e.g. "default") can't be deleted or renamed.
    is_builtin: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=sa_text("false")
    )

    algorithm: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="ecdsap256sha256",
        server_default="ecdsap256sha256",
    )
    # KSK / ZSK lifetimes in days (0 = unlimited). For ECDSA the key size is
    # fixed by the algorithm, so no explicit bits field is needed.
    ksk_lifetime_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    zsk_lifetime_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=90, server_default="90"
    )

    # NSEC3 (opt-in). When false the zone uses plain NSEC. iterations 0 +
    # salt-length 0 is the modern best-practice NSEC3 config (RFC 9276).
    nsec3: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=sa_text("false")
    )
    nsec3_iterations: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    nsec3_salt_length: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    nsec3_optout: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=sa_text("false")
    )

    zones: Mapped[list["DNSZone"]] = relationship(
        "DNSZone",
        primaryjoin="DNSSECPolicy.id == foreign(DNSZone.dnssec_policy_id)",
        viewonly=True,
    )


class DNSKey(UUIDPrimaryKeyMixin, Base):
    """Public DNSSEC key state for one zone, reported by the agent.

    Populated from ``rndc dnssec -status <zone>`` (per-key states + timing)
    plus a DS computed in-process from the KSK key files (#1854). **No private key
    material** — BIND holds and rotates the private keys; these rows are a
    read-only mirror for the operator's "is it signed / what do I give the
    registrar / where is the rollover" view. Replaced wholesale per zone on
    each agent report.
    """

    __tablename__ = "dnssec_key"
    __table_args__ = (Index("ix_dnssec_key_zone", "zone_id"),)

    zone_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("dns_zone.id", ondelete="CASCADE"),
        nullable=False,
    )
    # DNSKEY key tag (RFC 4034 §5.1.4) — the operator-visible key id.
    key_tag: Mapped[int] = mapped_column(Integer, nullable=False)
    # "ksk" | "zsk" | "csk" (combined signing key).
    key_type: Mapped[str] = mapped_column(String(4), nullable=False)
    # DNSSEC algorithm number (e.g. 13 for ECDSAP256SHA256).
    algorithm: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # RFC 7583 lifecycle state (see ``DNSKEY_STATES``).
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    # DS rrset string(s) for a KSK/CSK (empty for a ZSK). Operator pastes
    # these into the parent registrar.
    ds_records: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    # ISO-8601 timing hints from ``rndc dnssec -status`` (published / active
    # / retire / remove). Free-form so we don't chase BIND's exact phrasing.
    timing: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    reported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    zone: Mapped["DNSZone"] = relationship("DNSZone")


class TLDRegistrySnapshot(TimestampMixin, Base):
    """Operator-refreshed copy of IANA's root-zone TLD list (#986).

    Singleton — always exactly one row with ``id=1``, the ``PlatformSettings``
    shape. There is nothing to keep a history of: the list is a full
    replacement each time, and the *bundled* copy in
    ``app/data/iana_tlds.json`` is the fallback, so a bad refresh is
    recovered by refreshing again rather than by rolling back.

    In Postgres rather than on disk deliberately: a node-local file does not
    propagate across a multi-node control plane, so one node would classify
    ``.foo`` as public while its neighbour called it undelegated. Same
    reasoning as the #886 branding logo.

    Only ``tlds`` is overridable this way. The special-use table
    (``.local``, ``example.com``, ``.internal``, …) stays bundled: it
    changes by RFC and by ICANN action, and none of that appears in IANA's
    root-zone download.
    """

    __tablename__ = "tld_registry_snapshot"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)

    # Where it came from, and IANA's own "# Version YYYYMMDDNN" header. The
    # version is what decides whether this row supersedes the bundled list.
    source: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    version: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    # When the payload was downloaded (not when the row was written — a
    # re-refresh that returns an identical payload still moves this).
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    # Lowercased TLD labels. Guarded on write: a payload with fewer than
    # 1,000 entries or missing a sentinel TLD is rejected with a 502 and
    # never lands here, because storing a truncated download would relabel
    # every public zone in the estate as "undelegated" in one action.
    tlds: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
