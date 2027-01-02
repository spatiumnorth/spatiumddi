"""Resolve the TSIG key the control plane signs zone transfers with (#734).

Agent-managed BIND9 and Technitium grant ``allow-transfer`` to a **key**,
not to a source address — the control plane's address is not knowable on
the appliance, where it can be any node in an HA control plane behind a
VIP. So every read-the-live-zone path (drift #61, sync-with-servers) has
to sign, and this module is the one place that decides *with which key*.

The choice has to agree with what the agent granted, or the transfer is
REFUSED just as surely as an unsigned one. Both agent drivers grant every
key in ``bundle["tsig_keys"]``, and ``build_agent_bundle`` builds that list
as ``[group legacy key] + [operator DNSTSIGKey rows, sorted by name]``.
Picking the head of that same list keeps the two ends in agreement by
construction, and prefers the legacy group key — which exists on every
agent-managed group without operator action, so drift works out of the box
rather than only after someone creates a key.

Split-horizon adds a second question — *which view* answers (#920). BIND
picks the view for a request by ``match-clients`` before it looks at
``allow-transfer``, and the operator's client lists never name the control
plane. So each view the agent renders also admits one key of its own, derived
here from the group's key, and a transfer of a zone is signed with the key of
the view that holds that zone's copy. See :func:`view_transfer_key`.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import secrets
import uuid
from collections.abc import Sequence
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import decrypt_str, encrypt_str
from app.drivers.dns import AXFR_TSIG_DRIVERS
from app.drivers.dns.base import RecordData, TsigKey
from app.models.dns import DNSRecord, DNSServer, DNSServerGroup, DNSTSIGKey, DNSView, DNSZone
from app.services.dns.pool_geo import (
    GEO_DEFAULT_VIEW,
    build_geo_steering,
    build_view_descriptors,
    places_zone_clause,
    views_rendering_zone,
)

logger = structlog.get_logger(__name__)

#: Name prefix of the per-view transfer keys (#920). The underscore keeps the
#: namespace disjoint from both kinds of key a group already has: operator
#: key names are ``[a-z0-9.-]`` only (``_TSIG_NAME_RE`` in the DNS router), and
#: the legacy group key is ``spatium-<label>``. A clash would render two
#: ``key`` statements with one name, which fails ``named-checkconf`` — and with
#: it the whole group's config.
VIEW_TRANSFER_KEY_PREFIX = "spatium_xfr_"


def transfer_needs_tsig(server: DNSServer) -> bool:
    """True when this server's zone transfers have to be TSIG-signed.

    The driver alone is necessary but **not sufficient**. ``bind9`` and
    ``technitium`` are the drivers whose *agent* renders the key-gated
    ``allow-transfer`` — but a row with those drivers can equally be an
    operator's own BIND9 that SpatiumDDI never configures, pointed at by
    host and authorised the ordinary way, by address. Nothing was ever
    deployed there, so there is no group key on that server: signing would
    turn a working unsigned pull into NOTAUTH, and refusing to pull for
    lack of a key would break it a different way.

    ``agent_id`` is the discriminator, set only by
    ``POST /dns/agents/register``. A row awaiting its first registration
    reads as not-agent-managed, which is right — until the agent checks in
    there is no agent-rendered ``named.conf`` to have granted anything.
    """
    return server.driver in AXFR_TSIG_DRIVERS and server.agent_id is not None


async def resolve_group_transfer_key(db: AsyncSession, group_id: uuid.UUID) -> TsigKey | None:
    """Return the key to sign transfers from ``group_id`` with, or None.

    None means the group has no usable key. Callers must treat that as
    "this transfer cannot succeed" for a driver in ``AXFR_TSIG_DRIVERS``
    rather than falling through to an unsigned attempt, which fails the
    same way but reports a misleading reason.
    """
    legacy = legacy_group_key(await db.get(DNSServerGroup, group_id))
    if legacy is not None:
        return legacy

    # No legacy key — fall back to the first operator-managed key, matching
    # the bundle's ordering so the agent has granted this one too.
    rows = (
        (
            await db.execute(
                select(DNSTSIGKey).where(DNSTSIGKey.group_id == group_id).order_by(DNSTSIGKey.name)
            )
        )
        .scalars()
        .all()
    )
    for k in rows:
        try:
            secret = decrypt_str(k.secret_encrypted)
        except ValueError:
            # Same posture as the bundle builder: a row whose secret won't
            # decrypt is skipped, not fatal. It is also skipped from the
            # bundle, so the agent never granted it either — the two stay
            # consistent, and a later key in the list may still work.
            logger.warning(
                "dns.tsig.transfer_key_undecryptable",
                group=str(group_id),
                key=k.name,
            )
            continue
        if tsig_secret_shape_problem(secret) is not None:
            # Left out of the bundle for the same reason, so never granted.
            continue
        return TsigKey(name=k.name, algorithm=k.algorithm, secret=secret)
    return None


#: Decoded length bounds for an operator-supplied secret. 16 bytes is the
#: floor RFC 8945 §6 sets for a usable HMAC key; 512 is far beyond any
#: algorithm's block size and only stops a pasted blob, not a real key.
TSIG_SECRET_MIN_BYTES = 16
TSIG_SECRET_MAX_BYTES = 512

_TSIG_SECRET_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def tsig_secret_shape_problem(secret: str | None) -> str | None:
    """Why ``secret`` is not one base64 string, or None.

    The structural half only — what decides whether the value can sit inside
    ``secret "…";`` in a key file at all. The bundle builder applies it to
    stored rows, where refusing a short-but-working key would break a group
    that converges today.
    """
    value = secret or ""
    if not value or len(value) % 4 or not _TSIG_SECRET_RE.match(value):
        return "must be base64 (A-Z, a-z, 0-9, '+', '/', with '=' padding only at the end)"
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return "is not valid base64"
    if not decoded:
        return "decodes to an empty key"
    return None


def tsig_secret_problem(secret: str | None) -> str | None:
    """Why ``secret`` cannot be stored as a TSIG key secret, or None.

    The API's check on create: the shape check above plus a decoded length
    between :data:`TSIG_SECRET_MIN_BYTES` and :data:`TSIG_SECRET_MAX_BYTES`.
    """
    if problem := tsig_secret_shape_problem(secret):
        return problem
    n = len(base64.b64decode(secret or "", validate=True))
    if not TSIG_SECRET_MIN_BYTES <= n <= TSIG_SECRET_MAX_BYTES:
        return (
            f"decodes to {n} bytes; a key must be between {TSIG_SECRET_MIN_BYTES} "
            f"and {TSIG_SECRET_MAX_BYTES} bytes"
        )
    return None


def group_tsig_secret(group: DNSServerGroup | None) -> str | None:
    """The group key's secret in clear, or None when there is none to use.

    Stored Fernet-encrypted (#1364). A value that does not decrypt (the
    install's key changed without a rewrap) is reported and treated as
    absent, so ``ensure_group_tsig_key`` mints a replacement rather than the
    group shipping a key nobody can read.
    """
    if group is None or not group.tsig_key_secret_encrypted:
        return None
    try:
        return decrypt_str(group.tsig_key_secret_encrypted)
    except ValueError:
        logger.warning("dns.tsig.group_key_undecryptable", group=str(group.id))
        return None


def set_group_tsig_secret(group: DNSServerGroup, secret: str) -> None:
    group.tsig_key_secret_encrypted = encrypt_str(secret)


RESERVED_TSIG_PREFIX = "spatium-"


def normalize_tsig_name(name: str | None) -> str:
    """The identity BIND gives a key name: case-folded, trailing dot dropped.

    ``Foo.``, ``foo.`` and ``foo`` are ONE key to named, so a second ``key``
    statement for any of them is a redefinition that fails ``named-checkconf``
    and makes the agent decline the whole bundle (#2295).
    """
    return (name or "").strip().lower().rstrip(".")


def dedupe_tsig_keys(keys: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop every key whose normalised name an earlier entry already holds.

    First writer wins, so the order the caller built decides: the legacy
    group key first (it is ``tsig_keys[0]``, the agent's loopback identity),
    then operator keys by name. Rows stored before the API refused the clash
    are therefore rendered once, deterministically, and logged.
    """
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for k in keys:
        norm = normalize_tsig_name(k.get("name"))
        if norm in seen:
            logger.warning("dns_tsig_key_duplicate_skipped", key=k.get("name"))
            continue
        seen.add(norm)
        out.append(k)
    return out


def legacy_group_key(group: DNSServerGroup | None) -> TsigKey | None:
    """The group's own auto-minted key (``ensure_group_tsig_key``), or None.

    Never an operator key: this is the product's own identity toward its
    agents, and its secret is returned by no API.
    """
    secret = group_tsig_secret(group)
    if group is None or not group.tsig_key_name or not secret:
        return None
    return TsigKey(
        name=group.tsig_key_name,
        algorithm=group.tsig_key_algorithm or "hmac-sha256",
        secret=secret,
    )


async def group_key_material(
    db: AsyncSession, group_id: uuid.UUID
) -> dict[str, tuple[str, bytes | None]]:
    """``normalised name -> (algorithm, secret bytes)`` of every key a group renders.

    For comparing two groups' keys of one name (#7392). The secret bytes never
    leave the comparison: not into a response, a log or an audit row. ``None``
    is a stored secret that does not decrypt or decode, which equals nothing.
    """

    def raw(secret: str) -> bytes | None:
        try:
            return base64.b64decode(secret, validate=False)
        except (binascii.Error, ValueError):
            return None

    out: dict[str, tuple[str, bytes | None]] = {}
    legacy = legacy_group_key(await db.get(DNSServerGroup, group_id))
    if legacy is not None:
        out[normalize_tsig_name(legacy.name)] = (legacy.algorithm, raw(legacy.secret))
    rows = (
        await db.execute(
            select(DNSTSIGKey).where(DNSTSIGKey.group_id == group_id).order_by(DNSTSIGKey.name)
        )
    ).scalars()
    for row in rows:
        try:
            secret = raw(decrypt_str(row.secret_encrypted))
        except ValueError:
            secret = None
        out.setdefault(normalize_tsig_name(row.name), (row.algorithm, secret))
    return out


def same_key_material(a: tuple[str, bytes | None], b: tuple[str, bytes | None]) -> bool:
    """Whether a client of key ``a`` is accepted by key ``b`` (same name assumed)."""
    if a[0].lower() != b[0].lower() or a[1] is None or b[1] is None:
        return False
    return hmac.compare_digest(a[1], b[1])


def zone_master_key_names(master_options: Any) -> list[str]:
    """The TSIG key names a zone's per-primary options sign its transfers with (#5685).

    ``DNSZone.master_options`` maps a primary to ``{tsig_key, tls_hostname}``
    and holds the key by name, so a rename or delete of the key, or a move of
    the zone to a group that lacks it, has to read this map as well as the
    address-match lists.
    """
    if not isinstance(master_options, dict):
        return []
    return [
        str(o["tsig_key"])
        for o in master_options.values()
        if isinstance(o, dict) and o.get("tsig_key")
    ]


async def group_key_names(db: AsyncSession, group_id: uuid.UUID) -> frozenset[str]:
    """Every ``key {}`` name a group's rendered config defines.

    The operator ``DNSTSIGKey`` rows plus the legacy group key — the latter
    only when :func:`legacy_group_key` would ship it, i.e. it has a secret,
    because the agent renders it on exactly that condition. A ``key <name>``
    citing anything else is an undefined symbol that makes BIND refuse the
    whole file. Shared by the address-match-list validators and the zone
    move (#1316) so the two cannot disagree about what a group defines.
    """
    names = set(
        (await db.execute(select(DNSTSIGKey.name).where(DNSTSIGKey.group_id == group_id)))
        .scalars()
        .all()
    )
    legacy = legacy_group_key(await db.get(DNSServerGroup, group_id))
    if legacy is not None:
        names.add(legacy.name)
    return frozenset(names)


def view_transfer_key_name(view_name: str) -> str:
    """The name of :func:`view_transfer_key` for ``view_name``."""
    return VIEW_TRANSFER_KEY_PREFIX + hashlib.sha256(view_name.encode()).hexdigest()[:16]


def view_transfer_key(group_key: TsigKey, view_name: str) -> TsigKey:
    """The key that selects ``view_name`` for the control plane's own transfers (#920).

    Under split-horizon a request is answered by the first view whose
    ``match-clients`` it matches, and BIND decides that before it consults
    ``allow-transfer``. The operator fills ``match-clients`` with the clients
    each view is for; nothing in it names the control plane, whose address is
    not knowable on the appliance anyway (the reason #734 grants transfers by
    key). So a signed transfer from the api either matches no view — BIND then
    answers BADKEY, blaming a key that is loaded and granted — or is captured
    by whichever broad view happens to match the pod's address, and reads
    that view's copy of the zone. ``match-clients`` also selects by key, so
    the agent admits this key into exactly its own view (and refuses it in
    every other one) and the control plane signs with it.

    Derived, not stored: an HMAC-SHA256 of the view name under the group's
    legacy key. The bundle builder (which renders it into the view) and the
    resolver (which signs with it) compute it from the same two inputs, so
    they agree by construction; there is nothing to migrate, and rotating the
    group key rotates every view key with it. Only the legacy group key is a
    base — its secret is product-internal, whereas an operator key's secret
    is handed to the operator's own DDNS clients, which could then compute a
    key that selects any view regardless of their address.
    """
    try:
        material = base64.b64decode(group_key.secret, validate=True)
    except (binascii.Error, ValueError):
        # Every secret ensure_group_tsig_key mints is base64. A hand-edited row
        # that isn't still has to derive the same key on both ends, and does.
        material = group_key.secret.encode()
    digest = hmac.new(
        material, b"spatium-view-transfer\x00" + view_name.encode(), hashlib.sha256
    ).digest()
    return TsigKey(
        name=view_transfer_key_name(view_name),
        algorithm="hmac-sha256",
        secret=base64.b64encode(digest).decode(),
    )


def is_view_transfer_key(key: TsigKey | None) -> bool:
    return key is not None and key.name.startswith(VIEW_TRANSFER_KEY_PREFIX)


async def group_view_descriptors(db: AsyncSession, group_id: Any) -> list[dict[str, Any]]:
    """Every view the group's agents render, in render order; empty when the
    group renders none."""
    views = list(
        (await db.execute(select(DNSView).where(DNSView.group_id == group_id))).scalars().all()
    )
    geo = await build_geo_steering(db, group_id)
    if not views and not geo.active:
        return []
    return build_view_descriptors(sorted(views, key=lambda v: (v.order, v.name)), geo)


async def zone_holding_views(db: AsyncSession, zone: DNSZone) -> list[dict[str, Any]]:
    """The view descriptors (in render order) that carry a copy of ``zone``,
    or an empty list when the zone's group renders no views.

    The same rule the bundle expands zones by
    (:func:`~app.services.dns.pool_geo.views_rendering_zone`), so a view this
    names is one the agents serve the zone in.
    """
    descs = await group_view_descriptors(db, zone.group_id)
    if not descs:
        return []
    scoped = set(
        (
            await db.execute(
                select(DNSRecord.view_id)
                .where(
                    DNSRecord.zone_id == zone.id,
                    DNSRecord.view_id.is_not(None),
                    places_zone_clause(),
                )
                .distinct()
            )
        )
        .scalars()
        .all()
    )
    return views_rendering_zone(descs, zone.view_id, scoped)


async def transfer_view_name(db: AsyncSession, zone: DNSZone) -> str | None:
    """The view whose copy of ``zone`` the control plane reads, or None when
    the zone's group renders no views.

    Only views that hold a copy are candidates (:func:`zone_holding_views`).
    Among them: the zone's own pinned view; else the first operator view in
    precedence order (it serves every shared record, plus its own scoped
    ones); else the geo catch-all, which serves the default pool members;
    else the first view left, which can only be a geo view.
    """
    holding = await zone_holding_views(db, zone)
    for pick in (
        lambda vd: vd["kind"] == "operator" and vd["id"] == zone.view_id,
        lambda vd: vd["kind"] == "operator",
        lambda vd: vd["kind"] == "default" and vd["name"] == GEO_DEFAULT_VIEW,
        lambda vd: True,
    ):
        for vd in holding:
            if pick(vd):
                return str(vd["name"])
    return None


async def resolve_view_transfer_key(db: AsyncSession, zone: DNSZone) -> tuple[TsigKey, str] | None:
    """``(key, view name)`` addressing a transfer of ``zone`` to the view that
    holds its copy, or None when that is not possible — the group renders no
    views, or has no legacy key to derive from — in which case callers sign
    with :func:`resolve_group_transfer_key`, exactly as before #920."""
    legacy = legacy_group_key(await db.get(DNSServerGroup, zone.group_id))
    if legacy is None:
        return None
    view_name = await transfer_view_name(db, zone)
    if view_name is None:
        return None
    return view_transfer_key(legacy, view_name), view_name


def answered_badkey(exc: BaseException) -> bool:
    """True when the server answered BADKEY — "I don't know that key".

    The one failure trying another key can change. The AXFR helper re-raises
    dnspython's ``PeerBadKey`` as a ``RuntimeError`` carrying it as the cause,
    so walk the chain rather than test the outer type.
    """
    return _caused_by(exc, "PeerBadKey")


def _answered_transfer_error(exc: BaseException) -> bool:
    """True when the server answered the transfer with an error rcode
    (REFUSED, NOTAUTH), which dnspython raises as ``TransferError``."""
    return _caused_by(exc, "TransferError")


def _caused_by(exc: BaseException, type_name: str) -> bool:
    seen: BaseException | None = exc
    for _ in range(8):
        if seen is None:
            return False
        if type(seen).__name__ == type_name:
            return True
        seen = seen.__cause__
    return False


async def server_knows_any_key(
    driver: Any,
    server: Any,
    zone_name: str,
    keys: Sequence[TsigKey],
    **pull_kwargs: Any,
) -> bool:
    """Whether the server answers a transfer signed with any of ``keys`` with
    something other than BADKEY: the transfer itself, or a refusal of it.

    A failure that is neither (unreachable, a timeout) says nothing about the
    key, and is raised.
    """
    for key in keys:
        try:
            await driver.pull_zone_records(server, zone_name, tsig=key, **pull_kwargs)
        except Exception as exc:  # noqa: BLE001 — classified below, else re-raised
            if answered_badkey(exc):
                continue
            if not _answered_transfer_error(exc):
                raise
        return True
    return False


async def resolve_transfer_vip(db: AsyncSession) -> str:
    """The appliance's DNS resolver VIP, or ``""`` when none is configured.

    #1470 — with ``dns_vip`` set the appliance's DNS pods drop hostNetwork and
    sit behind a MetalLB LoadBalancer, so the node address a ``DNSServer`` row
    carries answers nothing on :53. The VIP itself is only the SIGNAL that
    this is happening; it is never dialled (see ``transfer_fallback_hosts``).
    Resolved once per drift / sync call, because the drift fan-out touches no
    DB.
    """
    from app.models.settings import PlatformSettings  # noqa: PLC0415

    ps = await db.get(PlatformSettings, 1)
    return ((ps.dns_vip if ps else "") or "").strip()


def transfer_fallback_hosts(server: DNSServer, vip: str) -> list[str]:
    """Extra addresses to AXFR ``server`` from when its own refuses (#1470).

    The member's OWN address, never the VIP. Behind the VIP the pod keeps an
    address of its own on the cluster network, and its agent heartbeats the
    in-cluster API Service from it, so ``last_seen_ip`` is exactly where this
    member's daemon listens. The VIP is the wrong target for a per-server
    read: kube-proxy balances in-cluster traffic to it across every pod
    labelled ``spatium.io/dns-vip`` — every member of every DNS group in the
    cluster — so a drift row read through it describes an arbitrary member,
    and a member whose daemon is down would read as in sync because another
    one answered.

    Only offered when ``dns_vip`` is set (outside VIP mode the node address
    is where the daemon listens, so a refusal there is a real answer) and
    only to an agent-managed server: Windows, cloud and an operator's own
    BIND9 are reached at their own address and must not be redirected.
    A ``host`` that does not resolve is a separate case with its own,
    VIP-independent fallback: :func:`transfer_unresolved_fallback_hosts`.
    """
    if not vip or not transfer_needs_tsig(server):
        return []
    own = (getattr(server, "last_seen_ip", None) or "").strip()
    if not own or own in {server.host, vip}:
        return []
    return [own]


def transfer_unresolved_fallback_hosts(server: DNSServer) -> list[str]:
    """Where to AXFR ``server`` from when its ``host`` does not RESOLVE (#3757).

    A chart-deployed agent registered its bare pod name, which only resolves
    inside that pod. Its heartbeat source address (``last_seen_ip``) is where
    its daemon listens, and unlike :func:`transfer_fallback_hosts` this needs
    no VIP: it is only dialled after ``host`` failed to resolve, so a server
    whose name works is never redirected. Same eligibility: agent-managed
    only, so Windows, cloud and an operator's own BIND9 are never redirected.
    """
    if not transfer_needs_tsig(server):
        return []
    own = (getattr(server, "last_seen_ip", None) or "").strip()
    if not own or own == server.host:
        return []
    return [own]


def transfer_fallback_kwargs(server: DNSServer, vip: str) -> dict[str, list[str]]:
    """``pull_zone_records`` kwargs for both fallbacks; empty when neither applies."""
    out: dict[str, list[str]] = {}
    if hosts := transfer_fallback_hosts(server, vip):
        out["fallback_hosts"] = hosts
    if unresolved := transfer_unresolved_fallback_hosts(server):
        out["unresolved_fallback_hosts"] = unresolved
    return out


async def pull_zone_records_signed(
    driver: Any,
    server: Any,
    zone_name: str,
    keys: Sequence[TsigKey | None],
    *,
    view_name: str | None = None,
    **pull_kwargs: Any,
) -> tuple[list[RecordData], TsigKey | None]:
    """``driver.pull_zone_records`` with each of ``keys`` in turn.

    ``pull_kwargs`` go to every ``pull_zone_records`` call unchanged (the
    drift report's ``include_apex_ns``, #1857).

    Under views the next key's answer is another view's copy, so a caller
    that compares it goes through
    :func:`~app.services.dns.view_expectation.read_first_view`, which refuses
    it when the server does know the view keys (#6024).

    Moves to the next key only when the server answered BADKEY. That is how an
    agent that predates the per-view keys (#920) answers one — it never
    rendered the key — so falling back to the group key keeps such a server
    exactly as readable as it was: by whichever view its address selects.
    Every other failure (unreachable, REFUSED, a timeout) is final: another
    key cannot change it and would only double the wait.

    Returns the records and the key that read them. When every key fails, the
    FIRST failure is raised — the one a current agent should have accepted.
    If that was a view key answered BADKEY, the message says what BADKEY means
    under views, because the generic TSIG hint ("check the key name, secret
    and algorithm") sends the operator after a key that is fine.
    """
    first: Exception | None = None
    for i, key in enumerate(keys):
        try:
            return await driver.pull_zone_records(server, zone_name, tsig=key, **pull_kwargs), key
        except Exception as exc:  # noqa: BLE001 — classified below, re-raised
            first = first or exc
            if i == len(keys) - 1 or not answered_badkey(exc):
                break
    assert first is not None  # keys is never empty at a call site
    if view_name is not None and is_view_transfer_key(keys[0]) and answered_badkey(first):
        raise RuntimeError(
            f"{first} This zone is served from the DNS view {view_name!r}, and the "
            "server answers this way when a transfer matches none of its views: "
            "check that the server's agent has applied its current configuration, "
            "which admits SpatiumDDI's own transfers into each view."
        ) from first
    raise first


__all__ = [
    "VIEW_TRANSFER_KEY_PREFIX",
    "answered_badkey",
    "group_key_names",
    "group_view_descriptors",
    "group_tsig_secret",
    "is_view_transfer_key",
    "legacy_group_key",
    "pull_zone_records_signed",
    "resolve_transfer_vip",
    "transfer_fallback_hosts",
    "transfer_fallback_kwargs",
    "transfer_unresolved_fallback_hosts",
    "resolve_group_transfer_key",
    "resolve_view_transfer_key",
    "rotate_group_tsig_key",
    "server_knows_any_key",
    "set_group_tsig_secret",
    "transfer_needs_tsig",
    "transfer_view_name",
    "view_transfer_key",
    "view_transfer_key_name",
]


#: Characters legal in a derived TSIG key name. Everything else is folded to
#: a hyphen — see ``_safe_key_label``.
_UNSAFE_KEY_CHARS_RE = re.compile(r"[^a-z0-9_-]+")


def _safe_key_label(group: DNSServerGroup) -> str:
    """Fold a group name into a key name that is safe in ``named.conf``.

    The result is interpolated VERBATIM into ``key "<name>" { … };`` by both
    agent renderers, so a group named ``edge"; };`` would close the statement
    early and inject the rest. That is not a cosmetic break: BIND rejects the
    file whole, ``named-checkconf`` fails, and the agent declines the entire
    bundle — so one badly-named group stops its whole group converging, with
    the same blast radius as the #876 / #899 findings.

    Sanitising rather than rejecting is deliberate. The key name is DERIVED,
    not typed: an operator naming a group ``Edge (DMZ)`` has done nothing
    wrong and should not be refused because of how we build an identifier
    from it. Group names are not unique per rendered config either — a
    bundle carries one legacy key, its own group's — so folding two names
    together cannot collide in practice.
    """
    label = _UNSAFE_KEY_CHARS_RE.sub("-", (group.name or "").strip().lower()).strip("-")
    # Nothing survived (a name that is entirely punctuation or non-ASCII).
    # Fall back to the id, which is always a safe identifier and unique.
    return f"spatium-{label}" if label else f"spatium-{group.id}"


def ensure_group_tsig_key(group: DNSServerGroup) -> bool:
    """Give ``group`` a legacy group TSIG key if it has none yet.

    The agent renders this key into ``tsig/ddns.key`` and signs its
    loopback RFC 2136 updates with it; ``resolve_group_transfer_key``
    above prefers it for AXFR because it exists on every agent-managed
    group without operator action. Historically it was generated inline
    on first agent registration, which meant a group created through the
    UI — or one a server is MOVED into (#934) — could reach an agent with
    no key at all.

    Returns True when a key was generated, False when a usable one already
    existed. A stored key that no longer decrypts counts as none, and is
    replaced under its EXISTING name: an operator may cite that name in a
    view's ``match-clients`` or an ACL, and re-deriving it from a group
    renamed since would leave those an undefined symbol that makes BIND
    refuse the whole file. Mutates the row; the caller commits.
    """
    if group_tsig_secret(group):
        return False
    rotate_group_tsig_key(group)
    return True


def rotate_group_tsig_key(group: DNSServerGroup) -> None:
    """Replace the group key's secret, keeping its name (#1364).

    The name is what every zone's ``allow-update`` / ``allow-transfer`` grant
    and every agent's ``key {}`` stanza refer to, so keeping it means the
    rotation is one changed secret in the next bundle rather than a rename
    the agents and the zone grants have to follow. Mutates the row; the
    caller commits and wakes the group.
    """
    if not group.tsig_key_name:
        group.tsig_key_name = _safe_key_label(group)
    set_group_tsig_secret(group, _new_group_secret())
    group.tsig_key_algorithm = "hmac-sha256"


def _new_group_secret() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()
