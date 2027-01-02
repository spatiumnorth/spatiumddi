"""Group/role-based permission checks.

The shape of a permission stored in `Role.permissions` (JSONB) is::

    {"action": "<action>", "resource_type": "<resource_type>", "resource_id": "<uuid?>"}

- ``action``: ``read``, ``write``, ``delete``, ``admin`` (``admin`` implies
  the other three on that resource_type), or the wildcard ``"*"``.
- ``resource_type``: one of the strings enumerated in ``docs/PERMISSIONS.md``
  (e.g. ``ip_space``, ``dns_zone``), or the wildcard ``"*"``.
- ``resource_id``: optional. When absent/None the permission applies to every
  instance of ``resource_type``; when set it scopes to that single UUID.

Superadmin (`User.is_superadmin=True`) short-circuits every check and is never
denied. This is enforced both here and in the FastAPI dependency factories.

Two entry points are exported:

* ``user_has_permission`` — pure helper, safe to call from inside a handler
  after a DB lookup (fine-grained, per-row gate).
* ``require_permission`` — dependency factory for FastAPI. Pass it into
  ``Depends(...)`` / ``dependencies=[Depends(...)]`` at route or router scope.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Iterable
from typing import Annotated, Any, NoReturn
from uuid import UUID

import structlog
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, get_db
from app.core.denial_audit import note_denial_audited
from app.core.request_meta import clean_user_agent, get_trusted_client_ip
from app.models.audit import AuditLog
from app.models.auth import User
from app.services.api_token_scopes import is_read_only_post

logger = structlog.get_logger(__name__)

# Actions that are implied by the "admin" action.
_ADMIN_IMPLIES = frozenset({"read", "write", "delete", "admin"})

# Resource type gate for VRF CRUD (issue #86). The "manage_vrfs"
# label in design docs corresponds to ``admin`` on this resource_type
# in the underlying RBAC grammar — the API uses
# ``require_resource_permission("vrf")``. The Network Editor builtin
# role grants ``admin`` on this type; superadmin always bypasses.
RESOURCE_TYPE_VRF = "vrf"

# Appliance management surface (issue #134, Phase 4). Every
# /api/v1/appliance/* router gates on ``read`` or ``admin`` against
# this resource_type. The "Appliance Operator" builtin role grants
# ``admin``; the read-only "Appliance Viewer" role can be added later
# if a NOC team wants visibility without lifecycle control.
#
# Note: the gate is independent from ``settings.appliance_mode``.
# appliance_mode is a deployment-time flag (is the API running on
# the SpatiumDDI OS appliance?); the permission is an authorization
# flag (does THIS user get to drive it?). The router stays mounted
# either way; on a non-appliance deploy every endpoint will 404 or
# return empty data because the underlying OS surfaces aren't there.
RESOURCE_TYPE_APPLIANCE = "appliance"

# The TLS certificate store (issue #3067): ``/api/v1/appliance/tls/*`` and
# ``/api/v1/appliance/acme/*`` — the certificates and private keys
# SpatiumDDI itself holds, which DNS server groups pick from for DoT / DoH /
# DoQ. Separate from ``appliance`` so a DNS team can manage those
# certificates without fleet approve / upgrade / reboot, and separate from
# ``tls_cert`` (the *monitoring* of other hosts' certificates, #118), so a
# grant to watch someone else's expiry dates never confers custody of our
# private keys. The store routes also accept the ``appliance`` grant they
# took before (read for reads, admin for writes), so no existing role loses
# access. Making a certificate the appliance's Web UI certificate — anything
# that deploys to nginx / the k3s TLS Secret — still needs ``admin`` on
# ``appliance``. The builtin "DNS Editor" and "Appliance Operator" roles
# grant ``admin`` on this type.
RESOURCE_TYPE_CERTIFICATE_STORE = "certificate_store"

# Two-person approval workflow surface (issue #62). The
# /api/v1/change-requests/* router gates on ``read`` (queue + history)
# and the new ``approve`` action (decide a request) against this
# resource_type. The "Change Approver" builtin role grants both.
#
# ``approve`` is a NEW action string deliberately NOT covered by the
# ``admin`` implication (``_ADMIN_IMPLIES`` lists only read/write/delete/
# admin): a wildcard/admin grant on ``change_request`` does NOT confer
# approve. Approve must be granted explicitly — a two-person rule whose
# approve capability rides along with generic admin isn't a two-person
# rule. The approve endpoint additionally enforces, server-side, that the
# approver holds the *underlying operation's* required_permission and is
# not the requester.
RESOURCE_TYPE_CHANGE_REQUEST = "change_request"

# Self-service request portal surface (issue #696). The /api/v1/requests/*
# router gates ``write`` (submit a request) and ``read`` (see your own
# requests) against this resource_type.
#
# ``write`` rather than a bespoke ``create`` verb: the grammar's
# ``_ADMIN_IMPLIES`` covers only read/write/delete/admin, so a ``create``
# action would silently NOT be conferred by an ``admin`` grant on this type —
# an operator granting ``admin,provisioning_request`` would get 403 on submit,
# which is the opposite of what they asked for.
#
# This is the LOW-privilege half of the workflow and is meant to be granted
# broadly — the "Requester" builtin role grants exactly these two and nothing
# else. Holding it confers no ability to provision anything: a submitted
# request only ever becomes a change to the platform when a *different*
# operator who holds the underlying operation's own permission approves it,
# enforced by the shared #62 approve spine.
#
# Deciding a portal request reuses ``approve,change_request`` rather than
# introducing a second approve capability — an operator who is trusted to
# approve is trusted to approve, and one queue permission is easier to reason
# about than two. The catalog allow-list (services/requests/catalog.py) is
# what bounds which operations can reach that approver at all.
RESOURCE_TYPE_PROVISIONING_REQUEST = "provisioning_request"


def _action_matches(granted: str, requested: str) -> bool:
    """Return True if a granted `action` string covers the requested action."""
    if granted == "*" or granted == requested:
        return True
    if granted == "admin" and requested in _ADMIN_IMPLIES:
        return True
    return False


def _resource_type_matches(granted: str, requested: str) -> bool:
    return granted == "*" or granted == requested


def is_any_instance(resource_id: object) -> bool:
    """Whether a stored ``resource_id`` means every instance of the type:
    absent, ``""`` or ``"*"``."""
    return resource_id is None or resource_id in ("", "*")


def is_full_grant(action: str, resource_type: str, resource_id: str | None) -> bool:
    """Whether one permission or grant makes its holder a superadmin: it
    answers the ``*`` / ``*`` check of :func:`is_effective_superadmin`, read
    with the same matchers as the gate."""
    return (
        _action_matches(action, "*")
        and _resource_type_matches(resource_type, "*")
        and _resource_id_matches(resource_id, None)
    )


def _resource_id_matches(granted: str | None, requested: str | None) -> bool:
    """A granted id meaning any instance matches. Otherwise must be equal."""
    if is_any_instance(granted):
        return True
    if requested is None:
        # Can't match a scoped grant when the check is unscoped — this
        # prevents "granted scope X but action asks about the whole type".
        return False
    return str(granted) == str(requested)


def _token_grants_for(user: User) -> list[dict]:
    """Active API-token resource grants stashed on the user by the auth dep
    (issue #374). Empty for session/JWT requests and for tokens without a
    resource binding — those are unrestricted (only their coarse ``scopes``
    + the owner's RBAC apply)."""
    grants = getattr(user, "_api_token_resource_grants", None) or []
    return [g for g in grants if isinstance(g, dict)]


def _token_grants_allow(
    grants: list[dict], action: str, resource_type: str, req_rid: str | None
) -> bool:
    """Intersection rule for a resource-scoped token (issue #374).

    A token can only ever NARROW its owner. ``user_has_permission`` calls this
    only after the owner's RBAC already allowed the request, so this purely
    decides whether the *token* also permits it:

    * **Coarse check** (``req_rid is None`` — the router-level method gate):
      pass if any grant covers (action, resource_type) regardless of the
      grant's own resource_id. This lets a subnet-scoped token through the
      coarse gate so the request reaches the path floor and the handler, where
      ``token_scope_allows`` holds the action to the specific instance. A wildcard grant
      (``*``/``*``) always passes.
    * **Scoped check** (``req_rid`` set — a per-row gate): a grant must match
      action + resource_type + resource_id (grant resource_id None/``*`` = any
      instance of that type, else exact match).

    Write implies read for token grants: a token granted ``write`` / ``delete``
    on a resource can also ``read`` it (you can't sensibly mutate what you can't
    read), so a ``write``-only resource token isn't locked out of GET-ing its
    own bound resource.
    """
    for g in grants:
        g_action = g.get("action", "")
        action_ok = _action_matches(g_action, action) or (
            action == "read" and g_action in ("write", "delete")
        )
        if not action_ok:
            continue
        if not _resource_type_matches(g.get("resource_type", ""), resource_type):
            continue
        if req_rid is None:
            return True
        if _resource_id_matches(g.get("resource_id"), req_rid):
            return True
    return False


def token_scope_allows(
    user: User, resource_type: str, resource_id: str | UUID | None, action: str
) -> bool:
    """Per-row token-binding gate for handlers (issue #374).

    Returns ``True`` for any request whose credential carries NO resource
    grants (sessions, plain tokens) — so normal callers are completely
    unaffected. For a resource-scoped token, returns ``True`` only when ONE
    grant covers ``action``, ``resource_type`` and ``resource_id`` together:
    ``read`` on one row and ``write`` on another is not ``write`` on the first.
    ``action`` is what the caller is about to do with the row (``read`` is
    implied by ``write`` / ``delete``). Call this inside a handler once the
    target resource is known, e.g.::

        if not token_scope_allows(user, "subnet", subnet.id, "write"):
            raise HTTPException(403, "API token is not scoped to this subnet")

    ``resource_id=None`` asks for a grant covering every instance of the type,
    which is what creating a new row of it takes.
    """
    grants = _token_grants_for(user)
    if not grants:
        return True
    req_rid = str(resource_id) if resource_id is not None else None
    # One grant at a time, and the id matched here: ``_token_grants_allow``
    # answers a None id as the coarse router gate does (any row's grant will do).
    return any(
        _token_grants_allow([g], action, resource_type, None)
        and _resource_id_matches(g.get("resource_id"), req_rid)
        for g in grants
    )


def token_scoped_resource_ids(user: User, resource_type: str) -> set[str] | None:
    """Resource IDs a resource-scoped token is bound to for ``resource_type``.

    Companion to :func:`token_scope_allows` for *list* endpoints (issue #523):
    a by-id read gates with ``token_scope_allows``, but a list must instead
    narrow its result set to the bound instances or a subnet-scoped token can
    enumerate the whole tree via ``GET /subnets`` / ``/blocks`` / ``/spaces``.
    Returns:

    * ``None`` — the caller carries no resource grants (session / plain token),
      OR holds a wildcard grant covering this ``resource_type`` (any instance).
      List endpoints run unfiltered, exactly as before.
    * a (possibly empty) ``set`` of resource-id strings — a resource-scoped
      token; only these instances are visible. An empty set means the token is
      bound only to *other* resource types and sees none of this one.
    """
    grants = _token_grants_for(user)
    if not grants:
        return None
    ids: set[str] = set()
    for g in grants:
        if not _resource_type_matches(g.get("resource_type", ""), resource_type):
            continue
        rid = g.get("resource_id")
        if rid is None or rid == "" or rid == "*":
            # Wildcard grant on this type → every instance is in scope.
            return None
        ids.add(str(rid))
    return ids


def readable_resource_ids(user: User, resource_type: str) -> set[str] | None:
    """The ``resource_type`` rows ``user`` may read, for a query that has to
    narrow before it counts or cuts (#6497).

    ``None`` when the user holds a type-level read, so the query runs
    unfiltered. Otherwise the ids named by grants scoped to one row, as
    :func:`user_has_permission` would answer each, read in one pass: a role may
    name thousands of rows, and asking it row by row reads the whole list every
    time. A resource-scoped API token's binding on a type the owner reads whole
    is not expressed here: intersect with :func:`token_scoped_resource_ids`.
    """
    if not user.is_active:
        return set()
    if user_has_permission(user, "read", resource_type):
        return None
    perms: list[object] = []
    for group in user.groups:
        for role in group.roles:
            perms.extend(role.permissions or [])
    perms.extend(getattr(user, "_active_time_bound_grants", None) or [])
    named: set[str] = set()
    for perm in perms:
        triple = _perm_triple(perm)
        if (
            triple is not None
            and triple[2]
            and _action_matches(triple[0], "read")
            and _resource_type_matches(triple[1], resource_type)
        ):
            named.add(triple[2])
    grants = _token_grants_for(user)
    if not grants:
        return named
    return {rid for rid in named if _token_grants_allow(grants, "read", resource_type, rid)}


def permitted_resource_ids(user: User, action: str, resource_type: str) -> set[str] | None:
    """The ``resource_type`` rows on which ``user`` may take ``action``, for a
    query that has to narrow before it orders, cuts or counts.

    ``None`` when every row is permitted. Otherwise the ids for which
    :func:`user_has_permission` answers yes, read in one pass. Unlike
    :func:`readable_resource_ids`, a resource-scoped API token's binding is
    already applied, so there is nothing left to intersect.
    """
    if not user.is_active:
        return set()
    grants = _token_grants_for(user)
    if _user_rbac_allows(user, action, resource_type, None):
        if not grants:
            return None
        bound: set[str] = set()
        for g in grants:
            if _token_grants_allow([g], action, resource_type, None):
                if is_any_instance(g.get("resource_id")):
                    return None
                bound.add(str(g["resource_id"]))
        return bound
    perms: list[object] = []
    for group in user.groups:
        for role in group.roles:
            perms.extend(role.permissions or [])
    perms.extend(getattr(user, "_active_time_bound_grants", None) or [])
    named: set[str] = set()
    for perm in perms:
        triple = _perm_triple(perm)
        if (
            triple is not None
            and triple[2]
            and _action_matches(triple[0], action)
            and _resource_type_matches(triple[1], resource_type)
        ):
            named.add(triple[2])
    if not grants:
        return named
    return {rid for rid in named if _token_grants_allow(grants, action, resource_type, rid)}


def is_effective_superadmin(user: User) -> bool:
    """Whether the user is a superadmin for gate-style checks.

    Two paths qualify:

    * **Legacy column** — ``User.is_superadmin=True`` set directly on the
      row (seeded ``admin`` account, anyone explicitly flagged in
      ``users/router.py``'s admin form).
    * **RBAC wildcard** — the user belongs to a group whose role carries
      a ``{action: "*", resource_type: "*"}`` permission (the built-in
      ``Superadmin`` role + any custom clone of it).

    Without the RBAC path, users provisioned via LDAP / OIDC / SAML and
    mapped into a Superadmin-role group pass every ``require_permission``
    gate but get 403 on the per-endpoint local ``_require_superadmin``
    helpers — closes that split-brain (issue #190).

    This is intentionally separate from :func:`user_has_permission`:
    inactive users are admitted here when the legacy flag is set so a
    disabled superadmin can still reach the diagnostic surfaces an
    operator might need during incident triage. Per-permission checks
    still gate on ``user.is_active``.
    """
    # A resource-scoped token (issue #374) is never a superadmin, even when
    # owned by the seeded ``admin`` — skip the legacy-flag shortcut so the
    # wildcard intersection in user_has_permission decides (a non-wildcard
    # token grant won't match ``*``/``*`` and correctly fails the gate).
    if getattr(user, "is_superadmin", False) and not _token_grants_for(user):
        return True
    return user_has_permission(user, "*", "*")


def scoped_grant_refusal(field: str, rtype: str, *, inherited: bool = True) -> str:
    """The 403 detail for a holder of a grant scoped to one ``rtype`` row who
    changes ``field``, a setting the items under that row inherit or a pointer
    at another resource (#3039). The holder does hold ``write`` on ``rtype``,
    for this row, so the words say what the grant does not reach (#3338).

    ``inherited=False`` is for a row with nothing under it that inherits the
    field (a site's parent, a provider's default ASN): the sentence then names
    only the pointer, not "the items under it"."""
    reach = (
        "change a setting the items under it inherit, or point it at another resource"
        if inherited
        else "point it at another resource"
    )
    return (
        f"Permission denied: changing '{field}' needs 'write' on every '{rtype}', "
        f"not only this one. A grant scoped to one '{rtype}' cannot {reach}."
    )


def user_has_permission(
    user: User,
    action: str,
    resource_type: str,
    resource_id: str | UUID | None = None,
) -> bool:
    """Synchronous permission check.

    Call this from inside a handler once you've loaded the specific resource
    and have its UUID, to enforce per-row scoping. For coarse-grained gates
    use :func:`require_permission`.
    """
    if not user.is_active:
        return False

    req_rid = str(resource_id) if resource_id is not None else None

    # Resolve the owner's RBAC verdict first (issue #374 intersection: a token
    # can only narrow, so the owner must allow before the token is consulted).
    rbac_allowed = _user_rbac_allows(user, action, resource_type, req_rid)
    if not rbac_allowed:
        return False

    # Token narrowing (#374): when the active credential is a resource-scoped
    # token, the request must ALSO be covered by its grants — intersection.
    token_grants = _token_grants_for(user)
    if token_grants and not _token_grants_allow(token_grants, action, resource_type, req_rid):
        return False
    return True


# The IPAM types a subnet-bound API token (#374) is let through on at the
# type level: a subnet holds addresses and sits in blocks and spaces, and the
# handlers (plus ``app.api.token_path_scope``) narrow such a token to its own
# subnets and their parents. Before #3058 the IPAM gate admitted the token on
# its ``subnet`` grant for every IPAM route, then narrowed; this keeps that.
SUBNET_TOKEN_COARSE_TYPES: frozenset[str] = frozenset(
    {"ip_space", "ip_block", "subnet", "ip_address"}
)

# The DNS counterpart (#3073): a token bound to zones is let through on the
# group a zone sits in and the records it holds, and narrowed to its zones by
# the handlers and ``app.api.token_path_scope``, as the DNS gate did before.
ZONE_TOKEN_COARSE_TYPES: frozenset[str] = frozenset({"dns_group", "dns_zone", "dns_record"})


def type_level_allows(user: User, action: str, resource_type: str) -> bool:
    """Type-level (unscoped) ``action`` on ``resource_type``, for a gate whose
    handler narrows a resource-scoped API token to its instances.

    The owner must hold the grant exactly as :func:`user_has_permission`
    requires. A resource-scoped token must cover it too, except that a token
    bound to subnets also covers the other :data:`SUBNET_TOKEN_COARSE_TYPES`,
    and a token bound to DNS zones the other :data:`ZONE_TOKEN_COARSE_TYPES`.
    For every other type this is ``user_has_permission(user, action,
    resource_type)``.
    """
    if not user.is_active:
        return False
    if not _user_rbac_allows(user, action, resource_type, None):
        return False
    grants = _token_grants_for(user)
    if not grants or _token_grants_allow(grants, action, resource_type, None):
        return True
    if resource_type in ZONE_TOKEN_COARSE_TYPES and _token_grants_allow(
        grants, action, "dns_zone", None
    ):
        return True
    return resource_type in SUBNET_TOKEN_COARSE_TYPES and _token_grants_allow(
        grants, action, "subnet", None
    )


def _user_rbac_allows(
    user: User,
    action: str,
    resource_type: str,
    req_rid: str | None,
    *,
    include_time_bound: bool = True,
) -> bool:
    """The owning user's static-role + time-bound-grant verdict (no token
    narrowing — that's layered on in :func:`user_has_permission`).

    ``include_time_bound=False`` answers from static roles (and the legacy
    flag) alone, for :func:`caller_can_grant`."""
    if user.is_superadmin:
        return True

    for group in user.groups:
        for role in group.roles:
            for perm in role.permissions or []:
                if not isinstance(perm, dict):
                    continue
                if not _action_matches(perm.get("action", ""), action):
                    continue
                if not _resource_type_matches(perm.get("resource_type", ""), resource_type):
                    continue
                if not _resource_id_matches(perm.get("resource_id"), req_rid):
                    continue
                return True

    # Additive union over any live time-bound grants (issue #65). The auth
    # dependency stashes the caller's active grants on this attribute after
    # loading them from ``time_bound_grant`` (filtered to revoked_at IS NULL
    # AND expires_at > now()). A temporary grant can only widen access — it
    # never removes a static role grant. The same _action_/_resource_type_/
    # _resource_id_ predicates apply so a grant evaluates identically to a
    # role permission with the same triple.
    if not include_time_bound:
        return False
    for grant in getattr(user, "_active_time_bound_grants", None) or []:
        if not _action_matches(getattr(grant, "action", ""), action):
            continue
        if not _resource_type_matches(getattr(grant, "resource_type", ""), resource_type):
            continue
        if not _resource_id_matches(getattr(grant, "resource_id", None), req_rid):
            continue
        return True
    return False


#: Resource types a wildcard grant does NOT reach. Using one needs a superadmin
#: or a grant that names the type itself, so the builtin Viewer (``read *``) and
#: any other wildcard-type role is refused. The E911 resolution trail holds
#: per-call location history about named people (#3598), and a packet capture
#: holds whatever crossed the interface, which a blanket read must not open.
EXPLICIT_GRANT_ONLY_TYPES: frozenset[str] = frozenset(
    {"e911_resolution_log", "manage_packet_capture"}
)

#: The :data:`EXPLICIT_GRANT_ONLY_TYPES` an RBAC superadmin (a ``*`` / ``*``
#: role, such as the builtin ``Superadmin``) reaches as the ``is_superadmin``
#: column does. The E911 trail is not one: it asks for the column or the name.
_SUPERADMIN_ROLE_TYPES: frozenset[str] = frozenset({"manage_packet_capture"})


def explicit_grant_allows(user: User, action: str, resource_type: str) -> bool:
    """``user_has_permission`` without wildcard ``resource_type`` matching.

    A superadmin passes (for :data:`_SUPERADMIN_ROLE_TYPES`, one by a ``*`` /
    ``*`` role too). Anyone else needs a role permission or live time-bound
    grant whose ``resource_type`` is exactly ``resource_type`` (a ``"*"``
    resource type never counts) and whose action covers ``action``. An API
    token's narrowing is still applied on top, via :func:`user_has_permission`.
    """
    if not user.is_active:
        return False
    superadmin = user.is_superadmin or (
        resource_type in _SUPERADMIN_ROLE_TYPES and is_effective_superadmin(user)
    )
    if not superadmin:
        named = False
        for group in user.groups:
            for role in group.roles:
                for perm in role.permissions or []:
                    if (
                        isinstance(perm, dict)
                        and perm.get("resource_type") == resource_type
                        and _action_matches(perm.get("action", ""), action)
                        and _resource_id_matches(perm.get("resource_id"), None)
                    ):
                        named = True
        for grant in getattr(user, "_active_time_bound_grants", None) or []:
            if (
                getattr(grant, "resource_type", "") == resource_type
                and _action_matches(getattr(grant, "action", ""), action)
                and _resource_id_matches(getattr(grant, "resource_id", None), None)
            ):
                named = True
        if not named:
            return False
    return user_has_permission(user, action, resource_type)


def require_explicit_permission(action: str, resource_type: str) -> Callable[..., Awaitable[User]]:
    """:func:`require_permission` for an :data:`EXPLICIT_GRANT_ONLY_TYPES` type:
    the grant must name ``resource_type`` (see :func:`explicit_grant_allows`)."""

    async def _dep(
        request: Request,
        current_user: CurrentUser,
        db: Annotated[AsyncSession, Depends(get_db)],
    ) -> User:
        if explicit_grant_allows(current_user, action, resource_type):
            return current_user
        await _record_denial(db, current_user, request, action, resource_type, None)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Permission denied: need '{action}' on '{resource_type}'",
        )

    _dep.spatium_requires = ("exact", [(action, resource_type)])  # type: ignore[attr-defined]
    return _dep


def require_explicit_resource_permission(resource_type: str) -> Callable[..., Awaitable[User]]:
    """Like :func:`require_resource_permission` (method-derived action) but the
    grant must name ``resource_type`` (see :func:`explicit_grant_allows`)."""

    async def _dep(
        request: Request,
        current_user: CurrentUser,
        db: Annotated[AsyncSession, Depends(get_db)],
    ) -> User:
        action = action_for_request(request)
        if explicit_grant_allows(current_user, action, resource_type):
            return current_user
        await _record_denial(db, current_user, request, action, resource_type, None)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Permission denied: need '{action}' on '{resource_type}'",
        )

    _dep.spatium_requires = ("method", [resource_type])  # type: ignore[attr-defined]
    return _dep


def effective_grants(user: User) -> list[dict]:
    """Assemble the deduped, effective permission triples ``user`` resolves to.

    Mirrors the resolution path of :func:`user_has_permission` exactly so the
    list answers "which (action, resource_type, resource_id) does this caller
    actually get?" for self-introspection (``GET /auth/me/permissions``):

    * static role permissions (``group → role → permissions``)
    * ∪ live time-bound grants (issue #65, stashed on
      ``_active_time_bound_grants`` by the auth dep)
    * **then narrowed** by the active credential's API-token resource grants
      (issue #374) — a resource-scoped token only ever shrinks the owner's set,
      so the returned list is the intersection that ``user_has_permission``
      enforces.

    Resource ids are normalised through :func:`_perm_triple` so ``""`` / ``"*"``
    collapse to ``None`` (any-instance). A legacy-column superadmin
    (``user.is_superadmin``) always gets a synthetic ``{*, *}`` entry added
    before role processing so the list is non-empty and backs the client-side
    ``is_superadmin`` short-circuit; if a role already carries the RBAC wildcard
    the set-dedup makes the synthetic add a harmless no-op. Returns ``[]`` for an
    inactive user (mirrors ``user_has_permission`` failing closed).

    Pure / synchronous — reads only attributes already stashed on ``user`` by
    the auth dependency; performs no DB or network IO.
    """
    if not user.is_active:
        return []

    triples: set[tuple[str, str, str | None]] = set()

    # Legacy-column superadmin: surface the wildcard explicitly so the
    # introspection payload is non-empty. Added unconditionally before role
    # processing — if a role already carries ``{*, *}`` the set-dedup makes
    # this a harmless no-op.
    if user.is_superadmin:
        triples.add(("*", "*", None))

    # Static role permissions.
    for group in user.groups:
        for role in group.roles:
            for perm in role.permissions or []:
                triple = _perm_triple(perm)
                if triple is not None:
                    triples.add(triple)

    # Additive union over any live time-bound grants (issue #65).
    for grant in getattr(user, "_active_time_bound_grants", None) or []:
        triple = _perm_triple(grant)
        if triple is not None:
            triples.add(triple)

    # Token narrowing (issue #374): when the active credential is a
    # resource-scoped token, intersect the RBAC set with the token's grants so
    # ``permissionMatch`` over the returned list equals ``user_has_permission``
    # for EVERY (action, resource_type, resource_id).
    #
    # The scoped path (``rid is not None``) reuses ``_token_grants_allow``'s
    # exact check verbatim. The any-instance path (``rid is None``) must NOT be
    # kept verbatim — ``_token_grants_allow`` returns True for a None req_rid as
    # a COARSE router gate (so the request reaches the handler), but enforcement
    # via per-row ``token_scope_allows`` is narrower. Keeping the broad
    # ``(a, ty, None)`` triple here over-reports: it would claim any-instance
    # access the token doesn't actually grant. So for a None-rid RBAC triple we
    # substitute the token's own narrower scoped ids: if a covering grant is
    # itself any-instance (None/``""``/``*``) we keep ``(a, ty, None)``; for each
    # scoped covering grant we emit ``(a, ty, <grant.resource_id>)`` instead. A
    # grant "covers" the action under the same rule ``_token_grants_allow`` uses
    # (``_action_matches`` OR the read-implies-write/delete relaxation).
    token_grants = _token_grants_for(user)
    if token_grants:
        narrowed: set[tuple[str, str, str | None]] = set()
        for action, resource_type, rid in triples:
            if rid is not None:
                # Scoped RBAC triple — keep iff the token also permits that
                # exact instance (unchanged exact-scope intersection).
                if _token_grants_allow(token_grants, action, resource_type, rid):
                    narrowed.add((action, resource_type, rid))
                continue
            # Any-instance RBAC triple — narrow by each covering token grant.
            for g in token_grants:
                g_action = g.get("action", "")
                action_ok = _action_matches(g_action, action) or (
                    action == "read" and g_action in ("write", "delete")
                )
                if not action_ok:
                    continue
                if not _resource_type_matches(g.get("resource_type", ""), resource_type):
                    continue
                g_rid = g.get("resource_id")
                if g_rid is None or g_rid == "" or g_rid == "*":
                    # Token grant is itself any-instance — the broad triple holds.
                    narrowed.add((action, resource_type, None))
                else:
                    # Substitute the token's narrower scoped id.
                    narrowed.add((action, resource_type, str(g_rid)))
        triples = narrowed

    ordered = sorted(triples, key=lambda t: (t[1], t[0], t[2] or ""))
    return [
        {"action": action, "resource_type": resource_type, "resource_id": rid}
        for action, resource_type, rid in ordered
    ]


# ── Privilege ceiling for delegated role / group editing ──────────────────────
#
# SECURITY (#400, finding C4): a non-superadmin holding a delegated
# ``admin:role`` (+``admin:group``) capability could previously mint a role
# carrying ``{action:"*", resource_type:"*"}`` (or any permission the caller
# does not themselves hold) and self-assign it, escalating to effective
# superadmin. The default install does not delegate ``admin:role`` to
# non-superadmins, so it is not exploitable out of the box — but the delegated
# capability was silently unbounded.
#
# ``caller_can_grant`` enforces a privilege ceiling: a non-superadmin may only
# author / attach permission triples they already hold themselves, and may
# never mint a wildcard (``*`` action OR ``*`` resource_type) permission.
# Effective superadmins bypass the ceiling entirely so the platform owner can
# still build arbitrary roles. Callers (roles + groups routers) pre-screen the
# requested permission set with this helper and 403 on any entry that exceeds
# the caller's own grants.


def _perm_triple(perm: object) -> tuple[str, str, str | None] | None:
    """Normalise a permission entry (dict or grant-like object) into a
    ``(action, resource_type, resource_id)`` triple, or ``None`` if the shape
    is unrecognised. Empty-string / ``"*"`` resource_id collapses to ``None``
    (any-instance)."""
    if isinstance(perm, dict):
        action = perm.get("action", "")
        resource_type = perm.get("resource_type", "")
        resource_id = perm.get("resource_id")
    else:
        action = getattr(perm, "action", "")
        resource_type = getattr(perm, "resource_type", "")
        resource_id = getattr(perm, "resource_id", None)
    if not isinstance(action, str) or not isinstance(resource_type, str):
        return None
    rid = resource_id if isinstance(resource_id, str) and not is_any_instance(resource_id) else None
    return (action, resource_type, rid)


def caller_can_grant(user: User, perms: object) -> bool:
    """Whether ``user`` is allowed to author / attach the permission set ``perms``.

    ``perms`` is an iterable of permission entries — either ``dict``s in the
    ``Role.permissions`` JSONB shape or objects exposing ``action`` /
    ``resource_type`` / ``resource_id`` attributes (Pydantic
    ``PermissionEntry``, ``TimeBoundGrant`` rows).

    Rules (privilege ceiling, #400 / C4):

    * Effective superadmins may grant anything — return ``True`` immediately.
    * Any wildcard permission (``action == "*"`` OR ``resource_type == "*"``)
      may only be granted by an effective superadmin → ``False`` for everyone
      else.
    * Every other entry must be one the caller *already holds* (verified via
      :func:`user_has_permission` with the same triple). A caller cannot grant
      a permission they don't possess, so the resulting role can never widen
      the caller's own effective access.
    * ...and holds through a static role, not only through a live time-bound
      grant. Granting is durable (a role, a membership, a fresh grant with its
      own expiry), so a permission held until a deadline must not be turnable
      into one held after it.

    A malformed / unrecognised entry is treated as un-grantable (``False``) so
    a bad shape can't sneak past the ceiling.
    """
    if is_effective_superadmin(user):
        return True
    for perm in perms:
        triple = _perm_triple(perm)
        if triple is None:
            return False
        action, resource_type, rid = triple
        # No wildcard minting for non-superadmins — a `*` on either axis would
        # grant access beyond what the caller can express via concrete holds.
        if action == "*" or resource_type == "*":
            return False
        # The caller must already hold this exact (action, resource_type[, id]),
        # and hold it through a static role: a time-bound grant is not a
        # ceiling to grant from, or it would outlive its own expiry.
        if not user_has_permission(user, action, resource_type, rid):
            return False
        if not _user_rbac_allows(user, action, resource_type, rid, include_time_bound=False):
            return False
    return True


async def _discard_failed_write(db: AsyncSession) -> None:
    """Roll back a denial row that could not be written, so the session can
    still be used: the 403 handler then writes its own row (``denial_audit``)."""
    try:
        await db.rollback()
    except Exception as exc:  # noqa: BLE001 — the refusal goes out either way
        logger.warning("permission_audit_rollback_failed", error=str(exc))


async def _record_denial(
    db: AsyncSession,
    user: User,
    request: Request,
    action: str,
    resource_type: str,
    resource_id: str | None,
    audit_resource_type: str | None = None,
) -> None:
    """Write a `denied` audit row. Best-effort — never raises.

    ``audit_resource_type`` (#4718) is the type the refused route's own change
    rows are written under, when it differs from the permission's
    ``resource_type`` (``dns_group`` gates what is audited as
    ``dns_server_group``): the row then lists with them under the Resource
    filter. ``error_detail`` keeps the permission's own name.
    """
    row_type = audit_resource_type or resource_type
    try:
        db.add(
            AuditLog(
                user_id=user.id,
                user_display_name=user.display_name,
                auth_source=getattr(user, "auth_source", "local") or "local",
                source_ip=get_trusted_client_ip(request),
                user_agent=clean_user_agent(request.headers.get("user-agent")),
                action=action,
                resource_type=row_type,
                resource_id=resource_id or "",
                resource_display=f"{row_type}:{resource_id or '*'}",
                result="denied",
                error_detail=f"permission denied ({action} on {resource_type})",
            )
        )
        await db.commit()
        note_denial_audited()
    except Exception as exc:  # noqa: BLE001 — don't let audit failures block the 403
        logger.warning("permission_audit_write_failed", error=str(exc))
        await _discard_failed_write(db)


async def refuse_and_audit(
    db: AsyncSession,
    user: User,
    request: Request | None,
    *,
    action: str,
    resource_type: str,
    resource_id: str,
    resource_display: str,
    reason: str,
    status_code: int = status.HTTP_403_FORBIDDEN,
    detail: str,
) -> NoReturn:
    """Write a ``denied`` audit row for a refused mutation, then raise.

    For refusals decided inside a handler (a privilege ceiling, an invariant)
    rather than by a :func:`require_permission` gate, so they leave the same
    trail. Call it before anything is written: the row is committed, and so
    would be any pending change. Best-effort on the audit write, as
    :func:`_record_denial` is — the refusal never depends on it.
    """
    # Without a request at hand the two are left unset, so the flush fills
    # them from the request being served (#6076).
    origin: dict[str, Any] = {}
    if request is not None:
        origin = {
            "source_ip": get_trusted_client_ip(request),
            "user_agent": clean_user_agent(request.headers.get("user-agent")),
        }
    try:
        db.add(
            AuditLog(
                user_id=user.id,
                user_display_name=user.display_name,
                auth_source=getattr(user, "auth_source", "local") or "local",
                **origin,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                resource_display=resource_display,
                result="denied",
                error_detail=reason,
            )
        )
        await db.commit()
        note_denial_audited()
    except Exception as exc:  # noqa: BLE001 — don't let audit failures block the refusal
        logger.warning("permission_audit_write_failed", error=str(exc))
        await _discard_failed_write(db)
    raise HTTPException(status_code=status_code, detail=detail)


def require_permission(
    action: str,
    resource_type: str,
) -> Callable[..., Awaitable[User]]:
    """Return a FastAPI dependency that enforces a coarse-grained permission.

    Usage::

        @router.post("/spaces", dependencies=[Depends(require_permission("write", "ip_space"))])

    On denial it writes a `denied` audit row and raises 403. Superadmin always
    passes.
    """

    async def _dep(
        request: Request,
        current_user: CurrentUser,
        db: Annotated[AsyncSession, Depends(get_db)],
    ) -> User:
        if user_has_permission(current_user, action, resource_type):
            return current_user
        await _record_denial(db, current_user, request, action, resource_type, None)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Permission denied: need '{action}' on '{resource_type}'",
        )

    _dep.spatium_requires = ("exact", [(action, resource_type)])  # type: ignore[attr-defined]
    return _dep


def require_any_permission(*pairs: tuple[str, str]) -> Callable[..., Awaitable[User]]:
    """Dependency that passes if the caller has ANY of (action, resource_type) pairs.

    Useful for endpoints that expose data drawn from multiple resource types
    (e.g. cross-module search).
    """

    async def _dep(
        request: Request,
        current_user: CurrentUser,
        db: Annotated[AsyncSession, Depends(get_db)],
    ) -> User:
        for action, resource_type in pairs:
            if user_has_permission(current_user, action, resource_type):
                return current_user
        # Denied — log against the first pair for traceability.
        action, resource_type = pairs[0] if pairs else ("read", "*")
        await _record_denial(db, current_user, request, action, resource_type, None)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permission denied",
        )

    _dep.spatium_requires = ("exact", list(pairs))  # type: ignore[attr-defined]
    return _dep


def require_certificate_store(action: str) -> Callable[..., Awaitable[User]]:
    """Gate for a certificate-store route (#3067).

    Passes on ``action`` over ``certificate_store``, or on the ``appliance``
    grant the store took before it had its own type — ``read`` for a read,
    ``admin`` for anything else — so a custom role built on ``appliance``
    keeps exactly what it could do.
    """
    appliance_action = "read" if action == "read" else "admin"
    return require_any_permission(
        (action, RESOURCE_TYPE_CERTIFICATE_STORE),
        (appliance_action, RESOURCE_TYPE_APPLIANCE),
    )


def require_type_level(action: str, *resource_types: str) -> Callable[..., Awaitable[User]]:
    """Route dependency requiring ``action`` on EVERY one of ``resource_types``,
    checked as the method-derived router gates check it
    (:func:`type_level_allows`: a resource-scoped API token passes on the
    types its binding covers, and the handler narrows it).

    For a ``@read_only_post`` preview that must still be write-gated (#3302):
    the marker makes the router gate ask for ``read``, and an inline check in
    the handler runs only after the body has been read. Declared as a
    dependency, :class:`app.api.pre_body_auth.PreBodyAuthRoute` runs it from
    the headers before the body (#2780)."""

    async def _dep(
        request: Request,
        current_user: CurrentUser,
        db: Annotated[AsyncSession, Depends(get_db)],
    ) -> User:
        for rt in resource_types:
            if not type_level_allows(current_user, action, rt):
                await _record_denial(db, current_user, request, action, rt, None)
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Permission denied: need '{action}' on '{rt}'",
                )
        return current_user

    _dep.spatium_requires = ("exact", [(action, rt) for rt in resource_types])  # type: ignore[attr-defined]
    return _dep


def require_permission_or_scoped(
    action: str,
    resource_type: str,
) -> Callable[..., Awaitable[User]]:
    """Like :func:`require_permission`, but also admits a caller whose only
    grant on ``resource_type`` is scoped to particular instances.

    For routes whose handler narrows its own result to the instances the
    caller may read (the agent-log reads, #2120). The unscoped check in
    :func:`require_permission` refuses a grant scoped to one instance —
    ``_resource_id_matches`` cannot match a scoped grant against an unscoped
    question — so without this such a caller could never reach the handler
    that would have served them their own instances. The handler is the
    authoritative per-row gate; a route using this MUST narrow every row it
    returns.

    A resource-scoped API token (#374) must also carry a grant on the type.
    """

    async def _dep(
        request: Request,
        current_user: CurrentUser,
        db: Annotated[AsyncSession, Depends(get_db)],
    ) -> User:
        if user_has_permission(current_user, action, resource_type):
            return current_user
        if has_any_grant_for(current_user, action, resource_type):
            token_grants = _token_grants_for(current_user)
            if not token_grants or _token_grants_allow(token_grants, action, resource_type, None):
                return current_user
        await _record_denial(db, current_user, request, action, resource_type, None)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Permission denied: need '{action}' on '{resource_type}'",
        )

    _dep.spatium_requires = ("exact", [(action, resource_type)])  # type: ignore[attr-defined]
    return _dep


# ── Router-level method → action mapper ────────────────────────────────────────
#
# Many routers have dozens of endpoints where the HTTP method already tells us
# the action (GET=read, POST/PUT/PATCH=write, DELETE=delete). Hand-annotating
# every endpoint with `dependencies=[Depends(require_permission(...))]` is
# noisy; instead we attach a single dependency at the router level that picks
# the action off the request method.


_METHOD_TO_ACTION = {
    "GET": "read",
    "HEAD": "read",
    "OPTIONS": "read",
    "POST": "write",
    "PUT": "write",
    "PATCH": "write",
    "DELETE": "delete",
}

# POST routes that remove many rows at once. Each removes rows exactly as the
# single-row ``DELETE`` does, so the router-level gates require ``delete`` for
# them, not the ``write`` a POST otherwise implies. Matched as a suffix of the
# request path (the route's last segments are literals, so no path parameter
# can make a request match one of these without being that route).
# ``tests/test_bulk_delete_requires_delete_action.py`` fails on a POST route
# named like a multi-row delete that this list does not cover.
MULTI_ROW_DELETE_SUFFIXES: tuple[str, ...] = (
    "/bulk-delete",
    # ``POST /ipam/subnets/{id}/orphans/purge`` permanently deletes the given
    # orphaned addresses, as ``DELETE /ipam/addresses/{id}?permanent=true``.
    "/orphans/purge",
    # ``POST /ipam/host-footprint/decommission`` removes a host's addresses,
    # records and reservations in one call (#4493).
    "/host-footprint/decommission",
)


def method_action_for_request(request: Request) -> str:
    """The action the HTTP method alone implies, ignoring any ``@read_only_post``
    marker.

    The HTTP method decides, except that a multi-row delete (a POST whose path
    ends in one of :data:`MULTI_ROW_DELETE_SUFFIXES`) needs the same ``delete``
    action as deleting one row.
    """
    method = request.method.upper()
    if method == "POST" and request.url.path.rstrip("/").endswith(MULTI_ROW_DELETE_SUFFIXES):
        return "delete"
    return _METHOD_TO_ACTION.get(method, "write")


def action_for_request(request: Request) -> str:
    """Return the action a router-level gate requires for ``request``.

    :func:`method_action_for_request`, except that a POST whose matched handler
    carries ``@read_only_post`` (a filter / preview body that changes nothing,
    #3223) needs ``read``, as the equivalent GET would (#3302). A handler that
    must still be write-gated (a resize or import preview) says so itself with
    an inline write check; the marker only stops the router gate demanding
    ``write`` for a route that reads.
    """
    action = method_action_for_request(request)
    if action == "write" and request.method.upper() == "POST":
        endpoint = getattr(request.scope.get("route"), "endpoint", None)
        if is_read_only_post(endpoint):
            return "read"
    return action


def gate_actions(request: Request) -> tuple[str, ...]:
    """The actions any one of which satisfies a router-level gate for
    ``request``: :func:`action_for_request`, plus the method's own action when
    the two differ.

    The ``@read_only_post`` relaxation is additive: it lets a ``read`` grant
    through, and keeps admitting the ``write`` grant the route took before
    (#3302). Write does not imply read in this model, so without the second
    action a role holding only ``write`` on a type would lose the previews it
    could always run.
    """
    action = action_for_request(request)
    method_action = method_action_for_request(request)
    return (action,) if method_action == action else (action, method_action)


# ``(resource_type, list_route(s), read_routes, write_routes)`` — see
# :func:`_instance_scoped_admit`. The collection half is one route or a set of
# them (#43: ``GET /subnets/capacity-forecast`` is a second subnet collection).
InstanceRoutes = tuple[str, str | frozenset[str], frozenset[str], frozenset[str]]


def require_resource_permission(
    resource_type: str,
    instance_routes: InstanceRoutes | None = None,
    instance_param: str | None = None,
    prefix: str | None = None,
    audit_resource_type: str | None = None,
) -> Callable[..., Awaitable[User]]:
    """Router-level dependency that enforces permissions by HTTP method.

    The mapping is: GET/HEAD/OPTIONS → ``read``, POST/PUT/PATCH → ``write``,
    DELETE → ``delete``, a multi-row delete POST → ``delete``, and a POST
    marked ``@read_only_post`` → ``read`` (see :func:`action_for_request`).
    Attach at the router scope::

        router = APIRouter(dependencies=[Depends(require_resource_permission("ip_space"))])

    Per-row checks should still be performed inside handlers that know the
    resource UUID, using :func:`user_has_permission`.

    ``instance_routes`` / ``instance_param`` / ``prefix`` (#3039) additionally
    admit a grant scoped to ONE ``resource_type`` instance on an allow-list of
    routes naming it in their path, and on the collection route, whose handler
    must narrow its rows (see :func:`_instance_scoped_admit`). ``prefix`` is the
    router's mount point (``/customers``) the route templates are relative to.

    ``audit_resource_type`` (#4718) names the type the router's change rows are
    audited under, for a router gated on a different permission type (the DHCP
    server-group routes: gated on ``dhcp_server``, audited as
    ``dhcp_server_group``), so a refusal lists with the changes.
    """

    async def _dep(
        request: Request,
        current_user: CurrentUser,
        db: Annotated[AsyncSession, Depends(get_db)],
    ) -> User:
        action = action_for_request(request)
        if any(user_has_permission(current_user, a, resource_type) for a in gate_actions(request)):
            return current_user
        if (
            instance_routes
            and instance_param
            and _instance_scoped_admit(
                request,
                current_user,
                # Method-derived: a delegate's instance grant keeps the meaning
                # it had before ``@read_only_post`` relaxed the type-level gate.
                method_action_for_request(request),
                {instance_param: instance_routes},
                prefix or "/ipam",
            )
        ):
            return current_user
        await _record_denial(
            db,
            current_user,
            request,
            action,
            resource_type,
            None,
            audit_resource_type=audit_resource_type,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Permission denied: need '{action}' on '{resource_type}'",
        )

    _dep.spatium_requires = ("method", [resource_type])  # type: ignore[attr-defined]
    return _dep


def require_any_resource_permission(
    *resource_types: str,
    admit_scoped: bool = False,
    also_on_get: tuple[str, ...] = (),
) -> Callable[..., Awaitable[User]]:
    """Like :func:`require_resource_permission` but accepts multiple resource types.

    Passes if the user has the method-derived action on ANY of the listed
    resource types. Used by aggregate routers (e.g. IPAM has ip_space, ip_block,
    subnet, ip_address routes all under a single APIRouter, so we accept any of
    those four).

    ``admit_scoped`` (#4007) additionally admits a caller holding ANY grant
    (scoped or unscoped, :func:`has_any_grant_for`) for the method's action on
    a listed type, for a router whose handlers enforce the per-row boundary
    themselves — a grant scoped to one resource cannot satisfy the unscoped
    check above, so without it that delegate never reaches its own row.

    ``also_on_get`` (#5641) names further actions that open a GET (and HEAD)
    too, for a router whose read handlers narrow each row to what the caller
    holds a grant on: write does not imply read, so a delegate holding only
    ``write`` on one row would otherwise be refused the list of its own row.
    """

    async def _dep(
        request: Request,
        current_user: CurrentUser,
        db: Annotated[AsyncSession, Depends(get_db)],
    ) -> User:
        action = action_for_request(request)
        actions = gate_actions(request)
        if also_on_get and request.method in ("GET", "HEAD"):
            actions = tuple(dict.fromkeys((*actions, *also_on_get)))
        for rt in resource_types:
            if any(user_has_permission(current_user, a, rt) for a in actions):
                return current_user
            if (
                admit_scoped
                and any(has_any_grant_for(current_user, a, rt) for a in actions)
                and _token_covers_type(current_user, actions, rt)
            ):
                return current_user
        first = resource_types[0] if resource_types else "*"
        await _record_denial(db, current_user, request, action, first, None)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Permission denied: need '{action}' on one of {list(resource_types)}",
        )

    _dep.spatium_requires = ("method", list(resource_types))  # type: ignore[attr-defined]
    return _dep


def _token_covers_type(user: User, actions: Iterable[str], resource_type: str) -> bool:
    """A resource-scoped API token (#374) may only narrow its owner, so the
    coarse ``admit_scoped`` gate must not admit one whose own grants cover none
    of the actions on the type (``has_any_grant_for`` reads the owner alone)."""
    grants = _token_grants_for(user)
    if not grants:
        return True
    return any(_token_grants_allow(grants, a, resource_type, None) for a in actions)


def has_any_grant_for(user: User, action: str, resource_type: str) -> bool:
    """True if the user holds ANY grant matching ``(action, resource_type)``,
    SCOPED OR UNSCOPED — ``resource_id`` is ignored.

    For COARSE router gates that must admit an instance-scoped delegate so a
    downstream per-row gate can enforce the real boundary. The ordinary
    ``require_*_resource_permission`` dependencies do an *unscoped* check
    (``resource_id=None``) which a purely instance-scoped grant fails:
    ``_resource_id_matches`` returns ``False`` when the request is unscoped but
    the grant is scoped. Address-set delegation (issue #103) hands out scoped
    ``{write, address_set, <id>}`` grants, so the IPAM router gate uses this to
    let those callers *reach* the per-IP gate
    (``app.services.ipam.address_set_gate``), which is the authoritative check.
    """
    if not user.is_active:
        return False
    if is_effective_superadmin(user):
        return True
    perms: list[object] = []
    for group in user.groups:
        for role in group.roles:
            perms.extend(role.permissions or [])
    perms.extend(getattr(user, "_active_time_bound_grants", None) or [])
    for perm in perms:
        triple = _perm_triple(perm)
        if triple is None:
            continue
        g_action, g_type, _rid = triple
        if _action_matches(g_action, action) and _resource_type_matches(g_type, resource_type):
            return True
    return False


def request_route_key(request: Request, prefix: str = "/ipam") -> str:
    """``"METHOD /path-template"`` of the matched route, relative to the IPAM
    router's ``/ipam`` prefix (``"PUT /addresses/{address_id}"``).

    This is the key the route allow-lists of
    :func:`require_any_resource_or_scoped` are written in. It is built from
    the route TEMPLATE, never the concrete URL, so a path value cannot steer
    which entry matches.
    """
    route = request.scope.get("route")
    return route_key(request.method, getattr(route, "path", "") or "", prefix)


def route_key(method: str, path: str, prefix: str = "/ipam") -> str:
    """``"METHOD /path-template"`` for a route path, relative to ``prefix``
    (path converters such as ``{x:path}`` folded to ``{x}``)."""
    template = re.sub(r"\{(\w+):\w+\}", r"{\1}", path)
    return f"{method.upper()} {template.split(prefix, 1)[-1] or '/'}"


def mount_route_key(method: str, path: str, prefix: str) -> str:
    """``"METHOD /path-template"`` for a route path, relative to the router's
    mount ``prefix`` (``/dns``), path converters such as ``{x:path}`` folded
    to ``{x}``.

    The matched route a request carries (``request.scope["route"]``) has its
    router-relative template (``/groups/{group_id}``), while ``app.routes``
    lists the mounted one (``/api/v1/dns/groups/{group_id}``); both give the
    same key. The mount is stripped only where it leads the path, since
    ``/dns`` is also how ``/dnssec-policies`` starts.
    """
    template = re.sub(r"\{(\w+):\w+\}", r"{\1}", path)
    head, sep, tail = template.partition(prefix + "/")
    if sep and (not head or head.startswith("/api/")):
        template = "/" + tail
    return f"{method.upper()} {template}"


def _instance_scoped_admit(
    request: Request,
    user: User,
    action: str,
    instance_routes: dict[str, InstanceRoutes],
    prefix: str = "/ipam",
) -> bool:
    """True when ``user`` holds ``action`` on the ONE resource the route's path
    names, via a grant scoped to that resource (or an unscoped one).

    ``instance_routes`` maps a path parameter (``subnet_id``) to
    ``(resource_type, list_route, read_routes, write_routes)``. Every route is
    a ``"METHOD /path"`` template relative to the router's ``prefix`` (``/ipam``
    by default; the collection route is ``"GET /"`` for a router mounted at it),
    and the lists are allow-lists: a route added later is NOT reachable by a
    scoped grant until someone decides it should be (#2438).

    * ``read_routes`` / ``write_routes``: admitted when the caller holds the
      method's action on the resource the path names.
    * ``list_route``: the type's collection (or a set of collection routes),
      admitted for a ``read`` when the caller holds any read grant on the
      type; each handler must narrow the rows to the granted ones.
    """
    key = request_route_key(request, prefix)
    for pname, (rtype, list_route, read_routes, write_routes) in instance_routes.items():
        raw = request.path_params.get(pname)
        if raw is None:
            lists = {list_route} if isinstance(list_route, str) else list_route
            if action == "read" and key in lists and _has_any_read_grant(user, rtype):
                return True
            continue
        try:
            rid = str(UUID(str(raw)))
        except ValueError:
            continue
        allowed = read_routes if action == "read" else write_routes
        if key in allowed and user_has_permission(user, action, rtype, rid):
            return True
    return False


def _has_any_read_grant(user: User, resource_type: str) -> bool:
    """Any read grant on ``resource_type`` (scoped or not) that a resource-scoped
    API token (#374) does not narrow away, the coarse half of
    :func:`user_has_permission`.

    The owner's half counts the ``is_superadmin`` flag, as
    :func:`_user_rbac_allows` does. :func:`has_any_grant_for` alone does not for
    a bound token, which is never an effective superadmin, so a flag superadmin
    with no role lost the rows its own token is bound to (#6393)."""
    if not user.is_active:
        return False
    if not (user.is_superadmin or has_any_grant_for(user, "read", resource_type)):
        return False
    grants = _token_grants_for(user)
    return not grants or _token_grants_allow(grants, "read", resource_type, None)


def _first_missing_type(user: User, actions: tuple[str, ...], needed: tuple[str, ...]) -> str:
    """The type a refusal by an every-type gate is recorded against: the first
    of ``needed`` that no action in ``actions`` is allowed on (#6126), so the
    audit row names what the caller lacks and not what they hold. ``*`` for a
    route the gate has no types for. Only called once a request is refused."""
    return next(
        (rt for rt in needed if not any(type_level_allows(user, a, rt) for a in actions)),
        "*",
    )


def require_any_resource_or_scoped(
    unscoped_types: tuple[str, ...],
    scoped_routes: dict[str, frozenset[str]],
    instance_routes: dict[str, InstanceRoutes] | None = None,
    route_types: dict[str, tuple[str, ...]] | None = None,
    audit_types: dict[str, str] | None = None,
    scoped_read_routes: dict[str, frozenset[str]] | None = None,
) -> Callable[..., Awaitable[User]]:
    """Router gate that also admits instance-scoped delegates.

    Passes if the user has the method-derived action (unscoped) on what the
    route needs. With ``route_types`` (#3058) that is EVERY type the matched
    route's ``"METHOD /path"`` key (see :func:`request_route_key`) maps to — the
    type the route serves, or each type an aggregate route returns. A route
    missing from ``route_types`` admits no unscoped grant at all, so a route
    added later is closed until someone classifies it. Without ``route_types``
    a grant on ANY ``unscoped_types`` passes (the
    :func:`require_any_resource_permission` behaviour). It also passes when,
    for **mutating** methods only (write / delete, never read), the caller
    holds ANY grant (scoped or unscoped) on a ``scoped_routes`` type via
    :func:`has_any_grant_for` AND the request's route is on that type's
    allow-list.

    ``scoped_routes`` maps a delegation type (``address_set``, #103) to the
    ``"METHOD /path"`` templates (see :func:`request_route_key`) whose handler
    enforces that type's real boundary with its own per-row gate. The grant's
    ``resource_id`` is not consulted here, so the allow-list is the whole
    boundary of this admit: a delegate with only ``{write, address_set, <id>}``
    reaches exactly those routes, and a route added later stays closed to it
    until someone lists it. The admit is restricted to write/delete so a scoped
    *read* grant can never widen read access to the aggregate router's data;
    read still requires a normal (typically type-level) read grant.

    ``instance_routes`` (#2438) additionally admits a grant scoped to ONE
    resource on an allow-list of routes that name that resource in their path
    (see :func:`_instance_scoped_admit`), and on its collection route, whose
    handler narrows the rows.

    ``audit_types`` (#4718) maps a route key to the type that route's change
    rows are audited under, where that is not the permission's type (the plan
    routes: gated on ``ip_block``, audited as ``subnet_plan``); a refusal on it
    is written under that type. Used with ``route_types`` only.

    ``scoped_read_routes`` (#5206) maps a type to the ``"GET /path"`` templates
    that name a child of that type's resources by the child's own id (an
    address, whose subnet is not in the path), admitted for a ``read`` when the
    caller holds ANY read grant on the type. Like ``instance_routes``'
    collection route, the handler must then check the grant against the row.
    """

    async def _dep(
        request: Request,
        current_user: CurrentUser,
        db: Annotated[AsyncSession, Depends(get_db)],
    ) -> User:
        action = action_for_request(request)
        actions = gate_actions(request)
        key = request_route_key(request)
        if route_types is not None:
            needed = route_types.get(key, ())
            if needed and all(
                any(type_level_allows(current_user, a, rt) for a in actions) for rt in needed
            ):
                return current_user
        else:
            needed = unscoped_types
            for rt in unscoped_types:
                if any(user_has_permission(current_user, a, rt) for a in actions):
                    return current_user
        # Delegation admits keep the method-derived action: a read-only POST
        # (a preview) still reaches its per-row gate only for a write delegate.
        method_action = method_action_for_request(request)
        if method_action != "read" and scoped_routes:
            for rt, routes in scoped_routes.items():
                if key in routes and has_any_grant_for(current_user, method_action, rt):
                    return current_user
        if instance_routes and _instance_scoped_admit(
            request, current_user, method_action, instance_routes
        ):
            return current_user
        if method_action == "read" and scoped_read_routes:
            for rt, routes in scoped_read_routes.items():
                if key in routes and _has_any_read_grant(current_user, rt):
                    return current_user
        if route_types is not None:
            missing = _first_missing_type(current_user, actions, needed)
            await _record_denial(
                db,
                current_user,
                request,
                action,
                missing,
                None,
                audit_resource_type=(audit_types or {}).get(key),
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Permission denied: need '{action}' on each of {list(needed)}"
                    if needed
                    else "Permission denied: route has no permission mapping"
                ),
            )
        all_types = list(unscoped_types) + list(scoped_routes)
        first = all_types[0] if all_types else "*"
        await _record_denial(db, current_user, request, action, first, None)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Permission denied: need '{action}' on one of {all_types}",
        )

    _dep.spatium_requires = ("method", list(unscoped_types))  # type: ignore[attr-defined]
    if route_types is not None:
        # Per-route requirement for the route-table walkers in the tests:
        # ``(method, full_path) -> [types]``, every one required with the
        # method's action, or ``None`` for a route the map does not classify.
        def _requires_for(method: str, path: str) -> list[str] | None:
            found = route_types.get(route_key(method, path))
            return list(found) if found is not None else None

        _dep.spatium_route_requires = _requires_for  # type: ignore[attr-defined]
    return _dep


def require_route_types(
    route_types: dict[str, tuple[str, ...]],
    prefix: str,
    audit_types: dict[str, str] | None = None,
) -> Callable[..., Awaitable[User]]:
    """Router gate that requires, per route, the method-derived action on
    EVERY type the route serves (#3073).

    ``route_types`` maps the matched route's ``"METHOD /path"`` template,
    relative to the router's mount ``prefix`` (``/dns``; see
    :func:`mount_route_key`), to the types it needs: the one it serves, or each
    type an aggregate route returns. A route missing from the map admits
    nobody, so a route added later stays closed until someone classifies it (a
    test walks the route table). Each type is checked with
    :func:`type_level_allows`, so a resource-scoped API token gets
    through on the types its binding covers and the handler narrows it.

    ``audit_types`` (#4718) maps a route key to the resource type that route's
    change rows are audited under, where that is not the permission's type
    (``POST /groups``: gated on ``dns_group``, audited as ``dns_server_group``);
    a refusal on it is written under that type so it lists with the changes.
    """

    async def _dep(
        request: Request,
        current_user: CurrentUser,
        db: Annotated[AsyncSession, Depends(get_db)],
    ) -> User:
        action = action_for_request(request)
        route = request.scope.get("route")
        key = mount_route_key(request.method, getattr(route, "path", "") or "", prefix)
        needed = route_types.get(key, ())
        actions = gate_actions(request)
        if needed and all(
            any(type_level_allows(current_user, a, rt) for a in actions) for rt in needed
        ):
            return current_user
        missing = _first_missing_type(current_user, actions, needed)
        await _record_denial(
            db,
            current_user,
            request,
            action,
            missing,
            None,
            audit_resource_type=(audit_types or {}).get(key),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Permission denied: need '{action}' on each of {list(needed)}"
                if needed
                else "Permission denied: route has no permission mapping"
            ),
        )

    all_types = sorted({t for types in route_types.values() for t in types})
    _dep.spatium_requires = ("method", all_types)  # type: ignore[attr-defined]

    # Per-route requirement for the route-table walkers in the tests:
    # ``(method, full_path) -> [types]``, every one required with the method's
    # action, or ``None`` for a route the map does not classify.
    def _requires_for(method: str, path: str) -> list[str] | None:
        found = route_types.get(mount_route_key(method, path, prefix))
        return list(found) if found is not None else None

    _dep.spatium_route_requires = _requires_for  # type: ignore[attr-defined]
    return _dep


# ── Known synthetic permission resource_types ─────────────────────────────────
#
# Most resource_types map 1:1 to a real DB row (``ip_space``, ``dns_zone`` …),
# but a handful of admin-only surfaces use synthetic ``manage_*`` scopes that
# guard a feature rather than a row. Centralising the list here keeps the
# `_BUILTIN_ROLES` seed in `app.main` and the documentation in
# `docs/PERMISSIONS.md` honest as new ones land.
KNOWN_MANAGE_PERMISSIONS: frozenset[str] = frozenset(
    {
        "manage_block_sync",
        "manage_dns_pools",
        "manage_domains",
        "manage_firewall_enforcement",
        "manage_network_devices",
        "manage_nmap_scans",
        "manage_packet_capture",
    }
)


__all__ = [
    "action_for_request",
    "gate_actions",
    "method_action_for_request",
    "KNOWN_MANAGE_PERMISSIONS",
    "MULTI_ROW_DELETE_SUFFIXES",
    "caller_can_grant",
    "effective_grants",
    "is_effective_superadmin",
    "require_any_permission",
    "require_certificate_store",
    "require_any_resource_permission",
    "require_explicit_permission",
    "require_permission",
    "require_permission_or_scoped",
    "require_type_level",
    "mount_route_key",
    "request_route_key",
    "route_key",
    "require_resource_permission",
    "require_route_types",
    "token_scope_allows",
    "token_scoped_resource_ids",
    "type_level_allows",
    "user_has_permission",
]
