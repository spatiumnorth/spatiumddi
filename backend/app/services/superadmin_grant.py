"""Who would become an effective superadmin through a change (#1412).

#1355 put the operator step-up on the ``is_superadmin`` flag: creating or
promoting a superadmin, or resetting one's password. But a user is also an
effective superadmin when one of their groups holds a role carrying the
``*`` / ``*`` permission (the built-in Superadmin role, or a clone), or a
live time-bound ``*`` / ``*`` grant. So a stolen superadmin session could
still make an account it controls a superadmin by adding it to such a group,
giving such a role to its group, or adding ``*`` / ``*`` to a role its group
already holds, and that account's password would pass every later step-up.

The check is on the effect, not the endpoint: :func:`newly_superadmin`
builds the current answer from the database, applies the change to an
in-memory copy, and returns the users who are superadmins afterwards and
were not before. A role edit that reaches fifty users needs one step-up, and
an edit that only touches people who are already superadmins needs none.

A group that an auth provider maps external accounts into counts as populated,
with or without a member yet: the next sign-in from the directory puts an
account in it. Every mapping counts, a disabled provider's too, because
enabling a provider asks for no confirmation. So giving such a group ``*`` /
``*`` needs the step-up, just as writing a mapping into a group that already
grants it does (the auth provider routes, #1476).

``is_active`` is deliberately ignored. ``is_effective_superadmin`` answers
False for a disabled account whose superadmin comes from a role, because the
role path goes through ``user_has_permission``, which requires an active
user. Judged that way, a stolen session could disable such an account, reset
its password with no step-up, and re-enable it.
"""

from __future__ import annotations

import copy
import uuid
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import inspect as sa_inspect
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import is_full_grant
from app.models.auth import Role, User, group_role, user_group
from app.models.auth_provider import PASSWORD_PROVIDER_TYPES, AuthGroupMapping, AuthProvider
from app.models.time_bound_grant import TimeBoundGrant


def permissions_grant_superadmin(permissions: list[dict[str, Any]] | None) -> bool:
    """True when a permission list carries ``*`` / ``*`` on every instance,
    as the permission gate reads it (``is_full_grant``)."""
    return any(
        isinstance(p, dict)
        and is_full_grant(p.get("action", ""), p.get("resource_type", ""), p.get("resource_id"))
        for p in permissions or []
    )


@dataclass
class SuperadminModel:
    """Every input to "who is a superadmin", detached from the session."""

    flagged: set[uuid.UUID] = field(default_factory=set)
    group_members: dict[uuid.UUID, set[uuid.UUID]] = field(default_factory=lambda: defaultdict(set))
    group_roles: dict[uuid.UUID, set[uuid.UUID]] = field(default_factory=lambda: defaultdict(set))
    role_wildcard: dict[uuid.UUID, bool] = field(default_factory=dict)
    granted_groups: set[uuid.UUID] = field(default_factory=set)
    # When the last live ``*`` / ``*`` grant of a group in ``granted_groups``
    # lapses.
    granted_until: dict[uuid.UUID, datetime] = field(default_factory=dict)
    # Groups that some provider mapping puts external accounts into.
    mapped_groups: set[uuid.UUID] = field(default_factory=set)
    # Accounts with ``is_active`` set. Only :meth:`durable_active_superadmins` reads
    # it: "who would become a superadmin" deliberately ignores it (see the
    # module docstring), but "is anyone left who can administer the install"
    # cannot.
    active: set[uuid.UUID] = field(default_factory=set)
    # How an account signs in (#7375), read only by
    # :meth:`sign_in_capable_superadmins`. Local accounts with a password set,
    # external accounts by the provider they are linked to, the providers that
    # are on, and each mapping as (provider, group) by its id.
    local_password: set[uuid.UUID] = field(default_factory=set)
    linked: dict[uuid.UUID, uuid.UUID] = field(default_factory=dict)
    enabled_providers: set[uuid.UUID] = field(default_factory=set)
    mappings: dict[uuid.UUID, tuple[uuid.UUID, uuid.UUID]] = field(default_factory=dict)

    def grant_until(self, group_id: uuid.UUID, expires_at: datetime) -> None:
        """Add a ``*`` / ``*`` time-bound grant."""
        self.granted_groups.add(group_id)
        current = self.granted_until.get(group_id, expires_at)
        self.granted_until[group_id] = max(current, expires_at)

    def holds_full_role(self, group_id: uuid.UUID) -> bool:
        return any(self.role_wildcard.get(r, False) for r in self.group_roles.get(group_id, ()))

    def group_grants_superadmin(self, group_id: uuid.UUID) -> bool:
        return group_id in self.granted_groups or self.holds_full_role(group_id)

    def superadmins(self) -> set[uuid.UUID]:
        out = set(self.flagged)
        for group_id, members in self.group_members.items():
            if self.group_grants_superadmin(group_id):
                out |= members
        return out

    def durable_active_superadmins(self) -> set[uuid.UUID]:
        """Active superadmins through the flag or a ``*`` / ``*`` role.

        A live ``*`` / ``*`` time-bound grant does not count: it lapses on
        its own, so an install whose only remaining superadmin holds one is
        locked out the moment it expires."""
        out = self.flagged & self.active
        for group_id, members in self.group_members.items():
            if self.holds_full_role(group_id):
                out |= members & self.active
        return out

    def sign_in_capable_superadmins(self) -> set[uuid.UUID]:
        """The :meth:`durable_active_superadmins` that have a way to sign in
        (#7375): a local password, or a link to a provider that is on and
        whose mappings can still give superadmin at the next sign-in, which
        replaces the account's groups with the mapped ones (and is refused
        with none mapped).

        Judged from the database alone. Whether the provider answers, accepts
        this person, or still reports the external group a mapping names is not
        known here, and no provider is ever asked."""
        out: set[uuid.UUID] = set()
        for user_id in self.durable_active_superadmins():
            if user_id in self.local_password:
                out.add(user_id)
                continue
            provider_id = self.linked.get(user_id)
            if provider_id not in self.enabled_providers:
                continue
            groups = [g for p, g in self.mappings.values() if p == provider_id]
            if groups and (user_id in self.flagged or any(map(self.holds_full_role, groups))):
                out.add(user_id)
        return out


async def load_model(db: AsyncSession) -> SuperadminModel:
    model = SuperadminModel()
    model.flagged = set(
        (await db.execute(select(User.id).where(User.is_superadmin.is_(True)))).scalars()
    )
    for user_id, group_id in await db.execute(select(user_group.c.user_id, user_group.c.group_id)):
        model.group_members[group_id].add(user_id)
    for group_id, role_id in await db.execute(select(group_role.c.group_id, group_role.c.role_id)):
        model.group_roles[group_id].add(role_id)
    for role_id, permissions in await db.execute(select(Role.id, Role.permissions)):
        model.role_wildcard[role_id] = permissions_grant_superadmin(permissions)
    model.active = set(
        (await db.execute(select(User.id).where(User.is_active.is_(True)))).scalars()
    )
    live = await db.execute(
        select(
            TimeBoundGrant.group_id,
            TimeBoundGrant.action,
            TimeBoundGrant.resource_type,
            TimeBoundGrant.resource_id,
            TimeBoundGrant.expires_at,
        ).where(
            TimeBoundGrant.revoked_at.is_(None),
            TimeBoundGrant.expires_at > datetime.now(UTC),
        )
    )
    for group_id, action, resource_type, resource_id, expires_at in live.tuples():
        if is_full_grant(action, resource_type, resource_id):
            model.grant_until(group_id, expires_at)
    for mapping_id, provider_id, group_id in await db.execute(
        select(
            AuthGroupMapping.id,
            AuthGroupMapping.provider_id,
            AuthGroupMapping.internal_group_id,
        )
    ):
        model.mappings[mapping_id] = (provider_id, group_id)
    model.mapped_groups = {group_id for _, group_id in model.mappings.values()}
    model.enabled_providers = set(
        (
            await db.execute(select(AuthProvider.id).where(AuthProvider.is_enabled.is_(True)))
        ).scalars()
    )
    for user_id, source, has_password, linked_to in await db.execute(
        select(
            User.id,
            User.auth_source,
            User.hashed_password.is_not(None),
            User.auth_provider_id,
        )
    ):
        if source == "local":
            if has_password:
                model.local_password.add(user_id)
        elif linked_to is not None:
            model.linked[user_id] = linked_to
    return model


async def provider_reaches_superadmin(db: AsyncSession, provider_id: uuid.UUID) -> bool:
    """Whether who signs in through this provider decides who is a superadmin:
    one of its mappings feeds a group that grants ``*`` / ``*``, or an account
    linked to it holds superadmin."""
    model = await load_model(db)
    groups = await db.execute(
        select(AuthGroupMapping.internal_group_id).where(
            AuthGroupMapping.provider_id == provider_id
        )
    )
    if any(model.group_grants_superadmin(g) for g in groups.scalars()):
        return True
    accounts = await db.execute(select(User.id).where(User.auth_provider_id == provider_id))
    return not model.superadmins().isdisjoint(accounts.scalars())


async def password_sign_in_reaches_superadmin(db: AsyncSession) -> bool:
    """Whether a password typed at sign-in and handed to the password-type
    providers can be a superadmin's: a mapping of any of them feeds a group
    that grants ``*`` / ``*``, or an account that signs in with such a
    provider's password holds superadmin. That last includes an account whose
    provider was deleted: its owner types the same password."""
    model = await load_model(db)
    groups = await db.execute(
        select(AuthGroupMapping.internal_group_id)
        .join(AuthProvider, AuthProvider.id == AuthGroupMapping.provider_id)
        .where(AuthProvider.type.in_(PASSWORD_PROVIDER_TYPES))
    )
    if any(model.group_grants_superadmin(g) for g in groups.scalars()):
        return True
    accounts = await db.execute(
        select(User.id).where(User.auth_source.in_(PASSWORD_PROVIDER_TYPES))
    )
    return not model.superadmins().isdisjoint(accounts.scalars())


# Serialises a decision about who is a superadmin with the write it guards.
# Without it, two concurrent requests (each removing a different one of the
# last two superadmins) both see the other one remaining and both commit; or
# one maps a directory group into a group while another gives that group
# ``*`` / ``*``, each sees the state before the other, and neither asks for
# the step-up. A transaction-scoped advisory lock, held until the caller
# commits or rolls back.
_LAST_SUPERADMIN_LOCK_KEY = 0x5D_D1_5A_01


async def lock_superadmin_changes(db: AsyncSession) -> None:
    """Hold the lock above until the current transaction ends. Taking it
    twice in one transaction is harmless."""
    await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LAST_SUPERADMIN_LOCK_KEY})


class NewSuperadmins(set[uuid.UUID]):
    """What :func:`newly_superadmin` found.

    The set holds the accounts that exist now, so ``len`` counts those.
    ``directory_groups`` holds the mapped groups that start granting
    superadmin: the accounts they will make superadmins are not known yet.
    It is true when either is non-empty, so test it for truth, never by
    ``len``."""

    def __init__(self, users: set[uuid.UUID], directory_groups: set[uuid.UUID]) -> None:
        super().__init__(users)
        self.directory_groups = directory_groups

    def __bool__(self) -> bool:
        return len(self) > 0 or bool(self.directory_groups)


async def newly_superadmin(
    db: AsyncSession, change: Callable[[SuperadminModel], None], *, lock: bool = True
) -> NewSuperadmins:
    """Who the change would make an effective superadmin who is not now.

    ``change`` mutates an in-memory copy, so call this BEFORE writing
    anything: a refused step-up then has nothing to roll back.

    A grant or role that makes a group's full rights outlast the ``*`` / ``*``
    grants it holds now is judged against the group without those grants: what
    it adds is the time after they lapse.

    Takes :func:`lock_superadmin_changes`, so the caller must commit (or roll
    back) its change in the same transaction. ``lock=False`` is for a preview,
    which writes nothing and whose transaction may stay open for a long time."""
    if lock:
        await lock_superadmin_changes(db)
    before = await load_model(db)
    after = copy.deepcopy(before)
    change(after)
    for group_id, until in before.granted_until.items():
        if after.holds_full_role(group_id) or after.granted_until.get(group_id, until) > until:
            before.granted_groups.discard(group_id)
    return NewSuperadmins(
        after.superadmins() - before.superadmins(),
        {
            g
            for g in after.mapped_groups
            if after.group_grants_superadmin(g) and not before.group_grants_superadmin(g)
        },
    )


NO_SUPERADMIN_LEFT = (
    "This change would leave no active superadmin. Make another account a superadmin first."
)
NO_SUPERADMIN_CAN_SIGN_IN = (
    "This change would leave no superadmin who can sign in: any that remain sign in through "
    "a provider that would be off, deleted or no longer mapped to a superadmin group, or "
    "have no password. Make a local account a superadmin first (Administration → Users), "
    "then try again."
)


async def leaves_no_active_superadmin(
    db: AsyncSession, change: Callable[[SuperadminModel], None]
) -> str | None:
    """Why ``change`` must be refused, or None.

    It is refused when it would take the install from at least one active,
    durable superadmin (the flag, or a ``*`` / ``*`` role) to none, or from at
    least one who can sign in to none (#7375,
    :meth:`SuperadminModel.sign_in_capable_superadmins`).

    With none left, only the host command ``app.core.recover_admin`` can bring
    the install back under administration. Like :func:`newly_superadmin`, ``change`` mutates an
    in-memory copy, so call this before writing anything. An install that
    already has none is not made worse by the change, so it is not refused
    here.

    Takes a transaction-scoped advisory lock first, so the caller must
    commit (or roll back) the change it guards in the same transaction."""
    await lock_superadmin_changes(db)
    before = await load_model(db)
    after = copy.deepcopy(before)
    change(after)
    if before.durable_active_superadmins() and not after.durable_active_superadmins():
        return NO_SUPERADMIN_LEFT
    if before.sign_in_capable_superadmins() and not after.sign_in_capable_superadmins():
        return NO_SUPERADMIN_CAN_SIGN_IN
    return None


def loaded_user_holds_superadmin(user: User) -> bool:
    """The flag or a ``*`` / ``*`` role among the user's LOADED groups,
    regardless of ``is_active``. For sync contexts (a response validator)
    that must not trigger a lazy load; a group or role relationship that is
    not loaded counts as absent. Live time-bound grants need the database,
    so they are :func:`holds_superadmin`'s alone."""
    if user.is_superadmin:
        return True
    if "groups" in sa_inspect(user).unloaded:
        return False
    for group in user.groups:
        if "roles" in sa_inspect(group).unloaded:
            continue
        if any(permissions_grant_superadmin(r.permissions) for r in group.roles):
            return True
    return False


async def holds_superadmin(db: AsyncSession, user_id: uuid.UUID) -> bool:
    """Whether the user is a superadmin by any path, active or not."""
    return user_id in (await load_model(db)).superadmins()


__all__ = [
    "NO_SUPERADMIN_CAN_SIGN_IN",
    "NO_SUPERADMIN_LEFT",
    "NewSuperadmins",
    "SuperadminModel",
    "holds_superadmin",
    "leaves_no_active_superadmin",
    "load_model",
    "lock_superadmin_changes",
    "loaded_user_holds_superadmin",
    "newly_superadmin",
    "password_sign_in_reaches_superadmin",
    "permissions_grant_superadmin",
    "provider_reaches_superadmin",
]
