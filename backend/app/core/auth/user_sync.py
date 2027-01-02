"""Reconcile an authenticated external subject (LDAP / OIDC / SAML) into the
local User + Group tables.

Called from both the password-grant LDAP branch in ``/auth/login`` and the
OIDC / SAML redirect callbacks.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field

import structlog
from sqlalchemy import ColumnElement, and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from app.core.auth.name_fold import NAME_KEYED_TYPES, person_key, taken_key
from app.core.line_text import is_storable
from app.models.auth import Group, User
from app.models.auth_provider import AuthGroupMapping, AuthProvider

logger = structlog.get_logger(__name__)


@dataclass
class ExternalAuthResult:
    """Normalised success payload from any external IdP.

    ``external_id`` is the stable, per-provider user identifier — LDAP DN,
    OIDC ``sub`` claim, SAML ``NameID``, or ``<provider id>:<typed name>`` for
    RADIUS / TACACS+, whose letter case does not matter. ``groups`` lists the raw
    group identifiers from the IdP (DNs for LDAP, claim values for OIDC).
    """

    external_id: str
    username: str
    email: str | None = None
    display_name: str | None = None
    groups: list[str] = field(default_factory=list)


class ExternalSyncRejected(Exception):
    """Raised when we refuse to provision or update a user.

    ``user`` is the existing account the refusal is about, when there is
    one, so the caller's failure audit row is linked to it — filtering
    the audit log by a disabled account shows the attempts to use it.
    ``audit`` is added to that row and is never sent to the person signing in.
    """

    def __init__(
        self,
        reason: str,
        detail: str = "",
        *,
        user: User | None = None,
        audit: dict[str, object] | None = None,
    ) -> None:
        self.reason = reason
        self.detail = detail
        self.user = user
        self.audit = audit or {}
        super().__init__(detail or reason)


async def _matched_internal_groups(
    db: AsyncSession, provider_id: uuid.UUID, user_group_identifiers: list[str]
) -> list[Group]:
    """Resolve the user's external group identifiers to internal Group rows,
    matching case-insensitively against the provider's mapping table."""
    if not user_group_identifiers:
        return []
    map_res = await db.execute(
        select(AuthGroupMapping).where(AuthGroupMapping.provider_id == provider_id)
    )
    mappings = map_res.unique().scalars().all()
    wanted = {g.lower() for g in user_group_identifiers}
    matched_ids = [m.internal_group_id for m in mappings if m.external_group.lower() in wanted]
    if not matched_ids:
        return []
    group_res = await db.execute(select(Group).where(Group.id.in_(matched_ids)))
    return list(group_res.unique().scalars().all())


def _may_fold_to(column: InstrumentedAttribute, folded: str) -> ColumnElement[bool]:
    """SQL prefilter for ``person_key(column) == folded`` or ``taken_key(column)
    == folded``; the caller re-checks with that same function.

    The database cannot fold names: what its ``lower()`` covers depends on the
    ctype (on an appliance, "C", so A to Z only) and is never case folding. So
    it decides only the plain ASCII values, under the "C" collation where it
    is exact, and every value holding any other character is returned for
    Python to fold.
    """
    return or_(
        func.lower(column.collate("C")) == folded,
        column.regexp_match(r"[^\x01-\x7f]"),
    )


async def name_keyed_accounts(
    db: AsyncSession, provider: AuthProvider, key: str, username: str
) -> list[User]:
    """Every account that is this one person of a RADIUS / TACACS+ provider,
    under any spelling of the name, oldest first.

    That is: accounts linked to the provider under the external id ``key``,
    accounts an administrator linked to it ahead of their first sign-in as
    ``username``, and accounts from before the provider column with that
    external id (``auth_provider_id`` NULL).
    """
    folded_key, folded_name = person_key(key), person_key(username)
    rows = await db.execute(
        select(User.id, User.auth_provider_id, User.external_id, User.username)
        .where(
            or_(
                and_(
                    User.auth_provider_id == provider.id,
                    User.external_id.is_not(None),
                    _may_fold_to(User.external_id, folded_key),
                ),
                and_(
                    User.auth_provider_id == provider.id,
                    User.external_id.is_(None),
                    _may_fold_to(User.username, folded_name),
                ),
                and_(
                    User.auth_provider_id.is_(None),
                    User.auth_source == provider.type,
                    _may_fold_to(User.external_id, folded_key),
                ),
            )
        )
        .order_by(User.created_at, User.id)
    )
    accounts: list[User] = []
    for row in rows:
        if row.external_id is None:
            same = person_key(row.username) == folded_name
        else:
            same = person_key(row.external_id) == folded_key
        if same and (account := await db.get(User, row.id)) is not None:
            accounts.append(account)
    return accounts


async def lock_account_name(db: AsyncSession, username: str) -> None:
    """Serialise, until commit, whatever may create an account under any name
    ``taken_key`` holds equal to ``username``. The unique index on ``user.username`` compares exactly, so
    it does not stop two of them under two spellings."""
    await db.execute(
        select(
            func.pg_advisory_xact_lock(
                func.hashtextextended(f"account-name:{taken_key(username)}", 0)
            )
        )
    )


async def account_with_name(db: AsyncSession, username: str) -> User | None:
    """An account whose name a new one for ``username`` may not take
    (``taken_key``), the exact one first."""
    folded = taken_key(username)
    rows = await db.execute(
        select(User.id, User.username)
        .where(_may_fold_to(User.username, folded))
        .order_by(User.username != username, User.created_at, User.id)
    )
    for row in rows:
        if taken_key(row.username) == folded:
            return await db.get(User, row.id)
    return None


def _name_taken(provider: AuthProvider, held: User, username: str) -> ExternalSyncRejected:
    """The refusal for a new account whose name ``held`` already has."""
    if held.auth_provider_id == provider.id and held.external_id is None:
        detail = (
            f"{held.username!r} is waiting for its first sign-in through this provider, "
            f"which gave the name {username!r}, not a spelling this account's name "
            "accepts, so delete the account and create it with the provider's spelling"
        )
    else:
        detail = (
            f"A {held.auth_source} user named {held.username!r} already exists and is "
            "not linked to this provider"
        )
    return ExternalSyncRejected(
        "username_collision",
        detail,
        user=held,
        audit={"existing_account": held.username} if held.username != username else None,
    )


def _link_required(provider: AuthProvider, legacy: User) -> ExternalSyncRejected:
    return ExternalSyncRejected(
        "account_link_required",
        f"{legacy.username!r} is a {provider.type} account not linked to a provider, "
        "and it cannot be shown to come from this one; an administrator must link it",
        user=legacy,
    )


async def _find_name_keyed_user(
    db: AsyncSession, provider: AuthProvider, key: str, username: str
) -> User | None:
    """``_find_linked_user`` for RADIUS / TACACS+, where every spelling of a
    name in upper and lower case is one person.

    One person can already hold several accounts. If any of them is disabled
    the person is refused, under every spelling, until an administrator
    re-enables or deletes it; otherwise the oldest one linked to this provider
    is used.
    """
    accounts = await name_keyed_accounts(db, provider, key, username)
    disabled = [a for a in accounts if not a.is_active]
    if disabled:
        audit: dict[str, object] = {}
        if len(accounts) > 1 or disabled[0].username != username:
            audit["disabled_accounts"] = [a.username for a in disabled]
        raise ExternalSyncRejected(
            "account_disabled", "User account is disabled", user=disabled[0], audit=audit
        )
    for account in accounts:
        if account.auth_provider_id == provider.id:
            return account
    if accounts:
        raise _link_required(provider, accounts[0])
    return None


async def _find_linked_user(
    db: AsyncSession, provider: AuthProvider, key: str, username: str
) -> User | None:
    """The account this provider's subject ``key`` signs in as, or None if it
    has none yet. Raises ``ExternalSyncRejected`` when an account exists but
    cannot be attributed to this provider safely (#1235).

    RADIUS / TACACS+ compare the name in ``key`` without regard to letter case
    (``_find_name_keyed_user``); the order below holds for them too.

    External accounts are keyed on the PROVIDER, not its type. Keying on the
    type (``auth_source``) let a second provider of one type sign in as the
    first one's users: two LDAP domains or two OIDC IdPs are two
    authorities, and a subject or username in one says nothing about the
    other. So, in order:

    1. the account linked to this provider with this external id;
    2. an account an administrator linked to this provider but that has not
       signed in since (``external_id`` NULL), claimed by username: the
       admin's link is what authorises the name match;
    3. an account from before the provider column (``auth_provider_id``
       NULL, same type, same external id) is REFUSED until an administrator
       links it. The migration (``f4a8c2e71d09``) already linked every
       account it could prove came from its provider, so one still NULL is
       one it could not: its provider may have been deleted before the
       upgrade, and adopting it here would hand it to whoever holds the same
       identifier at the survivor (found by QA on #1289). An account whose
       provider was deleted after the upgrade has its ``external_id``
       cleared, so it never matches this step at all.

    An account is never adopted by username alone, whatever its type.
    """
    if provider.type in NAME_KEYED_TYPES:
        return await _find_name_keyed_user(db, provider, key, username)

    linked = (
        (
            await db.execute(
                select(User)
                .where(User.auth_provider_id == provider.id, User.external_id == key)
                .order_by(User.created_at)
                .limit(1)
            )
        )
        .scalars()
        .first()
    )
    if linked is not None:
        return linked

    pending = (
        await db.execute(
            select(User).where(
                User.auth_provider_id == provider.id,
                User.external_id.is_(None),
                User.username == username,
            )
        )
    ).scalar_one_or_none()
    if pending is not None:
        return pending

    legacy = (
        (
            await db.execute(
                select(User)
                .where(
                    User.auth_provider_id.is_(None),
                    User.auth_source == provider.type,
                    User.external_id == key,
                )
                .order_by(User.created_at)
                .limit(1)
            )
        )
        .scalars()
        .first()
    )
    if legacy is None:
        return None
    raise _link_required(provider, legacy)


async def _email_held_elsewhere(
    db: AsyncSession, email: str | None, *, exclude_id: uuid.UUID | None = None
) -> bool:
    """Whether another account already holds ``email`` (#1290).

    ``user.email`` is unique among non-empty values, so storing an email
    another account holds would fail the login with a unique violation. The
    same person can be in two directories, or two accounts can report a
    shared mailbox, and neither is a reason to refuse a sign-in, nor to
    adopt the other account (#1235): the caller stores no email instead.
    """
    if not email:
        return False
    stmt = select(User.id).where(User.email == email)
    if exclude_id is not None:
        stmt = stmt.where(User.id != exclude_id)
    return (await db.execute(stmt.limit(1))).scalar_one_or_none() is not None


def _fits(value: str, column: InstrumentedAttribute) -> bool:
    """Whether ``column`` can hold ``value`` as it is."""
    return is_storable(value) and len(value) <= column.type.length


def _unusable(what: str, column: InstrumentedAttribute, user: User | None) -> ExternalSyncRejected:
    """The refusal for a value an account cannot hold. It is never cut to fit:
    two people could then share one name or one external id."""
    limit = column.type.length
    return ExternalSyncRejected(
        "unusable_value",
        f"The provider's {what} is longer than {limit} characters or cannot be stored",
        user=user,
        audit={"value": what, "limit": limit},
    )


def _usable_email(email: str | None, provider: AuthProvider, username: str) -> str:
    """``email`` if an account can hold it, else no email: it identifies
    nobody here, so it is not a reason to refuse the sign-in."""
    if not email or _fits(email, User.email):
        return email or ""
    logger.warning("external_user_email_unusable", username=username[:150], provider=provider.name)
    return ""


async def sync_external_user(
    db: AsyncSession, provider: AuthProvider, result: ExternalAuthResult
) -> User:
    """Create or update the local user for an authenticated external subject.

    ``provider.type`` is used as the value for ``User.auth_source`` and
    ``provider.id`` for ``User.auth_provider_id``. Raises
    ``ExternalSyncRejected`` if the login should be refused (no mapping
    match, username already taken, an unlinked account, auto-create off,
    a disabled account, or a value an account cannot hold).
    """
    key = (result.external_id or "").strip()
    if not key:
        raise ExternalSyncRejected("invalid_external_response", "IdP returned empty external id")

    # 1) Group-mapping resolution — fail closed.
    groups = await _matched_internal_groups(db, provider.id, result.groups)
    if not groups:
        raise ExternalSyncRejected(
            "no_group_mapping_match",
            "User's external groups do not match any configured mapping",
        )

    auth_source = provider.type
    username = (result.username or "").strip() or key
    if not _fits(key, User.external_id):
        raise _unusable("subject", User.external_id, None)
    if not is_storable(username):
        raise _unusable("user name", User.username, None)

    # 2) The account this subject is linked to, if any.
    name_keyed = provider.type in NAME_KEYED_TYPES
    await lock_account_name(db, username)
    user = await _find_linked_user(db, provider, key, username)

    # 3) Username collision. The name belongs to another account (local, or
    # another provider's), and adopting it would hand this subject that
    # account, superadmin flag and all (#1235). Letter case does not count
    # here, for any provider type, so no new account is made beside one whose
    # name differs only in that. Accounts that exist already were found above.
    if user is None:
        collision = await account_with_name(db, username)
        if collision is not None:
            raise _name_taken(provider, collision, username)

    # 3b) A disabled account is refused HERE, before anything is minted
    # (#1242). Every later request already 403s on ``is_active``, so no data
    # was ever reachable — but the login itself completed: a session row, a
    # token pair and a ``login`` / ``success`` audit row for a login that was
    # never allowed. Raising routes it through each caller's existing
    # failure audit instead. Checked before the refresh below so a
    # disabled account's profile and group membership are not rewritten by
    # an attempt to use it either.
    if user is not None and not user.is_active:
        raise ExternalSyncRejected("account_disabled", "User account is disabled", user=user)

    # 3c) The display name an update would write, checked before anything on
    # the account changes: the caller's failure row commits this session.
    display_name = result.display_name
    if user is not None and provider.auto_update_users and display_name:
        # RADIUS / TACACS+ send the typed name as the display name: write the
        # account's own spelling, not this sign-in's.
        if name_keyed and person_key(display_name) == person_key(user.username):
            display_name = user.username
        if display_name != user.display_name and not _fits(display_name, User.display_name):
            raise _unusable("display name", User.display_name, user)

    # 4) Create or refresh.
    if user is None:
        if not provider.auto_create_users:
            raise ExternalSyncRejected(
                "auto_create_disabled",
                "Provider does not permit auto-creating users",
            )
        # Checked only where it is about to be stored: an account that
        # already exists signs in whatever its name has become upstream.
        if not _fits(username, User.username):
            raise _unusable("user name", User.username, None)
        display_name = result.display_name or username
        if not _fits(display_name, User.display_name):
            raise _unusable("display name", User.display_name, None)
        email = _usable_email(result.email, provider, username)
        if await _email_held_elsewhere(db, email):
            logger.warning(
                "external_user_email_in_use",
                username=username,
                provider=provider.name,
                detail="provisioned without an email: another account holds it",
            )
            email = ""
        user = User(
            username=username,
            email=email,
            display_name=display_name,
            hashed_password=None,
            auth_source=auth_source,
            auth_provider_id=provider.id,
            external_id=key,
            is_active=True,
            is_superadmin=False,
            force_password_change=False,
        )
        db.add(user)
        await db.flush()
        logger.info(
            "external_user_provisioned",
            username=user.username,
            auth_source=auth_source,
            provider=provider.name,
            external_id=key[:80],
        )
    else:
        # A RADIUS / TACACS+ account keeps the spelling it has stored: the
        # one typed this time names the same person, and a release that
        # compares exactly must still find it.
        if name_keyed and user.external_id and person_key(user.external_id) == person_key(key):
            key = user.external_id
        if user.auth_provider_id != provider.id or user.external_id != key:
            logger.info(
                "external_user_linked",
                username=user.username,
                provider=provider.name,
                external_id=key[:80],
            )
        user.auth_provider_id = provider.id
        user.auth_source = auth_source
        user.external_id = key
        if provider.auto_update_users:
            new_email = _usable_email(result.email, provider, user.username)
            if new_email and user.email != new_email:
                if await _email_held_elsewhere(db, new_email, exclude_id=user.id):
                    logger.warning(
                        "external_user_email_in_use",
                        username=user.username,
                        provider=provider.name,
                        detail="email not updated: another account holds it",
                    )
                else:
                    user.email = new_email
            if display_name and user.display_name != display_name:
                user.display_name = display_name

    # 5) Replace group membership with the mapped set. A tenant-bound group
    # confines its members, so one that no mapping of this provider names was
    # added by hand and is kept: a sign-in must not lift it. One a mapping does
    # name follows the directory.
    # SQLAlchemy's collection setter computes a diff against the currently
    # loaded collection, which triggers a lazy-load if we haven't touched
    # `user.groups` yet. Under an AsyncSession that lazy-load raises
    # MissingGreenlet. `awaitable_attrs` is the async-safe way to force the
    # load in an await-context; after this, the plain assignment is safe.
    await user.awaitable_attrs.groups
    bound = [g for g in user.groups if g.tenant_id is not None]
    if bound:
        mapped = set(
            await db.scalars(
                select(AuthGroupMapping.internal_group_id).where(
                    AuthGroupMapping.provider_id == provider.id
                )
            )
        )
        bound = [g for g in bound if g.id not in mapped]
    user.groups = groups + bound

    return user
