"""Active block-sync reconciler (#601).

Target-driven convergence: for every *armed* target (an OPNsense router
or a UniFi controller with ``block_sync_enabled=True``), push the
applicable ``network_block`` desired-state onto the device and lift any
block that has been disabled / expired / deleted.

Convergence is non-destructive on the device: SpatiumDDI only removes
IPs / MACs it added (tracked via ``network_block_push`` rows). It never
touches alias members / blocked clients it doesn't own. Active blocks
that are somehow missing from the device (operator removed them by hand)
are re-pushed — the block set is the source of truth (NN#4/#9).

* OPNsense — kind=``ip`` blocks → firewall table-alias membership. We
  read the current alias members so we can add only what's missing and
  reconfigure once.
* UniFi — kind=``mac`` blocks → ``block-sta`` / ``unblock-sta`` L2
  quarantine. No cheap "list blocked" read, so convergence is driven
  purely off push rows + the idempotent block/unblock commands.

Every push path is gated: the caller must ensure the ``security.block_sync``
feature module is on; the per-target ``block_sync_enabled`` master switch
is checked here; and a target with no write credentials is skipped with a
clear error (never a silent fall-back to read creds).
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Awaitable, Callable, Iterable
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.address_text import parse_address
from app.core.crypto import decrypt_str
from app.models.audit import AuditLog
from app.models.block_sync import NetworkBlock, NetworkBlockPush
from app.models.meraki import MerakiOrg
from app.models.opnsense import OPNsenseRouter
from app.models.panos import PANOSFirewall
from app.models.unifi import UnifiController
from app.services.meraki.client import MerakiClient, MerakiClientError
from app.services.opnsense.client import OPNsenseClient, OPNsenseClientError
from app.services.oui import normalize_mac_key
from app.services.panos.client import PANOSClient, PANOSClientError
from app.services.unifi.client import UnifiClient, UnifiClientConfig, UnifiClientError

# Re-assert cadence for the Meraki per-client policy (same rationale as UniFi:
# no cheap "list blocked" read, so a client an operator manually un-blocked in
# the Dashboard must be periodically re-asserted — the block set is the source
# of truth).
_MERAKI_REASSERT_SECONDS = 3600.0

# How often a UniFi block is re-asserted even when its push row is already
# "pushed". UniFi has no cheap "list blocked" read, so a MAC an operator
# manually unblocks on the controller would otherwise never be re-quarantined
# (the block set is the source of truth — #601 review). Re-issuing block-sta is
# idempotent; the window trades convergence latency for controller load.
_UNIFI_REASSERT_SECONDS = 3600.0

# Advisory-lock namespace of ``_begin_pass``. The two-int form keeps it apart from
# every other key in the tree.
_PASS_LOCK_NS = 0x424C4B53  # "BLKS"

# How long a pass waits for the one before it on the same target. The next sweep looks
# again, but none comes after a disarm, so a lift waits longer.
_PASS_WAIT_SECONDS = 60.0
_LIFT_WAIT_SECONDS = 900.0

_CLIENT_ERRORS = (OPNsenseClientError, UnifiClientError, PANOSClientError, MerakiClientError)

_Target = OPNsenseRouter | UnifiController | PANOSFirewall | MerakiOrg
# Takes a value (second) out of a place on the device (first).
_Take = Callable[[str, str], Awaitable[None]]
_ALIAS, _TAG, _SITE = "alias {}".format, "tag {}".format, "site {}".format

# What a UniFi controller answers when it does not have the site, or the client, any more.
_UNIFI_GONE = ("api.err.NoSiteContext", "api.err.Unknown")

_MERAKI_BY_HAND = "set its policy to Normal in the Meraki dashboard"
_MERAKI_NOT_FOUND = f"Meraki does not find the client there, {_MERAKI_BY_HAND}"
_MERAKI_UNSEEN = (
    "no network has seen this client in the last 31 days, so the block could not be lifted: "
    f"{_MERAKI_BY_HAND}"
)


def _audit_device_push(
    db: AsyncSession,
    target_kind: str,
    target_id: uuid.UUID,
    target_name: str,
    added: list[str],
    removed: list[str],
) -> None:
    """Audit the actual device mutation (NN#4). The reconciler runs from the
    Celery sweep / on-create task with no request user, so the row is attributed
    to the system with the applied add/remove diff captured in ``new_value``."""
    if not added and not removed:
        return
    db.add(
        AuditLog(
            user_id=None,
            user_display_name="system",
            auth_source="system",
            action="block_sync_push",
            resource_type="network_block_target",
            resource_id=str(target_id),
            resource_display=f"{target_kind}:{target_name}",
            new_value={"added": added, "removed": removed},
        )
    )


# ── Value + target helpers (shared by the router + the gated operation) ──


def normalize_block_value(kind: str, value: str) -> str:
    """Canonicalise a block value. Raises ``ValueError`` on bad input.

    ``ip`` → the string form of a parsed IP address; ``mac`` → the
    lowercase colon-separated 12-hex form UniFi + Kea both expect.
    """
    value = value.strip()
    if kind == "ip":
        return str(parse_address(value))
    if kind == "mac":
        key = normalize_mac_key(value)
        if key is None:
            raise ValueError(f"invalid MAC address: {value}")
        return ":".join(key[i : i + 2] for i in range(0, 12, 2))
    raise ValueError(f"invalid block kind: {kind}")


async def applicable_targets_for_kind(db: AsyncSession, kind: str) -> list[tuple[str, uuid.UUID]]:
    """Armed targets that consume a block of ``kind`` — OPNsense (firewall
    alias) for IPs, UniFi (L2 quarantine) for MACs.

    Ordered: an approval compares a text built from this list with the one
    of the request, and unordered rows change places whenever a reconcile
    writes to one (#7054)."""
    out: list[tuple[str, uuid.UUID]] = []
    if kind == "ip":
        rows = (
            (
                await db.execute(
                    select(OPNsenseRouter.id)
                    .where(OPNsenseRouter.block_sync_enabled.is_(True))
                    .order_by(OPNsenseRouter.id)
                )
            )
            .scalars()
            .all()
        )
        out.extend(("opnsense", rid) for rid in rows)
        panos_rows = (
            (
                await db.execute(
                    select(PANOSFirewall.id)
                    .where(PANOSFirewall.block_sync_enabled.is_(True))
                    .order_by(PANOSFirewall.id)
                )
            )
            .scalars()
            .all()
        )
        out.extend(("paloalto", pid) for pid in panos_rows)
    elif kind == "mac":
        rows = (
            (
                await db.execute(
                    select(UnifiController.id)
                    .where(UnifiController.block_sync_enabled.is_(True))
                    .order_by(UnifiController.id)
                )
            )
            .scalars()
            .all()
        )
        out.extend(("unifi", cid) for cid in rows)
        meraki_rows = (
            (
                await db.execute(
                    select(MerakiOrg.id)
                    .where(MerakiOrg.block_sync_enabled.is_(True))
                    .order_by(MerakiOrg.id)
                )
            )
            .scalars()
            .all()
        )
        out.extend(("meraki", mid) for mid in meraki_rows)
    return out


# ── Result / diff shapes ─────────────────────────────────────────────


@dataclass
class TargetDiff:
    """What a reconcile pass *would* change on one target (preview)."""

    target_kind: str  # "opnsense" | "unifi" | "paloalto" | "meraki"
    target_id: uuid.UUID
    target_name: str
    to_add: list[str] = field(default_factory=list)  # values to push
    to_remove: list[str] = field(default_factory=list)  # values to lift
    # Populated when the target can't be previewed/pushed (creds missing,
    # not armed, device unreachable). A non-empty error means no changes.
    error: str | None = None

    def is_noop(self) -> bool:
        return not self.to_add and not self.to_remove


@dataclass
class BlockSyncSummary:
    target_kind: str
    target_id: uuid.UUID
    target_name: str
    ok: bool = True
    error: str | None = None
    added: int = 0
    removed: int = 0
    errors: int = 0


# ── Helpers ──────────────────────────────────────────────────────────


def block_is_active(block: NetworkBlock, now: datetime) -> bool:
    """A block should be enforced iff it is enabled and not past its
    optional ``expires_at``."""
    if not block.enabled:
        return False
    if block.expires_at is not None and block.expires_at <= now:
        return False
    return True


async def _load_blocks(db: AsyncSession, kind: str) -> list[NetworkBlock]:
    blocks = select(NetworkBlock).where(NetworkBlock.kind == kind)
    blocks = blocks.execution_options(populate_existing=True)
    return list((await db.execute(blocks)).scalars().all())


async def _begin_pass(db: AsyncSession, target: _Target, wait: float | None = None) -> bool:
    """One pass at a time for a target, with its settings as they are now. A second one
    beside it would not know what the first has just put there, or where (#6990).

    The turn ends with the next commit. False when the pass before it takes too long."""
    lock = select(func.pg_try_advisory_xact_lock(_PASS_LOCK_NS, func.hashtext(str(target.id))))
    until = time.monotonic() + (_PASS_WAIT_SECONDS if wait is None else wait)
    while not await db.scalar(lock):
        if time.monotonic() > until:
            return False
        await asyncio.sleep(0.5)
    await db.refresh(target)
    return True


async def _load_pushes(
    db: AsyncSession, target_kind: str, target_id: uuid.UUID, here: str | None = None
) -> dict[uuid.UUID, NetworkBlockPush]:
    """Existing push rows for this target, keyed by ``block_id``. A pass gives ``here``,
    the place that is set now: it goes on the rows of a worker of the version before.
    OPNsense does not: ``_note_first`` does it there, once the alias was found."""
    rows = (
        (
            await db.execute(
                select(NetworkBlockPush)
                .where(
                    NetworkBlockPush.target_kind == target_kind,
                    NetworkBlockPush.target_id == target_id,
                )
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    for r in rows:
        if here is not None and r.places is None and r.last_pushed_at is not None:
            r.places = [here]
    return {r.block_id: r for r in rows}


# ── Where a value is on the device (#6990) ───────────────────────────
#
# A push row keeps the place its value was put in: the alias, the tag or the site
# that was set then, or the networks of Meraki. It comes off from there, whatever
# the target is set to by now. What the device does not have any more counts as
# taken off; anything else it refuses stays on the row, and the next pass tries again.
# No place on a row: the value was there before the block, so a lift leaves it (#6991).


async def _note_first(
    db: AsyncSession,
    target_kind: str,
    target_id: uuid.UUID,
    active: Iterable[NetworkBlock],
    pushes: dict[uuid.UUID, NetworkBlockPush],
    here: str,
    held: set[str],
) -> bool:
    """Write down what this pass will put on the device, before it does (#6991).

    A value that is there and on no row was put there by somebody else. So one of ours
    has to be on a row by the time the device has it, also when the worker stops half
    way. Commits when there is something to write, and says so: that ends the turn that
    ``_begin_pass`` took."""
    noted = False
    for b in active:
        push = pushes.get(b.id)
        if push is None:
            push = NetworkBlockPush(
                block_id=b.id, target_kind=target_kind, target_id=target_id, places=[]
            )
            db.add(push)
            noted = True
        places = _places(push, here)
        if b.value not in held and here not in places:
            places = [*places, here]
        if places != push.places:
            push.places = places
            noted = True
    if noted:
        await db.commit()
    return noted


def _places(push: NetworkBlockPush, here: str) -> list[str]:
    """The places of a row. A row without them points at ``here``, the place set now."""
    return [here] if push.places is None else push.places


def _elsewhere(push: NetworkBlockPush | None, here: str) -> list[str]:
    """The places a value has to leave, as another one is set now."""
    return [p for p in (push.places if push is not None else None) or () if p != here]


def _to_lift(
    pushes: dict[uuid.UUID, NetworkBlockPush],
    blocks: dict[uuid.UUID, NetworkBlock],
    now: datetime,
) -> list[tuple[NetworkBlockPush, NetworkBlock | None]]:
    """The rows whose block is lifted, has run out or is gone."""
    rows = [(push, blocks.get(bid)) for bid, push in pushes.items()]
    return [(push, b) for push, b in rows if b is None or not block_is_active(b, now)]


def _would_remove(
    pushes: dict[uuid.UUID, NetworkBlockPush],
    blocks: dict[uuid.UUID, NetworkBlock],
    now: datetime,
    here: str,
) -> list[str]:
    """What a pass would take off the device, for a preview."""
    out: list[str] = []
    for bid, push in pushes.items():
        b = blocks.get(bid)
        if b is not None and block_is_active(b, now):
            out.extend(_named(b.value, place, here) for place in _elsewhere(push, here))
        elif push.places != []:
            out.append(push_value_hint(push, b))
    return out


def _named(value: str, place: str, here: str) -> str:
    """A value that was taken off, with the place when that is not the one set now."""
    return value if place == here else f"{value} ({place})"


def _unanswered(exc: Exception) -> bool:
    """The device was not reached, or its answer did not come. So it did not say no."""
    return isinstance(exc.__cause__, httpx.TransportError)


async def _take_from(
    value: str,
    places: Iterable[str],
    take: _Take,
    called: Callable[[str], str],
    *,
    disarm: bool = False,
) -> dict[str, str]:
    """Take a value out of ``places``. Returns the ones it is still in, with the reason.

    A ``disarm`` ends at the first call without an answer: it has every value of the
    target to lift, and each call would wait its 20 seconds. A pass goes on, so that the
    blocks that are in force get their turn."""
    stuck: dict[str, str] = {}
    for place in places:
        try:
            await take(place, value)
        except _CLIENT_ERRORS as exc:
            if disarm and _unanswered(exc):
                raise
            stuck[place] = f"could not be lifted from {called(place)}: {exc}"
    return stuck


async def _lift(
    db: AsyncSession,
    summary: BlockSyncSummary,
    rows: Iterable[tuple[NetworkBlockPush, NetworkBlock | None]],
    here: str,
    take: _Take,
    called: Callable[[str], str],
    *,
    disarm: bool = False,
) -> None:
    """Take values off the device, each from where it was put. A row goes when its value
    is gone from everywhere."""
    for push, b in rows:
        if b is not None:
            if push.places is None and not here:
                continue  # not known where it was put, and no name is set to look in
            stuck = await _take_from(b.value, _places(push, here), take, called, disarm=disarm)
            if stuck:
                push.places = list(stuck)
                push.push_status = "error"
                push.last_error = "; ".join(stuck.values())
                summary.errors += 1
                continue
        await db.delete(push)
        summary.removed += 1


# ── OPNsense ─────────────────────────────────────────────────────────


def _opnsense_client(router: OPNsenseRouter) -> OPNsenseClient:
    secret = decrypt_str(router.block_sync_api_secret_encrypted)
    return OPNsenseClient(
        host=router.host,
        port=router.port,
        api_key=router.block_sync_api_key,
        api_secret=secret,
        verify_tls=router.verify_tls,
        ca_bundle_pem=router.ca_bundle_pem,
    )


async def _opnsense_held(client: OPNsenseClient, alias: str, listed: set[str]) -> set[str] | None:
    """What an alias holds, None when the firewall has no alias of that name.

    That one lists as empty, and so does an alias that is switched off, or that the
    firewall could not read. Then the settings of the alias count (#6991)."""
    if listed:
        return listed
    try:
        return await client.alias_content(alias)
    except OPNsenseClientError as exc:
        if exc.status_code != 404:
            raise
        return listed  # it does not know the question, and blocks have to go on


class _NoAliasError(OPNsenseClientError):
    """The firewall has no alias of the name that is set."""


async def _opnsense_read(client: OPNsenseClient, alias: str) -> tuple[set[str], set[str]]:
    """What the alias that is set lists, and what it holds.

    When the firewall has no such alias, the name is wrong, or the alias was renamed on
    one side so far. Nothing may be written down for that."""
    listed = set(await client.alias_list_addresses(alias))
    held = await _opnsense_held(client, alias, listed)
    if held is None:
        raise _NoAliasError(f"the firewall has no alias {alias}")
    return listed, held


async def _opnsense_members(client: OPNsenseClient, alias: str) -> set[str] | None:
    """What an alias holds, None when the firewall does not have it any more."""
    try:
        listed = set(await client.alias_list_addresses(alias))
    except OPNsenseClientError as exc:
        if exc.status_code == 404:
            return None
        raise
    return await _opnsense_held(client, alias, listed)


def _opnsense_take(
    client: OPNsenseClient, here: str, members: dict[str, set[str] | None], taken: list[str]
) -> _Take:
    """``members``: what each alias holds, read once."""

    async def take(alias: str, address: str) -> None:
        if alias not in members:
            members[alias] = await _opnsense_members(client, alias)
        held = members[alias]
        if held is None:
            return
        if address in held:
            await client.alias_delete_address(alias, address)
            taken.append(_named(address, alias, here))
        elif not held:  # empty, as far as the firewall can say: sent all the same, to be safe
            try:
                await client.alias_delete_address(alias, address)
            except OPNsenseClientError as exc:
                if _unanswered(exc):
                    raise

    return take


async def _opnsense_lift_elsewhere(
    db: AsyncSession,
    summary: BlockSyncSummary,
    client: OPNsenseClient,
    rows: Iterable[tuple[NetworkBlockPush, NetworkBlock | None]],
    here: str,
    taken: list[str],
) -> None:
    """Lift what has ended while the firewall has no alias ``here`` (#6991).

    Only out of an alias that is there. One that is gone too may have been renamed, with
    the address in it, so a row that names it waits until the name is right."""
    lists: dict[str, set[str] | None] = {here: None}
    there: list[tuple[NetworkBlockPush, NetworkBlock | None]] = []
    for push, b in rows:
        places = _places(push, here)
        for alias in places:
            if alias not in lists:
                lists[alias] = await _opnsense_members(client, alias)
        if all(lists[alias] is not None for alias in places):
            there.append((push, b))
    await _lift(db, summary, there, here, _opnsense_take(client, here, lists, taken), _ALIAS)
    if taken:
        await client.alias_reconfigure()


async def _opnsense_has(client: OPNsenseClient, alias: str) -> bool:
    """Whether the firewall has an alias of that name. One that does not know the question
    counts as having it: blocks have to go on, and an entry stays the administrator's."""
    try:
        return await client.alias_exists(alias)
    except OPNsenseClientError as exc:
        if exc.status_code != 404:
            raise
        return True


async def _opnsense_renamed(
    client: OPNsenseClient,
    here: str,
    held: set[str],
    pushes: dict[uuid.UUID, NetworkBlockPush],
    blocks: dict[uuid.UUID, NetworkBlock],
) -> None:
    """An alias that was renamed on the firewall took our addresses along. So when the one
    that an address was put in is gone, and ``here`` has the address, it is the one we put."""
    there: dict[str, bool] = {}
    for bid, push in pushes.items():
        if bid not in blocks or blocks[bid].value not in held:
            continue
        before = _elsewhere(push, here)
        for alias in before:
            if alias not in there:
                there[alias] = await _opnsense_has(client, alias)
        left = [alias for alias in before if there[alias]]
        if left != before:
            push.places = [*left, here]


def opnsense_config_error(router: OPNsenseRouter) -> str | None:
    if not router.block_sync_enabled:
        return "block sync not armed on this target"
    if not router.block_alias_name.strip():
        return "no firewall alias configured (block_alias_name)"
    if not router.block_sync_api_key.strip() or not router.block_sync_api_secret_encrypted:
        return "write-scoped credentials not configured"
    return None


async def preview_opnsense(
    db: AsyncSession, router: OPNsenseRouter, *, read_device: bool = True
) -> TargetDiff:
    """Compute the add/remove diff for one OPNsense target without pushing."""
    diff = TargetDiff(target_kind="opnsense", target_id=router.id, target_name=router.name)
    cfg_err = opnsense_config_error(router)
    if cfg_err:
        diff.error = cfg_err
        return diff

    now = datetime.now(UTC)
    blocks = await _load_blocks(db, "ip")
    active = {b.value for b in blocks if block_is_active(b, now)}
    pushes = await _load_pushes(db, "opnsense", router.id)
    block_by_id = {b.id: b for b in blocks}

    # Values we currently own on this target (pushed / pending / error).
    owned = {block_by_id[bid].value for bid in pushes if bid in block_by_id}
    diff.to_remove = _would_remove(pushes, block_by_id, now, router.block_alias_name.strip())

    on_device: set[str] = set()
    if read_device:
        try:
            async with _opnsense_client(router) as client:
                on_device, _held = await _opnsense_read(client, router.block_alias_name.strip())
        except OPNsenseClientError as exc:
            diff.error = f"cannot read alias: {exc}"
            return diff

    # Add: active value not yet owned, OR owned-but-missing-from-device.
    for value in sorted(active):
        if value not in owned or (read_device and value not in on_device):
            diff.to_add.append(value)

    return diff


def push_value_hint(push: NetworkBlockPush, block: NetworkBlock | None) -> str:
    """Best-effort value for a to-remove entry (the block row may be gone)."""
    if block is not None:
        return block.value
    return f"<block {push.block_id}>"


async def reconcile_opnsense(db: AsyncSession, router: OPNsenseRouter) -> BlockSyncSummary:
    """Push the OPNsense target to match desired state. Commits push-row
    changes; the caller commits the target's timestamp fields."""
    summary = BlockSyncSummary(target_kind="opnsense", target_id=router.id, target_name=router.name)
    cfg_err = opnsense_config_error(router)
    if cfg_err:
        summary.ok = False
        summary.error = cfg_err
        router.last_block_sync_error = cfg_err
        return summary

    if not await _begin_pass(db, router) or not router.block_sync_enabled:
        return summary  # the pass before is still at work, or a disarm came first
    now = datetime.now(UTC)
    alias = router.block_alias_name.strip()
    blocks = await _load_blocks(db, "ip")
    block_by_id = {b.id: b for b in blocks}
    active_blocks = [b for b in blocks if block_is_active(b, now)]
    pushes = await _load_pushes(db, "opnsense", router.id)

    added_vals: list[str] = []
    removed_vals: list[str] = []
    # Blocks whose membership is (re)asserted this pass but whose push row must
    # not be marked "pushed" until reconfigure actually loads the ruleset — so a
    # failed reconfigure never reports a block as converged (#601 review #6).
    # The text is what it could not leave, when the target had another alias before.
    to_confirm: list[tuple[NetworkBlock, NetworkBlockPush | None, str | None]] = []
    try:
        async with _opnsense_client(router) as client:
            try:
                on_device, held = await _opnsense_read(client, alias)
            except _NoAliasError:
                ended = _to_lift(pushes, block_by_id, now)
                with suppress(OPNsenseClientError):  # the name is what has to be put right
                    await _opnsense_lift_elsewhere(db, summary, client, ended, alias, removed_vals)
                raise
            await _opnsense_renamed(client, alias, held, pushes, block_by_id)
            if await _note_first(db, "opnsense", router.id, active_blocks, pushes, alias, held):
                return await reconcile_opnsense(db, router)  # from the start, in a new turn
            take = _opnsense_take(client, alias, {alias: held}, removed_vals)

            # Lift blocks that are no longer active (or whose row is gone).
            await _lift(db, summary, _to_lift(pushes, block_by_id, now), alias, take, _ALIAS)

            # Add / re-assert active blocks.
            for b in active_blocks:
                push = pushes.get(b.id)
                confirmed = push is not None and push.push_status == "pushed"
                theirs = push is not None and push.places == []
                on_dev = b.value in (held if theirs else on_device)
                if confirmed and on_dev and not _elsewhere(push, alias):
                    continue  # already converged
                try:
                    if not on_dev:
                        await client.alias_add_address(alias, b.value)
                        added_vals.append(b.value)
                        summary.added += 1
                    # In the new alias by now, so it can leave the one before.
                    stuck = await _leave(push, b.value, alias, take, _ALIAS)
                    # Defer marking "pushed" until reconfigure succeeds below.
                    to_confirm.append((b, push, stuck))
                except OPNsenseClientError as exc:
                    _upsert_push(
                        db, push, b.id, "opnsense", router.id, now, status="error", error=str(exc)
                    )
                    summary.errors += 1

            # Reconfigure applies both removals and adds. Run it whenever
            # something changed OR there are memberships awaiting confirmation
            # (the latter covers retrying a prior pass whose reconfigure failed
            # while the IP already sits in the alias table).
            if added_vals or removed_vals or to_confirm:
                try:
                    await client.alias_reconfigure()
                except OPNsenseClientError as exc:
                    # The ruleset was NOT reloaded — do not claim these as
                    # pushed; mark them errored so the next sweep retries.
                    for b, push, _stuck in to_confirm:
                        _upsert_push(
                            db,
                            push,
                            b.id,
                            "opnsense",
                            router.id,
                            now,
                            status="error",
                            error=f"reconfigure failed: {exc}",
                        )
                    summary.errors += len(to_confirm)
                    summary.ok = False
                    summary.error = str(exc)
                    router.last_block_sync_error = f"reconfigure failed: {exc}"
                    router.last_block_sync_at = now
                    return summary

            # Reconfigure succeeded (or nothing to apply) — confirm pushes.
            for b, push, stuck in to_confirm:
                _confirm(db, summary, push, b.id, "opnsense", router.id, now, stuck)
    except OPNsenseClientError as exc:
        summary.ok = False
        summary.error = str(exc)
        router.last_block_sync_error = str(exc)
        _audit_device_push(db, "opnsense", router.id, router.name, added_vals, removed_vals)
        return summary

    router.last_block_sync_at = now
    router.last_block_sync_error = (
        None if summary.errors == 0 else f"{summary.errors} push error(s)"
    )
    summary.ok = summary.errors == 0
    _audit_device_push(db, "opnsense", router.id, router.name, added_vals, removed_vals)
    return summary


# ── UniFi ────────────────────────────────────────────────────────────


def _unifi_client(controller: UnifiController) -> UnifiClient:
    kind = controller.block_sync_auth_kind or "api_key"
    api_key = (
        decrypt_str(controller.block_sync_api_key_encrypted)
        if controller.block_sync_api_key_encrypted
        else ""
    )
    username = (
        decrypt_str(controller.block_sync_username_encrypted)
        if controller.block_sync_username_encrypted
        else ""
    )
    password = (
        decrypt_str(controller.block_sync_password_encrypted)
        if controller.block_sync_password_encrypted
        else ""
    )
    return UnifiClient(
        UnifiClientConfig(
            mode=controller.mode,
            host=controller.host,
            port=controller.port,
            cloud_host_id=controller.cloud_host_id,
            verify_tls=controller.verify_tls,
            ca_bundle_pem=controller.ca_bundle_pem or "",
            auth_kind=kind,
            api_key=api_key,
            username=username,
            password=password,
        )
    )


def unifi_config_error(controller: UnifiController) -> str | None:
    if not controller.block_sync_enabled:
        return "block sync not armed on this target"
    kind = controller.block_sync_auth_kind or "api_key"
    if kind == "api_key" and not controller.block_sync_api_key_encrypted:
        return "write-scoped API key not configured"
    if kind == "user_password" and not (
        controller.block_sync_username_encrypted and controller.block_sync_password_encrypted
    ):
        return "write-scoped admin username/password not configured"
    if kind == "user_password" and controller.mode == "cloud":
        return "cloud controllers require an API key for block sync"
    return None


def _unifi_site(controller: UnifiController) -> str:
    return (controller.block_sync_site or "default").strip() or "default"


def _unifi_take(client: UnifiClient, here: str, taken: list[str]) -> _Take:
    async def take(site: str, mac: str) -> None:
        try:
            await client.unblock_client(site, mac)
        except UnifiClientError as exc:
            if not any(code in str(exc) for code in _UNIFI_GONE):
                raise
        else:
            taken.append(_named(mac, site, here))

    return take


async def preview_unifi(db: AsyncSession, controller: UnifiController) -> TargetDiff:
    """Compute the add/remove diff for one UniFi target (push-row driven —
    the controller has no cheap 'list blocked' read)."""
    diff = TargetDiff(target_kind="unifi", target_id=controller.id, target_name=controller.name)
    cfg_err = unifi_config_error(controller)
    if cfg_err:
        diff.error = cfg_err
        return diff

    now = datetime.now(UTC)
    blocks = await _load_blocks(db, "mac")
    block_by_id = {b.id: b for b in blocks}
    pushes = await _load_pushes(db, "unifi", controller.id)
    owned = {block_by_id[bid].value for bid in pushes if bid in block_by_id}
    site = _unifi_site(controller)

    for b in blocks:
        if block_is_active(b, now) and (
            b.value not in owned
            or pushes[b.id].push_status != "pushed"
            or site not in _places(pushes[b.id], site)
        ):
            diff.to_add.append(b.value)
    diff.to_remove = _would_remove(pushes, block_by_id, now, site)
    return diff


async def reconcile_unifi(db: AsyncSession, controller: UnifiController) -> BlockSyncSummary:
    summary = BlockSyncSummary(
        target_kind="unifi", target_id=controller.id, target_name=controller.name
    )
    cfg_err = unifi_config_error(controller)
    if cfg_err:
        summary.ok = False
        summary.error = cfg_err
        controller.last_block_sync_error = cfg_err
        return summary

    if not await _begin_pass(db, controller) or not controller.block_sync_enabled:
        return summary  # the pass before is still at work, or a disarm came first
    now = datetime.now(UTC)
    site = _unifi_site(controller)
    blocks = await _load_blocks(db, "mac")
    block_by_id = {b.id: b for b in blocks}
    active_blocks = [b for b in blocks if block_is_active(b, now)]
    pushes = await _load_pushes(db, "unifi", controller.id, site)
    added_vals: list[str] = []
    removed_vals: list[str] = []

    try:
        async with _unifi_client(controller) as client:
            take = _unifi_take(client, site, removed_vals)
            # Lift.
            await _lift(db, summary, _to_lift(pushes, block_by_id, now), site, take, _SITE)

            # (Re)assert active blocks. block-sta is idempotent; because UniFi
            # has no "list blocked" read, a MAC an operator manually unblocked
            # on the controller must be periodically re-asserted or it silently
            # stays un-quarantined while we report converged (#601 review #9).
            for b in active_blocks:
                push = pushes.get(b.id)
                is_pushed = push is not None and push.push_status == "pushed"
                stale = (
                    push is None
                    or push.last_pushed_at is None
                    or (now - push.last_pushed_at).total_seconds() >= _UNIFI_REASSERT_SECONDS
                )
                if is_pushed and not stale and not _elsewhere(push, site):
                    continue
                new = push is None or push.last_pushed_at is None or site not in (push.places or ())
                try:
                    await client.block_client(site, b.value)
                    # Blocked on the new site by now, so it can leave the one before.
                    stuck = await _leave(push, b.value, site, take, _SITE)
                    _confirm(db, summary, push, b.id, "unifi", controller.id, now, stuck, site)
                    if new:
                        added_vals.append(b.value)
                        summary.added += 1
                except UnifiClientError as exc:
                    _upsert_push(
                        db,
                        push,
                        b.id,
                        "unifi",
                        controller.id,
                        now,
                        status="error",
                        error=str(exc),
                        # Without an answer it can be blocked there, so a lift has to go there.
                        place=site if _unanswered(exc) else None,
                    )
                    summary.errors += 1
    except UnifiClientError as exc:
        summary.ok = False
        summary.error = str(exc)
        controller.last_block_sync_error = str(exc)
        return summary

    controller.last_block_sync_at = now
    controller.last_block_sync_error = (
        None if summary.errors == 0 else f"{summary.errors} push error(s)"
    )
    summary.ok = summary.errors == 0
    _audit_device_push(db, "unifi", controller.id, controller.name, added_vals, removed_vals)
    return summary


# ── Palo Alto PAN-OS (Dynamic Address Group tag register, #605) ──────
#
# kind=``ip`` blocks → an ``IP → tag`` User-ID registration (no policy commit).
# The operator pre-creates a Dynamic Address Group whose match is the target's
# ``block_tag_name``; registering the tag enforces the block near-instantly.
# Convergence reads current registered IPs for the tag (``show object
# registered-ip tag <t>``) so we add only what's missing and remove only what
# we own — never diff against a bad-empty set (NN#5).


def _panos_client(fw: PANOSFirewall) -> PANOSClient:
    key = decrypt_str(fw.block_sync_api_key_encrypted)
    return PANOSClient(
        host=fw.host,
        port=fw.port,
        api_key=key,
        api_version=fw.api_version,
        is_panorama=fw.is_panorama,
        vsys=fw.vsys,
        device_group=fw.device_group,
        verify_tls=fw.verify_tls,
        ca_bundle_pem=fw.ca_bundle_pem,
    )


def _panos_take(
    client: PANOSClient, here: str, members: dict[str, set[str]], taken: list[str]
) -> _Take:
    """``members``: the addresses that carry each tag, read once."""

    async def take(tag: str, address: str) -> None:
        if tag not in members:
            members[tag] = {r.ip for r in await client.list_registered_ips(tag)}
        if address in members[tag]:
            await client.unregister_ip_tag(address, tag)
            taken.append(_named(address, tag, here))

    return take


def panos_config_error(fw: PANOSFirewall) -> str | None:
    if not fw.block_sync_enabled:
        return "block sync not armed on this target"
    if fw.is_panorama:
        # User-ID tag registration targets a firewall vsys, not Panorama.
        return "DAG enforcement requires a standalone firewall (vsys), not a Panorama target"
    if not fw.block_tag_name.strip():
        return "no DAG tag configured (block_tag_name)"
    if not fw.block_sync_api_key_encrypted:
        return "User-ID write-scoped API key not configured"
    return None


async def preview_panos(
    db: AsyncSession, fw: PANOSFirewall, *, read_device: bool = True
) -> TargetDiff:
    diff = TargetDiff(target_kind="paloalto", target_id=fw.id, target_name=fw.name)
    cfg_err = panos_config_error(fw)
    if cfg_err:
        diff.error = cfg_err
        return diff

    now = datetime.now(UTC)
    blocks = await _load_blocks(db, "ip")
    active = {b.value for b in blocks if block_is_active(b, now)}
    pushes = await _load_pushes(db, "paloalto", fw.id)
    block_by_id = {b.id: b for b in blocks}

    owned = {block_by_id[bid].value for bid in pushes if bid in block_by_id}
    diff.to_remove = _would_remove(pushes, block_by_id, now, fw.block_tag_name.strip())

    on_device: set[str] = set()
    if read_device:
        try:
            async with _panos_client(fw) as client:
                regs = await client.list_registered_ips(fw.block_tag_name.strip())
                on_device = {r.ip for r in regs}
        except PANOSClientError as exc:
            diff.error = f"cannot read registered IPs: {exc}"
            return diff

    for value in sorted(active):
        if value not in owned or (read_device and value not in on_device):
            diff.to_add.append(value)
    return diff


async def reconcile_panos(db: AsyncSession, fw: PANOSFirewall) -> BlockSyncSummary:
    """Push the PAN-OS target to match desired state: register active IP blocks
    as ``IP → tag`` and unregister lifted/expired/deleted ones. Commits push-row
    changes; the caller commits the target's timestamp fields."""
    summary = BlockSyncSummary(target_kind="paloalto", target_id=fw.id, target_name=fw.name)
    cfg_err = panos_config_error(fw)
    if cfg_err:
        summary.ok = False
        summary.error = cfg_err
        fw.last_block_sync_error = cfg_err
        return summary

    if not await _begin_pass(db, fw) or not fw.block_sync_enabled:
        return summary  # the pass before is still at work, or a disarm came first
    now = datetime.now(UTC)
    tag = fw.block_tag_name.strip()
    blocks = await _load_blocks(db, "ip")
    block_by_id = {b.id: b for b in blocks}
    active_blocks = [b for b in blocks if block_is_active(b, now)]
    pushes = await _load_pushes(db, "paloalto", fw.id, tag)
    added_vals: list[str] = []
    removed_vals: list[str] = []

    try:
        async with _panos_client(fw) as client:
            regs = await client.list_registered_ips(tag)
            on_device = {r.ip for r in regs}
            if await _note_first(db, "paloalto", fw.id, active_blocks, pushes, tag, on_device):
                return await reconcile_panos(db, fw)  # from the start, in a new turn
            take = _panos_take(client, tag, {tag: on_device}, removed_vals)

            # Unregister blocks that are no longer active (or whose row is gone).
            await _lift(db, summary, _to_lift(pushes, block_by_id, now), tag, take, _TAG)

            # Register / re-assert active blocks.
            for b in active_blocks:
                push = pushes.get(b.id)
                confirmed = push is not None and push.push_status == "pushed"
                on_dev = b.value in on_device
                if confirmed and on_dev and not _elsewhere(push, tag):
                    continue
                try:
                    if not on_dev:
                        await client.register_ip_tag(b.value, tag)
                        added_vals.append(b.value)
                        summary.added += 1
                    # It carries the new tag by now, so it can lose the one before.
                    stuck = await _leave(push, b.value, tag, take, _TAG)
                    _confirm(db, summary, push, b.id, "paloalto", fw.id, now, stuck)
                except PANOSClientError as exc:
                    _upsert_push(
                        db, push, b.id, "paloalto", fw.id, now, status="error", error=str(exc)
                    )
                    summary.errors += 1
    except PANOSClientError as exc:
        summary.ok = False
        summary.error = str(exc)
        fw.last_block_sync_error = str(exc)
        return summary

    fw.last_block_sync_at = now
    fw.last_block_sync_error = None if summary.errors == 0 else f"{summary.errors} push error(s)"
    summary.ok = summary.errors == 0
    _audit_device_push(db, "paloalto", fw.id, fw.name, added_vals, removed_vals)
    return summary


# ── Cisco Meraki (per-client Blocked device policy, #606) ────────────
#
# kind=``mac`` blocks → the client's ``devicePolicy`` set to the org's
# ``block_policy_name`` (the Meraki built-in ``Blocked``) via the Dashboard
# API. The cloud applies it immediately (no on-prem deploy). Like UniFi there
# is no cheap "list blocked" read, so convergence is push-row driven with a
# periodic re-assert. A policy holds in one network, and each network has a client of
# its own for a MAC, so a block goes into every one that knows the MAC (#6992).


def _meraki_client(org: MerakiOrg) -> MerakiClient:
    key = decrypt_str(org.block_sync_api_key_encrypted)
    return MerakiClient(
        api_key=key,
        org_id=org.org_id.strip(),
        base_url=org.base_url or "https://api.meraki.com/api/v1",
        verify_tls=True,
    )


def meraki_config_error(org: MerakiOrg) -> str | None:
    if not org.block_sync_enabled:
        return "block sync not armed on this target"
    if not org.org_id.strip():
        return "no organization id configured"
    if not org.block_sync_api_key_encrypted:
        return "write-scoped Dashboard API key not configured"
    return None


async def _meraki_find(
    client: MerakiClient,
    networks: list,
    mac: str,
    unasked: dict[str, str],
    *,
    disarm: bool = False,
) -> list[str]:
    """A place, ``<network>/<client>``, for every network that knows a MAC address. A
    network that could not be asked goes into ``unasked`` with the reason, and is not
    asked again in this pass. ``disarm``: see ``_take_from``."""
    places: list[str] = []
    for net in networks:
        if net.id in unasked:
            continue
        try:
            client_id = await client.find_client(net.id, mac)
        except MerakiClientError as exc:
            if disarm and _unanswered(exc):
                raise
            unasked[net.id] = f"could not ask network {net.name or net.id}: {exc}"
            continue
        if client_id is not None:
            places.append(f"{net.id}/{client_id}")
    return places


async def _meraki_block(
    client: MerakiClient,
    networks: list,
    mac: str,
    policy: str,
    before: list[str],
    unasked: dict[str, str],
) -> tuple[list[str], list[str], list[str]]:
    """Set the policy in every network that knows a client, and where it was set
    ``before``. Returns the places a lift has to go to, the ones that took the policy in
    this pass, and what went wrong."""
    names = {net.id: net.name or net.id for net in networks}
    found = await _meraki_find(client, networks, mac, unasked)
    places, took, wrong = list(before), [], []
    for place in [*found, *(p for p in before if p not in found)]:
        net_id, _, client_id = place.partition("/")
        if net_id not in names:
            continue  # not a network of this target any more; the lift still goes there
        try:
            await client.set_client_policy(net_id, client_id, policy)
            took.append(place)
        except MerakiClientError as exc:
            if exc.status_code == 404 and place not in found:
                continue  # not found there for now, and the lift still goes there
            wrong.append(f"not blocked in network {names[net_id]}: {exc}")
            if exc.status_code is not None and exc.status_code < 500:
                continue  # a plain no; without an answer the policy may be set
        if place not in places:
            places.append(place)
    return places, took, wrong


async def _meraki_lift(
    db: AsyncSession,
    summary: BlockSyncSummary,
    rows: Iterable[tuple[NetworkBlockPush, NetworkBlock | None]],
    client: MerakiClient,
    networks: list,
    unasked: dict[str, str],
    taken: list[str],
    *,
    disarm: bool = False,
) -> None:
    """Set the clients back to Normal, each in the networks where it was blocked."""
    names = {net.id: net.name or net.id for net in networks}

    async def take(place: str, mac: str) -> None:
        net_id, _, client_id = place.partition("/")
        try:
            await client.set_client_policy(net_id, client_id, "Normal")
        except MerakiClientError as exc:
            if exc.status_code != 404:
                raise
            # The network is gone, or it only does not find the client. That one can still
            # be blocked there, for the day it turns up again.
            if net_id in names or await client.network_exists(net_id):
                raise MerakiClientError(_MERAKI_NOT_FOUND, status_code=404) from exc
        else:
            if mac not in taken:
                taken.append(mac)

    def called(place: str) -> str:
        net_id = place.partition("/")[0]
        return f"network {names.get(net_id, net_id)}"

    known: list[tuple[NetworkBlockPush, NetworkBlock | None]] = []
    for push, b in rows:
        if b is None or push.places is not None:
            known.append((push, b))
            continue
        # Blocked by a version that did not keep where: every network that knows the client.
        places = await _meraki_find(client, networks, b.value, unasked, disarm=disarm)
        left = list(unasked.values())
        if not left and not places and push.last_pushed_at is not None:
            left = [_MERAKI_UNSEEN]
        if left:
            stuck = await _take_from(b.value, places, take, called, disarm=disarm)
            push.push_status = "error"
            push.last_error = "; ".join([*stuck.values(), *left])
            summary.errors += 1
        else:
            push.places = places
            known.append((push, b))
    await _lift(db, summary, known, "", take, called, disarm=disarm)


async def preview_meraki(db: AsyncSession, org: MerakiOrg) -> TargetDiff:
    """Compute the add/remove diff for one Meraki target (push-row driven — the
    Dashboard has no cheap 'list blocked' read)."""
    diff = TargetDiff(target_kind="meraki", target_id=org.id, target_name=org.name)
    cfg_err = meraki_config_error(org)
    if cfg_err:
        diff.error = cfg_err
        return diff

    now = datetime.now(UTC)
    blocks = await _load_blocks(db, "mac")
    block_by_id = {b.id: b for b in blocks}
    pushes = await _load_pushes(db, "meraki", org.id)
    owned = {block_by_id[bid].value for bid in pushes if bid in block_by_id}

    for b in blocks:
        if block_is_active(b, now) and (
            b.value not in owned or pushes[b.id].push_status != "pushed"
        ):
            diff.to_add.append(b.value)
    for bid, push in pushes.items():
        b = block_by_id.get(bid)
        if b is None or not block_is_active(b, now):
            diff.to_remove.append(push_value_hint(push, b))
    return diff


async def reconcile_meraki(db: AsyncSession, org: MerakiOrg) -> BlockSyncSummary:
    """Push the Meraki target to match desired state: set active MAC blocks'
    clients to the Blocked device policy and restore lifted/expired/deleted ones
    to Normal. Commits push-row changes; the caller commits the org's timestamp
    fields."""
    summary = BlockSyncSummary(target_kind="meraki", target_id=org.id, target_name=org.name)
    cfg_err = meraki_config_error(org)
    if cfg_err:
        summary.ok = False
        summary.error = cfg_err
        org.last_block_sync_error = cfg_err
        return summary

    if not await _begin_pass(db, org) or not org.block_sync_enabled:
        return summary  # the pass before is still at work, or a disarm came first
    now = datetime.now(UTC)
    policy = org.block_policy_name.strip() or "Blocked"
    blocks = await _load_blocks(db, "mac")
    block_by_id = {b.id: b for b in blocks}
    active_blocks = [b for b in blocks if block_is_active(b, now)]
    pushes = await _load_pushes(db, "meraki", org.id)
    added_vals: list[str] = []
    removed_vals: list[str] = []

    try:
        async with _meraki_client(org) as client:
            networks = await client.list_networks(list(org.network_ids or []))
            unasked: dict[str, str] = {}

            # Lift — restore lifted/expired/deleted blocks to Normal.
            ended = _to_lift(pushes, block_by_id, now)
            await _meraki_lift(db, summary, ended, client, networks, unasked, removed_vals)

            # (Re)assert active blocks. Periodic re-assert because Meraki has no
            # "list blocked" read (mirrors UniFi).
            for b in active_blocks:
                push = pushes.get(b.id)
                is_pushed = push is not None and push.push_status == "pushed"
                stale = (
                    push is None
                    or push.last_pushed_at is None
                    or (now - push.last_pushed_at).total_seconds() >= _MERAKI_REASSERT_SECONDS
                )
                if is_pushed and not stale:
                    continue
                before = list(push.places or ()) if push is not None else []
                places, took, wrong = await _meraki_block(
                    client, networks, b.value, policy, before, unasked
                )
                if not took and not wrong:
                    # The MAC isn't currently seen in any network — record a
                    # soft error so the operator knows it's not yet enforced;
                    # the next sweep retries (the device may reappear).
                    wrong = ["client not currently seen in any org network"]
                wrong += unasked.values()
                # Written to the audit log when a network has it that had it not.
                never = push is None or push.last_pushed_at is None
                if took and (never or not set(took) <= set(before)):
                    added_vals.append(b.value)
                    summary.added += 1
                status = "error" if wrong else "pushed"
                # NULL on a row of a version that did not keep where: it stays unknown
                # as long as no network knows the client.
                known = push is None or push.places is not None
                push = _upsert_push(
                    db, push, b.id, "meraki", org.id, now, status=status, error="; ".join(wrong)
                )
                if places or known:
                    push.places = places
                if took:
                    push.last_pushed_at = now
                summary.errors += bool(wrong)
    except MerakiClientError as exc:
        summary.ok = False
        summary.error = str(exc)
        org.last_block_sync_error = str(exc)
        return summary

    org.last_block_sync_at = now
    org.last_block_sync_error = None if summary.errors == 0 else f"{summary.errors} push error(s)"
    summary.ok = summary.errors == 0
    _audit_device_push(db, "meraki", org.id, org.name, added_vals, removed_vals)
    return summary


# ── Shared push-row upsert ───────────────────────────────────────────


def _upsert_push(
    db: AsyncSession,
    push: NetworkBlockPush | None,
    block_id: uuid.UUID,
    target_kind: str,
    target_id: uuid.UUID,
    now: datetime,
    *,
    status: str = "pushed",
    error: str | None = None,
    place: str | None = None,
) -> NetworkBlockPush:
    """``place``: where the value was put, kept on the row for the lift (#6990)."""
    if push is None:
        push = NetworkBlockPush(
            block_id=block_id,
            target_kind=target_kind,
            target_id=target_id,
        )
        db.add(push)
    push.push_status = status
    push.last_error = error or None
    if status == "pushed":
        push.last_pushed_at = now
    if place is not None and place not in (push.places or ()):
        push.places = [*(push.places or ()), place]
    return push


async def _leave(
    push: NetworkBlockPush | None,
    value: str,
    here: str,
    take: _Take,
    called: Callable[[str], str],
) -> str | None:
    """Take a value that is in ``here`` by now out of the places it was put in before.
    Returns what it could not leave."""
    before = _elsewhere(push, here)
    if push is None or not before:
        return None
    stuck = await _take_from(value, before, take, called)
    push.places = [p for p in push.places or () if p == here or p in stuck]
    return "; ".join(stuck.values()) or None


def _confirm(
    db: AsyncSession,
    summary: BlockSyncSummary,
    push: NetworkBlockPush | None,
    block_id: uuid.UUID,
    target_kind: str,
    target_id: uuid.UUID,
    now: datetime,
    stuck: str | None,
    place: str | None = None,
) -> None:
    """The value is where it should be now. ``stuck`` is what it could not leave."""
    status = "error" if stuck else "pushed"
    _upsert_push(
        db, push, block_id, target_kind, target_id, now, status=status, error=stuck, place=place
    )
    summary.errors += stuck is not None


# ── Fan-out ──────────────────────────────────────────────────────────


async def armed_targets(
    db: AsyncSession,
) -> tuple[list[OPNsenseRouter], list[UnifiController], list[PANOSFirewall], list[MerakiOrg]]:
    routers = list(
        (
            await db.execute(
                select(OPNsenseRouter).where(OPNsenseRouter.block_sync_enabled.is_(True))
            )
        )
        .scalars()
        .all()
    )
    controllers = list(
        (
            await db.execute(
                select(UnifiController).where(UnifiController.block_sync_enabled.is_(True))
            )
        )
        .scalars()
        .all()
    )
    firewalls = list(
        (await db.execute(select(PANOSFirewall).where(PANOSFirewall.block_sync_enabled.is_(True))))
        .scalars()
        .all()
    )
    orgs = list(
        (await db.execute(select(MerakiOrg).where(MerakiOrg.block_sync_enabled.is_(True))))
        .scalars()
        .all()
    )
    return routers, controllers, firewalls, orgs


async def lift_all_for_target(
    db: AsyncSession,
    target_kind: str,
    target: OPNsenseRouter | UnifiController | PANOSFirewall | MerakiOrg,
) -> BlockSyncSummary:
    """Remove EVERY value SpatiumDDI pushed to a target and delete its push
    rows — used when a target is disarmed (block_sync_enabled → False), so a
    disabled firewall/gateway doesn't keep enforcing blocks with no reconcile
    path (#601 review #8). Deliberately does NOT gate on block_sync_enabled
    (the target is being disarmed); it only needs the write creds still present.
    """
    summary = BlockSyncSummary(
        target_kind=target_kind, target_id=target.id, target_name=target.name
    )
    if not await _begin_pass(db, target, _LIFT_WAIT_SECONDS):
        summary.ok = False
        summary.error = "another pass is still at work on this target"
        target.last_block_sync_error = f"disarm-lift failed: {summary.error}"
        return summary
    pushes = await _load_pushes(db, target_kind, target.id)
    if not pushes:
        return summary
    block_by_id = {b.id: b for b in (await db.execute(select(NetworkBlock))).scalars().all()}
    rows = [(push, block_by_id.get(bid)) for bid, push in pushes.items()]
    removed_vals: list[str] = []
    left: str | None = None
    try:
        if target_kind == "opnsense":
            router = target
            assert isinstance(router, OPNsenseRouter)
            if not router.block_sync_api_key:
                return summary  # no creds to work with; leave rows as-is
            alias = router.block_alias_name.strip()
            async with _opnsense_client(router) as client:
                lists: dict[str, set[str] | None] = {}
                if alias:
                    lists[alias] = await _opnsense_members(client, alias)
                held = lists.get(alias) or set()
                await _opnsense_renamed(client, alias, held, pushes, block_by_id)
                put_in = {place for push in pushes.values() for place in _places(push, alias)}
                take = _opnsense_take(client, alias, lists, removed_vals)
                await _lift(db, summary, rows, alias, take, _ALIAS, disarm=True)
                gone = sorted(name for name in put_in & lists.keys() if lists[name] is None)
                if gone:
                    left = (
                        f"the firewall has no alias {', '.join(gone)}: if it was renamed there, "
                        "the addresses that were blocked are still in it"
                    )
                if removed_vals:
                    await client.alias_reconfigure()
        elif target_kind == "unifi":
            controller = target
            assert isinstance(controller, UnifiController)
            kind = controller.block_sync_auth_kind or "api_key"
            creds_ok = (
                bool(controller.block_sync_api_key_encrypted)
                if kind == "api_key"
                else bool(
                    controller.block_sync_username_encrypted
                    and controller.block_sync_password_encrypted
                )
            )
            if not creds_ok:
                return summary  # no creds to reach the controller; leave rows
            site = _unifi_site(controller)
            async with _unifi_client(controller) as client:
                take = _unifi_take(client, site, removed_vals)
                await _lift(db, summary, rows, site, take, _SITE, disarm=True)
        elif target_kind == "paloalto":
            fw = target
            assert isinstance(fw, PANOSFirewall)
            if not fw.block_sync_api_key_encrypted:
                return summary  # no creds to work with; leave rows as-is
            tag = fw.block_tag_name.strip()
            async with _panos_client(fw) as client:
                regs = await client.list_registered_ips(tag) if tag else []
                members = {tag: {r.ip for r in regs}} if tag else {}
                take = _panos_take(client, tag, members, removed_vals)
                await _lift(db, summary, rows, tag, take, _TAG, disarm=True)
        else:
            org = target
            assert isinstance(org, MerakiOrg)
            if not org.org_id.strip() or not org.block_sync_api_key_encrypted:
                return summary  # no org/creds to work with; leave rows as-is
            async with _meraki_client(org) as client:
                networks = await client.list_networks(list(org.network_ids or []))
                await _meraki_lift(
                    db, summary, rows, client, networks, {}, removed_vals, disarm=True
                )
    except _CLIENT_ERRORS as exc:
        summary.ok = False
        summary.error = str(exc)
        target.last_block_sync_error = f"disarm-lift failed: {exc}"
        _audit_device_push(db, target_kind, target.id, target.name, [], removed_vals)
        return summary

    target.last_block_sync_error = left
    if summary.errors:
        summary.ok = False
        summary.error = f"{summary.errors} block(s) could not be lifted"
        target.last_block_sync_error = f"disarm-lift failed: {summary.error}"
    target.last_block_sync_at = datetime.now(UTC)
    _audit_device_push(db, target_kind, target.id, target.name, [], removed_vals)
    return summary


async def preview_all(db: AsyncSession, *, read_device: bool = True) -> list[TargetDiff]:
    """Preview every armed target (used by the reconcile-all preview)."""
    routers, controllers, firewalls, orgs = await armed_targets(db)
    diffs: list[TargetDiff] = []
    for r in routers:
        diffs.append(await preview_opnsense(db, r, read_device=read_device))
    for c in controllers:
        diffs.append(await preview_unifi(db, c))
    for fw in firewalls:
        diffs.append(await preview_panos(db, fw, read_device=read_device))
    for org in orgs:
        diffs.append(await preview_meraki(db, org))
    return diffs


__all__ = [
    "BlockSyncSummary",
    "TargetDiff",
    "applicable_targets_for_kind",
    "armed_targets",
    "block_is_active",
    "lift_all_for_target",
    "meraki_config_error",
    "normalize_block_value",
    "opnsense_config_error",
    "panos_config_error",
    "preview_all",
    "preview_meraki",
    "preview_opnsense",
    "preview_panos",
    "preview_unifi",
    "reconcile_meraki",
    "reconcile_opnsense",
    "reconcile_panos",
    "reconcile_unifi",
    "unifi_config_error",
]
