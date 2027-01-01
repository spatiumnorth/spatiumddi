"""#6875: a right that is live when the time comes counts for work done outside
the signed-in request, whether a role or a time-bound grant gives it. One that
ran out, was revoked, or belongs to a group the user has left does not.
"""

from __future__ import annotations

import ast
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from httpx import AsyncClient
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dhcp_import import router as dhcp_import_router
from app.core.permissions import user_has_permission
from app.core.security import create_access_token, hash_password
from app.models.auth import Group, User, user_group
from app.models.change_request import ChangeRequest
from app.models.dhcp import DHCPScope, DHCPServerGroup, DHCPStaticAssignment
from app.models.dns import DNSRecord, DNSScheduledChange, DNSServer, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.time_bound_grant import TimeBoundGrant
from app.models.wol_schedule import WolSchedule
from app.services import wol
from app.services.ai.operations import get_operation
from app.services.approvals.service import requester_preview_text
from app.services.dhcp.static_ipam import sync_static_for_ipam_row
from app.services.dhcp_import import runs as dhcp_import_runs
from app.services.dns import scheduled_changes
from app.services.time_bound_grants import load_user_with_grants
from app.services.wol_scheduler import resolve_wol_targets
from app.tasks import dns_sync_job
from app.tasks import wol_scheduler as task

_DNS_RIGHTS = [("read", "dns_group"), ("read", "dns_zone"), ("admin", "dns_record")]
_WAKE_RIGHTS = [
    ("admin", "use_network_tools"),
    ("read", "subnet"),
    ("write", "subnet"),
    ("read", "ip_address"),
]


async def _grant_holder(
    db: AsyncSession, rights: list[tuple[str, str]], *, hours: float = 1
) -> User:
    """A user in a group with no role, holding ``rights`` by temporary grants."""
    db.sync_session.expire_on_commit = False
    user = User(
        username=f"tb-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="Night Shift",
        hashed_password=hash_password("x"),
    )
    group = Group(name=f"g-{uuid.uuid4().hex[:8]}")
    group.roles = []
    user.groups = [group]
    db.add_all([group, user])
    await db.flush()
    for action, rtype in rights:
        db.add(
            TimeBoundGrant(
                group_id=group.id,
                action=action,
                resource_type=rtype,
                expires_at=datetime.now(UTC) + timedelta(hours=hours),
                reason="change night",
            )
        )
    await db.flush()
    return user


async def _lose(db: AsyncSession, user: User, how: str) -> None:
    group_ids = [g.id for g in user.groups]
    if how == "revoked":
        await db.execute(
            update(TimeBoundGrant)
            .where(TimeBoundGrant.group_id.in_(group_ids))
            .values(revoked_at=datetime.now(UTC))
        )
    elif how == "expired":
        await db.execute(
            update(TimeBoundGrant)
            .where(TimeBoundGrant.group_id.in_(group_ids))
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=5))
        )
    elif how == "left the group":
        # Behind the ORM's back, as another session's change would be: the
        # collection this session holds still names the group.
        await db.execute(delete(user_group).where(user_group.c.user_id == user.id))
    elif how == "disabled":
        await db.execute(update(User).where(User.id == user.id).values(is_active=False))


_LOSSES = ["revoked", "expired", "left the group", "disabled"]


async def test_loader_counts_a_live_grant(db_session: AsyncSession) -> None:
    user = await _grant_holder(db_session, [("write", "subnet")])
    loaded = await load_user_with_grants(db_session, user.id)
    assert loaded is not None
    assert user_has_permission(loaded, "write", "subnet")
    assert not user_has_permission(loaded, "write", "dns_zone")


@pytest.mark.parametrize("how", _LOSSES)
async def test_loader_drops_a_right_that_is_gone(db_session: AsyncSession, how: str) -> None:
    user = await _grant_holder(db_session, [("write", "subnet")])
    first = await load_user_with_grants(db_session, user.id)
    assert first is not None and user_has_permission(first, "write", "subnet")

    await _lose(db_session, user, how)
    loaded = await load_user_with_grants(db_session, user.id)
    assert loaded is not None
    assert not user_has_permission(loaded, "write", "subnet")


# ── scheduled DNS changes ───────────────────────────────────────────────────


async def _zone(db: AsyncSession) -> DNSZone:
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    db.add(
        DNSServer(
            group_id=grp.id,
            driver="bind9",
            host="10.0.0.1",
            name=f"srv-{uuid.uuid4().hex[:6]}",
            is_primary=True,
            is_enabled=True,
        )
    )
    zone = DNSZone(
        group_id=grp.id,
        name=f"z{uuid.uuid4().hex[:6]}.example.",
        zone_type="primary",
        kind="forward",
        primary_ns="ns1.example.",
        admin_email="admin.example.",
        ttl=3600,
    )
    db.add(zone)
    await db.flush()
    return zone


@pytest.mark.parametrize("how", [None, *_LOSSES])
async def test_scheduled_record_change_counts_the_grant_at_its_time(
    client: AsyncClient, db_session: AsyncSession, how: str | None
) -> None:
    user = await _grant_holder(db_session, _DNS_RIGHTS)
    zone = await _zone(db_session)
    await db_session.commit()
    when = (datetime.now(UTC) + timedelta(minutes=10)).isoformat()
    r = await client.post(
        f"/api/v1/dns/groups/{zone.group_id}/zones/{zone.id}/scheduled-changes",
        headers={"Authorization": f"Bearer {create_access_token(str(user.id))}"},
        json={
            "action": "create",
            "scheduled_at": when,
            "record": {"name": "night", "record_type": "A", "value": "192.0.2.77"},
        },
    )
    assert r.status_code == 201, r.text
    change_id = uuid.UUID(r.json()["id"])
    zone_id = zone.id
    if how:
        await _lose(db_session, user, how)
    await db_session.execute(
        update(DNSScheduledChange)
        .where(DNSScheduledChange.id == change_id)
        .values(scheduled_at=datetime.now(UTC) - timedelta(seconds=5))
    )
    await db_session.commit()
    # The sweep is another process: it holds nothing the request loaded.
    db_session.expunge_all()

    state = await scheduled_changes.run_change(db_session, change_id)

    records = (
        (await db_session.execute(select(DNSRecord).where(DNSRecord.zone_id == zone_id)))
        .scalars()
        .all()
    )
    if how is None:
        assert state == "executed"
        assert [rec.value for rec in records] == ["192.0.2.77"]
    else:
        assert state == "failed"
        assert records == []


# ── wake schedules ──────────────────────────────────────────────────────────


async def _wake_schedule(db: AsyncSession, owner: User) -> WolSchedule:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.60.0.0/24", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id, block_id=block.id, network="10.60.0.0/24", name="s", kind="unicast"
    )
    db.add(subnet)
    await db.flush()
    db.add(
        IPAddress(
            subnet_id=subnet.id,
            address="10.60.0.5",
            status="allocated",
            mac_address="aa:bb:cc:dd:ee:60",
            tags={"wake": "lab"},
        )
    )
    row = WolSchedule(
        name="night",
        enabled=True,
        target_selector={"mode": "address_tags", "tags": ["wake:lab"]},
        schedule_cron="* * * * *",
        timezone="UTC",
        vantage={"kind": "server", "id": None},
        repeat_count=1,
        repeat_interval_ms=0,
        stagger_ms=0,
        port=9,
        created_by_user_id=owner.id,
    )
    db.add(row)
    await db.flush()
    return row


@pytest.mark.parametrize("how", [None, *_LOSSES])
async def test_timed_wake_run_counts_the_grant_at_its_time(
    db_session: AsyncSession, how: str | None
) -> None:
    user = await _grant_holder(db_session, _WAKE_RIGHTS)
    schedule = await _wake_schedule(db_session, user)
    if how:
        await _lose(db_session, user, how)
    schedule_id = schedule.id
    await db_session.commit()
    db_session.expunge_all()
    fresh = await db_session.get(WolSchedule, schedule_id)
    assert fresh is not None

    sent = AsyncMock(
        return_value=wol.WolResult(mac="aa", broadcast="10.60.0.255", port=9, sent=True)
    )
    with patch.object(wol, "wake_from_server", new=sent):
        summary = await task.run_wol_schedule(
            db_session,
            fresh,
            trigger="schedule",
            actor_id=None,
            actor_display="scheduler",
            apply_gate=False,
        )
    assert summary["sent"] == (0 if how else 1)
    assert sent.await_count == (0 if how else 1)


async def test_preview_of_a_grant_holders_schedule_counts_the_host(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    owner = await _grant_holder(db_session, _WAKE_RIGHTS)
    schedule = await _wake_schedule(db_session, owner)
    admin = User(
        username=f"ad-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db_session.add(admin)
    schedule_id = schedule.id
    await db_session.commit()
    token = create_access_token(str(admin.id))
    db_session.expunge_all()

    r = await client.post(
        f"/api/v1/wake-scheduler/schedules/{schedule_id}/preview-targets",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["wake_count"] == 1


async def test_copilot_wake_preview_counts_a_grant(db_session: AsyncSession) -> None:
    user = await _grant_holder(db_session, _WAKE_RIGHTS)
    schedule = await _wake_schedule(db_session, user)
    op = get_operation("run_wol_schedule_now")
    assert op is not None
    preview = await op.preview(
        db_session, user, op.args_model.model_validate({"schedule_id": str(schedule.id)})
    )
    assert preview.ok and "**1** host(s)" in preview.preview_text


# ── a disabled owner ────────────────────────────────────────────────────────


@pytest.mark.parametrize("flagged", [False, True], ids=["grants", "superadmin-flag"])
async def test_schedule_of_a_disabled_owner_does_not_run(
    client: AsyncClient, db_session: AsyncSession, flagged: bool
) -> None:
    """A request from a disabled account is refused, so its timer wakes nothing
    either, the superadmin flag included."""
    user = await _grant_holder(db_session, _WAKE_RIGHTS)
    user.is_superadmin = flagged
    schedule = await _wake_schedule(db_session, user)
    admin = User(
        username=f"ad-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db_session.add(admin)
    await db_session.flush()
    await _lose(db_session, user, "disabled")
    schedule_id = schedule.id
    await db_session.commit()
    token = create_access_token(str(admin.id))
    db_session.expunge_all()

    r = await client.post(
        f"/api/v1/wake-scheduler/schedules/{schedule_id}/preview-targets",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["wake_count"] == 0
    assert r.json()["missing_permission"] is None

    fresh = await db_session.get(WolSchedule, schedule_id)
    assert fresh is not None
    sent = AsyncMock()
    with patch.object(wol, "wake_from_server", new=sent):
        summary = await task.run_wol_schedule(
            db_session,
            fresh,
            trigger="schedule",
            actor_id=None,
            actor_display="scheduler",
            apply_gate=False,
        )
    assert summary["sent"] == 0 and summary["status"] == "skipped"
    sent.assert_not_awaited()


# ── a grant on one subnet ───────────────────────────────────────────────────


async def test_grant_on_one_subnet_does_not_wake(db_session: AsyncSession) -> None:
    """Waking takes write on every subnet; a temporary grant naming one does not
    widen to that."""
    user = await _grant_holder(
        db_session, [("admin", "use_network_tools"), ("read", "subnet"), ("read", "ip_address")]
    )
    schedule = await _wake_schedule(db_session, user)
    subnet_id = (await db_session.execute(select(Subnet.id))).scalar_one()
    db_session.add(
        TimeBoundGrant(
            group_id=user.groups[0].id,
            action="write",
            resource_type="subnet",
            resource_id=str(subnet_id),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    )
    await db_session.flush()
    loaded = await load_user_with_grants(db_session, user.id)
    assert loaded is not None

    resolved = await resolve_wol_targets(db_session, loaded, schedule.target_selector)

    assert resolved.wakes == []
    assert resolved.missing_permission == "write on subnet"


# ── the other callers ───────────────────────────────────────────────────────


@pytest.mark.parametrize("how", [None, *_LOSSES])
async def test_dns_sync_job_actor_holds_the_live_grant(
    db_session: AsyncSession, how: str | None
) -> None:
    user = await _grant_holder(db_session, _DNS_RIGHTS)
    if how:
        await _lose(db_session, user, how)
    user_id = user.id
    await db_session.commit()
    db_session.expunge_all()

    actor = await dns_sync_job._load_actor(db_session, {"id": str(user_id)})

    assert user_has_permission(actor, "write", "dns_record") is (how is None)


async def test_background_dhcp_import_commits_with_the_grant(db_session: AsyncSession) -> None:
    user = await _grant_holder(db_session, [("write", "dhcp_scope")])
    user_id = user.id
    await db_session.commit()
    db_session.expunge_all()
    allowed: list[bool] = []

    async def commit(db, current_user, body, **_kw):  # noqa: ANN001, ANN003, ANN202
        allowed.append(user_has_permission(current_user, "write", "dhcp_scope"))
        return MagicMock()

    @asynccontextmanager
    async def factory():  # noqa: ANN202
        yield db_session

    run = AsyncMock()
    with (
        patch.object(dhcp_import_router, "_commit", new=commit),
        patch.object(dhcp_import_runs, "session_factory", new=factory),
    ):
        await dhcp_import_router._commit_in_background(run, user_id, MagicMock(), source="kea")

    run.fail.assert_not_awaited()
    assert allowed == [True]


@pytest.mark.parametrize("how", [None, "revoked", "expired"])
async def test_static_sync_by_user_id_counts_the_grant(
    db_session: AsyncSession, how: str | None
) -> None:
    user = await _grant_holder(db_session, [("write", "dhcp_static")])
    await _wake_schedule(db_session, user)  # for its subnet and address
    subnet = (await db_session.execute(select(Subnet))).scalar_one()
    group = DHCPServerGroup(name=f"d-{uuid.uuid4().hex[:6]}")
    db_session.add(group)
    await db_session.flush()
    db_session.add(DHCPScope(group_id=group.id, subnet_id=subnet.id, name="sc"))
    row = (await db_session.execute(select(IPAddress))).scalar_one()
    row.status = "static_dhcp"
    await db_session.flush()
    if how:
        await _lose(db_session, user, how)

    result = await sync_static_for_ipam_row(db_session, row, created_by_user_id=user.id)

    made = (await db_session.execute(select(DHCPStaticAssignment))).scalars().all()
    assert len(made) == (0 if how else 1), result.warning


@pytest.mark.parametrize("how", [None, *_LOSSES])
async def test_change_request_preview_is_rendered_with_the_requesters_grant(
    db_session: AsyncSession, how: str | None
) -> None:
    user = await _grant_holder(db_session, _WAKE_RIGHTS)
    await _wake_schedule(db_session, user)  # for its subnet
    subnet_id = (await db_session.execute(select(Subnet.id))).scalar_one()
    if how:
        await _lose(db_session, user, how)
    cr = ChangeRequest(
        requested_by_user_id=user.id,
        operation="create_ip_address",
        args={"subnet_id": str(subnet_id), "address": "10.60.0.9", "hostname": "night"},
    )

    text = await requester_preview_text(db_session, cr)

    assert (text is not None) is (how is None), text


# ── guard ───────────────────────────────────────────────────────────────────

_APP = Path(__file__).resolve().parents[1] / "app"
# Files that may still load a user for themselves, and why.
_ALLOWED = {
    # The loader.
    "services/time_bound_grants.py",
    # Lists users with their groups; checks no permission of theirs.
    "services/ai/tools/admin.py",
    # Sign-in: finds the account an external identity belongs to; checks no
    # permission of theirs.
    "core/auth/user_sync.py",
    # The maintenance-mode bypass, before dependency resolution: #6616.
    "core/maintenance_mode.py",
}


def _loads_a_user(tree: ast.AST, *, outside_api: bool) -> list[int]:
    """Lines that load a user to act as them: the groups eager-load a permission
    walk needs, or (outside the API package, where loading the account being
    administered is ordinary) a ``get(User, ...)``."""
    lines = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
        first = node.args[0] if node.args else None
        if name == "selectinload" and isinstance(first, ast.Attribute):
            if ast.unparse(first) == "User.groups":
                lines.append(node.lineno)
        elif name == "get" and outside_api and isinstance(first, ast.Name):
            if first.id == "User":
                lines.append(node.lineno)
    return lines


def test_no_new_path_loads_a_user_without_their_grants() -> None:
    found: dict[str, list[int]] = {}
    for path in sorted(_APP.rglob("*.py")):
        rel = path.relative_to(_APP).as_posix()
        lines = _loads_a_user(ast.parse(path.read_text()), outside_api=not rel.startswith("api/"))
        if lines:
            found[rel] = lines
    stray = {rel: lines for rel, lines in found.items() if rel not in _ALLOWED}
    assert not stray, (
        "These load a user without their time-bound grants, so every permission "
        "check on them answers as if they had none (#6875). Use "
        f"app.services.time_bound_grants.load_user_with_grants: {stray}"
    )
    stale = _ALLOWED - set(found)
    assert not stale, f"Drop these from _ALLOWED, they no longer load a user: {stale}"
