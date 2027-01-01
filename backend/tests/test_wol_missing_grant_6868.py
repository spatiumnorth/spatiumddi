"""#6868: a wake schedule whose principal lacks ``write`` on ``subnet`` wakes
nothing, and every surface says so instead of "no host matched".

No packet leaves the process: the send is patched everywhere it could run.
"""

from __future__ import annotations

import uuid
from typing import Any
from unittest.mock import AsyncMock, patch

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import Group, Role, User
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.wol_schedule import WolRun, WolRunTarget, WolSchedule
from app.services.ai.operations import get_operation
from app.services.ai.tools.wol_scheduler import (
    FindWolSchedulesArgs,
    GetWolScheduleArgs,
    PreviewWolScheduleTargetsArgs,
    find_wol_schedules,
    get_wol_schedule,
    preview_wol_schedule_targets,
)
from app.services.wol_scheduler import resolve_wol_targets
from app.tasks import wol_scheduler as task

_BASE = "/api/v1/wake-scheduler"
_TAGS = {"mode": "address_tags", "tags": ["wake:lab"]}


def _g(action: str, rtype: str, rid: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"action": action, "resource_type": rtype}
    if rid:
        out["resource_id"] = rid
    return out


# The shape of the built-in Network Editor as far as waking goes.
_TOOLS = [_g("admin", "use_network_tools"), _g("read", "subnet")]
_WAKER = [*_TOOLS, _g("write", "subnet")]


async def _user(db: AsyncSession, permissions: list[dict[str, Any]]) -> User:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="Operator",
        hashed_password=hash_password("x"),
    )
    role = Role(name=f"r-{uuid.uuid4().hex[:8]}", permissions=permissions)
    group = Group(name=f"g-{uuid.uuid4().hex[:8]}")
    group.roles = [role]
    user.groups = [group]
    db.add_all([role, group, user])
    await db.flush()
    return user


def _hdr(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _host(db: AsyncSession, third: int, *, mac: str | None) -> IPAddress:
    """One tagged host in a subnet of its own, ``10.<third>.0.0/24``."""
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}")
    db.add(space)
    await db.flush()
    net = f"10.{third}.0.0/24"
    block = IPBlock(space_id=space.id, network=net, name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network=net, name="s", kind="unicast")
    db.add(subnet)
    await db.flush()
    ip = IPAddress(
        subnet_id=subnet.id,
        address=f"10.{third}.0.5",
        status="allocated",
        mac_address=mac,
        tags={"wake": "lab"},
    )
    db.add(ip)
    await db.flush()
    return ip


async def _schedule(
    db: AsyncSession, owner: User, selector: dict[str, Any] | None = None, *, cron: bool = True
) -> WolSchedule:
    row = WolSchedule(
        name=f"lab-{uuid.uuid4().hex[:6]}",
        enabled=True,
        target_selector=selector or _TAGS,
        schedule_cron="0 7 * * *" if cron else None,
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


def _no_send() -> Any:
    return patch("app.services.wol.wake_from_server", new=AsyncMock())


async def test_every_mode_reports_what_the_missing_grant_holds_back(
    db_session: AsyncSession,
) -> None:
    ip = await _host(db_session, 41, mac="aa:bb:cc:dd:ee:41")
    subnet = await db_session.get(Subnet, ip.subnet_id)
    assert subnet is not None
    subnet.tags = {"room": "lab"}
    await db_session.flush()
    user = await _user(db_session, _TOOLS)

    for selector in (
        _TAGS,
        {"mode": "subnet_tags", "tags": ["room:lab"]},
        {"mode": "subnet", "subnet_ids": [str(ip.subnet_id)]},
        {"mode": "hosts", "address_ids": [str(ip.id)]},
    ):
        resolved = await resolve_wol_targets(db_session, user, selector)
        assert resolved.wakes == [], selector["mode"]
        assert [(s.reason, s.ip_address_id) for s in resolved.skipped] == [
            ("no_permission", ip.id)
        ], selector["mode"]
        assert resolved.missing_permission == "write on subnet"


async def test_what_the_caller_cannot_read_is_answered_as_before(
    db_session: AsyncSession,
) -> None:
    mine = await _host(db_session, 42, mac="aa:bb:cc:dd:ee:42")
    theirs = await _host(db_session, 43, mac="aa:bb:cc:dd:ee:43")
    user = await _user(
        db_session,
        [_g("admin", "use_network_tools"), _g("read", "subnet", str(mine.subnet_id))],
    )

    by_tag = await resolve_wol_targets(db_session, user, _TAGS)
    assert [s.ip_address_id for s in by_tag.skipped] == [mine.id]

    by_host = await resolve_wol_targets(
        db_session, user, {"mode": "hosts", "address_ids": [str(mine.id), str(theirs.id)]}
    )
    assert {(s.ip_address_id, s.reason, s.address) for s in by_host.skipped} == {
        (mine.id, "no_permission", "10.42.0.5"),
        (theirs.id, "not_found", None),
    }

    by_subnet = await resolve_wol_targets(
        db_session, user, {"mode": "subnet", "subnet_ids": [str(theirs.subnet_id)]}
    )
    assert [(s.reason, s.address) for s in by_subnet.skipped] == [("no_permission", None)]


async def test_dialog_preview_names_the_grant_and_counts_the_hosts(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _host(db_session, 44, mac="aa:bb:cc:dd:ee:44")
    user = await _user(db_session, _TOOLS)
    await db_session.commit()

    r = await client.post(
        f"{_BASE}/preview-targets", headers=_hdr(user), json={"target_selector": _TAGS}
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["wake_count"] == 0
    assert body["no_permission_count"] == 1
    assert body["matched_count"] == 1
    assert body["missing_permission"] == "write on subnet"

    # The save is not refused: the grant may be given before the first run.
    created = await client.post(
        f"{_BASE}/schedules",
        headers=_hdr(user),
        json={"name": "later", "target_selector": _TAGS, "schedule_cron": "0 7 * * *"},
    )
    assert created.status_code == 201, created.text


async def test_preview_of_another_owners_schedule_counts_only_what_the_caller_reads(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    mine = await _host(db_session, 45, mac="aa:bb:cc:dd:ee:45")
    await _host(db_session, 46, mac="aa:bb:cc:dd:ee:46")
    owner = await _user(db_session, _TOOLS)
    caller = await _user(
        db_session,
        [_g("admin", "use_network_tools"), _g("read", "subnet", str(mine.subnet_id))],
    )
    schedule = await _schedule(db_session, owner)
    await db_session.commit()

    r = await client.post(f"{_BASE}/schedules/{schedule.id}/preview-targets", headers=_hdr(caller))
    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["no_permission_count"], body["matched_count"], body["skipped_count"]) == (1, 1, 1)
    assert [s["address"] for s in body["skipped_sample"]] == ["10.45.0.5"]

    tool = await preview_wol_schedule_targets(
        db_session, caller, PreviewWolScheduleTargetsArgs(schedule_id=schedule.id)
    )
    assert (tool["no_permission_count"], tool["matched_count"]) == (1, 1)
    assert tool["missing_permission"] == "write on subnet"


async def test_run_now_is_made_with_the_pressers_rights_and_says_so(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _host(db_session, 47, mac="aa:bb:cc:dd:ee:47")
    owner = await _user(db_session, _WAKER)
    presser = await _user(db_session, _TOOLS)
    schedule = await _schedule(db_session, owner)
    await db_session.commit()

    with _no_send() as send:
        r = await client.post(f"{_BASE}/schedules/{schedule.id}/run-now", headers=_hdr(presser))
        send.assert_not_awaited()
    assert r.status_code == 200, r.text
    run = r.json()
    assert (run["status"], run["skip_reason"], run["skipped_count"]) == (
        "skipped",
        "no_permission",
        1,
    )
    assert run["error"] == (
        "The user who ran this lacks 'write on subnet', which waking a host takes."
    )
    listed = (await client.get(f"{_BASE}/schedules", headers=_hdr(presser))).json()
    assert listed[0]["last_run_skip_reason"] == "no_permission"
    targets = (
        (
            await db_session.execute(
                select(WolRunTarget).where(WolRunTarget.run_id == uuid.UUID(run["id"]))
            )
        )
        .scalars()
        .all()
    )
    assert [(t.skip_reason, t.address, t.sent) for t in targets] == [
        ("no_permission", "10.47.0.5", False)
    ]


async def test_timed_run_names_the_owner_even_when_nothing_matched(
    db_session: AsyncSession,
) -> None:
    await _host(db_session, 48, mac=None)
    lacking = await _user(db_session, _TOOLS)
    holding = await _user(db_session, _WAKER)
    nobody = {"mode": "address_tags", "tags": ["wake:nobody"]}
    expected = {lacking.id: "no_permission", holding.id: "empty_target_set"}

    for owner in (lacking, holding):
        schedule = await _schedule(db_session, owner, nobody)
        with _no_send() as send:
            summary = await task.run_wol_schedule(
                db_session,
                schedule,
                trigger="schedule",
                actor_id=None,
                actor_display="scheduler",
                apply_gate=False,
            )
            send.assert_not_awaited()
        assert summary["skip_reason"] == expected[owner.id]
        run = await db_session.get(WolRun, uuid.UUID(summary["run_id"]))
        assert run is not None
        if owner is lacking:
            assert run.error == (
                "The schedule's owner lacks 'write on subnet', which waking a host takes."
            )
        else:
            assert run.error is None


async def test_copilot_tools_name_the_grant(db_session: AsyncSession) -> None:
    await _host(db_session, 49, mac="aa:bb:cc:dd:ee:49")
    user = await _user(db_session, _TOOLS)
    admin = await _user(db_session, [_g("*", "*")])
    schedule = await _schedule(db_session, user)
    schedule.enabled = False
    await db_session.flush()
    await db_session.refresh(schedule)

    detail = await get_wol_schedule(db_session, admin, GetWolScheduleArgs(schedule_id=schedule.id))
    assert detail["owner_missing_permission"] == "write on subnet"
    rows = await find_wol_schedules(db_session, admin, FindWolSchedulesArgs())
    assert [r["owner_missing_permission"] for r in rows] == ["write on subnet"]

    create = get_operation("create_wol_schedule")
    run_now = get_operation("run_wol_schedule_now")
    enable = get_operation("set_wol_schedule_enabled")
    assert create and run_now and enable

    args = create.args_model.model_validate({"name": "x", "selector": _TAGS})
    preview = await create.preview(db_session, user, args)
    assert preview.ok and "write on subnet" in preview.preview_text
    assert "1 host(s) match" in preview.preview_text

    args = run_now.args_model.model_validate({"schedule_id": str(schedule.id)})
    preview = await run_now.preview(db_session, user, args)
    assert preview.ok and "nothing would be sent" in preview.preview_text
    assert "write on subnet" in preview.preview_text

    # Enabling is about the owner's rights, whoever presses it.
    args = enable.args_model.model_validate({"schedule_id": str(schedule.id), "enabled": True})
    preview = await enable.preview(db_session, admin, args)
    assert "Its owner lacks 'write on subnet'" in preview.preview_text
