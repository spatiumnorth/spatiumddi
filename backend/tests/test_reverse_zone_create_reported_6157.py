"""#6157 — a reverse zone SpatiumDDI could not create on an agentless server is
reported: on the request that needed it, on the zone and in Sync DNS.

It was a log line only. The fake provider and the IPAM setup are the #1932
ones.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.drivers.dns import register_driver
from app.drivers.dns.base import RecordChangeResult
from app.models.auth import Group, Role, User
from app.models.dns import DNSServer, DNSServerGroup, DNSZone
from app.services.dns.record_ops import apply_pending_agentless_ops
from tests.dns_sync_job_helpers import sync_and_wait
from tests.test_dhcp_import_long_run_6152 import (  # noqa: F401 — fixture
    _body,
    _ended,
    _plan,
    _Redis,
    redis,
)
from tests.test_dhcp_import_reservations_in_ipam_6078 import _estate, _res
from tests.test_dns_auto_zone_agentless_1932 import (  # noqa: F401 — fixture
    REV,
    _FakeTechnitium,
    _setup,
    provider,
)

NEXT = "8.55.10.in-addr.arpa."


async def _headers(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="t",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def test_create_subnet_says_the_reverse_zone_is_not_on_the_server(
    client: AsyncClient,
    db_session: AsyncSession,
    provider: type[_FakeTechnitium],  # noqa: F811
) -> None:
    seeded, grp = await _setup(db_session, agentless=True)
    headers = await _headers(db_session)
    provider.fail_zone_create = True

    res = await client.post(
        "/api/v1/ipam/subnets",
        headers=headers,
        json={
            "space_id": str(seeded.space_id),
            "block_id": str(seeded.block_id),
            "network": "10.55.8.0/24",
            "name": "n",
            "dns_inherit_settings": False,
            "dns_group_ids": [str(grp.id)],
        },
    )

    # The subnet itself is created.
    assert res.status_code == 201, res.text
    [warning] = res.json()["warnings"]
    assert NEXT in warning
    assert "503 provider unavailable" in warning
    server_name = warning.split("(", 1)[1].split(":", 1)[0]
    assert server_name

    zone = (await db_session.execute(select(DNSZone).where(DNSZone.name == NEXT))).scalar_one()
    detail = await client.get(f"/api/v1/dns/groups/{grp.id}/zones/{zone.id}", headers=headers)
    assert "503 provider unavailable" in detail.json()["provider_create_warning"]

    subnet_id = res.json()["id"]
    zone_id, group_id = zone.id, grp.id
    for path in ("preview", "summary"):
        sync = await client.get(
            f"/api/v1/ipam/subnets/{subnet_id}/dns-sync/{path}", headers=headers
        )
        assert sync.status_code == 200, sync.text
        assert any(NEXT in w for w in sync.json()["zone_warnings"]), path
    block = await client.get(
        f"/api/v1/ipam/blocks/{seeded.block_id}/dns-sync/preview", headers=headers
    )
    assert any(NEXT in w for w in block.json()["zone_warnings"])

    # The retry that succeeds takes the warning away everywhere.
    provider.fail_zone_create = False
    await apply_pending_agentless_ops(db_session, now=datetime.now(UTC) + timedelta(hours=1))
    # The test client shares this session; the sweep wrote through its own.
    db_session.expire_all()
    detail = await client.get(f"/api/v1/dns/groups/{group_id}/zones/{zone_id}", headers=headers)
    assert detail.json()["provider_create_warning"] is None
    sync = await client.get(f"/api/v1/ipam/subnets/{subnet_id}/dns-sync/preview", headers=headers)
    assert sync.json()["zone_warnings"] == []


async def test_a_zone_that_was_created_adds_no_warning(
    client: AsyncClient,
    db_session: AsyncSession,
    provider: type[_FakeTechnitium],  # noqa: F811
) -> None:
    seeded, grp = await _setup(db_session, agentless=True)
    headers = await _headers(db_session)

    res = await client.post(
        "/api/v1/ipam/subnets",
        headers=headers,
        json={
            "space_id": str(seeded.space_id),
            "block_id": str(seeded.block_id),
            "network": "10.55.8.0/24",
            "name": "n",
            "dns_inherit_settings": False,
            "dns_group_ids": [str(grp.id)],
        },
    )

    assert res.status_code == 201, res.text
    assert res.json()["warnings"] == []
    assert NEXT in provider.zones


async def test_backfill_reports_it(
    client: AsyncClient,
    db_session: AsyncSession,
    provider: type[_FakeTechnitium],  # noqa: F811
) -> None:
    seeded, _grp = await _setup(db_session, agentless=True)
    await db_session.commit()
    headers = await _headers(db_session)
    provider.fail_zone_create = True

    res = await client.post(
        f"/api/v1/ipam/subnets/{seeded.id}/reverse-zones/backfill", headers=headers
    )

    assert res.status_code == 200, res.text
    assert [c["zone"] for c in res.json()["created"]] == [REV]
    assert any("503 provider unavailable" in w for w in res.json()["warnings"])

    # Asked again, the zone is not "created" twice but is still not there.
    again = await client.post(
        f"/api/v1/ipam/subnets/{seeded.id}/reverse-zones/backfill", headers=headers
    )
    assert again.json()["created"] == []
    assert any(REV in w for w in again.json()["warnings"])


def _subnet_body(seeded: Any, grp: DNSServerGroup) -> dict[str, Any]:
    return {
        "space_id": str(seeded.space_id),
        "block_id": str(seeded.block_id),
        "network": "10.55.8.0/24",
        "name": "n",
        "dns_inherit_settings": False,
        "dns_group_ids": [str(grp.id)],
    }


async def test_a_caller_who_cannot_read_dns_does_not_get_the_server_answer(
    client: AsyncClient,
    db_session: AsyncSession,
    provider: type[_FakeTechnitium],  # noqa: F811
) -> None:
    seeded, grp = await _setup(db_session, agentless=True)
    role = Role(
        name=f"r-{uuid.uuid4().hex[:6]}",
        permissions=[
            {"action": "*", "resource_type": t} for t in ("ip_block", "subnet", "ip_address")
        ],
    )
    group = Group(name=f"g-{uuid.uuid4().hex[:6]}", roles=[role])
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="t",
        hashed_password=hash_password("x"),
        groups=[group],
    )
    db_session.add(user)
    await db_session.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    provider.fail_zone_create = True

    res = await client.post("/api/v1/ipam/subnets", headers=headers, json=_subnet_body(seeded, grp))

    assert res.status_code == 201, res.text
    [warning] = res.json()["warnings"]
    assert NEXT in warning and "could not be created" in warning
    assert "503" not in warning and "ns1" not in warning
    for path in ("preview", "summary"):
        sync = await client.get(
            f"/api/v1/ipam/subnets/{res.json()['id']}/dns-sync/{path}", headers=headers
        )
        assert sync.status_code == 200, sync.text
        [shown] = sync.json()["zone_warnings"]
        assert "503" not in shown and "ns1" not in shown, path


async def test_a_paused_second_server_is_not_reported_for_good(
    client: AsyncClient,
    db_session: AsyncSession,
    provider: type[_FakeTechnitium],  # noqa: F811
) -> None:
    seeded, grp = await _setup(db_session, agentless=True)
    db_session.add(
        DNSServer(
            group_id=grp.id,
            driver="technitium_api",
            host="10.0.0.2",
            name="ns2",
            is_enabled=False,
            credentials_encrypted=b"x",
        )
    )
    headers = await _headers(db_session)

    res = await client.post("/api/v1/ipam/subnets", headers=headers, json=_subnet_body(seeded, grp))

    # The enabled server has the zone; the paused one is only owed it.
    assert res.status_code == 201, res.text
    assert res.json()["warnings"] == []
    zone = (await db_session.execute(select(DNSZone).where(DNSZone.name == NEXT))).scalar_one()
    detail = await client.get(f"/api/v1/dns/groups/{grp.id}/zones/{zone.id}", headers=headers)
    assert detail.json()["provider_create_warning"] is None
    sync = await client.get(
        f"/api/v1/ipam/subnets/{res.json()['id']}/dns-sync/preview", headers=headers
    )
    assert sync.json()["zone_warnings"] == []
    # Still owed to the paused server.
    assert zone.agentless_create_due_at is not None


class _ListingFake(_FakeTechnitium):
    """The fake with a zone listing, so Sync with Servers can walk it."""

    fail_apex = False
    #: Advisory locks held by anyone while a zone create was on the wire.
    locks_seen: list[int] = []
    session: AsyncSession

    def provider_identity(self, _server: Any) -> str | None:
        return None

    def capabilities(self) -> dict[str, Any]:
        return {"record_types": ["A", "PTR"]}

    async def pull_zones_from_server(self, _server: Any) -> list[dict[str, Any]]:
        return [{"name": z, "zone_type": "Primary"} for z in type(self).zones]

    async def apply_zone_change(self, server: Any, zone: Any, op: str) -> bool:
        async with type(self).session.bind.connect() as conn:  # type: ignore[union-attr]
            held = await conn.scalar(
                text(
                    "SELECT count(*) FROM pg_locks l JOIN pg_database d ON d.oid = l.database "
                    "WHERE l.locktype = 'advisory' AND d.datname = current_database()"
                )
            )
        type(self).locks_seen.append(int(held or 0))
        return await super().apply_zone_change(server, zone, op)

    async def pull_zone_records(self, _server: Any, _zone: str, *, tsig: Any = None) -> list[Any]:
        return []

    async def apply_record_changes(self, _server: Any, changes: list[Any]) -> list[Any]:
        return [RecordChangeResult(ok=True, change=c) for c in changes]


async def test_sync_with_servers_holds_no_audit_lock_across_a_provider_call(
    client: AsyncClient,
    db_session: AsyncSession,
    provider: type[_FakeTechnitium],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seeded, grp = await _setup(db_session, agentless=True)
    headers = await _headers(db_session)
    # Three zones the server lacks, two of them still waiting for their create.
    provider.fail_zone_create = True
    res = await client.post(
        "/api/v1/ipam/subnets",
        headers=headers,
        json=_subnet_body(seeded, grp) | {"network": "10.55.8.0/23"},
    )
    assert res.status_code == 201, res.text
    provider.fail_zone_create = False
    provider.zones = set()
    _ListingFake.locks_seen = []
    _ListingFake.session = db_session
    register_driver("technitium_api", _ListingFake)  # type: ignore[arg-type]
    server = (
        await db_session.execute(select(DNSServer).where(DNSServer.group_id == grp.id))
    ).scalar_one()
    group_id, server_id = grp.id, server.id

    job = await sync_and_wait(
        client,
        monkeypatch,
        f"/api/v1/dns/groups/{group_id}/servers/{server_id}/sync-from-server",
        headers,
    )

    assert job["status"] == "succeeded", job
    assert len(_ListingFake.locks_seen) >= 3
    assert set(_ListingFake.locks_seen) == {0}


async def test_sync_with_servers_leaves_a_technitium_zone_to_the_sweep(
    client: AsyncClient,
    db_session: AsyncSession,
    provider: type[_FakeTechnitium],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The create is followed by the zone's apex write (#1774), which only the
    sweep repeats: seeing the zone on the server must not call it done."""
    seeded, grp = await _setup(db_session, agentless=True)
    headers = await _headers(db_session)
    provider.fail_zone_create = True
    res = await client.post("/api/v1/ipam/subnets", headers=headers, json=_subnet_body(seeded, grp))
    assert res.status_code == 201, res.text
    provider.fail_zone_create = False
    _ListingFake.session = db_session
    register_driver("technitium_api", _ListingFake)  # type: ignore[arg-type]
    server = (
        await db_session.execute(select(DNSServer).where(DNSServer.group_id == grp.id))
    ).scalar_one()

    server_id = server.id
    job = await sync_and_wait(
        client,
        monkeypatch,
        f"/api/v1/dns/groups/{grp.id}/servers/{server_id}/sync-from-server",
        headers,
    )

    assert job["status"] == "succeeded", job
    db_session.expire_all()
    zone = (await db_session.execute(select(DNSZone).where(DNSZone.name == NEXT))).scalar_one()
    assert zone.agentless_create_due_at is not None
    assert zone.agentless_create_due_at <= datetime.now(UTC)
    # What the sync made is still recorded as ours (#1771).
    assert zone.agentless_created_server_ids == [str(server_id)]


async def test_a_move_drops_the_old_groups_refusal(
    client: AsyncClient,
    db_session: AsyncSession,
    provider: type[_FakeTechnitium],  # noqa: F811
) -> None:
    seeded, grp = await _setup(db_session, agentless=True)
    target = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db_session.add(target)
    await db_session.flush()
    db_session.add(
        DNSServer(group_id=target.id, driver="bind9", host="10.0.0.9", name="b1", is_primary=True)
    )
    headers = await _headers(db_session)
    provider.fail_zone_create = True
    res = await client.post("/api/v1/ipam/subnets", headers=headers, json=_subnet_body(seeded, grp))
    assert res.status_code == 201, res.text
    provider.fail_zone_create = False
    register_driver("technitium_api", _ListingFake)  # type: ignore[arg-type]
    _ListingFake.session = db_session
    zone = (await db_session.execute(select(DNSZone).where(DNSZone.name == NEXT))).scalar_one()
    zone_id, group_id, target_id = zone.id, grp.id, target.id
    base = f"/api/v1/dns/groups/{group_id}/zones/{zone_id}/move"
    preview = await client.post(
        f"{base}/preview", headers=headers, json={"target_group_id": str(target_id)}
    )
    assert preview.status_code == 200, preview.text

    res = await client.post(
        f"{base}/commit",
        headers=headers,
        json={
            "target_group_id": str(target_id),
            "confirmation_zone_name": NEXT,
            "acknowledgements": preview.json()["required_acknowledgements"],
        },
    )

    assert res.status_code == 200, res.text
    detail = await client.get(f"/api/v1/dns/groups/{target_id}/zones/{zone_id}", headers=headers)
    assert detail.json()["provider_create_warning"] is None


async def test_a_refusal_with_a_nul_in_it_is_still_stored(
    client: AsyncClient,
    db_session: AsyncSession,
    provider: type[_FakeTechnitium],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The answer is the server's own text, and Postgres takes no NUL: the
    write of the refusal (and of the retry time with it) must not fail."""
    seeded, grp = await _setup(db_session, agentless=True)
    headers = await _headers(db_session)

    async def refuse(*_args: Any, **_kwargs: Any) -> bool:
        raise RuntimeError("bad\x00 answer")

    monkeypatch.setattr(provider, "apply_zone_change", refuse)

    res = await client.post("/api/v1/ipam/subnets", headers=headers, json=_subnet_body(seeded, grp))

    assert res.status_code == 201, res.text
    [warning] = res.json()["warnings"]
    assert "could not be created" in warning
    assert "bad answer" in warning


async def test_a_background_dhcp_import_reports_it_in_the_run(
    client: AsyncClient,
    db_session: AsyncSession,
    provider: type[_FakeTechnitium],  # noqa: F811
    redis: _Redis,  # noqa: F811
) -> None:
    """#6152 commits on a session of its own after the request was answered;
    the followed run carries the warning."""
    env = await _estate(db_session, dns=True)
    zone = await db_session.get(DNSZone, env["zone"])
    assert zone is not None
    db_session.add(
        DNSServer(
            group_id=zone.group_id,
            driver="technitium_api",
            host="10.0.0.1",
            name="ns1",
            is_primary=True,
            is_enabled=True,
            credentials_encrypted=b"x",
        )
    )
    await db_session.commit()
    provider.fail_zone_create = True
    plan = await _plan(client, env, [_res("10.71.5.1", "02:00:00:00:05:01", "one")])

    started = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers=env["h"],
        json=_body(env, plan, background=True),
    )
    assert started.status_code == 202, started.text
    ended = await _ended(client, env, started.json()["run_id"])

    assert ended["status"] == "succeeded", ended
    assert any(
        "in-addr.arpa." in w and "503 provider unavailable" in w
        for w in ended["result"]["warnings"]
    ), ended["result"]["warnings"]
