"""#7178, #7179, #7152 — what SpatiumDDI says about a change that still waits
for a hosted DNS server.

The providers and the operator are those of
``test_dns_agentless_server_off_7084``.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns.base import DNSDriver, RecordChange, RecordData
from app.models.dns import DNSRecordOp, DNSServer, DNSZone
from app.services import acme as acme_svc
from tests.test_dns_agentless_delayed_change_7083 import ZONE, Zone
from tests.test_dns_agentless_server_off_7084 import (
    _CLASSES,
    Operator,
    _group,
    _move,
    _no_zone_yet,
    _operator,
    _refused,
    _twin,
    _zone_ops,
)

IN_TRASH = "Not sent: the zone is in the Trash. It is made when the zone is restored."


async def _get(op: Operator, path: str) -> Any:
    resp = await op.client.get(f"/api/v1/dns{path}", headers=op.headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _sync_tab(op: Operator) -> Any:
    return await _get(op, f"/servers/{op.site.server.id}/pending-ops")


async def _not_yet_applied(op: Operator) -> tuple[int, int]:
    """What the zone's server state and the server's Zones tab count."""
    state = await op.call("GET", f"/zones/{op.zone_id}/server-state", 200)
    zones = await _get(op, f"/servers/{op.site.server.id}/zone-state")
    mine = next(z for z in zones["zones"] if z["zone_id"] == op.zone_id)
    return state["servers"][0]["pending_ops"], mine["pending_ops"]


async def _due(op: Operator) -> None:
    await op.site.db.execute(
        update(DNSZone)
        .where(DNSZone.id == uuid.UUID(op.zone_id))
        .values(agentless_create_due_at=datetime.now(UTC) - timedelta(minutes=1))
        .execution_options(include_deleted=True)
    )
    await op.site.db.commit()


# ── A zone in the Trash, and a zone moved away (#7178) ──────────────────


async def test_the_create_of_a_zone_in_the_trash_says_so_and_is_not_counted(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    op, provider = await _operator(client, db_session, monkeypatch, "cloudflare")
    await _no_zone_yet(op.site)
    provider.exists = False
    await op.enabled(False)
    await op.make_zone()
    trashed = op.zone_id
    await op.call("DELETE", f"/zones/{trashed}", 204)
    await op.enabled(True)
    await op.site.sweep()

    tab = await _sync_tab(op)
    assert [(i["op"], i["last_error"]) for i in tab["items"]] == [("zone_create", IN_TRASH)]
    assert tab["counts"].get("pending", 0) == 0

    # A live zone of the same name does not wait for it either.
    await op.make_zone()
    await op.site.sweep()
    assert await _not_yet_applied(op) == (0, 0)


async def test_restoring_a_zone_from_the_trash_still_creates_it(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    op, provider = await _operator(client, db_session, monkeypatch, "cloudflare")
    await _no_zone_yet(op.site)
    provider.exists = False
    await op.enabled(False)
    await op.make_zone()
    await op.call("DELETE", f"/zones/{op.zone_id}", 204)
    await op.enabled(True)
    await op.site.sweep()
    assert not provider.exists

    resp = await client.post(
        f"/api/v1/admin/trash/dns_zone/{op.zone_id}/restore", headers=op.headers
    )
    assert resp.status_code == 200, resp.text
    await _due(op)
    await op.site.sweep()

    assert provider.exists
    assert await _zone_ops(op.site) == [("zone_create", "applied")]


@pytest.mark.parametrize("refused", [False, True])
async def test_after_a_move_nothing_waits_at_the_old_server(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    refused: bool,
) -> None:
    op, provider = await _operator(client, db_session, monkeypatch, "cloudflare")
    monkeypatch.setattr(
        _CLASSES["cloudflare"], "provider_identity", lambda _self, srv: f"account {srv.id}"
    )
    if refused:
        await _refused(op, provider)
    else:
        await _no_zone_yet(op.site)
        await op.enabled(False)
        await op.make_zone()
    assert await _zone_ops(op.site) == [("zone_create", "pending")]
    target = await _group(db_session)
    await db_session.commit()

    await _move(op, target)

    assert await _zone_ops(op.site) == []


async def test_a_zone_deleted_for_good_leaves_nothing_waiting_where_its_copy_is_kept(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    op, provider = await _operator(client, db_session, monkeypatch, "cloudflare")
    first = op.zone_id
    # A second group on the same account, its server off, with the same name.
    group = await _group(db_session)
    twin = _twin(op.site.server, group.id)
    twin.is_enabled = False
    db_session.add(twin)
    await db_session.commit()
    op.group = f"/api/v1/dns/groups/{group.id}"
    await op.make_zone()
    assert op.zone_id != first

    await op.delete_zone()

    tab = await _get(op, f"/servers/{twin.id}/pending-ops")
    assert tab["items"] == []
    assert provider.exists


# ── A provider that does not answer (#7179) ─────────────────────────────


def _times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    async def apply_record_change(_self: Any, _server: Any, _change: Any) -> None:
        raise httpx.ReadTimeout("")

    monkeypatch.setattr(_CLASSES["cloudflare"], "apply_record_change", apply_record_change)


async def test_a_change_the_provider_does_not_answer_is_not_answered_as_done(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    op, _provider = await _operator(client, db_session, monkeypatch, "cloudflare")
    www = await op.add("www", "192.0.2.10")
    _times_out(monkeypatch)

    edited = await op.edit(www, "192.0.2.20")
    added = await op.add("new", "192.0.2.30")

    for answer in (edited, added):
        assert "ReadTimeout" in (answer["provider_warning"] or "")
    waiting = [i for i in (await _sync_tab(op))["items"] if i["state"] == "pending"]
    assert {i["last_error"] for i in waiting} == {"ReadTimeout"} and len(waiting) == 2
    state = await op.call("GET", f"/zones/{op.zone_id}/server-state", 200)
    assert {r["error"] for r in state["servers"][0]["refused_changes"]} == {"ReadTimeout"}


async def test_a_failed_change_of_a_batch_keeps_the_name_of_a_silent_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _times_out(monkeypatch)
    change = RecordChange(
        op="create",
        zone_name=ZONE,
        record=RecordData(name="www", record_type="A", value="192.0.2.10", ttl=300),
        target_serial=1,
    )

    results = await DNSDriver.apply_record_changes(_CLASSES["cloudflare"](), None, [change])

    assert [(r.ok, r.error) for r in results] == [(False, "ReadTimeout")]


# ── ACME DNS-01 (#7152) ─────────────────────────────────────────────────


class Acme:
    def __init__(self, op: Operator, provider: Zone, account: dict[str, Any]) -> None:
        self.op, self.provider = op, provider
        self.subdomain = account["subdomain"]
        self.auth = {"X-Api-User": account["username"], "X-Api-Key": account["password"]}

    async def update(self, txt: str) -> int:
        resp = await self.op.client.post(
            "/api/v1/acme/update",
            json={"subdomain": self.subdomain, "txt": txt},
            headers=self.auth,
        )
        return resp.status_code

    def served(self) -> list[str]:
        return self.provider.at(self.subdomain, "TXT")


@pytest.fixture
async def acme(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> Acme:
    async def short(*_a: Any, **_kw: Any) -> float:
        return 1.0

    monkeypatch.setattr(acme_svc, "apply_timeout_for", short)
    op, provider = await _operator(client, db_session, monkeypatch, "cloudflare")
    registered = await client.post(
        "/api/v1/acme/register", json={"zone_id": op.zone_id}, headers=op.headers
    )
    assert registered.status_code == 201, registered.text
    return Acme(op, provider, registered.json())


async def test_an_acme_retry_waits_for_the_change_that_has_not_arrived(acme: Acme) -> None:
    txt = "t" * 43
    acme.provider.down = True

    assert [await acme.update(txt), await acme.update(txt)] == [504, 504]
    assert acme.served() == []

    acme.provider.down = False
    await acme.op.site.sweep()
    assert acme.served() == [txt]
    assert await acme.update(txt) == 200


async def test_an_acme_retry_follows_a_change_that_another_one_took_over(
    acme: Acme,
) -> None:
    """A later change of the name carries the whole set, and supersedes the
    earlier one: the value has not arrived until that one has."""
    one, two = "a" * 43, "b" * 43
    acme.provider.down = True
    assert await acme.update(one) == 504
    assert await acme.update(two) == 504
    await acme.op.site.sweep(passes=1)

    assert await acme.update(two) == 504
    assert acme.served() == []


async def test_an_acme_retry_of_a_change_that_was_given_up_is_not_a_success(
    acme: Acme,
) -> None:
    txt = "t" * 43
    acme.provider.down = True
    assert await acme.update(txt) == 504
    await acme.op.site.sweep(passes=10)

    assert await acme.update(txt) == 502
    assert acme.served() == []


async def test_an_acme_retry_does_not_wait_for_a_secondary_that_is_away(acme: Acme) -> None:
    """The first call waits for the primary alone, so its 200 stays a 200."""
    txt, db = "t" * 43, acme.op.site.db
    assert await acme.update(txt) == 200
    done = (
        await db.scalars(select(DNSRecordOp).where(DNSRecordOp.record["value"].astext == txt))
    ).one()
    away = DNSServer(
        group_id=acme.op.site.server.group_id, name="ns-away", driver="bind9", host="192.0.2.99"
    )
    db.add(away)
    await db.flush()
    db.add(
        DNSRecordOp(
            server_id=away.id,
            zone_id=done.zone_id,
            zone_name=done.zone_name,
            op=done.op,
            record=done.record,
            state="pending",
        )
    )
    await db.commit()

    assert await acme.update(txt) == 200
