"""Block lists are rendered once and can be fetched apart (#4041).

A change to one record used to read, pack, hash and compress every block list
entry again, once per server. The entries of each response-policy zone are now
kept in ``dns_blocklist_render``, keyed on everything the render reads, and a
server whose agent sends ``blocklist-stream`` is sent their SHA-256 instead of
the entries.

The failure that matters is a missed change: an agent left on an old list with
no sign. So every write path below must give the next render a new bundle.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import json
import re
import uuid
from collections.abc import Awaitable, Callable
from contextlib import contextmanager
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import delete, event, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dns import agents as agents_api
from app.api.v1.dns.agents import _set_packed_blocklists
from app.config import settings
from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dns import (
    DNSAgentBundle,
    DNSBlockList,
    DNSBlockListEntry,
    DNSBlockListException,
    DNSBlockListRender,
    DNSRecord,
    DNSServer,
    DNSZone,
    dns_blocklist_group_assoc,
)
from app.models.settings import PlatformSettings
from app.services.dns import agent_bundle_store as store
from app.services.dns import agent_config, blocklist_stream
from app.services.dns.agent_bundle_render import render_and_store
from app.services.dns.agent_config import RPZ_CONTENT_HASH_KEY, render_bundle_body
from app.services.dns.agent_token import mint_agent_token
from tests.conftest import _test_engine, _TestSessionLocal
from tests.test_dns_agent_bundle_blocklist_stream_1662 import _fixture, _id

_FEATURES = "soa-timers,packed-blocklists,blocklist-stream"
_ENTRY_TABLES = {"dns_blocklist_entry", "dns_blocklist_exception"}
#: ``_fixture``'s first list, plain and with views.
_ALPHA = {False: _id(0x14000), True: _id(0x15000)}


async def _setup(
    db: AsyncSession, *, views: bool = False, stream: bool = True, packed: bool = True
) -> DNSServer:
    db.add(PlatformSettings(id=1))
    await db.flush()
    server = await _fixture(db, views=views)
    db.add(
        DNSZone(
            id=_id(0x90000),
            group_id=server.group_id,
            name="records.example.",
            primary_ns="ns1.records.example.",
            admin_email="admin.records.example.",
        )
    )
    await db.commit()
    await db.execute(
        update(DNSServer)
        .where(DNSServer.id == server.id)
        .values(agent_reads_blocklist_stream=stream, agent_renders_packed_blocklists=packed)
    )
    await db.commit()
    return server


async def _fresh(db: AsyncSession, server_id: uuid.UUID) -> DNSServer:
    db.expunge_all()
    server = await db.get(DNSServer, server_id)
    assert server is not None
    return server


async def _encode(db: AsyncSession, server: DNSServer) -> agent_config.EncodedBody:
    """One render in its own transaction, as the worker runs it."""
    encoded = await agent_config.encode_bundle_body(db, await _fresh(db, server.id))
    await db.commit()
    return encoded


def _body(encoded: agent_config.EncodedBody) -> dict[str, Any]:
    return dict(json.loads(gzip.decompress(encoded.body_gz)))


def _digests(body: dict[str, Any]) -> list[str]:
    return [z["entries"][0]["entries_sha256"] for z in body["blocklists"]]


@contextmanager
def _statements() -> Any:
    seen: list[str] = []

    def _record(_c: Any, _cur: Any, statement: str, *_a: Any) -> None:
        seen.append(statement)

    event.listen(_test_engine.sync_engine, "before_cursor_execute", _record)
    try:
        yield seen
    finally:
        event.remove(_test_engine.sync_engine, "before_cursor_execute", _record)


def _reads_of_entries(statements: list[str]) -> list[str]:
    return [
        s
        for s in statements
        if re.search(r"dns_blocklist_(entry|exception)\b", s)
        or re.search(r"dns_blocklist_render\.(wire|canon)_gz", s)
    ]


# ── The shapes ────────────────────────────────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize("views", [False, True])
async def test_the_named_entries_are_what_the_bundle_used_to_carry(
    db_session: AsyncSession, views: bool
) -> None:
    server = await _setup(db_session, views=views, stream=False)
    legacy = (await render_bundle_body(db_session, await _fresh(db_session, server.id))).body
    assert legacy["blocklists"] and all(z["entries"] for z in legacy["blocklists"])

    await db_session.execute(
        update(DNSServer).where(DNSServer.id == server.id).values(agent_reads_blocklist_stream=True)
    )
    await db_session.commit()
    encoded = await _encode(db_session, server)
    body = _body(encoded)
    assert encoded.blocklist_stream
    assert [(z["rpz_zone_name"], z["view_name"]) for z in body["blocklists"]] == [
        (z["rpz_zone_name"], z["view_name"]) for z in legacy["blocklists"]
    ]
    for zone, want in zip(body["blocklists"], legacy["blocklists"], strict=True):
        assert zone["exceptions"] == want["exceptions"]
        assert zone[RPZ_CONTENT_HASH_KEY] == want[RPZ_CONTENT_HASH_KEY]
        digest = zone["entries"][0]["entries_sha256"]
        row = (
            await db_session.execute(
                select(DNSBlockListRender.wire_gz)
                .where(DNSBlockListRender.digest == digest)
                .limit(1)
            )
        ).scalar_one()
        raw = gzip.decompress(row)
        assert hashlib.sha256(raw).hexdigest() == digest
        assert json.loads(raw) == want["entries"]


@pytest.mark.asyncio
@pytest.mark.parametrize("views", [False, True])
@pytest.mark.parametrize("packed", [False, True])
async def test_an_embedded_bundle_is_byte_for_byte_the_same_from_the_stored_render(
    db_session: AsyncSession, views: bool, packed: bool
) -> None:
    server = await _setup(db_session, views=views, stream=False, packed=packed)
    want = await render_bundle_body(db_session, await _fresh(db_session, server.id))
    for _ in range(2):  # built, then replayed
        encoded = await _encode(db_session, server)
        assert gzip.decompress(encoded.body_gz) == store.encode_body(want.body)
        assert (encoded.etag, encoded.structural_etag) == (want.etag, want.structural_etag)


# ── Nothing changed, nothing read ─────────────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize("stream", [False, True])
async def test_a_record_change_reads_no_block_list(db_session: AsyncSession, stream: bool) -> None:
    server = await _setup(db_session, views=True, stream=stream)
    with _statements() as first:
        before = await _encode(db_session, server)
    assert _reads_of_entries(first), "the first render builds them"

    db_session.add(DNSRecord(zone_id=_id(0x90000), name="www", record_type="A", value="192.0.2.1"))
    await db_session.commit()
    with _statements() as second:
        after = await _encode(db_session, server)
    assert after.etag != before.etag

    reads = _reads_of_entries(second)
    if stream:
        assert reads == []
    else:
        # The stored bytes are copied into the body; no entry row is read.
        assert all("dns_blocklist_render" in s for s in reads), reads


@pytest.mark.asyncio
async def test_the_servers_of_a_group_share_one_build(db_session: AsyncSession) -> None:
    server = await _setup(db_session, views=True)
    sibling = DNSServer(
        group_id=server.group_id,
        name="second",
        host="192.0.2.54",
        driver="bind9",
        agent_reads_blocklist_stream=True,
        agent_renders_packed_blocklists=True,
    )
    db_session.add(sibling)
    await db_session.commit()
    first = await _encode(db_session, server)
    with _statements() as seen:
        second = await _encode(db_session, sibling)
    assert _reads_of_entries(seen) == []
    assert second.blocklist_keys == first.blocklist_keys


@pytest.mark.asyncio
async def test_two_renders_at_once_build_it_once(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = await _setup(db_session)
    builds = 0
    real = agent_config._build_entries

    async def slow(*args: Any, **kwargs: Any) -> Any:
        nonlocal builds
        builds += 1
        await asyncio.sleep(0.5)
        return await real(*args, **kwargs)

    monkeypatch.setattr(agent_config, "_build_entries", slow)

    async def render() -> str:
        async with _TestSessionLocal() as db:
            row = await db.get(DNSServer, server.id)
            assert row is not None
            encoded = await agent_config.encode_bundle_body(db, row)
            await db.commit()
            return encoded.etag

    first, second = await asyncio.gather(render(), render())
    assert first == second and builds == 1


@pytest.mark.asyncio
async def test_a_failed_build_frees_the_next_one(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = await _setup(db_session)
    real = agent_config._build_entries

    async def boom(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("build died")

    monkeypatch.setattr(agent_config, "_build_entries", boom)
    async with _TestSessionLocal() as db:
        row = await db.get(DNSServer, server.id)
        assert row is not None
        with pytest.raises(RuntimeError):
            await agent_config.encode_bundle_body(db, row)
        await db.rollback()
    monkeypatch.setattr(agent_config, "_build_entries", real)
    monkeypatch.setattr(blocklist_stream, "BUILD_WAIT_SECONDS", 5.0)
    assert (await _encode(db_session, server)).blocklist_keys


@pytest.mark.asyncio
async def test_a_list_changed_during_a_build_is_rendered_again(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stored render may hold newer content than its key, never older."""
    server = await _setup(db_session)
    real = agent_config._build_entries

    async def write_after(*args: Any, **kwargs: Any) -> Any:
        built = await real(*args, **kwargs)
        async with _TestSessionLocal() as other:
            other.add(DNSBlockListEntry(list_id=_ALPHA[False], domain="mid-render.example"))
            await other.commit()
        return built

    monkeypatch.setattr(agent_config, "_build_entries", write_after)
    stale = await _encode(db_session, server)
    monkeypatch.setattr(agent_config, "_build_entries", real)
    again = await _encode(db_session, server)
    assert _digests(_body(again)) != _digests(_body(stale))


# ── Every writer ──────────────────────────────────────────────────────────

Writer = Callable[[AsyncClient, dict[str, str], AsyncSession], Awaitable[None]]
_API = "/api/v1/dns"
_LIST = f"{_API}/blocklists/{_ALPHA[True]}"


async def _call(
    client: AsyncClient, auth: dict[str, str], method: str, url: str, body: Any = None
) -> Any:
    response = await client.request(method, url, headers=auth, json=body)
    assert response.status_code < 300, response.text
    return response.json() if response.content else None


async def _entry_id(db: AsyncSession, domain: str) -> uuid.UUID:
    return (
        await db.execute(
            select(DNSBlockListEntry.id).where(
                DNSBlockListEntry.list_id == _ALPHA[True], DNSBlockListEntry.domain == domain
            )
        )
    ).scalar_one()


async def _exception_id(db: AsyncSession) -> uuid.UUID:
    return (
        await db.execute(
            select(DNSBlockListException.id)
            .where(DNSBlockListException.list_id == _ALPHA[True])
            .limit(1)
        )
    ).scalar_one()


async def _api_add(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    await _call(c, a, "POST", f"{_LIST}/entries", {"domain": "new.example"})


async def _api_bulk_add(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    await _call(c, a, "POST", f"{_LIST}/entries/bulk", {"domains": ["n1.example", "n2.example"]})


async def _api_edit_entry(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    entry = await _entry_id(db, "ads.example")
    await _call(c, a, "PUT", f"{_LIST}/entries/{entry}", {"is_wildcard": True})


async def _api_delete_entry(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    await _call(c, a, "DELETE", f"{_LIST}/entries/{await _entry_id(db, 'ads.example')}")


async def _api_add_exception(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    await _call(c, a, "POST", f"{_LIST}/exceptions", {"domain": "ok.example"})


async def _api_edit_exception(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    url = f"{_LIST}/exceptions/{await _exception_id(db)}"
    await _call(c, a, "PUT", url, {"domain": "renamed.example"})


async def _api_delete_exception(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    await _call(c, a, "DELETE", f"{_LIST}/exceptions/{await _exception_id(db)}")


async def _api_block_mode(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    await _call(c, a, "PUT", _LIST, {"block_mode": "sinkhole", "sinkhole_ip": "192.0.2.7"})


async def _api_disable(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    await _call(c, a, "PUT", _LIST, {"enabled": False})


async def _api_rename_reorders(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    # Lists are taken by name, and the order decides which wins a duplicate.
    await _call(c, a, "PUT", _LIST, {"name": "zulu"})


async def _api_unassign(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    await _call(c, a, "PUT", f"{_LIST}/assignments", {"server_group_ids": [], "view_ids": []})


async def _api_delete_list(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    await _call(c, a, "DELETE", _LIST)


async def _api_new_list(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    made = await _call(c, a, "POST", f"{_API}/blocklists", {"name": "added"})
    url = f"{_API}/blocklists/{made['id']}"
    await _call(c, a, "POST", f"{url}/entries", {"domain": "added.example"})
    await _call(c, a, "PUT", f"{url}/assignments", {"server_group_ids": [str(_id(0x5000))]})


async def _api_rename_view(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    url = f"{_API}/groups/{_id(0x5000)}/views/{_id(0x5050)}"
    await _call(c, a, "PUT", url, {"name": "inside"})


async def _feed_refresh(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    """The refresh writes entries with raw SQL."""
    from app.tasks import dns as dns_tasks

    await db.execute(
        update(DNSBlockList)
        .where(DNSBlockList.id == _ALPHA[True])
        .values(source_type="url", feed_url="https://feed.example/list", feed_format="domains")
    )
    await db.commit()

    async def fetched(*_a: Any, **_k: Any) -> str:
        return "from-the-feed.example\n"

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(dns_tasks, "safe_get_text", fetched)
        await dns_tasks._refresh_locked(db, str(_ALPHA[True]))
    await db.commit()


def _sql(statement: str) -> Writer:
    async def run(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
        await db.execute(text(statement), {"list": _ALPHA[True]})
        await db.commit()

    return run


async def _copy(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    connection = await (await db.connection()).get_raw_connection()
    await connection.driver_connection.copy_records_to_table(  # type: ignore[union-attr]
        "dns_blocklist_entry",
        records=[(uuid.uuid4(), _ALPHA[True], "copied.example", "block", "manual", False, "")],
        columns=["id", "list_id", "domain", "entry_type", "source", "is_wildcard", "reason"],
    )
    await db.commit()


async def _core_unassign(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    await db.execute(
        delete(dns_blocklist_group_assoc).where(
            dns_blocklist_group_assoc.c.blocklist_id == _ALPHA[True]
        )
    )
    await db.commit()


async def _core_cascade(c: AsyncClient, a: dict[str, str], db: AsyncSession) -> None:
    await db.execute(delete(DNSBlockList).where(DNSBlockList.id == _ALPHA[True]))
    await db.commit()


WRITERS: dict[str, Writer] = {
    "entry added": _api_add,
    "entries added in bulk": _api_bulk_add,
    "entry edited": _api_edit_entry,
    "entry deleted": _api_delete_entry,
    "exception added": _api_add_exception,
    "exception edited": _api_edit_exception,
    "exception deleted": _api_delete_exception,
    "block mode and address": _api_block_mode,
    "list disabled": _api_disable,
    "list renamed": _api_rename_reorders,
    "list unassigned": _api_unassign,
    "list deleted": _api_delete_list,
    "list created and assigned": _api_new_list,
    "view renamed": _api_rename_view,
    "feed refresh": _feed_refresh,
    "raw insert": _sql(
        "INSERT INTO dns_blocklist_entry"
        " (id, list_id, domain, entry_type, source, is_wildcard, reason)"
        " VALUES (gen_random_uuid(), :list, 'raw.example', 'block', 'manual', false, '')"
    ),
    "raw update": _sql(
        "UPDATE dns_blocklist_entry SET is_wildcard = NOT is_wildcard WHERE list_id = :list"
    ),
    "raw delete": _sql("DELETE FROM dns_blocklist_entry WHERE list_id = :list"),
    "raw truncate": _sql("TRUNCATE dns_blocklist_exception"),
    "COPY": _copy,
    "assignment deleted by a statement": _core_unassign,
    "list deleted by a statement, entries cascading": _core_cascade,
}


@pytest.mark.asyncio
@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("writer", list(WRITERS))
async def test_every_write_gives_the_next_render_a_new_bundle(
    client: AsyncClient, db_session: AsyncSession, writer: str, stream: bool
) -> None:
    server = await _setup(db_session, views=True, stream=stream)
    # The group assignment too, so that every writer has something to move.
    admin = User(
        username="sa",
        email="sa@example.com",
        display_name="sa",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db_session.add(admin)
    await db_session.commit()
    auth = {"Authorization": f"Bearer {create_access_token(str(admin.id))}"}
    before = await _encode(db_session, server)
    again = await _encode(db_session, server)
    assert again.etag == before.etag
    seq = int((await _fresh(db_session, server.id)).bundle_dirty_seq)

    await WRITERS[writer](client, auth, db_session)

    # The product's own writers also mark the server, so that it is rendered;
    # a statement typed at the database is picked up by the next render.
    if not writer.startswith(("raw", "COPY")) and "by a statement" not in writer:
        assert int((await _fresh(db_session, server.id)).bundle_dirty_seq) > seq, writer
    after = await _encode(db_session, server)
    assert after.etag != before.etag, writer
    assert after.structural_etag != before.structural_etag, writer
    # And it is what a render with nothing stored gives.
    await db_session.execute(delete(DNSBlockListRender))
    await db_session.commit()
    assert (await _encode(db_session, server)).etag == after.etag, writer


@pytest.mark.asyncio
async def test_the_build_reads_only_tables_a_trigger_watches(db_session: AsyncSession) -> None:
    """An input the render key does not see must be one the database versions.
    A build that reads another table fails here: put it in ``render_key``, or
    give it the ``dns_blocklist_revision`` trigger and add it to this set."""
    await _setup(db_session, views=True)
    with _statements() as seen:
        await agent_config._build_entries(
            db_session,
            [
                blocklist_stream.ListSpec.of(bl)
                for bl in (await db_session.execute(select(DNSBlockList))).scalars()
            ],
            "spatium-blocklist.rpz.",
            packed=True,
            hashed=True,
        )
    tables = {
        table
        for s in seen[1:]  # the first is this test's own read of the lists
        for table in re.findall(r"(?:FROM|JOIN)\s+(\w+)", s)
    }
    assert tables == _ENTRY_TABLES
    watched = set(
        (
            await db_session.execute(
                text(
                    "SELECT c.relname FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid"
                    " JOIN pg_proc p ON p.oid = t.tgfoid"
                    " WHERE p.proname = 'dns_blocklist_bump_revision'"
                )
            )
        ).scalars()
    )
    assert tables <= watched


def test_every_list_setting_given_to_the_build_is_in_the_key() -> None:
    base = blocklist_stream.ListSpec(_id(1), "a", True, "nxdomain", None)
    changed = {
        "id": _id(2),
        "name": "b",
        "enabled": False,
        "block_mode": "sinkhole",
        "sinkhole_ip": "192.0.2.1",
    }
    assert set(changed) == set(base.__dataclass_fields__)

    def key(spec: blocklist_stream.ListSpec) -> str:
        return blocklist_stream.render_key(
            revision="r", renderer=1, rpz_zone_name="z.", lists=[spec], packed=True, hashed=True
        )

    for name, value in changed.items():
        other = blocklist_stream.ListSpec(**{**base.__dict__, name: value})
        assert key(other) != key(base), name


# ── Pruning ───────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_pruning_keeps_what_a_stored_bundle_points_at(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "dns_agent_bundle_keep_versions", 2)
    server = await _setup(db_session)

    async def change_and_render(n: int) -> None:
        db_session.add(DNSBlockListEntry(list_id=_ALPHA[False], domain=f"gen{n}.example"))
        await db_session.commit()
        row = await _fresh(db_session, server.id)
        await render_and_store(db_session, row, rendered_by=store.RENDERED_BY_WORKER)
        await db_session.commit()

    for n in range(5):
        await change_and_render(n)
    kept = {
        key
        for keys in (await db_session.execute(select(DNSAgentBundle.blocklist_keys))).scalars()
        for key in keys
    }
    stored = set((await db_session.execute(select(DNSBlockListRender.key))).scalars())
    assert len(kept) == 2 and stored == kept


# ── The long-poll and the entries endpoint ────────────────────────────────


@pytest.mark.asyncio
async def test_registering_the_feature_re_renders_the_server(db_session: AsyncSession) -> None:
    server = await _setup(db_session, stream=False)
    row = await _fresh(db_session, server.id)
    seq = int(row.bundle_dirty_seq)
    await _set_packed_blocklists(db_session, row, _FEATURES)
    await db_session.commit()
    row = await _fresh(db_session, server.id)
    assert row.agent_reads_blocklist_stream is True and int(row.bundle_dirty_seq) > seq


@pytest.mark.asyncio
async def test_each_agent_is_served_its_own_shape_and_its_entries(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(agents_api, "LONGPOLL_TIMEOUT_SECONDS", 1)
    monkeypatch.setattr(settings, "dns_agent_bundle_inline_fallback", False)
    server = await _setup(db_session)
    token, _ = mint_agent_token(str(server.id), str(server.agent_id), "fp")
    old = {"Authorization": f"Bearer {token}"}
    new = {**old, "X-Spatium-Agent-Features": _FEATURES}
    url = "/api/v1/dns/agents"

    async def render() -> None:
        row = await _fresh(db_session, server.id)
        await render_and_store(db_session, row, rendered_by=store.RENDERED_BY_WORKER)
        await db_session.commit()

    await render()
    first = await client.get(f"{url}/config", headers=new)
    assert first.status_code == 200
    digest = _digests(first.json())[0]
    entries = await client.get(f"{url}/blocklist/{digest}", headers=new)
    assert entries.status_code == 200
    assert hashlib.sha256(gzip.decompress(entries.content)).hexdigest() == digest

    held = {**new, "If-None-Match": first.headers["etag"]}
    assert (await client.get(f"{url}/config", headers=held)).status_code == 304

    # An entry edit moves the ETag the agent confirms it runs (#7660).
    db_session.add(DNSBlockListEntry(list_id=_ALPHA[False], domain="fresh.example"))
    await db_session.commit()
    await render()
    moved = await client.get(f"{url}/config", headers=held)
    assert moved.status_code == 200 and moved.json()["etag"] != first.json()["etag"]
    assert _digests(moved.json())[0] != digest

    # Names no stored bundle of this server has: retry, never re-register.
    gone = await client.get(f"{url}/blocklist/{'0' * 64}", headers=new)
    assert gone.status_code == 503 and gone.headers["retry-after"]
    other = DNSServer(group_id=server.group_id, name="other", host="192.0.2.55", driver="bind9")
    db_session.add(other)
    await db_session.commit()
    other_token, _ = mint_agent_token(str(other.id), str(other.agent_id), "fp")
    refused = await client.get(
        f"{url}/blocklist/{digest}", headers={"Authorization": f"Bearer {other_token}"}
    )
    assert refused.status_code == 503

    # An agent without the feature is never served the bundle that only names.
    assert (await client.get(f"{url}/config", headers=old)).status_code == 304
    await render()
    plain = await client.get(f"{url}/config", headers=old)
    assert plain.status_code == 200
    assert all("entries_sha256" not in json.dumps(z) for z in plain.json()["blocklists"])
    assert (await db_session.scalar(select(func.count(DNSBlockListRender.key)))) >= 1
