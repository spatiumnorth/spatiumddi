"""A renderer change without a ``RENDERER_REVISION`` bump fails here (#1185).

A process serves a stored DNS bundle only when it came from its own renderer
revision or a newer one. So a change that alters what the renderer emits for
the same database state, without a bump, keeps serving the old renderer's
bytes after an upgrade until something unrelated marks each server: the
defect ``bundle_app_version`` was added to fix, and that #1185 replaced with
the revision.

This renders two fixed groups (one plain, one split-horizon) and compares the
stored bytes with a digest pinned to the current revision. When the renderer
changes on purpose, bump ``RENDERER_REVISION`` in
``app/services/dns/agent_bundle_store.py`` and add the new digests here under
the new revision.
"""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import (
    DNSAcl,
    DNSAclEntry,
    DNSRecord,
    DNSServer,
    DNSServerGroup,
    DNSServerOptions,
    DNSView,
    DNSZone,
)
from app.models.settings import PlatformSettings
from app.services.dns import agent_bundle_store as store
from app.services.dns.agent_config import render_bundle_body

# Every stored-body digest per revision. Add a new entry when you bump; never
# edit an old one, so a bump without a real change still has to be explained.
PINNED_DIGESTS: dict[int, dict[str, str]] = {
    1: {
        "plain": "c69af6546ce6118fe11c4abfeb4abc230e7d4c8b33c679444fa6e06cfba33748",
        "views": "1e70781c25f21f3563a0800205adfaef09b615eb0990e0f4ab8569f9d02bb7a0",
    },
    # #1171: every zone copy carries refresh / retry / expire / minimum, at
    # the ZONE_DEFAULT_* values for these fixtures' zones.
    2: {
        "plain": "f3b09e44127b9a25c77f06180586ee1c935853403f98f72988efa8b35d19a73e",
        "views": "f76b076ee933fc8a82a303ec95e417641820daa18e4fe75af5cf14954b560d8f",
    },
    # #1373: the serial left the plain group's structural etag (views keep it).
    3: {
        "plain": "2ff144dc196f8f186e9a3ba3dcfc6b9f988839d9bf2e2ad6f5ee0596e32138d9",
        "views": "1f827ac5f77c9df550a3dfd5fb644e184a081bb0e908a90f07b4d5d032a8412b",
    },
    # #1373: the zones are listed by name, so the plain group's reverse zone
    # now comes before its forward one (the views group has one zone).
    4: {
        "plain": "90082e1b1aebf1f15faecfdecaa1056b5316cdd884a9479dbad94a84aae1d6ab",
        "views": "1f827ac5f77c9df550a3dfd5fb644e184a081bb0e908a90f07b4d5d032a8412b",
    },
    # #1171's later change under #1373's: a group serves each zone's own SOA
    # timers only once its last BIND9 agent renders them, so these fixtures'
    # zones (no agent has said so) carry the old defaults again. 2 is #1171's
    # stamp of that change alone; 3 and 4 were stamped over its earlier head.
    5: {
        "plain": "4f6e1693cdc51817e42e0e4bd45060a8ffddce72ab6ac343e382235bb9581811",
        "views": "f76b076ee933fc8a82a303ec95e417641820daa18e4fe75af5cf14954b560d8f",
    },
    # #1513: only a Technitium server's bundle changed (``svcb_target_rule``,
    # and SVCB targets the a3d9e5c17b42 migration wrote); these fixtures are
    # BIND9, so their bytes are 5's.
    6: {
        "plain": "4f6e1693cdc51817e42e0e4bd45060a8ffddce72ab6ac343e382235bb9581811",
        "views": "f76b076ee933fc8a82a303ec95e417641820daa18e4fe75af5cf14954b560d8f",
    },
    # #1759: only a Technitium server's bundle changed (``name_target_rule``,
    # and the targets d6b2f81a3c57 wrote); these fixtures are BIND9, so
    # their bytes are 5's and 6's.
    7: {
        "plain": "4f6e1693cdc51817e42e0e4bd45060a8ffddce72ab6ac343e382235bb9581811",
        "views": "f76b076ee933fc8a82a303ec95e417641820daa18e4fe75af5cf14954b560d8f",
    },
    # 8 (#1523): the bundle ships the NOTIFY fields — server options
    # notify_enabled / also_notify / allow_notify + zone allow_query /
    # also_notify / notify_enabled.
    8: {
        "plain": "f7d933cc7f7d4194cbc0afab5f56e878fa547debfeb0455702f08bb76ab5cc19",
        "views": "3e94415136b79039793de83663d182e3a0e329d962c73e2306fc786ba0c178b1",
    },
    # #1786: a BIND9 server's options carry ``allow_recursion``, on top of
    # 8's NOTIFY fields.
    9: {
        "plain": "b0c88e0ffd0dadc9aa87f42812916763a1d1d78a58b41e6d440dbbfed030d422",
        "views": "352e73b9717507d9654ad019bf677f81ca8f739ef61aa3e5ee29640d352d9bde",
    },
    # #1817: the same field, now the local + private networks default for
    # groups that never set it (the fixtures' options rows).
    10: {
        "plain": "af022478ea75fc1b23f6fac003a76d8d8d0d53165668cc5db9ec53ba23e6ade5",
        "views": "22c8d8f537d3b0ea47263eeca1c1218ee6ad6344e8680dd1e131d6d57fbd0940",
    },
    # #1706: a split-horizon group no longer ships the group blocklist zone
    # beside each view's own. These fixtures carry no blocklist, so their
    # bytes are 10's; the blocklist shape is pinned in
    # test_dns_agent_bundle_blocklist_stream_1662.py.
    11: {
        "plain": "af022478ea75fc1b23f6fac003a76d8d8d0d53165668cc5db9ec53ba23e6ade5",
        "views": "22c8d8f537d3b0ea47263eeca1c1218ee6ad6344e8680dd1e131d6d57fbd0940",
    },
    # #2157: a BIND9 bundle's RPZ zones carry ``rpz_sha256``. These fixtures
    # carry no blocklist, so their bytes are 11's: an upgrade re-renders them
    # and no agent sees an ETag move. The blocklist shape is pinned in
    # test_dns_agent_bundle_blocklist_stream_1662.py.
    12: {
        "plain": "af022478ea75fc1b23f6fac003a76d8d8d0d53165668cc5db9ec53ba23e6ade5",
        "views": "22c8d8f537d3b0ea47263eeca1c1218ee6ad6344e8680dd1e131d6d57fbd0940",
    },
    # #2124: only a sinkhole list's entries change (they carry its
    # ``sinkhole_ip``), and these fixtures have none, so their digests are
    # 12's. The sinkhole bytes are pinned in
    # test_dns_agent_bundle_blocklist_stream_1662.py.
    13: {
        "plain": "af022478ea75fc1b23f6fac003a76d8d8d0d53165668cc5db9ec53ba23e6ade5",
        "views": "22c8d8f537d3b0ea47263eeca1c1218ee6ad6344e8680dd1e131d6d57fbd0940",
    },
    # #2264: a non-default group ``allow_query_cache`` is now shipped; these
    # fixtures keep the stored default, so their bytes are 13's.
    14: {
        "plain": "af022478ea75fc1b23f6fac003a76d8d8d0d53165668cc5db9ec53ba23e6ade5",
        "views": "22c8d8f537d3b0ea47263eeca1c1218ee6ad6344e8680dd1e131d6d57fbd0940",
    },
    # #2835: the legacy group key is marked ``loopback``. These fixtures' groups
    # have no legacy key, so their bytes are 14's; the marker is pinned in
    # test_dns_bind9_serial_2835.py.
    15: {
        "plain": "af022478ea75fc1b23f6fac003a76d8d8d0d53165668cc5db9ec53ba23e6ade5",
        "views": "22c8d8f537d3b0ea47263eeca1c1218ee6ad6344e8680dd1e131d6d57fbd0940",
    },
    # #3560/#3609: only a BIND9 group stored at ``yes`` with no anchor, or one
    # holding a static root anchor, renders differently; these fixtures are
    # neither, so their digests are 15's. The bump re-renders the groups that
    # are, at the upgrade.
    16: {
        "plain": "af022478ea75fc1b23f6fac003a76d8d8d0d53165668cc5db9ec53ba23e6ade5",
        "views": "22c8d8f537d3b0ea47263eeca1c1218ee6ad6344e8680dd1e131d6d57fbd0940",
    },
    # #3638: only a pinned zone holding a record scoped to another view renders
    # differently (it leaves that view); these fixtures have none, so their
    # digests are 16's.
    17: {
        "plain": "af022478ea75fc1b23f6fac003a76d8d8d0d53165668cc5db9ec53ba23e6ade5",
        "views": "22c8d8f537d3b0ea47263eeca1c1218ee6ad6344e8680dd1e131d6d57fbd0940",
    },
    # #4594: the bundle options gain query_log_severity,
    # query_log_print_category and query_log_print_severity.
    18: {
        "plain": "87c823765ab7406e0f444b12b69d76a9e39189ffd6320860712e1d384313f3ed",
        "views": "8c24562300c855fbfa2640d462021514fbdb9a30df8bb85c9ea99ea4a4930a53",
    },
    # #3567: the bundle options gain recursive_clients, serve_stale_enabled,
    # stale_answer_ttl and max_stale_ttl.
    19: {
        "plain": "cd9566fad7b5c887701f82063e3a704b9ea3d2e438608d6f36288c2fe1383587",
        "views": "4d3114d90cdd5cd076d1c484c1b848c84049abbe1de78bcd0e39620d063e2142",
    },
    # 20 (#6418) — a BIND9 or Technitium bundle leaves out a blocklist row no
    # server can load. These fixtures have no blocklist.
    20: {
        "plain": "cd9566fad7b5c887701f82063e3a704b9ea3d2e438608d6f36288c2fe1383587",
        "views": "4d3114d90cdd5cd076d1c484c1b848c84049abbe1de78bcd0e39620d063e2142",
    },
    # 21 — an address entry with a zone index that names no interface is left
    # out. These fixtures hold none.
    21: {
        "plain": "cd9566fad7b5c887701f82063e3a704b9ea3d2e438608d6f36288c2fe1383587",
        "views": "4d3114d90cdd5cd076d1c484c1b848c84049abbe1de78bcd0e39620d063e2142",
    },
    # 22 — a blocklist row ending in a policy-zone trigger label is left out.
    # These fixtures have no blocklist.
    22: {
        "plain": "cd9566fad7b5c887701f82063e3a704b9ea3d2e438608d6f36288c2fe1383587",
        "views": "4d3114d90cdd5cd076d1c484c1b848c84049abbe1de78bcd0e39620d063e2142",
    },
    # 23 — a list a left-out zone-index entry would widen ships as ``none``.
    # These fixtures hold none.
    23: {
        "plain": "cd9566fad7b5c887701f82063e3a704b9ea3d2e438608d6f36288c2fe1383587",
        "views": "4d3114d90cdd5cd076d1c484c1b848c84049abbe1de78bcd0e39620d063e2142",
    },
    # 24 — an address ships without its zone index. No fixture holds one.
    24: {
        "plain": "cd9566fad7b5c887701f82063e3a704b9ea3d2e438608d6f36288c2fe1383587",
        "views": "4d3114d90cdd5cd076d1c484c1b848c84049abbe1de78bcd0e39620d063e2142",
    },
    # 25: a BIND9 bundle says which key signs zone transfers
    # (``transfer_key_name``), null for these fixtures' groups without a key.
    25: {
        "plain": "80bdf2165189824d337504fc6f2601f414af5f59e0f6aad03ac69bbed0c8142d",
        "views": "6881aa71e58fbec5035533c102a40feef90043a348d39c3f188f8399d06ca4fa",
    },
}


def _id(n: int) -> uuid.UUID:
    return uuid.UUID(int=n)


def _record(n: int, zone: DNSZone, name: str, rtype: str, value: str, **kw: Any) -> DNSRecord:
    fqdn = zone.name if name == "@" else f"{name}.{zone.name}"
    return DNSRecord(
        id=_id(n), zone_id=zone.id, name=name, fqdn=fqdn, record_type=rtype, value=value, **kw
    )


async def _server(db: AsyncSession, n: int, name: str) -> tuple[DNSServerGroup, DNSServer]:
    group = DNSServerGroup(id=_id(n), name=name, description="revision guard")
    db.add(group)
    await db.flush()
    server = DNSServer(
        id=_id(n + 1),
        agent_id=_id(n + 2),
        group_id=group.id,
        name=f"{name}-ns1",
        host="192.0.2.53",
        port=53,
        driver="bind9",
        is_primary=True,
        is_enabled=True,
    )
    db.add(server)
    await db.flush()
    return group, server


def _zone(n: int, group: DNSServerGroup, name: str, *, kind: str = "forward", **kw: Any) -> DNSZone:
    return DNSZone(
        id=_id(n),
        group_id=group.id,
        name=name,
        zone_type="primary",
        kind=kind,
        primary_ns="ns1.example.test.",
        admin_email="hostmaster.example.test.",
        last_serial=2026092501,
        **kw,
    )


async def _plain(db: AsyncSession) -> DNSServer:
    group, server = await _server(db, 0x1000, "guard-plain")
    db.add(
        DNSServerOptions(
            group_id=group.id,
            forwarders=["192.0.2.1", "192.0.2.2"],
            allow_query=["any"],
        )
    )
    acl = DNSAcl(id=_id(0x1010), group_id=group.id, name="trusted", description="")
    db.add(acl)
    await db.flush()
    db.add_all(
        [
            DNSAclEntry(id=_id(0x1011), acl_id=acl.id, value="192.0.2.0/24", order=0),
            DNSAclEntry(id=_id(0x1012), acl_id=acl.id, value="2001:db8::/32", order=1),
        ]
    )
    forward = _zone(0x1020, group, "example.test.")
    reverse = _zone(0x1021, group, "2.0.192.in-addr.arpa.", kind="reverse")
    db.add_all([forward, reverse])
    await db.flush()
    db.add_all(
        [
            _record(0x1100, forward, "www", "A", "192.0.2.10"),
            _record(0x1101, forward, "www", "AAAA", "2001:db8::10"),
            _record(0x1102, forward, "alias", "CNAME", "www.example.test."),
            _record(0x1103, forward, "@", "MX", "mail.example.test.", priority=10),
            _record(0x1104, forward, "@", "TXT", "v=spf1 -all", ttl=300),
            _record(
                0x1105,
                forward,
                "_sip._tcp",
                "SRV",
                "sip.example.test.",
                priority=10,
                weight=5,
                port=5060,
            ),
            _record(0x1106, forward, "@", "CAA", '0 issue "letsencrypt.org"'),
            _record(0x1107, reverse, "10", "PTR", "www.example.test."),
        ]
    )
    await db.flush()
    return server


async def _views(db: AsyncSession) -> DNSServer:
    group, server = await _server(db, 0x2000, "guard-views")
    internal = DNSView(
        id=_id(0x2010),
        group_id=group.id,
        name="internal",
        match_clients=["192.0.2.0/24"],
        order=0,
    )
    external = DNSView(
        id=_id(0x2011), group_id=group.id, name="external", match_clients=["any"], order=1
    )
    db.add_all([internal, external])
    await db.flush()
    zone = _zone(0x2020, group, "split.test.")
    db.add(zone)
    await db.flush()
    db.add_all(
        [
            _record(0x2100, zone, "www", "A", "192.0.2.20", view_id=internal.id),
            _record(0x2101, zone, "www", "A", "198.51.100.20", view_id=external.id),
            _record(0x2102, zone, "shared", "A", "198.51.100.21"),
        ]
    )
    await db.flush()
    return server


async def _digest(db: AsyncSession, server: DNSServer) -> str:
    rendered = await render_bundle_body(db, server)
    return hashlib.sha256(store.encode_body(rendered.body)).hexdigest()


@pytest.mark.asyncio
async def test_the_renderer_output_matches_its_revision(db_session: AsyncSession) -> None:
    db_session.add(PlatformSettings(id=1))
    await db_session.flush()
    digests = {
        "plain": await _digest(db_session, await _plain(db_session)),
        "views": await _digest(db_session, await _views(db_session)),
    }
    revision = store.RENDERER_REVISION
    assert (
        revision in PINNED_DIGESTS
    ), f"RENDERER_REVISION is {revision}; add PINNED_DIGESTS[{revision}] = {digests!r}"
    assert digests == PINNED_DIGESTS[revision], (
        "The DNS agent bundle renderer's output changed. If that is intended, "
        "bump RENDERER_REVISION in app/services/dns/agent_bundle_store.py and add "
        f"PINNED_DIGESTS[{revision + 1}] = {digests!r} here. Without the bump, "
        "servers keep serving bundles from the old renderer after an upgrade."
    )
