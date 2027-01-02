"""Tests for the DHCP configuration importer (issue #129).

Two layers:

* **Parser layer** — ``parse_kea_config`` / ``parse_isc_config``
  against synthetic configs. Pure-Python; no DB dependency.
* **Commit layer** — preview + commit endpoints exercised through the
  FastAPI test client with a real Postgres-backed session so the IPAM
  link/create resolution, per-scope savepoints, provenance stamping,
  and audit-log rows are covered end-to-end.
"""

from __future__ import annotations

import json

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.dhcp import (
    DHCPClientClass,
    DHCPPool,
    DHCPScope,
    DHCPServerGroup,
    DHCPStaticAssignment,
)
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.dhcp_import import (
    IscImportError,
    KeaImportError,
    drop_invalid_reservations,
    parse_isc_config,
    parse_kea_config,
)
from app.services.dhcp_import.canonical import (
    ImportedPool,
    ImportedReservation,
    ImportedScope,
)

# ── fixtures / helpers ───────────────────────────────────────────────


_KEA_CONF = b"""
{
  // top of the file
  "Dhcp4": {
    "valid-lifetime": 4000,
    "option-data": [ { "name": "domain-name", "data": "example.org" } ],
    "subnet4": [
      {
        "subnet": "192.0.2.0/24",
        "pools": [ { "pool": "192.0.2.10 - 192.0.2.100" } ],
        "option-data": [
          { "name": "routers", "data": "192.0.2.1" },
          { "name": "domain-name-servers", "data": "1.1.1.1, 8.8.8.8" }
        ],
        "reservations": [
          { "hw-address": "aa:bb:cc:dd:ee:ff", "ip-address": "192.0.2.5", "hostname": "printer" }
        ]
      }
    ],
    "client-classes": [ { "name": "voip", "test": "substring(option[60].hex,0,6) == 'Aastra'" } ]
  }
}
"""

_ISC_CONF = b"""
# global config
option domain-name "isc.example";
default-lease-time 600;

subnet 10.5.5.0 netmask 255.255.255.0 {
  range 10.5.5.10 10.5.5.100;
  option routers 10.5.5.1;
  option domain-name-servers 10.5.5.1, 8.8.8.8;
  max-lease-time 7200;
}

host laptop {
  hardware ethernet 01:02:03:04:05:06;
  fixed-address 10.5.5.50;
}

class "pxe" {
  match if substring(option vendor-class-identifier,0,9) = "PXEClient";
}

failover peer "dhcp-failover" { primary; }
"""


async def _make_admin(db: AsyncSession) -> tuple[User, str]:
    user = User(
        username="dhcpimport-admin",
        email="dhcpimport-admin@example.com",
        display_name="dhcpimport-admin",
        hashed_password=hash_password("password123"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return user, create_access_token(str(user.id))


async def _make_group(db: AsyncSession, name: str = "dhcp-import-grp") -> DHCPServerGroup:
    g = DHCPServerGroup(name=name)
    db.add(g)
    await db.flush()
    return g


async def _make_space(db: AsyncSession, name: str = "import-space") -> IPSpace:
    sp = IPSpace(name=name, description="")
    db.add(sp)
    await db.flush()
    return sp


async def _make_block(db: AsyncSession, space: IPSpace, network: str = "192.0.2.0/24") -> IPBlock:
    b = IPBlock(space_id=space.id, network=network, name="b")
    db.add(b)
    await db.flush()
    return b


async def _make_subnet(db: AsyncSession, space: IPSpace, block: IPBlock, network: str) -> Subnet:
    s = Subnet(space_id=space.id, block_id=block.id, network=network)
    db.add(s)
    await db.flush()
    return s


# ── Parser layer — Kea ───────────────────────────────────────────────


def test_kea_basic_scope() -> None:
    p = parse_kea_config(_KEA_CONF)
    assert p.source == "kea"
    assert len(p.scopes) == 1
    sc = p.scopes[0]
    assert sc.subnet_cidr == "192.0.2.0/24"
    assert sc.address_family == "ipv4"
    assert sc.lease_time == 4000
    # global domain-name merged + scope routers/dns-servers
    assert sc.options["domain-name"] == "example.org"
    assert sc.options["routers"] == "192.0.2.1"
    assert sc.options["dns-servers"] == ["1.1.1.1", "8.8.8.8"]
    assert len(sc.pools) == 1
    assert sc.pools[0].start_ip == "192.0.2.10"
    assert sc.pools[0].end_ip == "192.0.2.100"
    assert len(sc.reservations) == 1
    assert sc.reservations[0].mac_address == "aa:bb:cc:dd:ee:ff"
    assert sc.reservations[0].ip_address == "192.0.2.5"
    assert len(p.client_classes) == 1
    assert p.client_classes[0].name == "voip"
    assert p.client_classes[0].supported is True


def test_kea_bare_dhcp4_body() -> None:
    """A config that is the bare Dhcp4 body (no wrapper) parses too."""
    p = parse_kea_config(b'{"subnet4": [{"subnet": "10.0.0.0/8"}]}')
    assert len(p.scopes) == 1
    assert p.scopes[0].subnet_cidr == "10.0.0.0/8"


def test_kea_v6_subnet() -> None:
    p = parse_kea_config(
        b'{"Dhcp6": {"subnet6": [{"subnet": "2001:db8::/64", '
        b'"pools": [{"pool": "2001:db8::10 - 2001:db8::ff"}]}]}}'
    )
    assert len(p.scopes) == 1
    assert p.scopes[0].address_family == "ipv6"
    assert p.scopes[0].v6_address_mode == "stateful"
    assert p.address_family_histogram == {"ipv6": 1}


def test_kea_pool_cidr_form() -> None:
    p = parse_kea_config(
        b'{"subnet4": [{"subnet": "10.0.0.0/24", "pools": [{"pool": "10.0.0.0/25"}]}]}'
    )
    pool = p.scopes[0].pools[0]
    assert pool.start_ip == "10.0.0.0"
    assert pool.end_ip == "10.0.0.127"


def test_kea_invalid_json_raises() -> None:
    with pytest.raises(KeaImportError):
        parse_kea_config(b"this is not json {")


def test_kea_no_subnets_raises() -> None:
    with pytest.raises(KeaImportError):
        parse_kea_config(b'{"Dhcp4": {"valid-lifetime": 3600}}')


# ── Parser layer — ISC ───────────────────────────────────────────────


def test_isc_basic_subnet() -> None:
    p = parse_isc_config(_ISC_CONF)
    assert p.source == "isc_dhcp"
    sc = next(s for s in p.scopes if s.subnet_cidr == "10.5.5.0/24")
    assert sc.lease_time == 600  # inherited global default
    assert sc.max_lease_time == 7200
    assert sc.options["domain-name"] == "isc.example"  # inherited global
    assert sc.options["routers"] == "10.5.5.1"
    assert sc.options["dns-servers"] == ["10.5.5.1", "8.8.8.8"]
    assert len(sc.pools) == 1
    # global host attaches to the containing subnet
    assert any(r.ip_address == "10.5.5.50" for r in sc.reservations)
    assert sc.reservations[0].mac_address == "01:02:03:04:05:06"


def test_isc_class_unsupported_and_failover_listed() -> None:
    p = parse_isc_config(_ISC_CONF)
    assert len(p.client_classes) == 1
    assert p.client_classes[0].name == "pxe"
    assert p.client_classes[0].supported is False
    assert any("failover" in u.lower() for u in p.unsupported)


def test_isc_shared_network_flattened() -> None:
    conf = b"""
shared-network office {
  subnet 10.6.6.0 netmask 255.255.255.0 { range 10.6.6.20 10.6.6.40; }
  subnet 10.7.7.0 netmask 255.255.255.0 { range 10.7.7.20 10.7.7.40; }
}
"""
    p = parse_isc_config(conf)
    cidrs = {s.subnet_cidr for s in p.scopes}
    assert cidrs == {"10.6.6.0/24", "10.7.7.0/24"}
    assert any("shared-network" in w.lower() for w in p.warnings)


def test_isc_empty_raises() -> None:
    with pytest.raises(IscImportError):
        parse_isc_config(b"authoritative;\n")


# ── Commit layer — endpoints ─────────────────────────────────────────


async def _kea_preview(client: AsyncClient, token: str, group_id: str, space_id: str | None = None):
    data = {"target_group_id": group_id}
    if space_id:
        data["ipam_space_id"] = space_id
    resp = await client.post(
        "/api/v1/dhcp/import/kea/preview",
        headers={"Authorization": f"Bearer {token}"},
        files={"file": ("kea.conf", _KEA_CONF, "application/json")},
        data=data,
    )
    return resp


@pytest.mark.asyncio
async def test_kea_preview_endpoint(db_session: AsyncSession, client: AsyncClient) -> None:
    _, token = await _make_admin(db_session)
    group = await _make_group(db_session)
    await db_session.commit()

    resp = await _kea_preview(client, token, str(group.id))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["source"] == "kea"
    assert len(body["scopes"]) == 1
    assert body["scopes"][0]["subnet_cidr"] == "192.0.2.0/24"
    assert body["total_pools"] == 1
    assert body["total_reservations"] == 1
    assert body["conflicts"] == []  # no IPAM subnet matches yet


@pytest.mark.asyncio
async def test_kea_commit_autocreates_subnet_with_provenance(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    _, token = await _make_admin(db_session)
    group = await _make_group(db_session)
    space = await _make_space(db_session)
    block = await _make_block(db_session, space, "192.0.2.0/24")
    await db_session.commit()

    preview = (await _kea_preview(client, token, str(group.id), str(space.id))).json()
    resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "target_group_id": str(group.id),
            "ipam_space_id": str(space.id),
            "ipam_block_id": str(block.id),
            "plan": preview,
            "conflict_actions": {},
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total_scopes_created"] == 1
    assert body["total_subnets_created"] == 1
    assert body["total_pools_created"] == 1
    assert body["total_reservations_created"] == 1
    assert body["client_classes_created"] == 1
    assert body["scopes"][0]["action_taken"] == "created"

    # subnet auto-created + linked to the group
    subnet = (
        await db_session.execute(select(Subnet).where(Subnet.network == "192.0.2.0/24"))
    ).scalar_one()
    assert str(subnet.dhcp_server_group_id) == str(group.id)
    # Usable size, as every other create path stores it (#3093, #2411):
    # network + broadcast are left out of a v4 subnet's total.
    assert subnet.total_ips == 254

    # scope + provenance
    scope = (
        (await db_session.execute(select(DHCPScope).where(DHCPScope.subnet_id == subnet.id)))
        .unique()
        .scalar_one()
    )
    assert scope.import_source == "kea"
    assert scope.imported_at is not None
    pool = (
        await db_session.execute(select(DHCPPool).where(DHCPPool.scope_id == scope.id))
    ).scalar_one()
    assert pool.import_source == "kea"
    static = (
        await db_session.execute(
            select(DHCPStaticAssignment).where(DHCPStaticAssignment.scope_id == scope.id)
        )
    ).scalar_one()
    assert static.mac_address == "aa:bb:cc:dd:ee:ff"
    cc = (
        await db_session.execute(
            select(DHCPClientClass).where(DHCPClientClass.group_id == group.id)
        )
    ).scalar_one()
    assert cc.name == "voip"
    assert cc.import_source == "kea"

    # audit row
    audit = (
        await db_session.execute(
            select(AuditLog).where(
                AuditLog.resource_type == "dhcp_scope", AuditLog.resource_id == str(scope.id)
            )
        )
    ).scalar_one()
    assert audit.action == "create"


@pytest.mark.asyncio
async def test_kea_commit_links_existing_subnet(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """A scope whose CIDR already matches an IPAM subnet links to it
    (no auto-create) even in link-only mode (no space/block in body)."""
    _, token = await _make_admin(db_session)
    group = await _make_group(db_session)
    space = await _make_space(db_session)
    block = await _make_block(db_session, space, "192.0.2.0/24")
    await _make_subnet(db_session, space, block, "192.0.2.0/24")
    await db_session.commit()

    preview = (await _kea_preview(client, token, str(group.id))).json()
    # preview should flag the existing subnet (link, not conflict)
    assert preview["conflicts"][0]["existing_subnet_id"] is not None
    assert preview["conflicts"][0]["existing_scope_id"] is None

    resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "target_group_id": str(group.id),
            "plan": preview,
            "conflict_actions": {},
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total_scopes_created"] == 1
    assert body["total_subnets_created"] == 0  # linked, not created


@pytest.mark.asyncio
async def test_kea_commit_link_only_fails_without_subnet(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """Link-only mode (no space/block) + no matching subnet → the scope
    fails with an actionable error, not a 500."""
    _, token = await _make_admin(db_session)
    group = await _make_group(db_session)
    await db_session.commit()

    preview = (await _kea_preview(client, token, str(group.id))).json()
    resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers={"Authorization": f"Bearer {token}"},
        json={"target_group_id": str(group.id), "plan": preview, "conflict_actions": {}},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total_scopes_failed"] == 1
    assert "No IPAM subnet matches" in body["scopes"][0]["error"]


@pytest.mark.asyncio
async def test_kea_commit_skip_then_overwrite(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    _, token = await _make_admin(db_session)
    group = await _make_group(db_session)
    space = await _make_space(db_session)
    block = await _make_block(db_session, space, "192.0.2.0/24")
    subnet = await _make_subnet(db_session, space, block, "192.0.2.0/24")
    # an existing scope already serves this subnet in the group
    existing = DHCPScope(group_id=group.id, subnet_id=subnet.id, name="old")
    db_session.add(existing)
    await db_session.commit()

    preview = (await _kea_preview(client, token, str(group.id))).json()
    assert preview["conflicts"][0]["existing_scope_id"] is not None

    # default skip
    skip_resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers={"Authorization": f"Bearer {token}"},
        json={"target_group_id": str(group.id), "plan": preview, "conflict_actions": {}},
    )
    assert skip_resp.status_code == 200
    assert skip_resp.json()["total_scopes_skipped"] == 1

    # explicit overwrite
    ow_resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "target_group_id": str(group.id),
            "plan": preview,
            "conflict_actions": {"192.0.2.0/24": {"action": "overwrite"}},
        },
    )
    assert ow_resp.status_code == 200, ow_resp.text
    assert ow_resp.json()["total_scopes_overwrote"] == 1
    # the new scope replaced the old; only one scope on the subnet
    scopes = (
        (
            await db_session.execute(
                select(DHCPScope).where(
                    DHCPScope.subnet_id == subnet.id, DHCPScope.deleted_at.is_(None)
                )
            )
        )
        .unique()
        .scalars()
        .all()
    )
    assert len(scopes) == 1
    assert scopes[0].import_source == "kea"


@pytest.mark.asyncio
async def test_kea_commit_soft_deleted_scope_overwrite_refused(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """A soft-deleted scope is flagged in the preview, and Overwrite on it is
    refused: it would purge the Trash entry and its reservations' addresses for
    good (#5815). Skip still works, and nothing is deleted."""
    from datetime import UTC, datetime

    _, token = await _make_admin(db_session)
    group = await _make_group(db_session)
    space = await _make_space(db_session)
    block = await _make_block(db_session, space, "192.0.2.0/24")
    subnet = await _make_subnet(db_session, space, block, "192.0.2.0/24")
    trashed = DHCPScope(
        group_id=group.id,
        subnet_id=subnet.id,
        name="trashed",
        deleted_at=datetime.now(UTC),
    )
    db_session.add(trashed)
    await db_session.flush()
    # a reservation whose IPAM address the scope's delete kept
    kept = IPAddress(subnet_id=subnet.id, address="192.0.2.10", status="static_dhcp")
    db_session.add(kept)
    await db_session.flush()
    db_session.add(
        DHCPStaticAssignment(
            scope_id=trashed.id,
            ip_address="192.0.2.10",
            mac_address="aa:bb:cc:00:00:10",
            ip_address_id=kept.id,
            deleted_at=datetime.now(UTC),
        )
    )
    await db_session.commit()
    trashed_id = trashed.id
    kept_id = kept.id

    preview = (await _kea_preview(client, token, str(group.id))).json()
    conflict = preview["conflicts"][0]
    assert conflict["existing_scope_id"] is not None
    assert conflict["soft_deleted"] is True

    resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "target_group_id": str(group.id),
            "plan": preview,
            "conflict_actions": {"192.0.2.0/24": {"action": "overwrite"}},
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total_scopes_overwrote"] == 0
    assert body["total_scopes_failed"] == 1
    assert "Trash" in str(body)
    # the trashed scope is still there, still trashed
    still = (
        await db_session.execute(
            select(DHCPScope)
            .where(DHCPScope.id == trashed_id)
            .execution_options(include_deleted=True)
        )
    ).scalar_one_or_none()
    assert still is not None
    assert still.deleted_at is not None
    # and so is the address its reservation kept
    assert (await db_session.get(IPAddress, kept_id)) is not None


@pytest.mark.asyncio
async def test_isc_preview_and_commit(db_session: AsyncSession, client: AsyncClient) -> None:
    _, token = await _make_admin(db_session)
    group = await _make_group(db_session)
    space = await _make_space(db_session)
    block = await _make_block(db_session, space, "10.5.5.0/24")
    await db_session.commit()

    preview_resp = await client.post(
        "/api/v1/dhcp/import/isc/preview",
        headers={"Authorization": f"Bearer {token}"},
        files={"file": ("dhcpd.conf", _ISC_CONF, "text/plain")},
        data={"target_group_id": str(group.id), "ipam_space_id": str(space.id)},
    )
    assert preview_resp.status_code == 200, preview_resp.text
    preview = preview_resp.json()
    assert any(s["subnet_cidr"] == "10.5.5.0/24" for s in preview["scopes"])

    commit_resp = await client.post(
        "/api/v1/dhcp/import/isc/commit",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "target_group_id": str(group.id),
            "ipam_space_id": str(space.id),
            "ipam_block_id": str(block.id),
            "plan": preview,
            "conflict_actions": {},
        },
    )
    assert commit_resp.status_code == 200, commit_resp.text
    body = commit_resp.json()
    assert body["total_scopes_created"] == 1
    # ISC classes are unsupported → never created
    assert body["client_classes_created"] == 0


@pytest.mark.asyncio
async def test_windows_servers_endpoint_empty(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    _, token = await _make_admin(db_session)
    await db_session.commit()
    resp = await client.get(
        "/api/v1/dhcp/import/windows/servers",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_commit_source_mismatch_400(db_session: AsyncSession, client: AsyncClient) -> None:
    _, token = await _make_admin(db_session)
    group = await _make_group(db_session)
    await db_session.commit()
    preview = (await _kea_preview(client, token, str(group.id))).json()
    resp = await client.post(
        "/api/v1/dhcp/import/isc/commit",  # wrong endpoint for a kea plan
        headers={"Authorization": f"Bearer {token}"},
        json={"target_group_id": str(group.id), "plan": preview, "conflict_actions": {}},
    )
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_kea_commit_failed_scope_does_not_poison_the_next_2816(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """A scope that fails rolls back only itself (#2816): the scope after it
    is created and audited, and the route answers 200, not 500."""
    _, token = await _make_admin(db_session)
    group = await _make_group(db_session)
    space = await _make_space(db_session)
    block = await _make_block(db_session, space, "10.9.0.0/16")
    await _make_subnet(db_session, space, block, "10.9.9.0/24")
    await _make_subnet(db_session, space, block, "10.9.10.0/24")
    await db_session.commit()

    # Link-only (no space). The first scope carries a reservation whose MAC
    # the MACADDR column rejects, so its write RAISES (not a returned
    # failure); the second must still land.
    plan = (await _kea_preview(client, token, str(group.id))).json()
    # The reservation address must sit in each scope's subnet (#3335).
    res0 = plan["scopes"][0]["reservations"][0]
    good_res = {**res0, "ip_address": "10.9.10.5"}
    good = {**plan["scopes"][0], "subnet_cidr": "10.9.10.0/24", "reservations": [good_res]}
    bad_res = {**res0, "ip_address": "10.9.9.5", "mac_address": "not-a-mac"}
    bad = {**plan["scopes"][0], "subnet_cidr": "10.9.9.0/24", "reservations": [bad_res]}
    plan["scopes"] = [bad, good]
    resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers={"Authorization": f"Bearer {token}"},
        json={"target_group_id": str(group.id), "plan": plan, "conflict_actions": {}},
    )
    assert resp.status_code == 200, resp.text
    scopes = resp.json()["scopes"]
    assert [x["action_taken"] for x in scopes] == ["failed", "created"], scopes
    audits = (
        (await db_session.execute(select(AuditLog).where(AuditLog.resource_type == "dhcp_scope")))
        .scalars()
        .all()
    )
    assert len(audits) == 1


# ── Pool syntax (#3037) ──────────────────────────────────────────────


def _kea_pools(subnet: str, *pools: str):
    body = {
        "subnet4" if ":" not in subnet else "subnet6": [
            {"subnet": subnet, "pools": [{"pool": p} for p in pools]}
        ]
    }
    return parse_kea_config(json.dumps(body).encode()).scopes[0]


@pytest.mark.parametrize(
    "pool",
    [
        "10.0.0.100-10.0.0.150",
        "10.0.0.100 - 10.0.0.150",
        "10.0.0.100 -10.0.0.150",
        " 10.0.0.100- 10.0.0.150 ",
    ],
)
def test_kea_pool_dash_with_any_spacing_3037(pool: str) -> None:
    sc = _kea_pools("10.0.0.0/24", pool)
    assert [(p.start_ip, p.end_ip) for p in sc.pools] == [("10.0.0.100", "10.0.0.150")]
    assert sc.parse_warnings == []


def test_kea_pool_v6_no_spaces_3037() -> None:
    sc = _kea_pools("2001:db8::/64", "2001:db8::10-2001:db8::20")
    assert [(p.start_ip, p.end_ip) for p in sc.pools] == [("2001:db8::10", "2001:db8::20")]


def test_kea_pool_v6_prefix_form_3037() -> None:
    sc = _kea_pools("2001:db8::/64", "2001:db8::/120")
    assert (sc.pools[0].start_ip, sc.pools[0].end_ip) == ("2001:db8::", "2001:db8::ff")


@pytest.mark.parametrize(
    "pool",
    ["not-an-ip", "10.0.0.150-10.0.0.100", "10.1.0.1-10.1.0.9", "10.0.0.1-", "banana"],
)
def test_kea_bad_pool_is_a_preview_warning_3037(pool: str) -> None:
    sc = _kea_pools("10.0.0.0/24", pool)
    assert sc.pools == []
    assert len(sc.parse_warnings) == 1
    assert repr(pool) in sc.parse_warnings[0]


def test_isc_range_outside_subnet_is_a_preview_warning_3037() -> None:
    p = parse_isc_config(
        b"subnet 10.0.0.0 netmask 255.255.255.0 {\n"
        b"  range 10.0.0.10 10.0.0.20;\n  range 10.5.0.10 10.5.0.20;\n}\n"
    )
    sc = p.scopes[0]
    assert [(x.start_ip, x.end_ip) for x in sc.pools] == [("10.0.0.10", "10.0.0.20")]
    assert any("10.5.0.10" in w for w in sc.parse_warnings)


@pytest.mark.asyncio
async def test_kea_commit_bad_pool_error_has_no_sql_3037(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    _, token = await _make_admin(db_session)
    group = await _make_group(db_session)
    space = await _make_space(db_session)
    block = await _make_block(db_session, space, "192.0.2.0/24")
    await db_session.commit()

    plan = (await _kea_preview(client, token, str(group.id))).json()
    # A value the column refuses at the database (the MACADDR cast), so the
    # failure is the driver's own error, which carries the SQL.
    plan["scopes"][0]["reservations"][0]["mac_address"] = "not-a-mac"
    resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "target_group_id": str(group.id),
            "ipam_space_id": str(space.id),
            "ipam_block_id": str(block.id),
            "plan": plan,
            "conflict_actions": {},
        },
    )
    assert resp.status_code == 200, resp.text
    scope = resp.json()["scopes"][0]
    assert scope["action_taken"] == "failed"
    assert "SQL" not in scope["error"] and "INSERT" not in scope["error"]
    assert "asyncpg" not in scope["error"]


@pytest.mark.parametrize("pool", ["10.0.0.1-10.0.0.2-10.0.0.3", "", "   "])
def test_kea_pool_kea_rejects_is_a_preview_warning_3037(pool: str) -> None:
    sc = _kea_pools("10.0.0.0/24", pool)
    assert sc.pools == []
    assert len(sc.parse_warnings) == 1


def test_isc_range_written_high_to_low_is_kept_3037() -> None:
    """dhcpd reads ``range high low`` as the same range, so the import must
    not drop it as invalid."""
    p = parse_isc_config(
        b"subnet 10.0.0.0 netmask 255.255.255.0 {\n  range 10.0.0.50 10.0.0.10;\n}\n"
    )
    sc = p.scopes[0]
    assert [(x.start_ip, x.end_ip) for x in sc.pools] == [("10.0.0.10", "10.0.0.50")]
    assert sc.parse_warnings == []


def test_isc_range6_prefix_and_temporary_3037() -> None:
    p = parse_isc_config(
        b"subnet6 2001:db8::/64 {\n  range6 2001:db8::/120 temporary;\n"
        b"  range6 2001:db8::1:0 2001:db8::1:ff;\n}\n"
    )
    sc = p.scopes[0]
    assert [(x.start_ip, x.end_ip) for x in sc.pools] == [
        ("2001:db8::", "2001:db8::ff"),
        ("2001:db8::1:0", "2001:db8::1:ff"),
    ]
    # The temporary range is kept as an ordinary pool, and said (#6668).
    assert len(sc.parse_warnings) == 1 and "temporary" in sc.parse_warnings[0]


@pytest.mark.asyncio
async def test_kea_commit_rechecks_pools_in_the_plan_3037(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """The commit takes the plan the client sends back, so a pool the parser
    would have refused (here, valid addresses outside the subnet, which an
    INET column accepts) is dropped and named there too, not stored."""
    _, token = await _make_admin(db_session)
    group = await _make_group(db_session)
    space = await _make_space(db_session)
    block = await _make_block(db_session, space, "192.0.2.0/24")
    await db_session.commit()

    plan = (await _kea_preview(client, token, str(group.id))).json()
    plan["scopes"][0]["pools"].append(
        {**plan["scopes"][0]["pools"][0], "start_ip": "10.1.1.1", "end_ip": "10.1.1.9"}
    )
    resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "target_group_id": str(group.id),
            "ipam_space_id": str(space.id),
            "ipam_block_id": str(block.id),
            "plan": plan,
            "conflict_actions": {},
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["scopes"][0]["action_taken"] == "created"
    assert body["scopes"][0]["pools_created"] == 1
    assert any("10.1.1.1" in w for w in body["warnings"]), body["warnings"]
    starts = (await db_session.execute(select(DHCPPool.start_ip))).scalars().all()
    assert [str(x) for x in starts] == ["192.0.2.10"]


# ── #3097: every dropped pool gets a note ────────────────────────────


def test_kea_pool_that_is_not_an_object_is_a_preview_warning_3097() -> None:
    body = {
        "subnet4": [
            {
                "subnet": "10.0.0.0/24",
                "pools": [{"pool": "10.0.0.10-10.0.0.20"}, "10.0.0.30-10.0.0.40"],
            }
        ]
    }
    sc = parse_kea_config(json.dumps(body).encode()).scopes[0]
    assert [(p.start_ip, p.end_ip) for p in sc.pools] == [("10.0.0.10", "10.0.0.20")]
    assert len(sc.parse_warnings) == 1
    assert "10.0.0.30-10.0.0.40" in sc.parse_warnings[0]


def test_isc_range_with_no_address_is_a_preview_warning_3097() -> None:
    p = parse_isc_config(
        b"subnet 10.0.0.0 netmask 255.255.255.0 {\n"
        b"  range 10.0.0.10 10.0.0.20;\n  range dynamic-bootp;\n"
        b"  pool { range; }\n}\n"
    )
    sc = p.scopes[0]
    assert [(x.start_ip, x.end_ip) for x in sc.pools] == [("10.0.0.10", "10.0.0.20")]
    notes = [w for w in sc.parse_warnings if "no address" in w]
    assert len(notes) == 2
    assert any("dynamic-bootp" in w for w in notes)


def test_windows_pool_with_no_end_is_a_preview_warning_3097() -> None:
    from app.services.dhcp_import.windows_dhcp_pull import _scope_from_dict

    sc = _scope_from_dict(
        {
            "subnet_cidr": "10.0.0.0/24",
            "pools": [
                {"start_ip": "10.0.0.10", "end_ip": "10.0.0.20"},
                {"start_ip": "10.0.0.30", "end_ip": None},
            ],
        }
    )
    assert sc is not None
    assert len(sc.pools) == 1
    assert len(sc.parse_warnings) == 1
    assert "10.0.0.30" in sc.parse_warnings[0]


_V6_64_IMPORTS_3093 = [
    pytest.param(
        "kea",
        "kea.conf",
        '{"Dhcp6": {"subnet6": [{"id": 64, "subnet": "2001:db8:6::/64", "pools": []}]}}',
        [],
        id="kea-no-pool",
    ),
    pytest.param(
        "kea",
        "kea.conf",
        '{"Dhcp6": {"subnet6": [{"id": 64, "subnet": "2001:db8:6::/64", '
        '"pools": [{"pool": "2001:db8:6::100 - 2001:db8:6::1ff"}]}]}}',
        [("2001:db8:6::100", "2001:db8:6::1ff")],
        id="kea-range-pool",
    ),
    pytest.param(
        "isc",
        "dhcpd6.conf",
        "subnet6 2001:db8:6::/64 {\n  range6 2001:db8:6::100 2001:db8:6::1ff;\n}\n",
        [("2001:db8:6::100", "2001:db8:6::1ff")],
        id="isc-range6",
    ),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(("source", "filename", "conf", "pools"), _V6_64_IMPORTS_3093)
async def test_commit_autocreates_v6_64_subnet_3093(
    db_session: AsyncSession,
    client: AsyncClient,
    source: str,
    filename: str,
    conf: str,
    pools: list[tuple[str, str]],
) -> None:
    """A /64 has 2**64 addresses, one past BIGINT: the auto-created Subnet's
    ``total_ips`` must be clamped like every other creation path, so a v6
    scope whose /64 is not yet in IPAM imports — with or without pools, from
    any source (they share one commit path)."""
    _, token = await _make_admin(db_session)
    group = await _make_group(db_session)
    space = await _make_space(db_session)
    block = await _make_block(db_session, space, "2001:db8::/32")
    await db_session.commit()

    headers = {"Authorization": f"Bearer {token}"}
    preview_resp = await client.post(
        f"/api/v1/dhcp/import/{source}/preview",
        headers=headers,
        files={"file": (filename, conf, "application/octet-stream")},
        data={"target_group_id": str(group.id), "ipam_space_id": str(space.id)},
    )
    assert preview_resp.status_code == 200, preview_resp.text
    resp = await client.post(
        f"/api/v1/dhcp/import/{source}/commit",
        headers=headers,
        json={
            "target_group_id": str(group.id),
            "ipam_space_id": str(space.id),
            "ipam_block_id": str(block.id),
            "plan": preview_resp.json(),
            "conflict_actions": {},
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["scopes"][0]["action_taken"] == "created", body
    assert body["total_subnets_created"] == 1
    subnet = (
        await db_session.execute(select(Subnet).where(Subnet.network == "2001:db8:6::/64"))
    ).scalar_one()
    assert subnet.total_ips == 2**63 - 1
    scope = (
        await db_session.execute(select(DHCPScope).where(DHCPScope.subnet_id == subnet.id))
    ).scalar_one()
    assert scope.address_family == "ipv6"
    got = (
        await db_session.execute(
            select(DHCPPool.start_ip, DHCPPool.end_ip).where(DHCPPool.scope_id == scope.id)
        )
    ).all()
    assert sorted((str(a), str(b)) for a, b in got) == pools


# ── Reservation addresses + shared networks (#3335, #3336) ───────────


def _res(ip: str, mac: str, **extra) -> dict:
    return {"hw-address": mac, "ip-address": ip, **extra}


_KEA_3335 = {
    "Dhcp4": {
        "subnet4": [
            {
                "subnet": "10.236.1.0/24",
                "reservations": [
                    _res("10.236.1.10", "aa:bb:cc:00:00:01"),
                    _res("10.236.9.11", "aa:bb:cc:00:00:02"),
                ],
            },
            {
                "subnet": "10.236.2.0/24",
                "reservations": [_res("10.236.2.300", "aa:bb:cc:00:00:03")],
            },
        ]
    }
}


@pytest.mark.asyncio
async def test_kea_import_drops_bad_reservations_and_names_them_3335(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    _, token = await _make_admin(db_session)
    group = await _make_group(db_session)
    space = await _make_space(db_session)
    block = await _make_block(db_session, space, "10.236.0.0/16")
    await db_session.commit()
    hdr = {"Authorization": f"Bearer {token}"}

    resp = await client.post(
        "/api/v1/dhcp/import/kea/preview",
        headers=hdr,
        files={"file": ("k.conf", json.dumps(_KEA_3335).encode(), "application/json")},
        data={"target_group_id": str(group.id), "ipam_space_id": str(space.id)},
    )
    assert resp.status_code == 200, resp.text
    plan = resp.json()
    text = " ".join(plan["warnings"])
    assert "10.236.9.11" in text and "outside 10.236.1.0/24" in text
    assert "10.236.2.300" in text
    assert plan["total_reservations"] == 1

    resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers=hdr,
        json={
            "target_group_id": str(group.id),
            "ipam_space_id": str(space.id),
            "ipam_block_id": str(block.id),
            "plan": plan,
            "conflict_actions": {},
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert [s["action_taken"] for s in body["scopes"]] == ["created", "created"]
    assert body["total_reservations_created"] == 1
    stored = (await db_session.execute(select(DHCPStaticAssignment.ip_address))).scalars().all()
    assert [str(i) for i in stored] == ["10.236.1.10"]

    # A client that sends the unfiltered plan straight to commit gets the same.
    plan["scopes"][0]["reservations"].append(
        {"ip_address": "10.236.9.11", "mac_address": "aa:bb:cc:00:00:09", "hostname": ""}
    )
    resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers=hdr,
        json={
            "target_group_id": str(group.id),
            "ipam_space_id": str(space.id),
            "plan": plan,
            "conflict_actions": {"10.236.1.0/24": {"action": "overwrite"}},
        },
    )
    assert resp.status_code == 200, resp.text
    assert any("10.236.9.11" in w for w in resp.json()["warnings"])
    stored = (await db_session.execute(select(DHCPStaticAssignment.ip_address))).scalars().all()
    assert all(str(i).startswith("10.236.1.") for i in stored)


def test_kea_shared_networks_flattened_3336() -> None:
    p = parse_kea_config(
        json.dumps(
            {
                "Dhcp4": {
                    "subnet4": [{"subnet": "10.236.3.0/24"}],
                    "shared-networks": [
                        {
                            "name": "sn1",
                            "option-data": [{"name": "routers", "data": "10.236.4.1"}],
                            "subnet4": [{"subnet": "10.236.4.0/24"}],
                        }
                    ],
                }
            }
        ).encode()
    )
    assert [s.subnet_cidr for s in p.scopes] == ["10.236.3.0/24", "10.236.4.0/24"]
    assert any("sn1" in w and "flattened" in w for w in p.warnings)
    assert p.scopes[1].options  # inherited from the shared network


def test_kea_only_shared_networks_is_a_config_3336() -> None:
    p = parse_kea_config(
        json.dumps(
            {
                "Dhcp4": {
                    "shared-networks": [{"name": "x", "subnet4": [{"subnet": "10.236.5.0/24"}]}]
                }
            }
        ).encode()
    )
    assert [s.subnet_cidr for s in p.scopes] == ["10.236.5.0/24"]


def test_kea_v6_reservation_extras_named_3336() -> None:
    p = parse_kea_config(
        json.dumps(
            {
                "Dhcp6": {
                    "subnet6": [
                        {
                            "subnet": "fd36:236::/64",
                            "reservations": [
                                {
                                    "hw-address": "aa:bb:cc:00:00:01",
                                    "ip-addresses": ["fd36:236::10", "fd36:236::11"],
                                    "prefixes": ["fd36:236:1::/64"],
                                }
                            ],
                        }
                    ]
                }
            }
        ).encode()
    )
    w = " ".join(p.scopes[0].parse_warnings)
    assert "fd36:236::11" in w and "fd36:236:1::/64" in w


def test_kea_shared_network_inheritance_member_wins_3336() -> None:
    """A member inherits the network's options and modelled lifetimes, its own
    value wins, and the serving settings a scope cannot carry are named."""
    p = parse_kea_config(
        json.dumps(
            {
                "Dhcp4": {
                    "valid-lifetime": 100,
                    "shared-networks": [
                        {
                            "name": "sn",
                            "interface": "eth1",
                            "relay": {"ip-addresses": ["10.7.0.1"]},
                            "renew-timer": 50,
                            "valid-lifetime": 600,
                            "min-valid-lifetime": 300,
                            "ddns-send-updates": True,
                            "option-data": [
                                {"name": "routers", "data": "10.7.1.1"},
                                {"name": "domain-name", "data": "sn.example"},
                            ],
                            "subnet4": [
                                {
                                    "subnet": "10.7.1.0/24",
                                    "option-data": [{"name": "routers", "data": "10.7.1.254"}],
                                },
                                {
                                    "subnet": "10.7.2.0/24",
                                    "valid-lifetime": 900,
                                    "ddns-send-updates": False,
                                    "client-class": "voip",
                                },
                            ],
                        }
                    ],
                }
            }
        ).encode()
    )
    a, b = p.scopes
    assert a.options["routers"] == "10.7.1.254"  # member's own option wins
    assert a.options["domain-name"] == "sn.example"  # the rest inherited
    assert (a.lease_time, a.min_lease_time, a.ddns_enabled) == (600, 300, True)
    assert (b.lease_time, b.min_lease_time, b.ddns_enabled) == (900, 300, False)
    text = " ".join(p.warnings)
    assert "interface" in text and "renew-timer" in text
    assert a.relay_addresses == b.relay_addresses == ["10.7.0.1"]  # held, so kept (#6667)
    assert any("client-class" in w for w in b.parse_warnings)


def test_kea_bare_shared_networks_body_is_one_family_3336() -> None:
    """A bare body of v4 shared networks is not read as Dhcp6 too, which would
    turn its client-classes into dual-stack twins."""
    p = parse_kea_config(
        json.dumps(
            {
                "shared-networks": [{"name": "b", "subnet4": [{"subnet": "10.8.0.0/24"}]}],
                "client-classes": [{"name": "c", "test": "member('ALL')"}],
            }
        ).encode()
    )
    assert [s.subnet_cidr for s in p.scopes] == ["10.8.0.0/24"]
    assert [(c.name, c.address_family) for c in p.client_classes] == [("c", "ipv4")]
    assert not any("Dhcp6" in w for w in p.warnings)


def test_kea_mac_reservation_with_no_address_is_named_3336() -> None:
    p = parse_kea_config(
        json.dumps(
            {
                "Dhcp6": {
                    "subnet6": [
                        {
                            "subnet": "fd37::/64",
                            "reservations": [
                                {"hw-address": "aa:bb:cc:00:00:07", "prefixes": ["fd37:1::/64"]},
                                {"hw-address": "not-a-mac", "ip-addresses": ["fd37::9"]},
                            ],
                        }
                    ]
                }
            }
        ).encode()
    )
    w = " ".join(p.scopes[0].parse_warnings)
    assert "aa:bb:cc:00:00:07" in w and "reserves no address" in w
    assert "not-a-mac" in w


def _scope(cidr: str, *ips: str) -> ImportedScope:
    return ImportedScope(
        subnet_cidr=cidr,
        address_family="ipv6" if ":" in cidr else "ipv4",
        pools=[ImportedPool(start_ip="10.6.0.10", end_ip="10.6.0.20")],
        reservations=[
            ImportedReservation(ip_address=ip, mac_address=f"aa:bb:cc:00:01:{i:02x}")
            for i, ip in enumerate(ips)
        ],
    )


def test_drop_invalid_reservations_keeps_every_address_in_the_subnet_3335() -> None:
    """In-pool, pool-boundary, outside-the-pool and network / broadcast
    addresses are all inside the subnet, so all are kept (the static form's
    rule); the wrong family and outside the subnet are dropped and named."""
    scope = _scope(
        "10.6.0.0/24",
        "10.6.0.10",  # pool start
        "10.6.0.15",  # inside the pool
        "10.6.0.20",  # pool end
        "10.6.0.200",  # outside the pool, inside the subnet
        "10.6.0.0",
        "10.6.0.255",
        " 10.6.0.30 ",
        "10.6.1.1",
        "fd00::1",
    )
    warnings = drop_invalid_reservations([scope])
    assert [r.ip_address for r in scope.reservations] == [
        "10.6.0.10",
        "10.6.0.15",
        "10.6.0.20",
        "10.6.0.200",
        "10.6.0.0",
        "10.6.0.255",
        "10.6.0.30",  # canonical spelling is what the commit stores
    ]
    assert len(warnings) == 2
    assert "10.6.1.1" in warnings[0] and "outside 10.6.0.0/24" in warnings[0]
    assert "fd00::1" in warnings[1] and "family" in warnings[1]


@pytest.mark.asyncio
async def test_dropped_reservation_is_not_also_named_for_its_hostname_3335(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """The preview names a dropped reservation once, for its address — not
    also as 'imported with no hostname', which it is not."""
    _, token = await _make_admin(db_session)
    group = await _make_group(db_session)
    await db_session.commit()
    conf = {
        "Dhcp4": {
            "subnet4": [
                {
                    "subnet": "10.13.1.0/24",
                    "reservations": [_res("10.13.9.9", "aa:bb:cc:00:03:01", hostname="bad_name")],
                }
            ]
        }
    }
    resp = await client.post(
        "/api/v1/dhcp/import/kea/preview",
        headers={"Authorization": f"Bearer {token}"},
        files={"file": ("k.conf", json.dumps(conf).encode(), "application/json")},
        data={"target_group_id": str(group.id)},
    )
    assert resp.status_code == 200, resp.text
    named = [w for w in resp.json()["warnings"] if "10.13.9.9" in w]
    assert len(named) == 1 and "outside 10.13.1.0/24" in named[0], named


@pytest.mark.asyncio
async def test_isc_host_inside_subnet_block_outside_it_is_dropped_3335(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    """ISC: a host written inside a subnet block that does not hold its
    fixed-address is named in the preview and never stored."""
    _, token = await _make_admin(db_session)
    group = await _make_group(db_session)
    space = await _make_space(db_session)
    block = await _make_block(db_session, space, "10.12.0.0/16")
    await db_session.commit()
    conf = b"""
subnet 10.12.1.0 netmask 255.255.255.0 {
  range 10.12.1.10 10.12.1.20;
  host good { hardware ethernet aa:bb:cc:00:02:01; fixed-address 10.12.1.15; }
  host stray { hardware ethernet aa:bb:cc:00:02:02; fixed-address 10.12.9.9; }
}
"""
    hdr = {"Authorization": f"Bearer {token}"}
    resp = await client.post(
        "/api/v1/dhcp/import/isc/preview",
        headers=hdr,
        files={"file": ("dhcpd.conf", conf, "text/plain")},
        data={"target_group_id": str(group.id), "ipam_space_id": str(space.id)},
    )
    assert resp.status_code == 200, resp.text
    plan = resp.json()
    assert any("10.12.9.9" in w for w in plan["warnings"])
    assert plan["total_reservations"] == 1
    resp = await client.post(
        "/api/v1/dhcp/import/isc/commit",
        headers=hdr,
        json={
            "target_group_id": str(group.id),
            "ipam_space_id": str(space.id),
            "ipam_block_id": str(block.id),
            "plan": plan,
            "conflict_actions": {},
        },
    )
    assert resp.status_code == 200, resp.text
    stored = (await db_session.execute(select(DHCPStaticAssignment.ip_address))).scalars().all()
    assert [str(i) for i in stored] == ["10.12.1.15"]
