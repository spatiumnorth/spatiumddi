"""An ISC ``dhcpd.conf`` import drops nothing without a word.

#6665 — what a shared-network or group states, and a shared network's pools.
#6666 — hosts, and what a host or the group around it states.
#6668 — the rules about who is served.

The grammar and its meaning follow dhcpd.conf(5).
"""

from __future__ import annotations

import threading
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dhcp_import import router as import_router
from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dhcp import (
    DHCPMACBlock,
    DHCPPool,
    DHCPScope,
    DHCPServerGroup,
    DHCPStaticAssignment,
)
from app.models.ipam import IPBlock, IPSpace
from app.services.dhcp_import import IscImportError, parse_isc_config
from app.services.dhcp_import.canonical import ImportedScope, ImportPreview
from app.services.dhcp_import.commit import drop_invalid_pools

_INHERIT = """
option domain-name-servers 192.0.2.53;
default-lease-time 600;
max-lease-time 7200;
min-lease-time 60;

shared-network campus {
  option routers 198.51.100.1;
  default-lease-time 900;
  subnet 198.51.100.0 netmask 255.255.255.0 {
  }
  pool {
    range 198.51.100.10 198.51.100.99;
  }
}

group {   # one group, two levels
  option domain-name-servers 192.0.2.71, 192.0.2.72;
  option domain-name "site-b.example.com";
  default-lease-time 1200;
  group {
    max-lease-time 3600;
    subnet 203.0.113.0 netmask 255.255.255.0 {
      option routers 203.0.113.1;
      range 203.0.113.10 203.0.113.99;
    }
  }
}
"""


def _scopes(p: ImportPreview) -> dict[str, ImportedScope]:
    return {s.subnet_cidr: s for s in p.scopes}


def _pools(s: ImportedScope) -> list[tuple[str, str, str | None]]:
    return [(x.start_ip, x.end_ip, x.class_restriction) for x in s.pools]


def _text(p: ImportPreview) -> str:
    return "\n".join(
        [*p.warnings, *p.unsupported, *(w for s in p.scopes for w in s.parse_warnings)]
    )


def _parse(conf: str) -> ImportPreview:
    return parse_isc_config(conf.encode())


def _one(body: str, *, top: str = "", pool: str = "range 198.51.100.100 198.51.100.199;") -> str:
    return (
        f"default-lease-time 600;\n{top}\n"
        f"subnet 198.51.100.0 netmask 255.255.255.0 {{\n {pool}\n {body}\n}}\n"
    )


# ── #6665 inheritance ────────────────────────────────────────────────


def test_a_shared_network_and_a_group_are_inherited() -> None:
    scopes = _scopes(_parse(_INHERIT))
    campus, site = scopes["198.51.100.0/24"], scopes["203.0.113.0/24"]
    assert campus.options == {"dns-servers": "192.0.2.53", "routers": "198.51.100.1"}
    assert (campus.lease_time, campus.min_lease_time, campus.max_lease_time) == (900, 60, 7200)
    assert _pools(campus) == [("198.51.100.10", "198.51.100.99", None)]
    assert site.options == {
        "dns-servers": ["192.0.2.71", "192.0.2.72"],
        "domain-name": "site-b.example.com",
        "routers": "203.0.113.1",
    }
    assert (site.lease_time, site.min_lease_time, site.max_lease_time) == (1200, 60, 3600)


def test_a_shared_networks_ranges_go_to_the_subnet_that_holds_them() -> None:
    p = _parse("""
        shared-network 224-29 {
          subnet 10.17.224.0 netmask 255.255.255.0 { option routers 10.17.224.1; }
          group { subnet 10.0.29.0 netmask 255.255.255.0 { option routers 10.0.29.1; } }
          pool { range 10.17.224.10 10.17.224.250; range 10.0.29.10 10.0.29.20; }
          pool { range 172.16.0.1 172.16.0.9; }
        }
        """)
    scopes = _scopes(p)
    assert _pools(scopes["10.17.224.0/24"]) == [("10.17.224.10", "10.17.224.250", None)]
    assert _pools(scopes["10.0.29.0/24"]) == [("10.0.29.10", "10.0.29.20", None)]
    assert any("172.16.0.1" in w and "no subnet" in w for w in p.warnings)


def test_a_pools_own_options_stay_on_the_pool_and_its_lease_time_is_named() -> None:
    p = _parse(
        _one(
            "",
            pool="pool { option domain-name-servers 192.0.2.9; max-lease-time 300;\n"
            "  range 198.51.100.10 198.51.100.20; }",
        )
    )
    sc = p.scopes[0]
    assert sc.pools[0].options == {"dns-servers": "192.0.2.9"}
    assert "dns-servers" not in sc.options
    assert any("lease times" in w for w in sc.parse_warnings)


def test_dhcpv6_options_go_to_the_v6_scope_only() -> None:
    p = _parse("""
        option dhcp6.name-servers 2001:db8::53;
        option domain-name-servers 192.0.2.53;
        subnet 198.51.100.0 netmask 255.255.255.0 { }
        subnet6 2001:db8::/64 { }
        """)
    scopes = _scopes(p)
    assert scopes["198.51.100.0/24"].options == {"dns-servers": "192.0.2.53"}
    assert scopes["2001:db8::/64"].options == {"dns-servers": "2001:db8::53"}


def test_next_server_and_statements_nothing_reads_are_named() -> None:
    p = _parse("""
        authoritative;
        group {
          next-server 192.0.2.9;
          subnet 198.51.100.0 netmask 255.255.255.0 {
            server-name "boot1";
            include "/etc/more.conf";
            if option user-class = "iPXE" { filename "a"; } else { filename "b"; }
          }
        }
        """)
    text = _text(p)
    for word in ("authoritative", "next-server 192.0.2.9", "server-name", "include", "if "):
        assert word in text, word
    assert any("include" in u.lower() for u in p.unsupported)


# ── #6666 hosts ──────────────────────────────────────────────────────

_HOSTS = """
option domain-name-servers 192.0.2.53;
default-lease-time 600;
include "other.conf";
subnet 198.51.100.0 netmask 255.255.255.0 {
  option routers 198.51.100.1;
  range 198.51.100.100 198.51.100.199;
  host server  { hardware ethernet 02:00:00:00:0b:01; fixed-address 198.51.100.11; }
  host ncd1    { hardware ethernet 2:0:0:0:b:2; fixed-address 198.51.100.12; }
  host printer { option dhcp-client-identifier "printer-5"; fixed-address 198.51.100.13; }
  host kiosk   { hardware ethernet 02:00:00:00:0b:04; option domain-name-servers 192.0.2.66; }
  host phone   { hardware ethernet 02:00:00:00:0b:05; fixed-address 198.51.100.15;
                 next-server 192.0.2.9; filename "phone.cfg"; max-lease-time 60; }
  group {
    option domain-name-servers 192.0.2.88;
    host camera { hardware ethernet 02:00:00:00:0b:06; fixed-address 198.51.100.16; }
  }
  host byid    { option dhcp-client-identifier 1:2:0:0:0:b:7; fixed-address 198.51.100.17; }
}
group {
  filename "ncd.img";
  host outer { hardware ethernet 02:00:00:00:0b:08; fixed-address 198.51.100.18; }
}
"""


def test_hosts_are_imported_or_named() -> None:
    sc = _parse(_HOSTS).scopes[0]
    res = {r.hostname: r for r in sc.reservations}
    assert sorted(res) == ["byid", "camera", "ncd1", "outer", "phone", "server"]
    assert res["ncd1"].mac_address == "02:00:00:00:0b:02"
    assert res["byid"].mac_address == "02:00:00:00:0b:07"
    assert res["camera"].options == {"dns-servers": "192.0.2.88"}
    assert res["phone"].options == {"bootfile-name": "phone.cfg"}
    assert res["outer"].options == {"bootfile-name": "ncd.img"}
    assert res["server"].options == {}
    notes = "\n".join(sc.parse_warnings)
    for needle in ("printer-5", "kiosk", "next-server 192.0.2.9", "lease times"):
        assert needle in notes, needle


def test_a_host_in_a_group_in_a_subnet_in_a_shared_network() -> None:
    p = _parse("""
        shared-network n {
          option domain-name "n.example";
          subnet 198.51.100.0 netmask 255.255.255.0 {
            group {
              option routers 198.51.100.254;
              host a { hardware ethernet 02:00:00:00:00:01; fixed-address 198.51.100.5; }
            }
          }
        }
        """)
    sc = p.scopes[0]
    assert sc.options == {"domain-name": "n.example"}
    assert sc.reservations[0].options == {"routers": "198.51.100.254"}


def test_a_dhcpv6_host_is_reserved_by_its_duid() -> None:
    p = _parse("""
        subnet6 2001:db8::/64 {
          host six { host-identifier option dhcp6.client-id 0:1:0:1:2:3:4:5:6:7;
                     fixed-address6 2001:db8::5; }
        }
        """)
    r = p.scopes[0].reservations[0]
    assert (r.duid, r.mac_address) == ("00:01:00:01:02:03:04:05:06:07", None)


def test_further_addresses_and_hosts_outside_every_subnet_are_named() -> None:
    p = _parse("""
        subnet 198.51.100.0 netmask 255.255.255.0 { }
        subnet 203.0.113.0 netmask 255.255.255.0 { }
        host two { hardware ethernet 02:00:00:00:00:01;
                   fixed-address 198.51.100.5, 203.0.113.5; }
        host away { hardware ethernet 02:00:00:00:00:02; fixed-address 10.9.9.9; }
        host noaddr { hardware ethernet 02:00:00:00:00:03; }
        """)
    scopes = _scopes(p)
    assert [r.ip_address for r in scopes["198.51.100.0/24"].reservations] == ["198.51.100.5"]
    assert scopes["203.0.113.0/24"].reservations == []
    text = _text(p)
    assert "203.0.113.5" in text and "away 10.9.9.9" in text and "noaddr" in text


# ── #6668 who is served ──────────────────────────────────────────────


def test_deny_unknown_clients_limits_every_pool_to_known_clients() -> None:
    for conf in (
        _one("deny unknown-clients;"),
        _one("", top="deny unknown-clients;"),
        _one("", top="boot-unknown-clients off;"),
    ):
        p = _parse(conf)
        assert _pools(p.scopes[0]) == [("198.51.100.100", "198.51.100.199", "KNOWN")], conf
        assert any("deny unknown" in w or "boot-unknown" in w for w in p.scopes[0].parse_warnings)


def test_the_innermost_unknown_clients_rule_wins() -> None:
    p = _parse(_one("allow unknown-clients;", top="deny unknown-clients;"))
    assert _pools(p.scopes[0]) == [("198.51.100.100", "198.51.100.199", None)]


@pytest.mark.parametrize(
    ("rules", "expected"),
    [
        ("allow known-clients;", "KNOWN"),
        ("deny unknown-clients;", "KNOWN"),
        ("allow unknown-clients;", "UNKNOWN"),
        ("deny known-clients;", "UNKNOWN"),
        ("allow all clients;", None),
        ("allow known-clients; allow unknown-clients;", None),
        ('allow members of "phones";', "phones"),
    ],
)
def test_a_pools_permit_list_becomes_its_class(rules: str, expected: str | None) -> None:
    p = _parse(_one("", pool=f"pool {{ {rules} range 198.51.100.10 198.51.100.20; }}"))
    assert [x.class_restriction for x in p.scopes[0].pools] == [expected]


@pytest.mark.parametrize(
    "rules",
    [
        'deny members of "phones";',
        "deny all clients;",
        "allow dynamic bootp clients;",
        "allow authenticated clients;",
        "deny unauthenticated clients;",
        "allow unknown-clients; deny unknown-clients;",
        "deny booting;",
        'allow members of "DROP";',
        'allow members of "ALL";',
    ],
)
def test_a_pool_nothing_can_hold_closed_is_left_out_and_named(rules: str) -> None:
    p = _parse(_one("", pool=f"pool {{ {rules} range 198.51.100.10 198.51.100.20; }}"))
    sc = p.scopes[0]
    assert sc.pools == []
    assert any("198.51.100.10 - 198.51.100.20 not imported" in w for w in sc.parse_warnings)


def test_a_pool_of_a_class_is_named_with_its_range() -> None:
    p = _parse(
        'class "c" { match hardware; }\nsubclass "c" 1:2:0:0:0:c:7;\n'
        + _one("", pool='pool { allow members of "c"; range 198.51.100.11 198.51.100.50; }')
    )
    notes = p.scopes[0].parse_warnings
    assert any("198.51.100.11 - 198.51.100.50" in w and "'c'" in w for w in notes)


def test_deny_booting_blocks_a_host_and_disables_a_subnet() -> None:
    p = _parse(
        "host bad { hardware ethernet 02:00:00:00:00:09; deny booting; }\n"
        "group { ignore booting; host b2 { hardware ethernet 02:00:00:00:00:0a; } }\n" + _one("")
    )
    assert [b.mac_address for b in p.mac_blocks] == ["02:00:00:00:00:09", "02:00:00:00:00:0a"]
    assert p.scopes[0].is_active
    closed = _parse(_one("deny booting;")).scopes[0]
    assert not closed.is_active
    assert any("deny booting" in w for w in closed.parse_warnings)


def test_pool6_prefix6_and_temporary() -> None:
    p = _parse("""
        subnet6 2001:db8::/64 {
          range6 2001:db8::/120 temporary;
          pool6 { range6 2001:db8::1:0 2001:db8::1:ff;
                  prefix6 2001:db8:100:: 2001:db8:1ff:ff00:: /56; }
        }
        """)
    sc = p.scopes[0]
    ranges = [x for x in sc.pools if x.pool_type == "dynamic"]
    assert [x.start_ip for x in ranges] == ["2001:db8::", "2001:db8::1:0"]
    delegated = [(x.pd_prefix, x.delegated_length) for x in sc.pools if x.pool_type == "pd"]
    assert delegated == [("2001:db8:100::/40", 56)]
    assert any("temporary" in w for w in sc.parse_warnings)


def test_a_class_body_is_named() -> None:
    p = _parse('class "v" { match hardware; deny booting; }\n' + _one(""))
    assert any("'v'" in w and "deny booting" in w for w in p.warnings)


# ── bounds ───────────────────────────────────────────────────────────


def test_deep_nesting_is_refused_not_recursed() -> None:
    with pytest.raises(IscImportError):
        _parse("group {" * 5000)


@pytest.mark.parametrize(
    "junk",
    [
        "}}}}\n",
        "host {\n",
        "prefix6 x y /z;\n",
        "pool { allow members of; range a b; }\n",
        "option;\nhardware;\nhost h { hardware ethernet; fixed-address; }\n",
        '"unterminated',
        "host h { host-identifier option dhcp6.client-id zz; fixed-address6 2001:db8::1; }\n",
        "\x00default-lease-time 99999999999999999999999;\n",
        "shared-network n { pool { range ; } range 1 2 3; }\n",
    ],
)
def test_odd_input_is_parsed_without_an_error(junk: str) -> None:
    assert _parse(_one("") + junk).scopes


def test_overlapping_delegated_prefixes_are_not_both_kept() -> None:
    p = _parse(
        "subnet6 2001:db8::/32 {\n"
        "  prefix6 2001:db8:100:: 2001:db8:100:: /48;\n"
        "  prefix6 2001:db8:100:: 2001:db8:100:: /48;\n"
        "  prefix6 2001:db8:200:: 2001:db8:2ff:: /48;\n}\n"
    )
    warnings = drop_invalid_pools(p.scopes)
    assert [x.pd_prefix for x in p.scopes[0].pools] == ["2001:db8:100::/48", "2001:db8:200::/40"]
    assert len(warnings) == 1 and "overlaps" in warnings[0]


# ── preview → commit ─────────────────────────────────────────────────


async def _estate(db: AsyncSession) -> dict[str, Any]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="T",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add_all([user, group, space])
    await db.flush()
    block = IPBlock(space_id=space.id, network="192.0.0.0/4", name="b")
    block6 = IPBlock(space_id=space.id, network="2001:db8::/32", name="b6")
    db.add_all([block, block6])
    await db.commit()
    return {
        "h": {"Authorization": f"Bearer {create_access_token(str(user.id))}"},
        "group": str(group.id),
        "space": str(space.id),
        "block": str(block.id),
        "block6": str(block6.id),
    }


async def _preview(client: AsyncClient, env: dict[str, Any], conf: str) -> dict[str, Any]:
    resp = await client.post(
        "/api/v1/dhcp/import/isc/preview",
        headers=env["h"],
        files={"file": ("dhcpd.conf", conf.encode(), "text/plain")},
        data={"target_group_id": env["group"], "ipam_space_id": env["space"]},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _commit(
    client: AsyncClient,
    env: dict[str, Any],
    plan: dict[str, Any],
    *,
    block: str = "block",
    action: str = "skip",
) -> dict[str, Any]:
    resp = await client.post(
        "/api/v1/dhcp/import/isc/commit",
        headers=env["h"],
        json={
            "target_group_id": env["group"],
            "ipam_space_id": env["space"],
            "ipam_block_id": env[block],
            "plan": plan,
            "conflict_actions": {s["subnet_cidr"]: {"action": action} for s in plan["scopes"]},
        },
    )
    assert resp.status_code == 200, resp.text
    result = resp.json()
    assert result["total_scopes_failed"] == 0, result
    return result


async def _all(db: AsyncSession, model: Any) -> list[Any]:
    rows = await db.scalars(select(model).execution_options(populate_existing=True))
    return list(rows)


@pytest.mark.asyncio
async def test_commit_stores_what_the_preview_shows(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    conf = (
        "host bad { hardware ethernet 02:00:00:00:00:09; deny booting; }\n"
        "subnet 198.51.100.0 netmask 255.255.255.0 {\n"
        "  deny unknown-clients;\n"
        "  pool { option domain-name-servers 192.0.2.9; range 198.51.100.100 198.51.100.120; }\n"
        "  host p { hardware ethernet 2:0:0:0:0:1; fixed-address 198.51.100.5;\n"
        '           filename "p.cfg"; }\n'
        "}\n"
    )
    plan = await _preview(client, env, conf)
    assert plan["mac_blocks"][0]["mac_address"] == "02:00:00:00:00:09"
    result = await _commit(client, env, plan)
    assert result["mac_blocks_created"] == 1

    (pool,) = await _all(db_session, DHCPPool)
    assert pool.class_restriction == "KNOWN"
    assert pool.options_override == {"dns-servers": "192.0.2.9"}
    (static,) = await _all(db_session, DHCPStaticAssignment)
    assert static.options_override == {"bootfile-name": "p.cfg"}
    (block,) = await _all(db_session, DHCPMACBlock)
    assert str(block.mac_address) == "02:00:00:00:00:09" and block.enabled

    # A second import keeps the block and names it, and Overwrite takes the
    # file's pool options.
    again = await _preview(client, env, conf.replace("192.0.2.9", "192.0.2.10"))
    assert any("already blocks" in w for w in again["warnings"])
    assert any("Pool options changed" in x for x in again["conflicts"][0]["overwrite_changes"])
    second = await _commit(client, env, again, action="overwrite")
    assert second["mac_blocks_created"] == 0
    assert any("already blocks" in w for w in second["warnings"])
    (pool,) = await _all(db_session, DHCPPool)
    assert pool.options_override == {"dns-servers": "192.0.2.10"}


@pytest.mark.asyncio
async def test_commit_stores_a_duid_reservation_and_a_delegated_prefix(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    conf = (
        "subnet6 2001:db8::/64 {\n"
        "  range6 2001:db8::1:0 2001:db8::1:ff;\n"
        "  prefix6 2001:db8:100:: 2001:db8:1ff:ff00:: /56;\n"
        "  host six { host-identifier option dhcp6.client-id 0:1:0:1:2:3:4:5:6:7;\n"
        "             fixed-address6 2001:db8::5; }\n"
        "}\n"
    )
    plan = await _preview(client, env, conf)
    result = await _commit(client, env, plan, block="block6")
    assert result["total_reservations_created"] == 1
    (static,) = await _all(db_session, DHCPStaticAssignment)
    assert static.duid == "00:01:00:01:02:03:04:05:06:07" and static.mac_address is None
    pools = {p.pool_type: p for p in await _all(db_session, DHCPPool)}
    assert pools["pd"].pd_prefix == "2001:db8:100::/40"
    assert pools["pd"].delegated_length == 56

    again = await _preview(client, env, conf)
    (conflict,) = again["conflicts"]
    assert conflict["overwrite_removes"] == []
    assert conflict["overwrite_changes"] == []
    await _commit(client, env, again, block="block6", action="overwrite")
    (static,) = await _all(db_session, DHCPStaticAssignment)
    assert static.duid == "00:01:00:01:02:03:04:05:06:07"
    assert len(await _all(db_session, DHCPPool)) == 2


@pytest.mark.asyncio
async def test_a_subnet_that_refuses_booting_is_stored_disabled(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    await _commit(client, env, await _preview(client, env, _one("deny booting;")))
    (scope,) = await _all(db_session, DHCPScope)
    assert scope.is_active is False


# ── found on review: what ISC dhcpd 4.4 and Kea do with the same input ──


def _net(body: str) -> str:
    return f"subnet 198.51.100.0 netmask 255.255.255.0 {{\n{body}\n}}\n"


def test_a_pools_own_unknown_clients_word_is_read() -> None:
    # dhcpd offers an unknown client nothing from such a pool.
    p = _parse(_net("pool { boot-unknown-clients off; range 198.51.100.10 198.51.100.20; }"))
    assert _pools(p.scopes[0]) == [("198.51.100.10", "198.51.100.20", "KNOWN")]
    assert "boot-unknown-clients off" in _text(p)
    # And it opens a pool of a closed subnet, as dhcpd does.
    p = _parse(
        _net(
            "deny unknown-clients;\n"
            "pool { boot-unknown-clients on; range 198.51.100.10 198.51.100.20; }"
        )
    )
    assert _pools(p.scopes[0]) == [("198.51.100.10", "198.51.100.20", None)]


@pytest.mark.parametrize(
    "rules",
    [
        'deny unknown-clients; allow members of "phones";',
        'allow members of "phones"; deny known-clients;',
    ],
)
def test_a_pool_is_not_widened_to_half_of_its_rule(rules: str) -> None:
    p = _parse(_net(f"pool {{ {rules} range 198.51.100.10 198.51.100.20; }}"))
    assert p.scopes[0].pools == []
    assert "198.51.100.10 - 198.51.100.20 not imported" in _text(p)


# The subnet of ISC's own dhcpd6.conf example, in documentation addresses.
_V6_EXAMPLE = """
subnet6 2001:db8:100::/64 {
  range6 2001:db8:100::10 2001:db8:100::11;
  range6 2001:db8:100:: temporary;
  range6 2001:db8:100::/64 temporary;
  prefix6 2001:db8:100:: 2001:db8:111:: /64;
}
"""


def test_nothing_kea_would_refuse_the_whole_config_for_is_kept() -> None:
    p = _parse(_V6_EXAMPLE)
    warnings = drop_invalid_pools(p.scopes)
    kept = [(x.pool_type, x.pd_prefix or x.start_ip) for x in p.scopes[0].pools]
    # The /44 holds the address pool; the two prefixes after it do not.
    assert kept == [
        ("dynamic", "2001:db8:100::10"),
        ("pd", "2001:db8:110::/48"),
        ("pd", "2001:db8:111::/64"),
    ]
    assert any("2001:db8:100::/44 not imported" in w for w in warnings)
    text = _text(p)
    assert "it names no range of addresses" in text
    assert "it overlaps another pool of the subnet" in text


def test_a_temporary_range_gives_way_wherever_it_stands() -> None:
    p = _parse(
        "subnet6 2001:db8::/64 {\n  range6 2001:db8::/120 temporary;\n"
        "  range6 2001:db8::10 2001:db8::20;\n}\n"
    )
    assert [x.start_ip for x in p.scopes[0].pools] == ["2001:db8::10"]


def test_overlapping_address_pools_are_not_both_kept() -> None:
    p = _parse(_net("range 198.51.100.10 198.51.100.50;\n range 198.51.100.40 198.51.100.60;"))
    warnings = drop_invalid_pools(p.scopes)
    assert _pools(p.scopes[0]) == [("198.51.100.10", "198.51.100.50", None)]
    assert any("overlaps another pool" in w for w in warnings)


def test_thousands_of_unread_statements_are_counted_not_listed() -> None:
    unknown = "".join(f"zzz{i} 1;\n" for i in range(5000))
    checks = "".join(f"set v{i} = 1;\n" for i in range(5000))
    p = _parse(unknown + _net(unknown + checks + 'include "more.conf";'))
    notes = p.scopes[0].parse_warnings
    assert len(notes) < 50 and len(p.warnings) < 50
    assert any("and 4980 more statement(s) not imported" in n for n in notes)
    assert any("and 4980 more line(s) like" in n and "variables are not set" in n for n in notes)
    # One of another kind is not crowded out.
    assert any("include" in n for n in notes)


@pytest.mark.parametrize(
    ("tail", "said"),
    [
        ('option domain-name "abc;\n}\n', "inside a quoted string"),
        ("/* trailing", "inside a /* comment"),
        ("group {\n", "not closed"),
        ("}\n", "closes nothing"),
    ],
)
def test_a_file_left_open_is_named(tail: str, said: str) -> None:
    p = _parse(_net("range 198.51.100.10 198.51.100.20;") + tail)
    assert said in "\n".join(p.warnings)


@pytest.mark.asyncio
async def test_the_result_says_nothing_was_imported_for_a_skipped_scope(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    conf = "max-lease-time 600;\ndefault-lease-time 900;\n" + _net(
        "range 198.51.100.10 198.51.100.20;"
    )
    plan = await _preview(client, env, conf)
    first = await _commit(client, env, plan)
    assert any("imported with lease 600 s" in w for w in first["warnings"])

    second = await _commit(client, env, await _preview(client, env, conf))
    assert second["total_scopes_skipped"] == 1
    assert not any("imported with" in w for w in second["warnings"])


@pytest.mark.asyncio
async def test_the_preview_does_not_parse_on_the_event_loop(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = await _estate(db_session)
    threads: list[int] = []

    def parse(data: bytes) -> ImportPreview:
        threads.append(threading.get_ident())
        return parse_isc_config(data)

    monkeypatch.setattr(import_router, "parse_isc_config", parse)
    await _preview(client, env, _net("range 198.51.100.10 198.51.100.20;"))
    assert threads and threads[0] != threading.get_ident()
