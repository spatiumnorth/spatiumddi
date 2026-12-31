"""Address text with a zone index (``%...``) is judged, not just parsed.

``ipaddress`` takes any text after the ``%`` of an IPv6 address, spaces and
line breaks included, and ``str()`` hands it back. Every address that goes on
to a config file takes a zone index only where it names a server on the local
link, and then only an interface name.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

import pytest
import pytest_asyncio
from fastapi import HTTPException
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

from app.api.v1.appliance.firewall import AliasCreate, RuleIn, RuleResponse
from app.api.v1.appliance.supervisor import MetalLBBgpPeer
from app.api.v1.dhcp.pools import _validate_pd
from app.api.v1.dhcp.scopes import _validate_relay_addresses
from app.api.v1.dns.blocklist_router import _check_redirect_target, _check_sinkhole_ip
from app.api.v1.dns.pool_router import PoolMemberWrite
from app.api.v1.dns.router import UpdateAclEntryIn, _validate_masters_format
from app.api.v1.settings.router import ResolverSettingsUpdate, SettingsUpdate
from app.core.address_text import parse_address, parse_interface, parse_network
from app.core.dns_names import record_value_error
from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.block_sync import NetworkBlock
from app.services.appliance import netif, ntp, resolver, ssh
from app.services.appliance.firewall import _split_families, _validated_cidrs
from app.services.block_sync.reconcile import normalize_block_value
from app.services.dhcp import radvd
from app.services.dhcp.option_validation import _check_ip_list
from app.services.dns import agent_config
from app.services.dns.named_conf_validation import (
    ViewValidationError,
    validate_address_match_list,
    validate_server_option,
    validate_zone_forwarders,
)
from app.services.dns_import.commit import _is_master
from app.services.firewall_feeds.service import render_blocklist

#: Harmless words after the zone: a second line, and a second word.
_TRAILING = ["fe80::1%eth0\nplain", "fe80::1%eth0 plain"]
_ZONED = "fe80::1%eth0"


@pytest.mark.parametrize("value", [*_TRAILING, "fe80::1%", "fd00::1%eth0", "fe80::1%" + "a" * 16])
def test_server_address_refuses_an_unusable_zone(value: str) -> None:
    with pytest.raises(ValueError):
        parse_address(value, zone_ok=True)


def test_zone_index_only_on_a_link_local_server() -> None:
    assert str(parse_address(_ZONED, zone_ok=True)) == _ZONED
    for refuse in (
        lambda: parse_address(_ZONED),
        lambda: parse_network(_ZONED),
        lambda: parse_network("fe80::%eth0/64"),
        lambda: parse_interface("fe80::1%eth0/64"),
    ):
        with pytest.raises(ValueError):
            refuse()
    assert str(parse_network("10.0.0.5/24")) == "10.0.0.0/24"


@pytest.mark.parametrize("value", _TRAILING)
def test_server_lists_refuse_trailing_text(value: str) -> None:
    for call in (
        lambda: _validate_masters_format([value]),
        lambda: validate_zone_forwarders([value]),
        lambda: validate_server_option("forwarders", [value]),
        lambda: validate_server_option("also_notify", [value]),
    ):
        with pytest.raises(ValueError):
            call()
    assert not _is_master(value)


def test_server_lists_keep_a_link_local_zone() -> None:
    assert _validate_masters_format([_ZONED, f"{_ZONED}@5353"]) == [_ZONED, f"{_ZONED}@5353"]
    assert validate_zone_forwarders([_ZONED]) == [_ZONED]
    assert validate_server_option("also_notify", [f"{_ZONED} port 5353"])
    assert _is_master(_ZONED)


@pytest.mark.parametrize("value", [_ZONED, *_TRAILING, "fe80::%eth0 plain/64"])
def test_match_lists_refuse_a_zone_index(value: str) -> None:
    with pytest.raises(ViewValidationError):
        validate_address_match_list([value], field="allow_query")
    with pytest.raises(ViewValidationError):
        validate_server_option("allow_transfer", [f"!{value}"])


@pytest.mark.parametrize("value", _TRAILING)
def test_every_other_door_refuses(value: str) -> None:
    doors: list[Any] = [
        lambda: UpdateAclEntryIn(action="grant", match_kind="ip", ip_cidr=value),
        lambda: PoolMemberWrite(address=value),
        lambda: PoolMemberWrite(address="192.0.2.1", serving_cidrs=[value]),
        lambda: _check_sinkhole_ip(value),
        lambda: _check_redirect_target("redirect", value),
        lambda: SettingsUpdate(ssh_allowed_source_networks=[value]),
        lambda: SettingsUpdate(snmp_allowed_sources=[value]),
        lambda: SettingsUpdate(ntp_allow_client_networks=[value]),
        lambda: SettingsUpdate(resolver_servers=[value]),
        lambda: ResolverSettingsUpdate(resolver_fallback_servers=[value]),
        lambda: RuleIn(
            seq=1, action="accept", protocol="tcp", source_kind="cidr", source_cidrs=[value]
        ),
        lambda: AliasCreate(name="a", kind="network", v6_members=[value]),
        lambda: MetalLBBgpPeer(my_asn=65000, peer_asn=65001, peer_address=value),
        lambda: _validate_relay_addresses([value]),
        lambda: _check_ip_list([value], 6),
        lambda: netif._validate_address(f"{value}/64", "x"),
        lambda: netif._validate_route(
            {"destination": "fd00:1::/64", "gateway": value}, "x", ["fd00::2/64"]
        ),
        lambda: netif._validate_route(
            {"destination": value, "gateway": "fd00::1"}, "x", ["fd00::2/64"]
        ),
        lambda: normalize_block_value("ip", value),
        lambda: _validate_pd(f"{value}/64", 80, None),
        lambda: _validate_pd("fd00:1::/56", 64, f"{value}/72"),
    ]
    for door in doors:
        with pytest.raises((ValueError, netif.NetifError, HTTPException)):
            door()
    assert record_value_error("AAAA", value) is not None


def test_a_stored_firewall_rule_can_still_be_listed() -> None:
    row = RuleResponse(
        id=uuid.uuid4(),
        policy_id=uuid.uuid4(),
        seq=1,
        action="accept",
        protocol="tcp",
        source_kind="cidr",
        source_cidrs=[_TRAILING[0]],
    )
    assert row.source_cidrs == [_TRAILING[0]]


# ── stored rows: left out where the file is written ───────────────────


def test_stored_entries_are_left_out_of_host_config() -> None:
    bad = _TRAILING[0]
    assert _validated_cidrs([bad, "192.0.2.0/24"]) == ["192.0.2.0/24"]
    settings = SimpleNamespace(
        resolver_servers=[bad, "192.0.2.53", _ZONED],
        resolver_fallback_servers=[bad],
        resolver_search_domains=[],
        resolver_dnssec="no",
        resolver_dns_over_tls="no",
        resolver_mode="override",
        ssh_lockdown=True,
        ssh_allowed_source_networks=[bad, "192.0.2.0/24"],
    )
    conf = resolver.render_resolved_conf(settings)
    assert f"DNS=192.0.2.53 {_ZONED}\n" in conf
    assert "plain" not in conf
    assert resolver.resolver_bundle(settings)["enabled"] is True
    assert ssh.effective_ssh_scope(settings) == ["192.0.2.0/24"]

    # Nothing usable left: an empty scope would open SSH to any source, so
    # the host runner is handed a value it refuses; the resolver stays
    # automatic.
    settings.ssh_allowed_source_networks = [bad]
    settings.resolver_servers = [bad]
    assert ssh.effective_ssh_scope(settings) == ["!invalid"]
    assert resolver.resolver_bundle(settings)["enabled"] is False


def test_a_stored_rule_source_never_reaches_the_firewall_body() -> None:
    bad = "fe80::1%x\nplain\n/128"
    v4, v6 = _split_families([bad, "10.0.0.5/24", "fd00::1"])
    assert (v4, v6) == (["10.0.0.0/24"], ["fd00::1/128"])


def test_stored_ntp_network_is_left_out() -> None:
    settings = SimpleNamespace(
        ntp_source_mode="pool",
        ntp_pool_servers=["pool.example.org"],
        ntp_custom_servers=[],
        ntp_allow_clients=True,
        ntp_allow_client_networks=[_TRAILING[0], "192.0.2.0/24"],
    )
    conf = ntp.render_chrony_conf(settings)
    assert "allow 192.0.2.0/24" in conf
    assert "plain" not in conf


def test_stored_resolver_address_is_left_out_of_radvd_conf() -> None:
    assert radvd.resolve_rdnss({}, [_TRAILING[0], _ZONED, "fd00::53"]) == ["fd00::53"]


def test_stored_dns_bundle_entries_are_left_out() -> None:
    bad = _TRAILING[0]
    assert agent_config._drop_bad_server_entries([bad, _ZONED, "192.0.2.1"], where="t") == [
        _ZONED,
        "192.0.2.1",
    ]
    untouched = ["192.0.2.1", f"{_ZONED} port 53"]
    assert agent_config._drop_bad_server_entries(untouched, where="t") is untouched
    # A match list keeps the address; one that loses an entry denies.
    for stored, shipped in (([bad], ["fe80::1"]), (["any", f"!{_ZONED}"], ["any", "!fe80::1"])):
        assert (
            agent_config._drop_undefined_key_refs(
                stored, frozenset(), where="t", deny_if_emptied=True
            )
            == shipped
        )
    for stored in (["fe80::1::2%eth0"], ["any", "!fe80::1::2%eth0"]):
        assert agent_config._drop_undefined_key_refs(
            stored, frozenset(), where="t", deny_if_emptied=True
        ) == ["none"]
    assert agent_config._drop_undefined_key_refs(
        [bad, _ZONED], frozenset(), where="options.also_notify"
    ) == [_ZONED]
    # A prefix with host bits set loses the index with them, and ships.
    assert agent_config._drop_undefined_key_refs(
        ["fe80::1%lo/64"],
        frozenset(),
        where="options.allow_query",
        deny_if_emptied=True,
        bind9_refused_prefixes="network",
    ) == ["fe80::/64"]
    assert agent_config._drop_undefined_key_refs([_ZONED], frozenset(), where="acl:office") == [
        "fe80::1"
    ]
    entry = agent_config._entry_dict("a.example", "block", "sinkhole", None, False, bad)
    assert "sinkhole_ip" not in entry
    kept = agent_config._safe_update_acl(
        uuid.uuid4(),
        [{"action": "grant", "match_kind": "ip", "ip_cidr": bad}],
    )
    assert [e["ip_cidr"] for e in kept] == ["fe80::1"]
    assert (
        agent_config._safe_update_acl(
            uuid.uuid4(),
            [{"action": "grant", "match_kind": "ip", "ip_cidr": "fe80::1::2%eth0"}],
        )
        == []
    )


# ── over the API ──────────────────────────────────────────────────────


@pytest_asyncio.fixture
async def admin(db_session: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"a-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:6]}@example.com",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.mark.asyncio
async def test_secondary_zone_primary_is_checked(
    client: AsyncClient, admin: dict[str, str]
) -> None:
    group = await client.post("/api/v1/dns/groups", json={"name": "g1"}, headers=admin)
    assert group.status_code == 201, group.text
    url = f"/api/v1/dns/groups/{group.json()['id']}/zones"
    for bad in _TRAILING:
        resp = await client.post(
            url,
            json={"name": "sec.example.test", "zone_type": "secondary", "masters": [bad]},
            headers=admin,
        )
        assert resp.status_code == 422, resp.text
    resp = await client.post(
        url,
        json={"name": "sec.example.test", "zone_type": "secondary", "masters": [_ZONED]},
        headers=admin,
    )
    assert resp.status_code == 201, resp.text
    resp = await client.put(
        f"{url}/{resp.json()['id']}",
        json={"zone_type": "secondary", "masters": [_TRAILING[0]]},
        headers=admin,
    )
    assert resp.status_code == 422, resp.text


@pytest.mark.asyncio
async def test_block_feed_serves_one_address_per_line(db_session: AsyncSession) -> None:
    db_session.add_all(
        [
            NetworkBlock(kind="ip", value="192.0.2.7", enabled=True),
            NetworkBlock(kind="ip", value="fe80::1%a\nplain", enabled=True),
        ]
    )
    await db_session.commit()
    feed: Any = SimpleNamespace(kind="ip")
    assert await render_blocklist(db_session, feed) == "192.0.2.7\n"


def test_a_stored_interface_set_that_is_not_sent_is_logged() -> None:
    row = {"name": "eth1", "kind": "ethernet", "addresses": [f"{_TRAILING[0]}/64"]}
    with capture_logs() as logs:
        bundle = netif.netif_bundle_safe([row])
    assert bundle["interfaces"] is None
    assert [e["event"] for e in logs] == ["netif_desired_set_not_sent"]
