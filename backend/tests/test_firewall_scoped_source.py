"""A scoped overlay rule only ever matches the addresses it names.

A rule whose source kind is not ``any`` but resolves to no addresses on a
node (``mgmt`` / ``vip`` with nothing supplied, ``cluster_peers`` on a single
node, a missing alias, a CIDR list of the other family) must render NO line.
Rendering it without a source match would apply it to every source.
"""

from __future__ import annotations

import hashlib
import os
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.models.auth import User
from app.models.firewall import FirewallPolicy, FirewallRule
from app.models.settings import PlatformSettings
from app.services.ai.tools.firewall import (
    FindFirewallEffectiveArgs,
    find_firewall_effective,
)
from app.services.appliance.ca import generate_session_token
from app.services.appliance.firewall_merge import (
    PolicySet,
    _Policy,
    _Rule,
    compile_firewall_from_policies,
    reset_policy_cache,
)
from app.services.feature_modules import invalidate_cache

FW = "/api/v1/appliance/firewall"
PORT = 9999


@pytest.fixture(autouse=True)
def _reset_caches():
    reset_policy_cache()
    invalidate_cache()
    yield
    reset_policy_cache()
    invalidate_cache()


def _rule(action: str, kind: str, **kw) -> _Rule:
    return _Rule(
        seq=10,
        action=action,
        protocol="tcp",
        ports=(PORT,),
        source_kind=kind,
        source_cidrs=tuple(kw.get("source_cidrs", ())),
        source_alias=kw.get("source_alias"),
        family=kw.get("family", "both"),
        comment="scoped",
        render_guard=None,
        enabled=True,
    )


def _render(rule: _Rule) -> str:
    ps = PolicySet(fleet=_Policy("fleet", None, True, (rule,)))
    return compile_firewall_from_policies({"roles": []}, None, policy_set=ps)


def _port_lines(body: str) -> list[str]:
    return [ln for ln in body.splitlines() if f"dport {PORT}" in ln]


@pytest.mark.parametrize("action", ["accept", "drop"])
@pytest.mark.parametrize(
    "kind,kw",
    [
        ("mgmt", {}),
        ("vip", {}),
        ("cluster_peers", {}),  # single node: no peers
        ("alias", {"source_alias": "does-not-exist"}),
        ("cidr", {"source_cidrs": ("10.0.0.0/8",), "family": "v6"}),
        ("cidr", {"source_cidrs": ("2001:db8::/32",), "family": "v4"}),
    ],
)
def test_scoped_rule_with_no_resolved_source_renders_nothing(action, kind, kw) -> None:
    assert _port_lines(_render(_rule(action, kind, **kw))) == []


def test_any_source_still_renders_bare() -> None:
    assert _port_lines(_render(_rule("accept", "any"))) == [
        f'tcp dport {PORT} accept comment "scoped"'
    ]


def test_resolved_mgmt_and_vip_scope_the_rule() -> None:
    ps = PolicySet(fleet=_Policy("fleet", None, True, (_rule("accept", "mgmt"),)))
    body = compile_firewall_from_policies(
        {"roles": []}, None, policy_set=ps, mgmt_cidrs=["192.168.1.0/24"]
    )
    assert _port_lines(body) == [
        f'ip saddr {{ 192.168.1.0/24 }} tcp dport {PORT} accept comment "scoped-v4"'
    ]


# ── through the real render paths ──────────────────────────────────────


async def _admin(db: AsyncSession) -> dict:
    u = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@x.com",
        display_name="T",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _node(db: AsyncSession, *, with_inventory: bool, vip: str = "") -> tuple[Appliance, str]:
    s = await db.get(PlatformSettings, 1)
    if s is None:
        s = PlatformSettings(id=1)
        db.add(s)
    s.supervisor_registration_enabled = True
    s.firewall_enabled = True
    s.control_plane_vip = vip
    token, token_hash = generate_session_token()
    der = os.urandom(32)
    health = None
    if with_inventory:
        health = {
            "netif": {
                "inventory": {
                    "primary_interface": "eth0",
                    "interfaces": [
                        {
                            "name": "eth0",
                            "kind": "ethernet",
                            "addresses": ["192.168.1.10/24", "fe80::1/64"],
                        },
                        {"name": "eth1", "kind": "ethernet", "addresses": ["172.16.0.5/24"]},
                    ],
                }
            }
        }
    row = Appliance(
        id=uuid.uuid4(),
        hostname=f"n-{uuid.uuid4().hex[:6]}",
        public_key_der=der,
        public_key_fingerprint=hashlib.sha256(der).hexdigest(),
        state=APPLIANCE_STATE_APPROVED,
        deployment_kind="appliance",
        appliance_variant="application",
        session_token_hash=token_hash,
        cluster_health=health,
    )
    db.add(row)
    await db.flush()
    return row, token


async def _fleet_rules(db: AsyncSession, kinds: list[str]) -> None:
    p = FirewallPolicy(name="fleet", scope_kind="fleet", enabled=True)
    db.add(p)
    await db.flush()
    for i, kind in enumerate(kinds):
        db.add(
            FirewallRule(
                policy_id=p.id,
                seq=10 + i,
                action="accept",
                protocol="tcp",
                ports=[9000 + i],
                source_kind=kind,
                comment=kind,
            )
        )
    await db.commit()
    reset_policy_cache()


async def _heartbeat(client: AsyncClient, row: Appliance, token: str) -> str:
    r = await client.post(
        "/api/v1/appliance/supervisor/heartbeat",
        json={"appliance_id": str(row.id), "session_token": token},
    )
    assert r.status_code == 200, r.text
    return r.json()["firewall_settings"]["firewall_conf"]


async def test_heartbeat_and_effective_resolve_mgmt_and_vip(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    row, token = await _node(db_session, with_inventory=True, vip="192.168.1.250")
    await _fleet_rules(db_session, ["mgmt", "vip"])
    for body in (
        await _heartbeat(client, row, token),
        (await client.get(f"{FW}/appliances/{row.id}/effective", headers=h)).json()[
            "firewall_conf"
        ],
    ):
        assert 'ip saddr { 192.168.1.0/24 } tcp dport 9000 accept comment "mgmt-v4"' in body
        assert 'ip saddr { 192.168.1.250/32 } tcp dport 9001 accept comment "vip-v4"' in body
        assert "172.16.0.0" not in body and "fe80" not in body


async def test_unknown_mgmt_and_vip_render_nothing_and_effective_warns(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    row, token = await _node(db_session, with_inventory=False)
    await _fleet_rules(db_session, ["mgmt", "vip"])
    hb = await _heartbeat(client, row, token)
    r = await client.get(f"{FW}/appliances/{row.id}/effective", headers=h)
    assert r.status_code == 200, r.text
    j = r.json()
    for body in (hb, j["firewall_conf"]):
        assert "dport 9000" not in body and "dport 9001" not in body
    assert {w["kind"] for w in j["warnings"]} == {"unresolved_source"}
    assert len(j["warnings"]) == 2
    assert "mgmt" in j["warnings"][0]["detail"]


async def test_preview_warns_for_unresolved_staged_rule(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    row, _ = await _node(db_session, with_inventory=False)
    await db_session.commit()
    r = await client.post(
        f"{FW}/preview",
        headers=h,
        json={
            "appliance_id": str(row.id),
            "fleet_rules": [
                {
                    "seq": 10,
                    "action": "drop",
                    "protocol": "tcp",
                    "ports": [8443],
                    "source_kind": "alias",
                    "source_alias": "nope",
                }
            ],
        },
    )
    assert r.status_code == 200, r.text
    j = r.json()
    assert not any("8443" in ln for ln in j["added"])
    assert [w["kind"] for w in j["warnings"]] == ["unresolved_source"]
    assert "nope" in j["warnings"][0]["detail"]


@pytest.mark.parametrize("family,cidr", [("v6", "10.0.0.0/8"), ("v4", "2001:db8::/32")])
async def test_cidr_source_family_mismatch_refused(
    client: AsyncClient, db_session: AsyncSession, family: str, cidr: str
) -> None:
    h = await _admin(db_session)
    p = await client.post(
        f"{FW}/policies", headers=h, json={"name": "f", "scope_kind": "fleet", "enabled": True}
    )
    assert p.status_code in (200, 201), p.text
    r = await client.post(
        f"{FW}/policies/{p.json()['id']}/rules",
        headers=h,
        json={
            "seq": 10,
            "protocol": "tcp",
            "ports": [443],
            "source_kind": "cidr",
            "source_cidrs": [cidr],
            "family": family,
        },
    )
    assert r.status_code == 422, r.text


# ── an any-source rule honours its family ───────────────────────────


@pytest.mark.parametrize("action", ["accept", "drop"])
@pytest.mark.parametrize("family,nfproto", [("v4", "ipv4"), ("v6", "ipv6")])
def test_any_source_rule_matches_only_its_family(action: str, family: str, nfproto: str) -> None:
    lines = _port_lines(_render(_rule(action, "any", family=family)))
    assert lines == [f'meta nfproto {nfproto} tcp dport {PORT} {action} comment "scoped-{family}"']


def test_any_source_rule_for_both_families_stays_bare() -> None:
    lines = _port_lines(_render(_rule("accept", "any")))
    assert lines == [f'tcp dport {PORT} accept comment "scoped"']


def test_any_v4_with_scoped_v6_in_one_group_keeps_both() -> None:
    ps = PolicySet(
        fleet=_Policy(
            "fleet",
            None,
            True,
            (
                _rule("accept", "any", family="v4"),
                _rule("accept", "cidr", source_cidrs=("2001:db8::/32",), family="v6"),
            ),
        )
    )
    lines = _port_lines(compile_firewall_from_policies({"roles": []}, None, policy_set=ps))
    assert lines == [
        f'meta nfproto ipv4 tcp dport {PORT} accept comment "scoped-v4"',
        f'ip6 saddr {{ 2001:db8::/32 }} tcp dport {PORT} accept comment "scoped-v6"',
    ]


# ── a CIDR list with no entry the renderer can use ──────────────────

UNUSABLE = ("not-an-address", "10.0.0.0/99")


def _overlay_lines(body: str) -> list[str]:
    tail = body.split("# ── Fleet / appliance overlay", 1)
    return [ln for ln in tail[1].splitlines()[1:] if ln] if len(tail) == 2 else []


@pytest.mark.parametrize("action", ["accept", "drop"])
def test_cidr_rule_with_only_unusable_sources_renders_nothing(action: str) -> None:
    assert _overlay_lines(_render(_rule(action, "cidr", source_cidrs=UNUSABLE))) == []


async def _stored_cidr_rules(db: AsyncSession, rules: list[tuple]) -> FirewallPolicy:
    """Rows written directly, as an older release or a restore leaves them."""
    p = FirewallPolicy(name="fleet", scope_kind="fleet", enabled=True)
    db.add(p)
    await db.flush()
    for i, (action, port, cidrs, family) in enumerate(rules):
        db.add(
            FirewallRule(
                policy_id=p.id,
                seq=10 + i,
                action=action,
                protocol="tcp",
                ports=[port],
                source_kind="cidr",
                source_cidrs=list(cidrs),
                family=family,
            )
        )
    await db.commit()
    reset_policy_cache()
    return p


async def test_unusable_stored_sources_render_no_open_line_and_are_named(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    row, token = await _node(db_session, with_inventory=True)
    await _stored_cidr_rules(
        db_session,
        [
            ("accept", 9100, UNUSABLE, "both"),
            ("drop", 9101, UNUSABLE, "both"),
            ("accept", 9102, ("192.0.2.0/24", "not-an-address"), "both"),
        ],
    )
    hb = await _heartbeat(client, row, token)
    j = (await client.get(f"{FW}/appliances/{row.id}/effective", headers=h)).json()
    for body in (hb, j["firewall_conf"]):
        assert _overlay_lines(body) == [
            'ip saddr { 192.0.2.0/24 } tcp dport 9102 accept comment "tcp-v4"'
        ]
    by_seq = {w["seqs"][0]: w["detail"] for w in j["warnings"]}
    assert set(by_seq) == {10, 11, 12}
    for seq in (10, 11):
        assert "none of its entries can be used" in by_seq[seq]
        assert "not rendered" in by_seq[seq]
    assert "only the others" in by_seq[12] and "not-an-address" in by_seq[12]


async def test_stored_family_mismatch_is_still_listed(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    await _stored_cidr_rules(db_session, [("accept", 9100, ("10.0.0.0/8",), "v6")])
    r = await client.get(f"{FW}/policies", headers=h)
    assert r.status_code == 200, r.text
    assert [x["family"] for p in r.json() for x in p["rules"]] == ["v6"]


async def test_mgmt_falls_back_to_the_default_route_interface(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """DHCP on any port: the node names no primary interface."""
    row, token = await _node(db_session, with_inventory=True)
    inv = dict(row.cluster_health["netif"]["inventory"])
    inv.update(primary_interface=None, default_devs=["eth1"])
    row.cluster_health = {"netif": {"inventory": inv}}
    await _fleet_rules(db_session, ["mgmt"])
    assert _overlay_lines(await _heartbeat(client, row, token)) == [
        'ip saddr { 172.16.0.0/24 } tcp dport 9000 accept comment "mgmt-v4"'
    ]


async def test_copilot_effective_names_unresolved_rules(db_session: AsyncSession) -> None:
    row, _ = await _node(db_session, with_inventory=False)
    await _fleet_rules(db_session, ["vip"])
    user = User(username="su", email="su@x.com", display_name="T", is_superadmin=True)
    out = await find_firewall_effective(
        db_session, user, FindFirewallEffectiveArgs(appliance_id=str(row.id))
    )
    assert len(out["warnings"]) == 1 and "VIP" in out["warnings"][0]


async def test_preview_no_conflict_between_any_rules_of_different_families(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _admin(db_session)
    row, _ = await _node(db_session, with_inventory=False)
    await db_session.commit()
    rule = {"protocol": "tcp", "ports": [8443], "source_kind": "any"}
    r = await client.post(
        f"{FW}/preview",
        headers=h,
        json={
            "appliance_id": str(row.id),
            "fleet_rules": [
                {**rule, "seq": 10, "action": "drop", "family": "v4"},
                {**rule, "seq": 20, "action": "accept", "family": "v6"},
            ],
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["warnings"] == []
