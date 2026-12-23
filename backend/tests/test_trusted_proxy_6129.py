"""The appliance's trusted reverse proxy (#6129).

The list reaches an nginx config through the supervisor, so these pin what is
accepted, who may change it, what is audited, what the heartbeat hands out,
and the two places it meets the Web UI source restriction. The ASGI transport
reports the caller as 127.0.0.1.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.security import create_access_token, hash_password
from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.settings import PlatformSettings
from app.services.ai.tools import trusted_proxy as tool
from app.services.appliance.ca import generate_session_token
from app.services.appliance.trusted_proxy import (
    NodeSubnet,
    broad_reasons,
    not_admitted,
    parse_entries,
    usable_entries,
)
from app.services.feature_modules import invalidate_cache

URL = "/api/v1/appliance/trusted-proxy"
WEB_UI = "/api/v1/appliance/firewall/web-ui-access"


@pytest.fixture(autouse=True)
def _appliance(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "appliance_mode", True)
    invalidate_cache()
    yield
    invalidate_cache()


async def _user(db: AsyncSession, *, superadmin: bool = True) -> tuple[User, dict]:
    u = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@x.com",
        display_name="T",
        hashed_password=hash_password("x"),
        is_superadmin=superadmin,
    )
    db.add(u)
    await db.flush()
    await db.refresh(u, ["groups"])
    await db.commit()
    return u, {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _node(
    db: AsyncSession, *, ip: str = "192.0.2.10", addresses: list[str] | None = None
) -> tuple[uuid.UUID, str]:
    token, token_hash = generate_session_token()
    der = os.urandom(32)
    row = Appliance(
        id=uuid.uuid4(),
        hostname=f"node-{uuid.uuid4().hex[:6]}",
        public_key_der=der,
        public_key_fingerprint=hashlib.sha256(der).hexdigest(),
        state=APPLIANCE_STATE_APPROVED,
        deployment_kind="appliance",
        appliance_variant="control-plane",
        session_token_hash=token_hash,
        node_ip=ip,
        cluster_health=(
            {"netif": {"inventory": {"interfaces": [{"name": "eth0", "addresses": addresses}]}}}
            if addresses
            else {}
        ),
    )
    db.add(row)
    await db.commit()
    return row.id, token


async def _rows(db: AsyncSession) -> list[AuditLog]:
    return list(
        (
            await db.execute(
                select(AuditLog).where(AuditLog.resource_display == "trusted reverse proxy")
            )
        ).scalars()
    )


# ── parsing ────────────────────────────────────────────────────────────


def test_entries_are_canonical_and_deduplicated() -> None:
    assert parse_entries(
        [" 192.0.2.5 ", "192.0.2.5/32", "2001:DB8::1", "10.0.0.0/255.0.0.0", "", "  "]
    ) == ["192.0.2.5/32", "2001:db8::1/128", "10.0.0.0/8"]


@pytest.mark.parametrize(
    "bad",
    [
        "proxy.example.com",
        "192.0.2.5;",
        "192.0.2.0/33",
        "192.0.2.5/24",  # host bits: would trust the whole network
        "2001:db8::5/64",
        "fe80::1%eth0",
        "::ffff:192.0.2.5",
        "*",
        "192.0.2.5 } server {",
    ],
)
def test_an_unusable_entry_is_refused(bad: str) -> None:
    with pytest.raises(ValueError):
        parse_entries([bad])
    assert usable_entries([bad, "192.0.2.1/32"]) == ["192.0.2.1/32"]


def test_too_many_entries_are_refused() -> None:
    with pytest.raises(ValueError, match="at most 32"):
        parse_entries([f"192.0.2.{i}" for i in range(33)])
    assert len(parse_entries([f"192.0.2.{i}" for i in range(32)])) == 32


def test_what_counts_as_too_broad() -> None:
    lan = NodeSubnet("a", ipaddress.ip_network("192.0.2.0/24"))
    ip = ipaddress.ip_address("198.51.100.7")
    bare = NodeSubnet("b", ipaddress.ip_network(ip), ip)
    for cidr in ("0.0.0.0/0", "::/0", "192.0.2.0/24", "192.0.0.0/16", "198.51.100.0/24"):
        assert broad_reasons([cidr], [lan, bare]), cidr
    for cidr in ("192.0.2.5/32", "192.0.2.0/25", "2001:db8::/64", "203.0.113.0/24"):
        assert broad_reasons([cidr], [lan, bare]) == [], cidr


@pytest.mark.parametrize(
    "cidrs",
    [
        ["::/1", "8000::/1"],
        ["0.0.0.0/1", "128.0.0.0/1"],
        ["172.16.0.0/12"],
        ["2001:db8::/48"],
        ["10.42.0.0/32"],  # a flannel address: traffic forwarded between nodes
        ["10.43.0.10/32"],
    ],
)
def test_a_wide_or_cluster_range_needs_saying_so_without_any_node(cidrs: list[str]) -> None:
    cluster = [ipaddress.ip_network("10.42.0.0/16"), ipaddress.ip_network("10.43.0.0/16")]
    assert len(broad_reasons(cidrs, [], cluster)) == len(cidrs)


@pytest.mark.parametrize("cidr", ["192.0.2.10/32", "2001:db8:1::10/128", "2001:db8:1::/64"])
async def test_a_nodes_own_address_and_its_ipv6_lan_need_saying_so(
    client: AsyncClient, db_session: AsyncSession, cidr: str
) -> None:
    # An IPv4 cluster: the node IP is v4, the web UI answers over IPv6 too.
    await _node(db_session, addresses=["192.0.2.10/24", "2001:db8:1::10/64", "fe80::1/64"])
    _, h = await _user(db_session)
    r = await client.put(URL, headers=h, json={"cidrs": [cidr]})
    assert r.status_code == 422 and "acknowledge_broad" in r.text, r.text


async def test_the_clusters_default_networks_need_saying_so(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, h = await _user(db_session)
    r = await client.put(URL, headers=h, json={"cidrs": ["10.42.0.1"]})
    assert r.status_code == 422 and "10.42.0.0/16" in r.text, r.text


async def test_a_hand_edited_row_does_not_break_the_page(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, h = await _user(db_session)
    db_session.add(PlatformSettings(id=1, trusted_proxy_cidrs=["junk;", "192.0.2.6/32"]))
    await db_session.commit()
    r = await client.get(URL, headers=h)
    assert r.status_code == 200 and r.json()["cidrs"] == ["192.0.2.6/32"], r.text


def test_which_proxies_the_web_ui_list_shuts_out() -> None:
    proxies = ["192.0.2.5/32", "2001:db8::1/128"]
    assert not_admitted(proxies, []) == []
    assert not_admitted(proxies, ["192.0.2.0/24"]) == ["2001:db8::1/128"]
    assert not_admitted(proxies, ["192.0.2.0/24", "2001:db8::/64"]) == []


# ── API ────────────────────────────────────────────────────────────────


async def test_default_is_empty(client: AsyncClient, db_session: AsyncSession) -> None:
    _, h = await _user(db_session)
    r = await client.get(URL, headers=h)
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["supported"] is True and j["cidrs"] == [] and j["broad_warnings"] == []
    assert j["caller_ip"] == "127.0.0.1"


async def test_save_is_canonical_and_audited_with_old_and_new(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, h = await _user(db_session)
    r = await client.put(URL, headers=h, json={"cidrs": ["192.0.2.5", "2001:db8::9"]})
    assert r.status_code == 200, r.text
    assert r.json()["cidrs"] == ["192.0.2.5/32", "2001:db8::9/128"]
    r = await client.put(URL, headers=h, json={"cidrs": []})
    assert r.status_code == 200 and r.json()["cidrs"] == []
    # Saving what is already there records nothing.
    assert (await client.put(URL, headers=h, json={"cidrs": []})).status_code == 200

    rows = sorted(await _rows(db_session), key=lambda x: x.seq)
    assert [(x.old_value, x.new_value["trusted_proxy_cidrs"]) for x in rows] == [
        ({"trusted_proxy_cidrs": []}, ["192.0.2.5/32", "2001:db8::9/128"]),
        ({"trusted_proxy_cidrs": ["192.0.2.5/32", "2001:db8::9/128"]}, []),
    ]
    assert rows[0].user_id == user.id and rows[0].source_ip == "127.0.0.1"


async def test_bad_entry_is_422_and_nothing_is_stored(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, h = await _user(db_session)
    r = await client.put(URL, headers=h, json={"cidrs": ["192.0.2.5", "192.0.2.7/24"]})
    assert r.status_code == 422 and "host bits" in r.text
    assert (await client.get(URL, headers=h)).json()["cidrs"] == []


@pytest.mark.parametrize("cidr", ["0.0.0.0/0", "::/0", "192.0.2.0/24", "192.0.0.0/8"])
async def test_a_range_that_covers_the_network_needs_saying_so(
    client: AsyncClient, db_session: AsyncSession, cidr: str
) -> None:
    await _node(db_session, addresses=["192.0.2.10/24"])
    _, h = await _user(db_session)
    r = await client.put(URL, headers=h, json={"cidrs": [cidr]})
    assert r.status_code == 422 and "acknowledge_broad" in r.text, r.text
    r = await client.put(URL, headers=h, json={"cidrs": [cidr], "acknowledge_broad": True})
    assert r.status_code == 200, r.text
    assert r.json()["broad_warnings"]
    assert r.json()["node_subnets"][0]["network"] == "192.0.2.0/24"


async def test_tenant_and_delegated_users_are_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, h = await _user(db_session, superadmin=False)
    assert (await client.get(URL, headers=h)).status_code == 403
    r = await client.put(URL, headers=h, json={"cidrs": ["192.0.2.5"]})
    assert r.status_code == 403
    assert await _rows(db_session) == []


async def test_not_an_appliance_reports_why_and_refuses_writes(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "appliance_mode", False)
    _, h = await _user(db_session)
    j = (await client.get(URL, headers=h)).json()
    assert j["supported"] is False and "FRONTEND_TRUSTED_PROXY_CIDRS" in j["unsupported_reason"]
    r = await client.put(URL, headers=h, json={"cidrs": ["192.0.2.5"]})
    assert r.status_code == 409


async def test_heartbeat_hands_out_the_list(client: AsyncClient, db_session: AsyncSession) -> None:
    node_id, token = await _node(db_session)
    body = {"appliance_id": str(node_id), "session_token": token}
    hb = "/api/v1/appliance/supervisor/heartbeat"
    r = await client.post(hb, json=body)
    assert r.status_code == 200, r.text
    assert r.json()["desired_trusted_proxy_cidrs"] == []
    _, h = await _user(db_session)
    await client.put(URL, headers=h, json={"cidrs": ["192.0.2.5"]})
    r = await client.post(hb, json=body)
    assert r.json()["desired_trusted_proxy_cidrs"] == ["192.0.2.5/32"]
    # A row edited by hand never reaches a supervisor unparsed.
    row = await db_session.get(PlatformSettings, 1)
    assert row is not None
    await db_session.refresh(row)
    row.trusted_proxy_cidrs = ["junk;", "192.0.2.6/32"]
    await db_session.commit()
    r = await client.post(hb, json=body)
    assert r.json()["desired_trusted_proxy_cidrs"] == ["192.0.2.6/32"]


async def test_web_ui_restriction_must_admit_the_trusted_proxy(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, h = await _user(db_session)
    await client.put(URL, headers=h, json={"cidrs": ["192.0.2.5"]})
    # Admits the caller (127.0.0.1) but not the proxy every request arrives from.
    body = {"allowed_cidrs": ["127.0.0.0/8"]}
    r = await client.put(WEB_UI, headers=h, json=body)
    assert r.status_code == 422 and "acknowledge_proxy_excluded" in r.text, r.text
    assert "SSH does not admit" not in r.text
    # With SSH closed to this address too, the refusal says what is left.
    row = await db_session.get(PlatformSettings, 1)
    assert row is not None
    row.ssh_lockdown = True
    row.ssh_allowed_source_networks = ["198.51.100.0/24"]
    await db_session.commit()
    r = await client.put(WEB_UI, headers=h, json=body)
    assert r.status_code == 422 and "SSH does not admit" in r.text, r.text
    row.ssh_lockdown = False
    await db_session.commit()
    # The proxy alone is a sound list, and the lockout refusal says why it asks.
    r = await client.put(WEB_UI, headers=h, json={"allowed_cidrs": ["192.0.2.5/32"]})
    assert r.status_code == 422 and "the proxy's, not yours" in r.text, r.text
    r = await client.put(WEB_UI, headers=h, json=body | {"acknowledge_proxy_excluded": True})
    assert r.status_code == 200, r.text
    assert (await client.get(URL, headers=h)).json()["blocked_by_web_ui"] == ["192.0.2.5/32"]
    r = await client.put(WEB_UI, headers=h, json={"allowed_cidrs": ["127.0.0.0/8", "192.0.2.0/24"]})
    assert r.status_code == 200, r.text


async def test_copilot_read(db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch) -> None:
    user, _ = await _user(db_session)
    other, _ = await _user(db_session, superadmin=False)
    args = tool.FindTrustedProxyArgs()
    assert "error" in await tool.find_trusted_proxy(db_session, other, args)
    assert (await tool.find_trusted_proxy(db_session, user, args))["cidrs"] == []
    db_session.add(PlatformSettings(id=1, trusted_proxy_cidrs=["0.0.0.0/0"]))
    await db_session.commit()
    out = await tool.find_trusted_proxy(db_session, user, args)
    assert out["cidrs"] == ["0.0.0.0/0"] and out["broad_warnings"]
    monkeypatch.setattr(settings, "appliance_mode", False)
    assert (await tool.find_trusted_proxy(db_session, user, args))["supported"] is False
