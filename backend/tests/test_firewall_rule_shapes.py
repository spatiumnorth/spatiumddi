"""#5477 — every overlay rule shape the API accepts renders text nft loads.

``icmp accept`` and ``tcp accept`` are syntax errors in nft, and the first
render of such a rule on a node fails the reload runner's dry run. The API now
refuses ports on icmp / icmpv6 and a family the protocol cannot match, and the
renderer matches port-less tcp/udp and icmp on ``meta l4proto``.

The api image carries no ``nft``; with one on PATH (or ``NFT_BIN``) the text is
also loaded with ``nft -c`` (needs CAP_NET_ADMIN). Without it, a grammar check
of each line stands in.
"""

from __future__ import annotations

import itertools
import os
import re
import shutil
import subprocess
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.services.appliance.firewall_merge import (
    PolicySet,
    _Policy,
    _Rule,
    compile_firewall_from_policies,
)
from app.services.feature_modules import invalidate_cache

FW = "/api/v1/appliance/firewall"
_MARK = "# ── Fleet / appliance overlay ──────────────────────────"

PROTOCOLS = ("tcp", "udp", "icmp", "icmpv6")
PORTS = ((), (53,), (80, 443))
SOURCES = ("any", "cidr", "cidr6", "unresolved_alias")
FAMILIES = ("both", "v4", "v6")

# One overlay line: [ip|ip6 saddr { … } | meta nfproto ipv4|ipv6] <match> <verdict>
# [comment "…"]
_LINE = re.compile(
    r"^(?:ip6? saddr \{ [0-9a-f:./, ]+ \} |meta nfproto ipv[46] )?"
    r"(?:(?:tcp|udp) dport (?:\d+|\{ [\d, ]+ \})|meta l4proto (?:tcp|udp|icmp|ipv6-icmp))"
    r" (?:accept|drop)(?: comment \"[^\"]*\")?$"
)


def _accepted(proto: str, ports: tuple, family: str) -> bool:
    if proto in ("icmp", "icmpv6"):
        return not ports and (proto, family) not in (("icmp", "v6"), ("icmpv6", "v4"))
    return True


def _rule(proto, ports, source, family, action="accept") -> _Rule:
    return _Rule(
        seq=10,
        action=action,
        protocol=proto,
        ports=tuple(ports),
        source_kind={"cidr6": "cidr", "unresolved_alias": "alias"}.get(source, source),
        source_cidrs=(
            ("10.0.0.0/8", "fd00::/8")
            if source == "cidr"
            else ("fd00::/8",) if source == "cidr6" else ()
        ),
        source_alias="gone" if source == "unresolved_alias" else None,
        family=family,
        comment=None,
        render_guard=None,
        enabled=True,
    )


def _overlay(rules) -> list[str]:
    body = compile_firewall_from_policies(
        {"roles": []},
        None,
        policy_set=PolicySet(fleet=_Policy("fleet", None, True, tuple(rules)), aliases={}),
    )
    lines = body.splitlines()
    if _MARK not in lines:
        return []
    i = lines.index(_MARK)
    return [ln for ln in lines[i + 1 :] if ln and not ln.startswith("#")]


def _shapes():
    return [
        (p, ports, s, f, a)
        for p, ports, s, f, a in itertools.product(
            PROTOCOLS, PORTS, SOURCES, FAMILIES, ("accept", "drop")
        )
        if _accepted(p, ports, f)
    ]


@pytest.mark.parametrize("proto,ports,source,family,action", _shapes())
def test_every_accepted_shape_renders_a_valid_line(proto, ports, source, family, action) -> None:
    lines = _overlay([_rule(proto, ports, source, family, action)])
    if source == "unresolved_alias" or (source, family) == ("cidr6", "v4"):
        # No address to match: no line, never one without a source.
        assert lines == []
        return
    assert lines, "an accepted rule must render something"
    for ln in lines:
        assert _LINE.match(ln), ln


def test_stored_icmp_rule_with_ports_renders_without_them() -> None:
    # A row saved before the API refused ports on icmp.
    assert _overlay([_rule("icmp", (8,), "any", "both")]) == ["meta l4proto icmp accept"]


def test_exact_shapes() -> None:
    assert _overlay([_rule("tcp", (), "any", "both")]) == ["meta l4proto tcp accept"]
    assert _overlay([_rule("icmpv6", (), "any", "both")]) == ["meta l4proto ipv6-icmp accept"]
    assert _overlay([_rule("udp", (), "cidr", "v4")]) == [
        'ip saddr { 10.0.0.0/8 } meta l4proto udp accept comment "udp-v4"'
    ]


def test_nft_loads_every_accepted_shape() -> None:
    nft = os.environ.get("NFT_BIN") or shutil.which("nft")
    if not nft:
        pytest.skip("no nft binary in this image; the grammar test above stands in")
    probe = subprocess.run(
        [nft, "-c", "-f", "-"], input="table inet probe {\n}\n", capture_output=True, text=True
    )
    if probe.returncode != 0:
        # Binary present but no CAP_NET_ADMIN (CI runners): nft -c refuses everything.
        pytest.skip(f"nft -c not usable here: {probe.stderr.strip()}")
    rules = [_rule(*s[:4], action=s[4]) for s in _shapes()]
    text = (
        "table inet spatium_t {\n chain c {\n"
        + "\n".join(f" {ln}" for ln in _overlay(rules))
        + "\n }\n}\n"
    )
    r = subprocess.run([nft, "-c", "-f", "-"], input=text, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr + text


# ── API refusals ─────────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def _reset_module_cache():
    invalidate_cache()
    yield
    invalidate_cache()


async def _admin(db: AsyncSession) -> dict:
    u = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="T",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def _policy(client: AsyncClient, h: dict) -> str:
    r = await client.post(
        f"{FW}/policies",
        headers=h,
        json={"name": f"p-{uuid.uuid4().hex[:6]}", "scope_kind": "fleet"},
    )
    assert r.status_code in (200, 201), r.text
    return r.json()["id"]


@pytest.mark.parametrize(
    "body",
    [
        {"protocol": "icmp", "ports": [8]},
        {"protocol": "icmpv6", "ports": [128]},
        {"protocol": "icmp", "family": "v6"},
        {"protocol": "icmpv6", "family": "v4"},
    ],
)
async def test_api_refuses_unrenderable_icmp(
    client: AsyncClient, db_session: AsyncSession, body: dict
) -> None:
    h = await _admin(db_session)
    pid = await _policy(client, h)
    r = await client.post(f"{FW}/policies/{pid}/rules", headers=h, json={"seq": 10, **body})
    assert r.status_code == 422, r.text
    assert "icmp" in r.text


@pytest.mark.parametrize(
    "body",
    [
        {"protocol": "icmp"},
        {"protocol": "icmp", "family": "v4"},
        {"protocol": "icmpv6", "family": "v6"},
        {"protocol": "tcp"},
        {"protocol": "udp", "source_kind": "cidr", "source_cidrs": ["10.0.0.0/8"]},
    ],
)
async def test_api_accepts_renderable_shapes(
    client: AsyncClient, db_session: AsyncSession, body: dict
) -> None:
    h = await _admin(db_session)
    pid = await _policy(client, h)
    r = await client.post(f"{FW}/policies/{pid}/rules", headers=h, json={"seq": 10, **body})
    assert r.status_code == 201, r.text


async def test_stored_icmp_rows_still_list(client: AsyncClient, db_session: AsyncSession) -> None:
    """A row saved before the write-side checks (icmp with ports, icmp on v6)
    is read back, not a 500 from the response model."""
    from app.models.firewall import FirewallRule

    h = await _admin(db_session)
    pid = await _policy(client, h)
    db_session.add_all(
        FirewallRule(
            policy_id=uuid.UUID(pid),
            seq=seq,
            action="accept",
            protocol="icmp",
            ports=ports,
            source_kind="any",
            source_cidrs=[],
            family=family,
        )
        for seq, ports, family in ((10, [8], "both"), (20, [], "v6"))
    )
    await db_session.commit()
    for url in (f"{FW}/policies", f"{FW}/policies/{pid}"):
        r = await client.get(url, headers=h)
        assert r.status_code == 200, r.text
