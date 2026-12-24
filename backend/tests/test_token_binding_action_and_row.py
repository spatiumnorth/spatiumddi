"""A resource-bound API token (#374) is held to each grant's action ON that
grant's row, and to the rows themselves.

* ``read`` on one subnet or zone and ``write`` on another writes only the
  second. Every write route keyed on a row is walked, so a route added later is
  covered with no edit here.
* A write that names no subnet, address or zone (a new zone, a server group,
  anything on a block or space) is refused, again for every such route.
* A token bound to a zone cannot change which names the zone answers for, and a
  token bound to a subnet cannot change what the subnet points at.
* Answers on the token's own row say nothing about rows outside the grants.

The ordinary automation uses of such a token are the negative controls.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, generate_api_token, hash_password
from app.models.auth import APIToken, Group, Role, User
from app.models.dns import DNSRecord, DNSServerGroup, DNSZone
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet

_PARAM = re.compile(r"\{(\w+)(?::\w+)?\}")
_ROW_PARAMS = {"subnet_id", "address_id", "zone_id"}
_WRITES = ("post", "put", "patch", "delete")
_MAC = "02:00:5e:24:02:0b"

# Writes whose rows are in the body: each handler checks them (and the tests
# below drive them).
_BODY_KEYED = {
    "/api/v1/ipam/subnets",
    "/api/v1/ipam/subnets/bulk-edit",
    "/api/v1/ipam/addresses/bulk-edit",
    "/api/v1/ipam/addresses/bulk-delete",
    "/api/v1/ipam/reports/stale-ips/deprecate",
    "/api/v1/ipam/import/commit",
    "/api/v1/ipam/import/addresses/commit",
    "/api/v1/ipam/import/dns/commit",
}


async def _owner(db: AsyncSession) -> User:
    user = User(
        username=f"tok-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="Token User",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return user


async def _token(db: AsyncSession, owner: User, *grants: tuple[str, str, Any]) -> dict[str, str]:
    raw, _prefix, token_hash = generate_api_token()
    db.add(
        APIToken(
            name=f"t-{uuid.uuid4().hex[:6]}",
            token_hash=token_hash,
            prefix=raw[:10],
            scope="user",
            scopes=[],
            resource_grants=[
                {"action": a, "resource_type": t, "resource_id": str(r.id)} for a, t, r in grants
            ]
            or None,
            user_id=owner.id,
            created_by_user_id=owner.id,
            is_active=True,
        )
    )
    await db.flush()
    return {"Authorization": f"Bearer {raw}"}


async def _fixtures(db: AsyncSession) -> dict[str, Any]:
    tag = uuid.uuid4().hex[:6]
    space = IPSpace(name=f"sp-{tag}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.67.0.0/16", name=f"blk-{tag}")
    db.add(block)
    await db.flush()
    sub_a = Subnet(space_id=space.id, block_id=block.id, network="10.67.1.0/24", name="a")
    sub_b = Subnet(space_id=space.id, block_id=block.id, network="10.67.2.0/24", name="b")
    db.add_all([sub_a, sub_b])
    await db.flush()
    addr_a = IPAddress(subnet_id=sub_a.id, address="10.67.1.5", hostname=f"a-{tag}")
    addr_b = IPAddress(
        subnet_id=sub_b.id, address="10.67.2.5", hostname=f"b-{tag}", mac_address=_MAC
    )
    group = DNSServerGroup(name=f"g-{tag}", description="")
    db.add_all([addr_a, addr_b, group])
    await db.flush()
    zone_a = DNSZone(group_id=group.id, name=f"a-{tag}.test.", kind="forward")
    zone_b = DNSZone(group_id=group.id, name=f"b-{tag}.test.", kind="forward")
    db.add_all([zone_a, zone_b])
    await db.flush()
    return {
        "tag": tag,
        "space": space,
        "block": block,
        "sub_a": sub_a,
        "sub_b": sub_b,
        "addr_a": addr_a,
        "addr_b": addr_b,
        "group": group,
        "zone_a": zone_a,
        "zone_b": zone_b,
    }


def _zones_url(f: dict[str, Any]) -> str:
    return f"/api/v1/dns/groups/{f['group'].id}/zones"


def _write_routes(app: Any, *, keyed: bool) -> list[tuple[str, str]]:
    out = []
    for path, ops in app.openapi()["paths"].items():
        if not path.startswith(("/api/v1/ipam/", "/api/v1/dns/")):
            continue
        if path.startswith(("/api/v1/dns/agents", "/api/v1/dns/tools", "/api/v1/dns/import")):
            continue  # agent JWTs; surfaces that refuse a bound token outright
        if bool(set(_PARAM.findall(path)) & _ROW_PARAMS) is not keyed:
            continue
        out.extend((method, path) for method in ops if method in _WRITES)
    return sorted(out)


async def _sweep(
    client: AsyncClient,
    routes: list[tuple[str, str]],
    ids: dict[str, str],
    headers_for: Any,
) -> list[str]:
    found = []
    for method, path in routes:
        url = _PARAM.sub(lambda m: ids.get(m.group(1), str(uuid.uuid4())), path)
        r = await client.request(
            method.upper(),
            url,
            headers=headers_for(path),
            **({} if method == "delete" else {"json": {}}),
        )
        if r.status_code != 403:
            found.append(f"{method.upper()} {path} -> {r.status_code}")
    return found


@pytest.mark.asyncio
async def test_no_write_route_takes_the_action_from_another_row(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.main import app

    f = await _fixtures(db_session)
    owner = await _owner(db_session)
    subnet_tok = await _token(
        db_session, owner, ("read", "subnet", f["sub_a"]), ("admin", "subnet", f["sub_b"])
    )
    zone_tok = await _token(
        db_session, owner, ("read", "dns_zone", f["zone_a"]), ("admin", "dns_zone", f["zone_b"])
    )
    await db_session.commit()
    ids = {
        "subnet_id": str(f["sub_a"].id),
        "address_id": str(f["addr_a"].id),
        "zone_id": str(f["zone_a"].id),
        "group_id": str(f["group"].id),
    }
    routes = _write_routes(app, keyed=True)
    assert len(routes) > 40, f"route discovery found only {len(routes)} routes"
    found = await _sweep(
        client, routes, ids, lambda path: zone_tok if "{zone_id}" in path else subnet_tok
    )
    assert not found, "a read grant wrote its row:\n" + "\n".join(found)


@pytest.mark.asyncio
async def test_a_bound_token_is_refused_every_write_that_names_no_row(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.main import app

    f = await _fixtures(db_session)
    owner = await _owner(db_session)
    subnet_tok = await _token(db_session, owner, ("admin", "subnet", f["sub_a"]))
    zone_tok = await _token(db_session, owner, ("admin", "dns_zone", f["zone_a"]))
    await db_session.commit()
    ids = {
        "group_id": str(f["group"].id),
        "block_id": str(f["block"].id),
        "space_id": str(f["space"].id),
    }
    # Read-only previews change nothing; their handlers answer for themselves.
    routes = [
        (m, p)
        for m, p in _write_routes(app, keyed=False)
        if p not in _BODY_KEYED
        and not p.endswith(("/preview", "/preview-json", "-tree"))
        and not p.endswith(("/plan-allocation", "/find-free", "/validate"))
    ]
    assert len(routes) > 40, f"route discovery found only {len(routes)} routes"
    found = await _sweep(
        client, routes, ids, lambda path: zone_tok if "/dns/" in path else subnet_tok
    )
    assert not found, "a bound token was not refused:\n" + "\n".join(found)


@pytest.mark.asyncio
async def test_read_on_one_row_and_write_on_another_changes_nothing_on_the_first(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    f = await _fixtures(db_session)
    owner = await _owner(db_session)
    subnet_tok = await _token(
        db_session, owner, ("read", "subnet", f["sub_a"]), ("admin", "subnet", f["sub_b"])
    )
    mixed_tok = await _token(
        db_session, owner, ("write", "subnet", f["sub_a"]), ("delete", "subnet", f["sub_b"])
    )
    await db_session.commit()
    a, b = f["sub_a"].id, f["sub_b"].id

    # Named in the body, so the handler answers for it.
    r = await client.post(
        "/api/v1/ipam/subnets/bulk-edit",
        headers=subnet_tok,
        json={"subnet_ids": [str(a)], "changes": {"description": "x"}},
    )
    assert r.status_code == 403, r.text
    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=subnet_tok,
        json={"ip_ids": [str(f["addr_a"].id)], "changes": {"description": "x"}},
    )
    assert r.status_code == 200, r.text
    assert r.json()["updated_count"] == 0

    r = await client.delete(f"/api/v1/ipam/subnets/{a}", headers=mixed_tok)
    assert r.status_code == 403, r.text

    r = await client.post(
        "/api/v1/ipam/subnets/bulk-edit",
        headers=subnet_tok,
        json={"subnet_ids": [str(b)], "changes": {"description": "x"}},
    )
    assert r.status_code == 200, r.text
    r = await client.get(f"/api/v1/ipam/subnets/{a}", headers=subnet_tok)
    assert r.status_code == 200, r.text
    assert r.json()["description"] != "x"


@pytest.mark.asyncio
async def test_a_bound_token_creates_no_zone(client: AsyncClient, db_session: AsyncSession) -> None:
    f = await _fixtures(db_session)
    owner = await _owner(db_session)
    tok = await _token(db_session, owner, ("write", "dns_zone", f["zone_a"]))
    unbound = await _token(db_session, owner)
    await db_session.commit()
    base = _zones_url(f)

    r = await client.post(base, headers=tok, json={"name": "new.test", "zone_type": "primary"})
    assert r.status_code == 403, r.text
    r = await client.post(
        f"{base}/from-template",
        headers=tok,
        json={
            "template_id": "web-basic",
            "zone_name": f"www.b-{f['tag']}.test",
            "params": {"origin_ip": "192.0.2.66"},
        },
    )
    assert r.status_code == 403, r.text
    r = await client.get(base, headers=unbound)
    assert len(r.json()) == 2

    r = await client.post(base, headers=unbound, json={"name": "new.test", "zone_type": "primary"})
    assert r.status_code == 201, r.text


@pytest.mark.asyncio
async def test_a_bound_token_cannot_move_its_zone_to_other_names(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    f = await _fixtures(db_session)
    owner = await _owner(db_session)
    tok = await _token(db_session, owner, ("write", "dns_zone", f["zone_a"]))
    await db_session.commit()
    url = f"{_zones_url(f)}/{f['zone_a'].id}"

    for body in (
        {"name": f"www.b-{f['tag']}.test"},
        {"name": "9.2.67.10.in-addr.arpa", "kind": "reverse"},
        {"kind": "reverse"},
        {"zone_type": "forward", "forwarders": ["192.0.2.53"]},
        {"linked_subnet_id": str(f["sub_b"].id)},
    ):
        r = await client.put(url, headers=tok, json=body)
        assert r.status_code == 403, (body, r.text)

    # A client that reads the zone and writes it back keeps working.
    current = (await client.get(url, headers=tok)).json()
    r = await client.put(
        url,
        headers=tok,
        json={
            "name": current["name"].rstrip("."),
            "kind": current["kind"],
            "zone_type": current["zone_type"],
            "ttl": 1200,
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["name"] == current["name"]
    assert r.json()["ttl"] == 1200


@pytest.mark.asyncio
async def test_a_zone_bound_token_still_manages_its_records(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    f = await _fixtures(db_session)
    owner = await _owner(db_session)
    # Several grants, one of them read-only: the writable zone is unaffected.
    tok = await _token(
        db_session, owner, ("admin", "dns_zone", f["zone_a"]), ("read", "dns_zone", f["zone_b"])
    )
    await db_session.commit()
    base = f"{_zones_url(f)}/{f['zone_a'].id}/records"

    r = await client.post(
        base, headers=tok, json={"name": "www", "record_type": "A", "value": "192.0.2.10"}
    )
    assert r.status_code == 201, r.text
    record = r.json()["id"]
    r = await client.put(f"{base}/{record}", headers=tok, json={"value": "192.0.2.11"})
    assert r.status_code == 200, r.text
    r = await client.get(base, headers=tok)
    assert r.status_code == 200, r.text
    r = await client.delete(f"{base}/{record}", headers=tok)
    assert r.status_code == 204, r.text
    other = f"{_zones_url(f)}/{f['zone_b'].id}/records"
    assert (await client.get(other, headers=tok)).status_code == 200
    r = await client.post(
        other, headers=tok, json={"name": "www", "record_type": "A", "value": "192.0.2.10"}
    )
    assert r.status_code == 403, r.text


@pytest.mark.asyncio
async def test_a_subnet_bound_token_still_manages_its_addresses(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    f = await _fixtures(db_session)
    owner = await _owner(db_session)
    tok = await _token(
        db_session, owner, ("admin", "subnet", f["sub_a"]), ("read", "subnet", f["sub_b"])
    )
    await db_session.commit()
    base = f"/api/v1/ipam/subnets/{f['sub_a'].id}"

    r = await client.post(
        f"{base}/addresses", headers=tok, json={"address": "10.67.1.20", "hostname": "one"}
    )
    assert r.status_code == 201, r.text
    one = r.json()["id"]
    r = await client.post(f"{base}/next", headers=tok, json={"hostname": "two"})
    assert r.status_code == 201, r.text
    two = r.json()["id"]
    r = await client.put(f"/api/v1/ipam/addresses/{one}", headers=tok, json={"description": "d"})
    assert r.status_code == 200, r.text
    r = await client.post(
        "/api/v1/ipam/addresses/bulk-edit",
        headers=tok,
        json={"ip_ids": [one], "changes": {"description": "e"}},
    )
    assert r.json()["updated_count"] == 1, r.text
    r = await client.delete(f"/api/v1/ipam/addresses/{one}?permanent=true", headers=tok)
    assert r.status_code == 204, r.text
    r = await client.post(
        "/api/v1/ipam/addresses/bulk-delete",
        headers=tok,
        json={"ip_ids": [two], "permanent": True},
    )
    assert r.json()["deleted_count"] == 1, r.text
    r = await client.post(f"{base}/resize/preview", headers=tok, json={"new_cidr": "10.67.0.0/22"})
    assert r.status_code == 200, r.text
    r = await client.put(base, headers=tok, json={"description": "mine"})
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_a_subnet_bound_token_cannot_repoint_its_subnet(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    f = await _fixtures(db_session)
    owner = await _owner(db_session)
    tok = await _token(db_session, owner, ("write", "subnet", f["sub_a"]))
    await db_session.commit()
    url = f"/api/v1/ipam/subnets/{f['sub_a'].id}"
    current = (await client.get(url, headers=tok)).json()
    group = str(f["group"].id)

    for body in (
        {"dns_inherit_settings": not current["dns_inherit_settings"]},
        {"dhcp_inherit_settings": not current["dhcp_inherit_settings"]},
        {"ddns_inherit_settings": not current["ddns_inherit_settings"]},
        {"dns_group_ids": [group]},
        {"dhcp_server_group_id": str(uuid.uuid4())},
        {"customer_id": str(uuid.uuid4())},
        {"site_id": str(uuid.uuid4())},
        {"vlan_ref_id": str(uuid.uuid4())},
    ):
        r = await client.put(url, headers=tok, json=body)
        assert r.status_code == 403, (body, r.text)

    # Sending the stored values back changes nothing.
    r = await client.put(
        url,
        headers=tok,
        json={
            "dns_inherit_settings": current["dns_inherit_settings"],
            "dns_group_ids": current["dns_group_ids"],
            "description": "still mine",
        },
    )
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_resize_preview_tells_a_bound_token_only_that_it_may_not(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    f = await _fixtures(db_session)
    owner = await _owner(db_session)
    tok = await _token(db_session, owner, ("write", "subnet", f["sub_a"]))
    await db_session.commit()
    url = f"/api/v1/ipam/subnets/{f['sub_a'].id}/resize/preview"

    r = await client.post(url, headers=tok, json={"new_cidr": "10.0.0.0/8"})
    assert r.status_code == 200, r.text
    assert [c["type"] for c in r.json()["conflicts"]] == ["permission"]
    assert "10.67.2.0" not in r.text
    assert str(f["sub_b"].id) not in r.text

    # A second user: the client shares one DB session, which would hand the
    # owner back with the token's grants still stashed on it.
    other = await _owner(db_session)
    await db_session.commit()
    session = {"Authorization": f"Bearer {create_access_token(str(other.id))}"}
    r = await client.post(url, headers=session, json={"new_cidr": "10.67.0.0/22"})
    assert "10.67.2.0" in r.text


async def _collisions(
    client: AsyncClient, headers: dict[str, str], f: dict[str, Any]
) -> list[dict]:
    """The MAC warnings of the three address writes, each refused with 409."""
    base = f"/api/v1/ipam/subnets/{f['sub_a'].id}"
    responses = [
        await client.post(
            f"{base}/addresses",
            headers=headers,
            json={"address": "10.67.1.101", "hostname": "h1", "mac_address": _MAC},
        ),
        await client.put(
            f"/api/v1/ipam/addresses/{f['addr_a'].id}",
            headers=headers,
            json={"mac_address": _MAC},
        ),
        await client.post(
            f"{base}/next", headers=headers, json={"hostname": "h2", "mac_address": _MAC}
        ),
    ]
    out = []
    for r in responses:
        assert r.status_code == 409, r.text
        out += [w for w in r.json()["detail"]["warnings"] if w["kind"] == "mac_collision"]
    assert len(out) == 3
    return out


@pytest.mark.asyncio
async def test_mac_warning_names_only_rows_the_token_may_read(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    f = await _fixtures(db_session)
    owner = await _owner(db_session)
    one = await _token(db_session, owner, ("write", "subnet", f["sub_a"]))
    both = await _token(
        db_session, owner, ("write", "subnet", f["sub_a"]), ("read", "subnet", f["sub_b"])
    )
    await db_session.commit()

    for warning in await _collisions(client, one, f):
        assert not [k for k in warning if k.startswith("existing_")], warning
    for warning in await _collisions(client, both, f):
        assert warning["existing_ip_id"] == str(f["addr_b"].id)


@pytest.mark.asyncio
async def test_mac_warning_is_redacted_for_an_address_set_delegate_on_next(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    f = await _fixtures(db_session)
    owner = await _owner(db_session)
    await db_session.commit()
    admin = {"Authorization": f"Bearer {create_access_token(str(owner.id))}"}
    r = await client.post(
        "/api/v1/address-sets",
        headers=admin,
        json={
            "name": "set1",
            "subnet_id": str(f["sub_a"].id),
            "range_kind": "contiguous",
            "start_address": "10.67.1.100",
            "end_address": "10.67.1.120",
        },
    )
    assert r.status_code == 201, r.text
    role = Role(
        name=f"set-{f['tag']}",
        permissions=[
            {"action": "admin", "resource_type": "address_set", "resource_id": r.json()["id"]}
        ],
    )
    group = Group(name=f"set-{f['tag']}", description="", roles=[role])
    delegate = await _owner(db_session)
    delegate.is_superadmin = False
    await db_session.refresh(delegate, ["groups"])
    delegate.groups = [group]
    await db_session.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(delegate.id))}"}

    r = await client.post(
        f"/api/v1/ipam/subnets/{f['sub_a'].id}/next",
        headers=headers,
        json={"hostname": "h2", "mac_address": _MAC},
    )
    assert r.status_code == 409, r.text
    warning = r.json()["detail"]["warnings"][0]
    assert not [k for k in warning if k.startswith("existing_")], warning


@pytest.mark.asyncio
async def test_propagation_check_refuses_a_bound_token(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.api.v1 import dns_tools

    async def _answer(ip: str, label: str | None, *args: Any) -> dns_tools.ResolverResult:
        return dns_tools.ResolverResult(
            resolver=ip, label=label, status="ok", rtt_ms=1.0, answers=["192.0.2.32"]
        )

    monkeypatch.setattr(dns_tools, "_query_one", _answer)
    f = await _fixtures(db_session)
    owner = await _owner(db_session)
    bound = await _token(db_session, owner, ("write", "dns_zone", f["zone_a"]))
    unbound = await _token(db_session, owner)
    await db_session.commit()
    body = {"name": f"www.b-{f['tag']}.test", "record_type": "A", "resolvers": ["192.0.2.1"]}

    r = await client.post("/api/v1/dns/tools/propagation-check", headers=bound, json=body)
    assert r.status_code == 403, r.text
    r = await client.post("/api/v1/dns/tools/propagation-check", headers=unbound, json=body)
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_reading_a_zone_is_enough_to_populate_from_it(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    f = await _fixtures(db_session)
    owner = await _owner(db_session)
    tok = await _token(
        db_session, owner, ("write", "subnet", f["sub_a"]), ("read", "dns_zone", f["zone_a"])
    )
    await db_session.commit()
    r = await client.post(
        "/api/v1/ipam/import/dns/preview",
        headers=tok,
        json={"subnet_id": str(f["sub_a"].id), "zone_ids": [str(f["zone_a"].id)]},
    )
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_a_merge_source_takes_a_write_grant_too(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    f = await _fixtures(db_session)
    owner = await _owner(db_session)
    half = await _token(
        db_session, owner, ("write", "subnet", f["sub_a"]), ("read", "subnet", f["sub_b"])
    )
    both = await _token(
        db_session, owner, ("write", "subnet", f["sub_a"]), ("write", "subnet", f["sub_b"])
    )
    await db_session.commit()
    url = f"/api/v1/ipam/subnets/{f['sub_a'].id}/merge/preview"
    body = {"sibling_subnet_ids": [str(f["sub_b"].id)]}

    r = await client.post(url, headers=half, json=body)
    assert r.status_code == 403, r.text
    r = await client.post(url, headers=both, json=body)
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_a_bound_token_neither_splits_nor_merges(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    f = await _fixtures(db_session)
    pair = [
        Subnet(space_id=f["space"].id, block_id=f["block"].id, network=cidr, name=cidr)
        for cidr in ("10.67.4.0/24", "10.67.5.0/24")
    ]
    db_session.add_all(pair)
    await db_session.flush()
    owner = await _owner(db_session)
    tok = await _token(db_session, owner, *(("admin", "subnet", s) for s in pair))
    await db_session.commit()
    low, high = (str(s.id) for s in pair)

    r = await client.post(
        f"/api/v1/ipam/subnets/{low}/split/commit",
        headers=tok,
        json={"new_prefix_length": 25, "confirm_cidr": "10.67.4.0/24"},
    )
    assert r.status_code == 403, r.text
    r = await client.post(
        f"/api/v1/ipam/subnets/{low}/merge/commit",
        headers=tok,
        json={"sibling_subnet_ids": [high], "confirm_cidr": "10.67.4.0/23"},
    )
    assert r.status_code == 403, r.text
    for sid in (low, high):
        r = await client.get(f"/api/v1/ipam/subnets/{sid}", headers=tok)
        assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_populating_from_a_zone_needs_write_on_it_to_link_rows(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    f = await _fixtures(db_session)
    db_session.add(
        DNSRecord(
            zone_id=f["zone_a"].id,
            name="web",
            fqdn=f"web.{f['zone_a'].name}",
            record_type="A",
            value="10.67.1.50",
        )
    )
    await db_session.flush()
    owner = await _owner(db_session)
    reader = await _token(
        db_session, owner, ("write", "subnet", f["sub_a"]), ("read", "dns_zone", f["zone_a"])
    )
    writer = await _token(
        db_session, owner, ("write", "subnet", f["sub_a"]), ("write", "dns_zone", f["zone_a"])
    )
    await db_session.commit()
    body = {"subnet_id": str(f["sub_a"].id), "zone_ids": [str(f["zone_a"].id)]}

    r = await client.post("/api/v1/ipam/import/dns/commit", headers=reader, json=body)
    assert r.status_code == 403, r.text
    r = await client.post("/api/v1/ipam/import/dns/commit", headers=writer, json=body)
    assert r.status_code == 200, r.text
    assert r.json()["created"] == 1


@pytest.mark.asyncio
async def test_mac_warning_is_unchanged_for_a_role_that_writes_every_subnet(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    f = await _fixtures(db_session)
    role = Role(name=f"w-{f['tag']}", permissions=[{"action": "write", "resource_type": "subnet"}])
    group = Group(name=f"w-{f['tag']}", description="", roles=[role])
    user = await _owner(db_session)
    user.is_superadmin = False
    await db_session.refresh(user, ["groups"])
    user.groups = [group]
    await db_session.commit()
    headers = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}

    r = await client.post(
        f"/api/v1/ipam/subnets/{f['sub_a'].id}/addresses",
        headers=headers,
        json={"address": "10.67.1.102", "hostname": "h3", "mac_address": _MAC},
    )
    assert r.status_code == 409, r.text
    assert r.json()["detail"]["warnings"][0]["existing_ip_id"] == str(f["addr_b"].id)
