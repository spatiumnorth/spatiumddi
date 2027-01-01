"""The control-plane VIP refuses addresses that cannot work (#7377).

It took the default gateway's address, or a node's own, and MetalLB announced it.
"""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.appliance import Appliance
from app.models.auth import User

_URL = "/api/v1/appliance/fleet/control-plane/metallb"


def _node(hostname: str, addresses: list[str], gateways: list[str], **kw: Any) -> Appliance:
    der = uuid.uuid4().bytes
    inventory = {
        "primary_interface": "eth0",
        "interfaces": [{"name": "eth0", "kind": "ethernet", "addresses": addresses}],
        "routes": [{"dst": "default", "gateway": g, "dev": "eth0"} for g in gateways],
    }
    values: dict[str, Any] = {
        "hostname": hostname,
        "public_key_der": der,
        "public_key_fingerprint": hashlib.sha256(der).hexdigest(),
        "state": "approved",
        "cluster_role": "member",
        "cluster_health": {"netif": {"inventory": inventory}},
        **kw,
    }
    return Appliance(**values)


async def _headers(db: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"a-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="a",
        hashed_password=hash_password("Vip-check-pw-7377!"),
        auth_source="local",
        is_superadmin=True,
    )
    db.add(user)
    db.add(
        _node(
            "node1",
            ["192.0.2.11/24", "2001:db8::11/64"],
            # A node reaches the others' pod networks through them.
            ["192.0.2.1", "2001:db8::1", "192.0.2.12"],
            cluster_role="primary",
        )
    )
    # A second node whose supervisor reports no inventory.
    db.add(_node("node2", [], [], cluster_health={}, node_ip="192.0.2.12"))
    # Not cluster nodes: one on this segment, one at another site.
    db.add(_node("agent-here", ["192.0.2.40/24"], ["192.0.2.1"], cluster_role=None))
    db.add(_node("agent-away", ["198.51.100.9/24"], ["198.51.100.1"], cluster_role=None))
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.mark.parametrize(
    ("vip", "reason"),
    [
        ("192.0.2.1", "gateway of node1"),
        ("192.0.2.11", "address of the node node1"),
        ("192.0.2.12", "address of the node node2"),
        ("192.0.2.40", "address of the appliance agent-here"),
        ("192.0.2.0", "network address"),
        ("192.0.2.255", "broadcast address"),
        ("2001:db8:0::1", "gateway of node1"),
        ("2001:db8::11", "address of the node node1"),
        ("2001:db8::", "network address"),
        ("127.0.0.1", "loopback"),
        ("224.0.0.5", "multicast"),
        ("fe80::5", "link-local"),
        ("0.0.0.0", "unspecified"),
        ("10.42.0.9", "pod network"),
        ("10.43.0.9", "service network"),
    ],
)
async def test_an_unusable_vip_is_refused(
    client: AsyncClient, db_session: AsyncSession, vip: str, reason: str
) -> None:
    headers = await _headers(db_session)

    response = await client.put(
        _URL, json={"enabled": True, "control_plane_vip": vip}, headers=headers
    )

    assert response.status_code == 422, response.text
    assert reason in response.json()["detail"]


async def test_the_data_plane_vips_are_checked_too(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)

    response = await client.put(
        _URL,
        json={
            "enabled": True,
            "control_plane_vip": "192.0.2.100",
            "pool_addresses": ["192.0.2.0/24"],
            "dns_vip": "192.0.2.1",
        },
        headers=headers,
    )

    assert response.status_code == 422, response.text
    assert "DNS resolver VIP" in response.json()["detail"]


@pytest.mark.parametrize("vip", ["192.0.2.100", "2001:db8::100", "198.51.100.1"])
async def test_a_free_address_is_accepted(
    client: AsyncClient, db_session: AsyncSession, vip: str
) -> None:
    headers = await _headers(db_session)

    response = await client.put(
        _URL, json={"enabled": True, "control_plane_vip": vip}, headers=headers
    )

    assert response.status_code == 200, response.text


async def test_a_vip_already_announced_does_not_block_other_edits(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers = await _headers(db_session)
    body = {"enabled": True, "control_plane_vip": "192.0.2.100"}
    assert (await client.put(_URL, json=body, headers=headers)).status_code == 200
    db_session.add(_node("node3", ["192.0.2.100/24"], []))
    await db_session.commit()

    response = await client.put(
        _URL, json={**body, "pool_addresses": ["192.0.2.96/28"]}, headers=headers
    )

    assert response.status_code == 200, response.text
