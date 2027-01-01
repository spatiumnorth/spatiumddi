"""#7141 — what a Kubernetes, Tailscale or NetBird sync does to a zone reaches
the DNS servers.

The mirrors wrote ``dns_record`` rows and queued nothing, so in a group without
views the servers went on answering as before. Each source below is driven
through one harness: ``sync`` hands its reconciler a made-up source holding
``{name: address}``. No request leaves the process.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from unittest.mock import patch

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.core.security import create_access_token, hash_password
from app.drivers.dns import _DRIVERS, register_driver
from app.drivers.dns.base import RecordChangeResult
from app.models.auth import User
from app.models.dns import DNSRecordOp, DNSServer, DNSServerGroup, DNSZone
from app.models.ipam import IPSpace
from app.models.kubernetes import KubernetesCluster
from app.models.netbird import NetbirdInstance
from app.models.tailscale import TailscaleTenant
from app.services.kubernetes.client import _K8sIngress
from app.services.kubernetes.reconcile import reconcile_cluster
from app.services.netbird.client import _NetbirdPeer
from app.services.netbird.reconcile import reconcile_instance
from app.services.tailscale.client import _TailscaleDevice
from app.services.tailscale.reconcile import reconcile_tenant


class _Client:
    """All three source clients: an async context that lists what it holds."""

    def __init__(self, hosts: dict[str, str], domain: str) -> None:
        self.hosts, self.domain = hosts, domain

    async def __aenter__(self) -> _Client:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def list_nodes(self) -> list[Any]:
        return []

    list_services = list_nodes
    list_loadbalancer_services = list_nodes
    list_pods = list_nodes

    async def list_ingresses(self) -> list[_K8sIngress]:
        return [
            _K8sIngress("ns", name, [f"{name}.{self.domain}"], ip, None)
            for name, ip in self.hosts.items()
        ]

    async def list_devices(self) -> list[_TailscaleDevice]:
        return [
            _TailscaleDevice(
                id=name,
                node_id=name,
                name=f"{name}.{self.domain}",
                hostname=name,
                addresses=[ip],
                os="linux",
                client_version="1",
                user="u",
                tags=[],
                last_seen=None,
                expires=None,
                key_expiry_disabled=True,
                advertised_routes=[],
                enabled_routes=[],
            )
            for name, ip in self.hosts.items()
        ]

    async def list_peers(self) -> list[_NetbirdPeer]:
        return [
            _NetbirdPeer(id=name, name=name, ip=ip, dns_label=f"{name}.{self.domain}")
            for name, ip in self.hosts.items()
        ]


@dataclass(frozen=True)
class _Source:
    name: str
    model: Any
    fk: str
    url: str
    domain: str
    client_path: str
    reconcile: Callable[[AsyncSession, Any], Awaitable[Any]]
    #: Kubernetes writes into a zone made by hand; the others make their own.
    owns_zone: bool


SOURCES = [
    _Source(
        "kubernetes",
        KubernetesCluster,
        "kubernetes_cluster_id",
        "/api/v1/kubernetes/clusters",
        "k8s7141.example",
        "app.services.kubernetes.reconcile.KubernetesClient",
        reconcile_cluster,
        False,
    ),
    _Source(
        "tailscale",
        TailscaleTenant,
        "tailscale_tenant_id",
        "/api/v1/tailscale/tenants",
        "tail7141.ts.net",
        "app.services.tailscale.reconcile.TailscaleClient",
        reconcile_tenant,
        True,
    ),
    _Source(
        "netbird",
        NetbirdInstance,
        "netbird_instance_id",
        "/api/v1/netbird/instances",
        "nb7141.netbird.cloud",
        "app.services.netbird.reconcile.NetbirdClient",
        reconcile_instance,
        True,
    ),
]
_BY_SOURCE = pytest.mark.parametrize("source", SOURCES, ids=lambda s: s.name)

# A name that stays, so a source never becomes empty.
KEEP = {"keep": "100.64.7.1"}


class _Provider:
    """A server without an agent. Refuses a record in a zone it was not given."""

    log: list[tuple[str, ...]] = []
    zones: set[str] = set()

    async def apply_zone_change(self, _server: Any, zone: Any, op: str) -> bool:
        cls = type(self)
        cls.log.append((f"zone-{op}", zone.name))
        cls.zones.add(zone.name)
        return True

    async def apply_record_change(self, _server: Any, change: Any) -> None:
        cls = type(self)
        cls.log.append((f"record-{change.op}", change.record.name, change.record.value))
        if change.zone_name not in cls.zones:
            raise RuntimeError("No such zone was found.")

    async def apply_record_changes(self, server: Any, changes: list[Any]) -> list[Any]:
        for change in changes:
            await self.apply_record_change(server, change)
        return [RecordChangeResult(ok=True, change=c) for c in changes]


@pytest.fixture
def provider(monkeypatch: pytest.MonkeyPatch) -> type[_Provider]:
    _Provider.log, _Provider.zones = [], set()
    monkeypatch.setitem(_DRIVERS, "technitium_api", _DRIVERS["technitium_api"])
    register_driver("technitium_api", _Provider)  # type: ignore[arg-type]
    return _Provider


async def _setup(db: AsyncSession, source: _Source, *, agentless: bool = False) -> Any:
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add_all([grp, space])
    await db.flush()
    db.add(
        DNSServer(
            group_id=grp.id,
            driver="technitium_api" if agentless else "bind9",
            host="10.0.0.1",
            name="ns1",
            is_primary=True,
            is_enabled=True,
            credentials_encrypted=b"x" if agentless else None,
        )
    )
    extra: dict[str, Any] = (
        {"token_encrypted": encrypt_str("t"), "api_server_url": "https://k8s.example.test"}
        if source.model is KubernetesCluster
        else {"api_key_encrypted": encrypt_str("k")}
    )
    target = source.model(
        name=f"t-{uuid.uuid4().hex[:6]}", ipam_space_id=space.id, dns_group_id=grp.id, **extra
    )
    db.add(target)
    if not source.owns_zone:
        name = f"{source.domain}."
        db.add(
            DNSZone(
                group_id=grp.id,
                name=name,
                zone_type="primary",
                kind="forward",
                primary_ns="ns1.example.",
                admin_email="admin.example.",
            )
        )
        _Provider.zones.add(name)
    await db.commit()
    return target


async def _sync(db: AsyncSession, source: _Source, target: Any, hosts: dict[str, str]) -> None:
    with patch(source.client_path, side_effect=lambda **_: _Client(hosts, source.domain)):
        summary = await source.reconcile(db, target)
    assert summary.ok, summary.error


async def _ops(db: AsyncSession, seen: set[uuid.UUID]) -> list[tuple[str, str, str]]:
    """The ops queued since the last call, in the order an agent drains them."""
    rows = (
        await db.execute(
            select(DNSRecordOp)
            .order_by(DNSRecordOp.created_at, DNSRecordOp.seq)
            .execution_options(populate_existing=True)
        )
    ).scalars()
    new = [r for r in rows if r.id not in seen]
    seen.update(r.id for r in new)
    return [(r.op, r.record["name"], r.record["value"]) for r in new]


async def _serial(db: AsyncSession) -> int:
    return (await db.execute(select(DNSZone.last_serial))).scalar_one()


def _moved(source: _Source, name: str, old: str, new: str) -> list[tuple[str, str, str]]:
    # Kubernetes keeps the row and changes it; the others key a row by value.
    if source.owns_zone:
        return [("delete", name, old), ("create", name, new)]
    return [("update", name, new)]


@_BY_SOURCE
async def test_add_move_remove_are_queued_once(db_session: AsyncSession, source: _Source) -> None:
    target = await _setup(db_session, source)
    seen: set[uuid.UUID] = set()
    await _sync(db_session, source, target, KEEP)
    assert await _ops(db_session, seen) == [("create", "keep", "100.64.7.1")]

    for hosts, expected in [
        ({**KEEP, "shop": "100.64.7.50"}, [("create", "shop", "100.64.7.50")]),
        ({**KEEP, "shop": "100.64.7.60"}, _moved(source, "shop", "100.64.7.50", "100.64.7.60")),
        (KEEP, [("delete", "shop", "100.64.7.60")]),
    ]:
        before = await _serial(db_session)
        await _sync(db_session, source, target, hosts)
        assert await _ops(db_session, seen) == expected
        after = await _serial(db_session)
        assert after > before

        # The same source again (and so a retried task): nothing.
        await _sync(db_session, source, target, hosts)
        assert await _ops(db_session, seen) == []
        assert await _serial(db_session) == after


@_BY_SOURCE
async def test_a_run_bumps_a_zone_once_and_deletes_first(
    db_session: AsyncSession, source: _Source
) -> None:
    target = await _setup(db_session, source)
    seen: set[uuid.UUID] = set()
    await _sync(db_session, source, target, {**KEEP, "old": "100.64.7.2"})
    await _ops(db_session, seen)

    await _sync(db_session, source, target, {**KEEP, "a": "100.64.7.3", "b": "100.64.7.4"})
    assert [o[0] for o in await _ops(db_session, seen)] == ["delete", "create", "create"]
    serials = (await db_session.execute(select(DNSRecordOp.target_serial))).scalars().all()
    assert set(serials[-3:]) == {await _serial(db_session)}


async def _admin(db: AsyncSession) -> dict[str, str]:
    u = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="T",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(u)
    await db.commit()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


@_BY_SOURCE
async def test_target_delete_takes_the_names_off_the_agents(
    client: AsyncClient, db_session: AsyncSession, source: _Source
) -> None:
    headers = await _admin(db_session)
    target = await _setup(db_session, source)
    seen: set[uuid.UUID] = set()
    await _sync(db_session, source, target, KEEP)
    await _ops(db_session, seen)

    r = await client.delete(f"{source.url}/{target.id}", headers=headers)
    assert r.status_code == 204, r.text

    queued = await _ops(db_session, seen)
    if source.owns_zone:
        # The zone goes with the target, and its waiting ops with the zone.
        assert queued == []
        assert (await db_session.execute(select(DNSRecordOp.id))).all() == []
    else:
        assert queued == [("delete", "keep", "100.64.7.1")]


@_BY_SOURCE
async def test_a_server_without_an_agent_is_told_everything(
    client: AsyncClient, db_session: AsyncSession, provider: type[_Provider], source: _Source
) -> None:
    headers = await _admin(db_session)
    target = await _setup(db_session, source, agentless=True)
    await _sync(db_session, source, target, KEEP)
    zone = f"{source.domain}."
    create = ("record-create", "keep", "100.64.7.1")
    assert create in provider.log
    if source.owns_zone:
        assert provider.log.index(("zone-create", zone)) < provider.log.index(create)
    states = (await db_session.execute(select(DNSRecordOp.state))).scalars().all()
    assert states == ["applied"]

    provider.log.clear()
    await _sync(db_session, source, target, KEEP)
    assert provider.log == []

    r = await client.delete(f"{source.url}/{target.id}", headers=headers)
    assert r.status_code == 204, r.text
    assert provider.log == [("record-delete", "keep", "100.64.7.1")]


async def test_a_name_held_by_hand_is_left_alone(db_session: AsyncSession) -> None:
    from app.models.dns import DNSRecord

    source = SOURCES[0]
    target = await _setup(db_session, source)
    zone = (await db_session.execute(select(DNSZone))).scalar_one()
    db_session.add(
        DNSRecord(
            zone_id=zone.id,
            name="shop",
            fqdn=f"shop.{zone.name}",
            record_type="A",
            value="192.0.2.9",
        )
    )
    await db_session.commit()
    await _sync(db_session, source, target, {"shop": "192.0.2.50"})
    await _sync(db_session, source, target, {})
    assert await _ops(db_session, set()) == []
