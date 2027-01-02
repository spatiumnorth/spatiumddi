"""#6908 — a mirror's claim of an ``available`` row, and what it leaves behind.

Every mirror that adopts existing rows asks ``claim_address``. A row that reads
``available`` and holds nothing of a person's was claimed with
``user_modified_at`` set, so no sync ever wrote the host onto it and the
address of a running host read free for good.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.cloud import CloudEndpoint
from app.models.docker import DockerHost
from app.models.e911 import EmergencyResponseLocation, ERLBinding
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.kubernetes import KubernetesCluster
from app.models.netbird import NetbirdInstance
from app.models.opnsense import OPNsenseRouter
from app.models.proxmox import ProxmoxNode
from app.models.tailscale import TailscaleTenant
from app.models.unifi import UnifiController
from app.models.vsphere import VSphereTarget
from app.services.cloud import reconcile as cloud
from app.services.docker import reconcile as docker
from app.services.integration_ownership import (
    release_integration_rows,
    release_outside_space,
)
from app.services.kubernetes import reconcile as kubernetes
from app.services.netbird import reconcile as netbird
from app.services.opnsense import reconcile as opnsense
from app.services.proxmox import reconcile as proxmox
from app.services.tailscale import reconcile as tailscale
from app.services.unifi import reconcile as unifi
from app.services.vsphere import reconcile as vsphere

ADDRESS = "10.20.30.40"


@dataclass(frozen=True)
class Mirror:
    module: Any
    model: type
    fk: str
    status: str
    fields: dict[str, Any]
    wanted: Callable[[], Any]


def _wanted(module: Any, **extra: Any) -> Callable[[], Any]:
    return lambda: module._DesiredAddress(
        address=ADDRESS, hostname="web1", description="from source", **extra
    )


MIRRORS = {
    "docker": Mirror(
        docker,
        DockerHost,
        "docker_host_id",
        "docker-container",
        {"endpoint": "d.example.test:2376", "connection_type": "tcp", "client_key_encrypted": b""},
        _wanted(docker, status="docker-container"),
    ),
    "proxmox": Mirror(
        proxmox,
        ProxmoxNode,
        "proxmox_node_id",
        "proxmox-vm",
        {"host": "p.example.test", "token_id": "a@pam!b", "token_secret_encrypted": b""},
        _wanted(proxmox, status="proxmox-vm"),
    ),
    "kubernetes": Mirror(
        kubernetes,
        KubernetesCluster,
        "kubernetes_cluster_id",
        "kubernetes-node",
        {"api_server_url": "https://k.example.test", "token_encrypted": b""},
        _wanted(kubernetes, status="kubernetes-node"),
    ),
    "cloud": Mirror(
        cloud,
        CloudEndpoint,
        "cloud_endpoint_id",
        "cloud-instance",
        {"provider": "aws", "credentials_encrypted": b""},
        _wanted(cloud, status="cloud-instance"),
    ),
    "vsphere": Mirror(
        vsphere,
        VSphereTarget,
        "vsphere_target_id",
        "vsphere-vm",
        {"host": "v.example.test", "username": "u", "password_encrypted": b""},
        _wanted(vsphere, status="vsphere-vm"),
    ),
    "opnsense": Mirror(
        opnsense,
        OPNsenseRouter,
        "opnsense_router_id",
        "dhcp",
        {"host": "o.example.test", "api_key": "k", "api_secret_encrypted": b""},
        _wanted(opnsense, status="dhcp"),
    ),
    "unifi": Mirror(
        unifi,
        UnifiController,
        "unifi_controller_id",
        "unifi-client",
        {},
        _wanted(unifi, status="unifi-client", mac=None, network_id=None),
    ),
    "tailscale": Mirror(
        tailscale,
        TailscaleTenant,
        "tailscale_tenant_id",
        "tailscale-node",
        {"tailnet": "-", "api_key_encrypted": b""},
        _wanted(tailscale, custom_fields={"tailscale_id": "1", "os": "linux"}),
    ),
    "netbird": Mirror(
        netbird,
        NetbirdInstance,
        "netbird_instance_id",
        "netbird-peer",
        {"api_key_encrypted": b""},
        _wanted(netbird, custom_fields={"netbird_id": "1", "os": "linux"}),
    ),
}


@dataclass
class Rig:
    db: AsyncSession
    mirror: Mirror
    target: Any
    subnet: Subnet
    warnings: list[str]

    async def row(self, **values: Any) -> uuid.UUID:
        row = IPAddress(
            subnet_id=self.subnet.id, address=ADDRESS, **{"status": "available", **values}
        )
        self.db.add(row)
        await self.db.commit()
        return row.id

    async def sync(self, *, up: bool = True) -> None:
        summary = self.mirror.module.ReconcileSummary(ok=False)
        desired = [self.mirror.wanted()] if up else []
        await self.mirror.module._apply_addresses(self.db, self.target, desired, summary)
        await self.db.commit()
        self.warnings = summary.warnings

    async def read(self) -> IPAddress | None:
        return (
            await self.db.execute(
                select(IPAddress)
                .where(IPAddress.subnet_id == self.subnet.id)
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()


async def _rig(db: AsyncSession, name: str) -> Rig:
    mirror = MIRRORS[name]
    space = IPSpace(name=f"claim-{uuid.uuid4().hex[:8]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.20.0.0/16", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.20.30.0/24", name="s")
    target = mirror.model(name=f"t-{uuid.uuid4().hex[:8]}", ipam_space_id=space.id, **mirror.fields)
    db.add_all([subnet, target])
    await db.commit()
    return Rig(db, mirror, target, subnet, [])


every_mirror = pytest.mark.parametrize("name", list(MIRRORS))


@every_mirror
@pytest.mark.asyncio
async def test_an_empty_available_row_gets_the_host_and_goes_with_it(
    db_session: AsyncSession, name: str
) -> None:
    rig = await _rig(db_session, name)
    await rig.row()

    await rig.sync()
    row = await rig.read()
    assert row is not None
    assert (row.status, row.hostname) == (rig.mirror.status, "web1")
    assert row.user_modified_at is None
    assert getattr(row, rig.mirror.fk) == rig.target.id

    await rig.sync(up=False)
    assert await rig.read() is None


@every_mirror
@pytest.mark.asyncio
async def test_a_written_available_row_keeps_its_values_and_is_not_free(
    db_session: AsyncSession, name: str
) -> None:
    rig = await _rig(db_session, name)
    await rig.row(description="spare for the printer")

    await rig.sync()
    row = await rig.read()
    assert row is not None
    assert row.status == rig.mirror.status
    assert (row.hostname, row.description) == (None, "spare for the printer")
    assert row.user_modified_at is not None
    assert any("#6908" in w for w in rig.warnings)

    await rig.sync()
    assert not any("#6908" in w for w in rig.warnings)

    # The host leaves: the row is what the person had.
    await rig.sync(up=False)
    row = await rig.read()
    assert row is not None
    assert (row.status, row.description) == ("available", "spare for the printer")
    assert getattr(row, rig.mirror.fk) is None


@every_mirror
@pytest.mark.asyncio
async def test_a_row_an_earlier_build_locked_as_available_is_mended(
    db_session: AsyncSession, name: str
) -> None:
    rig = await _rig(db_session, name)
    await rig.row(**{rig.mirror.fk: rig.target.id}, user_modified_at=_now())

    await rig.sync()
    row = await rig.read()
    assert row is not None
    assert (row.status, row.hostname) == (rig.mirror.status, "web1")
    assert row.user_modified_at is None


@every_mirror
@pytest.mark.asyncio
async def test_a_tagged_row_is_written_and_survives_its_host(
    db_session: AsyncSession, name: str
) -> None:
    rig = await _rig(db_session, name)
    await rig.row(tags={"rack": "b4"}, custom_fields={"ticket": "OPS-1"})

    await rig.sync()
    row = await rig.read()
    assert row is not None
    assert (row.status, row.hostname) == (rig.mirror.status, "web1")
    assert row.user_modified_at is None
    assert row.tags == {"rack": "b4"}
    assert row.custom_fields["ticket"] == "OPS-1"

    await rig.sync(up=False)
    row = await rig.read()
    assert row is not None
    assert (row.status, row.hostname, row.description) == ("available", "", "")
    assert (row.tags, row.custom_fields) == ({"rack": "b4"}, {"ticket": "OPS-1"})
    assert getattr(row, rig.mirror.fk) is None


@pytest.mark.parametrize("status", ["allocated", "reserved", "discovered", "orphan"])
@pytest.mark.asyncio
async def test_rows_that_are_not_available_are_claimed_as_before(
    db_session: AsyncSession, status: str
) -> None:
    rig = await _rig(db_session, "docker")
    await rig.row(status=status)

    await rig.sync()
    row = await rig.read()
    assert row is not None
    assert (row.status, row.hostname) == (status, None)
    assert row.user_modified_at is not None


@pytest.mark.parametrize(
    "extra", [{"mac_address": "02:00:00:00:00:01"}, {"hostname": "old"}], ids=["mac", "hostname"]
)
@pytest.mark.asyncio
async def test_any_value_the_sync_would_replace_locks(
    db_session: AsyncSession, extra: dict[str, Any]
) -> None:
    rig = await _rig(db_session, "proxmox")
    await rig.row(**extra)

    await rig.sync()
    row = await rig.read()
    assert row is not None
    assert row.status == "proxmox-vm"
    assert row.user_modified_at is not None
    assert row.hostname == extra.get("hostname")


def _now() -> Any:
    from datetime import UTC, datetime

    return datetime.now(UTC)


async def _admin(db: AsyncSession) -> tuple[User, dict[str, str]]:
    user = User(
        username=f"u{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="Op",
        hashed_password=hash_password("x-Password-123"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.mark.parametrize("mirrored", ["docker-container", "unifi-client", "reserved"])
@pytest.mark.parametrize("how", ["edit", "bulk", "import"])
@pytest.mark.asyncio
async def test_a_persons_own_choice_of_available_stays(
    client: AsyncClient, db_session: AsyncSession, how: str, mirrored: str
) -> None:
    rig = await _rig(db_session, "unifi" if mirrored == "unifi-client" else "docker")
    await rig.sync()
    row = await rig.read()
    assert row is not None
    # ``reserved``: a UniFi fixed address, or the gateway of a Docker network.
    row.status = mirrored
    await db_session.commit()
    _, headers = await _admin(db_session)

    if how == "edit":
        response = await client.put(
            f"/api/v1/ipam/addresses/{row.id}",
            json={"status": "available", "hostname": "", "description": ""},
            headers=headers,
        )
    elif how == "import":
        response = await client.post(
            "/api/v1/ipam/import/addresses/commit",
            files={"file": ("a.csv", f"address,status\n{ADDRESS},available\n", "text/csv")},
            data={"subnet_id": str(rig.subnet.id), "strategy": "overwrite"},
            headers=headers,
        )
    else:
        response = await client.post(
            "/api/v1/ipam/addresses/bulk-edit",
            json={"ip_ids": [str(row.id)], "changes": {"status": "available"}},
            headers=headers,
        )
    assert response.status_code == 200, response.text
    await rig.sync()
    row = await rig.read()
    assert row is not None and row.status == "available"


@pytest.mark.asyncio
async def test_releasing_a_reservation_is_not_a_choice_of_available(
    db_session: AsyncSession,
) -> None:
    """The audit row a deleted reservation leaves must not hold the mend back."""
    rig = await _rig(db_session, "docker")
    row_id = await rig.row(docker_host_id=rig.target.id, user_modified_at=_now())
    user, _ = await _admin(db_session)
    db_session.add(
        AuditLog(
            user_id=user.id,
            user_display_name="Op",
            auth_source="local",
            action="update",
            resource_type="ip_address",
            resource_id=str(row_id),
            resource_display=ADDRESS,
            old_value={"status": "static_dhcp"},
            new_value={"status": "available"},
        )
    )
    await db_session.commit()

    await rig.sync()
    row = await rig.read()
    assert row is not None and (row.status, row.hostname) == ("docker-container", "web1")


@pytest.mark.parametrize("ours", [True, False], ids=["locked-by-earlier-build", "new-host"])
@pytest.mark.parametrize("written_since", [False, True])
@pytest.mark.asyncio
async def test_a_name_left_by_a_deleted_reservation_makes_way(
    db_session: AsyncSession, ours: bool, written_since: bool
) -> None:
    """Before #6134 the row of a deleted reservation kept its name and MAC. They
    are not a person's, unless somebody has written the row since."""
    rig = await _rig(db_session, "docker")
    mac = "02:00:5e:00:00:0a"
    lock = {"docker_host_id": rig.target.id, "user_modified_at": _now()} if ours else {}
    row_id = await rig.row(hostname="res-ten", mac_address=mac, **lock)
    user, _ = await _admin(db_session)
    steps = [("static_dhcp", "available", "res-ten")]
    if written_since:
        steps.append(("available", "available", "res-ten"))
    for old, new, hostname in steps:
        db_session.add(
            AuditLog(
                user_id=user.id,
                user_display_name="Op",
                auth_source="local",
                action="update",
                resource_type="ip_address",
                resource_id=str(row_id),
                resource_display=ADDRESS,
                old_value={"status": old, "hostname": hostname, "mac_address": mac},
                new_value={"status": new, "hostname": hostname, "mac_address": mac},
            )
        )
        await db_session.commit()

    await rig.sync()
    row = await rig.read()
    assert row is not None and row.status == "docker-container"
    if written_since:
        assert (row.hostname, str(row.mac_address)) == ("res-ten", mac)
        assert row.user_modified_at is not None
    else:
        assert (row.hostname, row.mac_address) == ("web1", None)
        assert row.user_modified_at is None


@pytest.mark.parametrize(
    ("steps", "stays"),
    [
        (["allocated"], False),
        # The discovery sweep's status says nothing about a mirror.
        (["discovered"], False),
        (["docker-container"], True),
        (["unifi-client"], True),
        (["docker-container", "reserved"], True),
        (["reserved"], False),
    ],
)
@pytest.mark.asyncio
async def test_an_address_an_earlier_build_set_to_available(
    db_session: AsyncSession, steps: list[str], stays: bool
) -> None:
    """``steps``: the statuses a person replaced one after the other."""
    rig = await _rig(db_session, "docker")
    row_id = await rig.row(docker_host_id=rig.target.id, user_modified_at=_now())
    user, _ = await _admin(db_session)
    for old, new in zip(steps, [*steps[1:], "available"], strict=True):
        db_session.add(
            AuditLog(
                user_id=user.id,
                user_display_name="Op",
                auth_source="local",
                action="update",
                resource_type="ip_address",
                resource_id=str(row_id),
                resource_display=ADDRESS,
                old_value={"status": old},
                new_value={"status": new},
            )
        )
        await db_session.commit()

    await rig.sync()
    row = await rig.read()
    assert row is not None
    if stays:
        assert row.status == "available"
    else:
        assert (row.status, row.hostname) == ("docker-container", "web1")


@pytest.mark.asyncio
async def test_a_lock_on_an_empty_free_row_does_not_outlive_its_host(
    db_session: AsyncSession,
) -> None:
    """An earlier build's lock stays on the row when its host goes; the next
    host there must still get its name."""
    rig = await _rig(db_session, "docker")
    await rig.row(user_modified_at=_now())

    await rig.sync()
    row = await rig.read()
    assert row is not None and (row.status, row.hostname) == ("docker-container", "web1")
    assert row.user_modified_at is None


@pytest.mark.parametrize("name", ["tailscale", "netbird"])
@pytest.mark.asyncio
async def test_a_refresh_keeps_a_persons_custom_field(db_session: AsyncSession, name: str) -> None:
    rig = await _rig(db_session, name)
    await rig.sync()
    row = await rig.read()
    assert row is not None
    row.custom_fields = {**row.custom_fields, "ticket": "OPS-1"}
    await db_session.commit()

    await rig.sync()
    row = await rig.read()
    assert row is not None
    assert row.custom_fields["ticket"] == "OPS-1"
    assert row.custom_fields["os"] == "linux"


@pytest.mark.asyncio
async def test_an_e911_binding_is_kept_and_switched_off(db_session: AsyncSession) -> None:
    rig = await _rig(db_session, "docker")
    row_id = await rig.row()
    erl = EmergencyResponseLocation(name=f"erl-{uuid.uuid4().hex[:6]}")
    db_session.add(erl)
    await db_session.flush()
    binding = ERLBinding(erl_id=erl.id, rule_kind="ip", ip_address_id=row_id)
    db_session.add(binding)
    await db_session.commit()

    await rig.sync()
    await rig.sync(up=False)

    row = await rig.read()
    assert row is not None and row.status == "available"
    await db_session.refresh(binding)
    assert binding.ip_address_id == row_id
    assert binding.is_active is False


@pytest.mark.asyncio
async def test_deleting_the_integration_keeps_a_tagged_row(db_session: AsyncSession) -> None:
    rig = await _rig(db_session, "docker")
    await rig.row(tags={"rack": "b4"})
    await rig.sync()

    summary = await release_integration_rows(
        db_session, own_fk="docker_host_id", target_id=rig.target.id
    )
    await db_session.delete(rig.target)
    await db_session.commit()

    assert summary.addresses_released == 1
    row = await rig.read()
    assert row is not None and row.tags == {"rack": "b4"}


@pytest.mark.asyncio
async def test_a_tag_put_on_a_mirrored_row_keeps_nothing(db_session: AsyncSession) -> None:
    """Only a row claimed with content outlives its host; a row the mirror made
    goes with it, tagged or not, as before."""
    rig = await _rig(db_session, "docker")
    await rig.sync()
    row = await rig.read()
    assert row is not None
    row.tags = {"team": "billing"}
    # As every route that writes a tag does.
    db_session.add(
        AuditLog(
            user_display_name="admin",
            auth_source="local",
            action="update",
            resource_type="ip_address",
            resource_id=str(row.id),
            resource_display=str(row.address),
            new_value={"tags": {"team": "billing"}},
            result="success",
        )
    )
    await db_session.commit()

    await rig.sync(up=False)
    assert await rig.read() is None


@pytest.mark.asyncio
async def test_a_tagged_row_whose_audit_log_is_lost_is_kept(db_session: AsyncSession) -> None:
    """After a restore without the audit log nothing says whose row it was."""
    rig = await _rig(db_session, "docker")
    await rig.row(tags={"rack": "b4"})
    await rig.sync()
    await db_session.execute(text("TRUNCATE audit_log CASCADE"))
    await db_session.commit()

    await rig.sync(up=False)
    row = await rig.read()
    assert row is not None and row.tags == {"rack": "b4"}
    assert row.status == "available"


@pytest.mark.asyncio
async def test_moving_the_integration_to_another_space_keeps_a_tagged_row(
    db_session: AsyncSession,
) -> None:
    rig = await _rig(db_session, "docker")
    await rig.row(tags={"rack": "b4"})
    await rig.sync()
    other = IPSpace(name=f"other-{uuid.uuid4().hex[:6]}", description="")
    db_session.add(other)
    await db_session.commit()

    released = await release_outside_space(db_session, "docker_host_id", rig.target.id, other.id)
    await db_session.commit()

    assert (released.addresses_deleted, released.addresses_unclaimed) == (0, 1)
    row = await rig.read()
    assert row is not None and row.tags == {"rack": "b4"}


@pytest.mark.asyncio
async def test_a_name_left_by_a_deleted_duid_reservation_makes_way(
    db_session: AsyncSession,
) -> None:
    """An earlier build's audit entry of the release names no DUID."""
    rig = await _rig(db_session, "docker")
    row_id = await rig.row(hostname="res-ten", duid="00:01:00:01:aa:bb")
    user, _ = await _admin(db_session)
    db_session.add(
        AuditLog(
            user_id=user.id,
            user_display_name="Op",
            auth_source="local",
            action="update",
            resource_type="ip_address",
            resource_id=str(row_id),
            resource_display=ADDRESS,
            old_value={"status": "static_dhcp", "hostname": "res-ten", "mac_address": None},
            new_value={"status": "available", "hostname": "res-ten", "mac_address": None},
        )
    )
    await db_session.commit()
    await rig.sync()
    row = await rig.read()
    assert row is not None
    assert (row.status, row.hostname, row.duid) == ("docker-container", "web1", None)
