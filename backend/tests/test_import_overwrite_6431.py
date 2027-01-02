"""Overwrite on a block or subnet takes over what the source says (#6431)."""

from __future__ import annotations

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.auth import User
from app.models.docker import DockerHost
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.ownership import Customer, Site
from app.models.vlans import VLAN, Router
from app.services.netbox_import.canonical import (
    ImportedAddress,
    ImportedBlock,
    ImportedCustomer,
    ImportedSite,
    ImportedSubnet,
    ImportedVLAN,
    ImportPreview,
)
from app.services.netbox_import.commit import commit_import

_BLOCK = "10.40.0.0/16"
_SUBNET = "10.40.1.0/24"
_ACTIONS = {f"ip_block:S:{_BLOCK}": "overwrite", f"subnet:S:{_SUBNET}": "overwrite"}


async def _seed(db: AsyncSession) -> tuple[User, IPSpace, IPBlock, Subnet, VLAN]:
    actor = User(
        username="over-6431",
        email="over-6431@example.com",
        display_name="over-6431",
        hashed_password="x",
        is_superadmin=True,
    )
    space = IPSpace(name="S")
    router = Router(name="mine")
    db.add_all([actor, space, router])
    await db.flush()
    vlan = VLAN(router_id=router.id, vlan_id=7, name="mine")
    block = IPBlock(
        space_id=space.id,
        network=_BLOCK,
        name="my block",
        description="my block notes",
        custom_fields={"mine": "kept"},
        tags={"env": "prod"},
    )
    db.add_all([vlan, block])
    await db.flush()
    subnet = Subnet(
        space_id=space.id,
        block_id=block.id,
        vlan_ref_id=vlan.id,
        network=_SUBNET,
        name="my subnet",
        description="my subnet notes",
        status="deprecated",
        subnet_role="voice",
        gateway="10.40.1.1",
        total_ips=254,
        custom_fields={"mine": "kept"},
        tags={"env": "prod"},
    )
    db.add(subnet)
    await db.commit()
    return actor, space, block, subnet, vlan


async def _commit(
    db: AsyncSession, actor: User, space: IPSpace, preview: ImportPreview, actions: dict
) -> None:
    result = await commit_import(
        db,
        preview=preview,
        conflict_actions=actions,
        space_strategy="single",
        target_space_id=space.id,
        actor=actor,
    )
    assert result.total_failed == 0, [e.error for e in result.entities if e.error]


def _plan(source: str) -> ImportPreview:
    return ImportPreview(
        source=source,  # type: ignore[arg-type]
        customers=[ImportedCustomer(name="Acme")],
        sites=[ImportedSite(name="HQ", code="hq")],
        vlans=[ImportedVLAN(vid=20, name="theirs")],
        blocks=[
            ImportedBlock(
                network=_BLOCK,
                name="new block",
                description="new block",
                space_name="S",
                customer_name="Acme",
                site_code="hq",
                custom_fields={"netbox_id": 1},
            )
        ],
        subnets=[
            ImportedSubnet(
                network=_SUBNET,
                name="new subnet",
                description="new subnet",
                space_name="S",
                status="reserved",
                vlan_vid=20,
                customer_name="Acme",
                site_code="hq",
                subnet_role="data",
                custom_fields={"netbox_id": 2},
            )
        ],
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("source", ["netbox", "phpipam"])
async def test_overwrite_takes_over_what_the_source_carries(
    db_session: AsyncSession, source: str
) -> None:
    actor, space, block, subnet, vlan = await _seed(db_session)

    await _commit(db_session, actor, space, _plan(source), _ACTIONS)
    await db_session.refresh(block)
    await db_session.refresh(subnet)
    customer = (await db_session.execute(select(Customer))).scalar_one()
    site = (await db_session.execute(select(Site))).scalar_one()

    assert (block.name, block.description) == ("new block", "new block")
    assert (subnet.name, subnet.description) == ("new subnet", "new subnet")
    for row in (block, subnet):
        assert (row.customer_id, row.site_id) == (customer.id, site.id)
        assert row.custom_fields["mine"] == "kept" and "netbox_id" in row.custom_fields
        assert row.tags == {"env": "prod"}
    assert subnet.subnet_role == "data"
    # phpIPAM has no subnet status, so the one set here stays.
    assert subnet.status == ("reserved" if source == "netbox" else "deprecated")
    # Neither carried by the source (gateway) nor taken over a set one (VLAN).
    assert str(subnet.gateway) == "10.40.1.1"
    assert subnet.vlan_ref_id == vlan.id

    audit = (
        await db_session.execute(
            select(AuditLog).where(AuditLog.resource_type == "subnet", AuditLog.action == "update")
        )
    ).scalar_one()
    assert audit.old_value["description"] == "my subnet notes"
    assert audit.old_value["customer_id"] is None
    assert audit.new_value["description"] == "new subnet"
    assert audit.new_value["customer_id"] == str(customer.id)
    assert {"name", "description", "customer_id", "site_id"} <= set(audit.changed_fields)
    assert "gateway" not in audit.changed_fields and "vlan_ref_id" not in audit.changed_fields


@pytest.mark.asyncio
async def test_overwrite_keeps_what_the_source_leaves_empty(db_session: AsyncSession) -> None:
    actor, space, block, subnet, _vlan = await _seed(db_session)
    # What both mappers build from a row with no description.
    preview = ImportPreview(
        source="netbox",
        blocks=[ImportedBlock(network=_BLOCK, name=_BLOCK, space_name="S")],
        subnets=[ImportedSubnet(network=_SUBNET, space_name="S", status="deprecated")],
    )

    await _commit(db_session, actor, space, preview, _ACTIONS)
    await db_session.refresh(block)
    await db_session.refresh(subnet)

    assert (block.name, block.description) == ("my block", "my block notes")
    assert (subnet.name, subnet.description) == ("my subnet", "my subnet notes")
    assert subnet.subnet_role == "voice"
    assert subnet.custom_fields == {"mine": "kept"}
    assert subnet.import_source == "netbox"


@pytest.mark.asyncio
async def test_skip_still_changes_nothing(db_session: AsyncSession) -> None:
    actor, space, block, subnet, _vlan = await _seed(db_session)

    await _commit(db_session, actor, space, _plan("netbox"), {})
    await db_session.refresh(block)
    await db_session.refresh(subnet)

    assert (block.name, subnet.name) == ("my block", "my subnet")
    assert subnet.status == "deprecated" and subnet.import_source is None


@pytest.mark.asyncio
@pytest.mark.parametrize("source", ["netbox", "phpipam"])
@pytest.mark.parametrize("existing", [False, True], ids=["create", "overwrite"])
async def test_a_description_longer_than_a_name_shortens_the_name(
    db_session: AsyncSession, source: str, existing: bool
) -> None:
    """The name column holds 255 characters; the row must not fail over it."""
    actor, space, block, subnet, _vlan = await _seed(db_session)
    text = "x" * 300
    block_cidr, subnet_cidr = (_BLOCK, _SUBNET) if existing else ("10.41.0.0/16", "10.41.1.0/24")
    preview = ImportPreview(
        source=source,  # type: ignore[arg-type]
        blocks=[ImportedBlock(network=block_cidr, name=text, description=text, space_name="S")],
        subnets=[ImportedSubnet(network=subnet_cidr, name=text, description=text, space_name="S")],
    )
    actions = {f"ip_block:S:{block_cidr}": "overwrite", f"subnet:S:{subnet_cidr}": "overwrite"}

    result = await commit_import(
        db_session,
        preview=preview,
        conflict_actions=actions if existing else {},
        space_strategy="single",
        target_space_id=space.id,
        actor=actor,
    )

    assert result.total_failed == 0, [e.error for e in result.entities if e.error]
    for model, cidr in ((IPBlock, block_cidr), (Subnet, subnet_cidr)):
        row = (await db_session.execute(select(model).where(model.network == cidr))).scalar_one()
        await db_session.refresh(row)
        assert (row.name, row.description) == ("x" * 255, text)
    assert [w.split(":")[0] for w in result.warnings] == [block_cidr, subnet_cidr]
    assert all("shortened" in w for w in result.warnings)


@pytest.mark.asyncio
async def test_overwrite_leaves_an_integration_owned_block_and_subnet_as_they_are(
    db_session: AsyncSession,
) -> None:
    actor, space, block, subnet, _vlan = await _seed(db_session)
    host = DockerHost(
        name="d",
        connection_type="tcp",
        endpoint="10.0.0.1:2376",
        ipam_space_id=space.id,
        client_key_encrypted=b"",
    )
    db_session.add(host)
    await db_session.flush()
    address = IPAddress(
        subnet_id=subnet.id, address="10.40.1.5", status="reserved", hostname="theirs"
    )
    db_session.add(address)
    for row in (block, subnet, address):
        row.docker_host_id = host.id
    await db_session.commit()
    preview = _plan("netbox")
    preview.addresses = [
        ImportedAddress(
            address="10.40.1.5",
            status="allocated",
            hostname="other",
            subnet_cidr=_SUBNET,
            space_name="S",
        )
    ]

    result = await commit_import(
        db_session,
        preview=preview,
        conflict_actions={**_ACTIONS, f"ip_address:{_SUBNET}:10.40.1.5": "overwrite"},
        space_strategy="single",
        target_space_id=space.id,
        actor=actor,
    )

    owned = [e for e in result.entities if e.kind in ("ip_block", "subnet")]
    assert [e.action_taken for e in owned] == ["skipped"] * 2
    assert all("docker integration manages it" in (e.error or "") for e in owned)
    for row in (block, subnet):
        await db_session.refresh(row)
        assert row.import_source is None
    assert (block.name, subnet.name, subnet.status) == ("my block", "my subnet", "deprecated")
    # An address is overwritten, and locked against the integration's sync (#6870).
    await db_session.refresh(address)
    assert (address.hostname, address.status) == ("other", "allocated")
    assert address.user_modified_at is not None
