"""What the filters of a NetBox import hold for (#7159).

Within (CIDR) held back prefixes and nothing else: every address of the NetBox
came along and counted for the limit, and so did every aggregate. A status that
only prefixes have, or only addresses, ended the preview with an error. With the
tenant filter, addresses without a tenant of their own were left out without a
word.

Runs against ``_netbox_server`` through the importer's own client.
"""

from __future__ import annotations

import ipaddress
import uuid
from typing import Any

import httpx
import pytest
from httpx import AsyncClient, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

from app.models.auth import User
from app.models.ipam import IPAddress, IPSpace
from app.services.ai.operations import get_operation
from app.services.netbox_import import preview as nb_preview
from app.services.netbox_import.canonical import ImportPreview
from app.services.netbox_import.client import NetBoxClientError
from app.services.netbox_import.commit import commit_import
from app.services.netbox_import.preview import preview_netbox_import
from tests._netbox_server import TOKEN, URL, NetBoxServer
from tests._tenancy_helpers import bearer

NO_POOL = "is not imported (DHCP pool creation is out of scope); record it manually if needed."


@pytest.fixture
def nb(monkeypatch: pytest.MonkeyPatch) -> NetBoxServer:
    return NetBoxServer().install(monkeypatch)


@pytest.fixture
async def admin(db_session: AsyncSession) -> User:
    user = User(
        username="import-admin",
        email="import-admin@example.com",
        display_name="import-admin",
        hashed_password="x",
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.commit()
    return user


@pytest.fixture
async def target(db_session: AsyncSession) -> uuid.UUID:
    space = IPSpace(name="target")
    db_session.add(space)
    await db_session.commit()
    return space.id


async def _preview(
    db: AsyncSession, target: uuid.UUID | None = None, **filters: Any
) -> ImportPreview:
    how = {"space_strategy": "single", "target_space_id": target} if target else {}
    return await preview_netbox_import(db, base_url=URL, token=TOKEN, filters=filters, **how)


async def _import(
    db: AsyncSession, admin: User, target: uuid.UUID | None = None, **filters: Any
) -> ImportPreview:
    """Preview and commit, where every row of the plan has to go through."""
    plan = await _preview(db, target, **filters)
    how: dict[str, Any] = {"space_strategy": "single", "target_space_id": target} if target else {}
    done = await commit_import(db, preview=plan, conflict_actions={}, actor=admin, **how)
    assert done.total_failed == 0, [(e.key, e.error) for e in done.entities if e.error]
    return plan


async def _asked_over_the_api(client: AsyncClient, admin: User, **filters: Any) -> Response:
    return await client.post(
        "/api/v1/ipam/import/netbox/preview",
        json={"base_url": URL, "token": TOKEN, "filters": filters},
        headers=bearer(admin),
    )


async def _stored(db: AsyncSession) -> list[str]:
    return sorted(str(a) for a in (await db.execute(select(IPAddress.address))).scalars())


def _networks(plan: ImportPreview) -> tuple[list[str], list[str], list[str]]:
    """The plan's blocks, subnets and addresses."""
    return (
        [b.network for b in plan.blocks],
        [s.network for s in plan.subnets],
        [a.address for a in plan.addresses],
    )


def _estate(nb: NetBoxServer) -> None:
    """Two LANs in two sites' networks, and an IPv6 one."""
    for aggregate in ("10.0.0.0/8", "172.16.0.0/12", "2001:db8::/32"):
        nb.aggregate(aggregate)
    for cidr, host in (
        ("10.200.1.0/24", "10.200.1.{}/24"),
        ("10.77.1.0/24", "10.77.1.{}/24"),
        ("2001:db8:0:1::/64", "2001:db8:0:1::{}/64"),
    ):
        nb.prefix(cidr)
        for last in (1, 2):
            nb.address(host.format(last))
        nb.ip_range(host.format(50), host.format(60))


# ── Within (CIDR) ──────────────────────────────────────────────────────── #


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("within", "blocks", "lans"),
    [
        ("10.200.0.0/16", ["10.0.0.0/8"], ["10.200.1.0/24"]),
        ("10.200.1.0/24", ["10.0.0.0/8"], ["10.200.1.0/24"]),
        # As NetBox reads them: a network by one of its addresses, blanks around it.
        (" 10.200.1.7/16 ", ["10.0.0.0/8"], ["10.200.1.0/24"]),
        ("0.0.0.0/0", ["10.0.0.0/8", "172.16.0.0/12"], ["10.200.1.0/24", "10.77.1.0/24"]),
        ("2001:db8::/48", ["2001:db8::/32"], ["2001:db8:0:1::/64"]),
        ("172.16.5.0/24", ["172.16.0.0/12"], []),
    ],
)
async def test_within_holds_for_addresses_aggregates_and_ranges(
    db_session: AsyncSession,
    admin: User,
    nb: NetBoxServer,
    within: str,
    blocks: list[str],
    lans: list[str],
) -> None:
    _estate(nb)

    plan = await _import(db_session, admin, within_include=within)

    # An aggregate around the slice comes along: it is the block over its subnets.
    hosts = [str(ipaddress.ip_network(lan)[n]) for lan in lans for n in (1, 2)]
    assert _networks(plan) == (blocks, lans, hosts)
    assert len(plan.warnings) == len(lans)
    assert all(w.endswith(NO_POOL) for w in plan.warnings)
    assert await _stored(db_session) == sorted(hosts)


@pytest.mark.asyncio
async def test_an_address_outside_is_not_stored_where_a_subnet_would_hold_it(
    db_session: AsyncSession, admin: User, nb: NetBoxServer, target: uuid.UUID
) -> None:
    """In a single target space with the other LAN's subnet in it already."""
    nb.prefix("10.200.1.0/24")
    nb.prefix("10.77.1.0/24")
    await _import(db_session, admin, target)
    nb.address("10.200.1.1/24")
    nb.address("10.77.1.1/24")

    await _import(db_session, admin, target, within_include="10.200.0.0/16")

    assert await _stored(db_session) == ["10.200.1.1"]


@pytest.mark.asyncio
async def test_within_cuts_a_large_netbox_to_a_size_the_import_takes(
    db_session: AsyncSession, nb: NetBoxServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(nb_preview, "PULL_CEILING", 5)
    _estate(nb)
    with pytest.raises(NetBoxClientError, match="9 prefix.address rows, over the 5 ceiling"):
        await _preview(db_session)
    plan = await _preview(db_session, within_include="10.200.0.0/16")
    assert len(plan.addresses) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "within", ["10.200.0.0/33", "10.200.0.0/16, 10.77.0.0/16", "office", "10.200.*.*"]
)
async def test_a_within_that_is_no_network_is_refused(
    client: AsyncClient, admin: User, nb: NetBoxServer, within: str
) -> None:
    """NetBox answers it with an empty list, which reads as "there is nothing"."""
    answer = await _asked_over_the_api(client, admin, within_include=within)
    assert answer.status_code == 422, answer.text
    assert answer.json()["detail"] == (
        f"Within (CIDR) takes one network, such as 10.0.0.0/8. {within!r} is not one."
    )
    assert nb.asked == []


@pytest.mark.asyncio
async def test_an_empty_within_is_no_filter(db_session: AsyncSession, nb: NetBoxServer) -> None:
    _estate(nb)
    everything = _networks(await _preview(db_session))
    assert [len(kind) for kind in everything] == [3, 3, 6]
    for within in ("", " ", None):
        assert _networks(await _preview(db_session, within_include=within)) == everything


@pytest.mark.asyncio
async def test_the_address_family_holds_for_aggregates_and_ranges_too(
    db_session: AsyncSession, nb: NetBoxServer
) -> None:
    _estate(nb)
    plan = await _preview(db_session, family=6)
    assert _networks(plan) == (
        ["2001:db8::/32"],
        ["2001:db8:0:1::/64"],
        ["2001:db8:0:1::1", "2001:db8:0:1::2"],
    )
    assert plan.warnings == [f"NetBox ip-range 2001:db8:0:1::50/64–2001:db8:0:1::60/64 {NO_POOL}"]


# ── Status ─────────────────────────────────────────────────────────────── #


@pytest.mark.asyncio
async def test_a_status_that_only_prefixes_have(
    client: AsyncClient, admin: User, nb: NetBoxServer
) -> None:
    nb.prefix("10.200.0.0/16", status="container")
    nb.prefix("10.200.1.0/24")
    nb.address("10.200.1.1/24")

    answer = await _asked_over_the_api(client, admin, status="container")

    assert answer.status_code == 200, answer.text
    plan = answer.json()
    assert [b["network"] for b in plan["blocks"]] == ["10.200.0.0/16"]
    assert (plan["subnets"], plan["addresses"]) == ([], [])
    assert plan["warnings"] == [
        "NetBox's IP addresses have no status 'container', so this import has none."
    ]


@pytest.mark.asyncio
async def test_a_status_that_only_addresses_have(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    """Their subnets have to be here already, from an import without that filter."""
    nb.prefix("10.200.1.0/24")
    nb.address("10.200.1.1/24")
    nb.address("10.200.1.50/24", status="dhcp")
    nb.address("10.77.1.50/24", status="dhcp")
    assert (await _import(db_session, admin, status="active")).warnings == []

    plan = await _import(db_session, admin, status="dhcp")

    assert plan.warnings[0] == (
        "NetBox's prefixes have no status 'dhcp', so this import has none. "
        "It brings the addresses that have a subnet here already."
    )
    assert plan.warnings[2:] == [
        "1 address(es) for IP space 'Global' are in no imported prefix; "
        "they are not imported: 10.77.1.50."
    ]
    assert _networks(plan) == ([], [], ["10.200.1.50"])
    assert await _stored(db_session) == ["10.200.1.1", "10.200.1.50"]


@pytest.mark.asyncio
async def test_a_status_that_an_administrator_gave_to_prefixes(
    db_session: AsyncSession, nb: NetBoxServer
) -> None:
    """With the tenant filter, which would ask the addresses for it once more."""
    nb.statuses["ipam/prefixes"] += ("planned",)
    acme = nb.tenant("ACME")
    nb.prefix("10.200.1.0/24", tenant=acme, status="planned")
    nb.address("10.200.1.1/24")

    plan = await _preview(db_session, tenant_id=acme["id"], status="planned")

    assert _networks(plan) == ([], ["10.200.1.0/24"], [])
    assert plan.warnings == [
        "NetBox's IP addresses have no status 'planned', so this import has none."
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["online", "Active", "active,reserved"])
async def test_a_status_that_neither_has_is_refused(
    client: AsyncClient, admin: User, nb: NetBoxServer, status: str
) -> None:
    _estate(nb)
    answer = await _asked_over_the_api(client, admin, status=status)
    assert answer.status_code == 422, answer.text
    assert answer.json()["detail"] == (
        f"NetBox has no status {status!r}, neither for prefixes nor for IP addresses. A standard "
        "NetBox has container, active, reserved and deprecated for prefixes, and active, "
        "reserved, deprecated, dhcp and slaac for IP addresses."
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [None, "active", "container", "dhcp", "online"])
async def test_another_filter_that_netbox_refuses_is_still_an_error(
    client: AsyncClient, admin: User, nb: NetBoxServer, status: str | None
) -> None:
    """The id of no VRF, alone and beside each kind of status."""
    _estate(nb)
    answer = await _asked_over_the_api(client, admin, vrf_id=9999, status=status)
    assert answer.status_code == 502, answer.text
    assert "HTTP 400" in answer.json()["detail"]
    assert '"vrf_id":' in answer.json()["detail"]


@pytest.mark.asyncio
async def test_an_answer_that_is_no_netboxs_is_not_put_on_the_filters(
    client: AsyncClient, admin: User, nb: NetBoxServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The sign-in page of a proxy, for one: it is no JSON, and no filter's fault."""
    page = httpx.Response(200, text="<html>Sign in</html>")
    monkeypatch.setattr(nb, "_answer", lambda _request: page)
    try:
        status = (await _asked_over_the_api(client, admin, status="active")).status_code
    except ValueError:  # the test client raises what the server answers with a 500
        status = 500
    assert status >= 500


# ── Tenant ─────────────────────────────────────────────────────────────── #


@pytest.mark.asyncio
async def test_the_tenant_filter_says_how_many_addresses_it_leaves_out(
    db_session: AsyncSession, admin: User, nb: NetBoxServer
) -> None:
    acme, umbrella = nb.tenant("ACME"), nb.tenant("Umbrella")
    vrf, other = nb.vrf("cust-a", "65010:1", tenant=acme), nb.vrf("other", "65010:2")
    nb.prefix("10.200.0.0/16", tenant=acme, status="container")
    for table in (None, vrf):
        nb.prefix("10.200.1.0/24", tenant=acme, vrf=table)
    nb.prefix("2001:db8::/64", tenant=acme)
    nb.prefix("10.200.9.0/24")
    nb.address("10.200.1.1/24", tenant=acme)
    counted = [
        nb.address("10.200.1.2/24"),
        nb.address("10.200.1.3/24", status="reserved"),
        nb.address("10.200.1.2/24", vrf=vrf),
        nb.address("2001:db8::2/64"),
    ]
    nb.address("10.200.1.5/24", tenant=umbrella)  # another tenant's
    nb.address("10.200.1.6/24", vrf=other)  # in a VRF where ACME has no such prefix
    nb.address("10.200.9.1/24")  # in the container, but in nobody's prefix
    by_acme = {"tenant_id": acme["id"]}

    def said(number: int) -> str:
        return (
            f"{number} address(es) in this tenant's prefixes have no tenant of their own in "
            "NetBox, so the tenant filter leaves them out. To import them too, import again "
            "with a prefix in Within (CIDR) and without the tenant."
        )

    plan = await _import(db_session, admin, **by_acme)
    assert plan.warnings == [said(4)]
    assert [a.address for a in plan.addresses] == ["10.200.1.1"]

    # The other filters hold for that number too.
    for filters, number in (
        ({"status": "active"}, 3),
        ({"family": 6}, 1),
        ({"vrf_id": vrf["id"]}, 1),
        ({"within_include": "10.200.0.0/16"}, 3),
    ):
        assert (await _preview(db_session, **by_acme, **filters)).warnings == [said(number)]
    kinds = [
        (await _preview(db_session, **by_acme, status=s)).warnings for s in ("container", "dhcp")
    ]
    assert not [w for warnings in kinds for w in warnings if "tenant" in w]

    # What it tells a person to do brings them.
    await _import(db_session, admin, within_include="10.200.1.0/24")
    assert await _stored(db_session) == sorted([f"10.200.1.{last}" for last in (1, 2, 2, 3, 5)])

    # And nothing is said when each has its tenant.
    for row in counted:
        row["tenant"] = {"id": acme["id"], "name": "ACME"}
    assert (await _preview(db_session, **by_acme)).warnings == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("version", "networks_a_request", "number"),
    [
        ("4.7.8", [50, 50, 20], "120"),
        ("3.3.0", [50, 50, 20], "120"),
        ("3.2.9", [1] * 50, "At least 50"),
    ],
)
async def test_a_tenant_with_many_prefixes_is_counted_in_requests_of_a_bearable_length(
    db_session: AsyncSession,
    nb: NetBoxServer,
    version: str,
    networks_a_request: list[int],
    number: str,
) -> None:
    """Before 3.3 NetBox looks at the last network of a request only."""
    nb.version = version
    acme = nb.tenant("ACME")
    for n in range(120):
        nb.prefix(f"2001:db8:aaaa:{2 * n:x}00::/64", tenant=acme)
        nb.prefix(f"2001:db8:aaaa:{2 * n:x}00::/72", tenant=acme)
        nb.address(f"2001:db8:aaaa:{2 * n:x}00::1/64")

    plan = await _preview(db_session, tenant_id=acme["id"])

    assert plan.warnings[0].startswith(
        f"{number} address(es) in this tenant's prefixes have no tenant"
    )
    counts = [asked["parent"] for kind, asked in nb.asked if "parent" in asked]
    assert [len(parents) for parents in counts] == networks_a_request


@pytest.mark.asyncio
@pytest.mark.parametrize(("vrfs", "number"), [(50, "50"), (51, "At least 50")])
async def test_a_tenant_with_many_vrfs_is_not_counted_to_the_end(
    db_session: AsyncSession, nb: NetBoxServer, vrfs: int, number: str
) -> None:
    """Each VRF is a request of its own, and a person waits for the preview."""
    acme, hosts = nb.tenant("ACME"), []
    for n in range(vrfs):
        vrf = nb.vrf(f"site-{n}", f"65010:{n}", tenant=acme)
        nb.prefix("10.200.1.0/24", vrf=vrf, tenant=acme)
        hosts.append(nb.address("10.200.1.2/24", vrf=vrf))

    async def said() -> list[str]:
        nb.asked.clear()
        plan = await _preview(db_session, tenant_id=acme["id"])
        assert len([asked for kind, asked in nb.asked if "parent" in asked]) == 50
        return [w.split(" in this tenant's prefixes ")[0] for w in plan.warnings]

    assert await said() == [f"{number} address(es)"]

    # Where none was found in those 50, there is nothing to say.
    for host in hosts[:50]:
        host["tenant"] = {"id": acme["id"], "name": "ACME"}
    assert await said() == []


@pytest.mark.asyncio
async def test_a_count_that_fails_does_not_end_the_preview(
    db_session: AsyncSession, nb: NetBoxServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """All rows are here by then, and the number is only a help."""
    acme, answer = nb.tenant("ACME"), nb._answer
    nb.prefix("10.200.1.0/24", tenant=acme)
    nb.address("10.200.1.1/24", tenant=acme)
    nb.address("10.200.1.2/24")

    def too_slow(request: httpx.Request) -> httpx.Response:
        if "parent" in request.url.params:
            raise httpx.ReadTimeout("", request=request)
        return answer(request)

    monkeypatch.setattr(nb, "_answer", too_slow)
    with capture_logs() as logs:
        plan = await _preview(db_session, tenant_id=acme["id"])

    assert _networks(plan) == ([], ["10.200.1.0/24"], ["10.200.1.1"])
    assert plan.warnings == []
    (line,) = [entry for entry in logs if entry["log_level"] == "warning"]
    assert line["event"] == "netbox_import.tenant_count_failed"
    assert "ip-addresses" in line["error"]


# ── The Copilot's import ───────────────────────────────────────────────── #


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("filters", "answer"),
    [
        ({"within_include": "10.200.0.0/16"}, "Import 1 subnet(s) / 2 address(es) / 1 block(s)"),
        ({"within_include": "office"}, "Within (CIDR) takes one network"),
        ({"status": "online"}, "NetBox has no status 'online'"),
    ],
)
async def test_the_copilot_is_told_the_same(
    db_session: AsyncSession, admin: User, nb: NetBoxServer, filters: dict[str, Any], answer: str
) -> None:
    _estate(nb)
    op = get_operation("commit_netbox_import")
    assert op is not None
    card = await op.preview(db_session, admin, op.args_model(base_url=URL, token=TOKEN, **filters))
    assert (card.preview_text if card.ok else card.detail).startswith(answer)
