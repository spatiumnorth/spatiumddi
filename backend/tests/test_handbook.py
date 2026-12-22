"""The network handbook (#6031): content, scope, permissions, Trash, the two
renderers and the routes."""

from __future__ import annotations

import base64
import io
import re
import time
import uuid
import zipfile
import zlib
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import event, select
from sqlalchemy.engine import Engine
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import generate_api_token
from app.models.audit import AuditLog
from app.models.auth import APIToken
from app.models.feature_module import FeatureModule
from app.models.ipam import IPSpace, Subnet
from app.models.ownership import Site
from app.models.settings import PlatformSettings
from app.models.tenant import Tenant
from app.services import feature_modules
from app.services.ai.tools import REGISTRY
from app.services.handbook.build import CHAPTER_KEYS, Options, build
from app.services.handbook.markdown import escape, render_markdown, render_zip
from app.services.handbook.pdf import render_pdf
from tests._handbook_seed import make_user, reads, seed

pytestmark = pytest.mark.asyncio

_WHEN = datetime(2026, 12, 21, 6, 0, tzinfo=UTC)
_BASE = "/api/v1/handbook"
_EVERY_READ = (
    "handbook",
    "site",
    "ip_space",
    "ip_block",
    "subnet",
    "vlan",
    "dns_group",
    "dns_zone",
    "dns_record",
    "manage_dns_pools",
    "dhcp_server",
    "dhcp_scope",
    "dhcp_pool",
    "dhcp_static",
    "dhcp_option_template",
    "manage_network_devices",
    "circuit",
    "customer",
    "provider",
    "e911_location",
    "network_service",
)


def _pdf_text(data: bytes) -> str:
    """The text-showing strings of a reportlab PDF (ASCII85 + Flate content
    streams), joined: pypdf is not a test dependency."""
    out: list[str] = []
    for m in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S):
        raw = m.group(1).strip()
        try:
            if raw.endswith(b"~>"):
                raw = base64.a85decode(raw[:-2])
            raw = zlib.decompress(raw)
        except (ValueError, zlib.error):
            continue
        for t in re.finditer(rb"\(((?:\\.|[^\\)])*)\)\s*Tj", raw, re.S):
            out.append(t.group(1).decode("latin-1").replace("\\(", "(").replace("\\)", ")"))
    return "\n".join(out)


async def _md(db: AsyncSession, user: Any, **options: Any) -> str:
    document, _ = await build(db, user, Options(**options), generated=_WHEN)
    return render_markdown(document)


async def _module_off(db: AsyncSession, module_id: str) -> None:
    db.add(FeatureModule(id=module_id, enabled=False))
    await db.commit()
    feature_modules.invalidate_cache()


# ── Content ─────────────────────────────────────────────────────────────


async def test_whole_install_says_what_is_there(db_session: AsyncSession) -> None:
    await seed(db_session)
    admin, _ = await make_user(db_session, superadmin=True)
    text = await _md(db_session, admin)

    assert text.startswith("# Network handbook\n")
    assert "Generated Monday 21 December 2026, 06:00 UTC, by Handbook Reader." in text
    for heading in (
        "## 1. Overview",
        "## 2. Sites",
        "## 3. Customers and contacts",
        "## 4. DNS service",
        "## 5. DHCP service",
        "## 6. Services",
        "### HQ-01: Headquarters",
        "### WH-N: Warehouse North",
        "### Not assigned to a site",
    ):
        assert heading in text, heading
    # Parents print before their children.
    assert text.index("### HQ-01") < text.index("### WH-N")
    assert "| `10.20.1.0/24` | Staff | 20 |  | .50 to .240 | 187 of 254 |" in text
    assert "231 of 254 (91%)" in text
    assert "`2001:db8:20:10::/64`" in text and "| 58 |" in text
    assert "Emergency location: 100 Example Street, Sampletown, US." in text
    assert "**Devices:** core-sw1" in text
    assert "**Zones:** corp.example.com" in text
    assert "CKT-1001 to HQ-01, 200 Mb/s, Example Carrier" in text
    assert "Internal IT, 555-0100, it-ops@example.com" in text
    assert "| corp.example.com | internal | 3 | No |" in text
    # The site of a server is the site of the subnet that holds it.
    assert "| ns1.corp.example.com | `10.20.0.53` | HQ-01 | DNS primary, internal |" in text
    assert "takes over by itself" in text
    assert "| HQ-01 | Staff | 1 |" in text
    assert "Warehouse WAN" in text and "1 subnet" in text
    assert "CC-42" in text and "Telematics" in text
    # A custom field named like a secret keeps its value out.
    assert "wifi\\_password" in text or "wifi_password" in text
    assert "hunter2-field" not in text
    # Records, leases and MAC addresses are not part of it.
    assert "host0" not in text and "02:00:00:00:00:01" not in text
    assert "CUSTOMERNOTE" not in text


async def test_customer_notes_and_costs_only_when_asked(db_session: AsyncSession) -> None:
    install = await seed(db_session)
    install.service.monthly_cost_usd = 1234
    await db_session.commit()
    admin, _ = await make_user(db_session, superadmin=True)
    assert "1,234" not in await _md(db_session, admin)
    text = await _md(db_session, admin, include_customer_notes=True, include_costs=True)
    assert "CUSTOMERNOTE" in text
    assert "1,234.00 USD" in text


async def test_app_title_heads_the_document(db_session: AsyncSession) -> None:
    db_session.add(PlatformSettings(id=1, app_title="Example Freight Co-op"))
    await db_session.commit()
    admin, _ = await make_user(db_session, superadmin=True)
    document, _ = await build(db_session, admin, Options())
    assert document.title == "Example Freight Co-op: network handbook"
    assert document.footer == "Example Freight Co-op: network handbook. Internal."


async def test_empty_install_every_chapter_says_where_to_enter_data(
    db_session: AsyncSession,
) -> None:
    admin, _ = await make_user(db_session, superadmin=True)
    document, _ = await build(db_session, admin, Options(), generated=_WHEN)
    assert [c.key for c in document.chapters] == list(CHAPTER_KEYS)
    assert {c.state for c in document.chapters} == {"empty"}
    text = render_markdown(document)
    for sentence in (
        "Nothing is recorded yet.",
        "No subnets recorded.",
        "No customers or providers recorded.",
        "No DNS servers.",
        "No DHCP servers.",
        "No services recorded.",
    ):
        assert sentence in text, sentence
    # No chapter prints a table with nothing in it: the only tables are the
    # cover's two.
    assert sum(line.startswith("| ---") for line in text.splitlines()) == 2
    assert render_pdf(document).startswith(b"%PDF-")


async def test_no_sites_groups_subnets_by_space(db_session: AsyncSession) -> None:
    install = await seed(db_session)
    for site in (install.wh, install.hq):
        await db_session.delete(site)
    await db_session.commit()
    admin, _ = await make_user(db_session, superadmin=True)
    text = await _md(db_session, admin)
    assert "No sites defined; subnets are grouped by IP space." in text
    assert "### IP space Corp" in text
    assert "10.20.99.0/24" in text


async def test_ipv6_only_install(db_session: AsyncSession) -> None:
    space = IPSpace(name="v6only", description="")
    db_session.add(space)
    await db_session.flush()
    from app.models.ipam import IPBlock

    block = IPBlock(space_id=space.id, network="2001:db8::/32", name="b")
    db_session.add(block)
    await db_session.flush()
    db_session.add(
        Subnet(
            space_id=space.id,
            block_id=block.id,
            network="2001:db8:1::/64",
            name="Only",
            total_ips=2**63 - 1,
            allocated_ips=7,
        )
    )
    await db_session.commit()
    admin, _ = await make_user(db_session, superadmin=True)
    text = await _md(db_session, admin)
    assert "`2001:db8:1::/64`" in text
    # The clamped IPv6 size is never printed as a count.
    assert "9,223,372" not in text


# ── Scope ───────────────────────────────────────────────────────────────


async def test_site_scope(db_session: AsyncSession) -> None:
    install = await seed(db_session)
    admin, _ = await make_user(db_session, superadmin=True)

    text = await _md(db_session, admin, scope="site", site_id=install.wh.id)
    assert "Site WH-N." in text
    assert "10.20.17.0/24" in text
    for absent in ("10.20.1.0/24", "10.20.99.0/24", "core-sw1", "Lab"):
        assert absent not in text, absent
    # The warehouse's zone comes from its space, and its contacts from owners.
    assert "corp.example.com" in text
    assert "Fleet Telematics" in text

    with_children = await _md(db_session, admin, scope="site", site_id=install.hq.id)
    assert "WH-N" in with_children and "10.20.17.0/24" in with_children
    alone = await _md(
        db_session, admin, scope="site", site_id=install.hq.id, include_child_sites=False
    )
    assert "10.20.17.0/24" not in alone and "10.20.1.0/24" in alone
    assert "10.20.99.0/24" not in alone


async def test_customer_scope(db_session: AsyncSession) -> None:
    install = await seed(db_session)
    admin, _ = await make_user(db_session, superadmin=True)
    text = await _md(db_session, admin, scope="customer", customer_id=install.other.id)
    assert "Customer Fleet Telematics." in text
    assert "10.20.17.0/24" in text
    for absent in ("10.20.1.0/24", "Internal IT", "CKT-1001", "Warehouse WAN", "core-sw1"):
        assert absent not in text, absent


async def test_unknown_site_is_404_and_scope_needs_its_id(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, h = await make_user(db_session, superadmin=True)
    await db_session.commit()
    r = await client.get(f"{_BASE}/outline?scope=site&site_id={uuid.uuid4()}", headers=h)
    assert r.status_code == 404
    for query in ("scope=site", "scope=customer", "chapters=nonsense", "detail=huge"):
        r = await client.get(f"{_BASE}/outline?{query}", headers=h)
        assert r.status_code == 422, query


# ── Permissions ─────────────────────────────────────────────────────────


async def test_without_the_handbook_grant_every_route_is_403(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, h = await make_user(db_session, perms=reads("subnet", "site", "dns_zone"))
    await db_session.commit()
    for path in ("outline", "export.pdf", "export.md", "export.zip"):
        r = await client.get(f"{_BASE}/{path}", headers=h)
        assert r.status_code == 403, path


async def test_handbook_grant_alone_names_nothing(db_session: AsyncSession) -> None:
    await seed(db_session)
    user, _ = await make_user(db_session, perms=reads("handbook"))
    document, _ = await build(db_session, user, Options(), generated=_WHEN)
    assert {c.state for c in document.chapters} == {"no_permission"}
    assert all(v is None for v in document.totals.values())
    for data in (render_markdown(document), _pdf_text(render_pdf(document))):
        for name in (
            "Headquarters",
            "10.20.",
            "corp.example.com",
            "ns1",
            "Internal IT",
            "Example Carrier",
            "core-sw1",
            "Warehouse",
        ):
            assert name not in data, name
    text = render_markdown(document)
    assert "Not included: you do not have permission (needs read on subnet)" in text


async def test_left_out_chapters_and_parts_are_named_on_the_cover(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await seed(db_session)
    _, h = await make_user(db_session, perms=reads("handbook", "site", "subnet"))
    await db_session.commit()
    r = await client.get(f"{_BASE}/outline", headers=h)
    assert r.status_code == 200, r.text
    states = {c["key"]: c for c in r.json()["chapters"]}
    assert states["sites"]["state"] == "included"
    assert states["dns"]["state"] == "no_permission"
    assert states["dhcp"]["state"] == "no_permission"
    assert states["customers"]["state"] == "no_permission"
    assert states["services"]["state"] == "no_permission"
    assert "DNS zones (needs read on dns_zone)" in states["sites"]["omitted"]
    assert r.json()["totals"]["zones"] is None
    assert r.json()["totals"]["servers"] is None

    text = (await client.get(f"{_BASE}/export.md", headers=h)).text
    assert "needs read on dns\\_group" in text or "needs read on dns_group" in text
    assert "Without:" in text
    for absent in ("corp.example.com", "ns1", "Internal IT", "core-sw1", "Example Carrier"):
        assert absent not in text, absent
    assert "DHCP range" not in text


async def test_grant_scoped_to_one_subnet_and_one_zone_reveals_no_others(
    db_session: AsyncSession,
) -> None:
    install = await seed(db_session)
    perms = reads("handbook") + [
        {"action": "read", "resource_type": "subnet", "resource_id": str(install.staff.id)},
        {"action": "read", "resource_type": "dns_zone", "resource_id": str(install.zone.id)},
        {"action": "read", "resource_type": "site", "resource_id": str(install.hq.id)},
        {"action": "read", "resource_type": "customer", "resource_id": str(install.cust.id)},
    ]
    user, _ = await make_user(db_session, perms=perms)
    document, _ = await build(db_session, user, Options(), generated=_WHEN)
    text = render_markdown(document)
    assert all(v is None for v in document.totals.values())
    for name in ("10.20.", "Scanners", "Fleet Telematics", "Warehouse", "corp.example.com"):
        assert name not in text, name
    with pytest.raises(Exception) as refused:
        await build(db_session, user, Options(scope="site", site_id=install.hq.id))
    assert getattr(refused.value, "status_code", None) == 403


async def test_type_wide_reads_give_the_whole_handbook(db_session: AsyncSession) -> None:
    await seed(db_session)
    user, _ = await make_user(db_session, perms=reads(*_EVERY_READ))
    document, _ = await build(db_session, user, Options())
    assert {c.state for c in document.chapters} == {"included"}
    assert [c.omitted for c in document.chapters if c.key != "overview"] == [[]] * 5


async def test_token_bound_to_a_subnet_is_refused(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    install = await seed(db_session)
    admin, _ = await make_user(db_session, superadmin=True)
    raw, _prefix, token_hash = generate_api_token()
    db_session.add(
        APIToken(
            name="bound",
            token_hash=token_hash,
            prefix=raw[:10],
            scope="user",
            scopes=[],
            resource_grants=[
                {
                    "action": "read",
                    "resource_type": "subnet",
                    "resource_id": str(install.staff.id),
                }
            ],
            user_id=admin.id,
            created_by_user_id=admin.id,
            is_active=True,
        )
    )
    await db_session.commit()
    for path in ("outline", "export.pdf", "export.md", "export.zip"):
        r = await client.get(f"{_BASE}/{path}", headers={"Authorization": f"Bearer {raw}"})
        assert r.status_code == 403, path
        assert "10.20." not in r.text

    admin._api_token_resource_grants = [
        {"action": "read", "resource_type": "subnet", "resource_id": str(install.staff.id)}
    ]
    for name in ("find_handbook_outline", "get_handbook_chapter"):
        tool = REGISTRY.get(name)
        assert tool is not None
        assert not REGISTRY.callable_by(admin, [tool])
    with pytest.raises(Exception) as refused:
        await build(db_session, admin, Options())
    assert getattr(refused.value, "status_code", None) == 403


async def test_tenant_user_is_refused(client: AsyncClient, db_session: AsyncSession) -> None:
    await seed(db_session)
    user, h = await make_user(db_session, perms=reads(*_EVERY_READ))
    tenant = Tenant(name="acme")
    db_session.add(tenant)
    await db_session.flush()
    user.groups[0].tenant_id = tenant.id
    await db_session.commit()
    for path in ("outline", "export.md"):
        r = await client.get(f"{_BASE}/{path}", headers=h)
        assert r.status_code == 403, path
    tool = REGISTRY.get("get_handbook_chapter")
    assert tool is not None and not REGISTRY.callable_by(user, [tool])


async def test_module_off(client: AsyncClient, db_session: AsyncSession) -> None:
    await seed(db_session)
    _, h = await make_user(db_session, superadmin=True)
    await db_session.commit()
    for module in ("network.customer", "network.provider", "network.service", "core.dns"):
        await _module_off(db_session, module)
    outline = (await client.get(f"{_BASE}/outline", headers=h)).json()
    states = {c["key"]: c["state"] for c in outline["chapters"]}
    assert states["customers"] == states["services"] == states["dns"] == "module_off"
    assert outline["totals"]["zones"] is None
    assert outline["totals"]["servers"] == 2
    text = (await client.get(f"{_BASE}/export.md", headers=h)).text
    assert "Not included: the feature is off" in text
    for absent in ("## 3. Customers", "Warehouse WAN", "Internal IT", "ns1", "**Zones:**"):
        assert absent not in text, absent

    await _module_off(db_session, "reports.handbook")
    assert (await client.get(f"{_BASE}/outline", headers=h)).status_code == 404


async def test_fleet_is_named_only_to_a_superadmin(db_session: AsyncSession) -> None:
    await seed(db_session)
    user, _ = await make_user(db_session, perms=reads(*_EVERY_READ))
    document, _ = await build(db_session, user, Options())
    overview = document.chapters[0]
    assert "appliances (superadmin only)" in overview.omitted


# ── Trash ───────────────────────────────────────────────────────────────


async def test_trashed_rows_are_neither_named_nor_counted(db_session: AsyncSession) -> None:
    install = await seed(db_session)
    admin, _ = await make_user(db_session, superadmin=True)
    before, _ = await build(db_session, admin, Options())

    now = datetime.now(UTC)
    for key in ("staff", "scope", "pool", "static", "zone", "other", "circuit", "service"):
        install.rows[key].deleted_at = now
    for n in range(3):
        install.rows[f"record{n}"].deleted_at = now
    await db_session.commit()

    document, _ = await build(db_session, admin, Options(), generated=_WHEN)
    text = render_markdown(document)
    for absent in (
        "10.20.1.0/24",
        ".50 to .240",
        "| corp.example.com |",
        "**Zones:**",
        "Fleet Telematics",
        "CKT-1001",
        "Warehouse WAN",
    ):
        assert absent not in text, absent
    assert document.totals["subnets"] == before.totals["subnets"] - 1  # type: ignore[operator]
    assert document.totals["addresses"] == before.totals["addresses"] - 187  # type: ignore[operator]
    assert document.totals["zones"] == 0
    assert document.totals["scopes"] == 0


# ── Text from users ─────────────────────────────────────────────────────


async def test_hostile_names_print_as_written(db_session: AsyncSession) -> None:
    install = await seed(db_session)
    install.hq.name = "<b>bold</b> & [link](http://x.test) | pipe"
    install.hq.notes = "# not a heading\n- not a list\n<script>alert(1)</script>"
    install.servers.name = "a|b\nsecond line"
    install.staff.name = "x" * 255
    install.scanners.name = "倉庫スキャナ Zürich é"
    install.orphan.name = "אבגדהו"
    await db_session.commit()
    admin, _ = await make_user(db_session, superadmin=True)
    document, _ = await build(db_session, admin, Options(), generated=_WHEN)
    text = render_markdown(document)

    assert "<b>bold</b>" not in text and "<script>" not in text
    assert "\\<b\\>bold\\</b\\>" in text
    assert "\\[link\\](http://x.test) \\| pipe" in text
    assert "\\# not a heading" in text and "\\- not a list" in text
    # A newline in a name does not break its table row.
    assert "| a\\|b second line |" in text
    assert "倉庫スキャナ Zürich é" in text and "אבגדהו" in text
    # A long name is cut, not left to push the page apart.
    assert "x" * 201 not in text

    pdf = render_pdf(document)
    drawn = _pdf_text(pdf)
    assert "<b>bold</b>" in drawn.replace("\n", "")
    assert b"HeiseiKakuGo-W5" in pdf
    # Hebrew needs right-to-left layout, which the renderer does not do:
    # counted and said, not dropped.
    assert "??????" in drawn
    assert "6 character(s) have no glyph" in drawn.replace("\n", " ")


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("web_server_01", "web_server_01"),
        ("_emphasis_", "\\_emphasis\\_"),
        ("a|b", "a\\|b"),
        ("`code`", "\\`code\\`"),
        ("AT&T", "AT&amp;T"),
    ],
)
async def test_markdown_escape(raw: str, shown: str) -> None:
    assert escape(raw) == shown


async def test_secret_typed_into_a_note_is_removed_and_counted(
    db_session: AsyncSession,
) -> None:
    install = await seed(db_session)
    install.hq.notes = "Rack key with Facilities.\nswitch password: Sup3rS3cret"
    install.wh.name = "Warehouse postgres://admin:hunter2@db.example.com/x"
    await db_session.commit()
    admin, _ = await make_user(db_session, superadmin=True)
    document, _ = await build(db_session, admin, Options(), generated=_WHEN)
    assert document.redacted >= 2
    for data in (render_markdown(document), _pdf_text(render_pdf(document))):
        assert "Sup3rS3cret" not in data and "hunter2@" not in data
    assert "Text that looked like a secret was removed" in render_markdown(document)


# ── Determinism, limits, cost ───────────────────────────────────────────


async def test_two_runs_differ_only_in_the_generated_time(db_session: AsyncSession) -> None:
    await seed(db_session)
    admin, _ = await make_user(db_session, superadmin=True)
    first, _ = await build(db_session, admin, Options(), generated=_WHEN)
    second, _ = await build(db_session, admin, Options(), generated=_WHEN)
    assert render_markdown(first) == render_markdown(second)
    assert render_pdf(first) == render_pdf(second)
    assert render_zip(first) == render_zip(second)
    later, _ = await build(db_session, admin, Options(), generated=_WHEN.replace(hour=7))
    diff = [
        (a, b)
        for a, b in zip(
            render_markdown(first).splitlines(), render_markdown(later).splitlines(), strict=True
        )
        if a != b
    ]
    assert len(diff) == 1 and "07:00 UTC" in diff[0][1]


async def _sites(db: AsyncSession, count: int, subnets_each: int) -> None:
    from app.models.ipam import IPBlock

    space = IPSpace(name=f"big-{uuid.uuid4().hex[:4]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="big")
    db.add(block)
    await db.flush()
    sites = [Site(name=f"Site {n:04d}", code=f"S{n:04d}") for n in range(count)]
    db.add_all(sites)
    await db.flush()
    for n, site in enumerate(sites):
        db.add_all(
            Subnet(
                space_id=space.id,
                block_id=block.id,
                network=f"10.{n}.{m // 64}.{(m % 64) * 4}/30",
                name=f"net-{n}-{m}",
                site_id=site.id,
                total_ips=2,
                allocated_ips=m % 3,
            )
            for m in range(subnets_each)
        )
    await db.commit()


async def test_large_install_is_summarised(db_session: AsyncSession) -> None:
    await _sites(db_session, 31, 12)
    admin, _ = await make_user(db_session, superadmin=True)
    auto = await _md(db_session, admin)
    assert "each site lists its 10 fullest subnets" in auto
    assert "and 2 more." in auto
    full = await _md(db_session, admin, detail="full")
    assert "and 2 more." not in full
    assert full.count("net-") > auto.count("net-")


async def test_very_many_sites_become_one_table(db_session: AsyncSession) -> None:
    await _sites(db_session, 101, 1)
    admin, _ = await make_user(db_session, superadmin=True)
    document, _ = await build(db_session, admin, Options(), generated=_WHEN)
    sites = document.chapters[1]
    assert sites.sections == []
    assert "they are listed in one table" in render_markdown(document)


async def test_many_zones_give_counts_per_group(db_session: AsyncSession) -> None:
    from app.models.dns import DNSServerGroup, DNSZone

    group = DNSServerGroup(name="many", description="")
    db_session.add(group)
    await db_session.flush()
    db_session.add_all(
        DNSZone(group_id=group.id, name=f"z{n}.example.com.", kind="forward") for n in range(501)
    )
    await db_session.commit()
    admin, _ = await make_user(db_session, superadmin=True)
    text = await _md(db_session, admin)
    assert "There are 501 zones, so only the count per group is given." in text
    assert "| many | 501 | 0 |" in text
    assert "z7.example.com" not in text


async def test_table_cap() -> None:
    from app.services.handbook.tables import capped

    blocks = capped(["a"], [["x"]] * 2001)
    assert len(blocks[0].rows) == 2000  # type: ignore[union-attr]
    assert "1 more" in blocks[1].text  # type: ignore[union-attr]


async def _count_queries(db: AsyncSession, user: Any) -> int:
    seen: list[str] = []

    def _on(conn: Any, cursor: Any, statement: str, *args: Any) -> None:
        seen.append(statement)

    event.listen(Engine, "before_cursor_execute", _on)
    try:
        await build(db, user, Options())
    finally:
        event.remove(Engine, "before_cursor_execute", _on)
    return len(seen)


async def test_query_count_does_not_grow_with_the_install(db_session: AsyncSession) -> None:
    await seed(db_session)
    admin, _ = await make_user(db_session, superadmin=True)
    await db_session.commit()
    feature_modules.invalidate_cache()
    await feature_modules.get_enabled_modules(db_session)
    small = await _count_queries(db_session, admin)
    await _sites(db_session, 20, 5)
    large = await _count_queries(db_session, admin)
    assert large == small
    assert small <= 35, small


# ── Routes and tools ────────────────────────────────────────────────────


async def test_exports_and_their_audit_rows(client: AsyncClient, db_session: AsyncSession) -> None:
    await seed(db_session)
    _, h = await make_user(db_session, superadmin=True)
    await db_session.commit()

    r = await client.get(f"{_BASE}/export.pdf?page_size=a4", headers=h)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF-") and b"%%EOF" in r.content[-1024:]
    assert "spatiumddi-handbook-install-" in r.headers["content-disposition"]
    assert "Headquarters" in _pdf_text(r.content)

    r = await client.get(f"{_BASE}/export.md?chapters=dns&chapters=dhcp", headers=h)
    assert r.headers["content-type"].startswith("text/markdown")
    assert "## 1. DNS service" in r.text and "## 2. DHCP service" in r.text
    assert "Not selected" in r.text and "### HQ-01" not in r.text

    r = await client.get(f"{_BASE}/export.zip", headers=h)
    names = zipfile.ZipFile(io.BytesIO(r.content)).namelist()
    assert names == [
        "README.md",
        "overview.md",
        "sites.md",
        "sites/HQ-01.md",
        "sites/WH-N.md",
        "sites/unassigned.md",
        "customers.md",
        "dns.md",
        "dhcp.md",
        "services.md",
    ]

    rows = (
        (
            await db_session.execute(
                select(AuditLog).where(AuditLog.resource_type == "handbook").order_by(AuditLog.seq)
            )
        )
        .scalars()
        .all()
    )
    assert [r.action for r in rows] == ["export"] * 3
    assert [r.new_value["format"] for r in rows if r.new_value] == ["pdf", "md", "zip"]
    assert rows[1].new_value and rows[1].new_value["chapters"] == ["dns", "dhcp"]


async def test_outline_writes_no_audit_row(client: AsyncClient, db_session: AsyncSession) -> None:
    await seed(db_session)
    _, h = await make_user(db_session, superadmin=True)
    await db_session.commit()
    r = await client.get(f"{_BASE}/outline", headers=h)
    body = r.json()
    assert body["totals"] == {
        "sites": 2,
        "subnets": 5,
        "addresses": 573,
        "zones": 1,
        "scopes": 1,
        "servers": 4,
        "devices": 1,
    }
    assert body["estimated_pages"] >= 7
    assert {c["key"]: c["count_label"] for c in body["chapters"]}["sites"] == "2 sites"
    count = (
        await db_session.execute(select(AuditLog).where(AuditLog.resource_type == "handbook"))
    ).all()
    assert count == []


async def test_copilot_tools(db_session: AsyncSession) -> None:
    await seed(db_session)
    user, _ = await make_user(db_session, perms=reads("handbook", "dns_group", "dns_zone"))
    outline = await REGISTRY.call("find_handbook_outline", {}, db=db_session, user=user)
    states = {c["key"]: c["state"] for c in outline["chapters"]}
    assert states["dns"] == "included" and states["sites"] == "no_permission"
    chapter = await REGISTRY.call(
        "get_handbook_chapter", {"chapter": "dns"}, db=db_session, user=user
    )
    assert "corp.example.com" in chapter["markdown"]
    assert "10.20.0.53" in chapter["markdown"]
    refused = await REGISTRY.call(
        "get_handbook_chapter", {"chapter": "sites"}, db=db_session, user=user
    )
    assert refused["state"] == "no_permission" and "markdown" not in refused

    nobody, _ = await make_user(db_session, perms=reads("subnet"))
    for name in ("find_handbook_outline", "get_handbook_chapter"):
        tool = REGISTRY.get(name)
        assert tool is not None and tool.default_enabled and not tool.writes
        assert not REGISTRY.callable_by(nobody, [tool])


async def test_trashed_children_of_live_rows_are_not_counted(db_session: AsyncSession) -> None:
    """A record, pool range or reservation deleted on its own, under a zone and
    scope that stay."""
    install = await seed(db_session)
    now = datetime.now(UTC)
    for key in ("record0", "pool", "static"):
        install.rows[key].deleted_at = now
    await db_session.commit()
    admin, _ = await make_user(db_session, superadmin=True)
    text = await _md(db_session, admin)
    assert "| corp.example.com | internal | 2 | No |" in text
    assert ".50 to .240" not in text and "Static only" in text
    assert "| HQ-01 | Staff | 0 |" in text


async def test_twenty_thousand_subnets_stay_quick_and_short(db_session: AsyncSession) -> None:
    """The size the design targets: under 60 pages in Auto detail. The time
    bound is loose (CI machines vary); the design's figure is 5 s."""
    await _sites(db_session, 100, 200)
    admin, _ = await make_user(db_session, superadmin=True)
    started = time.monotonic()
    document, _ = await build(db_session, admin, Options())
    pdf = render_pdf(document)
    render_markdown(document)
    seconds = time.monotonic() - started
    pages = len(re.findall(rb"/Type /Page\b(?!s)", pdf))
    print(f"20,000 subnets: {seconds:.2f} s, {pages} pages, {len(pdf):,} bytes")
    assert document.totals["subnets"] == 20_000
    assert pages < 60
    assert seconds < 30
