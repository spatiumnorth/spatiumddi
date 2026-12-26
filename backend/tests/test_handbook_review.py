"""Second-pass cases for the network handbook (#6031): secrets typed into
free text, what a narrowed handbook says about what it does not hold, and
figures that must match the rest of the console."""

from __future__ import annotations

import io
import zipfile
from datetime import UTC, datetime
from typing import Any

import pytest
import sqlalchemy as sa
from reportlab.pdfbase.pdfmetrics import stringWidth
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSZone
from app.models.feature_module import FeatureModule
from app.services.ai.tools import REGISTRY
from app.services.feature_modules import invalidate_cache
from app.services.handbook import chapters_sites, collect, pdf
from app.services.handbook.blocks import Table
from app.services.handbook.build import Options, build
from app.services.handbook.markdown import render_markdown, render_zip
from app.services.handbook.redact import scrub
from tests._handbook_seed import make_user, reads, seed
from tests.test_handbook import _pdf_text

pytestmark = pytest.mark.asyncio

_WHEN = datetime(2026, 12, 21, 6, 0, tzinfo=UTC)

#: What an operator might type into a note. ``{s}`` is the secret.
_TYPED = (
    "password: {s}",
    "**Password:** {s}",
    "password:\n{s}",
    "SNMP community: {s}",
    "snmp-server community {s} RO",
    "community string = {s}",
    "PSK: {s}",
    "pre-shared key: {s}",
    'key "xfer" {{ algorithm hmac-sha256; secret "{s}"; }};',
    "enable secret 5 {s}",
    "username admin password 7 {s}",
    "Token: {s}",
    "PIN: {s}",
    "git clone https://{s}@git.example.com/repo",
    "rsync rsync://backup:{s}@nas.example.com/x",
    "POST https://hooks.example.com/services/{s}",
    "POST https://chat.example.com/webhook/{s}",
    "curl 'https://api.example.com/v1?key={s}'",
    "Authorization: Bearer {s}",
    "gh auth with ghp_{s}",
)
_SECRET = "Zq9xCnry7Kd2Lm4Pw8Rt6Vb3Ns5Hj1Fg"


@pytest.mark.parametrize("template", range(len(_TYPED)))
async def test_typed_secret_is_scrubbed_once(template: int) -> None:
    cleaned = scrub(_TYPED[template].format(s=_SECRET))
    assert _SECRET not in cleaned, cleaned
    assert "[REDACTED" in cleaned
    assert scrub(cleaned) == cleaned


@pytest.mark.parametrize(
    "plain",
    [
        "The backup passphrase is in the sealed envelope in the HQ safe.",
        "Patching is done by the community college IT team.",
        "Rack B4, labelled ddi1 to ddi3. Ask Facilities for a badge.",
        "Docs: https://docs.example.com/guide and ssh admin@10.0.0.1",
        "2001:db8::1 and 02:00:00:00:00:01",
    ],
)
async def test_ordinary_text_is_left_alone(plain: str) -> None:
    assert scrub(plain) == plain


async def _all_outputs(db: AsyncSession, user: Any, **options: Any) -> str:
    """Every byte of text the exports, the outline and the Copilot tools give."""
    document, slug = await build(db, user, Options(**options), generated=_WHEN)
    data = pdf.render_pdf(document)
    archive = zipfile.ZipFile(io.BytesIO(render_zip(document)))
    parts = [
        slug,
        render_markdown(document),
        _pdf_text(data),
        data.decode("latin-1"),
        document.title,
        document.scope_label,
        *[c.count_label + " ".join(c.omitted) for c in document.chapters],
        *archive.namelist(),
        *[archive.read(n).decode() for n in archive.namelist()],
    ]
    outline = await REGISTRY.call("find_handbook_outline", {}, db=db, user=user)
    parts.append(str(outline))
    for key in ("overview", "sites", "customers", "dns", "dhcp", "services"):
        chapter = await REGISTRY.call("get_handbook_chapter", {"chapter": key}, db=db, user=user)
        parts.append(str(chapter))
    return "\n".join(parts)


async def test_secret_in_any_allow_listed_text_column_never_leaves(
    db_session: AsyncSession,
) -> None:
    """Every text column a collector may read gets a password typed into it, so
    a column added to the allow-list is covered the day it is added."""
    await seed(db_session)
    skip = {("dhcp_scope", "address_family"), ("dns_zone", "name"), ("platform_settings", "id")}
    planted = 0
    for model, names in collect.ALLOWED.items():
        table = model.__table__  # type: ignore[attr-defined]
        for name in names:
            column = table.columns[name]
            if (table.name, name) in skip or not isinstance(column.type, sa.String | sa.Text):
                continue
            if isinstance(column.type, sa.Enum):
                continue
            # Columns the builders select on keep their value.
            if name in (
                "driver",
                "kind",
                "mode",
                "pool_type",
                "zone_type",
                "state",
                "v6_address_mode",
                "forward_policy",
                "resource_kind",
                "status",
            ):
                continue
            text = f"password={_SECRET}"
            length = getattr(column.type, "length", None)
            if length is not None and length < len(text):
                continue
            unique = any(
                name in [c.name for c in constraint.columns]
                for constraint in table.constraints
                if isinstance(constraint, sa.UniqueConstraint | sa.PrimaryKeyConstraint)
            ) or any(i.unique and name in [c.name for c in i.columns] for i in table.indexes)
            if unique:
                first = sa.select(table.c.id).limit(1).scalar_subquery()
                await db_session.execute(
                    sa.update(table).where(table.c.id == first).values({name: text})
                )
            else:
                await db_session.execute(sa.update(table).values({name: text}))
            planted += 1
    assert planted > 25
    await db_session.execute(
        sa.text("UPDATE subnet SET custom_fields = CAST(:v AS jsonb)"),
        {
            "v": '{"snmp_community": "%s", "nested": {"password": "%s"},'
            ' "list": [{"psk": "%s"}], "note": "token: %s"}' % ((_SECRET,) * 4)
        },
    )
    await db_session.commit()
    admin, _ = await make_user(db_session, superadmin=True)
    text = await _all_outputs(
        db_session, admin, detail="full", include_customer_notes=True, include_costs=True
    )
    assert "[REDACTED" in text
    where = text.find(_SECRET)
    assert where < 0, text[max(where - 120, 0) : where + 40]


async def test_a_secret_is_removed_before_a_long_value_is_cut(db_session: AsyncSession) -> None:
    """Cut first, and a URL loses the ``@`` that marks its password."""
    install = await seed(db_session)
    install.hq.notes = "x " * 1985 + f"ftp://backup:{_SECRET}@nas.example.com/"
    await db_session.commit()
    admin, _ = await make_user(db_session, superadmin=True)
    document, _ = await build(db_session, admin, Options(), generated=_WHEN)
    assert _SECRET[:12] not in render_markdown(document)


async def test_redaction_count_covers_custom_fields(db_session: AsyncSession) -> None:
    await seed(db_session)
    admin, _ = await make_user(db_session, superadmin=True)
    document, _ = await build(db_session, admin, Options(), generated=_WHEN)
    # The seed's scanners subnet has a ``wifi_password`` field.
    assert document.redacted == 1


async def test_customer_handbook_keeps_subnets_without_a_site(db_session: AsyncSession) -> None:
    install = await seed(db_session)
    install.orphan.customer_id = install.cust.id
    await db_session.commit()
    admin, _ = await make_user(db_session, superadmin=True)
    document, _ = await build(
        db_session, admin, Options(scope="customer", customer_id=install.cust.id)
    )
    text = render_markdown(document)
    assert "10.20.99.0/24" in text
    assert document.totals["subnets"] == 3


async def test_narrowed_handbook_does_not_claim_the_install_is_empty(
    db_session: AsyncSession,
) -> None:
    install = await seed(db_session)
    install.scanners.customer_id = install.other.id
    await db_session.commit()
    admin, _ = await make_user(db_session, superadmin=True)
    # Fleet Telematics has one subnet, no zone, no scope and no service.
    document, _ = await build(
        db_session, admin, Options(scope="customer", customer_id=install.other.id)
    )
    text = render_markdown(document)
    assert "No DNS servers" not in text
    assert "No DHCP servers" not in text
    assert "No services recorded" not in text
    assert "Nothing of this kind in this scope" in text


async def test_sites_the_caller_may_not_read_are_not_called_undefined(
    db_session: AsyncSession,
) -> None:
    await seed(db_session)
    user, _ = await make_user(db_session, perms=reads("handbook", "subnet"))
    document, _ = await build(db_session, user, Options())
    text = render_markdown(document)
    assert "No sites defined" not in text
    assert "grouped by IP space" in text


async def test_scope_without_dhcp_scope_read_says_so(db_session: AsyncSession) -> None:
    install = await seed(db_session)
    user, _ = await make_user(db_session, perms=reads("handbook", "site", "subnet", "dhcp_server"))
    document, _ = await build(db_session, user, Options(scope="site", site_id=install.hq.id))
    chapter = next(c for c in document.chapters if c.key == "dhcp")
    assert chapter.state == "no_permission"
    assert "dhcp_scope" in chapter.reason


async def test_overlapping_networks_name_their_space(db_session: AsyncSession) -> None:
    from app.models.ipam import IPBlock, IPSpace, Subnet

    install = await seed(db_session)
    lab = IPSpace(name="Lab space", description="")
    db_session.add(lab)
    await db_session.flush()
    block = IPBlock(space_id=lab.id, network="10.20.0.0/16", name="Lab")
    db_session.add(block)
    await db_session.flush()
    db_session.add(
        Subnet(
            space_id=lab.id,
            block_id=block.id,
            network="10.20.1.0/24",
            name="Lab staff",
            site_id=install.hq.id,
            total_ips=254,
            allocated_ips=3,
        )
    )
    await db_session.commit()
    admin, _ = await make_user(db_session, superadmin=True)
    document, _ = await build(db_session, admin, Options())
    text = render_markdown(document)
    assert "10.20.1.0/24 (Corp)" in text and "10.20.1.0/24 (Lab space)" in text
    # Networks that do not collide stay bare.
    assert "`10.20.17.0/24`" in text

    blind, _ = await make_user(db_session, perms=reads("handbook", "site", "subnet"))
    document, _ = await build(db_session, blind, Options())
    text = render_markdown(document)
    assert "Lab space" not in text
    assert "10.20.1.0/24 (space A)" in text and "10.20.1.0/24 (space B)" in text


async def test_a_disabled_scope_is_marked_off_and_stateless_v6_reads_slaac(
    db_session: AsyncSession,
) -> None:
    from app.models.dhcp import DHCPScope

    install = await seed(db_session)
    install.scope.is_active = False
    db_session.add(
        DHCPScope(
            group_id=install.dhcp_group.id,
            subnet_id=install.v6.id,
            name="v6",
            is_active=True,
            address_family="ipv6",
            v6_address_mode="stateless",
        )
    )
    await db_session.commit()
    admin, _ = await make_user(db_session, superadmin=True)
    document, _ = await build(db_session, admin, Options())
    text = render_markdown(document)
    assert ".50 to .240 (off)" in text
    assert "Staff (off)" in text
    row = next(line for line in text.splitlines() if "2001:db8:20:10::/64" in line)
    assert "| SLAAC |" in row


async def test_a_long_list_in_a_cell_says_how_many_more(db_session: AsyncSession) -> None:
    from app.models.dhcp import DHCPScope
    from app.models.ipam import Subnet

    install = await seed(db_session)
    for n in range(25):
        subnet = Subnet(
            space_id=install.space.id,
            block_id=install.block.id,
            network=f"10.21.{n}.0/24",
            name=f"Department number {n:02d}",
            site_id=install.wh.id,
            total_ips=254,
        )
        db_session.add(subnet)
        await db_session.flush()
        db_session.add(
            DHCPScope(
                group_id=install.dhcp_group.id,
                subnet_id=subnet.id,
                name=f"Department number {n:02d}",
                is_active=True,
            )
        )
    await db_session.commit()
    admin, _ = await make_user(db_session, superadmin=True)
    document, _ = await build(db_session, admin, Options(chapters=("dhcp",)))
    row = next(
        line for line in render_markdown(document).splitlines() if line.startswith("| WH-N |")
    )
    shown = row.count("Department number")
    assert f"and {25 - shown} more." in row, row


async def test_greek_and_cyrillic_print_when_the_font_is_there(db_session: AsyncSession) -> None:
    if pdf.unicode_font() is None:
        pytest.skip("DejaVu is not installed on this machine")
    install = await seed(db_session)
    install.orphan.name = "Привет Ωμέγα"
    install.servers.name = "שלום"
    await db_session.commit()
    admin, _ = await make_user(db_session, superadmin=True)
    document, _ = await build(db_session, admin, Options(), generated=_WHEN)
    data = pdf.render_pdf(document)
    assert b"DejaVuSans" in data
    drawn = _pdf_text(data).replace("\n", " ")
    # Hebrew needs right-to-left layout, which reportlab does not do.
    assert "4 character(s) have no glyph" in drawn


async def test_self_registered_server_shows_its_last_seen_address(db_session: AsyncSession) -> None:
    """An agent registers with its name as the host, so the address and the site
    come from where it last connected from."""
    install = await seed(db_session)
    user, _ = await make_user(db_session, superadmin=True)
    for key, ip in (("ns1", "10.20.0.53"), ("dhcp1", "10.20.0.67"), ("dhcp2", "10.20.1.67")):
        server = install.rows[key]
        server.host = server.name
        server.last_seen_ip = ip
    await db_session.commit()

    document, _ = await build(db_session, user, Options(), generated=_WHEN)
    text = render_markdown(document)

    row = next(line for line in text.splitlines() if line.startswith("| ns1.corp.example.com"))
    assert "`10.20.0.53` | HQ-01 |" in row, row
    # The primary is the member with the lower id, so either order.
    one = "dhcp1.corp.example.com (10.20.0.67)"
    two = "dhcp2.corp.example.com (10.20.1.67)"
    assert any(
        f"{other} takes over by itself when {first} fails." in text
        for first, other in ((one, two), (two, one))
    ), text


async def test_server_known_only_by_name_is_not_repeated(db_session: AsyncSession) -> None:
    install = await seed(db_session)
    user, _ = await make_user(db_session, superadmin=True)
    for key in ("dhcp1", "dhcp2"):
        install.rows[key].host = install.rows[key].name
    await db_session.commit()

    document, _ = await build(db_session, user, Options(), generated=_WHEN)
    text = render_markdown(document)

    one, two = "dhcp1.corp.example.com", "dhcp2.corp.example.com"
    assert any(
        f"{other} takes over by itself when {first} fails." in text
        for first, other in ((one, two), (two, one))
    ), text


async def test_site_lists_its_reverse_zones(db_session: AsyncSession) -> None:
    install = await seed(db_session)
    user, _ = await make_user(db_session, superadmin=True)
    zones = [
        DNSZone(
            group_id=install.dns_group.id,
            name=f"{n}.20.10.in-addr.arpa.",
            kind="reverse",
            linked_subnet_id=install.rows[key].id,
        )
        for n, key in ((0, "servers"), (1, "staff"))
    ]
    db_session.add_all(zones)
    await db_session.commit()

    async def zones_line() -> str:
        document, _ = await build(db_session, user, Options(), generated=_WHEN)
        return (
            render_markdown(document).split("### HQ-01")[1].split("**Zones:** ")[1].split("\n")[0]
        )

    assert (await zones_line()).rstrip() == (
        "corp.example.com, 0.20.10.in-addr.arpa, 1.20.10.in-addr.arpa"
    )

    db_session.add(
        DNSZone(
            group_id=install.dns_group.id,
            name="99.20.10.in-addr.arpa.",
            kind="reverse",
            linked_subnet_id=install.rows["servers"].id,
        )
    )
    await db_session.commit()
    assert (await zones_line()).rstrip() == "corp.example.com and 3 reverse zones"


async def test_scope_sentence_keeps_the_name_and_a_module_off_is_said_once(
    db_session: AsyncSession,
) -> None:
    install = await seed(db_session)
    user, _ = await make_user(db_session, superadmin=True)
    customer = install.rows["other"]

    document, _ = await build(
        db_session, user, Options(scope="customer", customer_id=customer.id), generated=_WHEN
    )
    assert "(customer Fleet Telematics)." in render_markdown(document)

    db_session.add(FeatureModule(id="network.service", enabled=False))
    await db_session.commit()
    invalidate_cache()
    document, _ = await build(db_session, user, Options(), generated=_WHEN)
    row = next(
        line for line in render_markdown(document).splitlines() if line.startswith("| Services")
    )
    assert row == "| Services | Not included: the feature is off |"


async def test_a_short_ipv6_gateway_is_one_line_on_a4(db_session: AsyncSession) -> None:
    install = await seed(db_session)
    user, _ = await make_user(db_session, superadmin=True)
    install.rows["v6"].gateway = "2001:db8:20:10::1"
    await db_session.commit()

    document, _ = await build(db_session, user, Options(), generated=_WHEN)

    assert "2001:db8:20:10::1" in _pdf_text(pdf.render_pdf(document, "a4"))


async def test_empty_install_points_at_sites_only_when_the_page_exists(
    db_session: AsyncSession,
) -> None:
    user, _ = await make_user(db_session, superadmin=True)

    async def text() -> str:
        invalidate_cache()
        document, _ = await build(db_session, user, Options(), generated=_WHEN)
        return render_markdown(document)

    assert "Sites are added under Network, Sites." in await text()

    db_session.add(FeatureModule(id="network.site", enabled=False))
    await db_session.commit()
    off = await text()
    assert "No subnets recorded. Add them under IPAM." in off
    assert "Network, Sites" not in off


def test_a_table_header_is_never_cut_off() -> None:
    """A header is a plain string in the PDF, so its column must hold it."""
    weights = [2.5, 1.2, 1.3, 2.0, 0.9, 1.1]
    header = ["Site", "Code", "Region", "Part of", "Subnets", "Addresses in use"]
    table = Table(header=header, rows=[["a", "b", "c", "d", "1", "2"]], weights=weights)

    widths = pdf._data_table(pdf._Text(), table, 450.0)._colWidths

    for name, width in zip(header, widths, strict=True):
        assert stringWidth(name, "Helvetica-Bold", 8) + 12 <= width + 0.01, name
    assert sum(widths) == pytest.approx(450.0)


async def test_a_one_table_site_list_does_not_promise_subnets(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    await seed(db_session)
    user, _ = await make_user(db_session, superadmin=True)
    monkeypatch.setattr(chapters_sites, "AUTO_MAX_SUBNETS", 0)
    monkeypatch.setattr(chapters_sites, "SECTION_MAX_SITES", 0)

    document, _ = await build(db_session, user, Options(), generated=_WHEN)

    text = render_markdown(document)
    assert "listed in one table" in text
    assert "fullest subnets" not in text
