"""The decommission steps of a plan cover what it moved, and no more (#7393)."""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.cutover import checklist as checklist_mod
from app.services.cutover import runbook as runbook_mod
from tests.test_cutover import _plan_with_item, _user

_DNS_ONLY = ("Stop-Service -Name DNS ",)
_DHCP_ONLY = ("Stop-Service -Name DHCPServer ", "Remove-DhcpServerInDC")


@pytest.mark.parametrize(
    ("kind", "has", "has_not"),
    [("dns_zone", _DNS_ONLY, _DHCP_ONLY), ("dhcp_scope", _DHCP_ONLY, _DNS_ONLY)],
)
async def test_runbook_stops_only_the_service_the_plan_moved(
    db_session: AsyncSession, kind: str, has: tuple[str, ...], has_not: tuple[str, ...]
) -> None:
    user = await _user(db_session)
    plan, item = await _plan_with_item(db_session, kind=kind, source_ref="x", user=user)

    text = runbook_mod.render_runbook(plan, [item], source_dns_host="dc01")

    for command in has:
        assert command in text
    for command in has_not:
        assert command not in text
    # Before the command that acts on the whole server: what else is on it.
    chapter = text.split("## After the window")[1]
    assert chapter.index("in use is left on") < chapter.index(has[0])


@pytest.mark.parametrize(
    ("kind", "hidden"),
    [
        ("dns_zone", {"dhcp_ad_authorization", "windows_dhcp_service_stop"}),
        ("dhcp_scope", {"windows_dns_service_stop", "ad_dns_scavenging"}),
    ],
)
async def test_checklist_shows_the_half_the_plan_moves(
    db_session: AsyncSession, kind: str, hidden: set[str]
) -> None:
    user = await _user(db_session)
    plan, _item = await _plan_with_item(db_session, kind=kind, source_ref="x", user=user)

    keys = {v.key for v in await checklist_mod.read_checklist(db_session, plan=plan)}
    assert not keys & hidden
    assert "monitoring_alerting" in keys

    # A step the operator already worked on is not taken away.
    ticked = sorted(hidden)[0]
    row = await checklist_mod.upsert_checklist_row(db_session, plan=plan, key=ticked)
    assert row is not None
    row.is_done = True
    await db_session.flush()
    keys = {v.key for v in await checklist_mod.read_checklist(db_session, plan=plan)}
    assert ticked in keys
