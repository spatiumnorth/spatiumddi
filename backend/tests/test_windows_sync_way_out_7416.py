"""Sync with Servers never tells its reader to run Sync with Servers (#7416).

A row stored with a "?" in its name (#6168) whose record has changed on the
server since cannot be repaired. The sync names it and says to delete it.
"""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns._damaged import unreadable_row
from app.services.dns.pull_from_server import sync_zone_with_server
from app.services.dns.zone_move import _unread_source_refusal
from tests import test_windows_damaged_rows_6168 as damaged_rows
from tests.test_windows_damaged_rows_6168 import _a, _values, _Windows, _zone

win = damaged_rows.win


@pytest.mark.parametrize(
    ("name", "rtype", "value"),
    [
        ("b?ro", "A", "192.0.2.10"),
        ("b\ufffdro", "A", "192.0.2.10"),
        ("alias", "CNAME", "b?ro.z6168.example."),
    ],
)
async def test_sync_says_what_to_do_about_a_row_it_cannot_repair(
    db_session: AsyncSession, win: _Windows, name: str, rtype: str, value: str
) -> None:
    zone = await _zone(db_session, [(name, rtype, value)])
    win.records = [_a("büro", "192.0.2.99")]
    for _ in range(2):
        result = await sync_zone_with_server(db_session, zone, apply=True)
        (error,) = result.push.push_errors
        assert "delete it" in error and "Sync with Servers" not in error
    assert (name, value) in await _values(db_session, zone)
    assert win.writes == []


@pytest.mark.parametrize(
    ("rtype", "name", "value", "held"),
    [
        ("TXT", "q", "really?", False),
        ("TXT", "q", "caf\ufffd", True),
        ("A", "b?ro", "192.0.2.1", True),
        ("MX", "@", "m?il.example.", True),
    ],
)
def test_a_question_mark_counts_only_where_it_cannot_be_meant(
    rtype: str, name: str, value: str, held: bool
) -> None:
    assert unreadable_row(rtype, name, value) is held


async def test_a_move_names_the_row_and_says_what_clears_it(
    db_session: AsyncSession, win: _Windows
) -> None:
    zone = await _zone(db_session, [("b?ro", "A", "192.0.2.10")])
    win.records = []
    refusal = await _unread_source_refusal(db_session, zone, set())
    assert refusal is not None
    assert "b?ro A" in refusal and "delete" in refusal
