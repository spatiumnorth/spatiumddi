"""#6409 — the ``compliance_change`` rule must not miss an audit entry.

It used to remember the ``timestamp`` of the last entry it matched. An entry
that committed after that point with an earlier stamp was never read, nor were
the entries sharing the last stamp of a full batch, and a pass that matched
nothing left the mark where it was.

Every assertion is on what an operator sees (which changes were alerted), bar
the one on the stored mark, which is the empty-pass defect itself.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alerts import AlertEvent, AlertRule
from app.models.audit import AuditLog
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services import alerts
from tests.conftest import _TestSessionLocal

pytestmark = pytest.mark.asyncio


async def _rule_and_subnet(db: AsyncSession, **rule_fields: object) -> tuple[AlertRule, Subnet]:
    space = IPSpace(name=f"s-{uuid.uuid4()}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network="10.0.0.0/8", name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(
        space_id=space.id, block_id=block.id, network="10.1.0.0/24", name="pci", pci_scope=True
    )
    rule = AlertRule(
        name="pci",
        description="",
        rule_type=alerts.RULE_TYPE_COMPLIANCE_CHANGE,
        classification="pci_scope",
        severity="warning",
        enabled=True,
        **rule_fields,
    )
    db.add_all([subnet, rule])
    await db.commit()
    return rule, subnet


async def _empty_the_log(db: AsyncSession) -> None:
    """As a factory reset leaves it. In production the sequence belongs to the
    column and ``RESTART IDENTITY`` restarts it; ``create_all`` does not make
    it so."""
    await db.execute(text("TRUNCATE audit_log"))
    await db.execute(text("ALTER SEQUENCE audit_log_seq_seq RESTART"))
    await db.commit()


def _entry(subnet: Subnet, name: str, **fields: object) -> AuditLog:
    return AuditLog(
        action="update",
        resource_type="subnet",
        resource_id=str(subnet.id),
        resource_display=name,
        user_display_name="tester",
        result="success",
        **fields,
    )


async def _alerted(db: AsyncSession) -> list[str]:
    rows = await db.execute(select(AlertEvent.subject_display).order_by(AlertEvent.subject_display))
    return [display.removeprefix("subnet ") for display in rows.scalars().all()]


async def test_entry_committed_after_a_pass_with_an_earlier_stamp_is_alerted_once(
    db_session: AsyncSession,
) -> None:
    _, subnet = await _rule_and_subnet(db_session)
    async with _TestSessionLocal() as writer:
        writer.add(_entry(subnet, "slow"))
        await writer.flush()  # stamped, not yet committed
        await alerts.evaluate_all(db_session)  # the first pass, while it is open
        await writer.commit()
    await alerts.evaluate_all(db_session)
    await alerts.evaluate_all(db_session)

    assert await _alerted(db_session) == ["slow"]


async def test_entry_stamped_before_the_last_one_read_is_alerted(db_session: AsyncSession) -> None:
    """Another node's clock, or a writer that waited for a row lock."""
    _, subnet = await _rule_and_subnet(db_session)
    await alerts.evaluate_all(db_session)
    db_session.add(_entry(subnet, "first"))
    await db_session.commit()
    await alerts.evaluate_all(db_session)
    db_session.add(_entry(subnet, "second", timestamp=datetime.now(UTC) - timedelta(hours=2)))
    await db_session.commit()
    await alerts.evaluate_all(db_session)

    assert await _alerted(db_session) == ["first", "second"]


async def test_more_entries_on_one_stamp_than_a_pass_reads_are_all_alerted(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(alerts, "_COMPLIANCE_CHANGE_SCAN_LIMIT", 3)
    _, subnet = await _rule_and_subnet(db_session)
    await alerts.evaluate_all(db_session)
    stamp = datetime.now(UTC)
    names = [f"row{n}" for n in range(8)]
    db_session.add_all([_entry(subnet, name, timestamp=stamp) for name in names])
    await db_session.commit()
    for _ in range(4):
        await alerts.evaluate_all(db_session)

    assert await _alerted(db_session) == names


async def test_a_pass_that_matches_nothing_moves_the_mark(db_session: AsyncSession) -> None:
    rule, subnet = await _rule_and_subnet(db_session)
    await alerts.evaluate_all(db_session)
    unrelated = _entry(subnet, "a login")
    unrelated.resource_type = "user"
    db_session.add(unrelated)
    await db_session.commit()
    await alerts.evaluate_all(db_session)

    await db_session.refresh(rule)
    newest = (
        await db_session.execute(select(AuditLog).order_by(AuditLog.seq.desc()).limit(1))
    ).scalar_one()
    assert (rule.last_scanned_audit_seq, rule.last_scanned_audit_at) == (
        newest.seq,
        newest.timestamp,
    )


async def test_first_pass_does_not_alert_on_history(db_session: AsyncSession) -> None:
    _, subnet = await _rule_and_subnet(db_session)
    db_session.add(_entry(subnet, "history"))
    await db_session.commit()
    await alerts.evaluate_all(db_session)
    await alerts.evaluate_all(db_session)

    assert await _alerted(db_session) == []


async def test_upgrade_reads_on_from_the_time_mark(db_session: AsyncSession) -> None:
    """A rule an earlier release evaluated has a time and no ``seq``. What it
    had read stays quiet, what it had not is alerted, and an event it already
    raised (auto-resolved since) is not raised again."""
    now = datetime.now(UTC)
    rule, subnet = await _rule_and_subnet(db_session, last_scanned_audit_at=now - timedelta(days=3))
    read = _entry(subnet, "read", timestamp=now - timedelta(days=4))
    alerted = _entry(subnet, "alerted", timestamp=now - timedelta(days=2))
    unread = _entry(subnet, "unread", timestamp=now - timedelta(days=1))
    db_session.add_all([read, alerted, unread])
    await db_session.flush()
    db_session.add(
        AlertEvent(
            rule_id=rule.id,
            subject_type="audit:subnet",
            subject_id=str(alerted.id),
            subject_display="subnet alerted",
            fired_at=now - timedelta(days=2),
            resolved_at=now - timedelta(days=1),
        )
    )
    await db_session.commit()
    await alerts.evaluate_all(db_session)

    assert await _alerted(db_session) == ["alerted", "unread"]


async def test_a_mark_past_the_newest_entry_falls_back_to_the_time(
    db_session: AsyncSession,
) -> None:
    """An ``audit_log`` restored from an older backup ends below the mark."""
    now = datetime.now(UTC)
    _, subnet = await _rule_and_subnet(
        db_session,
        last_scanned_audit_at=now - timedelta(hours=1),
        last_scanned_audit_seq=10**12,
    )
    db_session.add(_entry(subnet, "after the restore"))
    await db_session.commit()
    await alerts.evaluate_all(db_session)

    assert await _alerted(db_session) == ["after the restore"]


async def test_log_restarted_and_past_the_old_mark_again_loses_nothing(
    db_session: AsyncSession,
) -> None:
    """A factory reset or a restore of the ``audit`` section restarts ``seq``.
    The rule may not run before new entries pass the old mark (it was disabled,
    or the worker was down), so the number alone does not show the restart."""
    await _empty_the_log(db_session)
    _, subnet = await _rule_and_subnet(db_session)
    await alerts.evaluate_all(db_session)
    db_session.add_all([_entry(subnet, f"old{n}") for n in range(3)])
    await db_session.commit()
    await alerts.evaluate_all(db_session)

    await _empty_the_log(db_session)
    names = [f"new{n}" for n in range(8)]
    db_session.add_all([_entry(subnet, name) for name in names])
    await db_session.commit()
    await alerts.evaluate_all(db_session)

    assert await _alerted(db_session) == names + ["old0", "old1", "old2"]


async def test_a_mark_from_another_log_does_not_replay_history(db_session: AsyncSession) -> None:
    """Alert rules restored from another install bring its ``seq``."""
    now = datetime.now(UTC)
    _, subnet = await _rule_and_subnet(
        db_session,
        last_scanned_audit_at=now - timedelta(hours=1),
        last_scanned_audit_seq=2,
    )
    old = [_entry(subnet, f"old{n}", timestamp=now - timedelta(days=2)) for n in range(5)]
    db_session.add_all([*old, _entry(subnet, "recent")])
    await db_session.commit()
    await alerts.evaluate_all(db_session)

    assert await _alerted(db_session) == ["recent"]


async def test_a_mark_an_earlier_release_has_left_behind_is_not_used(
    db_session: AsyncSession,
) -> None:
    """A worker of the previous release (rolling upgrade, rollback) moves only
    the time. What it went past is not read again: the subnet may have been
    classified since."""
    rule, subnet = await _rule_and_subnet(db_session)
    await alerts.evaluate_all(db_session)
    db_session.add(_entry(subnet, "seen by this release"))
    await db_session.commit()
    await alerts.evaluate_all(db_session)

    by_old = _entry(subnet, "gone past by the old one")
    db_session.add(by_old)
    await db_session.commit()
    await db_session.refresh(by_old)
    await db_session.refresh(rule)
    rule.last_scanned_audit_at = by_old.timestamp
    db_session.add(_entry(subnet, "not yet read"))
    await db_session.commit()
    await alerts.evaluate_all(db_session)

    assert await _alerted(db_session) == ["not yet read", "seen by this release"]


async def test_a_second_audit_writer_waits_for_the_first(db_session: AsyncSession) -> None:
    """What reading by ``seq`` rests on: no entry gets a later ``seq`` and
    becomes visible while an earlier one is still uncommitted."""
    _, subnet = await _rule_and_subnet(db_session)
    await alerts.evaluate_all(db_session)
    async with _TestSessionLocal() as first, _TestSessionLocal() as second:
        one, two = _entry(subnet, "one"), _entry(subnet, "two")
        first.add(one)
        await first.flush()
        second.add(two)
        later = asyncio.create_task(second.commit())
        done, _ = await asyncio.wait({later}, timeout=1)
        assert not done
        await alerts.evaluate_all(db_session)
        await first.commit()
        await asyncio.wait_for(later, timeout=10)
    await alerts.evaluate_all(db_session)

    assert await _alerted(db_session) == ["one", "two"]
    seqs = await db_session.execute(
        select(AuditLog.resource_display)
        .where(AuditLog.resource_display.in_(["one", "two"]))
        .order_by(AuditLog.seq)
    )
    assert list(seqs.scalars().all()) == ["one", "two"]
