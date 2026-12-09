"""#5360 — turning a feature off stops its alert rules and resolves its alerts.

The Features page says so for every feature; the evaluator used to honour it
for 20 DNS / DHCP / router-advertisement rule types only.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alerts import AlertEvent, AlertRule
from app.models.circuit import Circuit
from app.models.feature_module import FeatureModule
from app.models.ownership import Provider
from app.services import alerts as alerts_svc
from app.services import feature_modules


def test_every_rule_type_is_keyed_to_a_module_or_exempt() -> None:
    mapped = set(alerts_svc._RULE_TYPE_MODULE)  # noqa: SLF001
    exempt = set(alerts_svc._MODULE_EXEMPT_RULE_TYPES)  # noqa: SLF001
    assert mapped.isdisjoint(exempt)
    assert alerts_svc.RULE_TYPES - mapped - exempt == set(), (
        "new rule type: add it to _RULE_TYPE_MODULE (its feature module) or "
        "_MODULE_EXEMPT_RULE_TYPES (with a reason)"
    )
    assert (mapped | exempt) - alerts_svc.RULE_TYPES == set()
    known = {m.id for m in feature_modules.MODULES}
    assert set(alerts_svc._RULE_TYPE_MODULE.values()) <= known  # noqa: SLF001


async def _set_module(db: AsyncSession, module: str, enabled: bool) -> None:
    row = await db.get(FeatureModule, module)
    if row is None:
        db.add(FeatureModule(id=module, enabled=enabled))
    else:
        row.enabled = enabled
    await db.commit()
    feature_modules.invalidate_cache()


async def test_circuit_alert_resolves_when_circuits_module_turns_off(
    db_session: AsyncSession,
) -> None:
    await _set_module(db_session, "network.circuit", True)
    p = Provider(name=f"p5360-{uuid.uuid4().hex[:6]}")
    db_session.add(p)
    await db_session.flush()
    db_session.add(
        Circuit(
            name="ckt-5360",
            provider_id=p.id,
            term_end_date=(datetime.now(UTC) + timedelta(days=3)).date(),
        )
    )
    rule = AlertRule(
        name="ckt term 5360", rule_type="circuit_term_expiring", severity="info", threshold_days=7
    )
    db_session.add(rule)
    await db_session.commit()
    try:
        await alerts_svc.evaluate_all(db_session)
        events = (
            (await db_session.execute(select(AlertEvent).where(AlertEvent.rule_id == rule.id)))
            .scalars()
            .all()
        )
        assert [e.resolved_at for e in events] == [None]

        await _set_module(db_session, "network.circuit", False)
        await alerts_svc.evaluate_all(db_session)
        await db_session.refresh(events[0])
        assert events[0].resolved_at is not None
    finally:
        feature_modules.invalidate_cache()


async def test_child_module_rule_type_resolves_off_with_parent(
    db_session: AsyncSession,
) -> None:
    """``ip_blocklisted`` belongs to security.dnsbl, which requires core.dns:
    the resolved set (not the raw row) decides, so DNS off turns it off too."""
    assert alerts_svc.rule_type_module(alerts_svc.RULE_TYPE_IP_BLOCKLISTED) == "security.dnsbl"
    try:
        await _set_module(db_session, "core.dns", True)
        await _set_module(db_session, "security.dnsbl", True)
        enabled = await feature_modules.get_enabled_modules(db_session)
        assert "security.dnsbl" in enabled

        await _set_module(db_session, "core.dns", False)
        enabled = await feature_modules.get_enabled_modules(db_session)
        assert "security.dnsbl" not in enabled
    finally:
        feature_modules.invalidate_cache()
