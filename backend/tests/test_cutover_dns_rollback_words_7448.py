"""What Roll back of a DNS zone says about its TTLs (#7448)."""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecord
from app.services.cutover import preflight as preflight_mod
from app.services.cutover import switch as switch_mod
from tests.test_cutover import _dns_side, _plan_with_item, _user


@pytest.mark.parametrize(
    ("record_ttl", "restored"),
    [(60, 0), (3600, 1)],
    ids=["only the zone's own TTL was lowered", "a record's too"],
)
async def test_rollback_names_the_ttls_it_restored(
    db_session: AsyncSession, record_ttl: int, restored: int
) -> None:
    user = await _user(db_session)
    group, source, _managed, zone = await _dns_side(db_session)
    db_session.add(
        DNSRecord(zone_id=zone.id, name="www", record_type="A", value="10.0.0.1", ttl=record_ttl)
    )
    plan, item = await _plan_with_item(
        db_session,
        kind="dns_zone",
        source_ref="corp.example",
        user=user,
        source_dns=source,
        dns_group_id=group.id,
        zone=zone,
    )
    await db_session.commit()
    await preflight_mod.apply_ttl_preflight(
        db_session, zone=zone, item=item, target_ttl=300, current_user=user
    )
    assert zone.ttl == 300

    result = await switch_mod._rollback_dns(db_session, plan=plan, item=item, current_user=user)

    assert zone.ttl == 3600
    assert result["records_restored"] == restored
    [said] = result["actions"]
    assert "3600 s again" in said
    assert f"{restored} record(s)" in said

    # A second one has nothing left to restore, and says that.
    again = await switch_mod._rollback_dns(db_session, plan=plan, item=item, current_user=user)
    assert again["actions"] == ["No TTLs to restore: this zone has no lowered TTLs on record."]
