"""#5673 - edits hold `name` to the rule the create holds it to."""

from __future__ import annotations

import pytest
from httpx import AsyncClient

from app.models.alerts import AlertRule
from app.models.conformity import ConformityPolicy
from app.models.vlans import VLAN, Router
from tests.test_vlan_vrf_delete_counts_trash_3892 import _admin


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["", "   "])
async def test_vlan_put_refuses_blank_name(client: AsyncClient, db_session, bad: str) -> None:
    headers = await _admin(db_session)
    router = Router(name="r-5673")
    db_session.add(router)
    await db_session.flush()
    vlan = VLAN(router_id=router.id, vlan_id=100, name="v100")
    db_session.add(vlan)
    await db_session.commit()
    r = await client.put(f"/api/v1/vlans/vlans/{vlan.id}", json={"name": bad}, headers=headers)
    assert r.status_code == 422, r.text
    r = await client.put(f"/api/v1/vlans/vlans/{vlan.id}", json={"name": " ok "}, headers=headers)
    assert r.status_code == 200 and r.json()["name"] == "ok"


@pytest.mark.asyncio
async def test_alert_rule_patch_refuses_empty_name(client: AsyncClient, db_session) -> None:
    headers = await _admin(db_session)
    rule = AlertRule(name="r", rule_type="audit_chain_broken", severity="warning", enabled=False)
    db_session.add(rule)
    await db_session.commit()
    r = await client.patch(f"/api/v1/alerts/rules/{rule.id}", json={"name": ""}, headers=headers)
    assert r.status_code == 422, r.text


@pytest.mark.asyncio
async def test_conformity_policy_patch_refuses_empty_name(client: AsyncClient, db_session) -> None:
    headers = await _admin(db_session)
    p = ConformityPolicy(
        name="p",
        framework="custom",
        severity="warning",
        target_kind="platform",
        check_kind="audit_log_immutable",
        is_builtin=False,
        enabled=False,
    )
    db_session.add(p)
    await db_session.commit()
    r = await client.patch(
        f"/api/v1/conformity/policies/{p.id}", json={"name": ""}, headers=headers
    )
    assert r.status_code == 422, r.text
