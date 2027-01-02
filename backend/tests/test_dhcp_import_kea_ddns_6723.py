"""A Kea file keeps "no word on DDNS" apart from "DDNS off" (#6723), and says
which options at its top a scope really gets (#6791)."""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPScope
from app.services.dhcp_import import parse_kea_config
from tests.test_dhcp_import_commit_side_6663 import CIDR, _commit, _estate, _preview

_DNS = {"name": "domain-name-servers", "data": "192.0.2.53"}


def _file(top: dict[str, Any], *subnets: dict[str, Any]) -> str:
    return json.dumps({"Dhcp4": {**top, "subnet4": list(subnets)}})


@pytest.mark.parametrize(
    ("top", "subnet", "expected"),
    [
        ({}, {}, None),
        ({"ddns-send-updates": True}, {}, True),
        ({"ddns-send-updates": False}, {}, False),
        ({}, {"ddns-send-updates": True}, True),
        ({}, {"ddns-send-updates": False}, False),
        ({"ddns-send-updates": True}, {"ddns-send-updates": False}, False),
    ],
)
def test_the_parser_keeps_not_stated_apart(
    top: dict[str, Any], subnet: dict[str, Any], expected: bool | None
) -> None:
    preview = parse_kea_config(_file(top, {"subnet": CIDR, **subnet}).encode())
    assert preview.scopes[0].ddns_enabled is expected


@pytest.mark.asyncio
@pytest.mark.parametrize(("stated", "after"), [({}, True), ({"ddns-send-updates": False}, False)])
async def test_overwrite_changes_ddns_only_when_the_file_says_so(
    client: AsyncClient,
    db_session: AsyncSession,
    stated: dict[str, Any],
    after: bool,
) -> None:
    env = await _estate(db_session)
    first = await _preview(client, env, _file({}, {"subnet": CIDR}), "kea")
    await _commit(client, env, first, "kea")
    query = select(DHCPScope).where(DHCPScope.group_id == uuid.UUID(env["group"]))
    scope = (await db_session.execute(query)).scalar_one()
    assert scope.ddns_enabled is False  # a new scope with no word on it
    scope.ddns_enabled = True
    await db_session.commit()

    plan = await _preview(client, env, _file({}, {"subnet": CIDR, **stated}), "kea")
    conflict = plan["conflicts"][0]
    changes = "\n".join(conflict["overwrite_changes"])
    kept = "\n".join(conflict["overwrite_settings_kept"])
    assert ("DDNS flag" in changes) is (not after)
    assert ("DDNS flag" in kept) is after

    await _commit(client, env, plan, "kea", conflict_actions={CIDR: {"action": "overwrite"}})
    scope = (await db_session.execute(query.execution_options(populate_existing=True))).scalar_one()
    assert scope.ddns_enabled is after


def _top_line(*subnets: dict[str, Any], options: list[dict[str, str]]) -> list[str]:
    preview = parse_kea_config(_file({"option-data": options}, *subnets).encode())
    return [w for w in preview.warnings if "at the top of the file put on" in w or "global" in w]


def test_no_line_when_every_scope_has_its_own_value() -> None:
    own = [{"name": "domain-name-servers", "data": "192.0.2.61"}]
    assert _top_line({"subnet": CIDR, "option-data": own}, options=[_DNS]) == []


def test_the_line_counts_the_options_a_scope_takes() -> None:
    own = {
        "subnet": CIDR,
        "option-data": [{"name": "domain-name-servers", "data": "192.0.2.61"}],
    }
    other = {"subnet": "10.83.6.0/27"}
    lines = _top_line(own, other, options=[_DNS, {"name": "domain-name", "data": "example.test"}])
    assert lines == [
        "Dhcp4: 2 option(s) at the top of the file put on each imported ipv4 scope that has "
        "no value of its own for them (SpatiumDDI has no group-wide option surface on import)."
    ]
