"""More values that ended in "Internal error." (#6395): an IPv6 ``%zone``, a
number past the column's range, a name too long to look up. Nothing here sends
a packet."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

import app.services.ai.tools  # noqa: F401 — registers every tool
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.services.ai.tools.base import REGISTRY
from app.services.ai.tools.dns import ReverseDnsArgs
from app.services.ipam.probe_policy import check_probe_target
from app.services.wol_scheduler.schedule import InvalidTimezone, validate_timezone
from tests.test_copilot_tool_bad_id_6395 import _superadmin

pytestmark = pytest.mark.asyncio

_HUGE = "9999999999999999999"


@pytest.mark.parametrize(
    ("tool", "args", "key"),
    [
        ("find_ip", {"address": "fe80::1%eth0"}, "matches"),
        ("find_ip", {"address": "10.0.0.1/abc"}, "error"),
        ("get_asn", {"asn_ref": _HUGE}, "error"),
        ("list_vrfs", {"asn_id": _HUGE}, "error"),
        # The name cannot be encoded, so it is never resolved.
        ("tls_cert_check", {"host": "a..b"}, "error"),
    ],
)
async def test_the_tool_answers(
    db_session: AsyncSession, tool: str, args: dict[str, Any], key: str
) -> None:
    user = await _superadmin(db_session)

    result = await REGISTRY.call(tool, args, db=db_session, user=user)

    assert key in result, result


async def test_the_probe_guard_reads_an_address_with_a_zone(db_session: AsyncSession) -> None:
    space = IPSpace(name="s")
    db_session.add(space)
    await db_session.flush()
    block = IPBlock(space_id=space.id, network="fe80::/10", name="b")
    db_session.add(block)
    await db_session.flush()
    db_session.add(
        Subnet(
            space_id=space.id,
            block_id=block.id,
            network="fe80::/64",
            name="n",
            do_not_probe=True,
        )
    )
    await db_session.commit()

    assert (await check_probe_target(db_session, "fe80::1%eth0")).blocked


async def test_a_reverse_lookup_drops_the_zone() -> None:
    assert ReverseDnsArgs(address="fe80::1%eth0").address == "fe80::1"


async def test_a_timezone_too_long_to_be_a_file_name_is_refused() -> None:
    with pytest.raises(InvalidTimezone):
        validate_timezone("x" * 300)
