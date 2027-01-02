"""The shared-name question (#6229) beside what release/1.1.2 added around it.

A reservation can also need a confirmation for the address it takes (#6488),
and an import writes some rows without DNS (#6621).
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.test_ipam_alias_cname_exclusive_2080 import _alloc
from tests.test_ipam_shared_name_warnings_6229 import FIRST, _import, _named, _static


@pytest.mark.asyncio
async def test_one_answer_asks_about_the_address_and_the_name(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, _zone_, _ip_id, scope = await _named(client, db_session)
    r = await _alloc(client, headers, sid, "10.98.5.40", "printer")
    assert r.status_code == 201, r.text

    r = await client.post(
        f"/api/v1/dhcp/scopes/{scope.id}/statics",
        headers=headers,
        json=_static("10.98.5.40", 1, "cam-12"),
    )

    # One 409 for both: the ``force`` that follows skips both checks.
    assert r.status_code == 409, r.text
    kinds = {w["kind"] for w in r.json()["detail"]["warnings"]}
    assert kinds == {"address_held", "fqdn_collision"}, r.text


@pytest.mark.asyncio
async def test_an_import_row_written_without_dns_shares_no_name(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    headers, sid, _zone_, _ip_id, _scope = await _named(client, db_session)
    body = "address,hostname,status\n10.98.5.41,cam-12,orphan\n10.98.5.42,cam-12,allocated\n"

    preview = await _import(client, headers, sid, body, step="preview")

    (line,) = preview["name_warnings"]
    assert line.startswith("10.98.5.42:") and FIRST in line, line
