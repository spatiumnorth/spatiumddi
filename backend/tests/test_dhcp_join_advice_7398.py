"""A Windows server refused for raw options is not told to re-key them (#7398).

Until the server is in, the scope refuses the Windows spelling, so the advice
has to be: remove, add the server, set again.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.test_dhcp_option_spelling_1347 import _group_with_scope, _headers, _windows_server


@pytest.mark.asyncio
async def test_the_refusal_names_a_way_that_works(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _headers(db_session)
    target = await _group_with_scope(db_session, {"code:43": "0104"})
    server = await _windows_server(db_session)
    r = await client.put(
        f"/api/v1/dhcp/servers/{server.id}",
        headers=h,
        json={"server_group_id": str(target.id)},
    )
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert "Re-key" not in detail
    assert "remove those options, add the server, then set them again as opt-NN" in detail
