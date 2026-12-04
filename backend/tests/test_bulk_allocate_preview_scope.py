"""The bulk-allocate preview applies the same subnet scope as the commit."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.test_token_path_scope_sweep import _fixtures, _owner, _token

_BODY = {
    "range_start": "10.66.{n}.10",
    "range_end": "10.66.{n}.12",
    "hostname_template": "h-{{n}}",
    "create_dns_records": False,
}


def _body(n: int) -> dict:
    return {k: (v.format(n=n) if isinstance(v, str) else v) for k, v in _BODY.items()}


@pytest.mark.asyncio
async def test_preview_and_commit_share_the_subnet_scope(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    f = await _fixtures(db_session)
    owner = await _owner(db_session)
    tok = await _token(
        db_session,
        owner,
        [{"action": "*", "resource_type": "subnet", "resource_id": str(f["sub_a"].id)}],
    )
    await db_session.commit()
    hdr = {"Authorization": f"Bearer {tok}"}
    other = f["sub_b"].id
    base = "/api/v1/ipam/subnets"

    pre = await client.post(f"{base}/{other}/bulk-allocate/preview", json=_body(2), headers=hdr)
    com = await client.post(f"{base}/{other}/bulk-allocate", json=_body(2), headers=hdr)
    assert pre.status_code == com.status_code == 403
    assert pre.json()["detail"] == com.json()["detail"]

    ok = await client.post(
        f"{base}/{f['sub_a'].id}/bulk-allocate/preview", json=_body(1), headers=hdr
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["total"] == 3


@pytest.mark.asyncio
async def test_preview_handler_applies_the_scope_itself(db_session: AsyncSession) -> None:
    """The handler holds the scope on its own, not only through the router's
    path dependency, as the commit handler does."""
    from fastapi import HTTPException

    from app.api.v1.ipam.router import (
        BulkAllocateRequest,
        bulk_allocate_commit,
        bulk_allocate_preview,
    )

    f = await _fixtures(db_session)
    user = await _owner(db_session)
    user._api_token_resource_grants = [  # type: ignore[attr-defined]
        {"action": "*", "resource_type": "subnet", "resource_id": str(f["sub_a"].id)}
    ]
    body = BulkAllocateRequest(**_body(2))
    errs = []
    for fn in (bulk_allocate_preview, bulk_allocate_commit):
        with pytest.raises(HTTPException) as exc:
            await fn(f["sub_b"].id, body, user, db_session)
        errs.append((exc.value.status_code, exc.value.detail))
    assert errs[0] == errs[1]
    assert errs[0][0] == 403
