"""An error after a failed flush still reaches Diagnostics (#7556).

Past a ``BaseHTTPMiddleware`` such an error can have the task group's
``ExceptionGroup`` as its cause, and that group holds the error itself. The
dependency-down check followed the two round until ``RecursionError``, so the
last error handler stopped before it had logged or recorded anything.
"""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.exc import PendingRollbackError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.audit import router as audit_router
from app.core import dependency_down
from app.main import app
from app.models.diagnostics import InternalError
from tests.test_unhandled_500_request_id import _admin_token

_FLUSH = (
    "This Session's transaction has been rolled back due to a previous exception " "during flush."
)


def _looped() -> PendingRollbackError:
    err = PendingRollbackError(_FLUSH)
    err.__cause__ = ExceptionGroup("unhandled errors in a TaskGroup", [err])
    return err


def test_the_check_ends_with_no_on_an_error_its_own_group_holds() -> None:
    err = _looped()
    assert dependency_down.is_dependency_down(err) is False
    assert dependency_down.is_only_dependency_down(err) is False
    assert err.__cause__ is not None
    assert dependency_down.is_only_dependency_down(err.__cause__) is False


def test_the_same_leaf_twice_in_a_group_is_still_dependency_down() -> None:
    err = ConnectionError("refused")
    group = ExceptionGroup("g", [err, err])
    assert dependency_down.is_only_dependency_down(group) is True


async def _post(db: AsyncSession) -> int:
    token = await _admin_token(db)
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        r = await ac.get("/api/v1/audit/export.pdf", headers={"Authorization": f"Bearer {token}"})
    return r.status_code


async def _recorded(db: AsyncSession) -> list[str]:
    return list((await db.execute(select(InternalError.exception_class))).scalars())


@pytest.mark.parametrize("check_fails", [False, True])
async def test_the_last_handler_answers_500_and_records_the_error(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    check_fails: bool,
) -> None:
    async def _raise(*_args: object, **_kwargs: object) -> bytes:
        raise _looped() if not check_fails else ValueError("a real bug")

    monkeypatch.setattr(audit_router, "generate_change_report_pdf", _raise)
    if check_fails:

        def _boom(exc: BaseException) -> bool:
            raise RecursionError("maximum recursion depth exceeded")

        monkeypatch.setattr(dependency_down, "is_only_dependency_down", _boom)

    assert await _post(db_session) == 500
    recorded = await _recorded(db_session)
    # The error itself, not the RecursionError of a handler that tripped over it.
    assert [name.rsplit(".", 1)[-1] for name in recorded] == [
        "ValueError" if check_fails else "PendingRollbackError"
    ]
