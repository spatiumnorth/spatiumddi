"""An omitted argument and an explicit null stay apart in a stored row (#6507).

A proposal stored ``args.model_dump()``, which writes a null for every field
the model left out, so approving an ``update_webhook`` proposal that named one
field cleared the event filter.
"""

from __future__ import annotations

import pathlib
import re
import uuid
from typing import Any

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.ai import AIOperationProposal
from app.models.auth import User
from app.services.ai import operations
from app.services.ai.tools import proposals

_SUBS = "/api/v1/webhooks"
_FILTER = ["alert.fired"]


async def _admin(db: AsyncSession) -> tuple[User, dict[str, str]]:
    user = User(
        username=f"wh-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        display_name="Webhook Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user, ["groups"])
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


async def _make(client: AsyncClient, auth: dict[str, str]) -> str:
    body = {"name": "filtered", "url": "https://192.0.2.10/hook", "event_types": _FILTER}
    r = await client.post(_SUBS, headers=auth, json=body)
    assert r.status_code == 201, r.text
    return r.json()["id"]


async def _propose(db: AsyncSession, user: User, **given: Any) -> dict[str, Any]:
    op = operations.get_operation("update_webhook")
    assert op is not None
    return await proposals.propose_update_webhook(db, user, op.args_model(**given))


async def _apply(client: AsyncClient, auth: dict[str, str], proposal_id: str) -> None:
    r = await client.post(f"/api/v1/ai/proposals/{proposal_id}/apply", headers=auth)
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True, r.text


async def _get(client: AsyncClient, auth: dict[str, str], sid: str) -> dict[str, Any]:
    return (await client.get(f"{_SUBS}/{sid}", headers=auth)).json()


async def test_an_edit_that_names_another_field_keeps_the_filter(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, auth = await _admin(db_session)
    sid = await _make(client, auth)

    made = await _propose(db_session, user, subscription_id=sid, description="edited")
    assert "event_types" not in made["preview"]
    await _apply(client, auth, made["proposal_id"])

    got = await _get(client, auth, sid)
    assert (got["description"], got["event_types"]) == ("edited", _FILTER)


async def test_an_explicit_null_still_clears_it_and_the_card_says_so(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user, auth = await _admin(db_session)
    sid = await _make(client, auth)

    made = await _propose(db_session, user, subscription_id=sid, event_types=None)
    assert "event_types to all events" in made["preview"]
    await _apply(client, auth, made["proposal_id"])
    assert (await _get(client, auth, sid))["event_types"] is None


async def test_a_new_filter_is_applied(client: AsyncClient, db_session: AsyncSession) -> None:
    user, auth = await _admin(db_session)
    sid = await _make(client, auth)

    made = await _propose(db_session, user, subscription_id=sid, event_types=["subnet.created"])
    await _apply(client, auth, made["proposal_id"])
    assert (await _get(client, auth, sid))["event_types"] == ["subnet.created"]


async def test_a_row_stored_before_the_upgrade_clears_nothing(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """Such a row holds a null for every field the model left out."""
    user, auth = await _admin(db_session)
    sid = await _make(client, auth)
    op = operations.get_operation("update_webhook")
    assert op is not None
    row = AIOperationProposal(
        user_id=user.id,
        operation="update_webhook",
        args=op.args_model(subscription_id=sid, description="old row").model_dump(mode="json"),
        preview_text="Update webhook",
        expires_at=operations.expires_at_default(),
    )
    assert row.args["event_types"] is None
    db_session.add(row)
    await db_session.commit()

    await _apply(client, auth, str(row.id))
    got = await _get(client, auth, sid)
    assert (got["description"], got["event_types"]) == ("old row", _FILTER)


def test_the_role_assignment_keeps_both_groups_apart() -> None:
    op = operations.get_operation("assign_appliance_role")
    assert op is not None
    group = str(uuid.uuid4())
    base = {"appliance_id": str(uuid.uuid4()), "roles": []}
    for given in (
        {},
        {"dns_group_id": None},
        {"dhcp_group_id": None},
        {"dns_group_id": group, "dhcp_group_id": None},
    ):
        stored = op.stored_args(op.args_model(**base, **given))
        loaded = op.load_args(stored)
        assert loaded.model_fields_set & set(op.null_is_a_value) == set(given), given
    # A row from before this release was stored without the omitted fields, so
    # a null in it is an unassign that was asked for.
    old = op.load_args({**base, "dns_group_id": None})
    assert "dns_group_id" in old.model_fields_set
    assert "dhcp_group_id" not in old.model_fields_set


_AI = pathlib.Path(operations.__file__).parent
_APP = _AI.parents[1]


def test_every_operation_that_reads_fields_set_declares_the_field() -> None:
    declared = {f for op in operations._OPERATIONS.values() for f in op.null_is_a_value}
    read: set[str] = set()
    for path in _AI.rglob("*.py"):
        # Code only, and not Operation's own loop over the declared names.
        source = "\n".join(
            line
            for line in path.read_text().splitlines()
            if not line.lstrip().startswith("#") and "name not in args." not in line
        )
        hits = re.findall(r'"(\w+)" (?:not )?in args\.model_fields_set', source)
        assert len(hits) == source.count("args.model_fields_set"), path.name
        read.update(hits)
    assert read == declared, "declare the field in Operation.null_is_a_value"


def test_rows_are_written_and_read_through_the_operation() -> None:
    """A full dump, or a bare ``model_validate`` of a row, loses the difference."""
    for path in _APP.rglob("*.py"):
        source = path.read_text()
        assert not re.search(r"model_validate\((?:row|cr)\.args", source), path
        if "AIOperationProposal(" in source or "create_change_request(" in source:
            assert not re.search(r"args=(?:args|parsed)\.model_dump\(", source) or (
                path.name == "operations_control.py"
            ), path
