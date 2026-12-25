"""An id argument that is not a UUID is answered, never a crash (#6395).

The MCP endpoint turns any exception a tool lets out into -32603
"Internal error.", which gives the model nothing to correct itself with. This
calls every registered tool with a non-UUID in each of its id arguments, so a
new tool that hands the string straight to a query fails here.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

import app.services.ai.tools  # noqa: F401 — registers every tool
from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.services.ai.tools.base import REGISTRY, Tool

pytestmark = pytest.mark.asyncio

_ID_NAME = re.compile(r"(^|_)ids?$")
_BAD = ("not-a-uuid", "192.0.2.0/24")


def _resolve(schema: dict[str, Any], defs: dict[str, Any]) -> dict[str, Any]:
    """The first non-null branch of a property's schema, ``$ref`` followed."""
    for branch in schema.get("anyOf", [schema]):
        if "$ref" in branch:
            return defs[branch["$ref"].rsplit("/", 1)[-1]]
        if branch.get("type") != "null":
            return branch
    return schema


def _filler(schema: dict[str, Any], defs: dict[str, Any]) -> Any:
    """A plausible value for a required argument that is not under test."""
    schema = _resolve(schema, defs)
    if "const" in schema:
        return schema["const"]
    if "enum" in schema:
        return schema["enum"][0]
    if schema.get("format") == "uuid":
        return str(uuid.uuid4())
    kind = schema.get("type")
    if kind == "object":
        return {
            name: _filler(schema["properties"][name], defs) for name in schema.get("required", [])
        }
    if kind == "array":
        return [_filler(schema.get("items", {}), defs)] * schema.get("minItems", 0)
    if kind in ("integer", "number"):
        return schema.get("minimum", 1)
    if kind == "boolean":
        return False
    return str(uuid.uuid4())


def _string_id_arguments(tool: Tool) -> list[tuple[str, bool]]:
    """``(name, is_list)`` for every argument that names a row by a free
    string. An argument typed ``uuid.UUID`` is refused before the tool runs."""
    schema = tool.parameters_schema()
    defs = schema.get("$defs", {})
    found = []
    for name, prop in schema.get("properties", {}).items():
        if not (_ID_NAME.search(name) or "uuid" in prop.get("description", "").lower()):
            continue
        inner = _resolve(prop, defs)
        is_list = inner.get("type") == "array"
        if is_list:
            inner = _resolve(inner.get("items", {}), defs)
        if inner.get("type") == "string" and "format" not in inner and "enum" not in inner:
            found.append((name, is_list))
    return found


async def _superadmin(db: AsyncSession) -> User:
    user = User(
        username="sweep",
        email="sweep@example.com",
        display_name="Sweep",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user, ["groups"])
    return user


async def test_no_tool_crashes_on_an_id_that_is_not_a_uuid(db_session: AsyncSession) -> None:
    user = await _superadmin(db_session)
    crashed: dict[str, str] = {}
    swept = 0
    for tool in REGISTRY.all():
        schema = tool.parameters_schema()
        defs = schema.get("$defs", {})
        required = schema.get("required", [])
        for name, is_list in _string_id_arguments(tool):
            for bad in _BAD:
                raw = {
                    other: _filler(schema["properties"][other], defs)
                    for other in required
                    if other != name
                }
                raw[name] = [bad] if is_list else bad
                try:
                    args = tool.args_model.model_validate(raw)
                except ValueError as exc:
                    # Refusing the id is the right answer. Anything else means
                    # the filler above could not reach the tool.
                    if name not in str(exc):
                        crashed[f"{tool.name}.{name}"] = f"not exercised: {exc}"
                    continue
                swept += 1
                try:
                    await tool.executor(db_session, user, args)
                except Exception as exc:  # noqa: BLE001 — every escape is a finding
                    crashed[f"{tool.name}.{name}"] = f"{type(exc).__name__}: {exc}"[:200]
                # A failed query leaves the transaction unusable, and the
                # rollback expires ``user``.
                await db_session.rollback()
                await db_session.refresh(user)
                await db_session.refresh(user, ["groups"])

    assert swept > 0
    assert not crashed, "\n".join(f"{k}: {v}" for k, v in sorted(crashed.items()))


async def test_mcp_refuses_a_bad_subnet_id_by_name(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = await _superadmin(db_session)

    resp = await client.post(
        "/api/v1/ai/mcp",
        headers={"Authorization": f"Bearer {create_access_token(str(user.id))}"},
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "get_subnet_summary", "arguments": {"subnet_id": "192.0.2.0/24"}},
        },
    )

    error = resp.json()["error"]
    assert error["code"] == -32602, error
    assert "subnet_id" in error["message"] and "must be a UUID" in error["message"]


async def test_a_blank_optional_id_is_still_no_filter(db_session: AsyncSession) -> None:
    user = await _superadmin(db_session)

    result = await REGISTRY.call("list_dns_zones", {"group_id": ""}, db=db_session, user=user)

    assert not (isinstance(result, dict) and "error" in result), result
