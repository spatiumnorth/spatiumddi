"""HTTP-level proof that integration edits refuse what their creates refuse (#5885),
and that the shapes the frontend edit forms send still save."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.feature_module import FeatureModule
from app.models.ipam import IPSpace
from app.services import feature_modules

pytestmark = pytest.mark.asyncio


async def _setup(db: AsyncSession, module: str) -> tuple[dict[str, str], str]:
    u = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:6]}@x.com",
        display_name="U",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add_all([u, space])
    db.add(FeatureModule(id=module, enabled=True))
    await db.flush()
    await db.commit()
    feature_modules.invalidate_cache()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}, str(space.id)


def _name() -> str:
    return f"t-{uuid.uuid4().hex[:6]}"


async def test_vsphere_edit_username(client: AsyncClient, db_session: AsyncSession) -> None:
    h, space = await _setup(db_session, "integrations.vsphere")
    base = "/api/v1/vsphere/targets"
    r = await client.post(
        base,
        headers=h,
        json={
            "name": _name(),
            "enabled": False,
            "host": "192.0.2.1",
            "username": "svc@vsphere.local",
            "password": "pw",
            "ipam_space_id": space,
        },
    )
    assert r.status_code in (200, 201), r.text
    tid = r.json()["id"]
    for bad in ("", "   "):
        r = await client.put(f"{base}/{tid}", headers=h, json={"username": bad})
        assert r.status_code == 422, r.text
        assert "username is required" in r.text
    r = await client.put(f"{base}/{tid}", headers=h, json={"username": "  new@vsphere.local "})
    assert r.status_code == 200 and r.json()["username"] == "new@vsphere.local"
    # omitted -> unchanged; blank-keeps password as the form sends it
    r = await client.put(f"{base}/{tid}", headers=h, json={"description": "d", "password": ""})
    assert r.status_code == 200 and r.json()["username"] == "new@vsphere.local"


async def test_opnsense_edit(client: AsyncClient, db_session: AsyncSession) -> None:
    h, space = await _setup(db_session, "integrations.opnsense")
    base = "/api/v1/opnsense/routers"
    r = await client.post(
        base,
        headers=h,
        json={
            "name": _name(),
            "enabled": False,
            "host": "192.0.2.2",
            "api_key": "k1",
            "api_secret": "s1",
            "ipam_space_id": space,
        },
    )
    assert r.status_code in (200, 201), r.text
    rid = r.json()["id"]
    for field, bad in (("host", ""), ("api_key", "  "), ("port", 0)):
        r = await client.put(f"{base}/{rid}", headers=h, json={field: bad})
        assert r.status_code == 422, (field, r.text)
    # the form's edit payload: unchanged api_key resent, secret omitted
    r = await client.put(
        f"{base}/{rid}", headers=h, json={"host": " https://192.0.2.2/ ", "api_key": "k1"}
    )
    assert r.status_code == 200, r.text
    assert r.json()["host"] == "192.0.2.2" and r.json()["api_key"] == "k1"
    # a blank secret keeps the stored one
    r = await client.put(f"{base}/{rid}", headers=h, json={"api_secret": ""})
    assert r.status_code == 200, r.text


async def test_docker_edit_endpoint_alone(client: AsyncClient, db_session: AsyncSession) -> None:
    h, space = await _setup(db_session, "integrations.docker")
    base = "/api/v1/docker/hosts"
    body: dict[str, Any] = {
        "name": _name(),
        "enabled": False,
        "connection_type": "tcp",
        "endpoint": "192.0.2.3:2375",
        "ipam_space_id": space,
    }
    r = await client.post(base, headers=h, json=body)
    assert r.status_code in (200, 201), r.text
    hid = r.json()["id"]
    r = await client.put(f"{base}/{hid}", headers=h, json={"endpoint": "   "})
    assert r.status_code == 422, r.text
    r = await client.put(f"{base}/{hid}", headers=h, json={"connection_type": "ssh"})
    assert r.status_code == 422, r.text
    # endpoint alone, without connection_type, still saves; secret key omitted/blank keeps
    r = await client.put(
        f"{base}/{hid}", headers=h, json={"endpoint": " 192.0.2.4:2375 ", "client_key_pem": ""}
    )
    assert r.status_code == 200 and r.json()["endpoint"] == "192.0.2.4:2375", r.text
    assert r.json()["connection_type"] == "tcp"


async def test_null_on_required_column_is_not_a_500(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h, space = await _setup(db_session, "integrations.vsphere")
    base = "/api/v1/vsphere/targets"
    r = await client.post(
        base,
        headers=h,
        json={
            "name": _name(),
            "enabled": False,
            "host": "192.0.2.5",
            "username": "svc@vsphere.local",
            "password": "pw",
            "ipam_space_id": space,
        },
    )
    tid = r.json()["id"]
    r = await client.put(f"{base}/{tid}", headers=h, json={"username": None})
    assert r.status_code == 422, r.text
    assert "username cannot be null" in r.text
    # nullable columns still clear, and the row is untouched by the refusal
    r = await client.put(f"{base}/{tid}", headers=h, json={"ca_bundle_pem": None})
    assert r.status_code < 500, r.text
    r = await client.get(base, headers=h)
    assert [t["username"] for t in r.json() if t["id"] == tid] == ["svc@vsphere.local"]


async def test_null_guard_only_names_not_null_columns() -> None:
    import importlib

    for mod, cls, nullable in (
        ("docker", "HostUpdate", ("dns_group_id",)),
        ("cloud", "EndpointUpdate", ("public_space_id", "dns_group_id")),
        ("unifi", "ControllerUpdate", ("host", "cloud_host_id", "dns_group_id")),
        ("opnsense", "RouterUpdate", ("dns_group_id",)),
    ):
        model = getattr(importlib.import_module(f"app.api.v1.{mod}.router"), cls)
        for f in nullable:
            assert getattr(model(**{f: None}), f) is None, (mod, f)
