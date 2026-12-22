"""The device registries match only addresses the caller can read in IPAM.

To a caller who holds a registry permission and no IPAM read, an address IPAM
holds answers exactly like one it does not hold, on every path that links an
entry to it.
"""

from __future__ import annotations

import sys
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.nmap.schemas import NmapScanRead
from app.main import _BUILTIN_ROLES
from app.models.bacnet import BACnetDevice
from app.models.dicom import DICOMApplicationEntity
from app.models.e911 import ERLBinding
from app.models.ipam import IPAddress, Subnet
from app.models.multicast import MulticastGroup, MulticastMembership
from app.models.nmap import NmapScan
from app.models.ot import OTDevice
from tests.test_dicom import _auth, _make_ip, _make_subnet, _make_user_with_perm
from tests.test_e911_delete_guard_3891 import _erl

HELD = "10.60.0.9"
NOT_HELD = "10.60.0.10"
_REGISTRY_TYPES = (
    "dicom_ae",
    "ot_device",
    "bacnet_device",
    "multicast",
    "e911_location",
    "manage_nmap_scans",
)


async def _caller(db: AsyncSession, permissions: list[dict[str, Any]]) -> dict[str, str]:
    user, token = await _make_user_with_perm(db, permissions[0])
    await db.refresh(user, ["groups"])
    role = user.groups[0].roles[0]
    role.permissions = permissions
    await db.flush()
    return _auth(token)


def _writes(*types: str) -> list[dict[str, Any]]:
    return [{"action": "write", "resource_type": t} for t in types or _REGISTRY_TYPES]


async def _address(db: AsyncSession) -> tuple[Subnet, IPAddress]:
    subnet = await _make_subnet(db, "10.60.0.0/24")
    ip = await _make_ip(db, subnet, HELD)
    ip.hostname = "private-host"
    return subnet, ip


async def _count(db: AsyncSession, model: type) -> int:
    return int(await db.scalar(select(func.count()).select_from(model)) or 0)


def _import(kind: str, address: str, **extra: Any) -> tuple[str, dict[str, Any]]:
    if kind == "dicom":
        return "/api/v1/dicom/aes/import", {
            "csv_text": f"AE,IP,Dept\nPACS,{address},rad\n",
            "column_map": {"ae_title": "AE", "address": "IP", "department": "Dept"},
            **extra,
        }
    return "/api/v1/ot/devices/import", {
        "csv_text": f"IP,Name\n{address},plc-1\n",
        "column_map": {"address": "IP", "profinet_device_name": "Name"},
        "default_ot_protocol": "modbus_tcp",
        **extra,
    }


async def _rows(
    client: AsyncClient, headers: dict[str, str], kind: str, address: str, **extra: Any
) -> list[dict[str, Any]]:
    url, body = _import(kind, address, **extra)
    out = []
    for step, code in (("preview", 200), ("commit", 201)):
        r = await client.post(f"{url}/{step}", headers=headers, json=body)
        assert r.status_code == code, r.text
        row = r.json()["rows"][0]
        row.pop("address")  # echoes what the caller typed
        out.append(row)
    return out


@pytest.mark.parametrize("kind,model", [("dicom", DICOMApplicationEntity), ("ot", OTDevice)])
async def test_import_reads_an_unreadable_address_as_not_held(
    client: AsyncClient, db_session: AsyncSession, kind: str, model: type
) -> None:
    await _address(db_session)
    headers = await _caller(db_session, _writes())
    await db_session.commit()

    held = await _rows(client, headers, kind, HELD)
    assert held == await _rows(client, headers, kind, NOT_HELD)
    assert [r["action"] for r in held] == ["error", "error"]
    assert held[0]["ip_address_id"] is None
    assert await _count(db_session, model) == 0


def _single(path: str, ids: dict[str, str], address_id: str) -> tuple[str, dict[str, Any]]:
    return {
        "dicom": ("/api/v1/dicom/aes", {"ae_title": "PACS", "ip_address_id": address_id}),
        "ot": (
            "/api/v1/ot/devices",
            {"ip_address_id": address_id, "ot_protocol": "modbus_tcp"},
        ),
        "bacnet": ("/api/v1/bacnet/devices", {"ip_address_id": address_id, "device_instance": 7}),
        "multicast": (
            f"/api/v1/multicast/groups/{ids.get('group')}/memberships",
            {"ip_address_id": address_id},
        ),
        "e911": (
            "/api/v1/e911/bindings",
            {"erl_id": ids.get("erl"), "rule_kind": "ip", "ip_address_id": address_id},
        ),
        "nmap": ("/api/v1/nmap/scans", {"target_ip": "", "ip_address_id": address_id}),
    }[path]


_SINGLE = {
    "dicom": DICOMApplicationEntity,
    "ot": OTDevice,
    "bacnet": BACnetDevice,
    "multicast": MulticastMembership,
    "e911": ERLBinding,
    "nmap": NmapScan,
}


async def _parents(db: AsyncSession, subnet: Subnet) -> dict[str, str]:
    group = MulticastGroup(space_id=subnet.space_id, address="239.1.1.1", name="g")
    db.add(group)
    erl = await _erl(db)
    await db.flush()
    return {"group": str(group.id), "erl": str(erl.id)}


@pytest.fixture(autouse=True)
def _no_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop(*args: Any, **kwargs: Any) -> None:
        return None

    # ``app.api.v1.nmap.router`` names the APIRouter, not the module.
    monkeypatch.setattr(
        sys.modules[NmapScanRead.__module__.replace("schemas", "router")], "dispatch", _noop
    )


@pytest.mark.parametrize("path", _SINGLE)
async def test_create_reads_an_unreadable_address_as_unknown(
    client: AsyncClient, db_session: AsyncSession, path: str
) -> None:
    subnet, ip = await _address(db_session)
    ids = await _parents(db_session, subnet)
    headers = await _caller(db_session, _writes())
    await db_session.commit()

    answers = []
    for address_id in (str(ip.id), str(uuid.uuid4())):
        url, body = _single(path, ids, address_id)
        r = await client.post(url, headers=headers, json=body)
        answers.append((r.status_code, r.json()))

    assert answers[0] == answers[1]
    assert answers[0] == (422, {"detail": "ip_address_id not found"})
    assert await _count(db_session, _SINGLE[path]) == 0


@pytest.mark.parametrize(
    "grant", ["Superadmin", "Network Editor", "subnet-read", "subnet-write", "address-read"]
)
@pytest.mark.parametrize("path", _SINGLE)
async def test_create_still_links_a_readable_address(
    client: AsyncClient, db_session: AsyncSession, path: str, grant: str
) -> None:
    subnet, ip = await _address(db_session)
    ids = await _parents(db_session, subnet)
    if grant in _BUILTIN_ROLES:
        permissions = _BUILTIN_ROLES[grant][1]
    else:
        rtype, action = grant.split("-")
        scope = (
            {"resource_type": "subnet", "resource_id": str(subnet.id)}
            if rtype == "subnet"
            else {"resource_type": "ip_address"}
        )
        permissions = [*_writes(), {"action": action, **scope}]
    headers = await _caller(db_session, permissions)
    await db_session.commit()

    url, body = _single(path, ids, str(ip.id))
    r = await client.post(url, headers=headers, json=body)
    assert r.status_code in (201, 202), r.text


@pytest.mark.parametrize("grant", ["Superadmin", "Network Editor"])
@pytest.mark.parametrize("kind", ["dicom", "ot"])
async def test_builtin_roles_still_import(
    client: AsyncClient, db_session: AsyncSession, kind: str, grant: str
) -> None:
    _, ip = await _address(db_session)
    headers = await _caller(db_session, _BUILTIN_ROLES[grant][1])
    await db_session.commit()

    preview, commit = await _rows(client, headers, kind, HELD)
    assert preview["action"] == commit["action"] == "create"
    assert commit["ip_address_id"] == str(ip.id)


async def _linked(db: AsyncSession, ip: IPAddress) -> dict[str, uuid.UUID]:
    ae = DICOMApplicationEntity(ae_title="PACS", ip_address_id=ip.id, subnet_id=ip.subnet_id)
    ot = OTDevice(ip_address_id=ip.id, ot_protocol="modbus_tcp")
    bac = BACnetDevice(ip_address_id=ip.id, subnet_id=ip.subnet_id, device_instance=7)
    db.add_all([ae, ot, bac])
    await db.flush()
    return {"dicom": ae.id, "ot": ot.id, "bacnet": bac.id}


async def test_an_existing_link_can_still_be_edited(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, ip = await _address(db_session)
    entries = await _linked(db_session, ip)
    headers = await _caller(db_session, _writes())
    await db_session.commit()

    for method, url, body in (
        ("patch", f"/api/v1/dicom/aes/{entries['dicom']}", {"vendor": "v"}),
        ("patch", f"/api/v1/dicom/aes/{entries['dicom']}", {"ip_address_id": str(ip.id)}),
        ("put", f"/api/v1/ot/devices/{entries['ot']}", {"ot_vendor": "v"}),
        ("patch", f"/api/v1/bacnet/devices/{entries['bacnet']}", {"vendor_name": "v"}),
        ("patch", f"/api/v1/bacnet/devices/{entries['bacnet']}", {"ip_address_id": str(ip.id)}),
    ):
        r = await getattr(client, method)(url, headers=headers, json=body)
        assert r.status_code == 200, f"{url}: {r.text}"


@pytest.mark.parametrize("path", ["dicom", "bacnet"])
async def test_repoint_reads_an_unreadable_address_as_unknown(
    client: AsyncClient, db_session: AsyncSession, path: str
) -> None:
    subnet, ip = await _address(db_session)
    entries = await _linked(db_session, ip)
    other = await _make_ip(db_session, subnet, NOT_HELD)
    headers = await _caller(db_session, _writes())
    await db_session.commit()

    url = {"dicom": "/api/v1/dicom/aes", "bacnet": "/api/v1/bacnet/devices"}[path]
    answers = []
    for address_id in (str(other.id), str(uuid.uuid4())):
        r = await client.patch(
            f"{url}/{entries[path]}", headers=headers, json={"ip_address_id": address_id}
        )
        answers.append((r.status_code, r.json()))
    assert answers[0] == answers[1] == (422, {"detail": "ip_address_id not found"})


@pytest.mark.parametrize("kind", ["dicom", "ot"])
async def test_registry_reader_can_reimport_a_linked_address(
    client: AsyncClient, db_session: AsyncSession, kind: str
) -> None:
    """The list already shows the link, so an import that keeps it still works."""
    _, ip = await _address(db_session)
    await _linked(db_session, ip)
    headers = await _caller(
        db_session,
        [*_writes(), {"action": "read", "resource_type": "dicom_ae"}]
        + [{"action": "read", "resource_type": "ot_device"}],
    )
    await db_session.commit()

    preview, commit = await _rows(client, headers, kind, HELD, overwrite_existing=True)
    assert preview["action"] == commit["action"] == "update"
    assert commit["ip_address_id"] == str(ip.id)


async def test_reimport_does_not_link_another_title_to_an_unreadable_address(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, ip = await _address(db_session)
    await _linked(db_session, ip)
    db_session.add(DICOMApplicationEntity(ae_title="OTHER"))
    headers = await _caller(
        db_session, [*_writes(), {"action": "read", "resource_type": "dicom_ae"}]
    )
    await db_session.commit()

    url, body = _import("dicom", HELD, overwrite_existing=True)
    body["csv_text"] = f"AE,IP,Dept\nOTHER,{HELD},rad\n"
    r = await client.post(f"{url}/preview", headers=headers, json=body)
    assert r.json()["rows"][0]["action"] == "error", r.text
