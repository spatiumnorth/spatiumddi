"""Address text with a zone index (``%...``) is judged, not just parsed.

``ipaddress`` takes any text after the ``%`` of an IPv6 address, spaces and
line breaks included, and ``str()`` hands it back. Every address that goes on
to a config file takes a zone index only where it names a server on the local
link, and then only an interface name.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dns.blocklist_router import _check_redirect_target, _check_sinkhole_ip
from app.api.v1.dns.pool_router import PoolMemberWrite
from app.api.v1.dns.router import UpdateAclEntryIn, _validate_masters_format
from app.core.address_text import parse_address, parse_interface, parse_network
from app.core.dns_names import record_value_error
from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.services.dns import agent_config
from app.services.dns.named_conf_validation import (
    ViewValidationError,
    validate_address_match_list,
    validate_server_option,
    validate_zone_forwarders,
)
from app.services.dns_import.canonical import ImportedZone
from app.services.dns_import.commit import _create_zone_at, _is_master

#: Harmless words after the zone: a second line, and a second word.
_TRAILING = ["fe80::1%eth0\nplain", "fe80::1%eth0 plain"]
_ZONED = "fe80::1%eth0"


@pytest.mark.parametrize("value", [*_TRAILING, "fe80::1%", "fd00::1%eth0", "fe80::1%" + "a" * 16])
def test_server_address_refuses_an_unusable_zone(value: str) -> None:
    with pytest.raises(ValueError):
        parse_address(value, zone_ok=True)


def test_zone_index_only_on_a_link_local_server() -> None:
    assert str(parse_address(_ZONED, zone_ok=True)) == _ZONED
    for refuse in (
        lambda: parse_address(_ZONED),
        lambda: parse_network(_ZONED),
        lambda: parse_network("fe80::%eth0/64"),
        lambda: parse_interface("fe80::1%eth0/64"),
    ):
        with pytest.raises(ValueError):
            refuse()
    assert str(parse_network("10.0.0.5/24")) == "10.0.0.0/24"


@pytest.mark.parametrize("value", _TRAILING)
def test_server_lists_refuse_trailing_text(value: str) -> None:
    for call in (
        lambda: _validate_masters_format([value]),
        lambda: validate_zone_forwarders([value]),
        lambda: validate_server_option("forwarders", [value]),
        lambda: validate_server_option("also_notify", [value]),
    ):
        with pytest.raises(ValueError):
            call()
    assert not _is_master(value)


def test_server_lists_keep_a_link_local_zone() -> None:
    assert _validate_masters_format([_ZONED, f"{_ZONED}@5353"]) == [_ZONED, f"{_ZONED}@5353"]
    assert validate_zone_forwarders([_ZONED]) == [_ZONED]
    assert validate_server_option("also_notify", [f"{_ZONED} port 5353"])
    assert _is_master(_ZONED)


@pytest.mark.parametrize("value", [_ZONED, *_TRAILING, "fe80::%eth0 plain/64"])
def test_match_lists_refuse_a_zone_index(value: str) -> None:
    with pytest.raises(ViewValidationError):
        validate_address_match_list([value], field="allow_query")
    with pytest.raises(ViewValidationError):
        validate_server_option("allow_transfer", [f"!{value}"])


@pytest.mark.parametrize("value", _TRAILING)
def test_every_other_door_refuses(value: str) -> None:
    doors: list[Any] = [
        lambda: UpdateAclEntryIn(action="grant", match_kind="ip", ip_cidr=value),
        lambda: PoolMemberWrite(address=value),
        lambda: PoolMemberWrite(address="192.0.2.1", serving_cidrs=[value]),
        lambda: _check_sinkhole_ip(value),
        lambda: _check_redirect_target("redirect", value),
    ]
    for door in doors:
        with pytest.raises(ValueError):
            door()
    assert record_value_error("AAAA", value) is not None


# ── stored rows: left out where the config is built ───────────────────


def test_stored_dns_bundle_entries_are_left_out() -> None:
    bad = _TRAILING[0]
    assert agent_config._drop_bad_server_entries([bad, _ZONED, "192.0.2.1"], where="t") == [
        _ZONED,
        "192.0.2.1",
    ]
    untouched = ["192.0.2.1", f"{_ZONED} port 53"]
    assert agent_config._drop_bad_server_entries(untouched, where="t") is untouched
    # A match list keeps the address; one that loses an entry denies.
    for stored, shipped in (([bad], ["fe80::1"]), (["any", f"!{_ZONED}"], ["any", "!fe80::1"])):
        assert (
            agent_config._drop_undefined_key_refs(
                stored, frozenset(), where="t", deny_if_emptied=True
            )
            == shipped
        )
    for stored in (["fe80::1::2%eth0"], ["any", "!fe80::1::2%eth0"]):
        assert agent_config._drop_undefined_key_refs(
            stored, frozenset(), where="t", deny_if_emptied=True
        ) == ["none"]
    assert agent_config._drop_undefined_key_refs(
        [bad, _ZONED], frozenset(), where="options.also_notify"
    ) == [_ZONED]
    # A prefix with host bits set loses the index with them, and ships.
    assert agent_config._drop_undefined_key_refs(
        ["fe80::1%lo/64"],
        frozenset(),
        where="options.allow_query",
        deny_if_emptied=True,
        bind9_refused_prefixes="network",
    ) == ["fe80::/64"]
    assert agent_config._drop_undefined_key_refs([_ZONED], frozenset(), where="acl:office") == [
        "fe80::1"
    ]
    entry = agent_config._entry_dict("a.example", "block", "sinkhole", None, False, bad)
    assert "sinkhole_ip" not in entry
    kept = agent_config._safe_update_acl(
        uuid.uuid4(),
        [{"action": "grant", "match_kind": "ip", "ip_cidr": bad}],
    )
    assert [e["ip_cidr"] for e in kept] == ["fe80::1"]
    assert (
        agent_config._safe_update_acl(
            uuid.uuid4(),
            [{"action": "grant", "match_kind": "ip", "ip_cidr": "fe80::1::2%eth0"}],
        )
        == []
    )


# ── over the API ──────────────────────────────────────────────────────


@pytest_asyncio.fixture
async def admin(db_session: AsyncSession) -> dict[str, str]:
    user = User(
        username=f"a-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:6]}@example.com",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db_session.add(user)
    await db_session.commit()
    return {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


@pytest.mark.asyncio
@pytest.mark.parametrize("zone_type", ["secondary", "stub"])
async def test_secondary_zone_primary_is_checked(
    client: AsyncClient, admin: dict[str, str], zone_type: str
) -> None:
    group = await client.post("/api/v1/dns/groups", json={"name": "g1"}, headers=admin)
    assert group.status_code == 201, group.text
    url = f"/api/v1/dns/groups/{group.json()['id']}/zones"
    for bad in _TRAILING:
        resp = await client.post(
            url,
            json={"name": "sec.example.test", "zone_type": zone_type, "masters": [bad]},
            headers=admin,
        )
        assert resp.status_code == 422, resp.text
    resp = await client.post(
        url,
        json={"name": "sec.example.test", "zone_type": zone_type, "masters": [_ZONED]},
        headers=admin,
    )
    assert resp.status_code == 201, resp.text
    resp = await client.put(
        f"{url}/{resp.json()['id']}",
        json={"zone_type": zone_type, "masters": [_TRAILING[0]]},
        headers=admin,
    )
    assert resp.status_code == 422, resp.text


@pytest.mark.parametrize("zone_type", ["secondary", "stub"])
@pytest.mark.parametrize("value", _TRAILING)
async def test_an_imported_primary_is_checked(zone_type: str, value: str) -> None:
    parsed = ImportedZone(
        name="sec.example.test.",
        zone_type=zone_type,
        kind="forward",
        soa=None,
        records=[],
        masters=[value],
    )
    # Refused before the database is touched.
    with pytest.raises(ValueError, match="not an address"):
        await _create_zone_at(
            None,  # type: ignore[arg-type]
            parsed=parsed,
            target_name=parsed.name,
            target_group_id=uuid.uuid4(),
            target_view_id=None,
            source="bind9",
            current_user=None,  # type: ignore[arg-type]
            now=None,  # type: ignore[arg-type]
            overwrote_records=0,
            audit_action="create",
        )
