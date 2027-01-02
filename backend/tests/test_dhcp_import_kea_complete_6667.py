"""The Kea import keeps what a scope can hold and names the rest (#6667, #6671, #6673).

Two rules run through it: nothing a file says is dropped without a word, and a
limit that cannot be held never widens who is served, so a pool is left out
rather than opened, and an option of one class does not become everybody's.
"""

from __future__ import annotations

import json
import threading
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dhcp_import import router as import_router
from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.dhcp import (
    DHCPMACBlock,
    DHCPPool,
    DHCPScope,
    DHCPServerGroup,
    DHCPStaticAssignment,
)
from app.models.ipam import IPBlock, IPSpace
from app.services.dhcp_import import KeaImportError, parse_kea_config
from app.services.dhcp_import.canonical import ImportedScope, ImportPreview

_NET = "198.51.100.0/24"
_PHONES = {"name": "phones", "test": "option[60].hex == 0x70"}
_LAPTOPS = {"name": "laptops", "test": "option[60].hex == 0x6c"}


def _parse(block: dict[str, Any], family: str = "Dhcp4") -> ImportPreview:
    return parse_kea_config(json.dumps({family: block}).encode())


def _one(block: dict[str, Any] | None = None, family: str = "Dhcp4", **subnet: Any) -> Any:
    """A one-subnet file: ``(preview, scope, all of the preview's lines)``."""
    key = "subnet4" if family == "Dhcp4" else "subnet6"
    subnet.setdefault("subnet", _NET if family == "Dhcp4" else "2001:db8:1::/64")
    preview = _parse({**(block or {}), key: [subnet]}, family)
    scope = preview.scopes[0]
    return preview, scope, "\n".join(preview.warnings + scope.parse_warnings)


def _pool(low: int, high: int, **extra: Any) -> dict[str, Any]:
    return {"pool": f"198.51.100.{low} - 198.51.100.{high}", **extra}


def _limits(scope: ImportedScope) -> list[tuple[str, str | None]]:
    return [(p.start_ip.rsplit(".", 1)[-1], p.class_restriction) for p in scope.pools]


# ── class limits (#6667) ─────────────────────────────────────────────


@pytest.mark.parametrize(
    "spelling",
    [{"client-class": "phones"}, {"client-classes": ["phones"]}],
    ids=["old", "new"],
)
def test_a_pool_keeps_its_class_in_both_spellings(spelling: dict[str, Any]) -> None:
    _, scope, _ = _one({"client-classes": [_PHONES]}, pools=[_pool(10, 20, **spelling)])
    assert _limits(scope) == [("10", "phones")]
    assert scope.parse_warnings == []


@pytest.mark.parametrize("level", ["subnet", "shared_network"], ids=["subnet", "network"])
def test_a_limit_above_the_pool_is_put_on_the_pool(level: str) -> None:
    subnet: dict[str, Any] = {"subnet": _NET, "pools": [_pool(10, 20)]}
    if level == "subnet":
        subnet["client-classes"] = ["phones"]
        block: dict[str, Any] = {"subnet4": [subnet]}
    else:
        block = {
            "shared-networks": [{"name": "n", "client-classes": ["phones"], "subnet4": [subnet]}]
        }
    preview = _parse({"client-classes": [_PHONES], **block})
    assert _limits(preview.scopes[0]) == [("10", "phones")]
    assert "class limit" in "\n".join(preview.scopes[0].parse_warnings)


@pytest.mark.parametrize(
    "pool_extra",
    [
        {"client-classes": ["laptops"]},
        {"client-classes": "laptops"},
        {"client-class": 7},
        {"client-classes": ["DROP"]},
    ],
    ids=["no-common-class", "not-a-list", "not-a-name", "drop"],
)
def test_a_limit_a_pool_cannot_hold_leaves_it_out(pool_extra: dict[str, Any]) -> None:
    _, scope, text = _one(
        {"client-classes": [_PHONES, _LAPTOPS]},
        **{"client-classes": ["phones"]},
        pools=[_pool(10, 20, **pool_extra)],
    )
    assert scope.pools == []
    assert "198.51.100.10 - 198.51.100.20 not imported" in text


def test_of_several_classes_a_pool_is_limited_to_one_and_the_rest_named() -> None:
    _, scope, text = _one(
        {"client-classes": [_PHONES, _LAPTOPS]},
        pools=[_pool(10, 20, **{"client-classes": ["phones", "laptops"]})],
    )
    assert _limits(scope) == [("10", "phones")]
    assert "only in 'laptops' gets no address" in text


def test_a_pool_of_a_class_evaluated_only_on_request_is_left_out() -> None:
    late = {**_PHONES, "only-in-additional-list": True}
    _, scope, text = _one(
        {"client-classes": [late]}, pools=[_pool(10, 20, **{"client-class": "phones"})]
    )
    assert scope.pools == []
    assert "only-in-additional-list" in text


def test_the_high_availability_share_of_a_pool_is_not_a_limit() -> None:
    _, scope, text = _one(pools=[_pool(10, 20, **{"client-classes": ["HA_server1"]})])
    assert _limits(scope) == [("10", None)]
    assert "HA_server1" in text


# ── options (#6667, #6671, #6673) ────────────────────────────────────


@pytest.mark.parametrize(
    ("code", "name", "data"),
    [
        (2, "time-offset", "3600"),
        (3, "routers", "198.51.100.1"),
        (6, "dns-servers", "192.0.2.1"),
        (15, "domain-name", "a.example.com"),
        (26, "mtu", "1400"),
        (28, "broadcast-address", "198.51.100.255"),
        (42, "ntp-servers", "192.0.2.2"),
        (66, "tftp-server-name", "boot.example.com"),
        (67, "bootfile-name", "pxelinux.0"),
        (119, "domain-search", "a.example.com"),
        (150, "tftp-server-address", "192.0.2.3"),
    ],
    ids=lambda v: str(v) if isinstance(v, int) else "",
)
def test_an_option_by_code_is_the_option_by_name(code: int, name: str, data: str) -> None:
    _, scope, _ = _one(**{"option-data": [{"code": code, "data": data}]})
    assert scope.options == {name: data}


def test_a_dhcpv6_option_by_code_is_the_option_by_name() -> None:
    _, scope, _ = _one(
        family="Dhcp6",
        **{
            "option-data": [
                {"code": 23, "data": "2001:db8::53"},
                {"code": 24, "data": "a.example.com"},
                {"code": 31, "data": "2001:db8::123"},
                {"code": 59, "data": "http://boot.example.com/x"},
            ]
        },
    )
    assert set(scope.options) == {"dns-servers", "domain-search", "ntp-servers", "bootfile-name"}


def test_a_subnet_option_by_code_replaces_the_general_one_by_name() -> None:
    _, scope, _ = _one(
        {"option-data": [{"name": "domain-name-servers", "data": "192.0.2.53"}]},
        **{"option-data": [{"code": 6, "data": "192.0.2.61"}]},
    )
    assert scope.options == {"dns-servers": "192.0.2.61"}


def test_the_files_own_name_for_a_code_is_read_by_its_code() -> None:
    _, scope, _ = _one(
        {"option-def": [{"name": "cisco-tftp", "code": 150, "type": "ipv4-address"}]},
        **{"option-data": [{"name": "cisco-tftp", "data": "192.0.2.3"}]},
    )
    assert scope.options == {"tftp-server-address": "192.0.2.3"}


@pytest.mark.parametrize("order", [1, -1], ids=["general-first", "tagged-first"])
def test_an_option_of_one_class_is_not_given_to_all(order: int) -> None:
    entries = [
        {"name": "domain-name-servers", "data": "192.0.2.53"},
        {"name": "domain-name-servers", "data": "192.0.2.99", "client-classes": ["phones"]},
        {"name": "tftp-server-name", "data": "192.0.2.9", "client-classes": ["phones"]},
    ][::order]
    _, scope, text = _one({"client-classes": [_PHONES]}, **{"option-data": entries})
    assert scope.options == {"dns-servers": "192.0.2.53"}
    assert "192.0.2.99" in text and "192.0.2.9" in text and "phones" in text


def test_never_send_takes_the_option_out_and_always_send_is_named() -> None:
    _, scope, text = _one(
        {"option-data": [{"name": "domain-name", "data": "a.example.com"}]},
        pools=[_pool(10, 20, **{"option-data": [{"name": "domain-name", "data": "b.test"}]})],
        **{
            "option-data": [
                {"name": "domain-name", "never-send": True},
                {"name": "ntp-servers", "data": "192.0.2.2", "always-send": True},
            ]
        },
    )
    assert scope.options == {"ntp-servers": "192.0.2.2"}
    # A pool's own value of a basic option is the one Kea gives its clients.
    assert scope.pools[0].options == {"domain-name": "b.test"}
    assert "never-send" in text and "always-send" in text


def test_a_pool_keeps_its_own_options() -> None:
    _, scope, _ = _one(
        pools=[_pool(10, 20, **{"option-data": [{"code": 66, "data": "voice.example.com"}]})]
    )
    assert scope.pools[0].options == {"tftp-server-name": "voice.example.com"}


# ── reservations, prefix pools, relay, the top of the file (#6667) ───


@pytest.mark.parametrize(
    ("flags", "kept"),
    [
        ({"reservations-global": True}, True),
        ({}, False),
        ({"reservations-global": False}, False),
    ],
    ids=["on", "default-off", "off"],
)
def test_a_global_reservation_goes_to_the_subnet_that_holds_it(
    flags: dict[str, Any], kept: bool
) -> None:
    reservation = {"hw-address": "02:00:00:00:0d:05", "ip-address": "198.51.100.205"}
    preview = _parse(
        {**flags, "reservations": [reservation], "subnet4": [{"subnet": _NET}]},
    )
    assert [r.ip_address for r in preview.scopes[0].reservations] == (
        ["198.51.100.205"] if kept else []
    )
    assert "global reservation" in "\n".join(preview.warnings).lower()


def test_a_global_reservation_without_a_subnet_or_an_address_is_named() -> None:
    preview = _parse(
        {
            "reservations-global": True,
            "reservations": [
                {"hw-address": "02:00:00:00:00:01", "ip-address": "203.0.113.1"},
                {"hw-address": "02:00:00:00:00:02", "hostname": "h"},
            ],
            "subnet4": [{"subnet": _NET}],
        }
    )
    text = "\n".join(preview.warnings)
    assert preview.scopes[0].reservations == []
    assert "203.0.113.1" in text and "02:00:00:00:00:02" in text


def test_a_reservation_in_drop_is_a_mac_block() -> None:
    preview, scope, text = _one(
        reservations=[{"hw-address": "02:00:00:00:00:06", "client-classes": ["DROP"]}]
    )
    assert [b.mac_address for b in preview.mac_blocks] == ["02:00:00:00:00:06"]
    assert scope.reservations == [] and "MAC block" in text


def test_a_drop_class_of_mac_addresses_is_a_mac_block() -> None:
    test = "hexstring(pkt4.mac, ':') == '02:00:00:00:00:06'"
    preview, scope, _ = _one(
        {"client-classes": [{"name": "DROP", "test": test}]}, pools=[_pool(10, 20)]
    )
    assert [b.mac_address for b in preview.mac_blocks] == ["02:00:00:00:00:06"]
    assert len(scope.pools) == 1
    assert preview.client_classes[0].supported is False


def test_a_drop_class_with_another_rule_leaves_the_pools_out() -> None:
    preview, scope, text = _one(
        {"client-classes": [{"name": "DROP", "test": "option[60].exists"}]},
        pools=[_pool(10, 20)],
    )
    assert scope.pools == [] and preview.mac_blocks == []
    assert "'DROP' refuses clients" in text


def test_a_dhcpv6_reservation_by_duid_and_the_prefix_pools() -> None:
    _, scope, text = _one(
        family="Dhcp6",
        reservations=[{"duid": "00:03:00:01:02:00:00:00:0f:01", "ip-addresses": ["2001:db8:1::f"]}],
        **{
            "pd-pools": [
                {
                    "prefix": "2001:db8:8::",
                    "prefix-len": 48,
                    "delegated-len": 56,
                    "excluded-prefix": "2001:db8:8:0:8000::",
                    "excluded-prefix-len": 72,
                },
                {"prefix": "2001:db8:9::", "prefix-len": 48, "delegated-len": 40},
            ]
        },
    )
    assert [(r.duid, r.mac_address) for r in scope.reservations] == [
        ("00:03:00:01:02:00:00:00:0f:01", None)
    ]
    (pool,) = scope.pools
    assert (pool.pool_type, pool.pd_prefix, pool.delegated_length, pool.excluded_prefix) == (
        "pd",
        "2001:db8:8::/48",
        56,
        "2001:db8:8:0:8000::/72",
    )
    assert "2001:db8:9::" in text


def test_a_relay_and_the_general_lease_limits_are_kept() -> None:
    _, scope, _ = _one(
        {"min-valid-lifetime": 600, "max-valid-lifetime": 7200},
        relay={"ip-addresses": ["198.51.100.1"]},
    )
    assert scope.relay_addresses == ["198.51.100.1"]
    assert (scope.min_lease_time, scope.max_lease_time) == (600, 7200)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("next-server", "192.0.2.9"),
        ("boot-file-name", "pxelinux.0"),
        ("server-hostname", "boot.example.com"),
        ("authoritative", True),
        ("match-client-id", False),
        ("preferred-lifetime", 3000),
        ("rapid-commit", True),
        ("hosts-databases", [{"type": "mysql"}]),
    ],
    ids=lambda v: v if isinstance(v, str) and "." not in v else "",
)
def test_a_setting_of_the_top_of_the_file_is_named(key: str, value: Any) -> None:
    preview, _, _ = _one({key: value})
    assert key in "\n".join(preview.warnings)


def test_what_kea_writes_for_an_unset_setting_is_not_named() -> None:
    preview, _, _ = _one(
        {
            "next-server": "0.0.0.0",
            "boot-file-name": "",
            "authoritative": False,
            "match-client-id": True,
            "stash-agent-options": False,
        }
    )
    assert preview.warnings[1:] == [] and "not carry" not in "\n".join(preview.warnings)


# ── odd and large files ──────────────────────────────────────────────


@pytest.mark.parametrize(
    "block",
    [
        {"option-data": "x", "client-classes": {"a": 1}, "reservations": 7},
        {"option-data": [None, 3, {"name": "routers", "data": {"a": []}}, {"code": "x"}]},
        {"client-classes": [None, {"name": 5, "test": ["x"], "option-data": 5}]},
        {"valid-lifetime": "abc", "min-valid-lifetime": [1], "shared-networks": "x"},
        {"valid-lifetime": 1e999},
    ],
    ids=["not-lists", "bad-options", "bad-classes", "bad-lifetimes", "infinite"],
)
def test_odd_shapes_are_noted_not_raised(block: dict[str, Any]) -> None:
    _one(
        block,
        pools="x",
        reservations=[{"hw-address": 5, "ip-address": []}, "y"],
        relay=["x"],
    )


@pytest.mark.parametrize(
    "data",
    [
        b'{"subnet4":' + b"[" * 100_000 + b"]" * 100_000 + b"}",
        b'{"subnet4": [{"subnet": "198.51.100.0/24", "user-context": '
        + b'{"a":' * 200
        + b"1"
        + b"}" * 200
        + b"}]}",
    ],
    ids=["past-the-parser", "past-the-limit"],
)
def test_a_deeply_nested_file_is_refused(data: bytes) -> None:
    with pytest.raises(KeaImportError):
        parse_kea_config(data)


def test_strings_no_database_takes_are_cleaned() -> None:
    preview = parse_kea_config(
        b'{"subnet4": [{"subnet": "198.51.100.0/24", "comment": "a\\u0000b\\ud800"}]}'
    )
    assert preview.scopes[0].name == "ab?"


def test_the_notes_of_a_large_file_are_bounded() -> None:
    preview, scope, _ = _one(
        reservations=[{"circuit-id": f"{i:04x}"} for i in range(3000)],
        **{
            "option-data": [
                {"code": 3, "data": "x", "client-classes": [f"c{i}"]} for i in range(3000)
            ]
        },
    )
    assert len(scope.parse_warnings) < 100


# ── preview → commit ─────────────────────────────────────────────────


async def _estate(db: AsyncSession) -> dict[str, Any]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="T",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    group = DHCPServerGroup(name=f"g-{uuid.uuid4().hex[:6]}", description="")
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:6]}", description="")
    db.add_all([user, group, space])
    await db.flush()
    block = IPBlock(space_id=space.id, network="198.51.100.0/22", name="b")
    db.add(block)
    await db.commit()
    return {
        "h": {"Authorization": f"Bearer {create_access_token(str(user.id))}"},
        "group": str(group.id),
        "space": str(space.id),
        "block": str(block.id),
    }


async def _import(
    client: AsyncClient, env: dict[str, Any], block: dict[str, Any], action: str = "skip"
) -> tuple[dict[str, Any], dict[str, Any]]:
    resp = await client.post(
        "/api/v1/dhcp/import/kea/preview",
        headers=env["h"],
        files={"file": ("kea.conf", json.dumps({"Dhcp4": block}).encode(), "application/json")},
        data={"target_group_id": env["group"], "ipam_space_id": env["space"]},
    )
    assert resp.status_code == 200, resp.text
    plan = resp.json()
    resp = await client.post(
        "/api/v1/dhcp/import/kea/commit",
        headers=env["h"],
        json={
            "target_group_id": env["group"],
            "ipam_space_id": env["space"],
            "ipam_block_id": env["block"],
            "plan": plan,
            "conflict_actions": {s["subnet_cidr"]: {"action": action} for s in plan["scopes"]},
        },
    )
    assert resp.status_code == 200, resp.text
    result = resp.json()
    assert result["total_scopes_failed"] == 0, result
    return plan, result


async def _all(db: AsyncSession, model: Any) -> list[Any]:
    return list(await db.scalars(select(model).execution_options(populate_existing=True)))


def _issue_file(**subnet: Any) -> dict[str, Any]:
    """The file of #6667."""
    return {
        "valid-lifetime": 7200,
        "next-server": "192.0.2.9",
        "client-classes": [_PHONES, _LAPTOPS],
        "reservations-global": True,
        "reservations": [{"hw-address": "02:00:00:00:0d:05", "ip-address": "198.51.100.205"}],
        "subnet4": [
            {
                "subnet": _NET,
                "option-data": [{"code": 3, "data": "198.51.100.1"}],
                "pools": [
                    _pool(
                        10,
                        49,
                        **{
                            "client-classes": ["phones"],
                            "option-data": [
                                {"name": "tftp-server-name", "data": "voice.example.com"}
                            ],
                        },
                    ),
                    _pool(100, 149, **{"client-classes": ["laptops"]}),
                ],
                **subnet,
            }
        ],
    }


@pytest.mark.asyncio
async def test_commit_stores_the_limits_options_reservation_and_relay(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    block = _issue_file(relay={"ip-addresses": ["198.51.100.2", "2001:db8::1"]})
    plan, _ = await _import(client, env, block)
    assert any("2001:db8::1" in w for w in plan["warnings"])
    (scope,) = await _all(db_session, DHCPScope)
    assert scope.options == {"routers": "198.51.100.1"}
    assert scope.relay_addresses == ["198.51.100.2"]
    pools = {str(p.start_ip): p for p in await _all(db_session, DHCPPool)}
    assert {ip: (p.class_restriction, p.options_override) for ip, p in pools.items()} == {
        "198.51.100.10": ("phones", {"tftp-server-name": "voice.example.com"}),
        "198.51.100.100": ("laptops", None),
    }
    (static,) = await _all(db_session, DHCPStaticAssignment)
    assert str(static.ip_address) == "198.51.100.205"


@pytest.mark.asyncio
async def test_overwrite_takes_the_files_relay_and_keeps_one_it_does_not_state(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    await _import(client, env, _issue_file(relay={"ip-addresses": ["198.51.100.2"]}))
    plan, _ = await _import(
        client, env, _issue_file(relay={"ip-addresses": ["198.51.100.3"]}), "overwrite"
    )
    assert "Relay agents: 198.51.100.2 becomes 198.51.100.3." in (
        plan["conflicts"][0]["overwrite_changes"]
    )
    (scope,) = await _all(db_session, DHCPScope)
    assert scope.relay_addresses == ["198.51.100.3"]
    await _import(client, env, _issue_file(), "overwrite")
    (scope,) = await _all(db_session, DHCPScope)
    assert scope.relay_addresses == ["198.51.100.3"]


@pytest.mark.asyncio
async def test_the_preview_names_a_code_the_group_cannot_be_given(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    plan, result = await _import(
        client,
        env,
        {"subnet4": [{"subnet": _NET, "option-data": [{"code": 7, "data": "192.0.2.7"}]}]},
    )
    assert any(w.startswith("On commit:") and "code:7" in w for w in plan["warnings"])
    assert not any(w.startswith("On commit:") for w in result["warnings"])


@pytest.mark.asyncio
async def test_commit_blocks_the_refused_client(
    db_session: AsyncSession, client: AsyncClient
) -> None:
    env = await _estate(db_session)
    refused = {"hw-address": "02:00:00:00:00:06", "client-classes": ["DROP"]}
    await _import(client, env, {"subnet4": [{"subnet": _NET, "reservations": [refused]}]})
    assert [str(b.mac_address) for b in await _all(db_session, DHCPMACBlock)] == [
        "02:00:00:00:00:06"
    ]


# ── never-send as Kea 3.2.1 treats it (#6673) ────────────────────────


def _o(name: str, data: str | None = None, **extra: Any) -> dict[str, Any]:
    return {"name": name, **({} if data is None else {"data": data}), **extra}


_BASIC = [("routers", "routers"), ("domain-name-servers", "dns-servers")]


@pytest.mark.parametrize(("wire", "key"), _BASIC, ids=["routers", "dns"])
@pytest.mark.parametrize("level", ["top", "subnet", "pool", "reservation"])
def test_never_send_with_data_keeps_an_option_kea_sends_all_the_same(
    wire: str, key: str, level: str
) -> None:
    option = _o(wire, "198.51.100.7", **{"never-send": True})
    subnet: dict[str, Any] = {"subnet": _NET, "pools": [_pool(10, 20)]}
    block: dict[str, Any] = {}
    if level == "top":
        block["option-data"] = [option]
    elif level == "subnet":
        subnet["option-data"] = [option]
    elif level == "pool":
        subnet["pools"] = [_pool(10, 20, **{"option-data": [option]})]
    else:
        host = {"hw-address": "02:00:00:00:00:01", "ip-address": "198.51.100.5"}
        subnet["reservations"] = [{**host, "option-data": [option]}]
    preview, scope, lines = _one(block, **subnet)
    held = {
        "top": lambda: scope.options,
        "subnet": lambda: scope.options,
        "pool": lambda: scope.pools[0].options,
        "reservation": lambda: scope.reservations[0].options,
    }[level]()
    assert held[key] in ("198.51.100.7", ["198.51.100.7"])
    assert "sends it all the same" in lines


def test_the_first_entry_of_a_basic_option_answers() -> None:
    _, scope, _ = _one(
        **{
            "option-data": [
                _o("routers", "198.51.100.1"),
                _o("routers", "198.51.100.2", **{"never-send": True}),
                _o("routers", **{"never-send": True}),
            ]
        }
    )
    assert scope.options == {"routers": "198.51.100.1"}


@pytest.mark.parametrize("level", ["subnet", "network"])
def test_an_empty_never_send_shadows_only_the_levels_above(level: str) -> None:
    block: dict[str, Any] = {"option-data": [_o("routers", "198.51.100.1")]}
    empty = [_o("routers", **{"never-send": True})]
    subnet: dict[str, Any] = {"subnet": _NET}
    if level == "subnet":
        subnet["option-data"] = empty
        preview = _parse({**block, "subnet4": [subnet]})
    else:
        preview = _parse(
            {**block, "shared-networks": [{"name": "n", "option-data": empty, "subnet4": [subnet]}]}
        )
    assert "routers" not in preview.scopes[0].options
    # ... and a level below it with a value of its own still gives that value.
    preview = _parse(
        {
            "option-data": [_o("routers", **{"never-send": True})],
            "subnet4": [{"subnet": _NET, "option-data": [_o("routers", "198.51.100.9")]}],
        }
    )
    assert preview.scopes[0].options == {"routers": "198.51.100.9"}


def test_never_send_still_takes_out_any_other_option() -> None:
    _, scope, _ = _one(
        {"option-data": [_o("ntp-servers", "198.51.100.7", **{"never-send": True})]},
        **{"option-data": [_o("ntp-servers", "198.51.100.8")]},
    )
    assert scope.options == {}


def test_a_tagged_never_send_of_a_basic_option_is_not_everyones_value() -> None:
    tagged = _o("routers", "198.51.100.2", **{"never-send": True, "client-classes": ["phones"]})
    _, scope, _ = _one(
        {"client-classes": [_PHONES]},
        **{"option-data": [tagged, _o("routers", "198.51.100.1")]},
    )
    assert scope.options == {"routers": "198.51.100.1"}


def test_dhcpv6_honours_never_send_for_its_dns_servers() -> None:
    _, scope, _ = _one(
        family="Dhcp6",
        **{"option-data": [_o("dns-servers", "2001:db8::53", **{"never-send": True})]},
    )
    assert scope.options == {}


# ── other limits ─────────────────────────────────────────────────────


def test_a_class_list_too_long_to_compare_leaves_the_pool_out() -> None:
    names = [f"c{i}" for i in range(20_000)]
    _, scope, lines = _one(pools=[_pool(10, 20)], **{"client-classes": names})
    assert scope.pools == []
    assert "too long list" in lines


@pytest.mark.parametrize(
    "reservation",
    [
        {"hw-address": "02:00:00:00:00:01", "hostname": "marked"},
        {"circuit-id": "01:02", "ip-address": "198.51.100.5"},
    ],
    ids=["no-address", "circuit-id"],
)
def test_an_unknown_clients_pool_beside_a_lost_reservation_is_named(
    reservation: dict[str, Any],
) -> None:
    pools = [_pool(10, 20, **{"client-classes": ["UNKNOWN"]})]
    _, _, lines = _one(pools=pools, reservations=[reservation])
    assert "was known to Kea and can use them here" in lines
    _, _, lines = _one({"reservations-global": True, "reservations": [reservation]}, pools=pools)
    assert "is unknown here and can use them" in lines


def test_a_drop_template_class_leaves_the_pools_out() -> None:
    drop = {"name": "DROP", "template-test": "option[60].hex"}
    preview, scope, lines = _one({"client-classes": [drop]}, pools=[_pool(10, 20)])
    assert scope.pools == []
    assert "still answered" in str(preview.client_classes[0].warning)


def test_a_pool_of_a_template_classes_subclass_says_it_serves_nobody() -> None:
    template = {"name": "v", "template-test": "option[60].text"}
    pools = [_pool(10, 20, **{"client-classes": ["SPAWN_v_phone"]})]
    _, scope, lines = _one({"client-classes": [template]}, pools=pools)
    assert _limits(scope) == [("10", "SPAWN_v_phone")]
    assert "no client gets an address from it" in lines


@pytest.mark.asyncio
async def test_the_kea_preview_parses_off_the_event_loop(
    db_session: AsyncSession, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = await _estate(db_session)
    threads: list[threading.Thread] = []

    def watched(data: bytes) -> ImportPreview:
        threads.append(threading.current_thread())
        return parse_kea_config(data)

    monkeypatch.setattr(import_router, "parse_kea_config", watched)
    await _import(client, env, {"subnet4": [{"subnet": _NET}]})
    assert threads and threads[0] is not threading.main_thread()


# ── a block the group keeps switched off ─────────────────────────────


@pytest.mark.parametrize("state", ["disabled", "expired"])
@pytest.mark.parametrize("source", ["kea", "isc"])
@pytest.mark.asyncio
async def test_a_switched_off_block_is_not_promised(
    db_session: AsyncSession, client: AsyncClient, source: str, state: str
) -> None:
    env = await _estate(db_session)
    mac = "02:00:00:00:00:06"
    past = datetime.now(UTC) - timedelta(days=1)
    db_session.add(
        DHCPMACBlock(
            group_id=uuid.UUID(env["group"]),
            mac_address=mac,
            enabled=state != "disabled",
            expires_at=past if state == "expired" else None,
        )
    )
    await db_session.commit()
    if source == "kea":
        refused = {"hw-address": mac, "client-classes": ["DROP"]}
        text = json.dumps({"Dhcp4": {"subnet4": [{"subnet": _NET, "reservations": [refused]}]}})
    else:
        text = (
            "subnet 198.51.100.0 netmask 255.255.255.0 { "
            f"host h {{ hardware ethernet {mac}; deny booting; }} }}"
        )
    resp = await client.post(
        f"/api/v1/dhcp/import/{source}/preview",
        headers=env["h"],
        files={"file": ("dhcp.conf", text.encode(), "text/plain")},
        data={"target_group_id": env["group"], "ipam_space_id": env["space"]},
    )
    assert resp.status_code == 200, resp.text
    plan = resp.json()
    assert [(b["mac_address"], b["kept_off"]) for b in plan["mac_blocks"]] == [(mac, True)]
    lines = plan["warnings"] + plan["scopes"][0]["parse_warnings"]
    scope_notes = " ".join(plan["scopes"][0]["parse_warnings"])
    assert "that client is answered" in scope_notes, scope_notes
    # No line promises a block without saying this client is not blocked.
    for line in lines:
        if "server group's MAC blocklist" in line or "imported as" in line:
            assert f"Not for {mac}" in line, line


def test_the_dhcpv6_default_of_a_saved_configuration_is_not_named() -> None:
    _, _, lines = _one({"allow-address-registration": True}, family="Dhcp6")
    assert "allow-address-registration" not in lines
