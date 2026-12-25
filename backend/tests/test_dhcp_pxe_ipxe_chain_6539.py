"""A PXE rule of the kind ``ipxe_chain`` answers iPXE and nobody else (#6539).

It used to be rendered like a first-stage rule, so iPXE was handed its own
binary again, or the firmware the script's URL.
"""

from __future__ import annotations

import json
import uuid

import pytest
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dhcp.pxe_profiles import ArchMatchInput, _reject_duplicate_selectors
from app.drivers.dhcp.base import IPXE_USER_CLASS_TEST
from app.drivers.dhcp.kea import KeaDriver
from app.models.dhcp import DHCPPXEArchMatch, DHCPPXEProfile, DHCPScope
from app.services.dhcp.agent_bundle import wire_bundle
from app.services.dhcp.config_bundle import _build_pxe_match_expression, build_config_bundle
from tests.test_dhcp_phone_profiles import _make_group_server_scope

VENDOR = "substring(option[60].hex,0,9)=='PXEClient'"


@pytest.mark.parametrize("vendor", [None, "", "iPXE", "ipxe", " iPXE "])
def test_a_chain_rule_tests_the_user_class_not_an_ipxe_vendor_class(vendor: str | None) -> None:
    assert _build_pxe_match_expression(vendor, None, "ipxe_chain") == IPXE_USER_CLASS_TEST


def test_a_chain_rule_keeps_its_vendor_class_and_architecture() -> None:
    assert _build_pxe_match_expression("PXEClient", [7], "ipxe_chain") == (
        f"{IPXE_USER_CLASS_TEST} and {VENDOR} and option[93].hex == 0x0007"
    )


def test_a_first_stage_rule_s_test_is_unchanged() -> None:
    assert _build_pxe_match_expression("PXEClient", None) == VENDOR
    assert "iPXE" in _build_pxe_match_expression("iPXE", None)


def _row(kind: str, vendor: str | None, arch: list[int], priority: int = 100) -> ArchMatchInput:
    return ArchMatchInput(
        priority=priority,
        match_kind=kind,
        vendor_class_match=vendor,
        arch_codes=arch,
        boot_filename="x",
    )


def test_a_first_stage_and_a_chain_rule_for_one_architecture_are_accepted() -> None:
    _reject_duplicate_selectors(
        [_row("first_stage", "PXEClient", [7]), _row("ipxe_chain", "PXEClient", [7])]
    )


@pytest.mark.parametrize(
    "rows",
    [
        [_row("first_stage", "PXEClient", [7], 1), _row("first_stage", "PXEClient", [7], 2)],
        # The two spellings render the same test.
        [_row("ipxe_chain", "iPXE", [], 1), _row("ipxe_chain", None, [], 2)],
    ],
)
def test_two_rules_selecting_the_same_clients_are_still_refused(
    rows: list[ArchMatchInput],
) -> None:
    with pytest.raises(HTTPException) as exc:
        _reject_duplicate_selectors(rows)
    assert exc.value.status_code == 422


async def _bundle(db: AsyncSession, *rules: tuple[int, str, str]):
    grp, srv, scope = await _make_group_server_scope(db)
    profile = DHCPPXEProfile(
        group_id=grp.id, name=f"p-{uuid.uuid4().hex[:6]}", next_server="192.0.2.1"
    )
    db.add(profile)
    await db.flush()
    for priority, kind, boot in rules:
        db.add(
            DHCPPXEArchMatch(
                profile_id=profile.id,
                priority=priority,
                match_kind=kind,
                vendor_class_match="PXEClient",
                boot_filename=boot,
            )
        )
    stored = await db.get(DHCPScope, scope.id)
    assert stored is not None
    stored.pxe_profile_id = profile.id
    await db.flush()
    return await build_config_bundle(db, srv)


async def test_chain_rules_come_first_and_the_first_stage_rules_leave_ipxe_out(
    db_session: AsyncSession,
) -> None:
    bundle = await _bundle(
        db_session, (10, "first_stage", "fw.efi"), (30, "ipxe_chain", "http://h/menu")
    )

    chain, first = bundle.pxe_classes
    assert (chain.boot_file_name, chain.excludes_ipxe) == ("http://h/menu", False)
    assert (first.boot_file_name, first.excludes_ipxe) == ("fw.efi", True)
    (scope,) = bundle.scopes
    assert scope.pxe_class_names == (chain.name, first.name)

    wire = wire_bundle(bundle)["pxe_classes"]
    assert "excludes_ipxe" not in wire[0]
    assert wire[1]["excludes_ipxe"] is True

    classes = {
        c["name"]: c
        for c in json.loads(KeaDriver().render_config(bundle))["Dhcp4"]["client-classes"]
    }
    assert classes[f"{first.name}-boot"]["test"] == (
        f"member('{first.name}') and not ({IPXE_USER_CLASS_TEST})"
    )
    assert classes[first.name]["test"] == VENDOR


async def test_a_profile_without_a_chain_rule_is_as_before(db_session: AsyncSession) -> None:
    bundle = await _bundle(db_session, (20, "first_stage", "b"), (10, "first_stage", "a"))

    assert [p.boot_file_name for p in bundle.pxe_classes] == ["a", "b"]
    assert not any(p.excludes_ipxe for p in bundle.pxe_classes)
    assert all("excludes_ipxe" not in p for p in wire_bundle(bundle)["pxe_classes"])
