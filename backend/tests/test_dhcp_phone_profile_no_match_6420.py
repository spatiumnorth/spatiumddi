"""A phone profile without an option 60 match answers its scopes' clients (#6420).

The dialog says an empty match means always, but the bundle rendered a class
with no ``test``, which Kea assigns to no packet. The bundle now lists such a
profile on the scopes it is attached to, and the renderer marks its options
class for those subnets alone.
"""

from __future__ import annotations

import json

from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dhcp.kea import KeaDriver
from app.models.dhcp import DHCPPhoneProfile, DHCPPhoneProfileScope
from app.services.dhcp import agent_bundle
from app.services.dhcp.class_refs import (
    is_builtin_or_generated,
    phone_class_name,
    reserved_name_reason,
)
from app.services.dhcp.config_bundle import build_config_bundle
from tests.test_dhcp_class_refs_scope_3388 import _second_scope
from tests.test_dhcp_phone_profiles import _make_group_server_scope


async def _profile(db: AsyncSession, scope, name: str, match: str | None) -> DHCPPhoneProfile:
    prof = DHCPPhoneProfile(
        group_id=scope.group_id,
        name=name,
        enabled=True,
        vendor_class_match=match,
        option_set=[{"code": 43, "value": "f104c0000214"}],
    )
    db.add(prof)
    await db.flush()
    db.add(DHCPPhoneProfileScope(profile_id=prof.id, scope_id=scope.id))
    return prof


async def test_a_profile_without_a_match_is_rendered_for_its_own_scopes(
    db_session: AsyncSession,
) -> None:
    _grp, srv, a = await _make_group_server_scope(db_session)
    await _second_scope(db_session, a, octet=23)
    always = await _profile(db_session, a, "cisco", None)
    matched = await _profile(db_session, a, "unifi", "ubnt")
    await db_session.commit()
    name = phone_class_name(always.id)

    bundle = await build_config_bundle(db_session, srv)
    doc = json.loads(KeaDriver().render_config(bundle))["Dhcp4"]

    classes = {c["name"]: c for c in doc["client-classes"]}
    assert classes[name] == {"name": name, "test": "member('ALL')"}
    options = classes[f"{name}-options"]
    assert options["only-in-additional-list"] is True
    assert options["option-data"]
    assert "test" in classes[phone_class_name(matched.id)]
    listed = sorted(s.get("evaluate-additional-classes", []) for s in doc["subnet4"])
    assert listed == [[], [f"{name}-options"]]

    wire = agent_bundle.wire_bundle(bundle)
    assert sorted(s["phone_class_names"] for s in wire["scopes"]) == [[], [name]]


async def test_attaching_to_another_scope_moves_the_etag(db_session: AsyncSession) -> None:
    """Only the attachment changes, not the class, so the scopes carry it."""
    _grp, srv, a = await _make_group_server_scope(db_session)
    b = await _second_scope(db_session, a, octet=23)
    prof = await _profile(db_session, a, "cisco", None)
    await db_session.commit()
    before = (await build_config_bundle(db_session, srv)).etag

    db_session.add(DHCPPhoneProfileScope(profile_id=prof.id, scope_id=b.id))
    await db_session.commit()

    assert (await build_config_bundle(db_session, srv)).etag != before


def test_both_names_of_a_profile_without_a_match_are_reserved() -> None:
    """An operator or imported class of either name made Kea refuse the whole
    configuration. Only the first may restrict a pool."""
    assert reserved_name_reason("voip-45f53e2d") is not None
    assert reserved_name_reason("voip-45f53e2d-options") is not None
    assert reserved_name_reason("voip-lobby-options") is None
    assert is_builtin_or_generated("voip-45f53e2d")
    assert not is_builtin_or_generated("voip-45f53e2d-options")
