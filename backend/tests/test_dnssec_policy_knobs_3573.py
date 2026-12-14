"""More ``dnssec-policy`` knobs: CSK, signature timing, CDS / CDNSKEY (#3573).

The API stores and validates them (BIND's cross-field rules, measured against
named-checkconf 9.20.30, are 422s, not a rejected named.conf), a key_mode
switch on a policy in use needs an explicit confirmation, the bundle ships
only the knobs in force, and an untouched policy ships and renders as before.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.drivers.dns.base import ServerOptions
from app.drivers.dns.bind9 import BIND9Driver
from app.models.auth import User
from app.models.dns import DNSSECPolicy, DNSServer, DNSZone
from app.services.dns.named_conf_validation import effective_policy_knobs, policy_problems
from tests.test_dnssec_bind9 import _admin, _group_with_driver, _zone_row

URL = "/api/v1/dns/dnssec-policies"


def _name() -> str:
    return f"k-{uuid.uuid4().hex[:8]}"


async def _h(db: AsyncSession) -> dict[str, str]:
    return {"Authorization": f"Bearer {await _admin(db)}"}


async def _signed_policy(db: AsyncSession, **cols: object) -> tuple[DNSServer, DNSSECPolicy]:
    grp = await _group_with_driver(db, "bind9")
    server = (await db.execute(select(DNSServer).where(DNSServer.group_id == grp.id))).scalar_one()
    pol = DNSSECPolicy(name=_name(), **cols)
    db.add(pol)
    await db.flush()
    zone = await _zone_row(db, grp)
    zone.dnssec_enabled = True
    zone.dnssec_policy_id = pol.id
    await db.commit()
    return server, pol


# ── API: store + validate ───────────────────────────────────────────────


async def test_create_stores_every_knob(client: AsyncClient, db_session: AsyncSession) -> None:
    h = await _h(db_session)
    body = {
        "name": _name(),
        "key_mode": "csk",
        "csk_lifetime_days": 365,
        "signatures_validity_days": 14,
        "signatures_validity_dnskey_days": 14,
        "signatures_refresh_days": 5,
        "dnskey_ttl_seconds": 3600,
        "max_zone_ttl_seconds": 86400,
        "publish_safety_hours": 1,
        "retire_safety_hours": 1,
        "purge_keys_days": 90,
        "cdnskey": True,
        "cds_digest_types": ["SHA-384", "sha-256", "sha-256"],
    }
    r = await client.post(URL, headers=h, json=body)
    assert r.status_code == 201, r.text
    got = r.json()
    assert got["cds_digest_types"] == ["sha-256", "sha-384"]
    for k, v in body.items():
        if k != "cds_digest_types":
            assert got[k] == v, k
    listed = [p for p in (await client.get(URL, headers=h)).json() if p["id"] == got["id"]]
    assert listed[0]["key_mode"] == "csk"


async def test_defaults_leave_every_knob_unset(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    r = await client.post(URL, headers=await _h(db_session), json={"name": _name()})
    assert r.status_code == 201, r.text
    got = r.json()
    assert got["key_mode"] == "split" and got["csk_lifetime_days"] == 0
    for k in (
        "signatures_validity_days",
        "signatures_validity_dnskey_days",
        "signatures_refresh_days",
        "dnskey_ttl_seconds",
        "max_zone_ttl_seconds",
        "publish_safety_hours",
        "retire_safety_hours",
        "purge_keys_days",
        "cdnskey",
        "cds_digest_types",
    ):
        assert got[k] is None, k


@pytest.mark.parametrize(
    "body",
    [
        {"key_mode": "triple"},
        {"csk_lifetime_days": 5},
        {"csk_lifetime_days": -1},
        {"signatures_validity_days": 1},
        {"signatures_validity_days": 99999},
        {"signatures_refresh_days": 0},
        {"dnskey_ttl_seconds": 0},
        {"max_zone_ttl_seconds": 2**31},
        {"publish_safety_hours": -1},
        {"purge_keys_days": -1},
        {"cds_digest_types": ["sha-512"]},
        {"cds_digest_types": ["sha-256; };"]},
        # signatures-refresh must stay under 90% of the validities (BIND's
        # defaults count for the one left unset: validity 14d, refresh 5d).
        {"signatures_refresh_days": 14},
        {"signatures_validity_days": 5},
        {"signatures_validity_days": 20, "signatures_refresh_days": 19},
        {"signatures_validity_dnskey_days": 2, "signatures_refresh_days": 5},
        # a key that expires before its rollover can finish
        {"zsk_lifetime_days": 11, "signatures_refresh_days": 3},
        {"zsk_lifetime_days": 30, "signatures_validity_days": 29},
        {"ksk_lifetime_days": 30, "retire_safety_hours": 720},
        {"key_mode": "csk", "csk_lifetime_days": 11, "max_zone_ttl_seconds": 86400},
    ],
)
async def test_create_refuses_what_bind_refuses(
    client: AsyncClient, db_session: AsyncSession, body: dict
) -> None:
    r = await client.post(URL, headers=await _h(db_session), json={"name": _name(), **body})
    assert r.status_code == 422, (body, r.text)


async def test_update_validates_the_merged_policy_and_can_clear(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _h(db_session)
    r = await client.post(
        URL,
        headers=h,
        json={
            "name": _name(),
            "signatures_validity_days": 30,
            "signatures_validity_dnskey_days": 30,
        },
    )
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    # Refresh 28d is under no 90% of the stored 30d validity (27d).
    r = await client.put(f"{URL}/{pid}", headers=h, json={"signatures_refresh_days": 28})
    assert r.status_code == 422, r.text
    r = await client.put(f"{URL}/{pid}", headers=h, json={"signatures_refresh_days": 20})
    assert r.status_code == 200 and r.json()["signatures_refresh_days"] == 20
    # Shrinking the validity under the stored refresh is refused too.
    r = await client.put(f"{URL}/{pid}", headers=h, json={"signatures_validity_days": 10})
    assert r.status_code == 422, r.text
    # An explicit null clears a knob; an omitted one is left alone.
    r = await client.put(
        f"{URL}/{pid}", headers=h, json={"signatures_refresh_days": None, "cdnskey": False}
    )
    assert r.status_code == 200, r.text
    assert r.json()["signatures_refresh_days"] is None
    assert r.json()["signatures_validity_days"] == 30 and r.json()["cdnskey"] is False


# ── API: the key_mode switch rolls keys, so it needs a confirmation ─────


async def test_key_mode_switch_with_zones_needs_confirmation(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _h(db_session)
    _, pol = await _signed_policy(db_session)
    r = await client.put(f"{URL}/{pol.id}", headers=h, json={"key_mode": "csk"})
    assert r.status_code == 409, r.text
    assert "rolls the signing keys" in r.text and "confirm_rollover" in r.text
    await db_session.refresh(pol)
    assert pol.key_mode == "split"

    r = await client.put(
        f"{URL}/{pol.id}", headers=h, json={"key_mode": "csk", "confirm_rollover": True}
    )
    assert r.status_code == 200, r.text
    assert r.json()["key_mode"] == "csk"
    # Setting the mode it already has is not a switch.
    r = await client.put(f"{URL}/{pol.id}", headers=h, json={"key_mode": "csk"})
    assert r.status_code == 200, r.text


async def test_key_mode_switch_without_zones_needs_no_confirmation(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _h(db_session)
    r = await client.post(URL, headers=h, json={"name": _name()})
    r = await client.put(f"{URL}/{r.json()['id']}", headers=h, json={"key_mode": "csk"})
    assert r.status_code == 200 and r.json()["key_mode"] == "csk"


async def test_trashed_zone_does_not_hold_the_switch(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _h(db_session)
    _, pol = await _signed_policy(db_session)
    zone = (
        await db_session.execute(select(DNSZone).where(DNSZone.dnssec_policy_id == pol.id))
    ).scalar_one()
    zone.deleted_at = datetime.now(UTC)
    await db_session.commit()
    r = await client.put(f"{URL}/{pol.id}", headers=h, json={"key_mode": "csk"})
    assert r.status_code == 200, r.text


async def test_policy_routes_are_superadmin_only(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Plain",
        hashed_password=hash_password("x"),
        is_superadmin=False,
    )
    db_session.add(user)
    await db_session.flush()
    h = {"Authorization": f"Bearer {create_access_token(str(user.id))}"}
    r = await client.post(URL, headers=h, json={"name": _name(), "key_mode": "csk"})
    assert r.status_code == 403, r.text


# ── Bundle + control-plane render ───────────────────────────────────────


async def test_bundle_ships_only_the_knobs_in_force(db_session: AsyncSession) -> None:
    from app.services.dns.agent_config import render_bundle_body

    server, pol = await _signed_policy(db_session)
    plain = await render_bundle_body(db_session, server)
    (p,) = [p for p in plain.body["dnssec_policies"] if p["name"] == pol.name]
    assert set(p) == {
        "name",
        "algorithm",
        "ksk_lifetime_days",
        "zsk_lifetime_days",
        "nsec3",
        "nsec3_iterations",
        "nsec3_salt_length",
        "nsec3_optout",
    }

    pol.key_mode, pol.csk_lifetime_days = "csk", 400
    pol.purge_keys_days, pol.cdnskey = 30, True
    pol.cds_digest_types = ["sha-256"]
    await db_session.commit()
    after = await render_bundle_body(db_session, server)
    (p,) = [p for p in after.body["dnssec_policies"] if p["name"] == pol.name]
    assert p["key_mode"] == "csk" and p["csk_lifetime_days"] == 400
    assert p["purge_keys_days"] == 30 and p["cdnskey"] is True
    assert p["cds_digest_types"] == ["sha-256"]
    assert "signatures_validity_days" not in p
    assert after.etag != plain.etag


async def test_stored_timings_bind_would_refuse_ship_without_them(
    db_session: AsyncSession,
) -> None:
    """A row restored from a backup (or saved before the check) must not take
    the group's whole named.conf down: its timing knobs are dropped."""
    from app.services.dns.agent_config import render_bundle_body

    server, pol = await _signed_policy(
        db_session, signatures_validity_days=5, signatures_refresh_days=5, purge_keys_days=30
    )
    body = (await render_bundle_body(db_session, server)).body
    (p,) = [p for p in body["dnssec_policies"] if p["name"] == pol.name]
    assert "signatures_validity_days" not in p and "signatures_refresh_days" not in p
    assert "purge_keys_days" not in p


async def test_control_plane_render_csk_and_knobs(db_session: AsyncSession) -> None:
    from app.services.dns.config_bundle import build_config_bundle

    server, _ = await _signed_policy(
        db_session,
        key_mode="csk",
        csk_lifetime_days=0,
        signatures_validity_days=20,
        signatures_refresh_days=10,
        max_zone_ttl_seconds=3600,
        publish_safety_hours=2,
        cdnskey=True,
        cds_digest_types=["sha-256", "sha-384"],
    )
    bundle = await build_config_bundle(db_session, server)
    out = BIND9Driver().render_server_config(server, ServerOptions(), bundle=bundle)
    assert "csk lifetime unlimited algorithm ecdsap256sha256;" in out
    assert "ksk lifetime" not in out and "zsk lifetime" not in out
    for line in (
        "signatures-validity 20d;",
        "signatures-refresh 10d;",
        "max-zone-ttl 3600;",
        "publish-safety 2h;",
        "cdnskey yes;",
        "cds-digest-types { sha-256; sha-384; };",
    ):
        assert line in out, line


async def test_control_plane_render_untouched_policy_is_unchanged(
    db_session: AsyncSession,
) -> None:
    from app.services.dns.config_bundle import build_config_bundle

    server, _ = await _signed_policy(db_session)
    bundle = await build_config_bundle(db_session, server)
    out = BIND9Driver().render_server_config(server, ServerOptions(), bundle=bundle)
    assert "ksk lifetime unlimited algorithm ecdsap256sha256;" in out
    for needle in ("csk", "signatures-", "dnskey-ttl", "purge-keys", "cdnskey", "cds-"):
        assert needle not in out, needle


# ── Pure validator ──────────────────────────────────────────────────────


def _ns(**kw: object) -> SimpleNamespace:
    base: dict[str, object] = dict(
        key_mode="split",
        ksk_lifetime_days=0,
        zsk_lifetime_days=90,
        csk_lifetime_days=0,
        signatures_validity_days=None,
        signatures_validity_dnskey_days=None,
        signatures_refresh_days=None,
        dnskey_ttl_seconds=None,
        max_zone_ttl_seconds=None,
        publish_safety_hours=None,
        retire_safety_hours=None,
        purge_keys_days=None,
        cdnskey=None,
        cds_digest_types=None,
    )
    return SimpleNamespace(**{**base, **kw})


def test_policy_without_timings_has_no_problems_even_with_short_keys() -> None:
    """BIND skips the rollover check for a policy with no timing set, so the
    existing 11-day ZSK floor stays the only rule there."""
    assert policy_problems(_ns(zsk_lifetime_days=11)) == []
    assert effective_policy_knobs("p", _ns(zsk_lifetime_days=11)) == {}


def test_knobs_ship_in_range_only_when_set() -> None:
    k = effective_policy_knobs("p", _ns(key_mode="csk", csk_lifetime_days=3, cdnskey=False))
    assert k == {"key_mode": "csk", "csk_lifetime_days": 11, "cdnskey": False}


async def test_policy_read_surfaces_dropped_timings(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """A stored row BIND would refuse ships without its timings; the read says so."""
    h = await _h(db_session)
    r = await client.post(URL, headers=h, json={"name": _name(), "signatures_validity_days": 20})
    assert r.status_code == 201, r.text
    assert r.json()["timing_warnings"] == []
    pol = (
        await db_session.execute(select(DNSSECPolicy).where(DNSSECPolicy.id == r.json()["id"]))
    ).scalar_one()
    pol.signatures_refresh_days = 19  # >= 90% of 20: stored past the API check
    await db_session.commit()
    rows = (await client.get(URL, headers=h)).json()
    got = next(x for x in rows if x["id"] == str(pol.id))
    assert got["timing_warnings"] and "90%" in got["timing_warnings"][0]
