"""Zone transfers are granted to the key the control plane signs with and to
the keys that ``allow-transfer`` names."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent.drivers.bind9 import Bind9Driver
from spatium_dns_agent.drivers.technitium import _zone_options_payload

_SECRET = "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MDE="
_SIGNER = "spatium-group"


def _key(name: str) -> dict[str, Any]:
    return {"name": name, "secret": _SECRET, "algorithm": "hmac-sha256"}


def _zone(name: str = "a.test.", **over: Any) -> dict[str, Any]:
    zone: dict[str, Any] = {
        "name": name,
        "type": "primary",
        "ttl": 3600,
        "serial": 1,
        "dynamic_update_enabled": False,
        "update_acl": [],
        "allow_transfer": None,
        "records": [],
    }
    zone.update(over)
    return zone


def _bundle(allow: list[str] | None = None, **over: Any) -> dict[str, Any]:
    bundle: dict[str, Any] = {
        "options": {
            "forwarders": [],
            "recursion_enabled": False,
            "allow_query": ["any"],
            "dnssec_validation": "no",
            "allow_transfer": ["none"] if allow is None else allow,
        },
        "tsig_keys": [_key(_SIGNER), _key("partner.example"), _key("writer")],
        "transfer_key_name": _SIGNER,
        "zones": [_zone()],
    }
    bundle.update(over)
    return bundle


def _clauses(tmp_path: Path, bundle: dict[str, Any]) -> list[str]:
    """Every ``allow-transfer`` statement of the rendered config, except the
    readiness zone's fixed ``none``."""
    Bind9Driver(state_dir=tmp_path).render(bundle)
    conf = (tmp_path / "rendered.new" / "named.conf").read_text()
    found = []
    for line in conf.splitlines():
        if "allow-query { localhost; }" in line:
            continue
        rest = line
        while "allow-transfer {" in rest:
            rest = rest[rest.index("allow-transfer {") :]
            end = rest.index("};") + 2
            found.append(rest[:end])
            rest = rest[end:]
    return found


_ONLY_SIGNER = f'allow-transfer {{ key "{_SIGNER}"; }};'


def test_the_options_clause_grants_only_the_signing_key(tmp_path: Path) -> None:
    assert _clauses(tmp_path, _bundle()) == [_ONLY_SIGNER]


@pytest.mark.parametrize(
    ("allow", "entries"),
    [
        (["none"], ""),
        (["192.0.2.10"], " 192.0.2.10;"),
        (["!key partner.example", "any"], " !key partner.example; any;"),
        (["key writer"], " key writer;"),
        # First match wins: nothing ahead of the list lets the named key in.
        (["!key writer", "key writer"], " !key writer; key writer;"),
        (["office"], " office;"),
    ],
)
def test_a_zones_own_list_adds_only_what_it_names(
    tmp_path: Path, allow: list[str], entries: str
) -> None:
    bundle = _bundle(zones=[_zone(allow_transfer=allow)])
    zone_clause = _clauses(tmp_path, bundle)[-1]
    assert zone_clause == f'allow-transfer {{ key "{_SIGNER}";{entries} }};'


def test_the_signing_key_gets_in_ahead_of_a_negation_of_it(tmp_path: Path) -> None:
    clause = _clauses(tmp_path, _bundle([f"!key {_SIGNER}", "any"]))[0]
    assert clause.index(f'key "{_SIGNER}";') < clause.index(f"!key {_SIGNER};")


def test_views_grant_their_keys_and_the_signing_key_only(tmp_path: Path) -> None:
    bundle = _bundle(
        views=[
            {"name": "inside", "match_clients": ["any"], "transfer_key": _key("spatium_xfr_1")}
        ],
        zones=[_zone(view_name="inside", allow_transfer=["192.0.2.10"])],
    )
    grants = f'key "{_SIGNER}"; key "spatium_xfr_1";'
    assert _clauses(tmp_path, bundle) == [
        f"allow-transfer {{ {grants} }};",
        f"allow-transfer {{ {grants} 192.0.2.10; }};",
    ]


def test_the_catalog_zone_grants_the_same(tmp_path: Path) -> None:
    catalog = {"mode": "producer", "zone_name": "catalog.test.", "members": []}
    bundle = _bundle(catalog=catalog)
    assert _clauses(tmp_path, bundle) == [_ONLY_SIGNER, _ONLY_SIGNER]
    conf = (tmp_path / "rendered.new" / "named.conf").read_text()
    assert f'allow-query {{ key "{_SIGNER}"; }};' in conf


def test_the_signing_key_is_matched_as_bind_reads_names(tmp_path: Path) -> None:
    bundle = _bundle(transfer_key_name="Writer.")
    assert _clauses(tmp_path, bundle) == ['allow-transfer { key "writer"; };']


def test_no_signing_key_grants_nobody(tmp_path: Path) -> None:
    assert _clauses(tmp_path, _bundle(transfer_key_name=None)) == ["allow-transfer { none; };"]


def test_a_bundle_without_the_field_grants_every_key_as_before(tmp_path: Path) -> None:
    bundle = _bundle()
    del bundle["transfer_key_name"]
    assert _clauses(tmp_path, bundle) == [
        f'allow-transfer {{ key "{_SIGNER}"; key "partner.example"; key "writer"; }};'
    ]


# ── Technitium ──────────────────────────────────────────────────────────

_ALL = ["partner.example", _SIGNER, "writer"]


@pytest.mark.parametrize(
    ("allow", "mode", "names"),
    [
        (["none"], "Allow", [_SIGNER]),
        ([], "Allow", [_SIGNER]),
        (["none", "10.0.0.0/8"], "Allow", [_SIGNER]),
        (["key writer"], "Allow", [_SIGNER, "writer"]),
        (["key missing"], "Allow", [_SIGNER]),
        # The list itself admits these clients; the keys are the second gate.
        (["any"], "Allow", _ALL),
        (["192.0.2.10"], "UseSpecifiedNetworkACL", _ALL),
    ],
)
def test_technitium_zone_keys(allow: list[str], mode: str, names: list[str]) -> None:
    payload = _zone_options_payload("Primary", _bundle(allow), _zone())
    assert payload["zoneTransfer"] == mode
    assert payload["zoneTransferTsigKeyNames"] == names


def test_technitium_zone_list_of_none_overrides_the_group() -> None:
    zone = _zone(allow_transfer=["none"])
    payload = _zone_options_payload("Primary", _bundle(["key writer"]), zone)
    assert payload["zoneTransferTsigKeyNames"] == [_SIGNER]


def test_technitium_without_a_signing_key_denies() -> None:
    payload = _zone_options_payload("Primary", _bundle(transfer_key_name=None), _zone())
    assert payload["zoneTransfer"] == "Deny"
    assert payload["zoneTransferTsigKeyNames"] == []


def test_technitium_bundle_without_the_field_grants_every_key() -> None:
    bundle = _bundle()
    del bundle["transfer_key_name"]
    payload = _zone_options_payload("Primary", bundle, _zone())
    assert payload["zoneTransferTsigKeyNames"] == _ALL


@pytest.mark.parametrize("where", ["group", "zone"])
def test_technitium_acl_without_entries_keeps_the_signing_key(where: str) -> None:
    """An ACL with no entries admits nobody, as one of exclusions only does
    (#7662): the control plane's own signed transfer must still be let in."""
    allow = ["empty"] if where == "zone" else None
    bundle = _bundle(None if where == "zone" else ["empty"])
    bundle["acls"] = [{"name": "empty", "entries": []}]
    zone = _zone() if allow is None else _zone(allow_transfer=allow)
    payload = _zone_options_payload("Primary", bundle, zone)
    assert payload["zoneTransfer"] == "Allow"
    assert payload["zoneTransferTsigKeyNames"] == [_SIGNER]
