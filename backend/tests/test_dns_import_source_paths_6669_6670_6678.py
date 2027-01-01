"""#6669 (a zone gets its own file), #6670 (a zone signed at the source is
named) and #6678 (every cloud provider passes preview and commit)."""

from __future__ import annotations

import time
import uuid
from typing import Any, get_args

import pytest

from app.api.v1.dns_import.router import PreviewOut
from app.drivers.dns import CLOUD_DNS_DRIVERS
from app.services.dns_import import CLOUD_DRIVERS, parse_bind9_archive
from app.services.dns_import.canonical import ImportedZone, ImportPreview, ImportSource

from .test_dns_import import _build_tar

_TWO = """
zone "acme.example" { type primary; file "/etc/bind/acme/db.zone"; };
zone "globex.example" { type primary; file "/etc/bind/globex/db.zone"; };
"""


def _file(address: str) -> str:
    return (
        "$TTL 3600\n@ IN SOA ns1 hostmaster ( 1 3600 900 604800 300 )\n"
        f"@ IN NS ns1\nns1 IN A 192.0.2.53\nwww IN A {address}\n"
    )


def _www(preview: ImportPreview, zone: str) -> list[str]:
    z = next(z for z in preview.zones if z.name == zone)
    return [r.value for r in z.records if r.name == "www"]


def _zone(preview: ImportPreview, name: str) -> ImportedZone:
    return next(z for z in preview.zones if z.name == name)


def test_each_zone_gets_the_file_whose_path_fits() -> None:
    preview = parse_bind9_archive(
        _build_tar(
            [
                ("bind/named.conf", _TWO),
                ("bind/acme/db.zone", _file("192.0.2.11")),
                ("bind/globex/db.zone", _file("192.0.2.22")),
            ]
        )
    )
    assert _www(preview, "acme.example.") == ["192.0.2.11"]
    assert _www(preview, "globex.example.") == ["192.0.2.22"]
    assert any(
        "'bind/globex/db.zone'" in w for w in _zone(preview, "globex.example.").parse_warnings
    )


def test_a_missing_file_is_not_replaced_by_another_zones() -> None:
    preview = parse_bind9_archive(
        _build_tar([("bind/named.conf", _TWO), ("bind/globex/db.zone", _file("192.0.2.22"))])
    )
    acme = _zone(preview, "acme.example.")
    assert acme.records == []
    assert any("belongs to another zone" in w for w in acme.parse_warnings)
    assert _www(preview, "globex.example.") == ["192.0.2.22"]


def test_a_tie_takes_no_file_and_lists_the_candidates() -> None:
    preview = parse_bind9_archive(
        _build_tar(
            [
                ("named.conf", 'zone "a.example" { type primary; file "/srv/x/db.zone"; };'),
                ("one/db.zone", _file("192.0.2.1")),
                ("two/db.zone", _file("192.0.2.2")),
            ]
        )
    )
    zone = preview.zones[0]
    assert zone.records == []
    note = " ".join(zone.parse_warnings)
    assert "'one/db.zone'" in note and "'two/db.zone'" in note


@pytest.mark.parametrize("path", ["{elsewhere}", "../../../../../../../..{elsewhere}"])
def test_a_file_path_is_matched_inside_the_upload(tmp_path: Any, path: str) -> None:
    elsewhere = tmp_path / "local.zone"
    elsewhere.write_text(_file("192.0.2.66"))
    conf = f'zone "a.example" {{ type primary; file "{path.format(elsewhere=elsewhere)}"; }};'
    preview = parse_bind9_archive(_build_tar([("named.conf", conf)]))
    assert preview.zones[0].records == []


def test_many_zones_off_their_paths_are_read_quickly() -> None:
    """One folder per zone and the same file name in each, packed without the
    leading path: each zone used to be compared with every other through the
    file system, which took close to a minute here."""
    count = 300
    conf = "".join(
        f'zone "z{i}.example" {{ type primary; file "/etc/bind/c{i}/db.zone"; }};\n'
        for i in range(count)
    )
    members = [("bind/named.conf", conf)]
    members += [(f"bind/c{i}/db.zone", _file("192.0.2.1")) for i in range(count)]
    payload = _build_tar(members)
    started = time.monotonic()
    preview = parse_bind9_archive(payload)
    assert time.monotonic() - started < 15
    assert all(z.records for z in preview.zones)


def _signed(named: str) -> list[str]:
    preview = parse_bind9_archive(_build_tar([("named.conf", named), ("db", _file("192.0.2.1"))]))
    return [w for z in preview.zones for w in z.parse_warnings if "signed" in w or "signing" in w]


@pytest.mark.parametrize(
    ("named", "how"),
    [
        (
            'zone "a.example" { type primary; file "db"; dnssec-policy default; inline-signing yes; };',
            "dnssec-policy default in the zone",
        ),
        (
            'options { dnssec-policy "std"; };\nzone "a.example" { type primary; file "db"; };',
            "dnssec-policy std in options",
        ),
        (
            'view "in" { dnssec-policy default; zone "a.example" { type primary; file "db"; }; };',
            "dnssec-policy default in view 'in'",
        ),
        (
            'zone "a.example" { type primary; file "db"; auto-dnssec maintain; };',
            "auto-dnssec maintain in the zone",
        ),
        (
            'zone "a.example" { type primary; file "db"; inline-signing yes; };',
            "inline-signing yes in the zone",
        ),
        (
            'zone "a.example" { type primary; file "db"; dnssec-policy insecure; };',
            "removing its DNSSEC signing",
        ),
    ],
)
def test_a_zone_named_signs_is_named(named: str, how: str) -> None:
    notes = _signed(named)
    assert len(notes) == 1 and how in notes[0]


@pytest.mark.parametrize(
    "named",
    [
        'zone "a.example" { type primary; file "db"; };',
        'dnssec-policy "p" { keys { csk lifetime unlimited algorithm 13; }; };\n'
        'zone "a.example" { type primary; file "db"; };',
        "options { dnssec-policy default; };\n"
        'zone "a.example" { type primary; file "db"; dnssec-policy none; };',
        'view "v" { dnssec-policy default; zone "b.example" { type forward; }; };\n'
        'view "w" { zone "a.example" { type primary; file "db"; }; };',
    ],
)
def test_an_unsigned_zone_is_not(named: str) -> None:
    assert _signed(named) == []


@pytest.mark.parametrize("provider", sorted(CLOUD_DRIVERS))
def test_every_cloud_provider_passes_the_preview_and_commit_model(provider: str) -> None:
    plan = PreviewOut(
        source=provider,  # type: ignore[arg-type]
        zones=[],
        conflicts=[],
        warnings=[],
        total_records=0,
        record_type_histogram={},
        source_server_id=uuid.uuid4(),
    )
    assert plan.source == provider
    assert PreviewOut.model_validate(plan.model_dump()).source == provider


def test_the_cloud_providers_are_listed_once() -> None:
    assert CLOUD_DNS_DRIVERS <= set(get_args(ImportSource))
    assert len(CLOUD_DNS_DRIVERS) == 8
