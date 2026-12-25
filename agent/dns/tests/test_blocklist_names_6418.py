"""One blocklist row that is not a name must not cost the zone (#6418)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from spatium_dns_agent.drivers.bind9 import Bind9Driver
from spatium_dns_agent.drivers.technitium import _blocking_payload

UNLOADABLE = [
    "0.0.0.0 pasted.example",
    "ads.example # seen in the log",
    "a..b.example",
    "(ads.example",
    "a;b.example",
    "$ttl.example",
    "a" * 64 + ".example",
    "a." * 115 + "example",
]


def _entry(domain: str, **extra: Any) -> dict[str, Any]:
    return {
        "domain": domain,
        "action": "block",
        "block_mode": "nxdomain",
        "target": None,
        "is_wildcard": True,
        **extra,
    }


def _owners(tmp_path: Path, bl: dict[str, Any]) -> list[str]:
    path = tmp_path / "z.db"
    Bind9Driver(state_dir=tmp_path)._write_rpz_zone_file(path, bl)
    return [line.split()[0] for line in path.read_text().splitlines()[3:]]


def test_rpz_zone_leaves_out_what_named_cannot_load(tmp_path: Path) -> None:
    bl = {
        "rpz_zone_name": "spatium-blocklist.rpz.",
        "entries": [_entry(d) for d in [*UNLOADABLE, "good.example", "other.example"]]
        + [_entry("bücher.example", is_wildcard=False)],
        "exceptions": ["*.good.example", "good.example", "bad exception"],
    }
    assert _owners(tmp_path, bl) == [
        "other.example",
        "*.other.example",
        "xn--bcher-kva.example",
        "good.example",
        "*.good.example",
    ]


def test_redirect_to_a_label_over_63_is_dropped(tmp_path: Path) -> None:
    bl = {
        "rpz_zone_name": "spatium-blocklist.rpz.",
        "entries": [
            _entry("r.example", action="redirect", target="a" * 64 + ".example"),
            _entry("ok.example", is_wildcard=False),
        ],
        "exceptions": [],
    }
    assert _owners(tmp_path, bl) == ["ok.example"]


def test_redirect_target_is_written_as_checked(tmp_path: Path) -> None:
    """A non-ASCII target goes out as its A-label: as typed, a label of 63
    characters and a zero-width space passed the check and cost the zone."""
    path = tmp_path / "z.db"
    Bind9Driver(state_dir=tmp_path)._write_rpz_zone_file(
        path,
        {
            "rpz_zone_name": "spatium-blocklist.rpz.",
            "entries": [
                _entry("a.example", action="redirect", target="a" * 63 + "\u200b.example"),
                _entry("b.example", action="redirect", target="bücher.example"),
            ],
            "exceptions": [],
        },
    )
    written = path.read_text()
    assert f"a.example CNAME {'a' * 63}.example." in written
    assert "b.example CNAME xn--bcher-kva.example." in written


def test_technitium_sets_hold_only_names_it_takes() -> None:
    payload = _blocking_payload(
        {
            "blocklists": [
                {
                    "entries": [
                        _entry(d)
                        for d in [
                            "0.0.0.0 x.example",
                            "a+b.example",
                            "a,b.example",
                            "*.two.example",
                            "good.example",
                        ]
                    ],
                    "exceptions": ["*.allowed.example", "a b"],
                }
            ]
        }
    )
    assert sorted(payload["blocked"]) == ["*.two.example", "good.example"]
    assert list(payload["allowed"]) == ["allowed.example"]
