"""``dnssec-policy`` knobs beyond algorithm / lifetimes / NSEC3 (#3573).

The agent renders a CSK policy as one ``csk`` key, each optional timing / CDS
knob only when the bundle carries it, and a policy that carries none renders
byte-for-byte as it did before.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from spatium_dns_agent.drivers.bind9 import Bind9Driver, _render_dnssec_policies

_BASE = {
    "name": "p",
    "algorithm": "ecdsap256sha256",
    "ksk_lifetime_days": 0,
    "zsk_lifetime_days": 90,
}


def test_untouched_policy_renders_as_before() -> None:
    out = _render_dnssec_policies([_BASE])
    assert out == (
        'dnssec-policy "p" {\n'
        "    keys {\n"
        "        ksk lifetime unlimited algorithm ecdsap256sha256;\n"
        "        zsk lifetime 90d algorithm ecdsap256sha256;\n"
        "    };\n"
        "};\n"
    )


def test_csk_renders_one_combined_key() -> None:
    out = _render_dnssec_policies([{**_BASE, "key_mode": "csk", "csk_lifetime_days": 365}])
    assert "        csk lifetime 365d algorithm ecdsap256sha256;\n" in out
    assert "ksk" not in out and "zsk" not in out


def test_csk_unlimited() -> None:
    out = _render_dnssec_policies([{**_BASE, "key_mode": "csk", "csk_lifetime_days": 0}])
    assert "csk lifetime unlimited algorithm ecdsap256sha256;" in out


def test_split_mode_ignores_a_stray_csk_lifetime() -> None:
    out = _render_dnssec_policies([{**_BASE, "key_mode": "split", "csk_lifetime_days": 30}])
    assert "csk" not in out and "ksk lifetime unlimited" in out


def test_only_set_knobs_render_with_their_units() -> None:
    out = _render_dnssec_policies(
        [
            {
                **_BASE,
                "signatures_validity_days": 14,
                "signatures_refresh_days": 5,
                "dnskey_ttl_seconds": 600,
                "max_zone_ttl_seconds": 86400,
                "publish_safety_hours": 2,
                "retire_safety_hours": 0,
                "purge_keys_days": 30,
                "cdnskey": False,
                "cds_digest_types": ["sha-384", "sha-256"],
            }
        ]
    )
    for line in (
        "    signatures-validity 14d;\n",
        "    signatures-refresh 5d;\n",
        "    dnskey-ttl 600;\n",
        "    max-zone-ttl 86400;\n",
        "    publish-safety 2h;\n",
        "    retire-safety 0h;\n",
        "    purge-keys 30d;\n",
        "    cdnskey no;\n",
        "    cds-digest-types { sha-256; sha-384; };\n",
    ):
        assert line in out, line
    assert "signatures-validity-dnskey" not in out
    assert out.endswith("};\n")


def test_unknown_digest_types_and_junk_values_are_not_rendered() -> None:
    """A name BIND does not know ("bad cds digest-type") or a non-integer would
    reject the whole named.conf; the agent drops them."""
    out = _render_dnssec_policies(
        [
            {
                **_BASE,
                "cds_digest_types": ["sha-512", "x; };"],
                "signatures_validity_days": "14d; evil",
                "dnskey_ttl_seconds": -5,
                "purge_keys_days": True,
            }
        ]
    )
    assert "cds-digest-types" not in out
    assert "evil" not in out
    assert "dnskey-ttl" not in out
    assert "purge-keys" not in out


def test_knobs_render_after_nsec3() -> None:
    out = _render_dnssec_policies(
        [{**_BASE, "nsec3": True, "nsec3_salt_length": 0, "purge_keys_days": 10}]
    )
    assert out.index("nsec3param") < out.index("purge-keys 10d;")


def _full_conf(tmp_path: Path, policies: list[dict]) -> Path:
    zones = [
        {
            "id": p["name"],
            "name": f"{p['name']}.example.",
            "type": "primary",
            "ttl": 3600,
            "forwarders": [],
            "forward_only": True,
            "view_name": None,
            "records": [],
            "dnssec_enabled": True,
            "dnssec_policy_name": p["name"],
        }
        for p in policies
    ]
    Bind9Driver(state_dir=tmp_path).render(
        {"options": {}, "zones": zones, "dnssec_policies": policies}
    )
    return tmp_path / "rendered.new" / "named.conf"


@pytest.mark.skipif(shutil.which("named-checkconf") is None, reason="needs BIND tools")
def test_full_named_conf_loads_in_named_checkconf(tmp_path: Path) -> None:
    """The whole rendered file (CSK and split policies, every knob) is accepted
    by the real BIND 9.20 checker; run in the dns-bind9 image."""
    conf = _full_conf(
        tmp_path,
        [
            {
                **_BASE,
                "name": "csk",
                "key_mode": "csk",
                "csk_lifetime_days": 365,
                "signatures_validity_days": 20,
                "signatures_validity_dnskey_days": 20,
                "signatures_refresh_days": 10,
                "dnskey_ttl_seconds": 600,
                "max_zone_ttl_seconds": 86400,
                "publish_safety_hours": 2,
                "retire_safety_hours": 2,
                "purge_keys_days": 30,
                "cdnskey": True,
                "cds_digest_types": ["sha-256", "sha-384"],
            },
            {**_BASE, "name": "split", "zsk_lifetime_days": 90, "purge_keys_days": 7},
        ],
    )
    done = subprocess.run(
        ["named-checkconf", str(conf)], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stdout + done.stderr
