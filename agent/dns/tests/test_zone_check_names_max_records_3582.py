"""Per-zone ``check-names`` / ``max-records-per-type`` and the ``selfsub`` /
``selfwild`` update-policy scopes on the BIND9 agent (#3582).

Assertions are on the rendered ``named.conf`` and on the ``named-checkzone``
command line. The facts they rest on were checked against BIND 9.20.30:
``named-checkzone`` does not apply ``max-records-per-type`` (only a running
named does), ``-k`` takes the zone's ``check-names`` mode, and a ``self``-family
rule with a name other than ``.`` or the identity is refused by named-checkconf.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent.drivers import bind9
from spatium_dns_agent.drivers.bind9 import Bind9Driver, _render_update_policy


def _zone(name: str = "a.example.", **kw: Any) -> dict[str, Any]:
    return {
        "name": name,
        "type": "primary",
        "ttl": 300,
        "serial": 1,
        "primary_ns": "ns1.a.example.",
        "admin_email": "admin.a.example.",
        "records": [{"name": "bad_name", "type": "A", "value": "192.0.2.1", "ttl": 300}],
        **kw,
    }


def _render(tmp_path: Path, zones: list[dict[str, Any]]) -> tuple[Bind9Driver, str]:
    drv = Bind9Driver(state_dir=tmp_path)
    drv.render(
        {
            "server": {"name": "s1", "driver": "bind9"},
            "options": {},
            "acls": [],
            "views": [],
            "zones": zones,
            "blocklists": [],
            "tsig_keys": [],
            "pending_ops": [],
        }
    )
    return drv, (tmp_path / "rendered.new" / "named.conf").read_text()


def _stanza(conf: str, name: str) -> str:
    start = conf.index(f'zone "{name}"')
    return conf[start : conf.index("};\n", start) + 3]


# ── the stanza ──────────────────────────────────────────────────────────────


def test_unset_zone_stanza_is_unchanged(tmp_path: Path) -> None:
    _, conf = _render(tmp_path, [_zone()])
    stanza = _stanza(conf, "a.example.")
    assert "check-names" not in stanza and "max-records-per-type" not in stanza
    assert stanza.rstrip().endswith("};")


def test_set_values_render_inside_the_zone_statement(tmp_path: Path) -> None:
    _, conf = _render(tmp_path, [_zone(check_names="ignore", max_records_per_type=250)])
    stanza = _stanza(conf, "a.example.")
    assert "check-names ignore; max-records-per-type 250;" in stanza


def test_zero_renders_and_junk_does_not(tmp_path: Path) -> None:
    _, conf = _render(tmp_path, [_zone(max_records_per_type=0, check_names="yes")])
    stanza = _stanza(conf, "a.example.")
    assert "max-records-per-type 0;" in stanza
    assert "check-names" not in stanza
    _, conf = _render(tmp_path, [_zone(max_records_per_type=-1)])
    assert "max-records-per-type" not in _stanza(conf, "a.example.")


def test_secondary_zones_carry_them_too(tmp_path: Path) -> None:
    sec = {
        "name": "s.example.",
        "type": "secondary",
        "masters": ["10.0.0.1"],
        "check_names": "warn",
        "max_records_per_type": 500,
    }
    _, conf = _render(tmp_path, [sec])
    assert "check-names warn; max-records-per-type 500;" in _stanza(conf, "s.example.")


# ── named-checkzone sees the zone's mode ────────────────────────────────────


def _checker_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, zones: list[dict[str, Any]]
) -> dict[str, list[str]]:
    monkeypatch.setattr(bind9.shutil, "which", lambda name: f"/usr/sbin/{name}")
    calls: dict[str, list[str]] = {}

    def run(cmd: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess:
        if Path(cmd[0]).name == "named-checkzone":
            calls[cmd[-2]] = cmd
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    drv, _ = _render(tmp_path, zones)
    drv.validate()
    return calls


def test_checkzone_runs_in_the_zones_check_names_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _checker_calls(
        tmp_path,
        monkeypatch,
        [
            _zone("plain.example."),
            _zone("loose.example.", check_names="ignore"),
            _zone("warn.example.", check_names="warn"),
        ],
    )

    def mode(zone: str) -> str:
        cmd = calls[zone]
        return cmd[cmd.index("-k") + 1]

    # named-checkzone is given the zone as the file name carries it: no dot.
    assert mode("plain.example") == "fail"
    assert mode("loose.example") == "ignore"
    assert mode("warn.example") == "warn"


def test_batch_screen_scratch_config_carries_the_mode(
    tmp_path: Path,
) -> None:
    drv, _ = _render(tmp_path, [_zone("loose.example.", check_names="ignore"), _zone("p.example.")])
    new = tmp_path / "rendered.new"
    seen: dict[str, str] = {}
    real = subprocess.run

    def run(cmd: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess:
        if Path(cmd[0]).name == "named-checkconf" and "-z" in cmd:
            seen["conf"] = Path(cmd[-1]).read_text()
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return real(cmd, *a, **kw)

    import unittest.mock as mock

    with mock.patch.object(subprocess, "run", run), mock.patch.object(
        bind9.shutil, "which", lambda n: f"/usr/sbin/{n}"
    ):
        drv._screen_chunk(new, [("loose.example", None), ("p.example", None)])
    conf = seen["conf"]
    loose = conf[conf.index('zone "loose.example"') :].splitlines()[0]
    plain = conf[conf.index('zone "p.example"') :].splitlines()[0]
    assert "check-names ignore;" in loose and "check-names" not in plain


# ── selfsub / selfwild ──────────────────────────────────────────────────────


@pytest.mark.parametrize("scope", ["self", "selfsub", "selfwild"])
def test_identity_scopes_render_the_dot_name(scope: str) -> None:
    for pattern in (None, "*", "stale.a.example."):
        zone = {
            "dynamic_update_enabled": True,
            "update_acl": [
                {
                    "match_kind": "tsig_key",
                    "tsig_key_name": "host1.a.example.",
                    "name_scope": scope,
                    "name_pattern": pattern,
                    "record_types": ["A", "AAAA"],
                }
            ],
        }
        assert _render_update_policy(zone, None) == (
            f"update-policy {{ grant host1.a.example. {scope} . A AAAA; }}; "
        )


def test_deny_and_the_loopback_grant_are_kept() -> None:
    zone = {
        "dynamic_update_enabled": True,
        "update_acl": [
            {
                "action": "deny",
                "match_kind": "tsig_key",
                "tsig_key_name": "k.a.example.",
                "name_scope": "selfsub",
            }
        ],
    }
    out = _render_update_policy(zone, "spatium-loop.", grant_soa=True)
    assert out == (
        "update-policy { grant spatium-loop. zonesub ANY; deny k.a.example. selfsub .; }; "
    )


# ── a render over max-records-per-type is held, not loaded ──────────────────


def _crowded(name: str, n: int, **kw: Any) -> dict[str, Any]:
    recs = [
        {"name": "big", "type": "A", "value": f"10.0.{i // 250}.{i % 250 + 1}", "ttl": 300}
        for i in range(n)
    ]
    return _zone(name, records=recs, **kw)


def test_a_zone_over_the_limit_is_held_back_for_the_control_plane_to_see(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # named-checkzone passes all of them: it does not apply the limit.
    monkeypatch.setattr(bind9.shutil, "which", lambda name: f"/usr/sbin/{name}")
    monkeypatch.setattr(
        subprocess, "run", lambda cmd, *a, **kw: subprocess.CompletedProcess(cmd, 0, "", "")
    )
    drv, _ = _render(
        tmp_path,
        [
            _crowded("default.example.", 101),
            _crowded("fits.example.", 100),
            _crowded("raised.example.", 150, max_records_per_type=200),
            _crowded("unlimited.example.", 150, max_records_per_type=0),
            _crowded("tight.example.", 4, max_records_per_type=3),
        ],
    )
    drv.validate()
    held = {h.zone: h.reason for h in drv.held_back}
    assert set(held) == {"default.example", "tight.example"}
    assert "101 A records" in held["default.example"] and "100" in held["default.example"]
    assert (
        "4 A records" in held["tight.example"] and "max-records-per-type 3" in held["tight.example"]
    )


# ── a setting tightened under an unchanged zone file is checked again ────────


def _apply(drv: Bind9Driver, state: Path, zones: list[dict[str, Any]]) -> list[str]:
    """Render, validate and put the tree live; the zones held back."""
    drv.render(
        {
            "server": {"name": "s1", "driver": "bind9"},
            "options": {},
            "acls": [],
            "views": [],
            "zones": zones,
            "blocklists": [],
            "tsig_keys": [],
            "pending_ops": [],
        }
    )
    drv.validate()
    live = state / drv.rendered_dir_name
    shutil.rmtree(live, ignore_errors=True)
    (state / "rendered.new").rename(live)
    return [h.zone for h in drv.held_back]


@pytest.mark.parametrize(
    ("loose", "strict", "records"),
    [
        ({"check_names": "ignore"}, {}, 1),
        ({"check_names": "warn"}, {"check_names": "fail"}, 1),
        ({"max_records_per_type": 10}, {"max_records_per_type": 3}, 5),
        ({"max_records_per_type": 200}, {}, 101),
    ],
)
def test_a_tightened_setting_is_checked_though_the_file_is_unchanged(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    loose: dict[str, Any],
    strict: dict[str, Any],
    records: int,
) -> None:
    monkeypatch.setattr(bind9.shutil, "which", lambda name: f"/usr/sbin/{name}")

    def run(cmd: list[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess:
        if Path(cmd[0]).name != "named-checkzone":
            return subprocess.CompletedProcess(cmd, 0, "", "")
        bad = "check_names" in loose and cmd[cmd.index("-k") + 1] == "fail"
        return subprocess.CompletedProcess(
            cmd, 1 if bad else 0, "bad owner name" if bad else "", ""
        )

    monkeypatch.setattr(subprocess, "run", run)
    zone = _crowded if records > 1 else (lambda name, _n, **kw: _zone(name, **kw))
    drv = Bind9Driver(state_dir=tmp_path)
    assert _apply(drv, tmp_path, [zone("t.example.", records, **loose)]) == []
    for _ in range(2):  # reported on every apply until it is put right
        assert _apply(drv, tmp_path, [zone("t.example.", records, **strict)]) == ["t.example"]
        assert "keeps the old setting" in drv.held_back[0].reason
        # named goes on loading the copy it is held on: it may not under the
        # new setting, and would leave the zone frozen or unserved.
        conf = (tmp_path / drv.rendered_dir_name / "named.conf").read_text()
        key, value = next(iter(loose.items()))
        assert f"{key.replace('_', '-')} {value}; }};" in _stanza(conf, "t.example.")
    assert _apply(drv, tmp_path, [zone("t.example.", records, **loose)]) == []


def test_a_loosened_setting_takes_effect(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bind9.shutil, "which", lambda name: f"/usr/sbin/{name}")
    monkeypatch.setattr(
        subprocess, "run", lambda cmd, *a, **kw: subprocess.CompletedProcess(cmd, 0, "", "")
    )
    drv = Bind9Driver(state_dir=tmp_path)
    _apply(drv, tmp_path, [_zone("t.example.", max_records_per_type=3)])
    loose = [_zone("t.example.", max_records_per_type=30, check_names="warn")]
    assert _apply(drv, tmp_path, loose) == []
    conf = (tmp_path / drv.rendered_dir_name / "named.conf").read_text()
    assert "check-names warn; max-records-per-type 30; };" in _stanza(conf, "t.example.")
