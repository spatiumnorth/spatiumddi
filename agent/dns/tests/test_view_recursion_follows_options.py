"""A view never recurses when recursion is off for the server.

``allow-recursion`` is rendered in ``options {}`` only, and not at all when
recursion is off. A view still rendering ``recursion yes;`` would then fall
back to ``allow-query`` (``any`` by default). The options-level switch wins
over a per-view flag, whatever the control plane sent.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

from spatium_dns_agent.drivers.bind9 import Bind9Driver, _resolver_cache_count


def _view(name: str, clients: list[str]) -> dict[str, Any]:
    return {
        "id": name,
        "name": name,
        "match_clients": clients,
        "match_destinations": [],
        "recursion": True,
    }


def _conf(tmp_path: Path, recursion_enabled: bool) -> str:
    Bind9Driver(state_dir=tmp_path).render(
        {
            "server": {"name": "s1", "driver": "bind9"},
            "options": {"recursion_enabled": recursion_enabled, "allow_query": ["any"]},
            "acls": [],
            "views": [_view("corp", ["10.0.0.0/8"]), _view("spatium-geo-default", ["any"])],
            "zones": [],
            "blocklists": [],
            "tsig_keys": [],
            "pending_ops": [],
        }
    )
    path = tmp_path / "rendered.new" / "named.conf"
    if shutil.which("named-checkconf") is not None:
        r = subprocess.run(
            ["named-checkconf", str(path)], check=False, capture_output=True, text=True
        )
        assert r.returncode == 0, r.stdout + r.stderr
    return path.read_text()


def _blocks(conf: str) -> list[str]:
    parts = conf.split('\nview "')[1:]
    assert len(parts) == 2
    return parts


def test_recursion_off_renders_no_in_every_view(tmp_path: Path) -> None:
    conf = _conf(tmp_path, False)
    assert "recursion yes;" not in conf
    for block in _blocks(conf):
        assert "recursion no;" in block


def test_recursion_on_is_unchanged(tmp_path: Path) -> None:
    conf = _conf(tmp_path, True)
    assert "recursion no;" not in conf
    for block in _blocks(conf):
        assert "recursion yes;" in block


def test_cache_count_is_one_when_recursion_is_off() -> None:
    """A bundle from an older control plane still carries ``recursion: true``
    per view; with recursion off nothing recurses, so the cache ceiling is not
    split across them."""
    views = [_view("corp", ["10.0.0.0/8"]), _view("spatium-geo-default", ["any"])]
    assert _resolver_cache_count({"views": views, "options": {"recursion_enabled": True}}) == 2
    assert _resolver_cache_count({"views": views, "options": {"recursion_enabled": False}}) == 1
