"""named.conf turns trust-anchor telemetry off unless the group opts in (#5976).

BIND's own default is ``trust-anchor-telemetry yes``, so a bundle without the
key (every group that has not opted in, and an older control plane) must still
render ``no``.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent.drivers.bind9 import Bind9Driver


@pytest.mark.parametrize("views", [False, True])
@pytest.mark.parametrize(
    ("options", "value"),
    [({}, "no"), ({"trust_anchor_telemetry": True}, "yes")],
)
def test_named_conf_states_trust_anchor_telemetry(
    tmp_path: Path, options: dict[str, Any], value: str, views: bool
) -> None:
    view = {
        "id": "corp",
        "name": "corp",
        "match_clients": ["any"],
        "match_destinations": [],
        "recursion": True,
    }
    Bind9Driver(state_dir=tmp_path).render(
        {
            "server": {"name": "s1", "driver": "bind9"},
            "options": {"recursion_enabled": True, "allow_query": ["any"], **options},
            "acls": [],
            "views": [view] if views else [],
            "zones": [],
            "blocklists": [],
            "tsig_keys": [],
            "pending_ops": [],
        }
    )
    path = tmp_path / "rendered.new" / "named.conf"
    conf = path.read_text()
    assert conf.count("trust-anchor-telemetry") == 1
    assert f"    trust-anchor-telemetry {value};\n" in conf
    if shutil.which("named-checkconf") is not None:
        r = subprocess.run(
            ["named-checkconf", str(path)], check=False, capture_output=True, text=True
        )
        assert r.returncode == 0, r.stdout + r.stderr
