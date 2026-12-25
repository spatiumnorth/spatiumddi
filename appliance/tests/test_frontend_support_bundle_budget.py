"""The support bundle routes wait longer than the generic ``/api/`` block (#6471).

The api reads one log per container before it answers, and on a three-node
appliance that runs past 60 s.

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_frontend_support_bundle_budget.py -v
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
TEMPLATES = [
    REPO / "frontend" / "default.conf.template",
    REPO / "charts" / "spatiumddi" / "templates" / "frontend-tls-config.yaml",
]


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: p.name)
@pytest.mark.parametrize("suffix", ["", "/preview", "/decode-map"])
def test_the_bundle_routes_wait_for_the_build(path: Path, suffix: str) -> None:
    text = path.read_text(encoding="utf-8")
    uri = f"/api/v1/system/support-bundle{suffix}"
    waits = [
        int(seconds)
        for m in re.finditer(r"^([ ]*)location ~ (\S+) \{\n(.*?)\n\1\}$", text, re.M | re.S)
        if re.search(m.group(2), uri)
        for seconds in re.findall(r"^[ ]*proxy_read_timeout +(\d+)s;$", m.group(3), re.M)
    ]
    assert waits and waits[0] >= 300
