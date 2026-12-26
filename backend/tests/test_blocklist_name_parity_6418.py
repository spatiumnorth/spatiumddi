"""The blocklist name rule is duplicated in the DNS agent (#6418).

The agent image cannot import ``app``, so ``spatium_dns_agent/blocklist_names``
repeats ``app.core.blocklist_names``. If the two drift, an agent serving an
older control plane's rows names a different owner than a newer control plane
would, or lets a row through that costs the whole zone.
"""

from __future__ import annotations

import importlib.util
import random
from pathlib import Path
from types import ModuleType

import pytest

from app.core import blocklist_names as backend

_AGENT = Path(__file__).parents[2] / "agent/dns/spatium_dns_agent/blocklist_names.py"

_NAMES = [
    "ads.example",
    "Ads.Example.",
    "*.two.example",
    "bücher.example",
    "faß.example",
    "ς.example",
    "ab。cd.example",
    "-ü.example",
    "ü_x.example",
    "☃.example",
    "a\u200d.example",
    "a\uff1bb.\u00fc.example",  # a full-width ";"
    "\u00fc.a\uff08.example",  # a full-width "("
    "ü" * 60 + ".example",
    "a" * 64 + ".example",
    "a." * 115 + "example",
    "0.0.0.0 x.example",
    "$ttl.example",
    "32.1.2.0.192.rpz-ip",
    "a.RPZ-NSIP.",
    "@",
    "",
]


def _agent() -> ModuleType:
    spec = importlib.util.spec_from_file_location("agent_blocklist_names", _AGENT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _corpus() -> list[str]:
    alphabet = list('abA1-_*.;()"\\ $@+,#!/:') + list("éüß。．；（１ǅ\u200b\u0300")
    rnd = random.Random(6418)
    return _NAMES + [
        "".join(rnd.choice(alphabet) for _ in range(rnd.randint(1, 12))) for _ in range(20000)
    ]


@pytest.mark.skipif(not _AGENT.exists(), reason="agent package not in this checkout")
def test_agent_renders_the_names_the_control_plane_renders() -> None:
    agent = _agent()
    for row in _corpus():
        for max_len in (229, 253):
            assert agent.render_name(row, max_len) == backend.render_name(row, max_len), row
        assert agent.exception_name(row) == backend.exception_name(row), row
    zone = "spatium-blocklist-internal.rpz."
    assert agent.max_rendered_length(zone) == backend.max_rendered_length(zone)
