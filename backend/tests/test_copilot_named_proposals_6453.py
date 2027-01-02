"""#6453 — no text the model reads names a ``propose_*`` tool that does not exist."""

from __future__ import annotations

import re
import sys

from app.services.ai import operations
from app.services.ai.tools import REGISTRY

_NAME = re.compile(r"propose_[a-z0-9_]*[a-z0-9]")


def test_named_propose_tools_are_registered() -> None:
    texts = {f"operation {op.name}": op.description for op in operations.all_operations()}
    texts |= {f"tool {t.name}": t.description for t in REGISTRY.all()}
    texts["tools/pcap.py"] = sys.modules["app.services.ai.tools.pcap"].__doc__ or ""

    missing = {
        (where, name)
        for where, text in texts.items()
        for name in _NAME.findall(text)
        if REGISTRY.get(name) is None
    }
    assert not missing
