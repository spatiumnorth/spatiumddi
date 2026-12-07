"""#5078 — appliance prompts and examples name the console place that mints
pairing codes.

The installer's and ``spatium-pair``'s code prompts, and the cloud-init
examples, sent the operator to "/appliance → Pairing", a tab the Appliance
page does not have: pairing codes are minted in Appliance → Fleet →
Pairing codes. The prompts are shown at the moment an operator needs a code,
so a wrong place there costs a hunt through the console.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

APPLIANCE = Path(__file__).resolve().parents[1]

FILES = [
    "mkosi.extra/usr/local/bin/spatium-install",
    "mkosi.extra/usr/local/bin/spatium-pair",
    "cloud-init/user-data.example",
    "cloud-init/spatium-preseed-appliance.yaml.example",
    "cloud-init/README.md",
]

# "Appliance → Pairing", "/appliance -> Pairing", "Appliance > Pairing", ...
# not followed by " codes" (the Fleet section's real name).
STALE = re.compile(r"(?i)appliance\s*(?:→|->|>)\s*Pairing(?!\s+codes)")


@pytest.mark.parametrize("rel", FILES)
def test_no_pairing_tab_place(rel: str) -> None:
    text = (APPLIANCE / rel).read_text(encoding="utf-8")
    hits = [line.strip() for line in text.splitlines() if STALE.search(line)]
    assert hits == [], f"{rel} names a Pairing tab the Appliance page lacks: {hits}"


@pytest.mark.parametrize(
    "rel",
    ["mkosi.extra/usr/local/bin/spatium-install", "mkosi.extra/usr/local/bin/spatium-pair"],
)
def test_prompt_names_fleet_pairing_codes(rel: str) -> None:
    text = (APPLIANCE / rel).read_text(encoding="utf-8")
    assert "/appliance → Fleet → Pairing codes → " in text
