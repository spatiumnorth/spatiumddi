#!/usr/bin/env python3
"""Structural guard for the SpatiumDDI MIB modules (#2149).

The compilers (smilint, Net-SNMP, pysmi) prove the modules are well-formed
SMIv2. They cannot prove they say the right thing, and these OIDs are
permanent once released, so this pins the parts a compiler is happy to see
change:

* the enterprise number is 67298, the PEN IANA assigned to Spatium North Inc.,
  and the documentation PEN 32473 appears nowhere;
* the SPATIUM-SMI arc tree is exactly the one the issue defined;
* SPATIUMDDI-MIB registers at spatiumMibs 1 with Objects(1),
  Notifications(2) and Conformance(3);
* the licence header, ORGANIZATION and the dated REVISION are present.

Stdlib only; run by scripts/mibs_check.sh (``make mibs-check``).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

PEN = 67298

# name -> (parent, arc). Permanent: add rows, never edit one.
SMI_TREE = {
    "spatium": ("enterprises", PEN),
    "spatiumProducts": ("spatium", 1),
    "spatiumDdiAppliance": ("spatiumProducts", 1),
    "spatiumDdiDnsNode": ("spatiumProducts", 2),
    "spatiumDdiDhcpNode": ("spatiumProducts", 3),
    "spatiumDdiControlPlane": ("spatiumProducts", 4),
    "spatiumMibs": ("spatium", 2),
    "spatiumAgentCapabilities": ("spatium", 3),
    "spatiumExperimental": ("spatium", 4),
}

MIB_TREE = {
    "spatiumDdiMIB": ("spatiumMibs", 1),
    "spatiumDdiObjects": ("spatiumDdiMIB", 1),
    "spatiumDdiNotifications": ("spatiumDdiMIB", 2),
    "spatiumDdiConformance": ("spatiumDdiMIB", 3),
}

ASSIGN = re.compile(
    r"^([a-z]\w*)\s+(?:MODULE-IDENTITY|OBJECT-IDENTITY|OBJECT IDENTIFIER)\b"
    r".*?::=\s*\{\s*(\w+)\s+(\d+)\s*\}",
    re.M | re.S,
)


def assignments(text: str) -> dict[str, tuple[str, int]]:
    """``name ... ::= { parent N }`` for each identity / OID definition."""
    return {m.group(1): (m.group(2), int(m.group(3))) for m in ASSIGN.finditer(text)}


def check(root: Path) -> list[str]:
    errors: list[str] = []
    smi_path = root / "mibs" / "SPATIUM-SMI.mib"
    mib_path = root / "mibs" / "SPATIUMDDI-MIB.mib"
    texts = {}
    for path in (smi_path, mib_path):
        if not path.is_file():
            errors.append(f"missing {path.relative_to(root)}")
            continue
        texts[path.name] = path.read_text(encoding="utf-8")
    if errors:
        return errors

    for name, text in texts.items():
        if "32473" in text:
            errors.append(f"{name}: documentation PEN 32473 must not appear")
        if "Apache License, Version 2.0" not in text:
            errors.append(f"{name}: Apache-2.0 header missing")
        if "freely copied and redistributed" not in text:
            errors.append(f"{name}: redistribution notice missing")
        if 'ORGANIZATION "Spatium North Inc."' not in text:
            errors.append(f"{name}: ORGANIZATION must be Spatium North Inc.")
        updated = re.search(r'LAST-UPDATED\s+"(\d{12}Z)"', text)
        revisions = re.findall(r'REVISION\s+"(\d{12}Z)"', text)
        if not updated or not revisions:
            errors.append(f"{name}: LAST-UPDATED / REVISION missing")
        elif revisions[0] != updated.group(1):
            errors.append(f"{name}: newest REVISION must equal LAST-UPDATED")

    smi = assignments(texts[smi_path.name])
    if smi != SMI_TREE:
        errors.append(f"SPATIUM-SMI tree differs from the issue's: {smi} != {SMI_TREE}")

    mib = assignments(texts[mib_path.name])
    for name, want in MIB_TREE.items():
        if mib.get(name) != want:
            errors.append(f"SPATIUMDDI-MIB: {name} is {mib.get(name)}, want {want}")
    return errors


def main() -> int:
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
    errors = check(root)
    for e in errors:
        print(f"lint_mibs: {e}")
    if not errors:
        print(f"OK — SPATIUM-SMI and SPATIUMDDI-MIB sit under enterprise {PEN} with the expected arcs.")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
