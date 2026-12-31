#!/usr/bin/env python3
"""Copy the start script of the chart's Redis pods into the manifest without Helm (#6981).

``k8s/ha/redis-sentinel.yaml`` starts its pods with the chart's
``charts/spatiumddi/files/redis-sentinel-render-config.sh``. A manifest cannot
include a file, so its ConfigMap has the text. Run this after every change of
the script:

    python3 scripts/sync_redis_manifest.py

``appliance/tests/test_plain_redis_sentinel_6981.py`` fails while the two differ.
"""

from __future__ import annotations

import re
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "charts" / "spatiumddi" / "files" / "redis-sentinel-render-config.sh"
MANIFEST = ROOT / "k8s" / "ha" / "redis-sentinel.yaml"
# The last key of the ConfigMap: up to the line that ends the document.
COPY = re.compile(r"(?<=^  render-config\.sh: \|\n).*?(?=^---$)", re.M | re.S)


def main() -> None:
    text = textwrap.indent(SCRIPT.read_text(), "    ")
    manifest, found = COPY.subn(lambda _: text, MANIFEST.read_text())
    if found != 1:
        raise SystemExit(f"{MANIFEST}: {found} places for the script, not one")
    MANIFEST.write_text(manifest)


if __name__ == "__main__":
    main()
