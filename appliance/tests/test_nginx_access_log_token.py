"""The three nginx templates write their access log without a ``?token=`` value.

A firewall feed's poll URL carries its token in the query string. These read
the templates' own ``map`` patterns and apply them, so no nginx is needed.

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_nginx_access_log_token.py -v
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
TEMPLATES = [
    REPO / "frontend" / "default.conf.template",
    REPO / "charts" / "spatiumddi" / "templates" / "frontend-tls-config.yaml",
    REPO / "charts" / "spatiumddi" / "templates" / "api-tls-config.yaml",
]
POLL = "/api/v1/firewall-feeds/feeds/1/blocklist.txt"
FEED = "Zm9vYmFyZm9vYmFyZm9vYmFy"


def _logged(path: Path, request: str) -> str:
    """What the template's map turns ``$request`` into."""
    text = path.read_text(encoding="utf-8")
    block = re.search(
        r"map \$request \$spatium_logged_request \{\n(.*?)\n[ ]*\}", text, re.S
    )
    assert block, f"{path.name}: no map for the logged request line"
    for pattern, value in re.findall(r'^\s*"~(.*?)"\s+"(.*)";$', block.group(1), re.M):
        match = re.search(pattern.replace("(?<", "(?P<"), request)
        if match:
            return re.sub(
                r"\$\{(\w+)\}", lambda m: match.group(m.group(1)) or "", value
            )
    return request


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: p.name)
@pytest.mark.parametrize(
    "query,logged",
    [
        (f"?token={FEED}", "?token=[REDACTED] HTTP/1.1"),
        (f"?format=f5&token={FEED}", "?format=f5&token=[REDACTED] HTTP/1.1"),
        (f"?token={FEED}&format=f5", "?token=[REDACTED]&format=f5 HTTP/1.1"),
        (f"?token={FEED}&token={FEED}x", "?token=[REDACTED]"),
        ("?page_token=abc", "?page_token=abc HTTP/1.1"),
        ("?a=1", "?a=1 HTTP/1.1"),
    ],
)
def test_the_logged_request_line(path: Path, query: str, logged: str) -> None:
    assert _logged(path, f"GET {POLL}{query} HTTP/1.1") == f"GET {POLL}{logged}"


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: p.name)
def test_the_server_logs_in_the_masked_format(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert '"$spatium_logged_request"' in text
    assert re.search(r"^\s*access_log /dev/stdout spatium_access;", text, re.M)
    assert not re.search(r"^\s*log_format .*\$request\b", text, re.M)
