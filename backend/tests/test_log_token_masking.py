"""Tokens carried in a request line, and the product's other token forms,
are masked in log text.

A firewall polls its feed with ``?token=``, and the nmap scan stream still
accepts one as a fallback. Both request lines are logged, and the pods' logs
are read back through the log views and the support bundle. Every value here
is made up.
"""

from __future__ import annotations

import io
import logging

import pytest

from app.log import configure_logging
from app.services.support_bundle.scrub import (
    LogStreamRedactor,
    Scrubber,
    redact_log_tail,
    redact_secrets,
)

FEED = "Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMTI"
API_TOKEN = "sddi_" + "Ab3dEf6hIj9kLm2nOp5qRs8t-Uv1wXy4z_Ab3dEf6hIj9kLm2nOpQ"
AGENT_KEY = "0123456789abcdef" * 3
TSIG = "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"
POLL = "/api/v1/firewall-feeds/feeds/1/blocklist.txt"

LINES = [
    (f'INFO:     10.0.0.1:5 - "GET {POLL}?token={FEED} HTTP/1.1" 200 OK', FEED),
    (f'10.0.0.1 - - [x] "GET {POLL}?format=f5&token={FEED} HTTP/1.1" 200 11 "-"', FEED),
    (f'request: "GET {POLL}?token={FEED} HTTP/1.1", upstream: "http://a{POLL}"', FEED),
    (f'"GET /api/v1/nmap/scans/1/stream?token={API_TOKEN} HTTP/1.1" 404', API_TOKEN),
    (f"rejected credential {API_TOKEN} for /api/v1/auth/me", API_TOKEN),
    (f"Authorization: Bearer%20{API_TOKEN}", API_TOKEN),
    (f"DNS_AGENT_KEY={AGENT_KEY}", AGENT_KEY),
    (f"SPATIUM_AGENT_KEY: {AGENT_KEY}", AGENT_KEY),
    (f'{{"dhcp_agent_key": "{AGENT_KEY}"}}', AGENT_KEY),
    (f"X-LG-Agent-Key: {AGENT_KEY}", AGENT_KEY),
    (f'key "ops." {{ algorithm hmac-sha256; secret "{TSIG}"; }};', TSIG),
    (f'{{"line": "secret \\"{TSIG}\\";"}}', TSIG),
]

HARMLESS = [
    "GET /api/v1/ipam/addresses?page_token=abc123&next_token=def HTTP/1.1",
    'call it with "?token=<token>" or an Authorization header',
    "DNS_AGENT_KEY is not configured",
    "dns_agent_key_configured: true",
    'no secret "tsig-main" is defined for this zone',
    "the sddi_ prefix marks an API token",
    "token bucket refilled, tokens=40",
]


@pytest.mark.parametrize("line,value", LINES)
def test_token_values_are_masked(line: str, value: str) -> None:
    for out in (
        redact_secrets(line)[0],
        redact_log_tail(line + "\n", 10, requested=500),
        "\n".join(LogStreamRedactor().feed(line)),
        Scrubber(enabled=True).text(line),
        Scrubber(enabled=False).text(line),
    ):
        assert value not in out
    # A second pass finds nothing, so the bundle's safety net stays quiet.
    once = redact_secrets(line)[0]
    assert redact_secrets(once) == (once, [])


@pytest.mark.parametrize("line", HARMLESS)
def test_harmless_text_is_left_alone(line: str) -> None:
    assert redact_secrets(line)[0] == line


def test_uvicorn_access_log_does_not_write_the_token() -> None:
    from uvicorn.logging import AccessFormatter

    configure_logging()
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setFormatter(AccessFormatter('%(client_addr)s - "%(request_line)s" %(status_code)s'))
    access = logging.getLogger("uvicorn.access")
    access.addHandler(handler)
    level = access.level
    access.setLevel(logging.INFO)
    try:
        access.info(
            '%s - "%s %s HTTP/%s" %d',
            "10.0.0.1:5",
            "GET",
            f"{POLL}?token={FEED}",
            "1.1",
            200,
        )
    finally:
        access.removeHandler(handler)
        access.setLevel(level)
    out = buf.getvalue()
    assert FEED not in out
    assert f"{POLL}?token=[REDACTED] HTTP/1.1" in out
    assert "200" in out
