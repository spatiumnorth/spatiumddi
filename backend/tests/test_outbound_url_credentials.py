"""Credentials travel in headers and bodies, not in an outbound URL, and
request lines are not logged."""

from __future__ import annotations

import ast
import io
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
import structlog

from app.config import settings
from app.log import configure_logging
from app.services.panos.client import PANOSClient, PANOSClientError
from app.services.support_bundle.scrub import redact_secrets

_KEY = "LUFRPT14dGhpc2lzYW1hZGV1cGtleWZvcnRlc3Rz=="
_PASSWORD = "p4ssw0rd-made-up&=?"

_OK = "<response status='success'><result><key>MINTED==</key></result></response>"


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[httpx.Request]:
    """Every request the real client code makes, answered by a stand-in."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, text=_OK)

    original = httpx.AsyncClient

    def factory(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs.pop("verify", None)
        return original(*args, transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    return seen


@pytest.fixture
def restored_logging() -> Iterator[None]:
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    client_levels = {n: logging.getLogger(n).level for n in ("httpx", "httpcore")}
    config = structlog.get_config()
    yield
    for handler in list(root.handlers):
        if handler not in handlers:
            root.removeHandler(handler)
    for handler in handlers:
        if handler not in root.handlers:
            root.addHandler(handler)
    root.setLevel(level)
    for name, value in client_levels.items():
        logging.getLogger(name).setLevel(value)
    structlog.configure(**config)


async def test_panos_xml_calls_carry_the_key_in_the_header_only(
    sent: list[httpx.Request],
) -> None:
    async with PANOSClient(host="pa.example.test", port=443, api_key=_KEY) as client:
        await client.get_system_info()
        await client.list_interfaces()
        await client.list_dhcp_leases()
        await client.list_registered_ips("quarantine")
        await client.register_ip_tag("10.0.0.9", "quarantine")
        await client.unregister_ip_tag("10.0.0.9", "quarantine")

    assert len(sent) == 6
    for request in sent:
        assert request.headers["x-pan-key"] == _KEY
        assert "key" not in request.url.params
        assert _KEY not in str(request.url)
        assert request.url.params["type"] in {"op", "user-id"}


async def test_panos_keygen_posts_the_password_in_the_body(
    sent: list[httpx.Request],
) -> None:
    key = await PANOSClient.keygen(
        host="pa.example.test", port=443, username="admin", password=_PASSWORD
    )

    assert key == "MINTED=="
    (request,) = sent
    assert request.method == "POST"
    assert dict(request.url.params) == {"type": "keygen"}
    assert request.headers["content-type"] == "application/x-www-form-urlencoded"
    assert parse_qs(request.content.decode()) == {"user": ["admin"], "password": [_PASSWORD]}


async def test_an_answer_that_quotes_the_request_is_masked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The error text is stored on the row as ``last_sync_error``."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, text=f"Bad request: GET /api/?type=op&key={_KEY} HTTP/1.1")

    original = httpx.AsyncClient

    def factory(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs.pop("verify", None)
        return original(*args, transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    async with PANOSClient(host="pa.example.test", port=443, api_key=_KEY) as client:
        with pytest.raises(PANOSClientError) as raised:
            await client.get_system_info()

    assert "LUFRPT" not in str(raised.value)
    assert "HTTP 400 Bad request" in str(raised.value) and "&key=***" in str(raised.value)


@pytest.mark.parametrize("level", ["INFO", "DEBUG"])
async def test_http_request_lines_are_not_logged(
    monkeypatch: pytest.MonkeyPatch, restored_logging: None, level: str
) -> None:
    monkeypatch.setattr(settings, "log_level", level)
    stream = io.StringIO()
    configure_logging("worker", stream=stream, level=level)

    transport = httpx.MockTransport(lambda request: httpx.Response(200))
    async with httpx.AsyncClient(transport=transport) as client:
        await client.get(f"https://pa.example.test/api/?key={_KEY}")
    logging.getLogger("httpx").warning("a warning still shows")
    logging.getLogger("app.example").info("our own lines still show")

    out = stream.getvalue()
    assert "HTTP Request" not in out and "LUFRPT" not in out, out
    assert "a warning still shows" in out and "our own lines still show" in out
    assert not logging.getLogger("httpcore").isEnabledFor(logging.INFO)


# Names of query parameters that carry a credential.
_CREDENTIAL_PARAMS = frozenset(
    {"key", "apikey", "api_key", "token", "access_token", "auth_token", "password", "secret"}
)
# The two left: Fingerbank documents ``key`` as a required query parameter, and
# the Technitium importer's ``token`` is still to move to a POST body. Neither
# request line is logged (see above), and the redactor masks both in older lines.
_ALLOWED = {
    ("services/profiling/fingerbank.py", "key"),
    ("services/dns_import/technitium.py", "token"),
}


def _credential_params(function: ast.AST) -> Iterator[str]:
    """Credential names ``function`` puts into what it passes as ``params=``.

    A dict literal at the call, or a local the function builds and then passes,
    by literal or by ``name["key"] = …``.
    """
    passed: set[str] = set()
    dicts: list[ast.expr] = []
    for node in ast.walk(function):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "params":
                    if isinstance(kw.value, ast.Name):
                        passed.add(kw.value.id)
                    else:
                        dicts.append(kw.value)
    for node in ast.walk(function):
        if not isinstance(node, ast.Assign | ast.AnnAssign) or node.value is None:
            continue
        for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
            if isinstance(target, ast.Name) and target.id in passed:
                dicts.append(node.value)
            elif (
                isinstance(target, ast.Subscript)
                and isinstance(target.value, ast.Name)
                and target.value.id in passed
                and isinstance(target.slice, ast.Constant)
                and target.slice.value in _CREDENTIAL_PARAMS
            ):
                yield str(target.slice.value)
    for expr in dicts:
        for node in ast.walk(expr):
            if isinstance(node, ast.Dict):
                for key in node.keys:
                    if isinstance(key, ast.Constant) and key.value in _CREDENTIAL_PARAMS:
                        yield str(key.value)


def test_no_http_call_puts_a_credential_in_its_query_string() -> None:
    app = Path(__file__).resolve().parents[1] / "app"
    found: set[tuple[str, str]] = set()
    for path in app.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                for name in _credential_params(node):
                    found.add((path.relative_to(app).as_posix(), name))
    assert found == _ALLOWED, "send it in a header or a POST body: URLs get logged"


@pytest.mark.parametrize(
    "source",
    [
        'async def f(c):\n    await c.get("/", params={"token": t})',
        'async def f(c):\n    q = dict(p)\n    q["key"] = k\n    await c.get("/", params=q)',
        'async def f(c):\n    q = {"password": p}\n    await c.get("/", params=q)',
    ],
)
def test_the_query_string_guard_sees_each_shape(source: str) -> None:
    assert list(_credential_params(ast.parse(source).body[0]))


# Request lines as httpx wrote them into the pod log, JSON and all.
_OLD_LINE = (
    '{"event": "HTTP Request: GET https://192.0.2.1/api/?type=op&cmd=%3Cshow%3E'
    '&key=<k> \\"HTTP/1.1 200 OK\\"", "logger": "httpx"}'
)


@pytest.mark.parametrize(
    "line",
    [
        _OLD_LINE.replace("<k>", "LUFRPT14dGhpc2lzYW1hZGV1cGtleWZvcnRlc3Rz%3D%3D"),
        "POST https://api.example.test/interrogate?key=0123456789abcdef0123456789abcdef01234567",
        "GET http://tdns:5380/api/zones/list?token=4f2a9c1d7e&pageNumber=1",
        "GET /feeds/x/blocklist.txt?token=sddi_fw_abcdefgh12345678 HTTP/1.1",
        "GET https://h.example.test/x?apikey=abcdef123456",
        "GET https://h.example.test/x?a=1&access_token=abcdef123456",
        "GET https://h.example.test/x?session_token=abcdef123456",
        "https://pa.example.test/api/?type=keygen&user=admin&password=abcdef123456",
    ],
)
def test_credentials_in_an_old_url_are_masked(line: str) -> None:
    cleaned, kinds = redact_secrets(line)
    for value in ("LUFRPT", "0123456789abcdef", "4f2a9c1d7e", "abcdefgh1234", "abcdef123456"):
        assert value not in cleaned, cleaned
    assert kinds and "[REDACTED]" in cleaned
    assert redact_secrets(cleaned) == (cleaned, [])


def test_masking_keeps_the_rest_of_the_line() -> None:
    cleaned, _ = redact_secrets(_OLD_LINE.replace("<k>", _KEY))
    assert cleaned == _OLD_LINE.replace("<k>", "[REDACTED]")


@pytest.mark.parametrize(
    "line",
    [
        '"GET /api/v1/tags/values?key=env HTTP/1.1" 200',
        '"GET /api/v1/tags/values?key=cost_center&q=a HTTP/1.1" 200',
        "GET /api/v1/dns/tsig-keys?tsig_key=ddns-update-key.example HTTP/1.1",
        '{"event": "cache_miss", "key": "dns:zone:example.test.:serial"}',
        "monkey=banana keyboard=qwerty-layout-us-international",
        "idempotency key=8f14e45fceea167a5a36dedd4bea2543",
        "the token expired; request a new one",
        "GET /api/v1/ipam/addresses?page_size=500&sort=hostname HTTP/1.1",
    ],
)
def test_ordinary_lines_are_left_alone(line: str) -> None:
    assert redact_secrets(line) == (line, [])
