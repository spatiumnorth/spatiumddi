"""#7139: Test connection of an HTTPS PUT destination passes as often as it is pressed.

This kind cannot delete, so the small file that a test sends stays at the
receiver. Its name was always the same, and a receiver that never writes over
a file (Gitea's package registry, a Nexus repository as its form makes it)
refused it from the second test on. The driver runs here against such a
receiver in this process.
"""

from __future__ import annotations

import datetime as dt
import re
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from app.services.backup.targets import https_put
from app.services.backup.targets.base import ARCHIVE_NAME_RE, BackupDestinationError
from app.services.backup.targets.https_put import HttpsPutDestination

ARCHIVE = b"PK\x03\x04 an archive"
PROBE = r"spatiumddi-test-\d{8}-\d{6}-[0-9a-f]{6}\.bin"

#: The page that Nexus answers with. What is wrong stands far below its head.
PAGE = (
    "<!DOCTYPE html>\n<html>\n<head>\n  <title>400 - Nexus Repository</title>\n"
    + '  <link rel="stylesheet" type="text/css" href="../static/css/page.css"/>\n' * 5
    + "</head>\n<body>%s</body>\n</html>\n"
)


class _Receiver(ThreadingHTTPServer):
    """It keeps every file as it is, and refuses the way Gitea or Nexus does."""

    daemon_threads = True

    def __init__(self, way: str) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.way = way
        self.read_only = False
        #: Answers every request with this instead: status, words, headers.
        self.instead: tuple[int, str, dict[str, str]] | None = None
        self.files: dict[str, bytes] = {}

    def answer(self, name: str, body: bytes) -> tuple[int, str, dict[str, str]]:
        if self.instead:
            return self.instead
        if self.way == "gitea" and self.read_only:
            return 403, "no right to write", {}
        if name in self.files:
            if self.way == "gitea":
                return 409, "package file already exists", {}
            return 400, PAGE % f"{name} cannot be updated", {}
        if self.read_only:
            return 400, PAGE % f"{name} is read-only", {}
        self.files[name] = body
        return 201, "", {}


class _Handler(BaseHTTPRequestHandler):
    server: _Receiver

    def log_message(self, *_args: Any) -> None:
        pass

    def do_PUT(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        status, words, headers = self.server.answer(self.path.rpartition("/")[2], body)
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(words)))
        self.end_headers()
        self.wfile.write(words.encode())


@pytest.fixture(params=["gitea", "nexus"])
def receiver(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> Iterator[_Receiver]:
    async def allowed(_self: object, _config: dict[str, Any]) -> None:
        """The receiver of this test is on the loopback, which the product refuses."""

    monkeypatch.setattr(HttpsPutDestination, "validate_config_network", allowed)
    server = _Receiver(request.param)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


driver = HttpsPutDestination()


def _config(receiver: _Receiver) -> dict[str, Any]:
    return {"url": f"http://127.0.0.1:{receiver.server_address[1]}/backups/{{filename}}"}


async def test_it_passes_however_often_it_is_pressed(receiver: _Receiver) -> None:
    config = _config(receiver)
    for n in range(1, 4):
        answer = await driver.test_connection(config=config)
        assert answer["ok"], answer
        # Each one leaves a file of 16 bytes, and the answer names it.
        assert len(receiver.files) == n
        left = list(receiver.files)[-1]
        assert re.fullmatch(PROBE, left)
        assert len(receiver.files[left]) == 16
        assert f"test file {left!r} stays on the receiver" in answer["detail"]
        assert answer["probe_retained"] is True


async def test_two_tests_in_the_same_second(
    receiver: _Receiver, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Clock(dt.datetime):
        @classmethod
        def now(cls, tz: dt.tzinfo | None = None) -> _Clock:
            return cls(2026, 12, 31, 2, 0, 0, tzinfo=tz)

    monkeypatch.setattr(https_put, "datetime", _Clock, raising=False)
    for _ in range(2):
        answer = await driver.test_connection(config=_config(receiver))
        assert answer["ok"], answer
    assert len(receiver.files) == 2


async def test_a_receiver_that_takes_nothing_any_more_fails(receiver: _Receiver) -> None:
    config = _config(receiver)
    assert (await driver.test_connection(config=config))["ok"]
    receiver.read_only = True
    answer = await driver.test_connection(config=config)
    assert answer["ok"] is False
    with pytest.raises(BackupDestinationError):
        await driver.write(
            config=config, filename="spatiumddi-backup-20261231-020000.zip", archive_bytes=ARCHIVE
        )


@pytest.mark.parametrize(
    "refusal",
    [
        (400, PAGE % "no", {}),
        (401, "sign in first", {}),
        (403, "no right to write", {}),
        (405, "not here", {}),
        (409, "it is there already", {}),
        (307, "", {"Location": "https://elsewhere.test/backups"}),
        (500, "out of order", {}),
    ],
    ids=lambda refusal: str(refusal[0]),
)
async def test_an_answer_that_fails_names_the_file(
    receiver: _Receiver, refusal: tuple[int, str, dict[str, str]]
) -> None:
    """So that somebody can look for it in the receiver's own log."""
    receiver.instead = refusal
    answer = await driver.test_connection(config=_config(receiver))
    assert answer["ok"] is False
    assert re.search(PROBE, answer["error"]), answer


async def test_no_archive_list_shows_the_file_of_a_test(receiver: _Receiver) -> None:
    """A second, readable destination on the same store lists and prunes archives by name."""
    await driver.test_connection(config=_config(receiver))
    [left] = receiver.files
    assert ARCHIVE_NAME_RE.match(left) is None


async def test_the_answer_does_not_ask_for_the_file_to_be_removed(receiver: _Receiver) -> None:
    """On Gitea's page that takes the whole version away, archives included."""
    answer = await driver.test_connection(config=_config(receiver))
    assert "remove it" not in answer["detail"]


async def test_the_answer_says_that_a_rule_by_number_counts_the_file(
    receiver: _Receiver,
) -> None:
    """Where the newest seven files are kept, each test pushes one archive out."""
    answer = await driver.test_connection(config=_config(receiver))
    assert "keeps a number of files or versions counts it like an archive" in answer["detail"]
    assert answer["detail"].endswith("so use a rule by age.")
    assert "in the way" not in answer["detail"]


def test_the_form_says_that_each_test_leaves_a_file() -> None:
    [notice] = [f.description or "" for f in driver.config_fields if f.type == "notice"]
    assert "Each connection test leaves one more file of 16 bytes there" in notice
    assert "keeps a number of files or versions counts these files like archives" in notice
