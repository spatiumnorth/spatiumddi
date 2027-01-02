"""Block list entries fetched apart from the config bundle (#4041).

A bundle for this agent names each response-policy zone's entries by the
SHA-256 of their JSON. The agent fetches the ones it does not hold and puts
them in place before anything reads, caches or applies the bundle, so the
cache, a restart with the control plane down and a revert see it whole. What
must never happen is a zone applied without its entries.
"""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
from typing import Any, Self

import httpx
import pytest

from spatium_dns_agent.blocklist_entries import iter_entries
from spatium_dns_agent.blocklist_stream import CACHE_DIR, PATH
from spatium_dns_agent.cache import ensure_layout, load_config

from .test_config_revert import _Driver, _loop

ZONE = "spatium-blocklist.rpz."


def _doc(*domains: str) -> tuple[str, bytes]:
    entries = [{"domain": d, "action": "block"} for d in domains]
    raw = json.dumps(entries).encode()
    return hashlib.sha256(raw).hexdigest(), gzip.compress(raw)


def _marker(digest: str) -> dict[str, Any]:
    # ``blocklist_pack.stream_marker`` on the control plane.
    return {"packed": {}, "count": 0, "domains_gz": None, "entries_sha256": digest}


def _bundle(etag: str, digest: str, views: tuple[str | None, ...] = (None,)) -> dict[str, Any]:
    return {
        "etag": etag,
        "structural_etag": "s-" + digest[:8],
        "zones": [],
        "blocklists": [
            {"rpz_zone_name": ZONE, "view_name": v, "entries": [_marker(digest)], "exceptions": []}
            for v in views
        ],
        "pending_record_ops": [],
    }


class _Http:
    """The control plane: a queue of bundles, and the entries by SHA-256."""

    def __init__(self, bundles: list[dict[str, Any]], docs: dict[str, bytes]):
        self.bundles = bundles
        self.docs = docs
        self.fetched: list[str] = []
        self.down = False

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def get(self, url: str, headers: dict[str, str] | None = None) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("control plane is away")
        req = httpx.Request("GET", url)
        if url.startswith(PATH):
            digest = url.removeprefix(PATH)
            self.fetched.append(digest)
            if digest not in self.docs:
                return httpx.Response(503, headers={"Retry-After": "5"}, request=req)
            return httpx.Response(200, content=self.docs[digest], request=req)
        return httpx.Response(200, json=self.bundles.pop(0), request=req)

    def post(self, url: str, headers: dict[str, str], json: dict[str, Any]) -> httpx.Response:
        return httpx.Response(200, json={}, request=httpx.Request("POST", url))


class _Capturing(_Driver):
    def __init__(self, state_dir: Path):
        super().__init__(state_dir)
        self.entries: list[list[str]] = []
        self.refuse: str | None = None

    def apply_config(self, bundle: dict[str, Any]) -> None:
        super().apply_config(bundle)
        names = [e["domain"] for e in iter_entries(bundle["blocklists"][0])]
        if self.refuse in names:
            raise RuntimeError("named-checkconf failed")
        self.entries.append(names)


@pytest.fixture(autouse=True)
def _quiet(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("spatium_dns_agent.sync.push_rendered_config", lambda *a: None)
    monkeypatch.setattr("spatium_dns_agent.sync.BLOCKLIST_RETRY_SECONDS", 0.0)
    monkeypatch.setattr("spatium_dns_agent.sync.time.sleep", lambda s: None)


def _agent(tmp_path: Path, http: _Http) -> tuple[Any, _Capturing]:
    ensure_layout(tmp_path)
    driver = _Capturing(tmp_path)
    loop = _loop(tmp_path, driver)
    loop._client = lambda timeout=0: http  # type: ignore[method-assign]
    return loop, driver


def _held(tmp_path: Path) -> set[str]:
    return {p.name.partition(".")[0] for p in (tmp_path / CACHE_DIR).iterdir()}


def test_only_entries_not_held_are_fetched(tmp_path: Path) -> None:
    one, one_gz = _doc("a.example")
    two, two_gz = _doc("a.example", "b.example")
    http = _Http(
        [
            # Two views with the same entries: one fetch.
            _bundle("e1", one, ("internal", "external")),
            # A record change: the same entries, held.
            _bundle("e2", one, ("internal", "external")),
            _bundle("e3", two),
        ],
        {one: one_gz, two: two_gz},
    )
    loop, driver = _agent(tmp_path, http)

    loop._poll_once()
    assert driver.entries == [["a.example"]] and http.fetched == [one]
    cached, _ = load_config(tmp_path)
    assert cached is not None
    assert [z["entries"] for z in cached["blocklists"]] == [
        [{"domain": "a.example", "action": "block"}]
    ] * 2, "the cache holds them whole, for a restart or an older agent image"

    loop._poll_once()
    assert http.fetched == [one]
    assert loop._current_etag == "e2"

    loop._poll_once()
    assert driver.entries[-1] == ["a.example", "b.example"] and http.fetched == [one, two]
    assert _held(tmp_path) == {two}


def test_entries_that_cannot_be_had_apply_nothing(tmp_path: Path) -> None:
    one, one_gz = _doc("a.example")
    two, two_gz = _doc("b.example")
    changed = _bundle("e2", two)
    changed["pending_record_ops"] = [{"op_id": "op-1", "zone_name": "z.", "op": "create"}]
    http = _Http(
        [_bundle("e1", one), changed, _bundle("e2", two), _bundle("e2", two), _bundle("e2", two)],
        {one: one_gz},
    )
    loop, driver = _agent(tmp_path, http)
    loop._poll_once()

    for _ in range(3):
        loop._poll_once()
    assert driver.entries == [["a.example"]], "nothing was applied"
    assert loop._current_etag == "e1", "so the next poll is answered again"
    assert loop._live_etag == "e1", "and e2 is not reported as running"
    cached, etag = load_config(tmp_path)
    assert etag == "e1" and cached is not None and cached["blocklists"][0]["entries"]
    assert loop.heartbeat.daemon_status["status"] == "degraded"
    assert any(a["op_id"] == "op-1" and a["result"] == "error" for a in loop.heartbeat.pending_acks)

    http.docs[two] = two_gz
    loop._poll_once()
    assert driver.entries[-1] == ["b.example"]
    assert loop.heartbeat.daemon_status == {"status": "ok"}


def test_a_damaged_or_wrong_copy_is_not_loaded(tmp_path: Path) -> None:
    one, one_gz = _doc("a.example")
    http = _Http([_bundle("e1", one), _bundle("e2", one)], {one: one_gz})
    loop, driver = _agent(tmp_path, http)
    loop._poll_once()
    (tmp_path / CACHE_DIR / f"{one}.json.gz").write_bytes(one_gz[:10])
    loop._poll_once()
    assert http.fetched == [one, one] and loop._current_etag == "e2"

    two, _ = _doc("b.example")
    http.docs[two] = one_gz  # not what the name says
    http.bundles = [_bundle("e3", two)]
    loop._poll_once()
    assert loop._current_etag == "e2" and driver.entries == [["a.example"]]
    assert _held(tmp_path) == {one}


def test_a_restart_with_the_control_plane_away_serves_the_lists(tmp_path: Path) -> None:
    one, one_gz = _doc("a.example")
    http = _Http([_bundle("e1", one)], {one: one_gz})
    loop, _ = _agent(tmp_path, http)
    loop._poll_once()

    http.down = True
    driver = _Capturing(tmp_path)
    again = _loop(tmp_path, driver)
    again._client = lambda timeout=0: http  # type: ignore[method-assign]
    again._poll_once()
    assert driver.entries == [["a.example"]]


def test_a_list_that_fails_to_apply_reverts_with_the_previous_lists(tmp_path: Path) -> None:
    one, one_gz = _doc("a.example")
    two, two_gz = _doc("bad.example")
    http = _Http([_bundle("e1", one), _bundle("e2", two)], {one: one_gz, two: two_gz})
    loop, driver = _agent(tmp_path, http)
    driver.refuse = "bad.example"
    loop._poll_once()
    loop._poll_once()
    assert driver.entries[-1] == ["a.example"]
    assert loop.apply_status.etag == "e1" and loop.apply_status.failed_etag == "e2"


def test_an_agent_that_cannot_fetch_them_fails_on_the_marker() -> None:
    """The 1.1.2 agent reads ``entries`` with ``iter_entries``. Served a bundle
    that only names them (rolled back under a control plane that still holds
    one), it must fail the apply, not load an empty block list."""
    zone = {"entries": [_marker("0" * 64)]}
    with pytest.raises(TypeError):
        list(iter_entries(zone))
