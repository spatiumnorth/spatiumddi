"""#5587 — the projected service-account token rotates in place; the
supervisor must re-read it instead of sending the one it read at start."""

from __future__ import annotations

import http.client
from pathlib import Path

import pytest

from spatium_supervisor import k8s_api, k8s_proxy


class _Resp:
    def __init__(self, status: int, body: bytes = b"ok") -> None:
        self.status = status
        self._body = body

    def read(self) -> bytes:
        return self._body


class _Server:
    """Fake apiserver: accepts only ``valid``; records Authorization headers."""

    def __init__(self) -> None:
        self.valid = "A"
        self.seen: list[str] = []

    def factory(self, *a: object, **kw: object) -> "_Conn":
        return _Conn(self)


class _Conn:
    def __init__(self, srv: _Server) -> None:
        self.srv = srv
        self._auth = ""

    def request(self, method: str, path: str, body=None, headers=None) -> None:
        self._auth = (headers or {}).get("Authorization", "")
        self.srv.seen.append(self._auth)

    def getresponse(self) -> _Resp:
        ok = self._auth == f"Bearer {self.srv.valid}"
        return _Resp(200 if ok else 401)

    def close(self) -> None:
        pass


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    tok = tmp_path / "token"
    tok.write_text("A\n")
    ca = tmp_path / "ca.crt"
    ca.write_text("x")
    clock = [1000.0]
    srv = _Server()
    cfg = k8s_api.KubeConfig(
        host="h", port=6443, token="A", ca_path=str(ca), namespace="n", in_cluster=True
    )
    monkeypatch.setattr(k8s_api, "_SA_TOKEN_PATH", tok)
    monkeypatch.setattr(k8s_api, "_config_cache", cfg)
    monkeypatch.setattr(k8s_api, "_config_resolved", True)
    monkeypatch.setattr(k8s_api, "_token_value", None)
    monkeypatch.setattr(k8s_api, "_token_read_at", None)
    monkeypatch.setattr(k8s_api.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(k8s_api, "_ssl_context", lambda ca: object())
    monkeypatch.setattr(http.client, "HTTPSConnection", srv.factory)

    class _Ctx:
        def load_verify_locations(self, **kw: object) -> None:
            pass

    monkeypatch.setattr(k8s_proxy.ssl, "create_default_context", lambda: _Ctx())
    return tok, clock, srv


def test_token_reread_after_window(env) -> None:
    tok, clock, srv = env
    assert k8s_api._request("GET", "/x")[0] == 200
    tok.write_text("B\n")
    srv.valid = "B"
    clock[0] += 30  # inside the window: cached
    assert k8s_api.current_token() == "A"
    clock[0] += 31
    assert k8s_api._request("GET", "/x")[0] == 200
    assert srv.seen == ["Bearer A", "Bearer B"]


def test_401_with_rotated_file_retries_once(env) -> None:
    tok, clock, srv = env
    assert k8s_api._request("GET", "/x")[0] == 200
    tok.write_text("B\n")
    srv.valid = "B"
    clock[0] += 5  # cache still fresh, so only the 401 path can notice
    assert k8s_api._request("GET", "/x")[0] == 200
    assert srv.seen == ["Bearer A", "Bearer A", "Bearer B"]


def test_401_with_unchanged_token_does_not_loop(env) -> None:
    _tok, _clock, srv = env
    srv.valid = "Z"
    assert k8s_api._request("GET", "/x")[0] == 401
    assert srv.seen == ["Bearer A"]


def test_401_after_rotation_to_bad_token_retries_at_most_once(env) -> None:
    tok, clock, srv = env
    srv.valid = "Z"
    k8s_api._request("GET", "/x")
    tok.write_text("B\n")
    clock[0] += 5
    assert k8s_api._request("GET", "/x")[0] == 401
    assert srv.seen == ["Bearer A", "Bearer A", "Bearer B"]


def test_kubeconfig_token_is_static(env, monkeypatch: pytest.MonkeyPatch) -> None:
    tok, clock, _srv = env
    cfg = k8s_api.KubeConfig("h", 6443, "KC", None, "n", in_cluster=False)
    monkeypatch.setattr(k8s_api, "_config_cache", cfg)
    tok.write_text("B\n")
    clock[0] += 500
    assert k8s_api.current_token() == "KC"


def test_proxy_uses_rotating_token(env) -> None:
    tok, clock, srv = env
    assert k8s_proxy._call_local_kubeapi("GET", "/x", b"", {})[0] == 200
    tok.write_text("B\n")
    srv.valid = "B"
    clock[0] += 5
    assert k8s_proxy._call_local_kubeapi("GET", "/x", b"", {})[0] == 200
    assert srv.seen == ["Bearer A", "Bearer A", "Bearer B"]
    clock[0] += 100
    tok.write_text("A\n")
    srv.valid = "A"
    assert k8s_proxy._call_local_kubeapi("GET", "/x", b"", {})[0] == 200
    assert srv.seen[-1] == "Bearer A"


def test_no_consumer_reads_cfg_token_directly() -> None:
    root = Path(k8s_api.__file__).parent
    for f in ("k8s_api.py", "k8s_proxy.py"):
        src = (root / f).read_text()
        assert "{cfg.token}" not in src, f
