"""WinRM output is read as the UTF-8 PowerShell is told to write (#6168), and
every call gives up on an unreachable port in seconds (#6169)."""

from __future__ import annotations

import base64
from typing import Any

import pytest
import winrm

from app.drivers import _winrm
from app.drivers.dns import windows as dns_windows

_CREDS = {"username": "u", "password": "p"}


class _Result:
    status_code = 0
    std_err = b""

    def __init__(self, out: bytes) -> None:
        self.std_out = out


def _fake_windows(monkeypatch: pytest.MonkeyPatch, text: str) -> list[str]:
    """A Windows host: writes the OEM code page unless the script asks for UTF-8."""
    sent: list[str] = []

    class _Session:
        def __init__(self, *a: Any, **kw: Any) -> None:
            pass

        def run_cmd(self, command: str) -> _Result:
            script = base64.b64decode(command.rsplit(" ", 1)[1]).decode("utf-16-le")
            sent.append(script)
            utf8 = "[Console]::OutputEncoding" in script and "UTF8Encoding" in script
            return _Result(text.encode("utf-8" if utf8 else "cp850", errors="replace"))

    class _Sock:
        def close(self) -> None:
            pass

    monkeypatch.setattr(winrm, "Session", _Session)
    monkeypatch.setattr(_winrm.socket, "create_connection", lambda *a, **kw: _Sock())
    return sent


def test_non_ascii_output_is_returned_intact(monkeypatch: pytest.MonkeyPatch) -> None:
    text = '{"name":"b\u00fccher.test","text":"Z\u00fcrich caf\u00e9","desc":"R\u00e9ception"}'
    sent = _fake_windows(monkeypatch, text)
    assert _winrm.run_ps("host.test", _CREDS, "Get-Thing") == text
    # The script itself is unchanged after the added line.
    assert sent[0].endswith("\nGet-Thing")


def test_size_budget_counts_what_is_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = _fake_windows(monkeypatch, "")
    _winrm.run_ps("host.test", _CREDS, "Get-Thing")
    assert _winrm.encoded_command_len("Get-Thing") == len(
        base64.b64encode(sent[0].encode("utf-16-le"))
    )


def test_dns_calls_give_up_on_a_dead_port_quickly(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[Any, Any]] = []

    def dead(addr: Any, timeout: Any = None) -> Any:
        calls.append((addr, timeout))
        raise TimeoutError("timed out")

    def no_session(*a: Any, **kw: Any) -> Any:
        raise AssertionError("pywinrm must not be reached")

    monkeypatch.setattr(_winrm.socket, "create_connection", dead)
    monkeypatch.setattr(winrm, "Session", no_session)
    server = type("S", (), {"host": "192.0.2.1"})()
    with pytest.raises(RuntimeError, match="cannot connect to 192.0.2.1:5985 within 10s"):
        dns_windows._run_ps(server, _CREDS, "1")
    assert calls == [(("192.0.2.1", 5985), 10.0)]


def test_a_proxied_endpoint_is_not_probed_directly(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_windows(monkeypatch, "ok")

    def dead(*a: Any, **kw: Any) -> Any:
        raise AssertionError("no direct connect when a proxy applies")

    monkeypatch.setattr(_winrm.socket, "create_connection", dead)
    monkeypatch.setenv("http_proxy", "http://proxy.test:3128")
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    assert _winrm.run_ps("host.test", _CREDS, "1") == "ok"
