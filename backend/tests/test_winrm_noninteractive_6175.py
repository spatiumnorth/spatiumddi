"""#6175: PowerShell over WinRM runs with ``-NonInteractive``.

A cmdlet that asked for confirmation waited for an answer that never came, so
the call never returned. Run against pywinrm's own ``Session`` with only its
WSMan protocol replaced, so the command line and the error cleaning are the
ones a Windows host would see and the caller would get back.
"""

from __future__ import annotations

import base64
from typing import Any

import pytest
import winrm

from app.drivers import _winrm

_CLIXML = (
    b"#< CLIXML\r\n"
    b'<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
    b'<S S="Error">Read and Prompt functionality is not available._x000D__x000A_</S>'
    b"</Objs>"
)


class _Protocol:
    def __init__(self, stderr: bytes, status: int) -> None:
        self.commands: list[str] = []
        self._output = (b"out", stderr, status)

    def open_shell(self) -> str:
        return "shell"

    def run_command(self, shell_id: str, command: str, args: Any = ()) -> str:
        self.commands.append(command)
        return "command"

    def get_command_output(self, shell_id: str, command_id: str) -> tuple[bytes, bytes, int]:
        return self._output

    def cleanup_command(self, shell_id: str, command_id: str) -> None:
        pass

    def close_shell(self, shell_id: str) -> None:
        pass


class _Socket:
    def close(self) -> None:
        pass


def _fake_session(monkeypatch: pytest.MonkeyPatch, stderr: bytes, status: int) -> _Protocol:
    protocol = _Protocol(stderr, status)
    real_init = winrm.Session.__init__

    def init(self: winrm.Session, *args: Any, **kwargs: Any) -> None:
        real_init(self, *args, **kwargs)
        self.protocol = protocol

    monkeypatch.setattr(winrm.Session, "__init__", init)
    # The port check in front of the session (#6169).
    monkeypatch.setattr(_winrm.socket, "create_connection", lambda *a, **kw: _Socket())
    return protocol


def test_script_is_sent_non_interactive(monkeypatch: pytest.MonkeyPatch) -> None:
    protocol = _fake_session(monkeypatch, b"", 0)

    assert _winrm.run_ps("host", {"username": "u", "password": "p"}, "Get-Date") == "out"

    (command,) = protocol.commands
    head, encoded = command.rsplit(" ", 1)
    assert head == "powershell -NonInteractive -encodedcommand"
    assert base64.b64decode(encoded).decode("utf-16-le").endswith("Get-Date")


def test_error_text_is_still_cleaned(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_session(monkeypatch, _CLIXML, 1)

    with pytest.raises(RuntimeError) as caught:
        _winrm.run_ps("host", {"username": "u", "password": "p"}, "Get-Date")

    assert str(caught.value) == "winrm exit=1: Read and Prompt functionality is not available."


def test_longest_command_fits_the_cmd_line() -> None:
    # CMD.EXE takes 8191 characters. The largest script ``run_ps`` accepts,
    # plus the words in front of it, has to stay under that with room for
    # WinRS's own ``cmd /c`` wrapper.
    line = "powershell -NonInteractive -encodedcommand " + "A" * _winrm.MAX_ENCODED_COMMAND
    assert len(line) < 8191 - 200
