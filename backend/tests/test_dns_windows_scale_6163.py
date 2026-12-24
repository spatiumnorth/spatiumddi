"""Windows DNS writes stay possible and whole at real-world sizes (#6163).

Putting the old records back doubled every write script, so a name with a few
values, a long zone name or a bulk edit ran past the Windows command line."""

from __future__ import annotations

import base64
import re
from types import SimpleNamespace
from typing import Any

import pytest
import winrm

from app.drivers import _winrm
from app.drivers.dns import windows
from app.drivers.dns.base import RecordChange, RecordData, RRsetData, RRsetMember

SERVER = SimpleNamespace(id="s1", name="w1", host="dc1.test", credentials_encrypted=b"x")


class _Host:
    """A WinRM session that keeps each script and how it arrived."""

    def __init__(self) -> None:
        self.command_line: list[str] = []
        self.stdin: list[str] = []
        self._pending = b""

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        host = self

        class _Protocol:
            def open_shell(self) -> str:
                return "shell"

            def run_command(self, shell_id: str, command: str) -> str:
                assert len(command) < 8191
                return "command"

            def send_command_input(
                self, shell_id: str, command_id: str, data: bytes, end: bool = False
            ) -> None:
                host._pending += data
                if end:
                    host.stdin.append(base64.b64decode(host._pending).decode("utf-16-le"))
                    host._pending = b""

            def get_command_output(self, shell_id: str, command_id: str) -> tuple:
                return _reply(host.stdin[-1]), b"", 0

            def cleanup_command(self, shell_id: str, command_id: str) -> None:
                pass

            def close_shell(self, shell_id: str) -> None:
                pass

        class _Session:
            protocol = _Protocol()

            def run_cmd(self, command: str) -> Any:
                script = base64.b64decode(command.split()[-1]).decode("utf-16-le")
                host.command_line.append(script)
                return SimpleNamespace(status_code=0, std_out=_reply(script), std_err=b"")

        return _Session()


def _reply(script: str) -> bytes:
    return b'{"change_index":0,"ok":true}' if "change_index" in script else b""


@pytest.fixture
def host(monkeypatch: pytest.MonkeyPatch) -> _Host:
    fake = _Host()
    monkeypatch.setattr(winrm, "Session", fake)
    monkeypatch.setattr(
        _winrm.socket, "create_connection", lambda *a, **kw: SimpleNamespace(close=lambda: None)
    )
    monkeypatch.setattr(windows, "_load_credentials", lambda server: {})
    return fake


def _change(rtype: str, values: list[str], *, zone: str = "example.com.") -> RecordChange:
    return RecordChange(
        op="update",
        zone_name=zone,
        record=RecordData(name="@", record_type=rtype, value=values[-1], ttl=300),
        target_serial=1,
        rrset=RRsetData(ttl=300, members=tuple(RRsetMember(value=v) for v in values)),
    )


_APEX_TXT = [f"site-verification-{i}=0123456789abcdef0123456789abcdef" for i in range(12)]


async def test_a_name_with_many_txt_values_is_written(host: _Host) -> None:
    await windows.WindowsDNSDriver().apply_record_change(SERVER, _change("TXT", _APEX_TXT))
    (script,) = host.stdin
    assert all(f"'{v}'" in script for v in _APEX_TXT)


async def test_a_long_zone_name_can_still_be_read(host: _Host) -> None:
    zone = ".".join(["z" * 60] * 3) + ".test"
    assert await windows.WindowsDNSDriver()._pull_zone_records_winrm(SERVER, zone) == []
    (script,) = host.stdin
    assert f"-ZoneName '{zone}'" in script


def test_other_callers_are_still_refused_over_the_budget(host: _Host) -> None:
    with pytest.raises(_winrm.WinRMCommandTooLong):
        _winrm.run_ps("dc1.test", {}, "x" * 4000)
    assert host.stdin == []


@pytest.mark.parametrize("batched", [False, True])
@pytest.mark.parametrize("rtype,value", [("A", "10.0.0.1"), ("TXT", "v")])
async def test_every_record_write_takes_the_server_lock(
    host: _Host, batched: bool, rtype: str, value: str
) -> None:
    change = _change(rtype, [value])
    if batched:
        await windows.WindowsDNSDriver().apply_record_changes(SERVER, [change])
    else:
        await windows.WindowsDNSDriver().apply_record_change(SERVER, change)
    write = (host.command_line + host.stdin)[-1]
    assert "Threading.Mutex" in write
    assert write.index("WaitOne") < write.index("Remove-DnsServerResourceRecord")


async def test_two_spellings_of_one_target_are_added_once(host: _Host) -> None:
    change = _change("NS", ["ns1", "NS1.example.com."])
    await windows.WindowsDNSDriver().apply_record_change(SERVER, change)
    write = (host.command_line + host.stdin)[-1]
    attempt = re.split(r"\$f\s*=\s*\$_", write)[0]
    assert (
        attempt.count("-NameServer 'ns1.example.com.'")
        + attempt.count("-NameServer 'NS1.example.com.'")
        == 1
    )


@pytest.mark.asyncio
async def test_one_long_txt_is_not_limited_by_the_command_line(host: _Host) -> None:
    value = "x" * 4000
    change = RecordChange(
        op="update",
        zone_name="example.com.",
        record=RecordData(name="web", record_type="TXT", value=value, ttl=300),
        target_serial=1,
        rrset=RRsetData(ttl=300, members=(RRsetMember(value=value),)),
    )

    await windows.WindowsDNSDriver()._apply_record_change_winrm(SERVER, change)

    assert any("Remove-DnsServerResourceRecord" in script for script in host.stdin)
