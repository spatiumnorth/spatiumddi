"""#6371: a silent single address reads "down", and IPv6 targets are scanned.

The stand-in nmap writes what nmap 7.95 wrote in each case.
"""

from __future__ import annotations

import socket
import sys
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.nmap import NmapScan
from app.services.nmap import runner

_HEAD = "<nmaprun><runstats>"
_TAIL = "</runstats></nmaprun>"


def _runstats(up: int, down: int) -> str:
    return f'{_HEAD}<hosts up="{up}" down="{down}" total="{up + down}"/>{_TAIL}'


@pytest.mark.parametrize(
    ("up", "down", "state"),
    [(0, 1, "down"), (1, 0, "up"), (0, 0, "unknown"), (0, 256, "unknown")],
)
def test_one_address_without_a_host_element(up: int, down: int, state: str) -> None:
    assert runner.parse_nmap_xml(_runstats(up, down))["host_state"] == state


@pytest.mark.parametrize(("args", "state"), [("nmap -Pn --open", "unknown"), ("nmap --open", "up")])
def test_pn_does_not_make_a_listed_nowhere_address_up(args: str, state: str) -> None:
    """nmap 7.95 wrote up="1" and no host for a silent routed address."""
    xml = _runstats(1, 0).replace("<nmaprun>", f'<nmaprun args="{args}">')

    assert runner.parse_nmap_xml(xml)["host_state"] == state


@pytest.mark.parametrize(
    ("target", "extra", "added"),
    [
        ("fd00:6371::10", None, True),
        ("fd00:6371::10/126", None, True),
        ("fd00:6371::10", "-6 --reason", True),
        ("192.0.2.9", None, False),
        ("192.0.2.0/30", None, False),
        ("router1.example.test", None, False),
    ],
)
def test_an_ipv6_target_gets_dash_6_once(target: str, extra: str | None, added: bool) -> None:
    argv = runner.build_argv(target, "quick", None, extra)

    assert argv.count("-6") == (1 if added else 0)


_FAKE = """#!{python}
import sys
args = sys.argv[1:]
with open(args[args.index("-oX") + 1], "w") as out:
    out.write({xml!r})
with open({seen!r}, "w") as out:
    out.write(" ".join(args))
print("WARNING: No targets were specified, so 0 hosts scanned.")
"""


def _fake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, xml: str) -> Path:
    seen = tmp_path / "args"
    script = tmp_path / "nmap"
    script.write_text(_FAKE.format(python=sys.executable, xml=xml, seen=str(seen)))
    script.chmod(0o755)
    monkeypatch.setattr(runner, "_BASE_ARGS", [str(script), "-oN", "-"])
    return seen


async def _run(db: AsyncSession, target: str, extra: str | None = None) -> NmapScan:
    scan = NmapScan(target_ip=target, preset="quick", extra_args=extra, status="queued")
    db.add(scan)
    await db.commit()
    await runner.run_scan(scan.id)
    await db.refresh(scan)
    return scan


@pytest.mark.parametrize(
    ("up", "down", "status"), [(0, 0, "failed"), (0, 1, "completed"), (1, 0, "completed")]
)
@pytest.mark.asyncio
async def test_a_scan_that_covered_no_address_says_so(
    db_session: AsyncSession,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    up: int,
    down: int,
    status: str,
) -> None:
    _fake(tmp_path, monkeypatch, _runstats(up, down))

    scan = await _run(db_session, "192.0.2.9")

    assert scan.status == status
    if status == "failed":
        assert "scanned no address" in scan.error_message
        assert "No targets were specified" in scan.raw_stdout


@pytest.mark.asyncio
async def test_a_range_in_parts_that_covered_nothing_does_not_claim_it_did(
    db_session: AsyncSession, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake(tmp_path, monkeypatch, _runstats(0, 0))

    scan = await _run(db_session, "fd00:6371::/119")

    assert scan.status == "failed"
    assert "scanned no address" in scan.error_message
    assert "# Scanned all" not in scan.raw_stdout


@pytest.mark.parametrize(("extra", "address"), [("-6", "fd00:6371::7"), (None, "192.0.2.7")])
@pytest.mark.asyncio
async def test_a_name_scanned_with_dash_6_uses_its_ipv6_address(
    db_session: AsyncSession,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    extra: str | None,
    address: str,
) -> None:
    seen = _fake(tmp_path, monkeypatch, _runstats(0, 1))
    real = socket.getaddrinfo

    def dual_stack(host, *args, **kwargs):
        if host != "dual.example.test":
            return real(host, *args, **kwargs)
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.7", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd00:6371::7", 0, 0, 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", dual_stack)

    scan = await _run(db_session, "dual.example.test", extra)

    assert scan.status == "completed"
    assert seen.read_text().split()[-1] == address


@pytest.mark.parametrize("target", ["::ffff:10.0.0.9", "::ffff:10.0.0.0/120"])
def test_an_ipv4_mapped_target_is_refused(target: str) -> None:
    """A connect scan of one reaches the IPv4 host, past the checks on it."""
    with pytest.raises(runner.NmapArgError):
        runner.build_argv(target, "quick", None, "-sT")


@pytest.mark.asyncio
async def test_a_name_that_resolves_to_an_ipv4_mapped_address_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def mapped(*_args, **_kwargs):
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:192.0.2.7", 0, 0, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", mapped)

    with pytest.raises(runner.NmapArgError, match="IPv4-mapped"):
        await runner.resolve_target("mapped.example.test")
