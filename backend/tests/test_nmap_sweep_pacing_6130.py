"""#6130: an nmap scan of a subnet must not overflow the node's neighbour table.

A stand-in ``nmap`` behaves as nmap through a node does: a probe to a new
address takes an entry in a table of 1024 that stays for a while, and an
address that finds the table full is reported down, with no error. Times are
scaled down.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.models.nmap import NmapScan
from app.services.ipam import sweep_budget
from app.services.nmap import pacing, runner

LIMIT = 1024
SCALE = 25

_FAKE = """#!{python}
import fcntl, ipaddress, json, sys, time

state = {state!r}
conf = json.load(open(state + ".conf"))
args = sys.argv[1:]
xml = args[args.index("-oX") + 1]
nets = []
for arg in reversed(args):
    try:
        nets.insert(0, ipaddress.ip_network(arg, strict=False))
    except ValueError:
        break
addresses = [str(a) for n in nets for a in n]
with open(state, "a+") as fh:
    fcntl.flock(fh, fcntl.LOCK_EX)
    fh.seek(0)
    data = json.loads(fh.read() or '{{"held": {{}}, "runs": [], "peak": 0}}')
    now = time.time()
    held = {{a: t for a, t in data["held"].items() if t > now}}
    up = []
    for a in addresses:
        if a not in held and len(held) >= {limit}:
            continue  # the node drops the probe and tells nobody
        answers = conf["up"] == "all" or a in conf["up"]
        held[a] = now + (45.0 if answers else 3.0) / {scale} + conf["sleep"]
        if answers:
            up.append(a)
    data["held"] = held
    data["peak"] = max(data["peak"], len(held))
    data["runs"].append(addresses)
    fh.seek(0)
    fh.truncate()
    fh.write(json.dumps(data))
print("Starting Nmap", flush=True)
time.sleep(conf["sleep"])
with open(xml, "w") as out:
    out.write("<nmaprun>")
    for a in up:
        out.write('<host><status state="up" reason="echo-reply"/>')
        out.write('<address addr="%s" addrtype="ipv4"/></host>' % a)
    out.write('<runstats><finished timestr="then" elapsed="1.50"/><hosts up="%d" down="%d" total="%d"/></runstats>'
              % (len(up), len(addresses) - len(up), len(addresses)))
    out.write("</nmaprun>")
print("Nmap done", flush=True)
"""


class _Nmap:
    def __init__(self, directory: Path) -> None:
        self.state = str(directory / "table.json")
        script = directory / "nmap"
        script.write_text(
            _FAKE.format(python=sys.executable, state=self.state, limit=LIMIT, scale=SCALE)
        )
        script.chmod(0o755)
        self.set(up=[])

    def set(self, up: list[str] | str, sleep: float = 0.0) -> None:
        Path(self.state + ".conf").write_text(json.dumps({"up": up, "sleep": sleep}))

    @property
    def data(self) -> dict:
        path = Path(self.state)
        text = path.read_text() if path.exists() else ""
        return json.loads(text) if text else {"runs": [], "peak": 0}


@pytest.fixture
def nmap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Nmap:
    fake = _Nmap(tmp_path)
    monkeypatch.setattr(runner, "_BASE_ARGS", [str(tmp_path / "nmap"), "-oN", "-"])
    # Longer than the table holds an entry, as in the real constants.
    monkeypatch.setattr(sweep_budget, "SILENT_HOLD_S", 6.0 / SCALE)
    monkeypatch.setattr(sweep_budget, "ANSWERED_HOLD_S", 50.0 / SCALE)
    monkeypatch.setattr(pacing, "_PART_EXTRA_HOLD_S", 5.0 / SCALE)
    return fake


async def _queue(db: AsyncSession, target: str, *, override: bool = False) -> uuid.UUID:
    scan = NmapScan(target_ip=target, preset="subnet_sweep", status="queued")
    db.add(scan)
    if override:
        # What POST /nmap/scans records for a scan asked for over a mark.
        await db.flush()
        db.add(
            AuditLog(
                user_display_name="admin",
                action="create",
                resource_type="nmap_scan",
                resource_id=str(scan.id),
                resource_display=f"nmap:{target}",
                new_value={"override_do_not_probe": True},
            )
        )
    await db.commit()
    return scan.id


async def _scan(db: AsyncSession, scan_id: uuid.UUID) -> NmapScan:
    return (
        await db.execute(
            select(NmapScan).where(NmapScan.id == scan_id).execution_options(populate_existing=True)
        )
    ).scalar_one()


async def _set_status(db: AsyncSession, scan_id: uuid.UUID, status: str) -> None:
    await db.execute(update(NmapScan).where(NmapScan.id == scan_id).values(status=status))


def _up(scan: NmapScan) -> set[str]:
    return {h["address"] for h in (scan.summary_json or {}).get("hosts") or []}


def _all(cidr: str) -> set[str]:
    return {str(a) for a in ipaddress.ip_network(cidr)}


async def _until(predicate, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline
        await asyncio.sleep(0.05)


@pytest.mark.asyncio
async def test_a_full_20_is_reported_whole(db_session: AsyncSession, nmap: _Nmap) -> None:
    nmap.set(up="all")
    scan_id = await _queue(db_session, "10.61.16.0/20")

    await runner.run_scan(scan_id)

    scan = await _scan(db_session, scan_id)
    assert scan.status == "completed", scan.error_message
    assert _up(scan) == _all("10.61.16.0/20")
    assert nmap.data["peak"] <= sweep_budget.TABLE_SHARE
    assert '<hosts up="4096" down="0" total="4096" />' in scan.raw_xml
    # The end of the document speaks for all sixteen parts, not the first.
    runstats = ET.fromstring(scan.raw_xml).find("runstats")
    assert runstats is not None
    finished = runstats.find("finished")
    assert finished is not None
    assert finished.get("elapsed") == "24.00"
    assert "4096 IP addresses (4096 hosts up)" in finished.get("summary", "")
    assert ET.fromstring(scan.raw_xml).get("args", "").endswith(" 10.61.16.0/20")
    assert "Scanned all 4096 addresses; 4096 hosts up" in scan.raw_stdout
    assert "--min-rate 100 10.61.16.0/20" in scan.command_line


@pytest.mark.asyncio
async def test_a_24_is_one_nmap_run_with_its_own_xml(db_session: AsyncSession, nmap: _Nmap) -> None:
    nmap.set(up=["192.0.2.7"])
    scan_id = await _queue(db_session, "192.0.2.0/24")

    await runner.run_scan(scan_id)

    scan = await _scan(db_session, scan_id)
    assert _up(scan) == {"192.0.2.7"}
    assert [len(r) for r in nmap.data["runs"]] == [256]
    assert scan.raw_xml.startswith("<nmaprun><host>")
    assert "# " not in scan.raw_stdout
    assert "--min-rate" not in scan.command_line


@pytest.mark.asyncio
async def test_two_scans_at_once_share_the_budget(db_session: AsyncSession, nmap: _Nmap) -> None:
    nmap.set(up="all")
    first = await _queue(db_session, "10.62.0.0/22")
    second = await _queue(db_session, "10.62.4.0/24")

    await asyncio.gather(runner.run_scan(first), runner.run_scan(second))

    for scan_id, cidr in ((first, "10.62.0.0/22"), (second, "10.62.4.0/24")):
        assert _up(await _scan(db_session, scan_id)) == _all(cidr)
    assert nmap.data["peak"] <= sweep_budget.TABLE_SHARE


@pytest.mark.asyncio
async def test_one_address_does_not_wait_for_the_budget(
    db_session: AsyncSession, nmap: _Nmap
) -> None:
    sweep_budget.get_budget().take(sweep_budget.TABLE_SHARE, 600.0)
    nmap.set(up="all")
    scan_id = await _queue(db_session, "192.0.2.7")

    await asyncio.wait_for(runner.run_scan(scan_id), 10)

    assert (await _scan(db_session, scan_id)).status == "completed"


@pytest.mark.asyncio
async def test_a_scan_cancelled_while_waiting_sends_nothing(
    db_session: AsyncSession, nmap: _Nmap
) -> None:
    sweep_budget.get_budget().take(sweep_budget.TABLE_SHARE, 600.0)
    scan_id = await _queue(db_session, "10.63.0.0/22")
    task = asyncio.create_task(runner.run_scan(scan_id))
    # Until it says that it waits, not for a fixed second: a busy runner had not
    # started it by then, and it was cancelled before it ever waited.
    deadline = time.monotonic() + 30
    while "Waiting for room" not in ((await _scan(db_session, scan_id)).raw_stdout or ""):
        assert time.monotonic() < deadline
        await db_session.rollback()
        await asyncio.sleep(0.05)

    await db_session.execute(
        update(NmapScan).where(NmapScan.id == scan_id).values(status="cancelled")
    )
    await db_session.commit()
    await asyncio.wait_for(task, 10)

    scan = await _scan(db_session, scan_id)
    assert scan.status == "cancelled"
    assert nmap.data["runs"] == []
    assert "Waiting for room" in scan.raw_stdout


@pytest.mark.parametrize("target", ["10.64.0.0/22", "192.0.2.9"])
@pytest.mark.asyncio
async def test_a_scan_cancelled_while_nmap_runs_stops(
    db_session: AsyncSession, nmap: _Nmap, target: str
) -> None:
    nmap.set(up=[], sleep=20.0)
    scan_id = await _queue(db_session, target)
    task = asyncio.create_task(runner.run_scan(scan_id))
    await _until(lambda: len(nmap.data["runs"]) == 1)

    await db_session.execute(
        update(NmapScan).where(NmapScan.id == scan_id).values(status="cancelled")
    )
    await db_session.commit()
    await asyncio.wait_for(task, 10)

    assert (await _scan(db_session, scan_id)).status == "cancelled"
    assert len(nmap.data["runs"]) == 1


@pytest.mark.parametrize(
    ("limit", "text"),
    [("_SCAN_TIMEOUT_SECONDS", "scan exceeded"), ("_SCAN_WALL_SECONDS", "did not finish within")],
)
@pytest.mark.asyncio
async def test_a_scan_out_of_time_says_what_it_covered(
    db_session: AsyncSession,
    nmap: _Nmap,
    monkeypatch: pytest.MonkeyPatch,
    limit: str,
    text: str,
) -> None:
    monkeypatch.setattr(runner, limit, 2)
    nmap.set(up="all", sleep=0.8)
    scan_id = await _queue(db_session, "10.65.0.0/22")

    await runner.run_scan(scan_id)

    scan = await _scan(db_session, scan_id)
    assert scan.status == "failed"
    assert text in scan.error_message
    assert "of 1024 addresses), the rest was not scanned" in scan.error_message
    covered = len(_up(scan))
    assert covered and covered % 256 == 0 and covered < 1024
    assert f"({covered} of 1024" in scan.error_message
    assert "scan it in smaller blocks" in scan.error_message
    end = ET.fromstring(scan.raw_xml).find("runstats/finished")
    assert end is not None and end.get("exit") == "error"


@pytest.mark.asyncio
async def test_stopping_an_nmap_that_has_just_ended_is_not_an_error() -> None:
    proc = await asyncio.create_subprocess_exec("true")
    await proc.wait()

    await runner._stop_process(proc)

    assert proc.returncode == 0


async def _subnet(db: AsyncSession, cidr: str) -> Subnet:
    space = IPSpace(name=f"sp-{uuid.uuid4().hex[:8]}")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, name="b", network=cidr)
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, name="s", network=cidr)
    db.add(subnet)
    await db.commit()
    return subnet


@pytest.mark.asyncio
async def test_a_subnet_flagged_mid_scan_is_not_probed_further(
    db_session: AsyncSession, nmap: _Nmap
) -> None:
    subnet = await _subnet(db_session, "10.66.3.0/24")
    nmap.set(up="all", sleep=1.0)
    scan_id = await _queue(db_session, "10.66.0.0/22")
    task = asyncio.create_task(runner.run_scan(scan_id))
    await _until(lambda: len(nmap.data["runs"]) == 1)

    subnet.do_not_probe = True
    await db_session.commit()
    await asyncio.wait_for(task, 20)

    scan = await _scan(db_session, scan_id)
    assert scan.status == "failed"
    assert "do-not-probe" in scan.error_message
    probed = {a for run in nmap.data["runs"] for a in run}
    assert not probed & _all("10.66.3.0/24")


@pytest.mark.asyncio
async def test_a_scan_asked_for_over_a_flag_runs_and_is_not_asked_again(
    db_session: AsyncSession, nmap: _Nmap
) -> None:
    subnet = await _subnet(db_session, "10.67.3.0/24")
    subnet.do_not_probe = True
    await db_session.commit()
    scan_id = await _queue(db_session, "10.67.0.0/22", override=True)

    await runner.run_scan(scan_id)

    assert (await _scan(db_session, scan_id)).status == "completed"
    assert {a for run in nmap.data["runs"] for a in run} == _all("10.67.0.0/22")


def test_an_ipv6_subnet_is_scanned_in_parts_too() -> None:
    net = pacing.paced_network(["nmap", "-6", "-sn", "fd00::/116"])
    assert net is not None
    assert pacing.part_targets(net, 256, 256) == ["fd00::100/120"]
    assert pacing.paced_network(["nmap", "-sL", "10.0.0.0/20"]) is None
    assert pacing.paced_network(["nmap", "fd00::1"]) is None


@pytest.mark.parametrize(
    "extra", ["-T2", "-T polite", "--max-rate 50", "--scan-delay=1s", "--min-rate 20"]
)
def test_an_operators_own_pace_is_kept(extra: str) -> None:
    argv = runner.build_argv("10.0.0.0/20", "subnet_sweep", None, extra)
    net = pacing.paced_network(argv)
    assert net is not None
    assert pacing.rate_floor(argv, net) == []


def test_pn_does_not_count_a_silent_address_as_answering() -> None:
    def host(extra: str) -> str:
        return f'<host><status state="up" reason="user-set"/>{extra}</host>'

    silent = '<ports><extraports state="filtered" count="1000"/></ports>'
    closed = '<ports><extraports state="closed" count="1000"/></ports>'
    open_ = '<ports><port portid="22"><state state="open"/></port></ports>'
    xml = f"<nmaprun>{host(silent)}{host(closed)}{host(open_)}</nmaprun>"
    assert pacing.answered_count(xml) == 2
    assert pacing.answered_count("<nmaprun><host>") is None


@pytest.mark.parametrize("shared", [False, True])
def test_a_booking_lasts_as_long_as_it_is_renewed(
    monkeypatch: pytest.MonkeyPatch, shared: bool
) -> None:
    budget: sweep_budget.LocalBudget | sweep_budget.RedisBudget
    budget = (
        sweep_budget.RedisBudget(f"test:ipam-sweep:{uuid.uuid4().hex}")
        if shared
        else sweep_budget.LocalBudget()
    )
    share = sweep_budget.TABLE_SHARE
    booking, _ = budget.take(share, 0.6)
    assert booking is not None
    for _ in range(3):
        time.sleep(0.3)
        budget.renew(booking, 0.6)
    assert budget.take(share, 1.0)[0] is None  # past the first 0.6 s, still held
    time.sleep(0.8)  # the worker died: nothing renews it
    other, _ = budget.take(share, 1.0)
    assert other is not None

    # Settled: the silent part starts its hold now, the rest is held longer.
    budget.settle(other, 100, silent_hold=0.3)
    time.sleep(0.5)
    again, _ = budget.take(share, 1.0)
    assert again is not None
    assert again.count == share - 100
    if isinstance(budget, sweep_budget.RedisBudget):
        assert not budget._broken
    budget.close()


@pytest.mark.asyncio
async def test_a_second_subnet_scan_waits_its_turn_without_holding_a_worker(
    db_session: AsyncSession, nmap: _Nmap
) -> None:
    nmap.set(up=[], sleep=1.0)
    first = await _queue(db_session, "10.68.0.0/22")
    second = await _queue(db_session, "10.68.4.0/22")
    task = asyncio.create_task(runner.run_scan(first))
    await _until(lambda: len(nmap.data["runs"]) == 1)

    # Handed back at once, to be asked again: not slept on in the worker.
    assert await asyncio.wait_for(runner.run_scan(second), 3) == "deferred"
    scan = await _scan(db_session, second)
    assert scan.status == "queued"
    assert "Waiting for another subnet scan" in scan.raw_stdout
    await db_session.commit()

    await task
    nmap.set(up=[])
    assert await runner.run_scan(second) is None
    assert (await _scan(db_session, second)).status == "completed"


def test_the_task_queues_itself_again_when_deferred(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.tasks import nmap as nmap_task

    async def deferred(_scan_id: uuid.UUID) -> str:
        return "deferred"

    asked: dict[str, int] = {}

    class _Again(Exception):
        pass

    def retry(**kwargs: int) -> _Again:
        asked.update(kwargs)
        return _Again()

    monkeypatch.setattr(nmap_task, "run_scan", deferred)
    monkeypatch.setattr(nmap_task.run_scan_task, "retry", retry)
    with pytest.raises(_Again):
        nmap_task.run_scan_task(str(uuid.uuid4()))
    assert asked["countdown"] == runner.QUEUE_RETRY_SECONDS
    assert asked["max_retries"] > nmap_task.run_scan_task.max_retries


@pytest.mark.parametrize("target", ["10.69.0.0/22", "192.0.2.9"])
@pytest.mark.asyncio
async def test_a_scan_cancelled_and_then_deleted_stops(
    db_session: AsyncSession, nmap: _Nmap, target: str
) -> None:
    nmap.set(up=[], sleep=20.0)
    scan_id = await _queue(db_session, target)
    task = asyncio.create_task(runner.run_scan(scan_id))
    await _until(lambda: len(nmap.data["runs"]) == 1)

    # The second DELETE of a cancelled scan removes the row.
    await db_session.execute(delete(NmapScan).where(NmapScan.id == scan_id))
    await db_session.commit()
    await asyncio.wait_for(task, 10)

    assert len(nmap.data["runs"]) == 1


@pytest.mark.parametrize("target", ["10.70.0.0/24", "192.0.2.9"])
@pytest.mark.asyncio
async def test_a_cancel_that_lands_as_the_scan_finishes_wins(
    db_session: AsyncSession, nmap: _Nmap, target: str
) -> None:
    nmap.set(up=[], sleep=1.0)
    scan_id = await _queue(db_session, target)
    task = asyncio.create_task(runner.run_scan(scan_id))
    await _until(lambda: len(nmap.data["runs"]) == 1)

    # Written and not yet committed while nmap ends: the runner cannot see it,
    # and must not write "completed" over it once it is committed.
    await _set_status(db_session, scan_id, "cancelled")
    await asyncio.sleep(2.5)
    await db_session.commit()
    await asyncio.wait_for(task, 10)

    assert (await _scan(db_session, scan_id)).status == "cancelled"


@pytest.mark.asyncio
async def test_a_cancel_while_the_target_is_resolved_wins(
    db_session: AsyncSession, nmap: _Nmap, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_id = await _queue(db_session, "192.0.2.9")

    async def cancelled_meanwhile(target: str, **_: bool) -> str:
        await _set_status(db_session, scan_id, "cancelled")
        await db_session.commit()
        return target

    monkeypatch.setattr(runner, "resolve_target", cancelled_meanwhile)
    await runner.run_scan(scan_id)

    assert (await _scan(db_session, scan_id)).status == "cancelled"
    assert nmap.data["runs"] == []


def test_open_does_not_hide_who_answered() -> None:
    """``--open`` leaves a host with only closed ports out of the XML, but it
    answered and its neighbour entry stays."""
    xml = '<nmaprun><runstats><hosts up="200" down="56" total="256"/></runstats></nmaprun>'
    assert pacing.answered_count(xml, open_only=True) == 200
    assert pacing.answered_count(xml) == 0
