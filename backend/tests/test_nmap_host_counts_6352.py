"""The summary keeps nmap's own address counts (#6352).

nmap lists no ``<host>`` for an address that did not answer, so counting the
list reported a /28 with 4 answering hosts as "4 probed, 0 down". The XML
samples are nmap 7.95's own output, trimmed, from scans of a private
container network.
"""

from __future__ import annotations

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import User
from app.services.ai.tools.nmap import (
    GetNmapScanResultsArgs,
    get_nmap_scan_results,
)
from app.services.nmap.runner import parse_nmap_xml
from tests.test_nmap_sweep_stamp import _setup

SWEEP = """\
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<!-- Nmap 7.95 scan initiated Thu Dec 24 00:34:45 2026 as: nmap -oN - -oX sweep.xml -sn -T4 172.30.63.0/28 -->
<nmaprun scanner="nmap" args="nmap -oN - -oX sweep.xml -sn -T4 172.30.63.0/28" start="1798072485" startstr="Thu Dec 24 00:34:45 2026" version="7.95" xmloutputversion="1.05">
<verbose level="0"/>
<debugging level="0"/>
<host><status state="up" reason="arp-response" reason_ttl="0"/>
<address addr="172.30.63.1" addrtype="ipv4"/>
</host>
<host><status state="up" reason="arp-response" reason_ttl="0"/>
<address addr="172.30.63.10" addrtype="ipv4"/>
</host>
<host><status state="up" reason="arp-response" reason_ttl="0"/>
<address addr="172.30.63.11" addrtype="ipv4"/>
</host>
<host><status state="up" reason="localhost-response" reason_ttl="0"/>
<address addr="172.30.63.2" addrtype="ipv4"/>
</host>
<runstats><finished time="1798072486" timestr="Thu Dec 24 00:34:46 2026" summary="Nmap done at Thu Dec 24 00:34:46 2026; 16 IP addresses (4 hosts up) scanned in 1.31 seconds" elapsed="1.31" exit="success"/><hosts up="4" down="12" total="16"/>
</runstats>
</nmaprun>
"""

LIST_ONLY = """\
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<!-- Nmap 7.95 scan initiated Thu Dec 24 00:34:49 2026 as: nmap -oN - -oX sl.xml -sL 172.30.63.8/29 -->
<nmaprun scanner="nmap" args="nmap -oN - -oX sl.xml -sL 172.30.63.8/29" start="1798072489" startstr="Thu Dec 24 00:34:49 2026" version="7.95" xmloutputversion="1.05">
<verbose level="0"/>
<debugging level="0"/>
<host><status state="unknown" reason="user-set" reason_ttl="0"/>
<address addr="172.30.63.8" addrtype="ipv4"/>
</host>
<host><status state="unknown" reason="user-set" reason_ttl="0"/>
<address addr="172.30.63.9" addrtype="ipv4"/>
</host>
<host><status state="unknown" reason="user-set" reason_ttl="0"/>
<address addr="172.30.63.10" addrtype="ipv4"/>
</host>
<host><status state="unknown" reason="user-set" reason_ttl="0"/>
<address addr="172.30.63.11" addrtype="ipv4"/>
</host>
<host><status state="unknown" reason="user-set" reason_ttl="0"/>
<address addr="172.30.63.12" addrtype="ipv4"/>
</host>
<host><status state="unknown" reason="user-set" reason_ttl="0"/>
<address addr="172.30.63.13" addrtype="ipv4"/>
</host>
<host><status state="unknown" reason="user-set" reason_ttl="0"/>
<address addr="172.30.63.14" addrtype="ipv4"/>
</host>
<host><status state="unknown" reason="user-set" reason_ttl="0"/>
<address addr="172.30.63.15" addrtype="ipv4"/>
</host>
<runstats><finished time="1798072489" timestr="Thu Dec 24 00:34:49 2026" summary="Nmap done at Thu Dec 24 00:34:49 2026; 8 IP addresses (0 hosts up) scanned in 0.00 seconds" elapsed="0.00" exit="success"/><hosts up="0" down="8" total="8"/>
</runstats>
</nmaprun>
"""

KILLED = """\
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<!-- Nmap 7.95 scan initiated Thu Dec 24 00:34:51 2026 as: nmap -oN - -oX killed.xml -sn -T2 172.30.63.0/24 -->
<nmaprun scanner="nmap" args="nmap -oN - -oX killed.xml -sn -T2 172.30.63.0/24" start="1798072491" startstr="Thu Dec 24 00:34:51 2026" version="7.95" xmloutputversion="1.05">
"""

NO_TARGETS = """\
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<!-- Nmap 7.95 scan initiated Thu Dec 24 00:34:51 2026 as: nmap -oN - -oX v6.xml -sn 2001:db8::/125 -->
<nmaprun scanner="nmap" args="nmap -oN - -oX v6.xml -sn 2001:db8::/125" start="1798072491" startstr="Thu Dec 24 00:34:51 2026" version="7.95" xmloutputversion="1.05">
<verbose level="0"/>
<debugging level="0"/>
<target specification="2001:db8::/125" status="skipped" reason="invalid"/>
<runstats><finished time="1798072491" timestr="Thu Dec 24 00:34:51 2026" summary="Nmap done at Thu Dec 24 00:34:51 2026; 0 IP addresses (0 hosts up) scanned in 0.00 seconds" elapsed="0.00" exit="success"/><hosts up="0" down="0" total="0"/>
</runstats>
</nmaprun>
"""


def test_sweep_keeps_nmaps_counts() -> None:
    s = parse_nmap_xml(SWEEP, sweep=True)
    assert s["host_counts"] == {"up": 4, "down": 12, "total": 16}
    assert len(s["hosts"]) == 4


def test_list_scan_counts_nothing_up_or_down() -> None:
    s = parse_nmap_xml(LIST_ONLY, sweep=True)
    assert s["host_counts"] == {"up": 0, "down": 8, "total": 8}


def test_scan_of_no_addresses() -> None:
    s = parse_nmap_xml(NO_TARGETS, sweep=True)
    assert s["host_counts"] == {"up": 0, "down": 0, "total": 0}
    assert s["hosts"] == []


def test_killed_sweep_is_a_sweep_with_unknown_counts() -> None:
    s = parse_nmap_xml(KILLED, sweep=True)
    assert s["hosts"] == []
    assert s["host_counts"] is None
    assert parse_nmap_xml("", sweep=True)["hosts"] == []
    assert parse_nmap_xml(KILLED)["hosts"] is None


async def test_api_and_copilot_return_the_counts(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    token, scan = await _setup(db_session, parse_nmap_xml(SWEEP, sweep=True))
    await db_session.commit()
    headers = {"Authorization": f"Bearer {token}"}
    want = {"up": 4, "down": 12, "total": 16}

    one = await client.get(f"/api/v1/nmap/scans/{scan.id}", headers=headers)
    assert one.status_code == 200, one.text
    assert one.json()["summary"]["host_counts"] == want
    page = await client.get("/api/v1/nmap/scans", headers=headers)
    assert page.json()["items"][0]["summary"]["host_counts"] == want

    out = await get_nmap_scan_results(
        db_session, User(), GetNmapScanResultsArgs(scan_id=str(scan.id))
    )
    assert out["host_counts"] == want


async def test_scan_stored_without_counts_reads_as_unknown(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    old = {"host_state": "up", "ports": [], "os": None, "hosts": []}
    token, scan = await _setup(db_session, old)
    await db_session.commit()
    r = await client.get(
        f"/api/v1/nmap/scans/{scan.id}", headers={"Authorization": f"Bearer {token}"}
    )
    assert r.json()["summary"]["host_counts"] is None
