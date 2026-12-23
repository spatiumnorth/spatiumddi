"""Windows DNS writes over WinRM never leave Windows with less than it had,
and publish what was asked (#6163, #6156, #6162, #6166, #6167)."""

from __future__ import annotations

import base64
import json
import re
from types import SimpleNamespace
from typing import Any

import pytest

from app.drivers.dns import windows
from app.drivers.dns._windows_rrset import apex_ns_block, rrset_block
from app.drivers.dns.base import RecordChange, RecordData, RRsetData, RRsetMember
from app.models.dns import DNSRecord
from app.services.dns.pull_from_server import _key, _not_importable

ZONE = "example.com."
SERVER = SimpleNamespace(id="s1", name="w1", host="dc1", credentials_encrypted=b"x")


class _Windows:
    """Stands in for ``_run_ps``: answers reads from ``records``, reports every
    write as done, and keeps the scripts."""

    def __init__(self, records: list[dict[str, Any]] | None = None) -> None:
        self.records = records or []
        self.writes: list[str] = []

    def __call__(self, server: Any, creds: Any, script: str) -> str:
        if "ConvertTo-Json -Compress -Depth 4" in script:
            return json.dumps(self.records) if self.records else ""
        self.writes.append(script)
        if "FromBase64String" in script:
            ops = _payload(script)
            return json.dumps([{"change_index": o["i"], "ok": True} for o in ops])
        return json.dumps(
            [
                {"change_index": int(i), "ok": True}
                for i in re.findall(r"change_index=(\d+)", script)
            ]
        )


def _payload(script: str) -> list[dict[str, Any]]:
    blob = re.search(r"FromBase64String\('([^']+)'\)", script)
    assert blob
    return json.loads(base64.b64decode(blob.group(1)))


@pytest.fixture
def win(monkeypatch: pytest.MonkeyPatch) -> _Windows:
    fake = _Windows()
    monkeypatch.setattr(windows, "_run_ps", fake)
    monkeypatch.setattr(windows, "_load_credentials", lambda server: {})
    return fake


def _change(
    rtype: str,
    value: str,
    members: list[str] | None = None,
    *,
    name: str = "h",
    op: str = "update",
    **struct: Any,
) -> RecordChange:
    return RecordChange(
        op=op,  # type: ignore[arg-type]
        zone_name=ZONE,
        record=RecordData(name=name, record_type=rtype, value=value, ttl=300, **struct),
        target_serial=1,
        rrset=(
            None
            if members is None
            else RRsetData(ttl=300, members=tuple(RRsetMember(value=m, **struct) for m in members))
        ),
    )


async def _apply(change: RecordChange) -> None:
    await windows.WindowsDNSDriver().apply_record_change(SERVER, change)


def _txt(value: str, name: str = "h") -> dict[str, Any]:
    return {"HostName": name, "Type": "TXT", "TTL": 300, "Strings": [value]}


# ── #6163: a refused member puts the old values back ─────────────────


async def test_txt_write_restores_what_it_removed_when_an_add_is_refused(win: _Windows) -> None:
    win.records = [_txt("keep me"), _txt("v=spf1 -all")]
    await _apply(_change("TXT", "new", ["keep me", "new"]))
    (script,) = win.writes
    attempt, restore = script.split("catch{$f=$_", 1)
    assert "-DescriptiveText 'new'" in attempt
    # Every value read before the removal is put back.
    assert "-DescriptiveText 'keep me'" in restore
    assert "-DescriptiveText 'v=spf1 -all'" in restore


@pytest.mark.parametrize("batched", [False, True])
async def test_cmdlet_write_restores_what_it_removed(win: _Windows, batched: bool) -> None:
    change = _change("A", "10.0.0.2", ["10.0.0.2"])
    if batched:
        await windows.WindowsDNSDriver().apply_record_changes(SERVER, [change])
    else:
        await _apply(change)
    (script,) = win.writes
    caught = re.search(r"\$f\s*=\s*\$_", script)
    assert caught and script.index("Remove-DnsServerResourceRecord") < caught.start()
    assert "-InputObject" in script
    assert "restoring the previous records also failed" in script


async def test_txt_that_could_not_be_read_in_full_is_not_overwritten(win: _Windows) -> None:
    win.records = [{"HostName": "h", "Type": "TXT", "TTL": 300, "Value": "a", "Partial": True}]
    with pytest.raises(RuntimeError, match="nothing was changed"):
        await _apply(_change("TXT", "new", ["new"]))
    assert win.writes == []


# ── #6166: long TXT ──────────────────────────────────────────────────


async def test_long_txt_is_published_as_strings_windows_accepts(win: _Windows) -> None:
    value = "k" * 600
    await _apply(_change("TXT", value, [value]))
    (script,) = win.writes
    strings = re.findall(r'"(k+)"', script)
    assert [len(s) for s in strings] == [254, 254, 92]
    assert "dnscmd.exe" in script


async def test_long_txt_reads_back_as_the_stored_value(monkeypatch: pytest.MonkeyPatch) -> None:
    value = "k" * 600
    raw = json.dumps(
        [{"HostName": "h", "Type": "TXT", "Strings": [value[:254], value[254:508], value[508:]]}]
    )
    (record,) = windows._parse_records(raw)
    assert record.value == value


def test_an_explicit_split_keeps_its_strings() -> None:
    raw = json.dumps([{"HostName": "h", "Type": "TXT", "Strings": ["one", "two"]}])
    (record,) = windows._parse_records(raw)
    assert record.value == '"one" "two"'


async def test_a_string_windows_cannot_hold_is_refused_before_anything_is_removed(
    win: _Windows,
) -> None:
    value = f'"{"a" * 200}" "{"b" * 255}" "c"'
    with pytest.raises(RuntimeError, match="254 bytes"):
        await _apply(_change("TXT", value, [value]))
    assert win.writes == []


# ── #6167: single CAA / SSHFP / NAPTR / TLSA ─────────────────────────


@pytest.mark.parametrize(
    ("rtype", "value", "expected"),
    [
        (
            "CAA",
            '0 issue "ca.example"',
            "-Type 257 -RecordData '0005697373756563612E6578616D706C65'",
        ),
        ("SSHFP", "1 1 " + "ab" * 20, "-Type 44 -RecordData '0101" + "AB" * 20 + "'"),
        ("TLSA", "3 1 1 " + "cd" * 32, "-Type 52 -RecordData '030101" + "CD" * 32 + "'"),
        ("NAPTR", '100 10 "u" "E2U+sip" "!^.*$!sip:a@b!" .', "/RecordAdd"),
    ],
)
async def test_single_write_of_an_encoded_type(
    win: _Windows, rtype: str, value: str, expected: str
) -> None:
    await _apply(_change(rtype, value, [value], op="create"))
    (script,) = win.writes
    assert expected in script


def test_naptr_data_from_windows_reads_as_the_record() -> None:
    # As Server 2025 returns it: order 258 and preference 772 little-endian,
    # the replacement as dotted text.
    data = (b"\x02\x01\x04\x03\x01s\x07SIP+D2U\x00" + bytes([22]) + b"_sip._udp.example.com.").hex()
    (record,) = windows._parse_records(
        json.dumps([{"HostName": "n", "Type": "NAPTR", "Code": 35, "Hex": data}])
    )
    assert record.value == '258 772 "s" "SIP+D2U" "" _sip._udp.example.com.'


def test_caa_and_tlsa_are_read_back() -> None:
    caa, tlsa = windows._parse_records(
        json.dumps(
            [
                {"HostName": "c", "Type": "UNKNOWN", "Code": 257, "Hex": "000569737375656361"},
                {
                    "HostName": "t",
                    "Type": "TLSA",
                    "Value": "DomainIssuedCertificate SubjectPublicKeyInfo Sha256Hash ABCD",
                },
            ]
        )
    )
    assert (caa.record_type, caa.value) == ("CAA", '0 issue "ca"')
    assert (tlsa.record_type, tlsa.value) == ("TLSA", "3 1 1 ABCD")


# ── #6162: single-label targets ──────────────────────────────────────


@pytest.mark.parametrize("rtype", ["CNAME", "MX", "SRV", "NS", "PTR"])
async def test_a_single_label_target_is_published_inside_the_zone(
    win: _Windows, rtype: str
) -> None:
    await _apply(_change(rtype, "host1", ["host1"], name="sub"))
    (script,) = win.writes
    assert "'host1.example.com.'" in script
    assert "'host1'" not in script


async def test_a_dotted_target_is_taken_as_given(win: _Windows) -> None:
    await _apply(_change("CNAME", "a.other.test", ["a.other.test"]))
    assert "'a.other.test'" in win.writes[0]


# ── #6156: apex NS ───────────────────────────────────────────────────


async def test_adding_an_apex_ns_removes_nothing(win: _Windows) -> None:
    await _apply(_change("NS", "ns1.example.net.", ["ns1.example.net."], name="@", op="create"))
    (script,) = win.writes
    assert "Add-DnsServerResourceRecord" in script
    assert "Remove-" not in script


async def test_deleting_an_apex_ns_removes_only_that_name_server(win: _Windows) -> None:
    await _apply(_change("NS", "ns1.example.net.", [], name="@", op="delete"))
    (script,) = win.writes
    assert "-eq 'ns1.example.net'" in script
    # Never the last one.
    assert "if($x -and $a.Count -gt $x.Count)" in script


# ── a per-value TXT delete resolves against the server ───────────────


async def test_a_per_value_txt_delete_keeps_the_other_values(win: _Windows) -> None:
    win.records = [_txt("one"), _txt("Two")]
    change = _change("TXT", "Two", None, op="delete")
    await _apply(change)
    (script,) = win.writes
    attempt = script.split("catch{$f=$_", 1)[0]
    assert "-DescriptiveText 'one'" in attempt
    assert "-DescriptiveText 'Two'" not in attempt


async def test_an_unchanged_set_is_not_rewritten(win: _Windows) -> None:
    win.records = [_txt("one")]
    await _apply(_change("TXT", "one", ["one"]))
    assert win.writes == []


# ── #6162: records an earlier version published at the root ──────────


def test_sync_does_not_import_the_root_published_form_of_a_stored_row() -> None:
    row = DNSRecord(name="www", record_type="CNAME", value="host1")
    primary = SimpleNamespace(driver="windows_dns", credentials_encrypted=b"x")
    on_wire = RecordData(name="www", record_type="CNAME", value="host1.")
    assert _key(on_wire, ZONE, relative_targets=False) in _not_importable(primary, [row], ZONE)
    # Without credentials the driver never wrote it that way.
    path_a = SimpleNamespace(driver="windows_dns", credentials_encrypted=None)
    assert not _not_importable(path_a, [row], ZONE)


# ── #6211: every read by name is limited to that name ────────────────


def test_no_read_by_name_reaches_below_it() -> None:
    txt = RecordData(name="@", record_type="TXT", value="x")
    caa = RecordData(name="@", record_type="CAA", value='0 issue "ca.example"')
    change = _change("A", "10.0.0.1", ["10.0.0.1"])
    scripts = [
        windows._ps_apply_record(change),
        windows._ps_apply_record_batch([change]),
        windows._ps_list_records("example.com", ["@"]),
        rrset_block(0, "example.com", "@", "TXT", [txt], [], 60),
        rrset_block(1, "example.com", "@", "CAA", [caa], [], 60),
        apex_ns_block(2, "example.com", [], [], "ns.example.net.", 60),
    ]
    for script in scripts:
        reads = re.findall(r"Get-DnsServerResourceRecord [^\n;)|}]*-Name [^\n;)|}]*", script)
        assert reads, script
        assert all(" -Node" in read for read in reads), reads
