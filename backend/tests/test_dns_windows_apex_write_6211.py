"""A Windows DNS write reads only the records at the name it writes (#6211).

``Get-DnsServerResourceRecord -Name`` also returns records of the names below
that name, listed by their own label, and piping them into
``Remove-DnsServerResourceRecord`` removes those labels from the zone root: one
A record added at ``@`` removed every A record beside it. ``-Node`` limits the
read to the name, and the script refuses to remove anything if another name
came back.
"""

from __future__ import annotations

import re

import pytest

from app.drivers._winrm import MAX_ENCODED_COMMAND, encoded_command_len
from app.drivers.dns.base import RecordChange, RecordData, RRsetData, RRsetMember
from app.drivers.dns.windows import _ps_apply_record, _ps_apply_record_batch


def _change(op: str, name: str, *, resolved: bool) -> RecordChange:
    return RecordChange(
        op=op,  # type: ignore[arg-type]
        zone_name="example.com.",
        record=RecordData(name=name, record_type="A", value="10.0.0.1", ttl=300),
        target_serial=1,
        rrset=(RRsetData(ttl=300, members=(RRsetMember(value="10.0.0.1"),)) if resolved else None),
    )


def _scripts(name: str, op: str, resolved: bool) -> list[str]:
    change = _change(op, name, resolved=resolved)
    return [_ps_apply_record(change), _ps_apply_record_batch([change])]


@pytest.mark.parametrize("name", ["@", "web"])
@pytest.mark.parametrize(("op", "resolved"), [("update", True), ("delete", False)])
def test_every_read_that_feeds_a_remove_is_limited_to_the_name(
    name: str, op: str, resolved: bool
) -> None:
    for script in _scripts(name, op, resolved):
        reads = re.findall(r"Get-DnsServerResourceRecord [^\n;)]*", script)
        assert reads
        assert all(" -Node " in read for read in reads)
        # The refusal comes before anything is removed.
        assert script.index("HostName -ne") < script.index("Remove-DnsServerResourceRecord")


def test_a_long_txt_still_fits_the_winrm_command_line() -> None:
    # The single-record script is sent whole, so every line added to it comes
    # out of the longest value that can be written.
    value = "x" * 1700
    change = RecordChange(
        op="update",
        zone_name="example.com.",
        record=RecordData(name="web", record_type="TXT", value=value, ttl=300),
        target_serial=1,
        rrset=RRsetData(ttl=300, members=(RRsetMember(value=value),)),
    )
    assert encoded_command_len(_ps_apply_record(change)) <= MAX_ENCODED_COMMAND
