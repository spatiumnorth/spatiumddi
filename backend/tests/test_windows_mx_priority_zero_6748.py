"""#6748 — an MX priority of 0 is a value, not a missing one."""

import pytest

from app.drivers.dns.base import RecordData
from app.drivers.dns.windows import _format_rdata


@pytest.mark.parametrize(
    ("priority", "value", "wire"),
    [
        (0, "primary.example.com.", "0 primary.example.com."),
        (0, ".", "0 ."),
        (20, "backup.example.com.", "20 backup.example.com."),
        (None, "mail.example.com.", "10 mail.example.com."),
    ],
)
def test_dynamic_update_sends_the_stored_mx_priority(priority, value, wire):
    record = RecordData(name="@", record_type="MX", value=value, priority=priority)
    assert _format_rdata(record) == wire
