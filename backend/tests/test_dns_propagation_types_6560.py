"""The propagation check takes the record form's types, and tells an empty
answer from a missing name (#6560)."""

from __future__ import annotations

from typing import Any

import dns.asyncresolver
import pytest

from app.api.v1 import dns_tools


@pytest.mark.parametrize("rtype", ["HTTPS", "SVCB", "SSHFP", "NAPTR", "DNAME", "LOC"])
def test_the_record_forms_types_are_taken(rtype: str) -> None:
    body = dns_tools.PropagationCheckRequest(name="www.example.com", record_type=rtype.lower())
    assert body.record_type == rtype


async def test_a_name_without_the_type_is_not_called_nxdomain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Empty:
        rrset = None

    async def _resolve(self: Any, *_a: Any, **_kw: Any) -> _Empty:
        return _Empty()

    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", _resolve)
    got = await dns_tools._query_one("192.0.2.53", None, "www.example.com", "AAAA", 1.0)
    assert got.status == "nodata"
