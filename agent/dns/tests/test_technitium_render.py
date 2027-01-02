"""Technitium agent driver unit tests. No live daemon required.

Two layers here:

* Pure helpers (param builders, name qualification, SVCB parsing) —
  straight assertions.
* The API-driven paths (``apply_record_op``, ``_reconcile_zones``,
  ``_call``'s auth recovery). Those are the ones carrying the real
  semantics — rrset REPLACE-vs-append, TTL convergence, stale-token
  re-provisioning — so they are exercised here against a fake
  ``_request`` rather than left to the manual docker-compose run. The
  wire shapes they assert against (``{"status": "ok"|"error"|
  "invalid-token"}`` at HTTP 200, ``rData`` on record GETs) were
  confirmed empirically against a real ``technitium/dns-server``
  container — see the driver module docstring.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
import structlog.testing

from spatium_dns_agent.config_apply import ConfigApplyError
from spatium_dns_agent.drivers.technitium import (
    NAME_TARGET_RULE_ZONE_FILE,
    SVCB_TARGET_RULE_ZONE_FILE,
    TechnitiumDriver,
    _blocking_payload,
    _normalize_rdata,
    _qualified_name,
    _record_params,
    _svcb_params,
    _tsig_key_names,
    _zone_options_payload,
)


@pytest.fixture(autouse=True)
def _ops_own_every_zone(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests drive ``apply_record_op`` against a fake that has no SOA
    owner marker; ownership (#1775) has its own tests."""
    monkeypatch.setenv("TECHNITIUM_ADOPT_EXISTING_ZONES", "true")


class _FakeResponse:
    """Stand-in for ``httpx.Response``. A dict body is a JSON answer; a str
    body is a plain-text one (``blocked/export``), whose ``.json()`` raises
    as httpx's does."""

    def __init__(self, body: dict[str, Any] | str) -> None:
        self._body = body
        self.status_code = 200
        self.text = body if isinstance(body, str) else ""

    def json(self) -> dict[str, Any]:
        if isinstance(self._body, str):
            raise ValueError("not JSON")
        return self._body


@pytest.fixture(autouse=True)
def _no_owner_marker_traffic(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests assert the exact calls of a pass. The owner marker (#1775)
    adds a read of the apex SOA per Primary; it has its own tests in
    ``test_technitium_foreign_zone_1775.py``."""
    monkeypatch.setattr(TechnitiumDriver, "_stamp_owner_marker", lambda *a, **k: None)


def _without_create_hold(
    calls: list[tuple[str, str, str, dict[str, Any]]],
) -> list[tuple[str, str, str, dict[str, Any]]]:
    """``calls`` minus ``zones/create`` and the #1758 hold around a created
    Primary. These generic fakes answer "ok" to a create, so each such zone
    is held (``queryAccess=Deny``) and released by its options call, which
    with no options in the bundle is exactly ``queryAccess`` +
    ``queryAccessNetworkACL``. Only those exact shapes are dropped, and only
    as one hold, then one release, per created zone: anything else, an
    options call carrying more than the query access included, stays in the
    list the test asserts on."""
    out = []
    created: list[str] = []
    state: dict[str, str] = {}
    for c in calls:
        path, params = c[2], c[3]
        zone = params.get("zone")
        keys = set(params) - {"zone"}
        if path == "zones/create":
            created.append(zone)
            continue
        if path == "zones/options/set" and zone in created:
            if keys == {"queryAccess"} and params["queryAccess"] == "Deny":
                assert zone not in state, f"{zone} held twice"
                state[zone] = "held"
                continue
            if "queryAccess" in keys and state.get(zone) == "held":
                state[zone] = "released"
                if keys == {"queryAccess", "queryAccessNetworkACL"}:
                    continue
        out.append(c)
    assert all(v == "released" for v in state.values()), state
    return out


def _install_fake_request(
    driver: TechnitiumDriver,
    responder: Any,
) -> list[tuple[str, str, str, dict[str, Any]]]:
    """Replace ``_request`` with a recorder. Returns the call log as
    ``(token, method, path, params)`` tuples."""
    calls: list[tuple[str, str, str, dict[str, Any]]] = []

    def _fake(token: str, method: str, path: str, params: dict[str, Any]):
        calls.append((token, method, path, dict(params)))
        return _FakeResponse(responder(path, params, len(calls)))

    driver._request = _fake  # type: ignore[method-assign]
    return calls


def _seed_token(driver: TechnitiumDriver, token: str = "tok-1") -> None:
    driver._write_secret(driver._api_token_path(), token)


def test_qualified_name_apex() -> None:
    assert _qualified_name("example.com", "@") == "example.com"
    assert _qualified_name("example.com", "") == "example.com"
    assert _qualified_name("example.com.", "example.com.") == "example.com"


def test_qualified_name_subdomain() -> None:
    assert _qualified_name("example.com", "www") == "www.example.com"
    assert _qualified_name("example.com", "_sip._tcp") == "_sip._tcp.example.com"


def test_record_params_a_aaaa() -> None:
    assert _record_params("A", "10.0.0.1", {}) == {"ipAddress": "10.0.0.1"}
    assert _record_params("AAAA", "2001:db8::1", {}) == {"ipAddress": "2001:db8::1"}


def test_record_params_cname_dname_ns_ptr() -> None:
    assert _record_params("CNAME", "www.example.com.", {}) == {"cname": "www.example.com"}
    assert _record_params("DNAME", "other.example.net.", {}) == {"dname": "other.example.net"}
    assert _record_params("NS", "ns1.example.com.", {}) == {"nameServer": "ns1.example.com"}
    assert _record_params("PTR", "host.example.com.", {}) == {"ptrName": "host.example.com"}


def test_record_params_mx_uses_priority() -> None:
    rec = {"priority": 20}
    assert _record_params("MX", "mail.example.com.", rec) == {
        "exchange": "mail.example.com",
        "preference": 20,
    }


def test_record_params_mx_default_priority() -> None:
    assert _record_params("MX", "mail.example.com.", {})["preference"] == 10


def test_record_params_mx_zero_priority_is_preserved() -> None:
    # #1518: preference 0 is a real value (highest priority), not "unset".
    assert _record_params("MX", "mail.example.com.", {"priority": 0}) == {
        "exchange": "mail.example.com",
        "preference": 0,
    }


def test_render_preserves_record_ttl_zero(tmp_path: Path) -> None:
    # #1518: a TTL of 0 ("never cache") must not be rewritten to the
    # zone TTL by the structural render.
    d = TechnitiumDriver(state_dir=tmp_path)
    bundle = {
        "zones": [
            {
                "name": "example.com.",
                "type": "primary",
                "ttl": 3600,
                "records": [
                    {"name": "www", "type": "A", "value": "10.0.0.1", "ttl": 0},
                    {"name": "mail", "type": "A", "value": "10.0.0.2"},
                ],
            }
        ]
    }
    d.render(bundle)
    import json

    payload = json.loads((tmp_path / "rendered.new" / "zones.json").read_text())
    by_domain = {r["domain"]: r for r in payload[0]["records"]}
    assert by_domain["www.example.com"]["ttl"] == 0
    assert by_domain["mail.example.com"]["ttl"] == 3600


def test_record_params_srv() -> None:
    rec = {"priority": 10, "weight": 20, "port": 5060}
    assert _record_params("SRV", "sip.example.com.", rec) == {
        "target": "sip.example.com",
        "priority": 10,
        "weight": 20,
        "port": 5060,
    }


def _b64s(*strings: bytes) -> str:
    """``characterStringsBase64`` for these character-strings."""
    return ",".join(base64.b64encode(s).decode("ascii") for s in strings)


def test_record_params_txt() -> None:
    assert _record_params("TXT", "v=spf1 -all", {}) == {
        "characterStringsBase64": _b64s(b"v=spf1 -all")
    }


# ── TXT served as entered (issue #1694) ─────────────────────────────────
#
# Technitium's ``text`` param is the text itself: the quotes of an
# already-quoted value became part of the served string, and the
# name-valued types' trailing-dot strip cut the last character off a
# value ending in a full stop. The driver now sends the character-strings
# the value stands for (the shared ``_txt`` parse BIND9 and PowerDNS use)
# through ``characterStringsBase64``, octet for octet, and reads them back
# the same way.


def test_record_params_txt_already_quoted_value_sends_its_strings() -> None:
    assert _record_params("TXT", '"v=spf1 -all"', {}) == {
        "characterStringsBase64": _b64s(b"v=spf1 -all")
    }
    # Each quoted string stays a string of its own (DNS-SD keeps one
    # key=value per string), and \DDD is one octet, UTF-8 or not.
    assert _record_params("TXT", '"a" "b"', {}) == {"characterStringsBase64": _b64s(b"a", b"b")}
    assert _record_params("TXT", '"caf\\195\\169"', {}) == {
        "characterStringsBase64": _b64s(b"caf\xc3\xa9")
    }
    assert _record_params("TXT", '"a\\255b"', {}) == {"characterStringsBase64": _b64s(b"a\xffb")}
    assert _record_params("TXT", '"say \\"hi\\""', {}) == {
        "characterStringsBase64": _b64s(b'say "hi"')
    }


def test_record_params_txt_keeps_a_trailing_full_stop() -> None:
    """#1694: the trailing-dot strip is for name-valued targets. It cut
    the last character off a TXT value that ends in a full stop."""
    assert _record_params("TXT", "this value ends with a full stop.", {}) == {
        "characterStringsBase64": _b64s(b"this value ends with a full stop.")
    }
    # The name-valued types still lose theirs.
    assert _record_params("CNAME", "target.example.com.", {}) == {"cname": "target.example.com"}


def test_record_params_txt_long_value_splits_on_a_character_boundary() -> None:
    value = chr(0xE9) * 200  # 400 octets
    sent = _record_params("TXT", value, {})["characterStringsBase64"].split(",")
    strings = [base64.b64decode(s) for s in sent]
    # 255 would cut a 2-octet character in half; BIND9 and PowerDNS cut at 254.
    assert [len(s) for s in strings] == [254, 146]
    assert b"".join(strings) == value.encode("utf-8")


def test_record_params_txt_leaves_out_an_empty_string() -> None:
    """Technitium (15.4) cannot hold an empty character-string: it drops
    one from the list it is sent. The driver leaves them out itself, so
    the strings it compares are the strings the server holds and a value
    with an empty string in it does not churn."""
    assert _record_params("TXT", '"" "a"', {}) == {
        "characterStringsBase64": _b64s(b"a")
    }
    assert _record_params("TXT", '"a" "" "b"', {}) == {
        "characterStringsBase64": _b64s(b"a", b"b")
    }


def test_record_params_txt_never_asks_for_a_record_with_no_string() -> None:
    """A TXT record with no string at all is served as a malformed packet
    (Technitium 15.4 stores one when every string it is sent is empty). A
    value that is nothing but empty strings is sent as its text, as it was
    before #1694, and an empty value is refused by the server, as before."""
    assert _record_params("TXT", '""', {}) == {"characterStringsBase64": _b64s(b'""')}
    assert _record_params("TXT", '"" ""', {}) == {
        "characterStringsBase64": _b64s(b'"" ""')
    }
    assert _record_params("TXT", "", {}) == {"text": ""}
    for value in ('""', '"" ""', '"" "a"', '"a" ""', "", "a"):
        sent = _record_params("TXT", value, {}).get("characterStringsBase64")
        assert sent is None or all(sent.split(",")), value


def _txt_rdata(*strings: bytes) -> dict[str, Any]:
    """A TXT ``rData`` as Technitium 15.4's records/get returns it."""
    return {
        "text": b"".join(strings).decode("utf-8", "replace"),
        "splitText": any(len(s) != 255 for s in strings[:-1]),
        "characterStrings": [s.decode("utf-8", "replace") for s in strings],
        "characterStringsBase64": [base64.b64encode(s).decode("ascii") for s in strings],
    }


def test_normalize_rdata_txt_compares_the_character_strings() -> None:
    for value, strings in (
        ('"a" "b"', (b"a", b"b")),
        ("v=spf1 -all", (b"v=spf1 -all",)),
        ('"a\\255b"', (b"a\xffb",)),
        # What Technitium holds for a value with an empty string in it.
        ('"" "a"', (b"a",)),
        ('""', (b'""',)),
    ):
        assert _normalize_rdata("TXT", _txt_rdata(*strings)) == _record_params("TXT", value, {})


def test_get_zone_records_reads_txt_as_its_character_strings(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    _install_fake_request(
        d,
        lambda *_: {
            "status": "ok",
            "response": {
                "records": [
                    {"name": "two.z.test", "type": "TXT", "ttl": 300,
                     "rData": _txt_rdata(b"a", b"b")},
                ]
            },
        },
    )
    assert d._get_zone_records("t", "z.test") == [
        {"domain": "two.z.test", "type": "TXT", "ttl": 300,
         "characterStringsBase64": _b64s(b"a", b"b")}
    ]


def _txt_desired(name: str, value: str) -> dict[str, Any]:
    return {"domain": f"{name}.example.com", "type": "TXT", "ttl": 300,
            **_record_params("TXT", value, {})}


def test_reconcile_is_a_noop_for_txt_served_as_entered(tmp_path: Path) -> None:
    """A steady zone must not churn: what the add sent is what the read
    gives back, string for string."""
    d = TechnitiumDriver(state_dir=tmp_path)
    long_octets = (chr(0xE9) * 200).encode("utf-8")
    calls = _reconcile_with(
        d,
        existing=[
            {"name": "spf.example.com", "type": "TXT", "ttl": 300,
             "rData": _txt_rdata(b"v=spf1 -all")},
            {"name": "two.example.com", "type": "TXT", "ttl": 300,
             "rData": _txt_rdata(b"a", b"b")},
            {"name": "note.example.com", "type": "TXT", "ttl": 300,
             "rData": _txt_rdata(b"ends with a full stop.")},
            {"name": "long.example.com", "type": "TXT", "ttl": 300,
             "rData": _txt_rdata(long_octets[:254], long_octets[254:])},
        ],
        desired=[
            _txt_desired("spf", '"v=spf1 -all"'),
            _txt_desired("two", '"a" "b"'),
            _txt_desired("note", "ends with a full stop."),
            _txt_desired("long", chr(0xE9) * 200),
        ],
    )
    assert [c[2] for c in _without_create_hold(calls)] == ["zones/records/get"]


def _record_calls(calls: list[tuple[str, str, str, dict[str, Any]]]) -> list[tuple[str, str]]:
    return [(c[2], c[3]["characterStringsBase64"]) for c in calls
            if c[2] in ("zones/records/delete", "zones/records/add")]


def test_reconcile_replaces_a_txt_served_without_its_full_stop(tmp_path: Path) -> None:
    """A value the driver served one character short before #1694 is
    replaced once, and the next pass changes nothing."""
    d = TechnitiumDriver(state_dir=tmp_path)
    desired = [_txt_desired("note", "a full stop.")]
    calls = _reconcile_with(
        d,
        existing=[{"name": "note.example.com", "type": "TXT", "ttl": 300,
                   "rData": _txt_rdata(b"a full stop")}],
        desired=desired,
    )
    assert _record_calls(calls) == [
        ("zones/records/delete", _b64s(b"a full stop")),
        ("zones/records/add", _b64s(b"a full stop.")),
    ]
    calls = _reconcile_with(
        d,
        existing=[{"name": "note.example.com", "type": "TXT", "ttl": 300,
                   "rData": _txt_rdata(b"a full stop.")}],
        desired=desired,
    )
    assert [c[2] for c in _without_create_hold(calls)] == ["zones/records/get"]


def test_reconcile_replaces_a_txt_served_with_its_quotes_once(tmp_path: Path) -> None:
    """What the driver served before #1694 for an already-quoted value (one
    string with the quotes in it) is deleted by its own strings and
    replaced, and the next pass over the replaced record changes nothing."""
    d = TechnitiumDriver(state_dir=tmp_path)
    desired = [_txt_desired("spf", '"v=spf1 -all"'), _txt_desired("two", '"a" "b"')]
    calls = _reconcile_with(
        d,
        existing=[
            {"name": "spf.example.com", "type": "TXT", "ttl": 300,
             "rData": _txt_rdata(b'"v=spf1 -all"')},
            {"name": "two.example.com", "type": "TXT", "ttl": 300,
             "rData": _txt_rdata(b'"a" "b"')},
        ],
        desired=desired,
    )
    assert sorted(_record_calls(calls)) == sorted([
        ("zones/records/delete", _b64s(b'"v=spf1 -all"')),
        ("zones/records/delete", _b64s(b'"a" "b"')),
        ("zones/records/add", _b64s(b"v=spf1 -all")),
        ("zones/records/add", _b64s(b"a", b"b")),
    ])
    assert all("text" not in c[3] for c in calls if c[2].startswith("zones/records/"))

    calls = _reconcile_with(
        d,
        existing=[
            {"name": "spf.example.com", "type": "TXT", "ttl": 300,
             "rData": _txt_rdata(b"v=spf1 -all")},
            {"name": "two.example.com", "type": "TXT", "ttl": 300,
             "rData": _txt_rdata(b"a", b"b")},
        ],
        desired=desired,
    )
    assert [c[2] for c in _without_create_hold(calls)] == ["zones/records/get"]


def test_apply_record_op_sends_each_txt_member_as_its_strings(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    _seed_token(d)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})

    d.apply_record_op(
        {
            "zone_name": "example.com.",
            "op": "create",
            "record": {
                "name": "@",
                "type": "TXT",
                "value": '"v=spf1 -all"',
                "ttl": 300,
                "rrset": {
                    "ttl": 300,
                    "members": [
                        {"value": '"v=spf1 -all"'},
                        {"value": "site-verification=abc."},
                    ],
                },
            },
        }
    )
    sent = [(c[3]["overwrite"], c[3]["characterStringsBase64"]) for c in calls]
    assert sent == [
        ("true", _b64s(b"v=spf1 -all")),
        ("false", _b64s(b"site-verification=abc.")),
    ]
    assert all("text" not in c[3] for c in calls)

    calls.clear()
    d.apply_record_op(
        {
            "zone_name": "example.com.",
            "op": "delete",
            "record": {"name": "@", "type": "TXT", "value": '"v=spf1 -all"'},
        }
    )
    assert [(c[2], c[3]["characterStringsBase64"]) for c in calls] == [
        ("zones/records/delete", _b64s(b"v=spf1 -all"))
    ]


def test_record_params_caa() -> None:
    out = _record_params("CAA", '0 issue "letsencrypt.org"', {})
    assert out == {"flags": 0, "tag": "issue", "value": "letsencrypt.org"}


def test_record_params_tlsa() -> None:
    out = _record_params("TLSA", "3 1 1 abcd1234", {})
    assert out == {
        "tlsaCertificateUsage": "3",
        "tlsaSelector": "1",
        "tlsaMatchingType": "1",
        "tlsaCertificateAssociationData": "abcd1234",
    }


def test_record_params_sshfp() -> None:
    out = _record_params("SSHFP", "4 2 abcd1234", {})
    assert out == {
        "sshfpAlgorithm": "4",
        "sshfpFingerprintType": "2",
        "sshfpFingerprint": "abcd1234",
    }


def test_record_params_naptr() -> None:
    value = '100 10 U "E2U+sip" "!^.*$!sip:info@example.com!" .'
    out = _record_params("NAPTR", value, {})
    assert out["naptrOrder"] == "100"
    assert out["naptrPreference"] == "10"
    assert out["naptrFlags"] == "U"
    assert out["naptrServices"] == "E2U+sip"
    assert out["naptrReplacement"] == "."


def test_record_params_uri() -> None:
    out = _record_params("URI", "1 1 https://example.com", {})
    assert out == {"uriPriority": "1", "uriWeight": "1", "uri": "https://example.com"}


def test_svcb_params_single_value() -> None:
    priority, target, params = _svcb_params('1 . alpn="h2"')
    assert priority == 1
    assert target == "."
    assert params == "alpn|h2"


def test_svcb_params_no_params() -> None:
    priority, target, params = _svcb_params("1 svc.example.com.")
    assert priority == 1
    # Root dot stripped — the daemon stores the target un-dotted. See
    # test_svcb_target_root_dot_is_stripped.
    assert target == "svc.example.com"
    # The API requires svcParams; ``false`` is its spelling of "none".
    assert params == "false"


def test_record_params_svcb() -> None:
    out = _record_params("SVCB", '1 . alpn="h2"', {})
    assert out == {"svcPriority": 1, "svcTargetName": ".", "svcParams": "alpn|h2"}


def test_record_params_https_no_params_sends_false() -> None:
    """``svcParams`` is a required API parameter (``GetQueryOrForm`` with no
    default, WebServiceZonesApi.cs 15.4.0); omitting it is refused with
    "Parameter 'svcParams' missing." for add AND delete. ``false`` = none."""
    out = _record_params("HTTPS", "1 .", {})
    assert out == {"svcPriority": 1, "svcTargetName": ".", "svcParams": "false"}
    live = _normalize_rdata("HTTPS", {"svcPriority": 1, "svcTargetName": "", "svcParams": {}})
    assert live == out


def test_admin_bootstrap_password_persists(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    pw1 = d.admin_bootstrap_password()
    pw2 = d.admin_bootstrap_password()
    assert pw1 == pw2
    path = tmp_path / "technitium-admin-password"
    assert path.exists()
    assert oct(path.stat().st_mode)[-3:] == "600"


def test_render_skips_daemon_managed_apex_types(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    bundle = {
        "zones": [
            {
                "name": "example.com.",
                "type": "primary",
                "ttl": 3600,
                "records": [
                    {"name": "@", "type": "SOA", "value": "ignored"},
                    {"name": "@", "type": "NS", "value": "ns1.example.com."},
                    {"name": "sub", "type": "NS", "value": "ns2.example.com."},
                    {"name": "www", "type": "A", "value": "10.0.0.1", "ttl": 300},
                ],
            }
        ]
    }
    d.render(bundle)
    import json

    payload = json.loads((tmp_path / "rendered.new" / "zones.json").read_text())
    zone = payload[0]
    types_by_domain = {(r["domain"], r["type"]) for r in zone["records"]}
    # Apex SOA + apex NS are daemon-managed — excluded.
    assert ("example.com", "SOA") not in types_by_domain
    assert ("example.com", "NS") not in types_by_domain
    # Off-apex NS (delegation) and ordinary records pass through.
    assert ("sub.example.com", "NS") in types_by_domain
    assert ("www.example.com", "A") in types_by_domain


# ── apply_record_op: rrset REPLACE vs append ────────────────────────────


def test_apply_record_op_update_replaces_rrset(tmp_path: Path) -> None:
    """A record edit must REPLACE the rrset, not append to it.

    Regression guard: with ``overwrite=false`` an edited A record leaves
    the daemon serving the OLD and NEW addresses side by side, and a
    TTL-only edit comes back "already exists" and is swallowed. Neither
    self-heals — record CRUD bumps the bundle ``etag`` but not
    ``structural_etag``, so the full-zone reconcile never fires on a
    record edit. Matches bind9's ``upd.replace`` / PowerDNS's rrset
    REPLACE.
    """
    d = TechnitiumDriver(state_dir=tmp_path)
    _seed_token(d)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})

    d.apply_record_op(
        {
            "zone_name": "example.com.",
            "op": "update",
            "record": {"name": "www", "type": "A", "value": "10.0.0.2", "ttl": 300},
        }
    )

    _, method, path, params = calls[0]
    assert method == "POST"
    assert path == "zones/records/add"
    assert params["overwrite"] == "true"
    assert params["domain"] == "www.example.com"
    assert params["ipAddress"] == "10.0.0.2"
    assert params["ttl"] == 300


def test_apply_record_op_create_replaces_rrset(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    _seed_token(d)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})

    d.apply_record_op(
        {
            "zone_name": "example.com.",
            "op": "create",
            "record": {"name": "www", "type": "A", "value": "10.0.0.1", "ttl": 300},
        }
    )
    assert calls[0][3]["overwrite"] == "true"


def test_apply_record_op_honours_rrset_action_add(tmp_path: Path) -> None:
    """DNS pools set ``rrset_action="add"`` because N A records share one
    name there — a REPLACE would clobber siblings on every member add.
    Same override bind9's driver honours."""
    d = TechnitiumDriver(state_dir=tmp_path)
    _seed_token(d)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})

    d.apply_record_op(
        {
            "zone_name": "example.com.",
            "op": "create",
            "record": {
                "name": "pool",
                "type": "A",
                "value": "10.0.0.7",
                "ttl": 60,
                "rrset_action": "add",
            },
        }
    )
    assert calls[0][3]["overwrite"] == "false"


def test_apply_record_op_delete_sends_no_overwrite(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    _seed_token(d)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})

    d.apply_record_op(
        {
            "zone_name": "example.com.",
            "op": "delete",
            "record": {"name": "www", "type": "A", "value": "10.0.0.1"},
        }
    )
    _, _, path, params = calls[0]
    assert path == "zones/records/delete"
    assert "overwrite" not in params
    assert "ttl" not in params


# ── _call: stale-token recovery ─────────────────────────────────────────


def test_call_reprovisions_on_invalid_token(tmp_path: Path) -> None:
    """The state dir (token) and /etc/dns (daemon admin account) are
    separate volumes and can desync. An ``invalid-token`` answer must
    re-provision and retry, not wedge the agent forever."""
    d = TechnitiumDriver(state_dir=tmp_path)
    _seed_token(d, "stale-token")

    def _responder(path: str, params: dict[str, Any], n: int) -> dict[str, Any]:
        return {"status": "invalid-token"} if n == 1 else {"status": "ok"}

    calls = _install_fake_request(d, _responder)
    d._create_api_token = lambda: (  # type: ignore[method-assign]
        d._write_secret(d._api_token_path(), "fresh-token") or "fresh-token"
    )

    resp = d._call("stale-token", "POST", "zones/create", {"zone": "example.com"})

    assert resp.json()["status"] == "ok"
    assert [c[0] for c in calls] == ["stale-token", "fresh-token"]
    assert d._api_token_path().read_text().strip() == "fresh-token"


def test_reprovision_reuses_token_another_call_already_refreshed(
    tmp_path: Path,
) -> None:
    """Several calls in one reconcile pass hold the same stale token in a
    local. Only the first should mint a replacement — ``createToken`` is
    not idempotent, so the rest would orphan tokens server-side."""
    d = TechnitiumDriver(state_dir=tmp_path)
    _seed_token(d, "already-fresh")
    minted: list[str] = []

    def _boom() -> str:
        minted.append("x")
        return "should-not-happen"

    d._create_api_token = _boom  # type: ignore[method-assign]

    assert d._reprovision_token("stale-token") == "already-fresh"
    assert minted == []


# ── _reconcile_zones: TTL convergence ───────────────────────────────────


def _reconcile_with(
    driver: TechnitiumDriver,
    existing: list[dict[str, Any]],
    desired: list[dict[str, Any]],
) -> list[tuple[str, str, str, dict[str, Any]]]:
    def _responder(path: str, params: dict[str, Any], n: int) -> dict[str, Any]:
        if path == "zones/records/get":
            return {"status": "ok", "response": {"records": existing}}
        return {"status": "ok"}

    calls = _install_fake_request(driver, _responder)
    driver._reconcile_zones(
        "tok-1", [{"zone": "example.com", "type": "Primary", "records": desired}]
    )
    return calls


def test_reconcile_converges_ttl_only_change(tmp_path: Path) -> None:
    """TTL participates in the record fingerprint — it is a real
    desired-state change and this is the only path that can converge it
    (the incremental op path never sees the old value)."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _reconcile_with(
        d,
        existing=[
            {"name": "www.example.com", "type": "A", "ttl": 3600,
             "rData": {"ipAddress": "10.0.0.1"}}
        ],
        desired=[
            {"domain": "www.example.com", "type": "A", "ttl": 300,
             "ipAddress": "10.0.0.1"}
        ],
    )
    # In place (#1768): a delete would also take the A's PTR with it.
    paths = [c[2] for c in calls]
    assert "zones/records/delete" not in paths
    assert "zones/records/add" not in paths
    updated = [c[3] for c in calls if c[2] == "zones/records/update"]
    assert len(updated) == 1
    assert updated[0]["ttl"] == 300
    assert updated[0]["ipAddress"] == "10.0.0.1"


def test_reconcile_is_a_noop_when_already_in_sync(tmp_path: Path) -> None:
    """No churn on an unchanged zone — the failure mode this guards is a
    delete+add of every record on every single pass."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _reconcile_with(
        d,
        existing=[
            {"name": "www.example.com", "type": "A", "ttl": 300,
             "rData": {"ipAddress": "10.0.0.1"}}
        ],
        desired=[
            {"domain": "www.example.com", "type": "A", "ttl": 300,
             "ipAddress": "10.0.0.1"}
        ],
    )
    assert [c[2] for c in _without_create_hold(calls)] == ["zones/records/get"]


def test_reconcile_tolerates_numeric_vs_string_rdata(tmp_path: Path) -> None:
    """``_record_params`` renders SSHFP/TLSA/NAPTR/URI fields as strings
    while the daemon returns some of them as numbers. Without
    normalisation every such record reads as "changed" forever."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _reconcile_with(
        d,
        existing=[
            {"name": "example.com", "type": "MX", "ttl": 3600,
             "rData": {"exchange": "mail.example.com", "preference": 10}}
        ],
        desired=[
            {"domain": "example.com", "type": "MX", "ttl": 3600,
             "exchange": "mail.example.com", "preference": "10"}
        ],
    )
    assert [c[2] for c in _without_create_hold(calls)] == ["zones/records/get"]


def test_reconcile_never_deletes_daemon_managed_apex(tmp_path: Path) -> None:
    """Technitium auto-creates SOA + one apex NS on zone create. Deleting
    them because the bundle doesn't list them would break the zone."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _reconcile_with(
        d,
        existing=[
            {"name": "example.com", "type": "SOA", "ttl": 3600, "rData": {}},
            {"name": "example.com", "type": "NS", "ttl": 3600,
             "rData": {"nameServer": "technitium.local"}},
        ],
        desired=[],
    )
    assert [c[2] for c in calls if c[2] == "zones/records/delete"] == []


# ── rData read-back normalisation ───────────────────────────────────────
#
# Technitium's record GET does not echo the params its record ADD takes:
# it renames keys for NAPTR/URI, translates TLSA/SSHFP numeric fields to
# enum NAMES, returns svcParams as a dict, and mutates a few values. Every
# expectation below was captured from a live technitium/dns-server:15.4.0.


def test_normalize_rdata_tlsa_enum_names() -> None:
    out = _normalize_rdata(
        "TLSA",
        {
            "certificateUsage": "DANE-EE",
            "selector": "SPKI",
            "matchingType": "SHA2-256",
            "certificateAssociationData": "ABCD",
        },
    )
    assert out == {
        "tlsaCertificateUsage": "3",
        "tlsaSelector": "1",
        "tlsaMatchingType": "1",
        "tlsaCertificateAssociationData": "abcd",
    }


def test_normalize_rdata_sshfp_enum_names() -> None:
    out = _normalize_rdata(
        "SSHFP",
        {"algorithm": "Ed25519", "fingerprintType": "SHA256", "fingerprint": "AB12"},
    )
    assert out == {
        "sshfpAlgorithm": "4",
        "sshfpFingerprintType": "2",
        "sshfpFingerprint": "ab12",
    }


def test_normalize_rdata_unknown_enum_passes_through() -> None:
    """Technitium echoes an algorithm it has no name for back as its own
    number. A future enum member must degrade to a comparison mismatch on
    one record, never a KeyError that kills the whole reconcile."""
    out = _normalize_rdata("SSHFP", {"algorithm": "5"})
    assert out == {"sshfpAlgorithm": "5"}


def test_normalize_rdata_naptr_and_uri_key_renames() -> None:
    assert _normalize_rdata(
        "NAPTR",
        {"order": 100, "preference": 10, "flags": "U", "services": "E2U+sip",
         "regexp": "!x!", "replacement": "."},
    ) == {
        "naptrOrder": 100, "naptrPreference": 10, "naptrFlags": "U",
        "naptrServices": "E2U+sip", "naptrRegexp": "!x!", "naptrReplacement": ".",
    }
    # Technitium appends "/" to a bare-authority URI when it stores it.
    assert _normalize_rdata(
        "URI", {"priority": 1, "weight": 1, "uri": "https://example.test/"}
    ) == {"uriPriority": 1, "uriWeight": 1, "uri": "https://example.test"}


def test_normalize_rdata_svcb_params_dict_and_apex_target() -> None:
    out = _normalize_rdata(
        "SVCB", {"svcPriority": 1, "svcTargetName": "", "svcParams": {"alpn": "h2,h3"}}
    )
    assert out == {"svcPriority": 1, "svcTargetName": ".", "svcParams": "alpn|h2,h3"}


def test_normalize_rdata_leaves_matching_types_alone() -> None:
    for rtype, rdata in [
        ("A", {"ipAddress": "10.0.0.1"}),
        ("MX", {"exchange": "mail.example.test", "preference": 10}),
        ("SRV", {"priority": 10, "weight": 20, "port": 5060, "target": "s.example.test"}),
        ("CAA", {"flags": 0, "tag": "issue", "value": "letsencrypt.org"}),
    ]:
        assert _normalize_rdata(rtype, rdata) == rdata


def test_reconcile_no_churn_on_enum_translated_types() -> None:
    """The bug this guards: desired TLSA params never equalled the
    daemon's enum-name rData, so every pass issued a delete built from
    key names the API rejects, then re-added the record. Forever."""
    desired = _record_params("TLSA", "3 1 1 " + "AB" * 32, {})
    from_daemon = _normalize_rdata(
        "TLSA",
        {
            "certificateUsage": "DANE-EE",
            "selector": "SPKI",
            "matchingType": "SHA2-256",
            "certificateAssociationData": ("AB" * 32).upper(),
        },
    )
    assert desired == from_daemon


# ── SVCB multi-value params (issue #745) ────────────────────────────────


def test_svcb_multivalue_param_is_preserved() -> None:
    """Technitium accepts a comma-joined value for a single param
    (`alpn|h2,h3`) — verified live. What it rejects is splitting into
    separate pairs. So nothing needs truncating."""
    _, _, params = _svcb_params('1 . alpn="h2,h3"')
    assert params == "alpn|h2,h3"


def test_svcb_target_root_dot_is_stripped() -> None:
    """The daemon stores the target un-dotted; leaving the root dot on
    made every SVCB/HTTPS record read as changed on every reconcile."""
    _, target, _ = _svcb_params('1 svc.example.test. alpn="h3"')
    assert target == "svc.example.test"
    # A bare apex target must survive as "." rather than becoming "".
    assert _svcb_params("1 .")[1] == "."


# ── Zone types, transfer options, TSIG, catalog (issue #743) ────────────


def _zone_bundle(**over):
    base = {
        "options": {"allow_transfer": ["none"]},
        "tsig_keys": [],
        "zones": [],
    }
    base.update(over)
    return base


def test_render_emits_every_supported_zone_type(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    d.render(
        _zone_bundle(
            zones=[
                {"name": "p.test.", "type": "primary", "records": []},
                {"name": "s.test.", "type": "secondary", "masters": ["192.0.2.1"]},
                {"name": "st.test.", "type": "stub", "masters": ["192.0.2.1"]},
                {"name": "f.test.", "type": "forward", "forwarders": ["8.8.8.8"]},
            ]
        )
    )
    import json as _json

    payload = _json.loads((tmp_path / "rendered.new" / "zones.json").read_text())
    assert {z["zone"]: z["type"] for z in payload} == {
        "p.test": "Primary",
        "s.test": "Secondary",
        "st.test": "Stub",
        "f.test": "Forwarder",
    }


def test_render_skips_zones_that_cannot_be_created(tmp_path: Path) -> None:
    """A secondary/stub with no primary to transfer from, or a forward zone
    with no upstream, cannot be created at all — Technitium rejects the
    call. Skip them rather than fail the whole render."""
    d = TechnitiumDriver(state_dir=tmp_path)
    d.render(
        _zone_bundle(
            zones=[
                {"name": "nomaster.test.", "type": "secondary", "masters": []},
                {"name": "nofwd.test.", "type": "forward", "forwarders": []},
                {"name": "bogus.test.", "type": "not-a-zone-type"},
                {"name": "ok.test.", "type": "primary", "records": []},
            ]
        )
    )
    import json as _json

    payload = _json.loads((tmp_path / "rendered.new" / "zones.json").read_text())
    assert [z["zone"] for z in payload] == ["ok.test"]


def test_render_omits_records_for_non_primary_zones(tmp_path: Path) -> None:
    """A secondary fills itself from the transfer. Rendering records for it
    would make the reconciler delete what the daemon just pulled down."""
    d = TechnitiumDriver(state_dir=tmp_path)
    d.render(
        _zone_bundle(
            zones=[
                {
                    "name": "s.test.",
                    "type": "secondary",
                    "masters": ["192.0.2.1"],
                    "records": [{"name": "www", "type": "A", "value": "10.0.0.1"}],
                }
            ]
        )
    )
    import json as _json

    payload = _json.loads((tmp_path / "rendered.new" / "zones.json").read_text())
    assert payload[0]["records"] == []


def test_zone_options_transfer_policy_mapping() -> None:
    assert _zone_options_payload("Primary", _zone_bundle())["zoneTransfer"] == "Deny"
    assert (
        _zone_options_payload("Primary", _zone_bundle(options={"allow_transfer": []}))[
            "zoneTransfer"
        ]
        == "Deny"
    )
    assert (
        _zone_options_payload(
            "Primary", _zone_bundle(options={"allow_transfer": ["any"]})
        )["zoneTransfer"]
        == "Allow"
    )
    acl = _zone_options_payload(
        "Primary", _zone_bundle(options={"allow_transfer": ["10.0.0.0/8"]})
    )
    assert acl["zoneTransfer"] == "UseSpecifiedNetworkACL"
    assert acl["zoneTransferNetworkACL"] == ["10.0.0.0/8"]


def test_zone_options_only_for_primary() -> None:
    """A secondary transfers IN. Whether it re-serves is a separate
    decision we don't make on the operator's behalf."""
    for ztype in ("Secondary", "Stub", "Forwarder"):
        payload = _zone_options_payload(ztype, _zone_bundle())
        # Never a transfer setting; a served type may carry query access (#1763).
        assert not {k for k in payload if k.startswith("zoneTransfer")}


def test_tsig_key_names_track_the_bundle() -> None:
    """A Deny zone has no keys to name, and a permitted one names them all."""
    denied = _zone_options_payload("Primary", _zone_bundle())
    assert denied["zoneTransfer"] == "Deny"
    assert denied["zoneTransferTsigKeyNames"] == []

    keys = [{"name": "k1.", "secret": "s", "algorithm": "hmac-sha256"}]
    allowed = _zone_options_payload(
        "Primary", _zone_bundle(tsig_keys=keys, options={"allow_transfer": ["any"]})
    )
    assert allowed["zoneTransferTsigKeyNames"] == ["k1"]


# ── Signed-transfer fallback (issue #734) ───────────────────────────────
#
# ``allow_transfer`` defaults to ``["none"]``, so honouring it literally
# left the control plane unable to AXFR any zone — which is what the drift
# report and sync-with-servers both do. Both were broken on every install
# nobody had hand-configured.
#
# Technitium ANDs two independent gates (verified against DnsServer.cs:
# ``IsZoneTransferAllowed`` then ``IsTsigAuthenticated``), and the second
# returns "no auth needed" ONLY when the key-name set is empty. So
# ``Allow`` + non-empty ``zoneTransferTsigKeyNames`` means "any source, but
# the request MUST be signed by one of these keys" — the same posture BIND9
# renders as ``allow-transfer { key "…"; };``, and narrower than an address
# ACL rather than wider.


def test_deny_becomes_signed_allow_when_the_group_has_keys() -> None:
    """The fix: a stock ["none"] group with a key permits a SIGNED transfer."""
    keys = [{"name": "spatium-default", "secret": "s", "algorithm": "hmac-sha256"}]
    out = _zone_options_payload("Primary", _zone_bundle(tsig_keys=keys))
    assert out["zoneTransfer"] == "Allow"
    assert out["zoneTransferTsigKeyNames"] == ["spatium-default"]


def test_deny_stays_deny_without_keys() -> None:
    """No key means nothing can authenticate, so ``Allow`` would be a plain
    open-AXFR hole rather than a signed grant. Never widen without a key."""
    out = _zone_options_payload("Primary", _zone_bundle(tsig_keys=[]))
    assert out["zoneTransfer"] == "Deny"


def test_operator_network_acl_is_not_overridden_by_the_fallback() -> None:
    """An explicit ACL is a deliberate choice — keep it, and add the keys as
    the second gate rather than replacing the address restriction."""
    keys = [{"name": "k1.", "secret": "s", "algorithm": "hmac-sha256"}]
    out = _zone_options_payload(
        "Primary", _zone_bundle(tsig_keys=keys, options={"allow_transfer": ["10.0.0.0/8"]})
    )
    assert out["zoneTransfer"] == "UseSpecifiedNetworkACL"
    assert out["zoneTransferNetworkACL"] == ["10.0.0.0/8"]
    assert out["zoneTransferTsigKeyNames"] == ["k1"]


def test_removing_the_last_key_clears_the_pinned_names() -> None:
    """Technitium reads an ABSENT parameter as "leave unchanged" and an empty
    one as "clear" (upstream ``WebServiceZonesApi.cs``: ``Length == 0`` sets
    the set to null). Omitting it when the group's last key is deleted would
    strand the old names on the zone, and transfers from the permitted range
    would then fail forever, demanding a signature by a key that no longer
    exists. Always send it so the control plane stays the source of truth.
    """
    out = _zone_options_payload(
        "Primary", _zone_bundle(tsig_keys=[], options={"allow_transfer": ["10.0.0.0/8"]})
    )
    assert out["zoneTransfer"] == "UseSpecifiedNetworkACL"
    assert out["zoneTransferTsigKeyNames"] == []


def test_per_zone_allow_transfer_overrides_the_server_list() -> None:
    """``DNSZone.allow_transfer`` ships in the bundle since #734. The BIND9
    agent honours it; ignoring it here would leave it a silent no-op on
    Technitium — the same defect #734 exists to fix, one driver over."""
    out = _zone_options_payload(
        "Primary",
        _zone_bundle(options={"allow_transfer": ["any"]}),
        {"allow_transfer": ["10.0.0.0/8"]},
    )
    assert out["zoneTransfer"] == "UseSpecifiedNetworkACL"
    assert out["zoneTransferNetworkACL"] == ["10.0.0.0/8"]


def test_per_zone_none_narrows_a_permissive_server_default() -> None:
    """An override must be able to tighten, not just widen — otherwise
    "deny transfers of this one zone" is unexpressible."""
    out = _zone_options_payload(
        "Primary",
        _zone_bundle(options={"allow_transfer": ["any"]}),
        {"allow_transfer": ["none"]},
    )
    assert out["zoneTransfer"] == "Deny"


def test_null_per_zone_value_inherits_the_server_list() -> None:
    """None means inherit, matching the BIND9 agent. Treating it as an empty
    ACL would silently deny every zone that had no override."""
    out = _zone_options_payload(
        "Primary", _zone_bundle(options={"allow_transfer": ["any"]}), {"allow_transfer": None}
    )
    assert out["zoneTransfer"] == "Allow"


def test_combined_transfer_enum_matches_upstream_spelling() -> None:
    """Upstream spells the combined variant WITHOUT "Only" — unlike
    ``AllowOnlyZoneNameServers``. The set is an allow-list of values we will
    send, and Technitium silently ignores an unrecognised one, so a
    misspelling here is a value that can never be set and never reports why.
    """
    from spatium_dns_agent.drivers.technitium import _ZONE_TRANSFER_VALUES

    assert "AllowZoneNameServersAndUseSpecifiedNetworkACL" in _ZONE_TRANSFER_VALUES
    assert "AllowOnlyZoneNameServersAndUseSpecifiedNetworkACL" not in _ZONE_TRANSFER_VALUES


def test_tsig_key_names_strip_root_dot() -> None:
    """Technitium stores names un-dotted, so a dotted name would compare
    as different forever."""
    assert _tsig_key_names(
        {
            "tsig_keys": [
                {"name": "a.", "secret": "s"},
                {"name": "b", "secret": "s"},
                {"name": "", "secret": "s"},
                # Not installable (``_sync_tsig_keys`` skips it), so not pinned.
                {"name": "c"},
            ]
        }
    ) == ["a", "b"]


def _forwarding_daemon():
    """A fake daemon that keeps FWD records: ``zones/create`` of a Forwarder
    stores its first, ``records/add`` appends, ``records/get`` reads them."""
    store: dict[str, list[dict[str, Any]]] = {}

    def responder(path, params, n):
        zone = params.get("zone")
        if path == "zones/create" and params.get("type") == "Forwarder":
            store[zone] = [{"protocol": params.get("protocol", "Udp"),
                            "forwarder": params["forwarder"], "priority": 0,
                            "dnssecValidation": params.get("dnssecValidation") == "true"}]
        elif path == "zones/records/add" and params.get("type") == "FWD":
            store.setdefault(zone, []).append({
                "protocol": params["protocol"], "forwarder": params["forwarder"],
                "priority": int(params["forwarderPriority"]),
                "dnssecValidation": params.get("dnssecValidation") == "true"})
        elif path == "zones/records/get":
            return {"status": "ok", "response": {"records": [
                {"name": zone, "type": "FWD", "rData": r} for r in store.get(zone, [])]}}
        return {"status": "ok"}

    return responder


def test_ensure_zone_exists_sends_type_specific_params(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, _forwarding_daemon())

    d._ensure_zone_exists("t", {"zone": "s.test", "type": "Secondary",
                                "masters": ["192.0.2.1", "192.0.2.2"]})
    assert calls[-1][3]["primaryNameServerAddresses"] == "192.0.2.1,192.0.2.2"

    d._ensure_zone_exists("t", {"zone": "f.test", "type": "Forwarder",
                                "forwarders": ["8.8.8.8", "9.9.9.9"]})
    create = [c for c in calls if c[2] == "zones/create" and c[3]["zone"] == "f.test"][0]
    assert create[3]["forwarder"] == "8.8.8.8"
    assert create[3]["protocol"] == "Udp"
    assert "forwarders" not in create[3]
    # The second upstream is not dropped: it is a further apex FWD record.
    adds = [c[3] for c in calls if c[2] == "zones/records/add"]
    assert len(adds) == 1
    assert adds[0]["type"] == "FWD" and adds[0]["forwarder"] == "9.9.9.9"
    assert adds[0]["forwarderPriority"] == "1" and adds[0]["protocol"] == "Udp"


def test_apply_zone_options_refuses_unknown_transfer_value(tmp_path: Path) -> None:
    """zones/options/set answers ok for a value it doesn't recognise and
    keeps the OLD one — so an unvalidated typo silently leaves transfer at
    whatever it was, which for a zone meant to be locked down is a security
    regression no log line would report."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_zone_options("t", "z.test", {"zoneTransfer": "Bogus"})
    assert calls == []


def test_apply_zone_options_joins_list_values(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_zone_options(
        "t",
        "z.test",
        {
            "zoneTransfer": "UseSpecifiedNetworkACL",
            "zoneTransferNetworkACL": ["10.0.0.0/8", "192.168.0.0/16"],
            "zoneTransferTsigKeyNames": ["k1"],
        },
    )
    params = calls[0][3]
    assert params["zoneTransferNetworkACL"] == "10.0.0.0/8,192.168.0.0/16"
    assert params["zoneTransferTsigKeyNames"] == "k1"


def test_sync_tsig_keys_wire_format(tmp_path: Path) -> None:
    """FLAT pipe-delimited token list read in triples — name|secret|alg|…
    Not JSON, not one pipe-joined record per key, and not name|alg|secret
    (that one fails with "TSIG algorithm is not supported", because it
    reads the secret as the algorithm)."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._sync_tsig_keys(
        "t",
        [
            {"name": "k1.", "secret": "s1", "algorithm": "hmac-sha256"},
            {"name": "k2", "secret": "s2", "algorithm": "HMAC-SHA512"},
        ],
    )
    assert calls[-1][2] == "settings/set"
    assert calls[-1][3]["tsigKeys"] == "k1|s1|hmac-sha256|k2|s2|hmac-sha512"


def test_sync_tsig_keys_drops_unsupported_algorithm(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._sync_tsig_keys(
        "t",
        [
            {"name": "bad", "secret": "s", "algorithm": "hmac-sha3"},
            {"name": "good", "secret": "s", "algorithm": "hmac-sha256"},
        ],
    )
    assert calls[-1][3]["tsigKeys"] == "good|s|hmac-sha256"


def test_get_zone_records_filters_daemon_managed_apex(tmp_path: Path) -> None:
    """Apex NS/SOA are stamped by the daemon at zone create. Left in, the
    apex NS lands in to_delete every pass, gets skipped, and is still
    counted — reporting a deletion that never happened."""
    d = TechnitiumDriver(state_dir=tmp_path)
    _install_fake_request(
        d,
        lambda *_: {
            "status": "ok",
            "response": {
                "records": [
                    {"name": "z.test", "type": "SOA", "ttl": 900, "rData": {}},
                    {"name": "z.test", "type": "NS", "ttl": 3600,
                     "rData": {"nameServer": "self."}},
                    {"name": "sub.z.test", "type": "NS", "ttl": 3600,
                     "rData": {"nameServer": "ns.other."}},
                    {"name": "www.z.test", "type": "A", "ttl": 300,
                     "rData": {"ipAddress": "10.0.0.1"}},
                ]
            },
        },
    )
    got = {(r["domain"], r["type"]) for r in d._get_zone_records("t", "z.test")}
    assert ("z.test", "SOA") not in got
    assert ("z.test", "NS") not in got
    # Off-apex NS is a real delegation and must survive.
    assert ("sub.z.test", "NS") in got
    assert ("www.z.test", "A") in got


# ── DNSSEC (issue #740) ─────────────────────────────────────────────────


_SIGNED_PROPS = {
    "status": "ok",
    "response": {
        "dnssecStatus": "SignedWithNSEC",
        "dnssecPrivateKeys": [
            {"keyTag": 34619, "keyType": "KeySigningKey", "algorithmNumber": 13,
             "state": "Published", "stateChangedOn": "2026-07-30T15:30:08Z",
             "stateReadyBy": "2026-07-30T20:05:08Z"},
            {"keyTag": 44648, "keyType": "ZoneSigningKey", "algorithmNumber": 13,
             "state": "Active", "stateChangedOn": "2026-07-30T15:30:08Z"},
        ],
    },
}
_SIGNED_RECORDS = {
    "status": "ok",
    "response": {
        "records": [
            {"name": "z.test", "type": "DNSKEY", "ttl": 3600, "rData": {
                "computedKeyTag": 34619, "algorithmNumber": 13,
                "computedDigests": [
                    {"digestType": "SHA256", "digest": "DD98"},
                    {"digestType": "SHA384", "digest": "309D"},
                ]}},
            # ZSK carries no computedDigests — a DS attests the KSK only.
            {"name": "z.test", "type": "DNSKEY", "ttl": 3600, "rData": {
                "computedKeyTag": 44648, "algorithmNumber": 13}},
        ]
    },
}


def _dnssec_responder(path, params, n):
    if path == "zones/dnssec/properties/get":
        return _SIGNED_PROPS
    if path == "zones/records/get":
        return _SIGNED_RECORDS
    return {"status": "ok"}


def test_collect_dnssec_state_builds_ds_presentation_format(tmp_path: Path) -> None:
    """DS presentation form is ``<keyTag> <algorithm> <digestType> <digest>``.
    Technitium reports the digest TYPE by name, so it has to be mapped back
    to its RFC 4034 number."""
    d = TechnitiumDriver(state_dir=tmp_path)
    _install_fake_request(d, _dnssec_responder)
    state = d._collect_dnssec_state("t", "z.test")
    assert state["ds_records"] == [
        "34619 13 2 DD98",
        "34619 13 4 309D",
    ]


def test_collect_dnssec_state_reports_per_key_state(tmp_path: Path) -> None:
    """Unlike the PowerDNS agent, Technitium exposes per-key state, and the
    control plane already models it (#49's DNSKey rows)."""
    d = TechnitiumDriver(state_dir=tmp_path)
    _install_fake_request(d, _dnssec_responder)
    keys = {k["key_tag"]: k for k in d._collect_dnssec_state("t", "z.test")["keys"]}
    assert keys[34619]["key_type"] == "ksk"
    assert keys[44648]["key_type"] == "zsk"
    assert keys[34619]["state"] == "published"
    assert keys[44648]["state"] == "active"
    assert keys[34619]["algorithm"] == 13
    assert keys[34619]["timing"]["state_ready_by"] == "2026-07-30T20:05:08Z"


def test_dnssec_sign_is_idempotent(tmp_path: Path) -> None:
    """Repeated 'Sign zone' clicks should converge on signed, not error."""
    d = TechnitiumDriver(state_dir=tmp_path)

    def responder(path, params, n):
        if path == "zones/dnssec/sign":
            return {"status": "error", "errorMessage":
                    "Cannot sign zone: the zone is already signed."}
        return _dnssec_responder(path, params, n)

    _install_fake_request(d, responder)
    state = d._dnssec_sign("t", "z.test")
    assert state["ds_records"]


def test_dnssec_sign_raises_on_real_failure(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    _install_fake_request(
        d, lambda *_: {"status": "error", "errorMessage": "Access denied."}
    )
    try:
        d._dnssec_sign("t", "z.test")
    except RuntimeError as exc:
        assert "Access denied" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected RuntimeError")


def test_dnssec_unsign_clears_ds_and_keys(tmp_path: Path) -> None:
    """A stale DS left on display is one the parent zone no longer trusts."""
    d = TechnitiumDriver(state_dir=tmp_path)
    _install_fake_request(d, lambda *_: {"status": "ok"})
    state = d._dnssec_unsign("t", "z.test")
    assert state == {"zone_name": "z.test", "ds_records": [], "keys": []}


def test_apply_record_op_routes_dnssec_ops(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    _seed_token(d)
    _install_fake_request(d, _dnssec_responder)
    out = d.apply_record_op(
        {"zone_name": "z.test.", "op": "dnssec_sign",
         "record": {"name": "@", "type": "DNSSEC_OP"}}
    )
    assert out is not None and out["dnssec_state"]["ds_records"]


def test_get_zone_records_filters_signing_artefacts(tmp_path: Path) -> None:
    """A signed zone serves DNSKEY/RRSIG/NSEC* that no bundle describes.
    Left unfiltered, the reconciler tries to delete the zone's own
    signatures on every pass."""
    d = TechnitiumDriver(state_dir=tmp_path)
    _install_fake_request(
        d,
        lambda *_: {
            "status": "ok",
            "response": {
                "records": [
                    {"name": "z.test", "type": "DNSKEY", "ttl": 3600, "rData": {}},
                    {"name": "z.test", "type": "RRSIG", "ttl": 3600, "rData": {}},
                    {"name": "z.test", "type": "NSEC", "ttl": 3600, "rData": {}},
                    {"name": "z.test", "type": "NSEC3PARAM", "ttl": 3600, "rData": {}},
                    {"name": "www.z.test", "type": "A", "ttl": 300,
                     "rData": {"ipAddress": "10.0.0.1"}},
                ]
            },
        },
    )
    got = d._get_zone_records("t", "z.test")
    assert [r["type"] for r in got] == ["A"]


# ── Encrypted transports (issue #741) ───────────────────────────────────


def _self_signed_pem() -> tuple[str, str]:
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dns.test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2026, 1, 1))
        .not_valid_after(datetime.datetime(2027, 1, 1))
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode(),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
    )


def test_write_tls_cert_emits_loadable_pkcs12(tmp_path: Path) -> None:
    """Technitium takes the cert as a PKCS #12 file path; handing it PEM
    fails with "must be PKCS #12 formatted". The bundle ships PEM, so the
    conversion happens here."""
    from cryptography.hazmat.primitives.serialization import pkcs12

    cert_pem, key_pem = _self_signed_pem()
    d = TechnitiumDriver(state_dir=tmp_path)
    path = d._write_tls_cert({"name": "spatium", "cert_pem": cert_pem, "key_pem": key_pem})
    assert path is not None
    blob = Path(path).read_bytes()
    # Round-trips through a real PKCS#12 loader, so this is not just "some
    # bytes were written".
    key, cert, _ = pkcs12.load_key_and_certificates(blob, None)
    assert key is not None and cert is not None
    # Embeds a private key — must not be world-readable.
    assert oct(Path(path).stat().st_mode)[-3:] == "600"


def test_write_tls_cert_returns_none_on_garbage(tmp_path: Path) -> None:
    """An unreadable cert must degrade to Do53, never take the daemon
    down — the whole point of #50's 'every path degrades to Do53'."""
    d = TechnitiumDriver(state_dir=tmp_path)
    assert d._write_tls_cert({"cert_pem": "not a cert", "key_pem": "nope"}) is None
    assert d._write_tls_cert({"cert_pem": "", "key_pem": ""}) is None


def test_transport_settings_force_listeners_off_without_cert(tmp_path: Path) -> None:
    """Technitium accepts enableDnsOverTls=true even when the cert path in
    the SAME call is rejected, so a listener must never be enabled without
    a cert. Crucially it must also be actively turned OFF: bailing out
    would leave an already-enabled listener up on a stale certificate,
    which is the opposite of "every path degrades to Do53"."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_transport_settings("t", {"dot_enabled": True, "dot_port": 853}, None)
    assert len(calls) == 1
    params = calls[0][3]
    assert params["enableDnsOverTls"] == "false"
    assert params["enableDnsOverHttps"] == "false"
    assert params["enableDnsOverQuic"] == "false"
    # No port is pinned for a listener being turned off.
    assert "dnsOverTlsPort" not in params


def test_transport_settings_send_cert_path_before_enabling(tmp_path: Path) -> None:
    cert_pem, key_pem = _self_signed_pem()
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_transport_settings(
        "t",
        {"dot_enabled": True, "dot_port": 8853, "doq_enabled": True, "doq_port": 8853},
        {"name": "s", "cert_pem": cert_pem, "key_pem": key_pem},
    )
    assert "dnsTlsCertificatePath" in calls[0][3]
    enable = calls[1][3]
    assert enable["enableDnsOverTls"] == "true"
    assert enable["dnsOverTlsPort"] == 8853
    # DoT and DoQ may share a port number: one is TCP, the other UDP.
    assert enable["enableDnsOverQuic"] == "true"
    assert enable["dnsOverQuicPort"] == 8853
    assert enable["enableDnsOverHttps"] == "false"


def test_transport_settings_abort_when_cert_path_rejected(tmp_path: Path) -> None:
    cert_pem, key_pem = _self_signed_pem()
    d = TechnitiumDriver(state_dir=tmp_path)

    def responder(path, params, n):
        if "dnsTlsCertificatePath" in params:
            return {"status": "error", "errorMessage": "file does not exists"}
        return {"status": "ok"}

    calls = _install_fake_request(d, responder)
    d._apply_transport_settings(
        "t", {"dot_enabled": True}, {"cert_pem": cert_pem, "key_pem": key_pem}
    )
    # Cert attempt, then an explicit disable — not a bail-out that would
    # strand an already-running listener on a stale cert.
    assert [c[2] for c in calls] == ["settings/set", "settings/set"]
    assert calls[1][3]["enableDnsOverTls"] == "false"


def test_forwarders_and_protocol_are_sent_together(tmp_path: Path) -> None:
    """forwarderProtocol is silently ignored unless forwarders is set in
    the SAME call — verified live: setting it alone returns ok and leaves
    the protocol at Udp."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_forwarders(
        "t", {"forwarders": ["8.8.8.8", "8.8.4.4"], "forward_transport": "do53"}
    )
    params = calls[0][3]
    assert params["forwarders"] == "8.8.8.8,8.8.4.4"
    assert params["forwarderProtocol"] == "Udp"


def test_forwarders_pair_the_hostname_with_every_ip_for_encrypted_transports(
    tmp_path: Path,
) -> None:
    """The cert name goes beside each IP, ``"name (ip)"``, so Technitium dials
    the IP instead of bootstrapping the name by plaintext recursion (#1764)."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_forwarders(
        "t",
        {
            "forwarders": ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111"],
            "forward_transport": "tls",
            "forward_tls_hostname": "cloudflare-dns.com",
        },
    )
    assert calls[0][3]["forwarders"] == (
        "cloudflare-dns.com (1.1.1.1),cloudflare-dns.com (1.0.0.1),"
        "cloudflare-dns.com ([2606:4700:4700::1111])"
    )
    assert calls[0][3]["forwarderProtocol"] == "Tls"


def test_forwarders_https_pairs_the_url_with_each_ip(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_forwarders(
        "t",
        {
            "forwarders": ["1.1.1.1"],
            "forward_transport": "https",
            "forward_tls_hostname": "cloudflare-dns.com",
        },
    )
    assert calls[0][3]["forwarders"] == "https://cloudflare-dns.com/dns-query (1.1.1.1)"
    assert calls[0][3]["forwarderProtocol"] == "Https"


def test_forwarders_tls_without_hostname_is_refused_not_sent_as_bare_ips(
    tmp_path: Path,
) -> None:
    """A stored opportunistic-DoT row (verify off, no name). Technitium
    validates the certificate against the address it is given, so bare IPs
    over Tls would fail every forwarded query wherever the certificate has no
    IP SAN. The previous forwarders stay and the refusal is reported (#1764)."""
    d = TechnitiumDriver(state_dir=tmp_path)
    d._apply_failures = []
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_forwarders(
        "t",
        {"forwarders": ["1.1.1.1", "9.9.9.9"], "forward_transport": "tls",
         "forward_tls_verify": False},
    )
    assert calls == []
    assert any("forward_tls_hostname" in f for f in d._apply_failures)


def test_forwarders_neutral_ip_at_port_becomes_technitium_ip_colon_port(
    tmp_path: Path,
) -> None:
    """The group validator stores ``ip@port``; Technitium reads ``@`` as part
    of a domain name, so it is translated (``[v6]:port`` for IPv6)."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_forwarders(
        "t", {"forwarders": ["10.0.0.1@5353", "10.0.0.2", "2001:db8::1@5353"]}
    )
    assert calls[0][3]["forwarders"] == "10.0.0.1:5353,10.0.0.2,[2001:db8::1]:5353"


def test_encrypted_forwarders_put_the_port_on_the_name(tmp_path: Path) -> None:
    """Technitium refuses a name and an IP whose ports disagree, and a DoH
    URL's port must be the URL's: the port rides the name part."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_forwarders(
        "t",
        {"forwarders": ["9.9.9.9@8853", "149.112.112.112"], "forward_transport": "tls",
         "forward_tls_hostname": "dns.quad9.net"},
    )
    assert calls[0][3]["forwarders"] == (
        "dns.quad9.net:8853 (9.9.9.9),dns.quad9.net (149.112.112.112)"
    )
    calls.clear()
    d._apply_forwarders(
        "t",
        {"forwarders": ["9.9.9.9@8443"], "forward_transport": "https",
         "forward_tls_hostname": "dns.quad9.net"},
    )
    assert calls[0][3]["forwarders"] == "https://dns.quad9.net:8443/dns-query (9.9.9.9)"


def test_forwarders_refuse_https_without_hostname(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_forwarders("t", {"forwarders": ["1.1.1.1"], "forward_transport": "https"})
    assert calls == []


def test_forwarders_map_every_transport(tmp_path: Path) -> None:
    for transport, expected in [
        ("do53", "Udp"), ("tls", "Tls"), ("https", "Https"), ("quic", "Quic")
    ]:
        d = TechnitiumDriver(state_dir=tmp_path)
        calls = _install_fake_request(d, lambda *_: {"status": "ok"})
        d._apply_forwarders(
            "t",
            {"forwarders": ["1.1.1.1"], "forward_transport": transport,
             "forward_tls_hostname": "dns.example"},
        )
        assert calls[0][3]["forwarderProtocol"] == expected


# ── Code-review fixes ───────────────────────────────────────────────────


def test_reconcile_counts_only_real_deletes(tmp_path: Path) -> None:
    """"no such record" means it was already gone — a no-op, not a delete.
    Counting it reports churn that never happened, which is the same
    phantom the apex-NS filter exists to prevent."""
    d = TechnitiumDriver(state_dir=tmp_path)

    def responder(path, params, n):
        if path == "zones/records/get":
            return {"status": "ok", "response": {"records": [
                {"name": "gone.z.test", "type": "A", "ttl": 300,
                 "rData": {"ipAddress": "10.0.0.9"}}]}}
        if path == "zones/records/delete":
            return {"status": "error", "errorMessage": "Cannot delete record: no such record exists."}
        return {"status": "ok"}

    _install_fake_request(d, responder)
    import structlog

    cap = structlog.testing.LogCapture()
    structlog.configure(processors=[cap])
    try:
        d._reconcile_zones("t", [{"zone": "z.test", "type": "Primary", "records": []}])
    finally:
        structlog.reset_defaults()
    reconciled = [e for e in cap.entries if e["event"] == "technitium_zone_reconciled"]
    # The delete was a no-op, so there is nothing to report at all.
    assert reconciled == []


def test_reconcile_counts_only_real_adds(tmp_path: Path) -> None:
    """Same reasoning for "already exists" on the add side."""
    d = TechnitiumDriver(state_dir=tmp_path)

    def responder(path, params, n):
        if path == "zones/records/get":
            return {"status": "ok", "response": {"records": []}}
        if path == "zones/records/add":
            return {"status": "error", "errorMessage": "Cannot add record: record already exists."}
        return {"status": "ok"}

    _install_fake_request(d, responder)
    import structlog

    cap = structlog.testing.LogCapture()
    structlog.configure(processors=[cap])
    try:
        d._reconcile_zones(
            "t",
            [{"zone": "z.test", "type": "Primary", "records": [
                {"domain": "www.z.test", "type": "A", "ttl": 300,
                 "ipAddress": "10.0.0.1"}]}],
        )
    finally:
        structlog.reset_defaults()
    assert [e for e in cap.entries if e["event"] == "technitium_zone_reconciled"] == []


def test_forwarders_cleared_when_bundle_has_none(tmp_path: Path) -> None:
    """Removing every forwarder must actually clear them. An early return
    would leave the daemon resolving through the old upstreams forever,
    because nothing else touches the setting."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_forwarders("t", {"forwarders": [], "forward_transport": "do53"})
    assert calls[0][3]["forwarders"] == ""
    assert calls[0][3]["forwarderProtocol"] == "Udp"


def test_catalog_consumer_block_is_ignored(tmp_path: Path) -> None:
    """#3764 — a group member gets every zone in its bundle, so an old
    control plane's consumer block creates no SecondaryCatalog: it is
    treated as catalog off."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_catalog(
        "t",
        {"mode": "consumer", "zone_name": "cat.test.", "producer_addr": "192.0.2.9"},
        [{"zone": "p.test", "type": "Primary"}],
    )
    assert not [c for c in calls if c[2] == "zones/create"]
    opt = [c for c in calls if c[2] == "zones/options/set"]
    assert opt and opt[0][3]["catalog"] == ""


def test_catalog_membership_cleared_when_disabled(tmp_path: Path) -> None:
    """Turning catalog zones off has to un-enrol the members; nothing else
    ever touches the option."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_catalog("t", None, [{"zone": "p.test", "type": "Primary"}])
    opt = [c for c in calls if c[2] == "zones/options/set"]
    assert opt and opt[0][3]["catalog"] == ""


# ── Catalog zone retirement (issue #1519) ─────────────────────────────


def _deletes(calls) -> list[dict[str, Any]]:
    return [c[3] for c in calls if c[2] == "zones/delete"]


def test_catalog_zone_deleted_when_turned_off(tmp_path: Path) -> None:
    """Disabling catalog must delete the producer zone, not just clear
    membership — and the name has to come from agent state, because a
    disabled catalog block carries no zone name."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    payload = [{"zone": "p.test", "type": "Primary"}]
    d._apply_catalog("t", {"mode": "producer", "zone_name": "cat.test"}, payload)
    calls.clear()
    d._apply_catalog("t", None, payload)
    assert _deletes(calls) == [{"zone": "cat.test"}]
    # State is cleared, so a later pass does not re-delete.
    calls.clear()
    d._apply_catalog("t", None, payload)
    assert _deletes(calls) == []


def test_secondary_catalog_zone_deleted_when_turned_off(tmp_path: Path) -> None:
    """A consumer that is turned off keeps transferring from the old
    producer until its SecondaryCatalog zone is deleted."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    # State an agent from before #3764 left behind as a consumer.
    d._save_catalog_state({"zone_name": "cat.test", "mode": "consumer"})
    d._apply_catalog("t", None, [])
    assert _deletes(calls) == [{"zone": "cat.test"}]


def test_secondary_catalog_zone_deleted_when_consumer_block_arrives(
    tmp_path: Path,
) -> None:
    """#3764 — an old control plane still sending the consumer block must
    not keep the SecondaryCatalog an earlier agent created."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._save_catalog_state({"zone_name": "cat.test", "mode": "consumer"})
    d._apply_catalog(
        "t",
        {"mode": "consumer", "zone_name": "cat.test", "producer_addr": "192.0.2.9"},
        [],
    )
    assert _deletes(calls) == [{"zone": "cat.test"}]
    assert not [c for c in calls if c[2] == "zones/create"]


def test_catalog_same_role_reapply_deletes_nothing(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    block = {"mode": "producer", "zone_name": "cat.test"}
    d._apply_catalog("t", block, [])
    calls.clear()
    d._apply_catalog("t", block, [])
    assert _deletes(calls) == []


def test_catalog_rename_deletes_old_zone(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_catalog("t", {"mode": "producer", "zone_name": "old.test"}, [])
    calls.clear()
    d._apply_catalog("t", {"mode": "producer", "zone_name": "new.test"}, [])
    assert _deletes(calls) == [{"zone": "old.test"}]
    assert next(c for c in calls if c[2] == "zones/create")[3]["zone"] == "new.test"


# ── Catalog producer keeps transfer / notify (issue #1766) ─────────────


def test_catalog_members_override_the_catalog_zones_transfer_and_notify(
    tmp_path: Path,
) -> None:
    """A catalog member otherwise takes transfer / notify / query access from
    the catalog zone (Deny / None), undoing the #734 grant on every zone."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_catalog(
        "t",
        {"mode": "producer", "zone_name": "cat.test"},
        [{"zone": "p.test", "type": "Primary"}, {"zone": "s.test", "type": "Secondary"}],
    )
    member = [c[3] for c in calls if c[2] == "zones/options/set" and c[3]["zone"] == "p.test"]
    assert member == [
        {
            "zone": "p.test",
            "catalog": "cat.test",
            "overrideCatalogZoneTransfer": "true",
            "overrideCatalogNotify": "true",
            "overrideCatalogQueryAccess": "true",
        }
    ]
    # Un-enrolling sends no override flags.
    calls.clear()
    d._apply_catalog("t", None, [{"zone": "p.test", "type": "Primary"}])
    assert [c[3] for c in calls if c[2] == "zones/options/set"] == [
        {"zone": "p.test", "catalog": ""}
    ]


def test_catalog_zone_gets_its_own_transfer_and_notify_options(tmp_path: Path) -> None:
    """The Catalog zone is created Deny / None; a consumer cannot read it
    unless the producer configures it."""
    import json as _json

    d = TechnitiumDriver(state_dir=tmp_path)
    bundle = _zone_bundle(
        zones=[{"name": "p.test.", "type": "primary", "records": []}],
        options={"also_notify": ["192.0.2.50"], "allow_transfer": ["key ddns-key"]},
        tsig_keys=[{"name": "ddns-key", "secret": "c2VjcmV0", "algorithm": "hmac-sha256"}],
        catalog={"mode": "producer", "zone_name": "cat.test."},
    )
    d.render(bundle)
    server = _json.loads((tmp_path / "rendered.new" / "server.json").read_text())
    opts = server["catalog"]["options"]
    assert opts["zoneTransfer"] == "Allow"
    assert opts["zoneTransferTsigKeyNames"] == ["ddns-key"]
    assert opts["notify"] == "SpecifiedNameServers"
    assert opts["notifyNameServers"] == ["192.0.2.50"]

    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_catalog("t", server["catalog"], [])
    sent = [c[3] for c in calls if c[2] == "zones/options/set" and c[3]["zone"] == "cat.test"]
    assert len(sent) == 1
    assert sent[0]["zoneTransfer"] == "Allow"
    assert sent[0]["zoneTransferTsigKeyNames"] == "ddns-key"
    assert sent[0]["notify"] == "SpecifiedNameServers"
    assert sent[0]["notifyNameServers"] == "192.0.2.50"


def test_catalog_zone_notifies_nobody_without_also_notify_targets(tmp_path: Path) -> None:
    import json as _json

    d = TechnitiumDriver(state_dir=tmp_path)
    d.render(
        _zone_bundle(
            zones=[{"name": "p.test.", "type": "primary", "records": []}],
            catalog={"mode": "producer", "zone_name": "cat.test."},
        )
    )
    server = _json.loads((tmp_path / "rendered.new" / "server.json").read_text())
    assert server["catalog"]["options"]["notify"] == "None"


# ── Blocklists (issue #744) ─────────────────────────────────────────────


def _bl(entries, exceptions=()):
    return {"blocklists": [{"exceptions": list(exceptions), "entries": entries}]}


def test_blocking_payload_splits_block_from_allow() -> None:
    """Technitium's allowed set is exactly an RPZ passthru, so passthru
    entries and each list's exceptions both land there."""
    out = _blocking_payload(
        _bl(
            [
                {"domain": "ads.example.test", "action": "block", "block_mode": "nxdomain"},
                {"domain": "pass.example.test", "action": "block", "block_mode": "passthru"},
                {"domain": "allow.example.test", "action": "allow", "block_mode": "nxdomain"},
            ],
            ["exc.example.test"],
        )
    )
    assert out["blocked"] == ["ads.example.test"]
    assert out["allowed"] == [
        "allow.example.test",
        "exc.example.test",
        "pass.example.test",
    ]
    assert out["enabled"] is True


def test_blocking_payload_disabled_when_nothing_blocked() -> None:
    assert _blocking_payload({"blocklists": []})["enabled"] is False
    passthru_only = _blocking_payload(
        _bl([{"domain": "a.test", "action": "block", "block_mode": "passthru"}])
    )
    assert passthru_only["enabled"] is False


def test_blocking_payload_prefers_custom_address_when_modes_disagree() -> None:
    """One server-wide blocking type has to cover every entry. NxDomain
    would silently drop an operator's sinkhole, so the address-answering
    mode wins."""
    out = _blocking_payload(
        _bl(
            [
                {"domain": "a.test", "action": "block", "block_mode": "nxdomain"},
                {"domain": "b.test", "action": "block", "block_mode": "sinkhole",
                 "target": "10.0.0.1"},
            ]
        )
    )
    assert out["blocking_type"] == "CustomAddress"
    # The v4 address, plus the v6 unspecified address so AAAA answers too
    # (#2124 — the same answer the BIND9 renderer gives).
    assert out["custom_addresses"] == ["10.0.0.1", "::"]


def test_blocking_payload_sinkhole_without_an_address_is_any_address() -> None:
    """#2124 — a sinkhole list with no per-entry target was CustomAddress
    with nothing in it, which the apply step turns into NxDomain: the
    sinkhole silently became a different mode. AnyAddress is Technitium's
    name for 0.0.0.0 / ::, the BIND9 renderer's default."""
    out = _blocking_payload(
        _bl([{"domain": "b.test", "action": "block", "block_mode": "sinkhole"}])
    )
    assert out["blocking_type"] == "AnyAddress"
    assert out["custom_addresses"] == []


def test_blocking_payload_sinkhole_reads_the_lists_address() -> None:
    """The list's ``sinkhole_ip`` (shipped since #2124) is the answer."""
    v4 = _blocking_payload(
        _bl(
            [
                {
                    "domain": "b.test",
                    "action": "block",
                    "block_mode": "sinkhole",
                    "sinkhole_ip": "192.0.2.53",
                }
            ]
        )
    )
    assert v4["blocking_type"] == "CustomAddress"
    assert v4["custom_addresses"] == ["192.0.2.53", "::"]
    v6 = _blocking_payload(
        _bl(
            [
                {
                    "domain": "b.test",
                    "action": "block",
                    "block_mode": "sinkhole",
                    "sinkhole_ip": "2001:db8::53",
                }
            ]
        )
    )
    assert v6["custom_addresses"] == ["0.0.0.0", "2001:db8::53"]


def test_blocking_payload_drops_an_unusable_sinkhole_address() -> None:
    """Technitium would refuse the whole settings call over a bad address."""
    out = _blocking_payload(
        _bl(
            [
                {
                    "domain": "b.test",
                    "action": "block",
                    "block_mode": "sinkhole",
                    "sinkhole_ip": "not-an-ip",
                }
            ]
        )
    )
    assert out["blocking_type"] == "AnyAddress"
    assert out["custom_addresses"] == []


def test_blocking_payload_collapses_per_view_lists() -> None:
    """Technitium's native blocking is server-wide with no view concept,
    and the driver declines views outright — so collapsing is the honest
    reading rather than applying one view's list to every client."""
    out = _blocking_payload(
        {
            "blocklists": [
                {"view_name": "internal", "exceptions": [],
                 "entries": [{"domain": "a.test", "action": "block",
                              "block_mode": "nxdomain"}]},
                {"view_name": None, "exceptions": [],
                 "entries": [{"domain": "b.test", "action": "block",
                              "block_mode": "nxdomain"}]},
            ]
        }
    )
    assert out["blocked"] == ["a.test", "b.test"]


def _blocking_responder(live: dict[str, str] | None = None):
    """``{kind}/export`` answers the plain-text ``live`` set (empty by
    default); everything else answers ok."""
    live = live or {}

    def responder(path, params, n):
        kind, _, op = path.partition("/")
        if op == "export":
            return live.get(kind, "")
        return {"status": "ok"}

    return responder


def test_apply_blocking_never_flushes_a_changed_set(tmp_path: Path) -> None:
    """A changed set is never emptied (#5597): no flush at all, and the
    final live set equals the desired one."""
    d = TechnitiumDriver(state_dir=tmp_path)
    live = {"blocked": {"old.test", "keep.test"}, "allowed": set()}

    def responder(path, params, n):
        kind, _, op = path.partition("/")
        if op == "export":
            return "".join(f"{x}\n" for x in sorted(live[kind]))
        if op == "import":
            live[kind] |= set(params[f"{kind}Zones"].split(","))
        if op == "delete":
            live[kind].discard(params["domain"])
        if op == "flush":
            live[kind].clear()
        return {"status": "ok"}

    calls = _install_fake_request(d, responder)
    d._apply_blocking(
        "t",
        {"enabled": True, "blocked": ["keep.test", "new.test"], "allowed": ["b.test"],
         "blocking_type": "NxDomain", "custom_addresses": []},
    )
    paths = [c[2] for c in calls]
    assert not any(p.endswith("/flush") for p in paths)
    assert live == {"blocked": {"keep.test", "new.test"}, "allowed": {"b.test"}}


def test_apply_blocking_imports_additions_then_deletes_removals(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(
        d, _blocking_responder({"blocked": "keep.test\ngone.test\n"})
    )
    d._apply_blocking(
        "t",
        {"enabled": True, "blocked": ["keep.test", "new.test"],
         "blocking_type": "NxDomain"},
    )
    imports = [c for c in calls if c[2] == "blocked/import"]
    deletes = [c for c in calls if c[2] == "blocked/delete"]
    assert [c[3]["blockedZones"] for c in imports] == ["new.test"]
    assert [c[3]["domain"] for c in deletes] == ["gone.test"]
    paths = [c[2] for c in calls]
    assert paths.index("blocked/import") < paths.index("blocked/delete")


def test_apply_blocking_imports_in_chunks_not_one_call_per_domain(tmp_path: Path) -> None:
    """``blocked/add`` rewrote Technitium's zone file on every call, so a 16k
    list took ~30 minutes (#1425). ``blocked/import`` takes a comma-separated
    list and saves once per call."""
    from spatium_dns_agent.drivers.technitium import _BLOCKING_IMPORT_CHUNK

    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, _blocking_responder())
    domains = [f"d{i:05d}.test" for i in range(12001)]
    d._apply_blocking(
        "t", {"enabled": True, "blocked": domains, "blocking_type": "NxDomain"}
    )
    imports = [c for c in calls if c[2] == "blocked/import"]
    assert len(imports) == -(-len(domains) // _BLOCKING_IMPORT_CHUNK)
    sent = [x for c in imports for x in c[3]["blockedZones"].split(",")]
    assert sorted(sent) == sorted(domains)
    assert all(c[1] == "POST" for c in imports)  # form body, not a URL


def test_apply_blocking_leaves_an_unchanged_set_alone(tmp_path: Path) -> None:
    """A structural apply that did not touch a blocklist rewrites nothing:
    no flush, so no window without blocking (#1425)."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(
        d, _blocking_responder({"blocked": "b.test\na.test\n", "allowed": "c.test\n"})
    )
    d._apply_blocking(
        "t",
        {"enabled": True, "blocked": ["a.test", "B.test."], "allowed": ["c.test"],
         "blocking_type": "NxDomain"},
    )
    paths = [c[2] for c in calls]
    assert not any(p.endswith(("/flush", "/import")) for p in paths)


def test_apply_blocking_rewrites_only_the_set_that_changed(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(
        d, _blocking_responder({"blocked": "a.test\n", "allowed": "old.test\n"})
    )
    d._apply_blocking(
        "t",
        {"enabled": True, "blocked": ["a.test"], "allowed": ["new.test"],
         "blocking_type": "NxDomain"},
    )
    paths = [c[2] for c in calls]
    assert "blocked/import" not in paths and "blocked/delete" not in paths
    assert paths.index("allowed/import") < paths.index("allowed/delete")


def test_apply_blocking_rewrites_when_the_live_set_is_unreadable(tmp_path: Path) -> None:
    """An error answer to export is not trusted as "already matches"."""
    d = TechnitiumDriver(state_dir=tmp_path)

    def responder(path, params, n):
        if path.endswith("/export"):
            return {"status": "error", "errorMessage": "Access was denied."}
        return {"status": "ok"}

    calls = _install_fake_request(d, responder)
    d._apply_blocking("t", {"enabled": True, "blocked": ["a.test"], "blocking_type": "NxDomain"})
    assert "blocked/import" in [c[2] for c in calls]


def test_a_refused_blocklist_import_is_recorded_not_a_name_error(tmp_path: Path) -> None:
    """A refused ``{kind}/import`` chunk is a refusal like any other. The
    #1516 note for it referenced names from the per-domain loop the chunked
    import (#1425) replaced, so it raised NameError and failed the apply."""
    d = TechnitiumDriver(state_dir=tmp_path)

    def responder(path, params, n):
        if path == "blocked/import":
            return {"status": "error", "errorMessage": "Access was denied."}
        if path.endswith("/export"):
            return "stale.test\n"
        return {"status": "ok"}

    calls = _install_fake_request(d, responder)
    d._apply_failures = []
    d._apply_blocking("t", {"enabled": True, "blocked": ["a.test"], "blocking_type": "NxDomain"})
    assert d._apply_failures == ["blocking blocked import (1 from a.test): Access was denied."]
    # The previous names are still there: nothing flushed or deleted.
    assert not any(c[2] in ("blocked/flush", "blocked/delete") for c in calls)


def test_refused_deletes_are_one_failure_note_not_one_per_name(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    stale = [f"s{i}.test" for i in range(50)]

    def responder(path, params, n):
        if path.endswith("/export"):
            return "".join(f"{x}\n" for x in stale) if path.startswith("blocked") else ""
        if path == "blocked/delete":
            return {"status": "error", "errorMessage": "Access was denied."}
        return {"status": "ok"}

    calls = _install_fake_request(d, responder)
    d._apply_failures = []
    d._apply_blocking("t", {"enabled": True, "blocked": [], "blocking_type": "NxDomain"})
    assert sum(1 for c in calls if c[2] == "blocked/delete") == 50
    assert d._apply_failures == [
        "blocking blocked delete (50 of 50, first s0.test): Access was denied."
    ]


def test_removals_are_deleted_concurrently_but_bounded(tmp_path: Path) -> None:
    """Technitium has no bulk delete, and serial deletes of a 230k feed took
    hours (#5602): removals overlap, at most ``_BLOCKING_DELETE_WORKERS`` in
    flight, after the additions, and every stale name is still deleted."""
    import threading
    import time

    from spatium_dns_agent.drivers.technitium import _BLOCKING_DELETE_WORKERS

    d = TechnitiumDriver(state_dir=tmp_path)
    stale = [f"s{i:03d}.test" for i in range(100)]
    lock = threading.Lock()
    state = {"now": 0, "max": 0}
    seen: list[str] = []
    order: list[str] = []

    def _fake(token, method, path, params):
        if path.endswith("/export"):
            body = "".join(f"{x}\n" for x in stale) if path.startswith("blocked") else ""
            return _FakeResponse(body)
        order.append(path)
        if path == "blocked/delete":
            with lock:
                state["now"] += 1
                state["max"] = max(state["max"], state["now"])
            time.sleep(0.01)
            with lock:
                state["now"] -= 1
                seen.append(params["domain"])
        return _FakeResponse({"status": "ok"})

    d._request = _fake  # type: ignore[method-assign]
    d._apply_blocking(
        "t", {"enabled": True, "blocked": ["new.test"], "blocking_type": "NxDomain"}
    )
    assert sorted(seen) == stale
    assert 1 < state["max"] <= _BLOCKING_DELETE_WORKERS
    assert order.index("blocked/import") < order.index("blocked/delete")
    assert d._shared_client is None


def test_removals_share_one_http_client(tmp_path: Path, monkeypatch) -> None:
    """The deletes go over one ``httpx.Client`` (one connection pool), not a
    new client per name (#5602)."""
    import httpx

    from spatium_dns_agent.drivers import technitium as mod

    d = TechnitiumDriver(state_dir=tmp_path)
    made: list[int] = []
    deleted: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        deleted.append(request.content.decode())
        return httpx.Response(200, json={"status": "ok"})

    real = httpx.Client

    def factory(*a, **kw):
        made.append(1)
        return real(*a, transport=httpx.MockTransport(handler), **kw)

    monkeypatch.setattr(mod.httpx, "Client", factory)
    out = d._delete_domains("t", "blocked", [f"s{i}.test" for i in range(30)])
    assert len(made) == 1
    assert len(deleted) == 30 and all(o[1]["status"] == "ok" for o in out)


def test_concurrent_refused_deletes_name_the_first_in_order(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    stale = [f"s{i:02d}.test" for i in range(40)]

    def responder(path, params, n):
        if path.endswith("/export"):
            return "".join(f"{x}\n" for x in stale) if path.startswith("blocked") else ""
        if path == "blocked/delete":
            return {"status": "error", "errorMessage": "Access was denied."}
        return {"status": "ok"}

    _install_fake_request(d, responder)
    d._apply_failures = []
    d._apply_blocking("t", {"enabled": True, "blocked": [], "blocking_type": "NxDomain"})
    assert d._apply_failures == [
        "blocking blocked delete (40 of 40, first s00.test): Access was denied."
    ]


def test_concurrent_invalid_token_mints_one_replacement(tmp_path: Path) -> None:
    """Every delete worker holds the same stale token; when the daemon
    rejects it they all hit re-provisioning at once, and only one may mint
    (``createToken`` is not idempotent, #5602)."""
    import threading
    import time

    d = TechnitiumDriver(state_dir=tmp_path)
    d._api_token_path().write_text("stale\n")
    minted: list[str] = []

    def _create() -> str:
        time.sleep(0.05)  # widen the window so an unlocked mint overlaps
        tok = f"fresh{len(minted)}"
        minted.append(tok)
        d._api_token_path().write_text(tok + "\n")
        return tok

    d._create_api_token = _create  # type: ignore[method-assign]

    def _fake(token, method, path, params):
        if token == "stale":
            return _FakeResponse({"status": "invalid-token"})
        return _FakeResponse({"status": "ok"})

    d._request = _fake  # type: ignore[method-assign]
    results: list[object] = []
    threads = [
        threading.Thread(
            target=lambda: results.append(
                d._call("stale", "POST", "blocked/delete", {"domain": "x.test"}).json()
            )
        )
        for _ in range(8)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(minted) == 1
    assert results == [{"status": "ok"}] * 8


def test_delete_error_closes_the_shared_client(tmp_path: Path, monkeypatch) -> None:
    """A transport error mid-run raises and still closes the client."""
    import httpx

    from spatium_dns_agent.drivers import technitium as mod

    d = TechnitiumDriver(state_dir=tmp_path)
    clients: list[httpx.Client] = []

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom")

    real = httpx.Client

    def factory(*a, **kw):
        c = real(*a, transport=httpx.MockTransport(handler), **kw)
        clients.append(c)
        return c

    monkeypatch.setattr(mod.httpx, "Client", factory)
    try:
        d._delete_domains("t", "blocked", [f"s{i}.test" for i in range(20)])
    except httpx.ConnectError:
        pass
    else:
        raise AssertionError("expected ConnectError")
    assert len(clients) == 1 and clients[0].is_closed
    assert d._shared_client is None


def test_apply_blocking_empty_list_still_clears_the_daemon(tmp_path: Path) -> None:
    """An emptied list has to actually clear on the daemon, name by name."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, _blocking_responder({"blocked": "stale.test\n"}))
    d._apply_blocking("t", {"enabled": True, "blocked": [], "blocking_type": "NxDomain"})
    paths = [c[2] for c in calls]
    assert "blocked/flush" not in paths
    assert [c[3]["domain"] for c in calls if c[2] == "blocked/delete"] == ["stale.test"]
    assert "blocked/import" not in paths


def test_idn_entries_compare_in_their_ascii_form() -> None:
    """Technitium stores and exports the IDNA form, so comparing the Unicode
    spelling would read an IDN entry as changed on every apply."""
    from spatium_dns_agent.drivers.technitium import _ascii_domain

    assert _ascii_domain("Bücher.Test.") == "xn--bcher-kva.test"
    assert _ascii_domain("plain.test") == "plain.test"


def test_apply_blocking_rejects_unknown_blocking_type(tmp_path: Path) -> None:
    """blockingType silently ignores values it doesn't recognise — same
    trap as zoneTransfer — so it is validated before sending."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_blocking("t", {"enabled": True, "blocked": [], "blocking_type": "Bogus"})
    assert calls == []


def test_apply_blocking_falls_back_when_custom_address_missing(tmp_path: Path) -> None:
    """CustomAddress with nothing to answer would blackhole the name in a
    way the operator never asked for."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_blocking(
        "t",
        {"enabled": True, "blocked": ["a.test"], "blocking_type": "CustomAddress",
         "custom_addresses": []},
    )
    assert calls[0][3]["blockingType"] == "NxDomain"


# ── Second code-review pass ─────────────────────────────────────────────


def test_master_port_translated_to_technitium_form() -> None:
    """SpatiumDDI validates masters as BIND's ``ip@port``; Technitium
    rejects the ``@`` outright ("invalid character [64]") and wants
    ``ip:port``. Untranslated, the zone create fails every pass."""
    from spatium_dns_agent.drivers.technitium import _technitium_master

    assert _technitium_master("192.0.2.1") == "192.0.2.1"
    assert _technitium_master("192.0.2.1@5353") == "192.0.2.1:5353"
    assert _technitium_master(" 192.0.2.1 ") == "192.0.2.1"


def test_existing_zone_upstream_is_reapplied(tmp_path: Path) -> None:
    """zones/create is a no-op once the zone exists, and it is what
    carries the upstream — so retargeting a secondary would otherwise be
    a permanent silent no-op."""
    d = TechnitiumDriver(state_dir=tmp_path)

    def responder(path, params, n):
        if path == "zones/create":
            return {"status": "error", "errorMessage": "Zone already exists: s.test"}
        return {"status": "ok"}

    calls = _install_fake_request(d, responder)
    d._ensure_zone_exists(
        "t", {"zone": "s.test", "type": "Secondary", "masters": ["192.0.2.9@5353"]}
    )
    opts = [c for c in calls if c[2] == "zones/options/set"]
    assert opts and opts[0][3]["primaryNameServerAddresses"] == "192.0.2.9:5353"


# ── Zone type change on an existing zone (#1457) ────────────────────────


def _soa(zone: str, rp: str = "invalid", ttl: int = 0, serial: int = 7) -> dict[str, Any]:
    return {
        "name": zone,
        "type": "SOA",
        "ttl": ttl,
        "rData": {
            "primaryNameServer": "dns-1",
            "responsiblePerson": rp,
            "serial": serial,
            "refresh": 900,
            "retry": 300,
            "expire": 604800,
            "minimum": 900,
        },
    }


def _fwd(zone: str, forwarder: str, protocol: str = "Udp") -> dict[str, Any]:
    return {
        "name": zone,
        "type": "FWD",
        "ttl": 0,
        "rData": {"protocol": protocol, "forwarder": forwarder, "priority": 0},
    }


def _existing_zone_responder(
    live_type: str | None,
    convert: dict[str, Any] | None = None,
    apex: list[dict[str, Any]] | None = None,
):
    """zones/create says "already exists"; options/get reports ``live_type``;
    records/get returns ``apex``."""

    def responder(path, params, n):
        if path == "zones/create":
            return {"status": "error", "errorMessage": f"Zone already exists: {params['zone']}"}
        if path == "zones/options/get":
            if live_type is None:
                return {"status": "error", "errorMessage": "No such zone was found"}
            return {"status": "ok", "response": {"name": params["zone"], "type": live_type}}
        if path == "zones/convert":
            return convert or {"status": "ok", "response": {}}
        if path == "zones/records/get":
            return {"status": "ok", "response": {"records": apex or []}}
        return {"status": "ok"}

    return responder


def test_forwarder_zone_switched_to_primary_is_converted(tmp_path: Path) -> None:
    """The reported case: forward → primary in SpatiumDDI left a Forwarder on
    the daemon, so names without a local record went to the old upstream."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, _existing_zone_responder("Forwarder"))

    d._ensure_zone_exists("t", {"zone": "home.test", "type": "Primary"})

    converts = [c for c in calls if c[2] == "zones/convert"]
    assert len(converts) == 1
    assert converts[0][1] == "POST"
    assert converts[0][3] == {"zone": "home.test", "type": "Primary"}


def test_primary_zone_switched_to_forwarder_gets_its_fwd_record(tmp_path: Path) -> None:
    """QA walk on #1461: zones/convert Primary → Forwarder leaves the zone
    with no FWD record, and zones/options/set has no ``forwarder`` parameter
    (answers ok, stores nothing). The upstream has to be added as the
    zone's apex FWD record, after the convert."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(
        d, _existing_zone_responder("Primary", apex=[_soa("f.test")])
    )

    d._ensure_zone_exists(
        "t", {"zone": "f.test", "type": "Forwarder", "forwarders": ["192.0.2.53"]}
    )

    paths = [c[2] for c in calls]
    assert calls[paths.index("zones/convert")][3]["type"] == "Forwarder"
    add = paths.index("zones/records/add")
    assert paths.index("zones/convert") < add
    assert calls[add][3] == {
        "domain": "f.test",
        "zone": "f.test",
        "type": "FWD",
        "forwarder": "192.0.2.53",
        "protocol": "Udp",
        "forwarderPriority": "0",
    }
    assert not any(
        c[2] == "zones/options/set" and "forwarder" in c[3] for c in calls
    )


def test_changed_forwarder_replaces_the_fwd_record(tmp_path: Path) -> None:
    """#1647: retargeting an existing forward zone never reached the daemon.
    The new record goes in before the old one is removed."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(
        d,
        _existing_zone_responder(
            "Forwarder", apex=[_soa("f.test"), _fwd("f.test", "192.0.2.1")]
        ),
    )

    d._ensure_zone_exists(
        "t", {"zone": "f.test", "type": "Forwarder", "forwarders": ["192.0.2.2"]}
    )

    paths = [c[2] for c in calls]
    assert "zones/convert" not in paths
    add, delete = paths.index("zones/records/add"), paths.index("zones/records/delete")
    assert add < delete
    assert calls[add][3]["forwarder"] == "192.0.2.2"
    assert calls[delete][3] == {
        "domain": "f.test",
        "zone": "f.test",
        "type": "FWD",
        "forwarder": "192.0.2.1",
        "protocol": "Udp",
    }


def test_matching_fwd_record_is_left_alone(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(
        d,
        _existing_zone_responder(
            "Forwarder", apex=[_soa("f.test"), _fwd("f.test", "192.0.2.2")]
        ),
    )

    d._ensure_zone_exists(
        "t", {"zone": "f.test", "type": "Forwarder", "forwarders": ["192.0.2.2"]}
    )

    paths = [c[2] for c in calls]
    assert "zones/records/add" not in paths
    assert "zones/records/delete" not in paths


def test_forwarder_converted_to_primary_drops_the_placeholder_soa(tmp_path: Path) -> None:
    """QA walk on #1461 (C1): the converted zone kept the Forwarder's
    placeholder SOA (responsible person ``invalid``, TTL 0), so its
    negative answers were not cached."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(
        d, _existing_zone_responder("Forwarder", apex=[_soa("home.test", serial=4)])
    )

    d._ensure_zone_exists("t", {"zone": "home.test", "type": "Primary"})

    updates = [c[3] for c in calls if c[2] == "zones/records/update"]
    assert len(updates) == 1
    assert updates[0]["type"] == "SOA"
    assert updates[0]["responsiblePerson"] == "hostadmin@home.test"
    assert updates[0]["ttl"] == "900"
    assert updates[0]["serial"] == "4"
    assert updates[0]["primaryNameServer"] == "dns-1"


def test_converted_primary_with_a_real_soa_is_not_touched(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(
        d,
        _existing_zone_responder(
            "Forwarder", apex=[_soa("home.test", rp="hostmaster@home.test", ttl=300)]
        ),
    )

    d._ensure_zone_exists("t", {"zone": "home.test", "type": "Primary"})

    assert "zones/records/update" not in [c[2] for c in calls]


def test_zone_of_the_right_type_is_not_converted(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, _existing_zone_responder("Primary"))

    d._ensure_zone_exists("t", {"zone": "p.test", "type": "Primary"})

    assert "zones/convert" not in [c[2] for c in calls]


def test_unsupported_conversion_is_logged_and_nothing_is_deleted(tmp_path: Path) -> None:
    """Technitium refuses Primary/Forwarder → Secondary ("not supported").
    The agent must not fall back to deleting the zone on its own."""
    d = TechnitiumDriver(state_dir=tmp_path)
    refused = {
        "status": "error",
        "errorMessage": "Cannot convert the zone 's.test' from Primary to Secondary zone: "
        "not supported.",
    }
    calls = _install_fake_request(d, _existing_zone_responder("Primary", convert=refused))

    d._ensure_zone_exists(
        "t", {"zone": "s.test", "type": "Secondary", "masters": ["192.0.2.1"]}
    )

    paths = [c[2] for c in calls]
    assert "zones/convert" in paths
    assert not any(p.startswith("zones/delete") for p in paths)


def test_refused_conversion_is_noted_as_an_apply_failure(tmp_path: Path) -> None:
    """A refused convert leaves the zone serving the wrong type, so the
    apply must read as partial (#1516), not as applied."""
    d = TechnitiumDriver(state_dir=tmp_path)
    refused = {"status": "error", "errorMessage": "not supported."}
    _install_fake_request(d, _existing_zone_responder("Primary", convert=refused))
    d._apply_failures = []

    d._ensure_zone_exists("t", {"zone": "s.test", "type": "Secondary", "masters": ["192.0.2.1"]})

    assert d._apply_failures == ["s.test: zone type: not supported."]


@pytest.mark.parametrize("refused_path", ["zones/records/add", "zones/records/delete"])
def test_refused_fwd_record_change_is_noted_as_an_apply_failure(
    tmp_path: Path, refused_path: str
) -> None:
    """The forwarder used to go through ``zones/options/set``, whose refusal
    is noted; moving it to the FWD record must not drop that."""
    d = TechnitiumDriver(state_dir=tmp_path)
    inner = _existing_zone_responder(
        "Forwarder", apex=[_soa("f.test"), _fwd("f.test", "192.0.2.1")]
    )

    def responder(path, params, n):
        if path == refused_path:
            return {"status": "error", "errorMessage": "Access was denied."}
        return inner(path, params, n)

    _install_fake_request(d, responder)
    d._apply_failures = []

    d._ensure_zone_exists(
        "t", {"zone": "f.test", "type": "Forwarder", "forwarders": ["192.0.2.2"]}
    )

    if refused_path == "zones/records/add":
        assert d._apply_failures == ["f.test: zone upstream: 192.0.2.2: Access was denied."]
    else:
        assert d._apply_failures == ["f.test: zone upstream: 192.0.2.1: Access was denied."]


def test_refused_fwd_add_keeps_the_old_upstream(tmp_path: Path) -> None:
    """#1647's invariant survives the multi-record reconciler (#1764): if the
    new upstream is refused, the old one is not deleted, so the zone is never
    left with no upstream at all."""
    d = TechnitiumDriver(state_dir=tmp_path)
    inner = _existing_zone_responder(
        "Forwarder", apex=[_soa("f.test"), _fwd("f.test", "192.0.2.1")]
    )

    def responder(path, params, n):
        if path == "zones/records/add":
            return {"status": "error", "errorMessage": "Access was denied."}
        return inner(path, params, n)

    calls = _install_fake_request(d, responder)
    d._apply_failures = []

    d._ensure_zone_exists(
        "t", {"zone": "f.test", "type": "Forwarder", "forwarders": ["192.0.2.2"]}
    )

    assert "zones/records/delete" not in [c[2] for c in calls]


def test_unreadable_live_type_is_not_guessed(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, _existing_zone_responder(None))
    d._apply_failures = []

    d._ensure_zone_exists("t", {"zone": "x.test", "type": "Primary"})

    assert "zones/convert" not in [c[2] for c in calls]
    assert d._apply_failures == []


def test_empty_tsig_key_set_is_pushed(tmp_path: Path) -> None:
    """A revoked key that is never cleared stays installed and signed
    transfers keep working — same bug class as the forwarders path."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._sync_tsig_keys("t", [])
    assert calls and calls[-1][3]["tsigKeys"] == ""


def test_doh_path_override_warns_because_it_is_unsupported(tmp_path: Path) -> None:
    """Technitium serves DoH on a fixed path and exposes no setting for
    it, so an operator who changed doh_path would be handed a URL the
    daemon never answers on."""
    cert_pem, key_pem = _self_signed_pem()
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._apply_transport_settings(
        "t",
        {"doh_enabled": True, "doh_port": 8443, "doh_path": "/custom"},
        {"cert_pem": cert_pem, "key_pem": key_pem},
    )
    # The path is not sent — there is no parameter for it.
    assert not any("Path" in k and k != "dnsTlsCertificatePath"
                   for c in calls for k in c[3])


def test_blocking_payload_drops_redirects_instead_of_allowing_them() -> None:
    """Redirect entries used to fall through into the ALLOW set.

    ``action != "block"`` sent them to the allowed branch, so a
    SafeSearch rewrite for ``www.google.com`` became "never block
    www.google.com" — a silent inversion of the operator's intent.
    Technitium's native blocking has no per-domain rewrite (its custom
    address is server-wide), so the honest answer is to enforce nothing
    and say so. Issue #878.
    """
    out = _blocking_payload(
        _bl(
            [
                {"domain": "ads.example.test", "action": "block",
                 "block_mode": "nxdomain"},
                {"domain": "www.google.com", "action": "redirect",
                 "block_mode": "nxdomain",
                 "target": "forcesafesearch.google.com"},
            ]
        )
    )
    assert out["blocked"] == ["ads.example.test"]
    assert "www.google.com" not in out["allowed"]
    assert out["allowed"] == []
    # …and the rewrite target must not leak into the server-wide
    # custom-address setting, where it would apply to every blocked name.
    assert out["custom_addresses"] == []


# ── Zones the bundle dropped are retired, only if this agent made them ───


def _retire(
    tmp_path: Path,
    *,
    desired: list[str],
    ledger: list[str] | None = None,
    previous: list[str] | None = None,
    ledger_raw: str | None = None,
    errors: dict[str, str] | None = None,
    bundle_names: list[str] | None | bool = True,
) -> tuple[list[str], list[str]]:
    """Run ``_retire_dropped_zones``; return (zones deleted, ledger after).

    ``bundle_names`` is the zone list the bundle carried: ``True`` (the
    default) means the same names as ``desired``, ``None`` a bundle with no
    zone list."""
    import json as _json

    d = TechnitiumDriver(state_dir=tmp_path)
    if ledger is not None:
        d._managed_zones_path().write_text(_json.dumps(ledger))
    if ledger_raw is not None:
        d._managed_zones_path().write_text(ledger_raw)
    prev = tmp_path / "rendered.prev" / "zones.json"
    if previous is not None:
        prev.parent.mkdir(parents=True, exist_ok=True)
        prev.write_text(_json.dumps([{"zone": z} for z in previous]))

    def _responder(path: str, params: dict[str, Any], n: int) -> dict[str, Any]:
        msg = (errors or {}).get(params.get("zone", ""))
        return {"status": "error", "errorMessage": msg} if msg else {"status": "ok"}

    calls = _install_fake_request(d, _responder)
    names = list(desired) if bundle_names is True else bundle_names
    d._retire_dropped_zones(
        "tok-1",
        [{"zone": z} for z in desired],
        prev,
        bundle_zone_names=names,  # type: ignore[arg-type]
    )
    deleted = [c[3]["zone"] for c in calls if c[2] == "zones/delete"]
    return deleted, _json.loads(d._managed_zones_path().read_text())


def test_zone_dropped_from_the_bundle_is_deleted(tmp_path: Path) -> None:
    deleted, ledger = _retire(tmp_path, desired=["a.test"], ledger=["a.test", "gone.test"])
    assert deleted == ["gone.test"]
    assert ledger == ["a.test"]  # already owned, so it stays


def test_only_zones_in_the_ledger_are_candidates(tmp_path: Path) -> None:
    """A zone an operator made on the daemon is never in the ledger, and the
    retire pass does not even list the daemon's zones to find one."""
    deleted, ledger = _retire(tmp_path, desired=["a.test"], ledger=["a.test"])
    assert deleted == []
    assert ledger == ["a.test"]


def test_first_run_seeds_the_ledger_from_the_previous_render(tmp_path: Path) -> None:
    """An agent upgraded mid-change: the zone the new bundle dropped was in
    the previous render, so it is still retired."""
    deleted, ledger = _retire(tmp_path, desired=["a.test"], previous=["a.test", "gone.test"])
    assert deleted == ["gone.test"]
    # a.test was only in the previous render, never proven ours: the reconcile
    # claims it once it creates it or it passes the ownership check (#4431).
    assert ledger == []


def test_first_run_without_history_deletes_nothing(tmp_path: Path) -> None:
    deleted, ledger = _retire(tmp_path, desired=["a.test", "b.test"])
    assert deleted == []
    assert ledger == []  # claimed by the reconcile, not by retirement (#4431)


def test_failed_delete_is_retried_and_missing_zone_is_forgotten(tmp_path: Path) -> None:
    deleted, ledger = _retire(
        tmp_path,
        desired=["a.test"],
        ledger=["a.test", "busy.test", "manual.test"],
        errors={
            "busy.test": "Some transient failure",
            "manual.test": "No such zone was found: manual.test",
        },
    )
    assert sorted(deleted) == ["busy.test", "manual.test"]
    # The failure stays a candidate for the next pass; the already-gone one
    # does not.
    assert ledger == ["a.test", "busy.test"]


def test_unreadable_ledger_deletes_nothing_and_is_rebuilt(tmp_path: Path) -> None:
    deleted, ledger = _retire(tmp_path, desired=["a.test"], ledger_raw="{not json")
    assert deleted == []
    assert ledger == ["a.test"]


def test_zone_names_compare_case_insensitively(tmp_path: Path) -> None:
    deleted, _ = _retire(tmp_path, desired=["Example.TEST"], ledger=["example.test"])
    assert deleted == []


# ── An empty zone list vs. no zone list (review on #1497) ────────────────
#
# An explicit ``"zones": []`` is what the control plane sends for a group
# with no zones (``render_bundle_body`` selects ``DNSZone.group_id ==
# server.group_id`` and nothing else), so it retires everything, like BIND9
# emptying ``named.conf``. A bundle with no zone list, or a zone the bundle
# still names that this driver could not render, is not a deletion and
# retires nothing.


def test_explicit_empty_zone_list_retires_every_managed_zone(tmp_path: Path) -> None:
    """The last zone of a group is deleted: the guard must not block it."""
    deleted, ledger = _retire(tmp_path, desired=[], ledger=["a.test", "b.test"], bundle_names=[])
    assert deleted == ["a.test", "b.test"]
    assert ledger == []


def test_no_zone_list_retires_nothing_and_keeps_the_ledger(tmp_path: Path) -> None:
    from structlog.testing import capture_logs

    with capture_logs() as logs:
        deleted, ledger = _retire(
            tmp_path, desired=[], ledger=["a.test", "b.test"], bundle_names=None
        )
    assert deleted == []
    # Kept, so the next bundle that does carry a list still retires them.
    assert ledger == ["a.test", "b.test"]
    held = [e for e in logs if e["event"] == "technitium_zone_retire_held_back"]
    assert held and held[0]["reason"] == "bundle_has_no_zone_list"
    assert held[0]["zones"] == ["a.test", "b.test"]


def test_zone_still_in_the_bundle_is_not_retired_when_unrendered(tmp_path: Path) -> None:
    from structlog.testing import capture_logs

    with capture_logs() as logs:
        deleted, ledger = _retire(
            tmp_path,
            desired=["a.test"],
            ledger=["a.test", "sec.test", "gone.test"],
            bundle_names=["a.test", "Sec.Test"],
        )
    assert deleted == ["gone.test"]
    assert ledger == ["a.test", "sec.test"]
    held = [e for e in logs if e["event"] == "technitium_zone_retire_held_back"]
    assert held and held[0]["reason"] == "zone_still_in_bundle"
    assert held[0]["zones"] == ["sec.test"]


def _apply_bundle(
    tmp_path: Path, bundle: dict[str, Any], ledger: list[str]
) -> tuple[list[str], list[str]]:
    """render → validate → swap_and_reload against a fake API; return
    (zones deleted, ledger after)."""
    import json as _json

    d = TechnitiumDriver(state_dir=tmp_path)
    _seed_token(d)
    d._managed_zones_path().write_text(_json.dumps(ledger))
    d.daemon_running = lambda: True  # type: ignore[method-assign]
    d._wait_for_api_up = lambda **_: None  # type: ignore[method-assign]
    calls = _install_fake_request(d, lambda *_: {"status": "ok", "response": {"records": []}})
    d.render(bundle)
    d.validate()
    d.swap_and_reload()
    deleted = [c[3]["zone"] for c in calls if c[2] == "zones/delete"]
    return deleted, _json.loads(d._managed_zones_path().read_text())


def test_bundle_of_a_group_with_no_zones_retires_them_end_to_end(tmp_path: Path) -> None:
    deleted, ledger = _apply_bundle(tmp_path, {"zones": []}, ["a.test", "b.test"])
    assert deleted == ["a.test", "b.test"]
    assert ledger == []


def test_bundle_without_a_zone_list_retires_nothing_end_to_end(tmp_path: Path) -> None:
    for i, bundle in enumerate(({}, {"zones": None}, {"zones": {"a.test": {}}})):
        state = tmp_path / str(i)
        state.mkdir()
        deleted, ledger = _apply_bundle(state, bundle, ["a.test", "b.test"])
        assert deleted == [], bundle
        assert ledger == ["a.test", "b.test"], bundle


def test_zone_the_render_skipped_is_not_retired_end_to_end(tmp_path: Path) -> None:
    """A secondary that lost its primaries is skipped by the render, but
    SpatiumDDI still has it: it must not be deleted from the daemon."""
    bundle = {
        "zones": [
            {"name": "a.test.", "type": "primary"},
            {"name": "sec.test.", "type": "secondary", "masters": []},
        ]
    }
    deleted, ledger = _apply_bundle(tmp_path, bundle, ["a.test", "sec.test", "gone.test"])
    assert deleted == ["gone.test"]
    assert ledger == ["a.test", "sec.test"]


def test_record_of_the_parent_survives_retiring_the_child_zone(tmp_path: Path) -> None:
    """QA walk on #1497: Technitium files a record added to ``p1`` under the
    closest zone it hosts, here ``kid.p1``, and ``zones/delete`` of the child
    takes it along. The parent's reconcile has to run after the retire, or
    the name is NXDOMAIN until the next structural pass. (Since #1712 the
    record is not written into the child in the first place; it lands in the
    parent once the child is gone.)"""
    zones: dict[str, list[dict[str, Any]]] = {}

    def _daemon(path: str, params: dict[str, Any], _n: int) -> dict[str, Any]:
        zone = params.get("zone", "")
        if path == "zones/create":
            zones.setdefault(zone, [])
        elif path == "zones/delete":
            zones.pop(zone, None)
        elif path == "zones/records/add":
            domain = params["domain"]
            home = max((z for z in zones if domain == z or domain.endswith("." + z)), key=len)
            zones[home].append(params)
        elif path == "zones/records/get":
            records = [
                {
                    "name": r["domain"],
                    "type": r["type"],
                    "ttl": r.get("ttl"),
                    "rData": {"ipAddress": r.get("ipAddress")},
                }
                for r in zones.get(zone, [])
            ]
            return {"status": "ok", "response": {"records": records}}
        return {"status": "ok"}

    def _apply(bundle: dict[str, Any]) -> None:
        d = TechnitiumDriver(state_dir=tmp_path)
        _seed_token(d)
        d.daemon_running = lambda: True  # type: ignore[method-assign]
        d._wait_for_api_up = lambda **_: None  # type: ignore[method-assign]
        _install_fake_request(d, _daemon)
        d.render(bundle)
        d.validate()
        d.swap_and_reload()

    parent = {
        "name": "p1.",
        "type": "primary",
        "records": [{"name": "www.kid", "type": "A", "value": "192.0.2.11"}],
    }
    _apply({"zones": [{"name": "kid.p1.", "type": "primary", "records": []}, parent]})
    # #1712: while the child exists it owns the name, so the parent's record is
    # not written (Technitium would file it under the child, and its
    # overwrite would clear the child's own RRset).
    assert zones["kid.p1"] == []

    _apply({"zones": [parent]})
    assert "kid.p1" not in zones
    assert [r["domain"] for r in zones["p1"]] == ["www.kid.p1"]


# ── swap_and_reload: TSIG sync (#1517) + partial refusal (#1516) ────────


def _ok_responder(path: str, params: dict[str, Any], _n: int) -> dict[str, Any]:
    if path == "zones/records/get":
        return {"status": "ok", "response": {"records": []}}
    return {"status": "ok"}


def _prep_swap(driver: TechnitiumDriver, responder: Any) -> list:
    """Stub out the daemon/token plumbing so swap_and_reload runs
    entirely against the fake ``_request``."""
    driver.daemon_running = lambda: True  # type: ignore[method-assign]
    driver._wait_for_api_up = lambda: None  # type: ignore[method-assign]
    driver._get_api_token = lambda: "tok-1"  # type: ignore[method-assign]
    return _install_fake_request(driver, responder)


_ONE_ZONE_BUNDLE = {
    "zones": [
        {
            "name": "example.com.",
            "type": "primary",
            "ttl": 3600,
            "records": [
                {"name": "www", "type": "A", "value": "10.0.0.1", "ttl": 300},
            ],
        }
    ]
}


def test_swap_syncs_empty_tsig_key_list(tmp_path: Path) -> None:
    """#1517: a bundle with NO keys must still call settings/set with an
    empty tsigKeys value, clearing keys the daemon already holds. The old
    truthiness guard never called the sync at all in that state."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _prep_swap(d, _ok_responder)
    d.render(_ONE_ZONE_BUNDLE)
    d.swap_and_reload()
    tsig_calls = [
        c for c in calls if c[2] == "settings/set" and "tsigKeys" in c[3]
    ]
    assert len(tsig_calls) == 1
    assert tsig_calls[0][3]["tsigKeys"] == ""


def test_swap_succeeds_when_every_step_is_accepted(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    _prep_swap(d, _ok_responder)
    d.render(_ONE_ZONE_BUNDLE)
    d.swap_and_reload()  # must not raise


def test_swap_reports_a_refused_record_add_as_a_partial_apply(tmp_path: Path) -> None:
    """#1516 / #1608: a refused record add used to be a log line and a
    reported success, then (first cut of #1608) a raise that quarantined
    the whole bundle. It is a partial apply now (#1280's model): the apply
    lands and ``refused_zones()`` names the zone, record and the daemon's
    reason."""

    def responder(path: str, params: dict[str, Any], _n: int) -> dict[str, Any]:
        if path == "zones/records/add":
            return {"status": "error", "errorMessage": "invalid record name"}
        return _ok_responder(path, params, _n)

    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _prep_swap(d, responder)
    d.apply_config(_ONE_ZONE_BUNDLE)  # must not raise
    assert any(c[2] == "zones/records/add" for c in calls)
    (refusal,) = d.refused_zones()
    assert refusal.startswith("example.com: record add www.example.com A: ")
    assert "invalid record name" in refusal


def test_swap_reports_a_refused_zone_create_but_still_reconciles(
    tmp_path: Path,
) -> None:
    """#1516: one refused zone must not stop the rest of the apply —
    every zone is attempted, and the refusal is reported, not raised."""

    def responder(path: str, params: dict[str, Any], _n: int) -> dict[str, Any]:
        if path == "zones/create":
            return {"status": "error", "errorMessage": "no SOA from primary"}
        return _ok_responder(path, params, _n)

    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _prep_swap(d, responder)
    d.apply_config(_ONE_ZONE_BUNDLE)
    # Records for the (missing) zone were still attempted.
    assert any(c[2] == "zones/records/add" for c in calls)
    assert any("zone create: no SOA from primary" in r for r in d.refused_zones())


def test_swap_reports_a_refused_tsig_sync(tmp_path: Path) -> None:
    def responder(path: str, params: dict[str, Any], _n: int) -> dict[str, Any]:
        if path == "settings/set" and "tsigKeys" in params:
            return {"status": "error", "errorMessage": "bad key"}
        return _ok_responder(path, params, _n)

    bundle = {
        **_ONE_ZONE_BUNDLE,
        "tsig_keys": [
            {"name": "xfer.example.com.", "secret": "c2VjcmV0", "algorithm": "hmac-sha256"}
        ],
    }
    d = TechnitiumDriver(state_dir=tmp_path)
    _prep_swap(d, responder)
    d.apply_config(bundle)
    assert d.refused_zones() == ["tsig keys: bad key"]


def test_swap_fails_when_the_daemon_rejects_our_token(tmp_path: Path) -> None:
    """An auth failure is not a refusal of the operator's data: nothing can
    be applied at all, so the apply fails (and #882 quarantines / reverts)
    rather than reporting every step as a refused item."""

    def responder(path: str, params: dict[str, Any], _n: int) -> dict[str, Any]:
        return {"status": "invalid-token"}

    d = TechnitiumDriver(state_dir=tmp_path)
    _prep_swap(d, responder)
    d._reprovision_token = lambda stale: None  # type: ignore[method-assign]
    with pytest.raises(ConfigApplyError) as excinfo:
        d.apply_config(_ONE_ZONE_BUNDLE)
    assert excinfo.value.phase == "reload"
    assert "auth failure" in str(excinfo.value.cause)


# ── #1513: rdata round-trip canonicalisation ────────────────────────────


def test_svcb_params_sorted_by_key() -> None:
    """Read-back rebuilds svcParams sorted; the write side must sort
    too or the record churns on every structural reconcile."""
    _, _, params = _svcb_params('1 . port=443 alpn="h2"')
    assert params == "alpn|h2|port|443"


def test_svcb_params_valueless_key_is_emitted_not_dropped() -> None:
    _, _, params = _svcb_params('1 . no-default-alpn alpn="h2"')
    assert params == "alpn|h2|no-default-alpn|true"


def test_svcb_round_trip_no_churn() -> None:
    desired = _record_params("SVCB", '1 . port=443 alpn="h2" no-default-alpn', {})
    from_daemon = _normalize_rdata(
        "SVCB",
        {
            "svcPriority": 1,
            "svcTargetName": ".",
            "svcParams": {"alpn": "h2", "port": "443", "no-default-alpn": ""},
        },
    )
    assert desired == from_daemon


def test_record_params_uri_preserves_path_trailing_slash() -> None:
    out = _record_params("URI", "1 1 https://example.com/path/", {})
    assert out["uri"] == "https://example.com/path/"
    out = _record_params("URI", "1 1 https://example.com/", {})
    assert out["uri"] == "https://example.com"


def test_normalize_rdata_uri_preserves_path_trailing_slash() -> None:
    out = _normalize_rdata(
        "URI", {"priority": 1, "weight": 1, "uri": "https://example.test/path/"}
    )
    assert out["uri"] == "https://example.test/path/"


def test_aaaa_canonical_form_no_churn() -> None:
    """A hand-typed expanded/upper-case AAAA must match the daemon's
    canonical read-back instead of being deleted and re-added."""
    desired = _record_params("AAAA", "2001:DB8:0:0::1", {})
    assert desired == {"ipAddress": "2001:db8::1"}
    from_daemon = _normalize_rdata("AAAA", {"ipAddress": "2001:db8::1"})
    assert desired == from_daemon


def test_name_valued_case_fold_no_churn() -> None:
    desired = _record_params("CNAME", "WWW.Example.COM.", {})
    from_daemon = _normalize_rdata("CNAME", {"cname": "www.example.com"})
    assert desired == from_daemon


# ── Zone apex: SOA + NS from the zone's own settings ───────────────────
#
# Technitium writes its own apex at zone create: one NS and an SOA MNAME
# naming the server's host name (the pod name, under the DNS VIP) and a
# placeholder RNAME. The SOA-update semantics below were checked against a
# live technitium/dns-server:15.4.0: ``zones/records/update`` for type SOA
# refuses a call without ``serial`` and stores current + 1, takes the RNAME
# in either SOA or address form and reads it back as an address, and
# ``zones/records/get`` without ``listZone`` returns the apex records only.


def _render_zone(tmp_path: Path, zone: dict[str, Any]) -> dict[str, Any]:
    import json as _json

    d = TechnitiumDriver(state_dir=tmp_path)
    d.render(_zone_bundle(zones=[zone]))
    return _json.loads((tmp_path / "rendered.new" / "zones.json").read_text())[0]


def test_render_apex_from_primary_ns_and_admin_email(tmp_path: Path) -> None:
    out = _render_zone(
        tmp_path,
        {
            "name": "home.example.test.",
            "type": "primary",
            "ttl": 300,
            "primary_ns": "ns.home.example.test.",
            "admin_email": "hostmaster.example.test.",
            "refresh": 3600,
            "retry": 600,
            "expire": 604800,
            "minimum": 300,
            "records": [{"name": "ns", "type": "A", "value": "192.0.2.53"}],
        },
    )
    assert out["apex"] == {
        "ns": ["ns.home.example.test"],
        "soa": {
            "primaryNameServer": "ns.home.example.test",
            "responsiblePerson": "hostmaster@example.test",
            "refresh": 3600,
            "retry": 600,
            "expire": 604800,
            "minimum": 300,
        },
        "ttl": 300,
    }


def test_render_apex_declared_ns_records_win(tmp_path: Path) -> None:
    """The zone's own apex NS records are the NS set (#1153's precedence);
    a relative target is relative to the zone, as in a zone file."""
    out = _render_zone(
        tmp_path,
        {
            "name": "example.test.",
            "type": "primary",
            "primary_ns": "ns0.elsewhere.test",
            "records": [
                {"name": "@", "type": "NS", "value": "ns1.example.test."},
                {"name": "@", "type": "NS", "value": "ns2"},
                {"name": "sub", "type": "NS", "value": "ns.sub.example.test."},
            ],
        },
    )
    assert out["apex"]["ns"] == ["ns1.example.test", "ns2.example.test"]
    # MNAME is still the Primary NS when one is set.
    assert out["apex"]["soa"]["primaryNameServer"] == "ns0.elsewhere.test"
    # The delegation stays an ordinary record.
    assert [r["domain"] for r in out["records"] if r["type"] == "NS"] == ["sub.example.test"]


def test_render_apex_carries_timers_when_zone_sets_no_names(tmp_path: Path) -> None:
    """A zone with no Primary NS or Admin Email (an auto-created reverse zone)
    keeps the daemon's names but still gets its SOA timers and TTL (#1774)."""
    out = _render_zone(
        tmp_path,
        {
            "name": "plain.test.",
            "type": "primary",
            "ttl": 3600,
            "refresh": 3600,
            "retry": 600,
            "expire": 86400,
            "minimum": 300,
            "records": [],
        },
    )
    assert out["apex"] == {
        "ns": [],
        "soa": {"refresh": 3600, "retry": 600, "expire": 86400, "minimum": 300},
        "ttl": 3600,
    }
    out = _render_zone(tmp_path, {"name": "bare.test.", "type": "primary", "records": []})
    assert "apex" not in out


def test_render_apex_only_for_primary_zones(tmp_path: Path) -> None:
    """A secondary's apex comes from the transfer, so it is not ours."""
    out = _render_zone(
        tmp_path,
        {
            "name": "s.test.",
            "type": "secondary",
            "masters": ["192.0.2.1"],
            "primary_ns": "ns.s.test.",
        },
    )
    assert "apex" not in out


def test_render_apex_ignores_unusable_values(tmp_path: Path) -> None:
    out = _render_zone(
        tmp_path,
        {
            "name": "x.test.",
            "type": "primary",
            "primary_ns": "  ",
            "admin_email": "nodots",
            "minimum": True,  # a bool is not a timer
            "refresh": -1,
        },
    )
    assert "apex" not in out


def test_responsible_person_forms() -> None:
    from spatium_dns_agent.drivers.technitium import _responsible_person

    assert _responsible_person("hostmaster.example.test.") == "hostmaster@example.test"
    assert _responsible_person("first\\.last.example.test.") == "first.last@example.test"
    assert _responsible_person("Admin@Example.test") == "admin@example.test"
    assert _responsible_person("nodots") is None
    assert _responsible_person("") is None
    assert _responsible_person(None) is None


def _apex_reconcile(
    driver: TechnitiumDriver,
    apex_records: list[dict[str, Any]],
    apex: dict[str, Any],
    fail_paths: set[str] = frozenset(),  # type: ignore[assignment]
) -> list[tuple[str, str, str, dict[str, Any]]]:
    def _responder(path: str, params: dict[str, Any], n: int) -> dict[str, Any]:
        if path == "zones/records/get":
            if params.get("listZone") == "true":
                return {"status": "ok", "response": {"records": []}}
            return {"status": "ok", "response": {"records": apex_records}}
        if path in fail_paths:
            return {"status": "error", "errorMessage": "boom"}
        return {"status": "ok"}

    calls = _install_fake_request(driver, _responder)
    driver._reconcile_zones(
        "tok-1", [{"zone": "example.test", "type": "Primary", "records": [], "apex": apex}]
    )
    return calls


_DAEMON_APEX = [
    {"name": "example.test", "type": "NS", "ttl": 14400,
     "rData": {"nameServer": "dns-technitium-snw7c"}},
    {"name": "example.test", "type": "SOA", "ttl": 900,
     "rData": {"primaryNameServer": "dns-technitium-snw7c",
               "responsiblePerson": "hostadmin@example.test", "serial": 41,
               "refresh": 900, "retry": 300, "expire": 604800, "minimum": 900}},
]

_WANTED_APEX = {
    "ns": ["ns.example.test"],
    "soa": {"primaryNameServer": "ns.example.test",
            "responsiblePerson": "hostmaster@example.test",
            "refresh": 3600, "retry": 600, "expire": 604800, "minimum": 300},
    "ttl": 300,
}


def test_reconcile_apex_rewrites_daemon_soa_and_ns(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _apex_reconcile(d, _DAEMON_APEX, _WANTED_APEX)
    writes = [(c[2], c[3]) for c in _without_create_hold(calls) if c[2] != "zones/records/get"]

    soa = [p for path, p in writes if path == "zones/records/update"]
    assert len(soa) == 1
    assert soa[0]["type"] == "SOA"
    assert soa[0]["serial"] == 41  # the current serial, which the daemon requires
    assert soa[0]["primaryNameServer"] == "ns.example.test"
    assert soa[0]["responsiblePerson"] == "hostmaster@example.test"
    assert (soa[0]["refresh"], soa[0]["retry"], soa[0]["minimum"], soa[0]["ttl"]) == (
        3600, 600, 300, 300)

    ns_ops = [(path, p["nameServer"]) for path, p in writes if p.get("type") == "NS"]
    # The new name server goes in before the daemon's own comes out.
    assert ns_ops == [
        ("zones/records/add", "ns.example.test"),
        ("zones/records/delete", "dns-technitium-snw7c"),
    ]


def test_reconcile_apex_is_a_noop_when_converged(tmp_path: Path) -> None:
    """Every SOA write bumps the serial, so a converged apex must cost one
    read and nothing else."""
    d = TechnitiumDriver(state_dir=tmp_path)
    converged = [
        {"name": "example.test", "type": "NS", "ttl": 300,
         "rData": {"nameServer": "ns.example.test"}},
        {"name": "example.test", "type": "SOA", "ttl": 300,
         "rData": {"primaryNameServer": "ns.example.test",
                   "responsiblePerson": "hostmaster@example.test", "serial": 42,
                   "refresh": 3600, "retry": 600, "expire": 604800, "minimum": 300}},
    ]
    calls = _apex_reconcile(d, converged, _WANTED_APEX)
    assert [c[2] for c in _without_create_hold(calls)] == [
        "zones/records/get",  # the zone's records
        "zones/records/get",  # its apex
    ]


def test_reconcile_apex_keeps_old_ns_when_the_add_fails(tmp_path: Path) -> None:
    """Never leave the zone without a name server."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _apex_reconcile(d, _DAEMON_APEX, _WANTED_APEX, fail_paths={"zones/records/add"})
    assert "zones/records/delete" not in [c[2] for c in calls]


def test_reconcile_apex_untouched_without_apex(tmp_path: Path) -> None:
    """No ``apex`` in the payload (an older render, or a zone that sets
    nothing): the daemon's own SOA and NS are not even read."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _apex_reconcile(d, _DAEMON_APEX, None)  # type: ignore[arg-type]
    assert [c[2] for c in _without_create_hold(calls)] == ["zones/records/get"]
    assert [c[3].get("listZone") for c in calls if c[2] == "zones/records/get"] == ["true"]


# ── #1513 / #1698: SVCB/HTTPS canonical comparison ──────────────────────


def test_svcb_params_are_pipe_separated_for_two_params() -> None:
    """#1698: Technitium splits svcParams on '|' and walks it two at a time,
    so pairs joined by ',' only worked for one param."""
    _, _, params = _svcb_params("1 . port=8443 alpn=h2")
    assert params == "alpn|h2|port|8443"
    _, _, params = _svcb_params('1 . alpn="h2,h3" port=443')
    assert params == "alpn|h2,h3|port|443"


def test_svcb_quoted_and_unquoted_value_are_the_same_record() -> None:
    a = _record_params("SVCB", "1 . alpn=h2", {}, "example.net")
    b = _record_params("SVCB", '1 . alpn="h2"', {}, "example.net")
    assert a == b
    live = _normalize_rdata(
        "SVCB", {"svcPriority": 1, "svcTargetName": "", "svcParams": {"alpn": "h2"}}
    )
    assert live == a


def test_svcb_relative_and_absolute_in_zone_target_agree() -> None:
    for typed in ("1 svc.example.net. alpn=h2", "1 svc alpn=h2", "1 SVC.Example.Net. alpn=h2"):
        d = _record_params("SVCB", typed, {}, "example.net")
        assert d["svcTargetName"] == "svc.example.net"
    assert _svcb_params("1 . alpn=h2", "example.net")[1] == "."
    # Technitium has no relative names: a daemon holding ``svc`` serves
    # ``svc.``, so it is NOT the same record as ``svc.example.net``.
    live = _normalize_rdata(
        "SVCB", {"svcPriority": 1, "svcTargetName": "svc", "svcParams": {"alpn": "h2"}}
    )
    assert live["svcTargetName"] == "svc"


def test_svcb_valueless_and_mandatory_and_order() -> None:
    d = _record_params(
        "HTTPS", '1 . port=443 no-default-alpn mandatory="port,alpn" alpn=h2', {}, "example.net"
    )
    live = _normalize_rdata(
        "HTTPS",
        {
            "svcPriority": 1,
            "svcTargetName": "",
            "svcParams": {
                "alpn": "h2",
                "mandatory": "alpn,port",
                "port": "443",
                "no-default-alpn": None,
            },
        },
    )
    assert d == live
    assert d["svcParams"].startswith("mandatory|alpn,port|alpn|h2|no-default-alpn|")


def test_svcb_genuinely_different_records_stay_different() -> None:
    base = _record_params("SVCB", "1 . alpn=h2", {}, "example.net")
    assert base != _record_params("SVCB", "1 . alpn=h3", {}, "example.net")
    assert base != _record_params("SVCB", "2 . alpn=h2", {}, "example.net")
    assert base != _record_params("SVCB", "1 svc alpn=h2", {}, "example.net")
    assert base != _record_params("SVCB", "1 . alpn=h2 port=443", {}, "example.net")
    # alpn order is significant, unlike param order.
    assert _record_params("SVCB", "1 . alpn=h2,h3", {}, "z") != _record_params(
        "SVCB", "1 . alpn=h3,h2", {}, "z"
    )


def test_svcb_escaped_comma_in_alpn_survives() -> None:
    _, _, params = _svcb_params('1 . alpn="f\\,oo,bar"')
    assert params == "alpn|f\\,oo,bar"


def _reconcile_calls(
    tmp_path: Path, value: str, daemon: dict[str, Any], zone: str = "example.net"
) -> list[str]:
    """Run the structural reconcile for one SVCB record against a daemon
    holding ``daemon`` rData; return the add/delete endpoints it hit."""
    d = TechnitiumDriver(state_dir=tmp_path)
    d._ensure_zone_exists = lambda *_a, **_k: None  # type: ignore[method-assign]
    d._apply_zone_options = lambda *_a, **_k: None  # type: ignore[method-assign]
    d._get_zone_records = lambda *_a, **_k: [  # type: ignore[method-assign]
        {"domain": f"svc.{zone}", "type": "SVCB", "ttl": 300, **_normalize_rdata("SVCB", daemon)}
    ]
    hit: list[str] = []

    class _Resp:
        def json(self) -> dict[str, Any]:
            return {"status": "ok"}

    def _call(_t: str, _m: str, path: str, _p: dict[str, Any]) -> _Resp:
        hit.append(path)
        return _Resp()

    d._call = _call  # type: ignore[method-assign]
    payload = [
        {
            "zone": zone,
            "type": "Primary",
            "records": [
                {
                    "domain": f"svc.{zone}",
                    "type": "SVCB",
                    "ttl": 300,
                    **_record_params("SVCB", value, {}, zone),
                }
            ],
        }
    ]
    d._reconcile_zones("tok", payload)
    return hit


@pytest.mark.parametrize(
    ("stored", "daemon_target", "daemon_params"),
    [
        ("1 . alpn=h2", ".", {"alpn": "h2"}),
        ('1 . alpn="h2"', "", {"alpn": "h2"}),
        ("1 svc.example.net. alpn=h2", "svc.example.net", {"alpn": "h2"}),
        # A trailing dot is absolute whatever the label count: never
        # qualified, so a single-label absolute target is stable.
        ("1 localhost. alpn=h2", "localhost", {"alpn": "h2"}),
        ("1 svc alpn=h2", "svc.example.net", {"alpn": "h2"}),
        ("1 . port=8443 alpn=h2,h3", ".", {"alpn": "h2,h3", "port": "8443"}),
        ("1 . no-default-alpn alpn=h2", ".", {"alpn": "h2", "no-default-alpn": None}),
    ],
)
def test_svcb_reconcile_does_not_churn(
    tmp_path: Path, stored: str, daemon_target: str, daemon_params: dict[str, Any]
) -> None:
    hit = _reconcile_calls(
        tmp_path,
        stored,
        {"svcPriority": 1, "svcTargetName": daemon_target, "svcParams": daemon_params},
    )
    assert hit == []


def test_svcb_reconcile_still_replaces_a_different_record(tmp_path: Path) -> None:
    hit = _reconcile_calls(
        tmp_path,
        "1 . alpn=h3",
        {"svcPriority": 1, "svcTargetName": "", "svcParams": {"alpn": "h2"}},
    )
    assert hit == ["zones/records/delete", "zones/records/add"]


def test_svcb_single_label_left_by_the_old_agent_is_repaired(tmp_path: Path) -> None:
    """The old agent sent a relative ``svc`` verbatim, and Technitium served
    it as ``svc.``. Desired is now ``svc.example.net``, so the record is
    replaced once instead of being matched and left wrong forever."""
    hit = _reconcile_calls(
        tmp_path,
        "1 svc alpn=h2",
        {"svcPriority": 1, "svcTargetName": "svc", "svcParams": {"alpn": "h2"}},
    )
    assert hit == ["zones/records/delete", "zones/records/add"]


def test_svcb_param_less_record_does_not_churn(tmp_path: Path) -> None:
    hit = _reconcile_calls(
        tmp_path, "0 cdn.other.net.", {"svcPriority": 0, "svcTargetName": "cdn.other.net", "svcParams": {}}
    )
    assert hit == []


def test_svcb_ech_and_unnamed_keys_go_as_hex_and_read_back_equal() -> None:
    """``ech`` and an unnamed key reach ``DnsSvcUnknownParamValue.Parse``,
    which reads HEX; an unnamed key is ``Enum.Parse``d, so it goes by number.
    The daemon reports both as colon-hex, the unnamed key by number."""
    out = _record_params("HTTPS", '1 . alpn=h2 ech="AAEC" key65000="a b"', {}, "z")
    assert out["svcParams"] == "alpn|h2|ech|000102|65000|612062"
    live = _normalize_rdata(
        "HTTPS",
        {
            "svcPriority": 1,
            "svcTargetName": "",
            "svcParams": {"65000": "61:20:62", "ech": "00:01:02", "alpn": "h2"},
        },
    )
    assert live == out


def test_svcb_mandatory_naming_an_unnamed_key_goes_by_number() -> None:
    _, _, params = _svcb_params("1 . mandatory=key65000,alpn alpn=h2 key65000=x")
    assert params == "mandatory|alpn,65000|alpn|h2|65000|78"


# ── #1513 case 7: a cached pre-#1513 bundle keeps its own target meaning ──


def _render_svcb(tmp_path: Path, value: str, rule: str | None) -> str:
    import json

    d = TechnitiumDriver(state_dir=tmp_path)
    bundle: dict[str, Any] = {
        "zones": [
            {
                "name": "up.test.",
                "type": "primary",
                "ttl": 3600,
                "records": [{"name": "c7s", "type": "SVCB", "value": value, "ttl": 300}],
            }
        ]
    }
    if rule is not None:
        bundle["svcb_target_rule"] = rule
    d.render(bundle)
    payload = json.loads((tmp_path / "rendered.new" / "zones.json").read_text())
    (rec,) = [r for r in payload[0]["records"] if r["type"] == "SVCB"]
    return str(rec["svcTargetName"])


def test_replaying_a_pre_1513_bundle_keeps_a_dotless_target_absolute(tmp_path: Path) -> None:
    """The #1731 walk's case 7: the agent replays its cached bundle at start,
    and a bundle from the renderer before #1513 holds ``1 cdn.example.net``
    meaning ``cdn.example.net.`` — what that renderer sent to the daemon. It
    carries no ``svcb_target_rule``, so it must not be read as zone-relative."""
    assert _render_svcb(tmp_path, '1 cdn.example.net alpn="h2"', None) == "cdn.example.net"
    assert _render_svcb(tmp_path, "1 svc alpn=h2", None) == "svc"


def test_a_zone_file_rule_bundle_reads_a_dotless_target_as_relative(tmp_path: Path) -> None:
    rule = SVCB_TARGET_RULE_ZONE_FILE
    assert _render_svcb(tmp_path, "1 svc alpn=h2", rule) == "svc.up.test"
    assert _render_svcb(tmp_path, "1 cdn.example.net. alpn=h2", rule) == "cdn.example.net"
    assert _render_svcb(tmp_path, "1 localhost. alpn=h2", rule) == "localhost"
    # Under either rule a trailing dot is absolute.
    assert _render_svcb(tmp_path, "1 cdn.example.net. alpn=h2", None) == "cdn.example.net"


def test_record_ops_follow_the_rule_of_the_applied_bundle(tmp_path: Path) -> None:
    def _op_target(rule: str | None) -> str:
        d = TechnitiumDriver(state_dir=tmp_path)
        _seed_token(d)
        bundle: dict[str, Any] = {"zones": []}
        if rule is not None:
            bundle["svcb_target_rule"] = rule
        d.render(bundle)
        calls = _install_fake_request(d, lambda *_: {"status": "ok"})
        d.apply_record_op(
            {
                "zone_name": "up.test.",
                "op": "create",
                "record": {"name": "c7s", "type": "SVCB", "value": "1 svc alpn=h2", "ttl": 300},
            }
        )
        return str(calls[-1][3]["svcTargetName"])

    assert _op_target(None) == "svc"
    assert _op_target(SVCB_TARGET_RULE_ZONE_FILE) == "svc.up.test"


def test_render_reads_the_rule_from_the_bundle(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    d.render({"zones": [], "svcb_target_rule": SVCB_TARGET_RULE_ZONE_FILE})
    assert d._svcb_zone_file_targets
    d.render({"zones": []})
    assert not d._svcb_zone_file_targets


# ── Group options (#1763): dnssec_validation + allow_query ──────────────


def _apply_with_calls(
    tmp_path: Path, bundle: dict[str, Any]
) -> list[tuple[str, str, str, dict[str, Any]]]:
    d = TechnitiumDriver(state_dir=tmp_path)
    _seed_token(d)
    d.daemon_running = lambda: True  # type: ignore[method-assign]
    d._wait_for_api_up = lambda **_: None  # type: ignore[method-assign]
    calls = _install_fake_request(d, lambda *_: {"status": "ok", "response": {"records": []}})
    d.render(bundle)
    d.validate()
    d.swap_and_reload()
    return calls


def _settings_values(calls: Any, key: str) -> list[Any]:
    return [c[3][key] for c in calls if c[2] == "settings/set" and key in c[3]]


@pytest.mark.parametrize(
    "mode,expected", [("no", "false"), ("yes", "true"), ("auto", "true")]
)
def test_dnssec_validation_reaches_the_daemon(tmp_path: Path, mode: str, expected: str) -> None:
    calls = _apply_with_calls(
        tmp_path, {"zones": [], "options": {"dnssec_validation": mode, "allow_query": ["any"]}}
    )
    assert _settings_values(calls, "dnssecValidation") == [expected]


def test_a_bundle_without_the_dnssec_option_leaves_the_daemon_alone(tmp_path: Path) -> None:
    calls = _apply_with_calls(tmp_path, {"zones": [], "options": {"forwarders": []}})
    assert _settings_values(calls, "dnssecValidation") == []


def _zone(name: str, ztype: str = "primary") -> dict[str, Any]:
    z: dict[str, Any] = {"name": name, "type": ztype, "records": []}
    if ztype in ("secondary", "stub"):
        z["masters"] = ["192.0.2.1"]
    if ztype == "forward":
        z["forwarders"] = ["192.0.2.53"]
    return z


def _query_access_calls(calls: Any) -> dict[str, dict[str, Any]]:
    return {
        c[3]["zone"]: c[3]
        for c in calls
        if c[2] == "zones/options/set" and "queryAccess" in c[3]
    }


def test_allow_query_becomes_a_per_zone_network_acl(tmp_path: Path) -> None:
    calls = _apply_with_calls(
        tmp_path,
        {
            "zones": [_zone("a.test"), _zone("b.test", "secondary"), _zone("c.test", "forward")],
            "options": {"allow_query": ["!10.1.0.0/16", "10.0.0.0/8", "2001:db8::/32"]},
        },
    )
    sent = _query_access_calls(calls)
    # BIND's options-level allow-query covers a conditional-forward zone too.
    assert set(sent) == {"a.test", "b.test", "c.test"}
    for params in sent.values():
        assert params["queryAccess"] == "UseSpecifiedNetworkACL"
        assert params["queryAccessNetworkACL"] == "!10.1.0.0/16,10.0.0.0/8,2001:db8::/32"


def test_allow_query_any_clears_an_earlier_restriction(tmp_path: Path) -> None:
    calls = _apply_with_calls(
        tmp_path, {"zones": [_zone("a.test")], "options": {"allow_query": ["any"]}}
    )
    p = _query_access_calls(calls)["a.test"]
    assert p["queryAccess"] == "Allow"
    assert p["queryAccessNetworkACL"] == ""


def test_allow_query_none_denies(tmp_path: Path) -> None:
    calls = _apply_with_calls(
        tmp_path, {"zones": [_zone("a.test")], "options": {"allow_query": ["none"]}}
    )
    assert _query_access_calls(calls)["a.test"]["queryAccess"] == "Deny"


def test_allow_query_none_inside_a_list_denies_everyone(tmp_path: Path) -> None:
    # BIND compiles ``none`` as ``!any`` (aclconf.c: "none == !any"), so a
    # ``none`` ahead of an address admits nobody. Dropping it as a no-op
    # would open the zone to 10/8.
    calls = _apply_with_calls(
        tmp_path,
        {"zones": [_zone("a.test")], "options": {"allow_query": ["none", "10.0.0.0/8"]}},
    )
    got = _query_access_calls(calls)["a.test"]
    acl = [a for a in str(got.get("queryAccessNetworkACL") or "").split(",") if a]
    # Nobody admitted: either Deny outright, or an ACL holding only denies.
    assert got["queryAccess"] == "Deny" or all(a.startswith("!") for a in acl)


def test_allow_query_address_before_none_keeps_only_that_address(tmp_path: Path) -> None:
    calls = _apply_with_calls(
        tmp_path,
        {"zones": [_zone("a.test")], "options": {"allow_query": ["10.0.0.0/8", "none", "any"]}},
    )
    got = _query_access_calls(calls)["a.test"]
    assert got["queryAccess"] == "UseSpecifiedNetworkACL"
    assert got["queryAccessNetworkACL"] == "10.0.0.0/8,!0.0.0.0/0,!::/0"


def test_allow_query_any_inside_a_list_keeps_the_exception(tmp_path: Path) -> None:
    calls = _apply_with_calls(
        tmp_path,
        {"zones": [_zone("a.test")], "options": {"allow_query": ["!192.0.2.0/24", "any"]}},
    )
    assert (
        _query_access_calls(calls)["a.test"]["queryAccessNetworkACL"]
        == "!192.0.2.0/24,0.0.0.0/0,::/0"
    )


def test_untranslatable_allow_query_is_reported_and_never_guessed(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    _seed_token(d)
    d.daemon_running = lambda: True  # type: ignore[method-assign]
    d._wait_for_api_up = lambda **_: None  # type: ignore[method-assign]
    calls = _install_fake_request(d, lambda *_: {"status": "ok", "response": {"records": []}})
    d.render(
        {
            "zones": [_zone("a.test"), _zone("b.test"), _zone("c.test", "secondary")],
            "options": {"allow_query": ["localnets"]},
        }
    )
    d.validate()
    d.swap_and_reload()
    # Nothing translated: the only query access sent is the #1758 hold on a
    # created Primary and its release to the daemon's create default.
    sent = [c[3] for c in calls if c[2] == "zones/options/set" and "queryAccess" in c[3]]
    assert {(c["zone"], c["queryAccess"], c.get("queryAccessNetworkACL")) for c in sent} == {
        ("a.test", "Deny", None),
        ("a.test", "Allow", ""),
        ("b.test", "Deny", None),
        ("b.test", "Allow", ""),
    }
    # One refusal for the one group option, naming how many zones it left
    # alone, not one per zone burying every other refusal.
    refused = [r for r in d._refused_zones if "allow_query" in r]
    assert len(refused) == 1, d._refused_zones
    assert "3 zone(s)" in refused[0]


def test_a_clean_apply_after_an_untranslatable_one_reports_nothing(tmp_path: Path) -> None:
    """The once-per-apply collector is reset, so fixing the option clears it."""
    d = TechnitiumDriver(state_dir=tmp_path)
    _seed_token(d)
    d.daemon_running = lambda: True  # type: ignore[method-assign]
    d._wait_for_api_up = lambda **_: None  # type: ignore[method-assign]
    _install_fake_request(d, lambda *_: {"status": "ok", "response": {"records": []}})
    for allow_query in (["localnets"], ["10.0.0.0/8"]):
        d.render({"zones": [_zone("a.test")], "options": {"allow_query": allow_query}})
        d.validate()
        d.swap_and_reload()
    assert not [r for r in d._refused_zones if "allow_query" in r]


# ── Forward zones: protocol, every upstream, DNSSEC (#1764) ─────────────


@pytest.mark.parametrize(
    "address,protocol",
    [
        ("8.8.8.8", "Udp"),
        ("dns.example", "Udp"),
        ("8.8.8.8:5353", "Udp"),
        ("https://dns.quad9.net/dns-query", "Https"),
        ("https://cloudflare-dns.com/dns-query (1.1.1.1)", "Https"),
        ("tls://dns.quad9.net", "Tls"),
        ("dns.quad9.net:853", "Tls"),
        ("dns.quad9.net:853 (9.9.9.9)", "Tls"),
        ("[2606:4700:4700::1111]:853", "Tls"),
        ("quic://dns.adguard.com", "Quic"),
        ("tcp://10.0.0.1", "Tcp"),
        ("2606:4700:4700::1111", "Udp"),
    ],
)
def test_forwarder_protocol_is_derived_from_the_address(address: str, protocol: str) -> None:
    from spatium_dns_agent.drivers.technitium import _forwarder_protocol

    assert _forwarder_protocol(address) == protocol


def test_forward_zone_create_sends_protocol_and_dnssec(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._ensure_zone_exists(
        "t",
        {"zone": "f.test", "type": "Forwarder",
         "forwarders": ["https://dns.quad9.net/dns-query"], "dnssec_validation": True},
    )
    params = calls[0][3]
    assert params["forwarder"] == "https://dns.quad9.net/dns-query"
    assert params["protocol"] == "Https"
    assert params["dnssecValidation"] == "true"


def test_forward_zone_dnssec_off_is_sent_as_false(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._ensure_zone_exists(
        "t", {"zone": "f.test", "type": "Forwarder", "forwarders": ["8.8.8.8"],
              "dnssec_validation": False},
    )
    assert calls[0][3]["dnssecValidation"] == "false"


def test_forward_zone_extra_upstreams_keep_protocol_priority_and_dnssec(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, _forwarding_daemon())
    d._ensure_zone_exists(
        "t",
        {"zone": "f.test", "type": "Forwarder", "dnssec_validation": True,
         "forwarders": ["10.0.0.1", "tls://dns.quad9.net", "10.0.0.3"]},
    )
    adds = [c[3] for c in calls if c[2] == "zones/records/add"]
    assert [(a["forwarder"], a["protocol"], a["forwarderPriority"]) for a in adds] == [
        ("tls://dns.quad9.net", "Tls", "1"),
        ("10.0.0.3", "Udp", "2"),
    ]
    assert all(a["dnssecValidation"] == "true" for a in adds)


def _existing_forward_zone(live: list[dict[str, Any]]):
    def responder(path, params, n):
        if path == "zones/create":
            return {"status": "error", "errorMessage": f"Zone already exists: {params['zone']}"}
        if path == "zones/options/get":
            return {"status": "ok", "response": {"name": params["zone"], "type": "Forwarder"}}
        if path == "zones/records/get":
            return {"status": "ok", "response": {"records": [
                {"name": "f.test", "type": "FWD", "rData": r} for r in live]}}
        return {"status": "ok"}
    return responder


def test_existing_forward_zone_converges_to_the_bundle_upstreams(tmp_path: Path) -> None:
    """Missing upstream added, a changed priority updated in place, a stale
    one deleted last; an unchanged one is left alone."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, _existing_forward_zone([
        {"protocol": "Udp", "forwarder": "10.0.0.1", "priority": 0, "dnssecValidation": True},
        {"protocol": "Udp", "forwarder": "10.0.0.2", "priority": 0, "dnssecValidation": True},
        {"protocol": "Udp", "forwarder": "10.0.0.9", "priority": 3, "dnssecValidation": True},
    ]))
    d._ensure_zone_exists(
        "t",
        {"zone": "f.test", "type": "Forwarder", "dnssec_validation": True,
         "forwarders": ["10.0.0.1", "10.0.0.2", "tls://dns.example"]},
    )
    writes = [(c[2], c[3]) for c in calls if c[2].startswith("zones/records/") and c[2] != "zones/records/get"]
    assert [w[0] for w in writes] == [
        "zones/records/update", "zones/records/add", "zones/records/delete"]
    assert writes[0][1]["forwarder"] == "10.0.0.2" and writes[0][1]["forwarderPriority"] == "1"
    assert writes[1][1]["forwarder"] == "tls://dns.example" and writes[1][1]["protocol"] == "Tls"
    assert writes[2][1]["forwarder"] == "10.0.0.9"
    assert not any(c[2] == "zones/options/set" for c in calls)


def test_existing_forward_zone_in_sync_writes_nothing(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, _existing_forward_zone([
        {"protocol": "Https", "forwarder": "https://dns.quad9.net/dns-query",
         "priority": 0, "dnssecValidation": True},
    ]))
    d._ensure_zone_exists(
        "t",
        {"zone": "f.test", "type": "Forwarder", "dnssec_validation": True,
         "forwarders": ["https://dns.quad9.net/dns-query"]},
    )
    assert [c[2] for c in calls] == ["zones/create", "zones/options/get", "zones/records/get"]


def test_render_ships_the_group_dnssec_setting_to_forward_zones(tmp_path: Path) -> None:
    calls = _apply_with_calls(
        tmp_path,
        {"zones": [{"name": "f.test.", "type": "forward", "forwarders": ["8.8.8.8"]}],
         "options": {"dnssec_validation": "no"}},
    )
    create = [c for c in calls if c[2] == "zones/create" and c[3].get("zone") == "f.test"][0]
    assert create[3]["dnssecValidation"] == "false"


def _technitium_like_daemon():
    """A fake daemon that keeps FWD records the way Technitium does
    (``DnsForwarderRecordData``, v15.4.0): the forwarder string is stored
    verbatim and compared case-insensitively, identity is (protocol,
    forwarder), an update finds the old record by ``protocol`` +
    ``forwarder`` and ``newProtocol`` / ``newForwarder`` default to them,
    and ``zones/create`` of an existing zone answers "Zone already exists"."""
    zones: dict[str, list[dict[str, Any]]] = {}
    types: dict[str, str] = {}

    def find(zone, protocol, forwarder):
        for r in zones.get(zone, []):
            if r["protocol"] == protocol and r["forwarder"].lower() == forwarder.lower():
                return r
        return None

    def responder(path, params, n):
        zone = params.get("zone")
        if path == "zones/create":
            if zone in zones:
                return {"status": "error", "errorMessage": f"Zone already exists: {zone}"}
            zones[zone] = [{"protocol": params.get("protocol", "Udp"),
                            "forwarder": params["forwarder"], "priority": 0,
                            "dnssecValidation": params.get("dnssecValidation") == "true"}]
            types[zone] = params.get("type", "Primary")
        elif path == "zones/options/get":
            return {"status": "ok", "response": {"name": zone,
                                                 "type": types.get(zone, "Forwarder")}}
        elif path == "zones/convert":
            # Primary -> Forwarder keeps the zone but it has no FWD record.
            types[zone] = params["type"]
        elif path == "zones/records/get":
            return {"status": "ok", "response": {"records": [
                {"name": zone, "type": "FWD", "rData": dict(r)} for r in zones.get(zone, [])]}}
        elif path == "zones/records/add":
            protocol = params.get("protocol", "Udp")
            if find(zone, protocol, params["forwarder"]) is not None:
                return {"status": "error",
                        "errorMessage": "Cannot add record: record already exists."}
            zones[zone].append({"protocol": protocol, "forwarder": params["forwarder"],
                                "priority": int(params.get("forwarderPriority", 0)),
                                "dnssecValidation": params.get("dnssecValidation") == "true"})
        elif path == "zones/records/update":
            protocol = params.get("protocol", "Udp")
            old = find(zone, protocol, params["forwarder"])
            if old is None:
                return {"status": "error", "errorMessage": "no such record"}
            old.update({"protocol": params.get("newProtocol", protocol),
                        "forwarder": params.get("newForwarder", params["forwarder"]),
                        "priority": int(params.get("forwarderPriority", 0)),
                        "dnssecValidation": params.get("dnssecValidation") == "true"})
        elif path == "zones/records/delete":
            old = find(zone, params.get("protocol", "Udp"), params["forwarder"])
            if old is None:
                return {"status": "error",
                        "errorMessage": "Cannot delete record: no such record exists."}
            zones[zone].remove(old)
        return {"status": "ok"}

    responder.types = types  # type: ignore[attr-defined]
    return responder, zones


@pytest.mark.parametrize(
    "forwarders",
    [
        ["https://dns.quad9.net/dns-query", "9.9.9.9", "tls://dns.quad9.net"],
        ["Dns.Quad9.NET:853 (9.9.9.9)", "10.0.0.1", "10.0.0.1"],
        ["10.0.0.1@5353", "2001:db8::53"],
    ],
)
def test_second_forward_zone_pass_against_a_technitium_like_daemon_writes_nothing(
    tmp_path: Path, forwarders: list[str]
) -> None:
    """Every structural pass re-runs the zone sync: the second one must make
    zero writes, or each apply churns the zone's upstreams (#1764)."""
    from spatium_dns_agent.drivers.technitium import _zone_forwarder

    d = TechnitiumDriver(state_dir=tmp_path)
    responder, zones = _technitium_like_daemon()
    calls = _install_fake_request(d, responder)
    entry = {"zone": "f.test", "type": "Forwarder", "dnssec_validation": True,
             "forwarders": [_zone_forwarder(f, {}) for f in forwarders]}
    d._ensure_zone_exists("t", entry)
    assert len(zones["f.test"]) == len({(f.lower()) for f in entry["forwarders"]})
    calls.clear()
    d._ensure_zone_exists("t", entry)
    assert [c[2] for c in calls] == ["zones/create", "zones/options/get", "zones/records/get"]


def test_forward_zone_upgraded_from_udp_records_converges_once(tmp_path: Path) -> None:
    """A zone an older agent created (DoH URL stored as Udp) gets the Https
    record and loses the Udp one, then stays put."""
    d = TechnitiumDriver(state_dir=tmp_path)
    responder, zones = _technitium_like_daemon()
    zones["f.test"] = [{"protocol": "Udp", "forwarder": "https://dns.quad9.net/dns-query",
                        "priority": 0, "dnssecValidation": False}]
    calls = _install_fake_request(d, responder)
    entry = {"zone": "f.test", "type": "Forwarder", "dnssec_validation": True,
             "forwarders": ["https://dns.quad9.net/dns-query"]}
    d._ensure_zone_exists("t", entry)
    assert zones["f.test"] == [{"protocol": "Https",
                                "forwarder": "https://dns.quad9.net/dns-query",
                                "priority": 0, "dnssecValidation": True}]
    calls.clear()
    d._ensure_zone_exists("t", entry)
    assert [c[2] for c in calls] == ["zones/create", "zones/options/get", "zones/records/get"]


def test_primary_converted_to_forwarder_gets_every_upstream_then_writes_nothing(
    tmp_path: Path,
) -> None:
    """#1457 + #1764: a Primary switched to forward is converted in place and
    gets the bundle's full upstream set (protocol, priority, DNSSEC), not just
    the first one as Udp; the next pass converts nothing and writes nothing."""
    d = TechnitiumDriver(state_dir=tmp_path)
    responder, zones = _technitium_like_daemon()
    zones["f.test"] = []
    responder.types["f.test"] = "Primary"  # type: ignore[attr-defined]
    calls = _install_fake_request(d, responder)
    entry = {"zone": "f.test", "type": "Forwarder", "dnssec_validation": True,
             "forwarders": ["10.0.0.1", "tls://dns.quad9.net"]}
    d._ensure_zone_exists("t", entry)
    paths = [c[2] for c in calls]
    assert paths.index("zones/convert") < paths.index("zones/records/add")
    assert zones["f.test"] == [
        {"protocol": "Udp", "forwarder": "10.0.0.1", "priority": 0, "dnssecValidation": True},
        {"protocol": "Tls", "forwarder": "tls://dns.quad9.net", "priority": 1,
         "dnssecValidation": True},
    ]
    calls.clear()
    d._ensure_zone_exists("t", entry)
    assert [c[2] for c in calls] == ["zones/create", "zones/options/get", "zones/records/get"]


@pytest.mark.parametrize(
    "entry,options,expected",
    [
        ("9.9.9.9", {}, "9.9.9.9"),
        ("10.0.0.1@5353", {}, "10.0.0.1:5353"),
        ("9.9.9.9", {"forward_transport": "tls", "forward_tls_hostname": "dns.quad9.net"},
         "tls://dns.quad9.net (9.9.9.9)"),
        ("2620:fe::fe", {"forward_transport": "tls", "forward_tls_hostname": "dns.quad9.net"},
         "tls://dns.quad9.net ([2620:fe::fe])"),
        ("9.9.9.9", {"forward_transport": "https", "forward_tls_hostname": "dns.quad9.net"},
         "https://dns.quad9.net/dns-query (9.9.9.9)"),
        ("9.9.9.9", {"forward_transport": "quic", "forward_tls_hostname": "dns.quad9.net"},
         "quic://dns.quad9.net (9.9.9.9)"),
        # The operator's own scheme / port / name is kept.
        ("https://dns.google/dns-query",
         {"forward_transport": "tls", "forward_tls_hostname": "dns.quad9.net"},
         "https://dns.google/dns-query"),
        ("10.0.0.1@5353", {"forward_transport": "tls", "forward_tls_hostname": "dns.quad9.net"},
         "10.0.0.1:5353"),
        ("dns.internal", {"forward_transport": "tls", "forward_tls_hostname": "dns.quad9.net"},
         "dns.internal"),
        # No hostname: nothing to validate against, left as written.
        ("9.9.9.9", {"forward_transport": "tls"}, "9.9.9.9"),
        # #2121: an explicit @53 is plain DNS, never upgraded to DoT.
        ("100.100.100.100@53",
         {"forward_transport": "tls", "forward_tls_hostname": "dns.quad9.net"},
         "100.100.100.100:53"),
        ("100.100.100.100@53",
         {"forward_transport": "https", "forward_tls_hostname": "dns.quad9.net"},
         "100.100.100.100:53"),
    ],
)
def test_zone_forwarders_follow_the_zone_transport(
    entry: str, options: dict[str, Any], expected: str
) -> None:
    """A forward zone's upstreams take the ZONE's own transport (#2121).
    ``options`` here is the zone dict as the bundle ships it."""
    from spatium_dns_agent.drivers.technitium import _forwarder_protocol, _zone_forwarder

    out = _zone_forwarder(entry, {"name": "f.test.", "type": "forward", **options})
    assert out == expected
    if "://" not in entry and "://" in out:
        assert _forwarder_protocol(out) == _FORWARDER_PROTOCOLS_FOR_TEST[
            options["forward_transport"]]


_FORWARDER_PROTOCOLS_FOR_TEST = {"tls": "Tls", "https": "Https", "quic": "Quic"}


_DOT_GROUP = {"forward_transport": "tls", "forward_tls_hostname": "cloudflare-dns.com",
              "forwarders": ["1.1.1.1", "1.0.0.1"]}


def test_render_pairs_zone_forwarders_with_the_zone_tls_name(tmp_path: Path) -> None:
    """A TLS zone is paired with ITS hostname, not the group's (#2121)."""
    calls = _apply_with_calls(
        tmp_path,
        {"zones": [{"name": "f.test.", "type": "forward", "forwarders": ["9.9.9.9"],
                    "forward_transport": "tls", "forward_tls_hostname": "dns.quad9.net"}],
         "options": _DOT_GROUP},
    )
    create = [c for c in calls if c[2] == "zones/create" and c[3].get("zone") == "f.test"][0]
    assert create[3]["forwarder"] == "tls://dns.quad9.net (9.9.9.9)"
    assert create[3]["protocol"] == "Tls"


@pytest.mark.parametrize(
    "zone_extra",
    [
        # Bundle from a control plane older than #2121: no key at all.
        {},
        {"forward_transport": "do53", "forward_tls_hostname": None},
    ],
)
def test_a_do53_zone_in_a_dot_group_forwards_plain_dns(
    tmp_path: Path, zone_extra: dict[str, Any]
) -> None:
    """The tailnet case (#2121): the group forwards to Cloudflare over DoT and
    a forward zone points at Tailscale's MagicDNS, which answers plain DNS on
    53 only. The zone must NOT inherit the group's DoT."""
    calls = _apply_with_calls(
        tmp_path,
        {"zones": [{"name": "example-tailnet.ts.net.", "type": "forward",
                    "forwarders": ["100.100.100.100"], **zone_extra}],
         "options": _DOT_GROUP},
    )
    create = [c for c in calls if c[2] == "zones/create"
              and c[3].get("zone") == "example-tailnet.ts.net"][0]
    assert create[3]["forwarder"] == "100.100.100.100"
    assert create[3]["protocol"] == "Udp"


def test_a_tls_zone_in_a_do53_group_forwards_over_tls(tmp_path: Path) -> None:
    calls = _apply_with_calls(
        tmp_path,
        {"zones": [{"name": "f.test.", "type": "forward", "forwarders": ["9.9.9.9"],
                    "forward_transport": "tls", "forward_tls_hostname": "dns.quad9.net"}],
         "options": {"forwarders": ["10.0.0.1"]}},
    )
    create = [c for c in calls if c[2] == "zones/create" and c[3].get("zone") == "f.test"][0]
    assert create[3]["forwarder"] == "tls://dns.quad9.net (9.9.9.9)"
    assert create[3]["protocol"] == "Tls"


# ── Zone transfer ACL grammar, secondary TSIG, TSIG algorithms (#1765) ──


def _xfer(allow_transfer: Any, **over: Any) -> dict[str, Any]:
    keys = over.pop("tsig_keys", [{"name": "k1", "secret": "s", "algorithm": "hmac-sha256"}])
    return _zone_options_payload(
        "Primary",
        _zone_bundle(tsig_keys=keys, options={"allow_transfer": allow_transfer}, **over),
    )


def test_a_negation_beside_any_keeps_the_exclusion() -> None:
    """``["!10.1.0.0/16", "any"]`` used to become ``Allow``: everyone,
    the excluded range included."""
    out = _xfer(["!10.1.0.0/16", "any"])
    assert out["zoneTransfer"] == "UseSpecifiedNetworkACL"
    assert out["zoneTransferNetworkACL"] == ["!10.1.0.0/16", "0.0.0.0/0", "::/0"]


def test_a_key_element_becomes_the_key_set_not_an_acl() -> None:
    out = _xfer(['key "xfer"'], tsig_keys=[
        {"name": "xfer", "secret": "s", "algorithm": "hmac-sha256"},
        {"name": "other", "secret": "s", "algorithm": "hmac-sha256"},
    ])
    assert out["zoneTransfer"] == "Allow"
    assert "zoneTransferNetworkACL" not in out
    assert out["zoneTransferTsigKeyNames"] == ["xfer"]
    assert "_unapplied" not in out


def test_exclusions_before_a_key_stay_in_the_acl_with_the_key() -> None:
    out = _xfer(["!10.1.0.0/16", "key k1"])
    assert out["zoneTransfer"] == "UseSpecifiedNetworkACL"
    assert out["zoneTransferNetworkACL"] == ["!10.1.0.0/16", "0.0.0.0/0", "::/0"]
    assert out["zoneTransferTsigKeyNames"] == ["k1"]


def test_localhost_is_loopback_and_a_named_acl_is_expanded() -> None:
    out = _zone_options_payload(
        "Primary",
        _zone_bundle(
            options={"allow_transfer": ["localhost", "office", "!192.0.2.0/24", "any"]},
            acls=[
                {
                    "name": "office",
                    "entries": [
                        {"value": "10.0.0.0/8", "negate": False},
                        {"value": "10.9.0.0/16", "negate": True},
                    ],
                }
            ],
        ),
    )
    assert out["zoneTransferNetworkACL"] == [
        "127.0.0.1/32",
        "::1/128",
        "10.0.0.0/8",
        "!10.9.0.0/16",
        "!192.0.2.0/24",
        "0.0.0.0/0",
        "::/0",
    ]


@pytest.mark.parametrize(
    "elements",
    [
        ["localnets"],
        ["undefined-acl"],
        ["10.0.0.0/8", "key k1"],  # OR in BIND, AND here
        ["key k1", "!10.1.0.0/16"],  # the key lets it through first in BIND
        ["!key k1"],
        ["!localhost", "any"],  # the server's own addresses are not just loopback
    ],
)
def test_untranslatable_transfer_lists_are_left_alone_and_reported(elements: list[str]) -> None:
    out = _xfer(elements)
    assert not {k for k in out if k.startswith("zoneTransfer")}
    assert [u["kind"] for u in out["_unapplied"]] == ["allow_transfer"]


def test_a_negated_acl_with_a_negation_inside_is_refused() -> None:
    out = _zone_options_payload(
        "Primary",
        _zone_bundle(
            options={"allow_transfer": ["!office", "any"]},
            acls=[{"name": "office", "entries": [{"value": "10.0.0.0/8", "negate": True}]}],
        ),
    )
    assert out["_unapplied"][0]["kind"] == "allow_transfer"


def test_a_key_the_daemon_does_not_hold_denies_instead_of_opening() -> None:
    out = _xfer(["key gone"])
    assert out["zoneTransfer"] == "Deny"
    assert out["zoneTransferTsigKeyNames"] == []
    assert [u["kind"] for u in out["_unapplied"]] == ["allow_transfer_key"]


def test_untranslatable_transfer_is_an_apply_failure_and_sends_no_transfer_options(
    tmp_path: Path,
) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    _seed_token(d)
    d.daemon_running = lambda: True  # type: ignore[method-assign]
    d._wait_for_api_up = lambda **_: None  # type: ignore[method-assign]
    calls = _install_fake_request(d, lambda *_: {"status": "ok", "response": {"records": []}})
    d.render(
        {
            "zones": [_zone("a.test"), {**_zone("b.test"), "allow_transfer": ["localnets"]}],
            "options": {"allow_transfer": ["10.0.0.0/8"]},
            "tsig_keys": [],
        }
    )
    d.validate()
    d.swap_and_reload()
    sent = {
        c[3]["zone"]: c[3]
        for c in calls
        if c[2] == "zones/options/set" and "queryAccess" in c[3]
    }
    assert sent["a.test"]["zoneTransferNetworkACL"] == "10.0.0.0/8"
    assert "zoneTransfer" not in sent["b.test"]
    assert [r for r in d._refused_zones if "allow_transfer" in r and "1 zone(s)" in r]


def test_query_access_expands_named_acls_too() -> None:
    from spatium_dns_agent.drivers.technitium import _query_access

    acls = {"office": [("10.0.0.0/8", False)]}
    assert _query_access(["office"], acls) == ("UseSpecifiedNetworkACL", ["10.0.0.0/8"])
    assert _query_access(["office"]) is None  # undefined here
    assert _query_access(["key k1"], acls) is None  # a key means nothing to a query ACL


@pytest.mark.parametrize(
    ("elements", "expected"),
    [
        # BIND compiles ``none`` as ``!any``: it denies everyone, so nothing
        # after it can grant.
        (["none", "10.0.0.0/8"], ("UseSpecifiedNetworkACL", ["!0.0.0.0/0", "!::/0"])),
        (
            ["10.0.0.0/8", "none", "192.0.2.0/24"],
            ("UseSpecifiedNetworkACL", ["10.0.0.0/8", "!0.0.0.0/0", "!::/0"]),
        ),
        # ``!none`` is ``any``.
        (["!none"], ("Allow", [])),
        (
            ["!10.1.0.0/16", "!none"],
            ("UseSpecifiedNetworkACL", ["!10.1.0.0/16", "0.0.0.0/0", "::/0"]),
        ),
    ],
)
def test_none_is_a_deny_all_match_as_in_bind(elements: list[str], expected: Any) -> None:
    from spatium_dns_agent.drivers.technitium import _query_access

    assert _query_access(elements) == expected


def test_none_before_a_key_denies_and_after_it_is_harmless() -> None:
    from spatium_dns_agent.drivers.technitium import _transfer_access

    # Nothing after ``none`` is reachable, the key included: deny everyone.
    mode, acl, _, _ = _transfer_access(["none", "key k1"], ["k1"])
    assert (mode, acl) == ("UseSpecifiedNetworkACL", ["!0.0.0.0/0", "!::/0"])
    assert _transfer_access(["key k1", "none"], ["k1"]) == ("Allow", [], ["k1"], [])


def test_an_ipv4_mapped_prefix_is_refused() -> None:
    from spatium_dns_agent.drivers.technitium import _transfer_access

    # Technitium matches a mapped client as IPv4, so this exclusion would never fire.
    assert _transfer_access(["!::ffff:10.1.0.0/112", "any"], []) is None


# Secondary TSIG


def _secondary_calls(
    tmp_path: Path, bundle: dict[str, Any], responder: Any = None, owned: list[str] | None = None
):
    d = TechnitiumDriver(state_dir=tmp_path)
    if owned is not None:
        # Zones this agent put on the daemon earlier (#1775).
        (tmp_path / "technitium-managed-zones.json").write_text(json.dumps(owned))
    _seed_token(d)
    d.daemon_running = lambda: True  # type: ignore[method-assign]
    d._wait_for_api_up = lambda **_: None  # type: ignore[method-assign]
    calls = _install_fake_request(
        d, responder or (lambda *_: {"status": "ok", "response": {"records": []}})
    )
    d.render(bundle)
    d.validate()
    d.swap_and_reload()
    return d, calls


_MASTER_KEY = {"name": "spatium-primary-grp", "secret": "c2VjcmV0", "algorithm": "hmac-sha256"}


def test_a_secondary_is_created_with_its_masters_transfer_key(tmp_path: Path) -> None:
    sec = {**_zone("s.test", "secondary"), "masters_tsig_key": "spatium-primary-grp"}
    stub = {**_zone("t.test", "stub"), "masters_tsig_key": "spatium-primary-grp"}
    _, calls = _secondary_calls(
        tmp_path,
        {"zones": [sec, stub], "options": {}, "tsig_keys": [_MASTER_KEY]},
    )
    created = {c[3]["zone"]: c[3] for c in calls if c[2] == "zones/create"}
    assert created["s.test"]["tsigKeyName"] == "spatium-primary-grp"
    # A Stub transfers nothing, and Technitium takes no key for one.
    assert "tsigKeyName" not in created["t.test"]
    # The key is installed before the zone refers to it.
    keys_call = next(c for c in calls if c[2] == "settings/set" and "tsigKeys" in c[3])
    assert "spatium-primary-grp|c2VjcmV0|hmac-sha256" in keys_call[3]["tsigKeys"]
    assert calls.index(keys_call) < calls.index(
        next(c for c in calls if c[2] == "zones/create")
    )


def test_an_existing_secondary_gets_the_key_through_options(tmp_path: Path) -> None:
    sec = {**_zone("s.test", "secondary"), "masters_tsig_key": "spatium-primary-grp"}

    def respond(path: str, params: dict[str, Any], n: int) -> dict[str, Any]:
        if path == "zones/create":
            return {"status": "error", "errorMessage": "Zone already exists: s.test"}
        return {"status": "ok", "response": {"records": []}}

    _, calls = _secondary_calls(
        tmp_path,
        {"zones": [sec], "options": {}, "tsig_keys": [_MASTER_KEY]},
        respond,
        owned=["s.test"],
    )
    reapply = [
        c[3]
        for c in calls
        if c[2] == "zones/options/set" and "primaryNameServerAddresses" in c[3]
    ]
    assert reapply[0]["primaryZoneTransferTsigKeyName"] == "spatium-primary-grp"


def test_a_secondary_without_a_managed_master_sends_no_key(tmp_path: Path) -> None:
    _, calls = _secondary_calls(
        tmp_path,
        {"zones": [_zone("s.test", "secondary")], "options": {}, "tsig_keys": []},
    )
    create = next(c[3] for c in calls if c[2] == "zones/create")
    assert "tsigKeyName" not in create


def test_a_transfer_key_the_daemon_cannot_install_is_not_sent(tmp_path: Path) -> None:
    sec = {**_zone("s.test", "secondary"), "masters_tsig_key": "weird"}
    bad = {"name": "weird", "secret": "s", "algorithm": "hmac-sha3"}
    d, calls = _secondary_calls(
        tmp_path,
        {"zones": [sec], "options": {}, "tsig_keys": [bad]},
    )
    assert "tsigKeyName" not in next(c[3] for c in calls if c[2] == "zones/create")
    assert any("weird" in r and "hmac-sha3" in r for r in d._refused_zones)
    # ...and the unsigned secondary is reported, not left to expire quietly.
    assert any("s.test" in r and "refused" in r for r in d._refused_zones)


def test_a_secondary_whose_master_shares_no_key_is_an_apply_failure(tmp_path: Path) -> None:
    """The control plane names no key when the master's group shares none with
    this one (it never ships another group's secret, #1765); the agent says the
    transfer will be refused rather than reporting success."""
    sec = {**_zone("s.test", "secondary"), "masters_tsig_unresolved": True}
    d, calls = _secondary_calls(tmp_path, {"zones": [sec], "options": {}, "tsig_keys": []})
    assert "tsigKeyName" not in next(c[3] for c in calls if c[2] == "zones/create")
    assert any("s.test" in r and "no key it grants" in r for r in d._refused_zones)


# TSIG algorithms


@pytest.mark.parametrize("algorithm", ["hmac-sha384-192", "hmac-sha512-256"])
def test_every_algorithm_technitium_accepts_is_installed(tmp_path: Path, algorithm: str) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(d, lambda *_: {"status": "ok"})
    d._sync_tsig_keys("t", [{"name": "k", "secret": "s", "algorithm": algorithm}])
    assert calls[-1][3]["tsigKeys"] == f"k|s|{algorithm}"


def test_hmac_sha224_is_not_installed_or_pinned_and_is_reported(tmp_path: Path) -> None:
    """#1858: Technitium has no HMAC-SHA224 (BADKEY on every signed request)."""
    keys = [
        {"name": "k224", "secret": "s", "algorithm": "hmac-sha224"},
        {"name": "k256", "secret": "s", "algorithm": "hmac-sha256"},
    ]
    d, calls = _secondary_calls(
        tmp_path,
        {"zones": [_zone("a.test")], "options": {"allow_transfer": ["any"]}, "tsig_keys": keys},
    )
    installed = next(c[3]["tsigKeys"] for c in calls if c[2] == "settings/set" and "tsigKeys" in c[3])
    assert installed == "k256|s|hmac-sha256"
    pinned = next(
        c[3]["zoneTransferTsigKeyNames"]
        for c in calls
        if c[2] == "zones/options/set" and "zoneTransferTsigKeyNames" in c[3]
    )
    assert pinned == "k256"
    assert any("k224" in r and "hmac-sha224" in r for r in d._refused_zones)


def test_a_skipped_key_is_an_apply_failure_and_is_not_pinned(tmp_path: Path) -> None:
    keys = [
        {"name": "bad", "secret": "s", "algorithm": "hmac-sha3"},
        {"name": "good", "secret": "s", "algorithm": "hmac-sha256"},
    ]
    d, calls = _secondary_calls(
        tmp_path,
        {"zones": [_zone("a.test")], "options": {"allow_transfer": ["any"]}, "tsig_keys": keys},
    )
    pinned = next(
        c[3]["zoneTransferTsigKeyNames"] for c in calls if c[2] == "zones/options/set"
        and "zoneTransferTsigKeyNames" in c[3]
    )
    assert pinned == "good"
    assert any("bad" in r and "hmac-sha3" in r for r in d._refused_zones)


# ── #1759: one target rule for every name-valued type ───────────────────

_NAME_PARAM = {
    "CNAME": "cname",
    "DNAME": "dname",
    "NS": "nameServer",
    "PTR": "ptrName",
    "MX": "exchange",
    "SRV": "target",
}
_NAME_CASES = [
    ("web", "web.up.test"),
    ("web.sub", "web.sub.up.test"),
    ("web.example.net.", "web.example.net"),
    ("localhost.", "localhost"),
    ("@", "up.test"),
    (".", "."),
]


@pytest.mark.parametrize("rtype", sorted(_NAME_PARAM))
@pytest.mark.parametrize(("value", "sent"), _NAME_CASES)
def test_name_targets_follow_the_zone_file_rule(rtype: str, value: str, sent: str) -> None:
    got = _record_params(rtype, value, {"priority": 10, "weight": 1, "port": 1}, None, "up.test")
    assert got[_NAME_PARAM[rtype]] == sent


@pytest.mark.parametrize(
    ("value", "sent"),
    [
        ('100 10 "S" "SIP+D2U" "" _sip._udp', "_sip._udp.up.test"),
        ('100 10 "S" "SIP+D2U" "" _sip._udp.example.net.', "_sip._udp.example.net"),
        ('100 10 "S" "SIP+D2U" "" @', "up.test"),
        ('100 10 "" "" "!^.*$!x!" .', "."),
    ],
)
def test_naptr_replacement_follows_the_rule(value: str, sent: str) -> None:
    got = _record_params("NAPTR", value, {}, None, "up.test")
    assert got["naptrReplacement"] == sent


def test_a_bundle_without_the_marker_keeps_the_absolute_reading() -> None:
    # No ``name_target_rule``: a dot-less target is absolute, as the renderer
    # that wrote the bundle meant.
    assert _record_params("CNAME", "web", {}, None, None) == {"cname": "web"}
    assert _record_params("MX", "mail.example.net", {}, None, None)["exchange"] == "mail.example.net"


def test_read_back_root_compares_equal_to_a_root_target() -> None:
    sent = _record_params("MX", ".", {"priority": 0}, None, "up.test")
    back = _normalize_rdata("MX", {"exchange": ".", "preference": 0})
    assert sent["exchange"] == back["exchange"] == "."
    naptr = _normalize_rdata("NAPTR", {"order": 1, "preference": 1, "replacement": "Web.Example.Net"})
    assert naptr["naptrReplacement"] == "web.example.net"


def _render_cname(tmp_path: Path, value: str, bundle_extra: dict[str, Any]) -> str:
    import json

    d = TechnitiumDriver(state_dir=tmp_path)
    d.render(
        {
            "zones": [
                {
                    "name": "up.test.",
                    "type": "primary",
                    "ttl": 3600,
                    "records": [{"name": "www", "type": "CNAME", "value": value, "ttl": 300}],
                }
            ],
            **bundle_extra,
        }
    )
    payload = json.loads((tmp_path / "rendered.new" / "zones.json").read_text())
    (rec,) = [r for r in payload[0]["records"] if r["type"] == "CNAME"]
    return str(rec["cname"])


def test_replaying_a_pre_1759_bundle_keeps_a_dotless_cname_absolute(tmp_path: Path) -> None:
    # A bundle cached by a #1513 control plane has the SVCB marker and not the
    # new one: its CNAME targets keep the reading they were rendered with.
    assert _render_cname(tmp_path, "web", {}) == "web"
    assert _render_cname(tmp_path, "web", {"svcb_target_rule": SVCB_TARGET_RULE_ZONE_FILE}) == "web"
    assert (
        _render_cname(tmp_path, "web", {"name_target_rule": NAME_TARGET_RULE_ZONE_FILE})
        == "web.up.test"
    )


def test_record_ops_follow_the_name_rule_of_the_applied_bundle(tmp_path: Path) -> None:
    def _op_target(extra: dict[str, Any]) -> str:
        d = TechnitiumDriver(state_dir=tmp_path)
        _seed_token(d)
        d.render({"zones": [], **extra})
        calls = _install_fake_request(d, lambda *_: {"status": "ok"})
        d.apply_record_op(
            {
                "zone_name": "up.test.",
                "op": "create",
                "record": {"name": "www", "type": "CNAME", "value": "web", "ttl": 300},
            }
        )
        return str(calls[-1][3]["cname"])

    assert _op_target({}) == "web"
    assert _op_target({"name_target_rule": NAME_TARGET_RULE_ZONE_FILE}) == "web.up.test"


def test_render_reads_the_name_rule_from_the_bundle(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    d.render({"zones": [], "name_target_rule": NAME_TARGET_RULE_ZONE_FILE})
    assert d._name_zone_file_targets
    d.render({"zones": []})
    assert not d._name_zone_file_targets


@pytest.mark.parametrize(
    "message",
    [
        "Cannot add record: CNAME record already exists for the same name.",
        # What a PRIMARY zone really answers (AuthZone.cs:135/145
        # ``TrySetRecords``, v15.4.0); note it has no "already exists" at all.
        "Cannot add record: a CNAME record cannot exists with other record types for the same name.",
        # A different CNAME at the name: reconcile only adds what the server
        # lacks, so this answer cannot mean ours is already there.
        "Record already exists. Use overwrite option if you wish to overwrite existing record.",
    ],
)
def test_reconcile_add_conflict_is_an_apply_failure(tmp_path: Path, message: str) -> None:
    """#1770: the conflict refusal must be recorded as an apply failure."""
    d = TechnitiumDriver(state_dir=tmp_path)

    def responder(path, params, n):
        if path == "zones/records/get":
            return {"status": "ok", "response": {"records": []}}
        if path == "zones/records/add":
            return {"status": "error", "errorMessage": message}
        return {"status": "ok"}

    _install_fake_request(d, responder)
    d._apply_failures = []
    d._reconcile_zones(
        "t",
        [{"zone": "z.test", "type": "Primary", "records": [
            {"domain": "www.z.test", "type": "CNAME", "ttl": 300, "cname": "t.z.test"}]}],
    )
    assert len(d._apply_failures) == 1, d._apply_failures
    assert message.rstrip(".") in d._apply_failures[0]


def _fwd_noop_daemon(add_error: str):
    """Live apex holds one stale upstream; every FWD add answers ``add_error``."""

    def responder(path, params, n):
        if path == "zones/records/get":
            return {"status": "ok", "response": {"records": [
                {"name": "f.test", "type": "FWD",
                 "rData": {"protocol": "Udp", "forwarder": "192.0.2.9", "priority": 0}}]}}
        if path == "zones/records/add":
            return {"status": "error", "errorMessage": add_error}
        return {"status": "ok"}

    return responder


def test_forwarder_add_exact_noop_counts_as_applied(tmp_path: Path) -> None:
    """#1770 x #1764: Technitium's exact "record already exists" says the
    upstream is in, so it must not hold back the stale delete or read as a
    refused forwarder change."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(
        d, _fwd_noop_daemon("Cannot add record: record already exists.")
    )
    d._apply_failures = []
    d._sync_forwarder_records("t", "f.test", [("192.0.2.53", "Udp", 0)], None)
    deletes = [c[3] for c in calls if c[2] == "zones/records/delete"]
    assert [x["forwarder"] for x in deletes] == ["192.0.2.9"]
    assert d._apply_failures == []


def test_forwarder_add_conflict_refusal_keeps_the_old_upstream(tmp_path: Path) -> None:
    """The overwrite-option answer is not in the no-op set: still refused, so
    the old upstream stays (#1647) and the failure is noted."""
    d = TechnitiumDriver(state_dir=tmp_path)
    calls = _install_fake_request(
        d,
        _fwd_noop_daemon(
            "Record already exists. Use overwrite option if you wish to "
            "overwrite existing record."
        ),
    )
    d._apply_failures = []
    d._sync_forwarder_records("t", "f.test", [("192.0.2.53", "Udp", 0)], None)
    assert not [c for c in calls if c[2] == "zones/records/delete"]
    assert any("overwrite option" in f for f in d._apply_failures)


def test_forwarder_stale_delete_of_a_gone_record_is_not_a_failure(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)

    def responder(path, params, n):
        if path == "zones/records/get":
            return {"status": "ok", "response": {"records": [
                {"name": "f.test", "type": "FWD",
                 "rData": {"protocol": "Udp", "forwarder": "192.0.2.9", "priority": 0}}]}}
        if path == "zones/records/delete":
            return {"status": "error",
                    "errorMessage": "Cannot delete record: no such record exists."}
        return {"status": "ok"}

    _install_fake_request(d, responder)
    d._apply_failures = []
    d._sync_forwarder_records("t", "f.test", [("192.0.2.53", "Udp", 0)], None)
    assert d._apply_failures == []


def test_blocking_payload_keeps_a_name_another_list_blocks_and_a_feed_excepts() -> None:
    """#2123 / #2124: the control plane ships only the feed carve-outs no
    other list blocks (``c.feed.test``). The operator's ``x.example.test``,
    which an AdGuard-style feed ``@@``-excepts, is NOT in the exceptions, so
    it stays in the blocked set and out of the allowed one."""
    out = _blocking_payload(
        _bl(
            [
                {"domain": "x.example.test", "action": "block", "block_mode": "nxdomain"},
                {
                    "domain": "feed.test",
                    "action": "block",
                    "block_mode": "nxdomain",
                    "is_wildcard": True,
                },
            ],
            ["c.feed.test"],
        )
    )
    assert "x.example.test" in out["blocked"]
    assert out["allowed"] == ["c.feed.test"]


@pytest.mark.parametrize(
    ("refuse", "expected"),
    [
        ("delete", {"not_added": {}, "not_removed": {"blocked": 2, "allowed": 1}, "unread": []}),
        ("import", {"not_added": {"blocked": 1}, "not_removed": {"blocked": 2}, "unread": []}),
        ("export", {"not_added": {}, "not_removed": {}, "unread": ["blocked", "allowed"]}),
    ],
)
def test_apply_blocking_does_not_log_applied_for_a_refused_change(
    tmp_path: Path, refuse: str, expected: dict
) -> None:
    """The bundle's counts are what was wanted, not what the daemon holds, so
    they are not logged as applied when the daemon refused a step (#5924)."""
    d = TechnitiumDriver(state_dir=tmp_path)
    live = {"blocked": "keep.test\ngone1.test\ngone2.test\n", "allowed": "gone.test\n"}

    def responder(path, params, n):
        kind, _, op = path.partition("/")
        if op == refuse:
            return {"status": "error", "errorMessage": "Access was denied."}
        if op == "export":
            return live.get(kind, "")
        return {"status": "ok"}

    _install_fake_request(d, responder)
    with structlog.testing.capture_logs() as logs:
        d._apply_blocking(
            "t",
            {
                "enabled": True,
                "blocked": ["keep.test", "new.test"],
                "allowed": [],
                "blocking_type": "NxDomain",
            },
        )

    events = [e["event"] for e in logs]
    assert "technitium_blocking_applied" not in events
    [line] = [e for e in logs if e["event"] == "technitium_blocking_partly_applied"]
    assert line["log_level"] == "warning"
    assert {k: line[k] for k in expected} == expected
    assert (line["wanted_blocked"], line["wanted_allowed"]) == (2, 0)


def test_apply_blocking_reports_an_unreadable_set_on_the_server_row(tmp_path: Path) -> None:
    """With nothing to import and nothing readable, no call is refused but the
    daemon may still hold names that were unassigned: the apply is partial."""
    d = TechnitiumDriver(state_dir=tmp_path)

    def responder(path, params, n):
        if path.endswith("/export"):
            return {"status": "error", "errorMessage": "Access was denied."}
        return {"status": "ok"}

    _install_fake_request(d, responder)
    d._apply_failures = []
    d._apply_blocking("t", {"enabled": True, "blocked": [], "allowed": []})

    assert d._apply_failures == [
        "blocking blocked export (no name was removed): Access was denied.",
        "blocking allowed export (no name was removed): Access was denied.",
    ]


def test_apply_blocking_logs_applied_when_every_step_is_taken(tmp_path: Path) -> None:
    d = TechnitiumDriver(state_dir=tmp_path)
    _install_fake_request(d, _blocking_responder({"blocked": "gone.test\n"}))
    with structlog.testing.capture_logs() as logs:
        d._apply_blocking("t", {"enabled": True, "blocked": ["new.test"]})

    events = [e["event"] for e in logs]
    assert "technitium_blocking_partly_applied" not in events
    assert "technitium_blocking_applied" in events
