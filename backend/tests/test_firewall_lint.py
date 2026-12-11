"""firewall_extra allowlist-grammar lint (#285 Phase 3d).

Pure-function tests for the linter's error/warning classification, plus a
write-path test proving the role-assignment PUT hard-422s on a dangerous
firewall_extra but lets a soft-warning one through (nft -c -f is the final
authority; grammar nits are advisory).
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.appliance import APPLIANCE_STATE_APPROVED, Appliance
from app.models.auth import User
from app.services.appliance.firewall_lint import (
    errors,
    lint_firewall_extra,
    sanitize_firewall_extra,
    warnings,
)


def _sev(text: str) -> tuple[set[str], set[str]]:
    f = lint_firewall_extra(text)
    return (
        {x.message for x in errors(f)},
        {x.message for x in warnings(f)},
    )


def test_clean_rule_no_findings() -> None:
    f = lint_firewall_extra('ip saddr { 10.0.0.0/8 } tcp dport 9090 accept comment "metrics"')
    assert f == []


def test_blank_and_comment_lines_skipped() -> None:
    assert lint_firewall_extra("\n  \n# a comment\n") == []


def test_drop_22_is_error() -> None:
    errs, _ = _sev("ip saddr { 10.0.0.0/8 } tcp dport 22 drop")
    assert any("port 22" in m for m in errs)


def test_drop_other_port_ok() -> None:
    errs, _ = _sev("ip saddr { 10.0.0.0/8 } tcp dport 23 drop")
    assert errs == set()


def test_forbidden_char_is_error() -> None:
    for ch in (";", "`", "$", "|", "&", "\\"):
        errs, _ = _sev(f"ip saddr {{ 10.0.0.0/8 }} tcp dport 80 accept {ch} echo hi")
        assert any("forbidden character" in m for m in errs), ch


def test_unbalanced_braces_is_error() -> None:
    errs, _ = _sev("ip saddr { 10.0.0.0/8 tcp dport 80 accept")
    assert any("unbalanced braces" in m for m in errs)


def test_braces_inside_comment_not_counted() -> None:
    # PR #350 review (Copilot): the brace-balance check must run on the
    # comment-stripped portion — nft allows literal { } inside a quoted
    # comment, so a balanced rule whose comment text carries a brace must
    # NOT false-reject as "unbalanced braces".
    errs, _ = _sev('ip saddr { 10.0.0.0/8 } tcp dport 80 accept comment "burst {only}"')
    assert not any("unbalanced braces" in m for m in errs)
    # A genuinely unbalanced comment (single brace) is still fine — the rule
    # body is balanced and comment text isn't scanned.
    errs2, _ = _sev('ip saddr { 10.0.0.0/8 } tcp dport 80 accept comment "open {"')
    assert not any("unbalanced braces" in m for m in errs2)


def test_missing_saddr_is_warning() -> None:
    errs, warns = _sev("tcp dport 80 accept")
    assert errs == set()
    assert any("scope a source" in m for m in warns)


def test_missing_action_is_warning() -> None:
    _, warns = _sev("ip saddr { 10.0.0.0/8 } tcp dport 80")
    assert any("no accept/drop/reject action" in m for m in warns)


def test_dport_on_icmp_is_warning() -> None:
    _, warns = _sev("ip saddr { 10.0.0.0/8 } icmp dport 80 accept")
    assert any("icmp" in m for m in warns)


def test_v6_in_ip_saddr_is_error() -> None:
    errs, _ = _sev("ip saddr { 2001:db8::/64 } tcp dport 80 accept")
    assert any("v6 address in an ip match" in m for m in errs)


def test_invalid_cidr_is_error() -> None:
    errs, _ = _sev("ip saddr { 10.0.0.0/99 } tcp dport 80 accept")
    assert any("invalid saddr" in m for m in errs)


def test_unquoted_comment_is_warning() -> None:
    _, warns = _sev("ip saddr { 10.0.0.0/8 } tcp dport 80 accept comment bare")
    assert any("double-quoted" in m for m in warns)


def test_quoted_comment_with_parens_ok() -> None:
    # Parens live inside the quoted comment value → not metachar-scanned.
    f = lint_firewall_extra('ip saddr { 10.0.0.0/8 } tcp dport 80 accept comment "web (prod)"')
    assert errors(f) == []


# ── #5478: lines nft refuses, text after a comment, wider port-22 check ──

_S = "ip saddr { 10.0.0.0/8 } "


@pytest.mark.parametrize(
    "line",
    [
        # the issue's three examples
        "tcp dport 99999 accept",
        "ip saddr { 10.0.0.300 } tcp dport 80 accept",
        _S + 'tcp dport 99 accept comment "x" ; tcp dport 23 accept',
        # ports
        _S + "tcp dport 0 accept",
        _S + "tcp dport 65536 accept",
        _S + "tcp dport 70000-70001 accept",
        _S + "tcp dport 100-50 accept",
        _S + "tcp dport { 80, 99999 } accept",
        _S + "tcp dport abc1 accept",
        _S + "tcp sport 99999 accept",
        # addresses
        "ip saddr { example.com } tcp dport 80 accept",
        "ip saddr example.com tcp dport 80 accept",
        "ip saddr 10.0.0.256 tcp dport 80 accept",
        "ip6 saddr { 2001:db8::/129 } tcp dport 80 accept",
        "ip6 saddr { 10.0.0.0/8 } tcp dport 80 accept",
        "ip saddr { 10.0.0.0/8, bogus } tcp dport 80 accept",
        _S + "ip daddr 300.1.1.1 tcp dport 80 accept",
        # braces / quotes
        "ip saddr { 10.0.0.0/8 tcp dport 80 accept",
        _S + "tcp dport 80 } accept",
        _S + 'tcp dport 80 accept comment "open',
        # text after the comment value
        _S + 'tcp dport 80 accept comment "x" tcp dport 23 accept',
        _S + 'tcp dport 80 accept comment "a" "b"',
        _S + 'tcp dport 80 accept comment "x" ; drop',
        _S + "tcp dport 80 accept comment two words",
        _S + "tcp dport 80 accept comment",
        # port 22 through reject / range / set / name
        _S + "tcp dport 22 reject",
        _S + "tcp dport 20-25 drop",
        _S + "tcp dport { 80, 20-25 } reject",
        _S + "tcp dport { 22, 80 } drop",
        _S + "tcp dport ssh drop",
        _S + "tcp dport 20 - 25 drop",
        _S + "tcp dport 22 reject with tcp reset",
        # named sets: none can be declared where these lines go (#5488)
        "ip saddr @trusted tcp dport 80 accept",
        "tcp dport @webports accept",
        "tcp dport . ip saddr @pairs accept",
        _S + "tcp dport @ssh_ports drop",
    ],
)
def test_refused_lines_are_errors(line: str) -> None:
    f = lint_firewall_extra(line)
    assert errors(f), line


_VALID_LINES = [
    'ip saddr { 10.0.0.0/8, 192.168.1.5, 172.16.0.0/12 } tcp dport { 80, 443, 8000-8100 } accept comment "web"',
    'ip6 saddr { 2001:db8::/32, ::1 } tcp dport 443 accept comment "v6; ok (prod) {x}"',
    "ip saddr 10.1.2.3 udp dport 53 accept",
    "ip saddr 10.1.2.3-10.1.2.9 tcp dport 1-65535 accept",
    "ip saddr 10.0.0.0/8 tcp dport 23 drop",
    "ip saddr 10.0.0.0/8 tcp dport 23 reject",
    "ip saddr 10.0.0.0/8 tcp dport 2200-2300 drop",
    "ip saddr 10.0.0.0/8 tcp sport 22 drop",
    "ip saddr 10.0.0.0/8 icmp type echo-request accept",
    # shapes the lint does not model must not be refused (#5478 review)
    "ip saddr . tcp dport { 10.0.0.1 . 80, 10.0.0.2 . 443 } accept",
    "tcp dport vmap { 80 : accept, 443 : accept }",
    "tcp dport 0x1f90 accept",
    "ct state established,related accept",
    'iifname { "eth1", "eth2" } accept',
    'ip saddr 10.9.0.0/16 log prefix "spatium x " accept',
    "ip saddr 10.0.0.0/8 tcp dport 8443 limit rate 10/second accept",
    "tcp dport 8443 reject with tcp reset",
    "ip6 saddr ::1 tcp dport 9100 accept",
    "ip6 saddr 2001:db8::1-2001:db8::9 tcp dport 80 accept",
    "meta l4proto { tcp, udp } accept",
    "tcp dport 2222 drop",
    "tcp dport 220 drop",
]


@pytest.mark.parametrize("line", _VALID_LINES)
def test_valid_lines_have_no_errors(line: str) -> None:
    assert errors(lint_firewall_extra(line)) == [], line


def test_comment_value_is_one_string_then_rest_is_checked() -> None:
    # A quoted value holding ';' and '"-free text is fine on its own...
    assert errors(lint_firewall_extra(_S + 'tcp dport 80 accept comment "a ; b"')) == []
    # ...but the statements after it are linted, not swallowed as comment.
    f = lint_firewall_extra(_S + 'tcp dport 80 accept comment "a" ; tcp dport 23 accept')
    assert any("forbidden character" in x.message for x in errors(f))


def test_sanitize_drops_only_nft_refused_lines() -> None:
    text = (
        "# keep me\n"
        + _S
        + "tcp dport 99999 accept\n"
        + _S
        + "tcp dport 80 accept\n"
        + "ip saddr 10.0.0.0/8 tcp dport 22 drop\n"  # dangerous but loadable: kept
    )
    out, dropped = sanitize_firewall_extra(text)
    assert [d.line for d in dropped] == [2]
    assert out == (
        "# keep me\n" + _S + "tcp dport 80 accept\n" + "ip saddr 10.0.0.0/8 tcp dport 22 drop\n"
    )
    # Refused on save but loadable by nft (port 0): kept when read back.
    zero = _S + "tcp dport 0 accept\n"
    assert sanitize_firewall_extra(zero) == (zero, [])
    clean = _S + "tcp dport 80 accept\n"
    assert sanitize_firewall_extra(clean) == (clean, [])
    assert sanitize_firewall_extra(None) == (None, [])


@pytest.mark.parametrize("line", _VALID_LINES)
def test_sanitize_keeps_every_valid_line(line: str) -> None:
    text = f"{line}\n"
    assert sanitize_firewall_extra(text) == (text, [])


def test_sanitize_keeps_a_host_name_nft_may_resolve() -> None:
    # Refused on save, but a stored one may load where the lookup gives one
    # address; only literal garbage (10.0.0.300) is dropped.
    keep = "ip saddr example.com tcp dport 80 accept\n"
    assert sanitize_firewall_extra(keep) == (keep, [])


def _nft_check_usable() -> bool:
    # A CI runner can carry the nft binary without CAP_NET_ADMIN, and then
    # `nft -c` fails with "Operation not permitted" on every input: a probe
    # with an empty table tells that apart from a refused line.
    if shutil.which("nft") is None:
        return False
    r = subprocess.run(
        ["nft", "-c", "-f", "-"],
        input="table inet probe {\n}\n",
        capture_output=True,
        text=True,
        check=False,
    )
    return r.returncode == 0


@pytest.mark.skipif(not _nft_check_usable(), reason="nft not installed or not permitted")
@pytest.mark.parametrize("line", _VALID_LINES)
def test_accepted_lines_pass_nft_check(line: str) -> None:
    # Every line the lint lets through as error-free must load in real nft.
    ruleset = (
        "table inet t {\n chain c {\n" f" type filter hook input priority 0;\n {line}\n }}\n}}\n"
    )
    r = subprocess.run(
        ["nft", "-c", "-f", "-"], input=ruleset, capture_output=True, text=True, check=False
    )
    assert r.returncode == 0, r.stderr


# ── Write-path (delta-only 422) ──────────────────────────────────────


async def _approved_appliance(db: AsyncSession) -> Appliance:
    der = os.urandom(32)
    a = Appliance(
        id=uuid.uuid4(),
        hostname=f"n-{uuid.uuid4().hex[:6]}",
        public_key_der=der,
        public_key_fingerprint=hashlib.sha256(der).hexdigest(),
        state=APPLIANCE_STATE_APPROVED,
        deployment_kind="appliance",
        appliance_variant="application",
    )
    db.add(a)
    await db.flush()
    return a


async def _superadmin(db: AsyncSession) -> dict:
    u = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@x.com",
        display_name="T",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(u)
    await db.flush()
    return {"Authorization": f"Bearer {create_access_token(str(u.id))}"}


async def test_write_path_rejects_dangerous_extra(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _superadmin(db_session)
    a = await _approved_appliance(db_session)
    await db_session.commit()
    r = await client.put(
        f"/api/v1/appliance/appliances/{a.id}/roles",
        headers=h,
        json={"firewall_extra": "ip saddr { 10.0.0.0/8 } tcp dport 22 drop"},
    )
    assert r.status_code == 422
    assert "firewall_extra rejected" in r.json()["detail"]


async def test_write_path_allows_soft_warning_extra(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    # Missing-saddr is advisory only — nft -c -f is the final authority, so a
    # plausibly-valid extra the grammar merely dislikes still saves.
    h = await _superadmin(db_session)
    a = await _approved_appliance(db_session)
    await db_session.commit()
    r = await client.put(
        f"/api/v1/appliance/appliances/{a.id}/roles",
        headers=h,
        json={"firewall_extra": 'tcp dport 9090 accept comment "metrics"'},
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(a)
    assert a.firewall_extra == 'tcp dport 9090 accept comment "metrics"'


async def test_write_path_rejects_nft_refused_and_comment_tail(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    h = await _superadmin(db_session)
    a = await _approved_appliance(db_session)
    await db_session.commit()
    for bad in (
        "tcp dport 99999 accept",
        'ip saddr { 10.0.0.0/8 } tcp dport 99 accept comment "x" ; tcp dport 23 accept',
        "ip saddr { 10.0.0.0/8 } tcp dport 20-25 reject",
    ):
        r = await client.put(
            f"/api/v1/appliance/appliances/{a.id}/roles", headers=h, json={"firewall_extra": bad}
        )
        assert r.status_code == 422, bad
    await db_session.refresh(a)
    assert a.firewall_extra is None


async def test_stored_refused_line_is_not_sent_to_the_node(db_session: AsyncSession) -> None:
    # A value stored before the stricter lint: the node must not receive the
    # line nft refuses (it would fail `nft -c` and be re-sent every heartbeat).
    from app.api.v1.appliance.supervisor import _build_role_assignment

    a = await _approved_appliance(db_session)
    good = "ip saddr { 10.0.0.0/8 } tcp dport 9090 accept"
    a.firewall_extra = f"tcp dport 99999 accept\n{good}\n"
    await db_session.flush()
    ra = await _build_role_assignment(db_session, a)
    assert ra.firewall_extra == f"{good}\n"
    assert a.firewall_extra.startswith("tcp dport 99999")  # stored text untouched


async def test_skipped_line_warning_is_logged_once_per_value(db_session: AsyncSession) -> None:
    from structlog.testing import capture_logs

    from app.api.v1.appliance.supervisor import _build_role_assignment

    a = await _approved_appliance(db_session)
    a.firewall_extra = "tcp dport 99999 accept\n"
    await db_session.flush()
    with capture_logs() as logs:
        for _ in range(3):
            await _build_role_assignment(db_session, a)
    assert [e["event"] for e in logs].count("firewall_extra_lines_skipped") == 1
    a.firewall_extra = "tcp dport 99998 accept\n"
    with capture_logs() as logs:
        await _build_role_assignment(db_session, a)
    assert [e["event"] for e in logs].count("firewall_extra_lines_skipped") == 1


def test_a_stored_named_set_line_is_dropped_from_the_node_body() -> None:
    # #5488 walk: `tcp dport @webports accept` saved with 200, then nft refused
    # the node's whole drop-in. A stored one now leaves the body; others stay.
    text = "ip saddr 10.0.0.0/8 tcp dport 80 accept\ntcp dport @webports accept\n"
    kept, dropped = sanitize_firewall_extra(text)
    assert kept == "ip saddr 10.0.0.0/8 tcp dport 80 accept\n"
    assert [f.line for f in dropped] == [2]
    assert "named set" in dropped[0].message


def test_a_log_only_line_is_a_warning_that_does_not_claim_nft_refuses_it() -> None:
    # nft loads `log prefix "x" counter` (seen on the #5488 walk); the warning
    # must not say it will be rejected at apply.
    f = lint_firewall_extra('ip saddr 10.0.0.0/8 log prefix "fw x " counter')
    assert errors(f) == []
    msg = next(x.message for x in f if "no accept/drop/reject" in x.message)
    assert "reject this at apply" not in msg
    assert not any(x.nft_refuses for x in f)
