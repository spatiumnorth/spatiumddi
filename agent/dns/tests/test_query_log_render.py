"""BIND9 agent query / response / RPZ logging block (issues #699, #914, #2249).

This renderer — not the control-plane Jinja template — is what every
agent-managed BIND9 server actually runs, and the two have drifted:
the template routed the ``rpz`` categories from #699 and this file never
did, so a policy rewrite was logged to a category pointing nowhere and
the whole per-client blocklist attribution reported nothing on the only
path that ships it. That is the "settable, stored, never rendered" class
of bug the ``allow_transfer`` (#734) and ``forward_policy`` (#899)
findings belong to, and the reason these assertions are on the RENDERED
config rather than on the stored options.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from spatium_dns_agent.drivers.bind9 import (
    _render_logging_block,
    _render_query_log_option,
    _render_response_log_option,
)


def test_logging_off_renders_only_the_transfer_categories() -> None:
    """Zone-transfer lines are collected whether or not queries are (#4495),
    so the channel exists; but a ``queries`` category must not, or named
    switches query logging on at start."""
    for opts in ({}, {"query_log_enabled": False}):
        out = _render_logging_block(opts)
        assert "channel queries_channel" in out
        assert "category xfer-out { queries_channel;" in out
        assert "category security { queries_channel;" in out
        assert "category queries" not in out
        assert "query-errors" not in out
        assert "rpz" not in out
        assert out.rstrip().endswith("};")
    assert _render_response_log_option({"response_log_enabled": True}) == ""
    assert _render_query_log_option({}) == ""
    assert _render_query_log_option({"query_log_enabled": False}) == ""


def test_query_logging_renders_an_explicit_querylog() -> None:
    """The marker the runtime sync reads back (#2249), and what makes a
    fresh named start with query logging on without leaning on BIND's
    category-based defaulting."""
    assert _render_query_log_option({"query_log_enabled": True}) == "    querylog yes;\n"


def test_query_logging_routes_the_rpz_categories() -> None:
    """named logs a rewrite to ``rpz``, never to ``queries``.

    Without both lines the hit goes to a category with no channel and
    the attribution feature silently records nothing. PASSTHRU has its
    own category, so its absence would leave the exception half dark and
    the ``policy != PASSTHRU`` filters unreachable.
    """
    out = _render_logging_block({"query_log_enabled": True})
    assert "category queries { queries_channel; };" in out
    assert "category query-errors { queries_channel; };" in out
    assert "category rpz { queries_channel; };" in out
    assert "category rpz-passthru { queries_channel; };" in out
    assert "category xfer-out { queries_channel;" in out
    assert out.rstrip().endswith("};")


def test_response_logging_needs_both_switches() -> None:
    """The category says WHERE the lines go; ``responselog`` says whether
    named emits them at all. Rendering one without the other gives the
    operator a toggle that changes named.conf and produces no data."""
    opts = {"query_log_enabled": True, "response_log_enabled": True}
    assert "category responses { queries_channel; };" in _render_logging_block(opts)
    assert _render_response_log_option(opts) == "    responselog yes;\n"


def test_response_logging_is_off_by_default() -> None:
    out = _render_logging_block({"query_log_enabled": True})
    assert "category responses" not in out
    assert _render_response_log_option({"query_log_enabled": True}) == ""


def test_response_logging_alone_renders_nothing() -> None:
    """The responses ride ``queries_channel``, which only exists inside
    the query-log block — so this combination has nowhere to write. The
    control plane 422s it; the renderer is the second line of defence."""
    opts = {"query_log_enabled": False, "response_log_enabled": True}
    assert "category responses" not in _render_logging_block(opts)
    assert _render_response_log_option(opts) == ""


# ── Runtime state, not just the file (issue #914) ─────────────────────


def _driver(tmp_path, conf_text: str):
    from spatium_dns_agent.drivers.bind9 import Bind9Driver

    driver = Bind9Driver(state_dir=tmp_path)
    rendered = tmp_path / driver.rendered_dir_name
    rendered.mkdir(parents=True, exist_ok=True)
    (rendered / "named.conf").write_text(conf_text)
    return driver


def _fake_rndc(monkeypatch, rc: int = 0, stderr: str = "") -> list[list[str]]:
    import subprocess

    calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):  # type: ignore[no-untyped-def]
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, rc, "", stderr)

    monkeypatch.setattr(subprocess, "run", fake_run)
    return calls


def test_reconfig_asserts_query_logging_on(tmp_path, monkeypatch) -> None:
    """``rndc reconfig`` does not apply query logging either (#2249).

    Verified against BIND 9.20.29: a named started with query logging off
    stays off after a reconfig that adds the ``queries`` category, with or
    without ``querylog yes;``. #914 believed query logging followed its
    category on reload; it only does at startup. Without this call the
    DNS Queries tab stays empty until named restarts, and with response
    logging on every response line is dropped as an orphan.
    """
    calls = _fake_rndc(monkeypatch)
    driver = _driver(tmp_path, "options {\n    querylog yes;\n};\n")
    driver._sync_logging_runtime(["rndc"])
    assert calls == [["rndc", "querylog", "on"], ["rndc", "responselog", "off"]]


def test_reconfig_asserts_query_logging_off(tmp_path, monkeypatch) -> None:
    """And the other direction: a named started with query logging on keeps
    logging after a reconfig that removes it, until told otherwise."""
    calls = _fake_rndc(monkeypatch)
    driver = _driver(tmp_path, "options {\n    recursion yes;\n};\n")
    driver._sync_logging_runtime(["rndc"])
    assert calls == [["rndc", "querylog", "off"], ["rndc", "responselog", "off"]]


def test_responselog_is_not_mistaken_for_querylog(tmp_path, monkeypatch) -> None:
    """The two markers are read independently and anchored to a statement,
    so neither one's presence turns the other on."""
    calls = _fake_rndc(monkeypatch)
    driver = _driver(tmp_path, "options {\n    responselog yes;\n};\n")
    driver._sync_logging_runtime(["rndc"])
    assert ["rndc", "querylog", "off"] in calls
    assert ["rndc", "responselog", "on"] in calls


def test_markers_only_match_a_statement(tmp_path, monkeypatch) -> None:
    """A commented-out statement, or a zone whose name happens to be
    ``querylog``, is not the switch: only a real statement turns it on."""
    calls = _fake_rndc(monkeypatch)
    conf = (
        "options {\n"
        "    // querylog yes;\n"
        "    # responselog yes;\n"
        "};\n"
        'zone "querylog" { type primary; file "querylog yes;"; };\n'
        'zone "responselog.example" { type primary; file "x.db"; };\n'
    )
    driver = _driver(tmp_path, conf)
    driver._sync_logging_runtime(["rndc"])
    assert calls == [["rndc", "querylog", "off"], ["rndc", "responselog", "off"]]


def test_reconfig_asserts_response_logging_on(tmp_path, monkeypatch) -> None:
    """``rndc reconfig`` does not apply ``responselog``.

    Verified against BIND 9.20.26: the swapped-in config said
    ``responselog yes;``, the reconfig succeeded, and ``rndc status``
    still reported OFF. Without this call the operator gets a toggle
    that rewrites named.conf, validates, reloads — and logs nothing
    until the daemon next restarts.
    """
    calls = _fake_rndc(monkeypatch)
    driver = _driver(tmp_path, "options {\n    querylog yes;\n    responselog yes;\n};\n")
    driver._sync_logging_runtime(["rndc"])
    assert calls == [["rndc", "querylog", "on"], ["rndc", "responselog", "on"]]


def test_logging_sync_survives_an_old_named(tmp_path, monkeypatch) -> None:
    """A named with no ``responselog`` command is a legitimate reason to
    fail here, and the config-file value still applies at the next
    restart — so it warns rather than raising and aborting the apply."""
    calls = _fake_rndc(monkeypatch, rc=1, stderr="unknown command")
    driver = _driver(tmp_path, "options {\n    responselog yes;\n};\n")
    driver._sync_logging_runtime(["rndc"])  # must not raise
    assert len(calls) == 2, "a failed querylog must not stop the responselog call"


# ── Zone-transfer lines (issue #4495) ─────────────────────────────────


def test_transfer_channel_is_the_file_the_shipper_tails() -> None:
    """The shipper reads DEFAULT_QUERY_LOG_PATH; a channel writing anywhere
    else would collect transfers into a file nobody ships."""
    from spatium_dns_agent.drivers.bind9 import _QUERY_LOG_FILE
    from spatium_dns_agent.query_log_shipper import DEFAULT_QUERY_LOG_PATH

    assert _QUERY_LOG_FILE == DEFAULT_QUERY_LOG_PATH
    assert f'file "{_QUERY_LOG_FILE}"' in _render_logging_block({})


def test_transfer_categories_keep_the_default_destinations() -> None:
    """Before this the lines went to named's own destinations; routing them to
    the shipped file must not take them away from stderr / syslog."""
    out = _render_logging_block({})
    for cat in ("xfer-out", "security"):
        line = next(ln for ln in out.splitlines() if f"category {cat} " in ln)
        for dest in ("queries_channel", "default_syslog", "default_stderr"):
            assert dest in line


def test_shipper_ships_a_transfer_line_with_query_logging_off(tmp_path, agent_cfg) -> None:
    """The file is tailed whether or not queries are logged, so a transfer
    line reaches the batch the control plane parses."""
    from spatium_dns_agent.query_log_shipper import QueryLogShipper

    log = tmp_path / "queries.log"
    log.write_text("")
    qs = QueryLogShipper(agent_cfg, ["tok"], path=str(log))
    assert qs._open()
    line = (
        "10-Dec-2026 10:00:01.123 security: error: client @0x7f 192.0.2.9#40000 "
        "(example.com): zone transfer 'example.com/AXFR/IN' denied"
    )
    with log.open("a") as fh:
        fh.write(line + "\n")
    qs._read_available()
    assert qs._buffer == [line]


# Lines captured from a real BIND 9.20 named (see the fixture), not written
# from the docs: what the shipper drops and keeps decides what reaches the spool.
_REAL = Path(__file__).parent / "fixtures" / "bind9_xfer_real_4495.log"


def test_shipper_drops_denied_queries_but_keeps_transfer_lines(tmp_path, agent_cfg) -> None:
    """``security`` carries every denied query; on a scanned resolver that would
    flood the buffer and the outage spool with lines nobody reads (#4495)."""
    from spatium_dns_agent.query_log_shipper import is_security_noise

    noise = [
        "10-Dec-2026 16:20:42.805 security: info: client @0x7f33 172.31.77.12#33479 "
        "(example.com): query 'example.com/A/IN' denied",
        "10-Dec-2026 16:20:43.805 security: info: client @0x7f33 172.31.77.12#33480 "
        "(example.com): query (cache) 'example.com/A/IN' denied",
        "10-Dec-2026 16:19:49.189 security: error: client @0x7f9f 172.31.77.12#40638: "
        "request has invalid signature: TSIG xfer-key: tsig verify failure (BADSIG)",
    ]
    wanted = [ln for ln in _REAL.read_text().splitlines() if "transfer" in ln]
    assert wanted and not any(is_security_noise(ln) for ln in wanted)
    assert all(is_security_noise(ln) for ln in noise)
    # A query line for a name that happens to say "denied" / "security" is kept.
    q = (
        "10-Dec-2026 10:00:00.000 queries: info: client @0x1 10.0.0.1#1 (x): "
        "query: security.example IN A +"
    )
    assert not is_security_noise(q)

    from spatium_dns_agent.query_log_shipper import QueryLogShipper as Q

    log = tmp_path / "queries.log"
    log.write_text("")
    qs = Q(agent_cfg, ["tok"], path=str(log))
    assert qs._open()
    with log.open("a") as fh:
        fh.write("\n".join([*noise, *wanted, q]) + "\n")
    qs._read_available()
    assert qs._buffer == [*wanted, q]


@pytest.mark.parametrize("name", ["x.security:.example.com", "security:.example.com", "security:"])
@pytest.mark.parametrize("stamp", ["22-Dec-2026 10:00:00.123 ", "2026-12-22T10:00:00.123Z ", ""])
@pytest.mark.parametrize("category", ["queries: info: ", "queries: ", ""])
def test_a_query_name_holding_the_category_word_is_kept(
    name: str, stamp: str, category: str
) -> None:
    """A name may hold ``security:``; only the category word marks a refusal."""
    from spatium_dns_agent.query_log_shipper import is_security_noise

    line = (
        f"{stamp}{category}client @0x7f1 192.0.2.7#53000 ({name}): query: {name} IN A + (192.0.2.1)"
    )
    assert not is_security_noise(line)
    for prefix in ("security: info: ", "security: "):
        assert is_security_noise(
            f"{stamp}{prefix}client @0x7f1 192.0.2.7#53000: message parsing failed"
        )
