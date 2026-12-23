"""Query-log sampling at the agent with exact counters (#4730)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from spatium_dns_agent.cache import save_config
from spatium_dns_agent.config import AgentConfig
from spatium_dns_agent.query_log_sampler import OTHER, QueryLogSampler
from spatium_dns_agent.query_log_shipper import QueryLogShipper


def q(
    i: int, qtype: str = "A", client: str = "192.0.2.5", name: str | None = None
) -> str:
    name = name or f"host{i}.example.com"
    return (
        f"25-Apr-2026 16:30:01.123 queries: info: client @0x7f {client}#{40000 + i} "
        f"({name}): query: {name} IN {qtype} +E(0)K (10.0.0.1)"
    )


def r(
    i: int, rcode: str = "NOERROR", client: str = "192.0.2.5", name: str | None = None
) -> str:
    name = name or f"host{i}.example.com"
    return (
        f"25-Apr-2026 16:30:01.124 responses: info: client @0x7f {client}#{40000 + i} "
        f"({name}): view internal: response: {name} IN A {rcode} 1 1 2 +E(0)K (10.0.0.1)"
    )


def run(s: QueryLogSampler, lines: list[str]) -> list[tuple[str, bool]]:
    out: list[tuple[str, bool]] = []
    for ln in lines:
        out.extend(s.process(ln))
    return out


def test_rate_one_passes_everything_and_counts_nothing() -> None:
    s = QueryLogSampler(1)
    lines = [q(i) for i in range(20)]
    assert run(s, lines) == [(ln, False) for ln in lines]
    assert s.take_counters() is None


def test_one_in_n_is_deterministic_and_counters_are_exact() -> None:
    s = QueryLogSampler(10)
    lines = [
        q(i, qtype="A" if i % 4 else "AAAA", client=f"192.0.2.{i % 3}")
        for i in range(1000)
    ]
    shipped = run(s, lines)
    assert len(shipped) == 100
    assert shipped[0][0] == lines[0] and shipped[1][0] == lines[10]
    assert not any(exact for _, exact in shipped)
    c = s.take_counters()
    assert c is not None
    assert c["total"] == 1000
    assert c["qtype"] == {"A": 750, "AAAA": 250}
    assert sum(c["client"].values()) == 1000
    assert c["name"][OTHER] > 0 or len(c["name"]) <= 100
    assert sum(c["name"].values()) == 1000
    # Taken means reset.
    assert s.take_counters() is None


def test_responses_follow_their_query_and_count_rcodes() -> None:
    s = QueryLogSampler(2)
    shipped = []
    for i in range(10):
        shipped += run(s, [q(i), r(i, "NXDOMAIN" if i % 2 else "NOERROR")])
    lines = [ln for ln, _ in shipped]
    # Queries 0,2,4,6,8 were sampled in, with their (non-error) responses.
    assert len([ln for ln in lines if ": query:" in ln]) == 5
    assert len([ln for ln in lines if ": response:" in ln]) == 5
    assert s.take_counters()["rcode"] == {"NOERROR": 5, "NXDOMAIN": 5}  # type: ignore[index]


def test_errors_are_always_kept_with_their_query() -> None:
    s = QueryLogSampler(1000)
    shipped = run(s, [q(0), r(0)])  # query 0 is the sampled-in one
    assert len(shipped) == 2
    shipped = run(s, [q(1), r(1, "SERVFAIL")])
    assert [exact for _, exact in shipped] == [True, True]
    assert ": query:" in shipped[0][0] and ": response:" in shipped[1][0]
    shipped = run(s, [q(2), r(2, "REFUSED")])
    assert len(shipped) == 2
    # A non-error response of a sampled-out query is dropped.
    assert run(s, [q(3), r(3, "NXDOMAIN")]) == []
    assert s.take_counters()["total"] == 4  # type: ignore[index]


def test_rpz_and_unknown_lines_are_never_sampled() -> None:
    s = QueryLogSampler(100)
    rpz = "rpz: info: client @0x7f 192.0.2.9#1234 (bad.example): rpz QNAME NXDOMAIN rewrite bad.example/A/rpz"
    banner = "pdns started"
    assert run(s, [rpz, banner]) == [(rpz, True), (banner, True)]
    assert s.take_counters() is None


def test_powerdns_lines_are_sampled_and_counted() -> None:
    s = QueryLogSampler(5)
    lines = [
        f"May 08 02:11:22 Remote 192.0.2.{i % 2}:5432{i % 10} wants 'n{i}.example.com|A', do = 0"
        for i in range(50)
    ]
    assert len(run(s, lines)) == 10
    c = s.take_counters()
    assert (
        c is not None
        and c["total"] == 50
        and c["client"] == {"192.0.2.0": 25, "192.0.2.1": 25}
    )


def test_counter_dimension_is_bounded() -> None:
    s = QueryLogSampler(10_000)
    run(s, [q(i) for i in range(300)])
    c = s.take_counters()
    assert c is not None and len(c["name"]) <= 101 and sum(c["name"].values()) == 300


# ── shipper ──────────────────────────────────────────────────────────────


def _shipper(cfg: AgentConfig, posts: list[dict[str, Any]]) -> QueryLogShipper:
    qs = QueryLogShipper(cfg, ["tok"], path=str(cfg.state_dir / "q.log"))

    def post(payload: dict[str, Any]) -> int:
        posts.append(json.loads(json.dumps(payload)))
        return 200

    qs.shipper._post = post
    return qs


def test_shipper_reads_rate_from_the_cached_bundle(agent_cfg: AgentConfig) -> None:
    save_config(agent_cfg.state_dir, {"options": {"query_log_sample_rate": 4}}, "e1")
    qs = _shipper(agent_cfg, [])
    qs._refresh_rate()
    assert qs.sampler.rate == 4


def test_a_missing_rate_key_means_no_sampling(agent_cfg: AgentConfig) -> None:
    save_config(agent_cfg.state_dir, {"options": {}}, "e0")
    qs = _shipper(agent_cfg, [])
    qs.sampler.set_rate(7)
    qs._refresh_rate()
    assert qs.sampler.rate == 1


def test_shipper_batch_carries_rate_exact_indices_and_counters(
    agent_cfg: AgentConfig,
) -> None:
    posts: list[dict[str, Any]] = []
    qs = _shipper(agent_cfg, posts)
    qs.sampler.set_rate(100)
    q_log = agent_cfg.state_dir / "q.log"
    q_log.write_text("")
    assert qs._open()
    with q_log.open("a") as fh:
        for i in range(250):
            fh.write(q(i) + "\n")
        fh.write(q(900) + "\n" + r(900, "SERVFAIL") + "\n")
    qs._read_available()
    while qs._should_flush() or qs._buffer or qs.sampler.has_counters():
        qs._flush()
    sent = [ln for p in posts for ln in p["lines"]]
    # 3 sampled-in of 251 (0, 100, 200) + the SERVFAIL query and response.
    assert len(sent) == 5
    body = posts[0]
    assert body["sample_rate"] == 100 and len(body["exact"]) == 2
    assert [body["lines"][i] for i in body["exact"]] == sent[-2:]
    assert body["counters"]["total"] == 251
    assert "at" in body["counters"]
    assert sum(p["counters"]["total"] for p in posts if "counters" in p) == 251


def test_unsampled_shipper_payload_is_unchanged(agent_cfg: AgentConfig) -> None:
    posts: list[dict[str, Any]] = []
    qs = _shipper(agent_cfg, posts)
    qs._buffer.extend(["a", "b"])
    qs._flush()
    assert set(posts[0]) == {"lines", "batch_id"}


def test_rate_change_ships_the_old_rate_batch_first(agent_cfg: AgentConfig) -> None:
    """Buffered lines were sampled at the old rate; they must not be stamped with the new one."""
    posts: list[dict[str, Any]] = []
    qs = _shipper(agent_cfg, posts)
    qs.sampler.set_rate(10)
    for ln in [q(i) for i in range(25)]:
        for text, exact in qs.sampler.process(ln):
            qs._buffer.append(text)
            qs._exact.append(exact)
    save_config(agent_cfg.state_dir, {"options": {"query_log_sample_rate": 1}}, "e2")
    qs._refresh_rate()
    assert qs.sampler.rate == 1
    assert [p["sample_rate"] for p in posts] == [10]
    assert len(posts[0]["lines"]) == 3 and posts[0]["counters"]["total"] == 25


def test_sampling_ships_every_transfer_line_and_counts_no_noise(
    agent_cfg: AgentConfig,
) -> None:
    """Zone-transfer lines (#4495) are evidence, never sampled out; the denied
    queries beside them are dropped before the counters, as with sampling off."""
    real = Path(__file__).parent / "fixtures" / "bind9_xfer_real_4495.log"
    transfers = [ln for ln in real.read_text().splitlines() if "transfer" in ln]
    assert len(transfers) > 1
    noise = (
        "10-Dec-2026 16:20:42.805 security: info: client @0x7f33 192.0.2.12#33479 "
        "(example.com): query 'example.com/A/IN' denied"
    )
    log = agent_cfg.state_dir / "q.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("")
    qs = _shipper(agent_cfg, [])
    qs.sampler.set_rate(1000)
    assert qs._open()
    queries = [q(i) for i in range(50)]
    with log.open("a") as fh:
        fh.write("\n".join([*queries, noise, *transfers]) + "\n")
    qs._read_available()
    assert qs._buffer == [queries[0], *transfers]
    assert qs._exact == [False, *([True] * len(transfers))]
    counters = qs.sampler.take_counters()
    assert counters is not None and counters["total"] == 50
