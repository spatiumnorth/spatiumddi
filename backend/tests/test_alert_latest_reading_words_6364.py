"""#6364 — an open alert's added reading says in words what each number is."""

from __future__ import annotations

from app.services import alerts as alerts_svc

_ADVICE = (
    "DNS tunneling is an exfiltration path that firewalls do not see — "
    "check what this host is running before assuming it is benign."
)


def _tunnel(score: int, windows: int, queries: int) -> str:
    return (
        f"DNS client 192.0.2.7 scored {score}/100 for tunneling behaviour across "
        f"{windows} hourly window(s) ({queries} queries), concentrated on t.example.com. "
        f"long labels. {_ADVICE}"
    )


def test_tunneling_names_each_number_and_keeps_the_finding() -> None:
    peak = _tunnel(70, 2, 900)
    out = alerts_svc._compose_peak_and_now(
        peak, _tunnel(58, 3, 40), alerts_svc.RULE_TYPE_DNS_TUNNELING
    )
    assert out == (
        f"{peak} [latest reading: score 58/100 across 3 hourly window(s), 40 queries, "
        "concentrated on t.example.com]"
    )


def test_beaconing_and_dga_say_what_the_numbers_are() -> None:
    for rule_type, lead, detail in (
        (
            alerts_svc.RULE_TYPE_DNS_BEACONING,
            "DNS client 192.0.2.7 shows periodic callback behaviour ({}/100). ",
            "cb.example.com queried {}× at a steady 5.0m interval (variation 2%)",
        ),
        (
            alerts_svc.RULE_TYPE_DNS_DGA,
            "DNS client 192.0.2.7 queried a crop of algorithmically-generated domain "
            "names ({}/100). ",
            "{} distinct domains queried, mean bigram implausibility 80% (worst: x.example)",
        ),
    ):
        peak = lead.format(90) + detail.format(40) + " — confirm what the host runs"
        now = lead.format(72) + detail.format(25) + " — confirm what the host runs"
        out = alerts_svc._compose_peak_and_now(peak, now, rule_type)
        assert out == f"{peak} [latest reading: score 72/100, {detail.format(25)}]"


def test_appliance_disks_give_the_changed_sentences() -> None:
    peak = (
        "Disks on n1: Disk sda has remapped 3 bad sector(s). Disk sdb has remapped 9 bad sector(s)."
    )
    now = "Disks on n1: Disk sda has remapped 3 bad sector(s). Disk sdb has remapped 12 bad sector(s)."
    out = alerts_svc._compose_peak_and_now(
        peak, now, alerts_svc.RULE_TYPE_APPLIANCE_DISK_SMART_FAILING
    )
    assert out == f"{peak} [latest reading: Disk sdb has remapped 12 bad sector(s)]"


def test_every_rule_that_keeps_its_finding_adds_words() -> None:
    worded = set(alerts_svc._DNS_READINGS) | alerts_svc._APPLIANCE_READING_RULES
    # Both ways: a rule that keeps its finding without words would add bare numbers.
    assert worded == alerts_svc._PEAK_READING_RULES
