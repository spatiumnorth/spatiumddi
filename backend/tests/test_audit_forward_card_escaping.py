"""Chat cards show a value as written; the data formats carry it unchanged.

Much of what a card is built from is text somebody else chose (a name typed at
a refused sign-in, an object's name), and Slack, Teams and Discord each read
markup in it.
"""

from __future__ import annotations

from typing import Any

from app.services import audit_forward as svc

VALUE = "x <!here> <https://e.invalid/a|click> [md](https://e.invalid/b) & *b* __u__"


def _payload(**kwargs: Any) -> dict[str, Any]:
    return {
        "id": "1",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "action": "login",
        "resource_type": "ip_address",
        "resource_id": "",
        "resource_display": VALUE,
        "user_display_name": VALUE,
        "result": "failure",
        "source_ip": "192.0.2.1",
        **kwargs,
    }


def test_slack_values_are_entities() -> None:
    body = svc._shape_webhook_body("slack", _payload())  # noqa: SLF001

    for text in (body["text"], body["blocks"][1]["text"]["text"]):
        assert "&lt;!here&gt;" in text and "&amp; " in text
        assert "<" not in text and ">" not in text


def test_slack_leaves_plain_words_alone() -> None:
    body = svc._shape_webhook_body(  # noqa: SLF001
        "slack", _payload(resource_display="@here #general")
    )

    assert [b["text"]["verbatim"] for b in body["blocks"]] == [True, True]


def test_teams_and_discord_values_are_backslash_escaped() -> None:
    teams = svc._shape_webhook_body("teams", _payload())  # noqa: SLF001
    discord = svc._shape_webhook_body("discord", _payload())  # noqa: SLF001

    for text in (
        teams["attachments"][0]["content"]["body"][1]["text"],
        discord["embeds"][0]["description"],
    ):
        assert "[md](" not in text and "\\[md\\](" in text
        assert "\\*b\\*" in text and "\\_\\_u\\_\\_" in text
    assert "\\<!here\\>" in discord["embeds"][0]["description"]
    # An underscore inside a word marks up nothing and stays as it is.
    assert discord["embeds"][0]["title"] == "login · ip_address"


def test_alert_values_are_escaped_too() -> None:
    alert = {
        "kind": "alert",
        "severity": "warning",
        "rule_name": "<!channel>",
        "subject_display": "[a](https://e.invalid)",
        "message": "m",
    }

    slack = svc._shape_webhook_body("slack", alert)  # noqa: SLF001
    discord = svc._shape_webhook_body("discord", alert)  # noqa: SLF001

    assert "<!channel>" not in slack["text"]
    assert discord["embeds"][0]["title"].startswith("[WARNING] ")
    assert "[a](" not in discord["embeds"][0]["description"]


def test_a_digest_keeps_its_emphasis_but_not_links() -> None:
    digest = {
        "kind": "digest",
        "title": "Digest",
        "severity": "info",
        "summary": "**Changes**\n- [here](https://e.invalid)",
    }

    body = svc._shape_webhook_body("discord", digest)  # noqa: SLF001

    assert body["embeds"][0]["description"] == "**Changes**\n- \\[here\\](https://e.invalid)"


def test_generic_and_mail_keep_the_values() -> None:
    payload = _payload()

    assert svc._shape_webhook_body("generic", payload) == _payload()  # noqa: SLF001
    assert VALUE in svc._smtp_subject_body(payload)[1]  # noqa: SLF001
    assert VALUE in svc._render_rfc5424_json(16, payload)  # noqa: SLF001
    assert payload == _payload()
