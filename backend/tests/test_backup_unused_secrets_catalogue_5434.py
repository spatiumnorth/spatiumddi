"""The destination catalogue names the secrets a save drops (#5434), so the
dialog does not ask for a credential the API removes, and stays in step with
each driver's ``unused_secret_fields``."""

from __future__ import annotations

from app.services.backup.targets.base import DESTINATIONS, list_destination_kinds


def test_https_put_catalogue_lists_credential_unused_under_auth_none() -> None:
    kinds = {k["kind"]: k for k in list_destination_kinds()}
    assert kinds["https_put"]["unused_secrets_when"] == [
        {"field": "auth", "default": "none", "value": "none", "secrets": ["credential"]}
    ]


def test_catalogue_rules_match_unused_secret_fields() -> None:
    for kind, meta in ((k["kind"], k) for k in list_destination_kinds()):
        driver = DESTINATIONS[kind]
        for rule in meta["unused_secrets_when"]:
            # The rule's value, and a blank field reading as its default.
            for cfg in ({rule["field"]: rule["value"]}, {rule["field"]: ""}):
                if cfg[rule["field"]] == "" and rule["default"] != rule["value"]:
                    continue
                assert set(rule["secrets"]) <= driver.unused_secret_fields(cfg)
