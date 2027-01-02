"""The destination catalogue names the secrets a save drops (#5434), so the
dialog does not ask for a credential the API removes, and stays in step with
each driver's ``unused_secret_fields``."""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.backup.targets.base import DESTINATIONS, list_destination_kinds
from tests.test_backup_target_update_bounds import _enc, _headers, _target

# The step-up in front of these routes is covered by test_backup_confirmation.py.
pytestmark = pytest.mark.usefixtures("backup_confirmed")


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


# The API half the dialog mirrors: an edit that moves the destination, or
# weakens its transport, asks for the stored credential again unless the
# merged config leaves it unused (auth "none"), in which case it is dropped.

_PUT = {
    "url": "https://h/x",
    "auth": "bearer",
    "credential": _enc("t"),
    "verify_tls": "true",
}


async def _patch(client: AsyncClient, db: AsyncSession, edit: dict) -> tuple:
    headers = await _headers(db)
    t = await _target(db, "https_put", dict(_PUT))
    res = await client.patch(
        f"/api/v1/backup/targets/{t.id}", json={"config": edit}, headers=headers
    )
    return t, res


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "edit",
    [{"url": "https://h2/x"}, {"verify_tls": "false"}],
    ids=["moved-url", "weaker-transport"],
)
async def test_bearer_edit_still_asks_for_credential(
    edit: dict, client: AsyncClient, db_session: AsyncSession
) -> None:
    t, res = await _patch(client, db_session, edit)
    assert res.status_code == 422, res.text
    assert "re-enter" in res.json()["detail"]
    await db_session.refresh(t)
    assert t.config["auth"] == "bearer"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "edit",
    [{"url": "https://h2/x", "auth": "none"}, {"verify_tls": "false", "auth": "none"}],
    ids=["moved-url", "weaker-transport"],
)
async def test_auth_none_edit_drops_credential_without_asking(
    edit: dict, client: AsyncClient, db_session: AsyncSession
) -> None:
    t, res = await _patch(client, db_session, edit)
    assert res.status_code == 200, res.text
    await db_session.refresh(t)
    assert t.config["auth"] == "none"
    assert not t.config.get("credential")


# #5830: git's unused secret follows the URL's kind, so the catalogue carries it.


def test_git_catalogue_lists_secret_unused_per_url_kind() -> None:
    kinds = {k["kind"]: k for k in list_destination_kinds()}
    assert kinds["git"]["unused_secrets_by_url_kind"] == [
        {"url_kind": "https", "secrets": ["ssh_private_key"]},
        {"url_kind": "ssh", "secrets": ["token"]},
    ]


def test_catalogue_url_kind_rules_match_unused_secret_fields() -> None:
    urls = {"https": "https://h/r.git", "ssh": "git@h:r.git"}
    for meta in list_destination_kinds():
        driver = DESTINATIONS[meta["kind"]]
        for rule in meta["unused_secrets_by_url_kind"]:
            got = driver.unused_secret_fields({"url": urls[rule["url_kind"]]})
            assert set(rule["secrets"]) <= got
