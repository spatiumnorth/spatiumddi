"""#6695 — the restore note of an Exclude-secrets archive must not promise credentials."""

from __future__ import annotations

from typing import Any

import pytest

from app.api.v1.backup.router import _restore_note
from app.services.backup.restore import RestoreOutcome
from app.services.backup.rewrap import RewrapOutcome


def _outcome(manifest: dict[str, Any], rewrap: RewrapOutcome | None) -> RestoreOutcome:
    return RestoreOutcome(
        manifest=manifest,
        pre_restore_path="/var/lib/spatiumddi/backups/x.zip",
        secrets_payload_keys=[],
        duration_ms=1,
        rewrap=rewrap,
        sessions_ended=1,
    )


@pytest.mark.parametrize(
    "rewrap",
    [None, RewrapOutcome(same_install=True), RewrapOutcome()],
    ids=["no-rewrap", "same-install", "other-install"],
)
def test_excluded_secrets_note_says_to_reset_a_password(rewrap: RewrapOutcome | None) -> None:
    note = _restore_note(_outcome({"secrets_excluded": True}, rewrap))
    assert "every local password and API token is cleared" in note
    assert "Resetting the admin password in docs/TROUBLESHOOTING.md" in note
    assert "Every session was ended." in note
    assert "sign in again" not in note
    assert "should be usable" not in note
    assert "no key rewrap" not in note


def test_a_whole_archive_still_says_sign_in_again() -> None:
    note = _restore_note(_outcome({"secrets_excluded": False}, RewrapOutcome()))
    assert "All credentials should be usable" in note
    assert "Every session was ended; sign in again." in note


def test_a_selective_restore_that_left_the_accounts_alone_says_so() -> None:
    outcome = _outcome({"secrets_excluded": True}, None)
    outcome.sessions_ended = None
    outcome.selective = True
    note = _restore_note(outcome)
    assert "is cleared" not in note
    assert "stay as they were" in note
    assert "sign in" not in note
