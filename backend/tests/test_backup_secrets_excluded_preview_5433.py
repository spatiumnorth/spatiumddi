"""The manifest preview flags an Exclude-secrets archive (#5433).

Restoring one clears every local password, session and API token, so the
console must know which archive it holds before Apply. The flag was written
into manifest.json and read by nothing.
"""

from __future__ import annotations

import io
import json
import zipfile

from app.services.backup.archive import _readme_text, manifest_preview_payload


def _zip(manifest: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        zf.writestr("database.sql", b"-- sql")
        zf.writestr("secrets.enc", b"x")
    return buf.getvalue()


_BASE = {"format": "spatiumddi-backup", "format_version": 2, "dump_format": "plain"}


def test_preview_reports_secrets_excluded() -> None:
    assert (
        manifest_preview_payload(_zip({**_BASE, "secrets_excluded": True}))["secrets_excluded"]
        is True
    )


def test_preview_reports_regular_archive_as_not_excluded() -> None:
    assert manifest_preview_payload(_zip(_BASE))["secrets_excluded"] is False
    assert (
        manifest_preview_payload(_zip({**_BASE, "secrets_excluded": False}))["secrets_excluded"]
        is False
    )


def test_readme_warns_nobody_can_sign_in() -> None:
    text = _readme_text({**_BASE, "secrets_excluded": True})
    assert "nobody can sign in" in text
