"""docs/.well-known/security.txt (RFC 9116) is published and has not run out."""

from __future__ import annotations

import pathlib
from datetime import UTC, datetime, timedelta

import pytest
import yaml

_DOCS = pathlib.Path(__file__).resolve().parents[2] / "docs"
_FILE = _DOCS / ".well-known" / "security.txt"

pytestmark = pytest.mark.skipif(not _FILE.exists(), reason="docs/ not present in this checkout")


def _fields() -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for line in _FILE.read_text().splitlines():
        if line and not line.startswith("#"):
            name, value = line.split(": ", 1)
            fields.setdefault(name, []).append(value)
    return fields


def test_the_required_fields_are_there() -> None:
    fields = _fields()
    assert fields["Contact"] and all(c.startswith("https://") for c in fields["Contact"])
    assert len(fields["Expires"]) == 1


def test_it_is_renewed_in_time_and_for_less_than_a_year() -> None:
    expires = datetime.fromisoformat(_fields()["Expires"][0])
    now = datetime.now(UTC)
    assert expires - now > timedelta(days=30), "renew Expires in docs/.well-known/security.txt"
    assert expires - now < timedelta(days=366)


def test_jekyll_publishes_it() -> None:
    config = yaml.safe_load((_DOCS / "_config.yml").read_text())
    assert ".well-known" in config["include"]
