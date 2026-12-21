"""#5706 — release_channel reads any SemVer pre-release suffix offline."""

import pytest

from app.services.appliance.releases import release_channel


@pytest.mark.parametrize(
    "tag,expected",
    [
        ("1.0.1-soak.2", "prerelease"),
        ("v1.0.1-soak.2", "prerelease"),
        ("1.1.0-beta.4", "prerelease"),
        ("1.0.0", "stable"),
        ("2026.09.04-1", "stable"),
        ("nightly-20261216", "nightly"),
    ],
)
def test_release_channel_offline(tag: str, expected: str) -> None:
    assert release_channel(tag, False) == expected
