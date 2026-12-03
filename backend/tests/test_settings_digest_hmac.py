"""Settings audit digests are keyed, not a bare SHA-256 prefix."""

import hashlib
import re

from app.api.v1.settings.router import _digest


def test_digest_is_keyed_and_stable() -> None:
    d = _digest("ssh-ed25519 AAAA")
    assert re.fullmatch(r"[0-9a-f]{16}", d)
    assert d == _digest("ssh-ed25519 AAAA")
    assert d != _digest("ssh-ed25519 BBBB")
    assert d != hashlib.sha256(b"ssh-ed25519 AAAA").hexdigest()[:16]
    assert _digest("") == ""
