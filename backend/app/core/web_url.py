"""What counts as an address links can be built from (#6587)."""

from __future__ import annotations

from urllib.parse import urlsplit


def is_absolute_web_url(value: str) -> bool:
    """True for an ``http://`` or ``https://`` URL with a host, no blank, no
    query and no fragment, so that a path can be appended to it."""
    if any(c.isspace() or not c.isprintable() for c in value) or "?" in value or "#" in value:
        return False
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - raises ValueError for a port that is no number
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.hostname)
