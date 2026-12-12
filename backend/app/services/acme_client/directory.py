"""CA directory URL comparison, shared by the account API and the order runner."""

from urllib.parse import urlsplit


def same_directory(a: str, b: str) -> bool:
    """Whether two directory URLs name the same CA directory (#5303).

    The scheme and host compare case-insensitively, an explicit default port
    matches none, and a trailing slash on the path is ignored, so re-saving
    the account with the URL spelled differently is not a CA change. Staging
    and production Let's Encrypt are different hosts, so different CAs.
    """

    def key(url: str) -> tuple[str, str, int | None, str, str] | str:
        parts = urlsplit(url.strip())
        try:
            port = parts.port
        except ValueError:
            return url.strip()
        if port == 443 and parts.scheme.lower() == "https":
            port = None
        return (
            parts.scheme.lower(),
            (parts.hostname or "").lower(),
            port,
            parts.path.rstrip("/"),
            parts.query,
        )

    return key(a) == key(b)
