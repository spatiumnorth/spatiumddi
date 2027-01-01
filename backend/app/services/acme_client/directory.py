"""CA directory URL comparison, shared by the account API and the order runner."""

from datetime import UTC, datetime
from urllib.parse import urlsplit

#: ``created_at`` of an account that a certificate request at another CA is
#: still trying (#7582). The current account is the newest one, so this one is
#: not it until an order through it succeeds and dates it.
ON_TRIAL = datetime(1970, 1, 1, tzinfo=UTC)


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


def account_url_issued_by(directory_url: str, account_url: str) -> bool:
    """Whether ``account_url`` can be an account URL of the CA at ``directory_url`` (#5612).

    An account URL is only usable at the CA that issued it, and a CA issues
    them under its own origin (Let's Encrypt, ZeroSSL, Google, Buypass and
    Pebble all do), so a URL on another scheme, host or port belongs to some
    other CA. Sent as the ``kid`` to the wrong CA it is answered ``malformed``,
    which no retry recovers from. Two CAs that share an origin and differ only
    by path are not told apart here; a wrong URL there is answered
    ``accountDoesNotExist`` and cleared by the order failure path.
    """

    def origin(url: str) -> tuple[str, str, int | None] | str:
        parts = urlsplit(url.strip())
        try:
            port = parts.port
        except ValueError:
            return url.strip()
        if port == 443 and parts.scheme.lower() == "https":
            port = None
        return (parts.scheme.lower(), (parts.hostname or "").lower(), port)

    return origin(directory_url) == origin(account_url)
