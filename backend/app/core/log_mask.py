"""Credentials a request line may carry in its query string.

Two doors take their caller's token as ``?token=``: a firewall feed's poll URL
(the only form many firewalls can send) and, as an old fallback, the nmap scan
stream. A request line is logged, and the pods' logs are read back through the
log views and the support bundle, so the value is masked twice: here, before
uvicorn's access log writes it, and by the redactor
(:mod:`app.services.support_bundle.scrub`), which also covers lines written by
something else. The nginx tiers mask their own access logs
(``frontend/default.conf.template`` and the chart's two TLS configs).
"""

from __future__ import annotations

import logging
import re

# ``token=`` as a query parameter, and only that one: ``page_token=`` and
# friends are not credentials. The literal comes first so a long text is
# scanned for it, not tried at every position. Square brackets are excluded so
# the replacement cannot match again.
QUERY_TOKEN_RE = re.compile(r"token=(?<=[?&]token=)[^&#\s\"'<>\[\]{}\\]+")
QUERY_TOKEN_REPLACEMENT = "token=[REDACTED]"


def mask_query_token(text: str) -> str:
    """``text`` with the value of every ``token`` query parameter masked."""
    return QUERY_TOKEN_RE.sub(QUERY_TOKEN_REPLACEMENT, text)


class QueryTokenLogFilter(logging.Filter):
    """Mask ``?token=`` in the arguments of a log record.

    For ``uvicorn.access``, whose formatter builds the request line from the
    record's arguments, so those are what has to change.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(
                mask_query_token(a) if isinstance(a, str) else a for a in record.args
            )
        return True


def install_access_log_mask() -> None:
    """Attach the filter to uvicorn's access logger (once per process)."""
    access = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, QueryTokenLogFilter) for f in access.filters):
        access.addFilter(QueryTokenLogFilter())
