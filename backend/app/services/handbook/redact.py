"""Layer 2 of the secrets defence (#6031 section 5): text an operator typed.

The collectors name the columns they read, so no credential field is read at
all. A note, a description or a custom field can still hold a password
somebody typed, so every value passes :func:`clean_value` as it is loaded,
BEFORE anything cuts it short (a cut can remove the part a pattern needs).
The finished blocks pass once more, which also drops the control characters
neither format can carry.

This is a screen for shapes, not a proof: ``the password is hunter2`` has no
shape. The cover says so.
"""

from __future__ import annotations

import re
from typing import Any

from app.services.handbook.blocks import (
    Block,
    Callout,
    Heading,
    KeyValues,
    Paragraph,
    Stats,
    Steps,
    Table,
)
from app.services.support_bundle.scrub import looks_secret_key, redact_secrets

_REDACTED = "[REDACTED]"

# The patterns below run only on a string holding one of these; most cells of a
# large handbook hold none.
_MARKS = re.compile(
    r"[=:$@]|gAAAAA|eyJ|PRIVATE KEY|/api/webhooks/|hooks\.slack\.com|AKIA|gh[pousr]_|"
    r"github_pat_|glpat-|xox|sk-|tskey-|sddi_|(?i:secret|community|password|bearer|key )"
)

# C0 / C1 controls other than tab and newline: neither format can carry them.
_CONTROLS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")

# A value that is not one already removed, and not a yes / no setting.
_NOT_DONE = r"(?![\"'`*]*\[REDACTED)(?!(?:true|false|none|null)\b)"
_VALUE = r"(?:\"[^\"\n]+\"|'[^'\n]+'|`[^`\n]+`|[^\s,;\"'`*)\]}]+)"


def _keep(*groups: int) -> Any:
    """A replacement that keeps the given groups and drops what follows."""
    return lambda m: "".join(m.group(g) for g in groups) + _REDACTED


#: What ``support_bundle.scrub`` does not look for, since a log line rarely
#: holds it and a note often does.
_TYPED: tuple[tuple[re.Pattern[str], Any], ...] = (
    # ``community: x``, ``PSK = x``, ``**Password:** x``, ``token:`` then the
    # value on the next line.
    (
        re.compile(
            r"(?i)((?:community(?:[ _-]?string)?|psk|pre[- ]?shared[ _-]?key|\bpin|"
            r"password|passwd|passphrase|pwd|secret|token|auth[ _-]?key)"
            r"[\"']?[ \t]*\**[ \t]*[:=]\**\s*)" + _NOT_DONE + _VALUE
        ),
        _keep(1),
    ),
    (re.compile(r"(?i)(\bsnmp(?:-server)? community[ \t]+)" + _NOT_DONE + _VALUE), _keep(1)),
    # A BIND ``secret "…";``.
    (re.compile(r'(?i)(\bsecret[ \t]+")(?!\[REDACTED)[^"\n]+(?=")'), _keep(1)),
    # Cisco ``enable secret 5 …``, ``password 7 …``, ``key 7 …``.
    (
        re.compile(r"(?i)(\b(?:password|secret|key)[ \t]+[0-9][ \t]+)" + r"(?!\[REDACTED)\S{6,}"),
        _keep(1),
    ),
    (re.compile(r"(?i)(\bbearer[ \t]+)(?!\[REDACTED)[A-Za-z0-9._~+/=-]{16,}"), _keep(1)),
    # Tokens recognisable by their prefix.
    (
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
            r"glpat-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|"
            r"sk-[A-Za-z0-9_-]{20,}|tskey-[A-Za-z0-9-]{10,}|sddi_[A-Za-z0-9_-]{16,})"
        ),
        _REDACTED,
    ),
    # ``https://<token>@host``: a long userinfo with no password.
    (re.compile(r"(?<=://)[A-Za-z0-9_\-]{20,}(?=@)"), _REDACTED),
    # ``?key=…`` and friends.
    (re.compile(r"(?i)([?&](?:key|apikey|api_key|auth|pass)=)(?!\[REDACTED)[^&\s\"']+"), _keep(1)),
    # An incoming webhook: the path is the credential.
    (
        re.compile(
            r"(?i)(https?://(?:[^/\s\"'<>]*hooks?[^/\s\"'<>]*/|"
            r"[^/\s\"'<>]+/(?=[^\s\"'<>]*webhook)))(?!\[REDACTED)[^\s\"'<>]+"
        ),
        _keep(1),
    ),
)

#: Custom-field names that hold a credential, beyond ``looks_secret_key``.
_SECRET_FIELD = re.compile(r"(?i)community|psk|passw|pwd|(?:^|[_ -])(?:pin|pw)(?:$|[_ -])")


# ``**Password:** x``: move the emphasis behind the key, or the first pattern
# takes the asterisks for the value and leaves the password beside them.
_EMPHASIS = re.compile(
    r"(?i)((?:community|string|psk|key|pin|password|passwd|passphrase|pwd|secret|token))"
    r"([ \t]*[:=])(\*\*|__)"
)


def scrub(value: str) -> str:
    """``value`` without anything shaped like a secret. Idempotent."""
    if not _MARKS.search(value):
        return value
    value, _ = redact_secrets(_EMPHASIS.sub(r"\1\3\2", value))
    for pattern, replacement in _TYPED:
        value = pattern.sub(replacement, value)
    return value


def clean_value(value: Any) -> Any:
    """A loaded column value, scrubbed. A JSON value is walked, and what sits
    under a key named like a credential goes whatever its shape."""
    if isinstance(value, str):
        return scrub(value)
    if isinstance(value, list):
        return [clean_value(v) for v in value]
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            secret = looks_secret_key(str(key)) or _SECRET_FIELD.search(str(key))
            keep = item in (None, "", [], {}) or isinstance(item, bool)
            out[scrub(str(key))] = _REDACTED if secret and not keep else clean_value(item)
        return out
    return value


class Redactor:
    """The last pass over the finished blocks. ``count`` is how many removals
    the reader can see."""

    def __init__(self) -> None:
        self.count = 0

    def text(self, value: str) -> str:
        value = scrub(_CONTROLS.sub(" ", value))
        self.count += value.count("[REDACTED")
        return value

    def blocks(self, blocks: list[Block]) -> None:
        for block in blocks:
            if isinstance(block, Heading | Paragraph | Callout):
                block.text = self.text(block.text)
            elif isinstance(block, KeyValues):
                block.items = [(k, self.text(v)) for k, v in block.items]
            elif isinstance(block, Table):
                block.rows = [[self.text(c) for c in row] for row in block.rows]
            elif isinstance(block, Steps):
                block.items = [self.text(i) for i in block.items]
            elif isinstance(block, Stats):
                block.items = [(self.text(v), label) for v, label in block.items]
