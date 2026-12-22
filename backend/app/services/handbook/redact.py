"""Layer 2 of the secrets defence (#6031 section 5): every string of the
finished handbook passes ``redact_secrets``, so a password typed into a note
or a description does not print. The count goes on the cover. The same pass
drops control characters, which neither format can carry."""

from __future__ import annotations

import re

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
from app.services.support_bundle.scrub import redact_secrets

# ``redact_secrets`` runs a dozen patterns; none can match a string without
# one of these, and most cells of a large handbook have none.
_MARKS = ("=", ":", "gAAAAA", "eyJ", "$", "PRIVATE KEY", "/api/webhooks/", "hooks.slack.com")


# C0 / C1 controls other than tab and newline: neither format can carry them.
_CONTROLS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")


class Redactor:
    def __init__(self) -> None:
        self.count = 0

    def text(self, value: str) -> str:
        """``value`` without control characters and without anything shaped
        like a secret."""
        value = _CONTROLS.sub(" ", value)
        if not any(mark in value for mark in _MARKS):
            return value
        cleaned, _ = redact_secrets(value)
        if cleaned != value:
            self.count += 1
        return cleaned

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
