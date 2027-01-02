"""Argument types for an id a Copilot / MCP tool takes as a string.

A tool that hands a free string to a UUID column fails inside the query, and
the MCP endpoint can only answer "Internal error." (#6395). These types refuse
the value before the tool runs, with a message that names the argument, and
keep it a ``str`` for the tool.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from pydantic import AfterValidator, BeforeValidator


def _canonical_uuid(value: str) -> str:
    try:
        # Canonical form: the database driver refuses some spellings that
        # ``uuid.UUID`` reads, such as ``{...}``.
        return str(uuid.UUID(value))
    except ValueError as exc:
        raise ValueError("must be a UUID") from exc


def _blank_as_omitted(value: object) -> object:
    return None if value == "" else value


UuidArg = Annotated[str, AfterValidator(_canonical_uuid)]
# For an optional filter: models send "" for "not set".
OptionalUuidArg = Annotated[UuidArg | None, BeforeValidator(_blank_as_omitted)]
