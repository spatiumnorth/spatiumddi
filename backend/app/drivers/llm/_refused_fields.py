"""A question to a model that does not take one of the fields we send (#7002).

The Copilot puts ``max_tokens`` and a ``temperature`` on every question. A
reasoning model refuses both with a 400: its limit is called
``max_completion_tokens`` and its temperature is fixed. The name of the model
does not tell which ones do so: on Azure it is the name of a deployment, a
compatible server can serve anything, and some later models take a temperature
again. The refusal does tell, so the question is asked again without the field
that it names.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from time import monotonic
from typing import Any

import structlog
from openai import AsyncOpenAI, AsyncStream, BadRequestError

logger = structlog.get_logger(__name__)

# What is sent in place of a refused field: the same limit under its other
# name, or nothing, which leaves the model its own default.
_INSTEAD: dict[str, str | None] = {
    "max_tokens": "max_completion_tokens",
    "temperature": None,
    "top_p": None,
}

# OpenAI's codes for "this model does not take it", and the words of a server
# that sends no code: a gateway, or another vendor. A number that is too large
# has other codes and words. The one that is allowed is a temperature's here,
# and not a limit's.
_CODES = frozenset({"unsupported_parameter", "unsupported_value"})
_WORDS = re.compile(
    r"\b(unsupported|deprecated|incompatible)\b|(\bnot|n't) support"
    r"|\bonly [01](\.\d+)? is allowed",
    re.IGNORECASE,
)

# (server, model) -> (since when, the fields it refused), so that only the
# first question pays for finding out. Kept for an hour, because a deployment
# can be given another model under the same name.
_KEEP_SECONDS = 3600.0
_known: dict[tuple[str, str], tuple[float, frozenset[str]]] = {}


async def open_stream(client: AsyncOpenAI, question: dict[str, Any]) -> AsyncStream[Any]:
    """``client.chat.completions.create(**question)``, asked again without each
    field that the model refuses. Every other error is raised as it is.

    When the first try, made from memory, gets such an error, the name may have
    another model by now. So the question is asked as if for the first time.
    """
    key = (str(client.base_url), question["model"])
    since, remembered = _known.get(key, (0.0, frozenset()))
    if monotonic() - since >= _KEEP_SECONDS:
        remembered = frozenset()
    refused, asked = remembered, 0
    doubt: BadRequestError | None = None  # what the first try from memory got
    while True:
        sent = _without(question, refused)
        asked += 1
        try:
            stream: AsyncStream[Any] = await client.chat.completions.create(**sent)
        except BadRequestError as exc:
            field = _refused_field(exc, sent)
            if field is not None:
                # Once for each field at most: what was refused is not sent again.
                refused |= {field}
                logger.info("llm_field_refused", model=key[1], field=field, instead=_INSTEAD[field])
            elif refused and refused == remembered:
                doubt, refused = exc, frozenset()
                logger.info("llm_refused_fields_doubted", model=key[1])
                continue
            else:
                raise
            if doubt is not None and (refused == remembered or asked > len(_INSTEAD)):
                # It is the same model after all, and the error was about
                # something else.
                raise doubt from None
        else:
            if refused != remembered:
                _known[key] = (monotonic(), refused)
            return stream


def _without(question: dict[str, Any], refused: Iterable[str]) -> dict[str, Any]:
    """The question without the refused fields. The operator's own
    ``extra_body`` goes over the rest of it, so it is looked through as well.
    """
    out = dict(question)
    if "extra_body" in out:
        out["extra_body"] = dict(out["extra_body"])
    for part in (out, out.get("extra_body", {})):
        for field in refused:
            instead = _INSTEAD[field]
            if field in part and instead is not None:
                part.setdefault(instead, part[field])
            part.pop(field, None)
    return out


def _refused_field(exc: BadRequestError, sent: dict[str, Any]) -> str | None:
    """The field of ours that, by this 400, the model does not take."""
    if exc.code not in _CODES and not _WORDS.search(exc.message):
        return None
    body = {**sent, **sent.get("extra_body", {})}
    for field in _INSTEAD:
        named = exc.param == field if exc.param else re.search(rf"\b{field}\b", exc.message)
        if named and body.get(field) is not None:
            return field
    return None
