"""Bounds on a caller's name template (``{n}``, ``{oct1}`` - ``{oct4}``).

A template is rendered with Python's format rules, where a token may carry a
width or a precision (``{n:05d}``). Either makes the rendered name as long as
the number says, so both are bounded here, before anything is rendered.
"""

from __future__ import annotations

import re
import string

#: The most a token may be padded to, as on IPAM bulk allocate.
MAX_TEMPLATE_WIDTH = 99
#: The longest template: a stored name holds 255 characters.
MAX_TEMPLATE_LENGTH = 255

# Any script's decimal digits: the format rules read a width in all of them.
_DIGITS_RE = re.compile(r"\d+")


def name_template_error(template: str) -> str | None:
    """Why ``template`` cannot be rendered, or None."""
    if len(template) > MAX_TEMPLATE_LENGTH:
        return f"the template is longer than {MAX_TEMPLATE_LENGTH} characters"
    try:
        parsed = list(string.Formatter().parse(template))
    except ValueError as exc:
        return f"the template is malformed: {exc}"
    for _literal, field_name, spec, _conversion in parsed:
        if field_name is None:
            continue
        if "." in field_name or "[" in field_name:
            return f"token {{{field_name}}} is not supported"
        # A token inside the spec would take the width from its value.
        if "{" in (spec or ""):
            return f"token {{{field_name}}}: a token inside the format is not supported"
        if any(int(number) > MAX_TEMPLATE_WIDTH for number in _DIGITS_RE.findall(spec or "")):
            return f"token {{{field_name}}}: the width is at most {MAX_TEMPLATE_WIDTH}"
    return None
