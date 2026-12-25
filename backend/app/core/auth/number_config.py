"""The number settings of a password provider's config (LDAP / RADIUS / TACACS+).

One reading, shared by sign-in and by the save that stores the value (#6302):
both take what ``int()`` takes, so a stored ``"389"`` keeps working and stays
savable, and a value sign-in could not read is refused when it is saved.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

_PORT = (1, 65535)

#: Provider type → config key → (lowest, highest) value a save accepts. Zero
#: is refused everywhere: port 0 cannot be dialled, a timeout of 0 waits for
#: nothing and 0 retries sends nothing.
NUMBER_FIELDS: dict[str, dict[str, tuple[int, int]]] = {
    "ldap": {"port": _PORT},
    "radius": {"port": _PORT, "timeout": (1, 3600), "retries": (1, 100)},
    "tacacs": {"port": _PORT, "timeout": (1, 3600)},
}


def read_number(cfg: Mapping[str, Any], key: str, default: int) -> int:
    """``cfg[key]`` as sign-in reads it; ``default`` when absent or null.

    Raises ``ValueError`` naming the field (never the value) for anything that
    is not a number.
    """
    raw = cfg.get(key)
    if raw is None:
        return default
    try:
        return int(raw)
    except (TypeError, ValueError, OverflowError):
        raise ValueError(f"config.{key} is not a whole number") from None


def number_field_errors(provider_type: str, config: Mapping[str, Any]) -> list[str]:
    """What is wrong with the number settings of a config about to be saved."""
    errors = []
    for key, (low, high) in NUMBER_FIELDS.get(provider_type, {}).items():
        if config.get(key) is None:
            continue
        try:
            # ``int(True)`` is 1, but nobody means port ``true``.
            ok = not isinstance(config[key], bool) and low <= read_number(config, key, low) <= high
        except ValueError:
            ok = False
        if not ok:
            errors.append(f"config.{key} must be a whole number from {low} to {high}")
    return errors
