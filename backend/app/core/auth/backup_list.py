"""How sign-in reads a provider's backup server list (LDAP / RADIUS / TACACS+).

One reading, shared with the update guard (#6136): two values that give
sign-in the same servers are not a change of destination.
"""

from __future__ import annotations

from typing import Any


def split_backup_list(raw: Any) -> list[str]:
    """Accept either a list of strings or a comma/newline-separated string."""
    if isinstance(raw, list):
        return [str(h).strip() for h in raw if str(h).strip()]
    if isinstance(raw, str):
        return [tok.strip() for tok in raw.replace("\n", ",").split(",") if tok.strip()]
    return []
