"""What the caller may put in a handbook, and why not (#6031).

Every read is a TYPE-WIDE read. A grant scoped to one subnet or one zone does
not count: the chapters list and count whole tables, so a scoped holder would
otherwise see the names of things it was never given.
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import HTTPException, status

from app.core.permissions import (
    is_effective_superadmin,
    token_scoped_resource_ids,
    user_has_permission,
)
from app.models.auth import User
from app.services.tenancy import is_tenant_user


def refuse_narrowed_caller(user: User) -> None:
    """403 for a caller confined to some resources: a tenant user, or an API
    token bound to subnets or zones. The REST routes and the Copilot registry
    refuse both already; this holds for any other way in."""
    bound = any(
        token_scoped_resource_ids(user, rtype) is not None for rtype in ("subnet", "dns_zone")
    )
    if bound or is_tenant_user(user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The network handbook describes the whole install and needs a credential "
            "that is not limited to a tenant, a subnet or a zone",
        )


@dataclass(frozen=True)
class Access:
    user: User
    modules: frozenset[str]

    def can(self, resource_type: str) -> bool:
        return user_has_permission(self.user, "read", resource_type)

    def superadmin(self) -> bool:
        return is_effective_superadmin(self.user)

    def module(self, module_id: str) -> bool:
        return module_id in self.modules

    def part(
        self,
        omitted: list[str],
        label: str,
        resource_type: str,
        module_id: str | None = None,
    ) -> bool:
        """Whether an optional part of a chapter is included. A part whose
        feature is off is simply not there; one the caller may not read is
        added to ``omitted`` so the cover can name it."""
        if module_id is not None and not self.module(module_id):
            return False
        if self.can(resource_type):
            return True
        note = f"{label} (needs read on {resource_type})"
        if note not in omitted:
            omitted.append(note)
        return False
