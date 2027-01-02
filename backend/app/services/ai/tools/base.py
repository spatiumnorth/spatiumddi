"""Tool registry primitives (issue #90 — Operator Copilot Wave 2).

A tool is a Python async function the LLM may invoke. Each tool
declares its arguments via a Pydantic model — that gives us
auto-generated JSON Schema (which both the OpenAI Chat Completions
``tools`` parameter and the MCP ``tools/list`` response consume) for
free.

Tools are registered on import (see ``tools/__init__.py``) via the
``@register_tool`` decorator. The :class:`ToolRegistry` is the
canonical interface used by both the in-app chat orchestrator
(Wave 3, in-process) and the MCP HTTP endpoint (Wave 2, external
clients) — keeping a single source of truth for "what can the
operator copilot do?".

A tool that mutates state sets ``writes=True``; the MCP transport
never dispatches one (nor a ``propose_*`` tool). A tool that makes
SpatiumDDI send traffic outward sets ``outbound=True``; MCP hides those
from a scoped API token unless it holds the tool's ``outbound_scope``
(#3302).

Every tool also carries a mandatory ``permission`` declaration
(GHSA-4wrc-78rq-vgcg), enforced centrally by :meth:`ToolRegistry.call`
for every caller — the in-app chat AND the MCP endpoint. Before it a
tool ran with no authorization, so any signed-in account (or a
resource-scoped API token) could read data its role does not grant.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import User
from app.services.api_token_scopes import WRITE_SCOPES
from app.services.nettools.budgets import BUDGETS as _RATE_LIMIT_BUDGETS

# Each tool's executor: takes the user's DB session, the requesting
# user (for permission scoping if needed), and a parsed Pydantic args
# instance. ``args`` is typed ``Any`` rather than ``BaseModel`` so each
# tool can declare its concrete subclass in its function signature
# without tripping mypy's invariance — the registry validates against
# the declared model on dispatch, so the contract is preserved.
ToolExecutor = Callable[[AsyncSession, User, Any], Awaitable[Any]]

# ── Permission declarations ─────────────────────────────────────────
#
# A tool's ``permission`` is one of:
#
# * ``(action, resource_type)`` — the caller needs ``action`` on
#   ``resource_type`` (unscoped, via ``user_has_permission``, which also
#   applies an API token's coarse resource-grant check). ``resource_type``
#   may be a tuple, meaning "any of these" — mirroring the
#   ``require_any_resource_permission`` gates on the aggregate REST
#   routers. Pick the pair the equivalent REST route requires, so the
#   copilot never grants more than REST does. Tools that list rows
#   additionally narrow them per row (an API token bound to one zone /
#   subnet sees only that instance), the way the REST list routes do.
# * ``SUPERADMIN`` — superadmin-only, matching a ``SuperAdmin`` REST
#   surface.
# * ``AUTHENTICATED`` — any signed-in caller; for tools whose REST
#   equivalent requires nothing beyond sign-in (``GET /settings``,
#   ``/alerts``, ``/search`` …) or which return static metadata.
# * ``SELF`` — any signed-in caller; the tool only reads or acts on the
#   caller's own rows (saved views, own chat session, own requests).
SUPERADMIN = "superadmin"
AUTHENTICATED = "authenticated"
SELF = "self"
_NAMED_PERMISSIONS = frozenset({SUPERADMIN, AUTHENTICATED, SELF})

ToolPermission = str | tuple[str, str | tuple[str, ...]]

# The names of the argument that says how many rows a tool gives at most.
# ``tests/test_ai_tool_limit_note_7046.py`` fails a tool that takes a limit
# under another one.
LIMIT_FIELDS = ("limit", "limit_per_kind", "item_limit", "max_items", "top_n")


def validate_tool_permission(name: str, permission: object) -> None:
    """Raise ``ValueError`` unless ``permission`` is a well-formed
    declaration. Called on registration so a tool cannot ship without one."""
    if isinstance(permission, str):
        if permission in _NAMED_PERMISSIONS:
            return
    elif isinstance(permission, tuple) and len(permission) == 2:
        action, rtypes = permission
        types = rtypes if isinstance(rtypes, tuple) else (rtypes,)
        if (
            isinstance(action, str)
            and action
            and types
            and all(isinstance(t, str) and t and t != "*" for t in types)
        ):
            return
    raise ValueError(
        f"Tool {name!r} has no valid permission declaration ({permission!r}); "
        "declare (action, resource_type), SUPERADMIN, AUTHENTICATED or SELF."
    )


def tool_permission_allows(user: User, permission: ToolPermission) -> bool:
    """Whether ``user`` (with any API-token narrowing already stashed on
    it by the auth dependency) may call a tool declaring ``permission``."""
    # Imported here: app.core.permissions imports the auth deps, which
    # must not load on the tool-registry import path.
    from app.core.permissions import (  # noqa: PLC0415
        EXPLICIT_GRANT_ONLY_TYPES,
        explicit_grant_allows,
        is_effective_superadmin,
        type_level_allows,
    )

    if permission == SUPERADMIN:
        return is_effective_superadmin(user)
    if permission in (AUTHENTICATED, SELF):
        return bool(getattr(user, "is_active", False))
    if isinstance(permission, str):
        return False  # unknown named permission — fail closed
    action, rtypes = permission
    types = rtypes if isinstance(rtypes, tuple) else (rtypes,)
    # ``type_level_allows`` is ``user_has_permission`` except that a
    # subnet-bound token passes on the IPAM types, as at the IPAM REST gate:
    # the tools that serve such a token narrow to its subnets themselves
    # (``honours_token_binding``, enforced in ``tool_callable_by``).
    return any(
        (
            explicit_grant_allows(user, action, rt)
            if rt in EXPLICIT_GRANT_ONLY_TYPES
            else type_level_allows(user, action, rt)
        )
        for rt in types
    )


def _carries_token_binding(user: User) -> bool:
    """Whether the caller's credential is an API token bound to specific
    resource instances (#374). Sessions and unbound tokens return False."""
    from app.core.permissions import _token_grants_for  # noqa: PLC0415

    return bool(_token_grants_for(user))


def _is_tenant_user(user: User) -> bool:
    from app.services.tenancy import is_tenant_user  # noqa: PLC0415

    return is_tenant_user(user)


def _holds_scoped_grant(user: User, tool: Tool) -> bool:
    """Whether a grant on the tool's type, scoped or not, for one of its
    ``scoped_actions`` admits the caller, as
    ``require_any_resource_permission(admit_scoped=True, also_on_get=...)``
    does for the matching REST reads."""
    if not tool.scoped_actions or not isinstance(tool.permission, tuple):
        return False
    from app.core.permissions import _token_covers_type, has_any_grant_for  # noqa: PLC0415

    rtype = str(tool.permission[1])
    return any(has_any_grant_for(user, a, rtype) for a in tool.scoped_actions) and (
        _token_covers_type(user, tool.scoped_actions, rtype)
    )


def tool_callable_by(user: User, tool: Tool) -> bool:
    """Whether ``user`` may call ``tool`` — the one decision both
    ``tools/list`` and dispatch use.

    Two independent conditions:

    * the tool's ``permission`` declaration allows the caller, or one of its
      ``scoped_actions`` grants does; and
    * when the credential is an API token bound to specific zones / subnets,
      the tool must declare ``honours_token_binding=True``. The coarse
      permission check only knows the resource TYPE, so a token bound to one
      zone passes it for every DNS tool; only a tool that narrows its own
      output to the bound instances (as the REST routes do) can serve such a
      token. A tool that does not declare it is refused rather than trusted
      to have remembered — the same structural floor
      ``app.api.token_path_scope`` gives the REST routers.
    """
    if tool.permission is None:
        return False
    if not tool_permission_allows(user, tool.permission) and not _holds_scoped_grant(user, tool):
        return False
    if not tool.honours_token_binding and _carries_token_binding(user):
        return False
    # A tenant user (#4263) may only call a tool that declares it reads IPAM
    # rows alone, which the session's tenant filter then narrows. Any other
    # tool reads install-wide tables, so it is not offered, not trusted.
    if not tool.tenant_aware and _is_tenant_user(user):
        return False
    return True


def describe_tool_permission(permission: ToolPermission) -> str:
    if isinstance(permission, str):
        return permission
    action, rtypes = permission
    types = rtypes if isinstance(rtypes, tuple) else (rtypes,)
    return f"{action!r} on " + (repr(types[0]) if len(types) == 1 else f"one of {list(types)}")


@dataclass(frozen=True)
class Tool:
    """A registered tool. Carries everything needed to:

    - Translate to OpenAI's ``tools`` parameter shape
    - Translate to MCP's ``tools/list`` response shape
    - Validate inbound arguments (via the Pydantic model)
    - Dispatch to the executor
    """

    name: str
    description: str
    args_model: type[BaseModel]
    executor: ToolExecutor
    # True for a tool that mutates state directly. Nothing offers one to
    # the model: the MCP transport never dispatches it, the Tool Catalog
    # save refuses to enable it (422), and the effective set and the in-app
    # chat leave it out. A Copilot write is a ``propose_*`` tool instead
    # (``writes=False``): it stages an ``AIOperationProposal``, and the
    # change runs only when the operator applies it (#3415).
    writes: bool = False
    # Free-form category used by the admin "available tools" page to
    # group tools — "ipam", "dns", "dhcp", "network", "ops".
    category: str = "ops"
    # ``default_enabled`` controls whether the tool appears in the
    # effective set for a fresh install. Niche tools (TLS chain
    # check, public WHOIS lookups, propose-* writes) ship as False so
    # operators opt in via Administration → AI Tool Catalog. The default
    # can always be overridden per-platform via
    # ``PlatformSettings.ai_tools_enabled`` and per-provider via
    # ``AIProvider.enabled_tools``.
    default_enabled: bool = True
    # Optional feature-module id (see
    # ``app.services.feature_modules.MODULES``). When set and the
    # operator has disabled that module, the tool is stripped from
    # the registry's effective set regardless of its
    # ``default_enabled`` / per-platform / per-provider state. None
    # means "always available" (the cross-cutting tools — IPAM/DNS/DHCP
    # core lookups, ops helpers).
    module: str | None = None
    # Mandatory authorization declaration — see ``ToolPermission`` above.
    # Defaults to None only so the dataclass field order works; the
    # registry refuses to register a tool without a valid one.
    permission: ToolPermission | None = None
    # Actions of which ANY grant on the permission's (single) type, scoped to
    # rows or not, also admits the caller. Only for a tool that narrows every
    # row it returns to what the caller may read.
    scoped_actions: tuple[str, ...] = ()
    # Network-tool budget bucket (``"default"`` / ``"offprem"``, see
    # ``app.services.nettools.budgets``) for a tool that sends traffic
    # off the SpatiumDDI host — the same per-user budget the matching
    # ``/api/v1/tools/*`` route spends, so REST and copilot calls share
    # it. None for tools that only read the database.
    rate_limit: str | None = None
    # Whether the tool narrows its output to the instances an API token is
    # bound to (``app.services.ai.tools.scope``). A token bound to specific
    # zones / subnets may only call tools that set this — see
    # :func:`tool_callable_by`. Leave False unless every row the tool can
    # return is filtered by, or gated on, the token's bound instances.
    honours_token_binding: bool = False
    # Whether a tenant user (#4263) may call the tool: every row it can return
    # comes from the IPAM tables the session's tenant filter narrows
    # (``app.services.tenancy``), or none comes from the install. Leave False
    # for anything that reads DNS, DHCP, network, audit or settings data;
    # ``tests/test_copilot_tool_tenant_4263.py`` pins the audited list.
    tenant_aware: bool = False
    # True for a tool that makes SpatiumDDI send traffic outward: a probe
    # (ping / traceroute / port / TLS / DNS query), a live pull from a
    # managed server (AXFR, WinRM, a vendor / cloud API, a backup
    # destination) or an off-prem lookup (RDAP, RIPEstat, PeeringDB, crt.sh,
    # GitHub). A ``read``-scoped API token never makes SpatiumDDI send
    # traffic outward (#3302), and a scoped token reaches MCP only through
    # ``read``, so the MCP transport hides these from every scoped token that
    # does not hold ``outbound_scope``. Reading SpatiumDDI's own
    # infrastructure (Postgres, Redis, the local kubeapi / docker socket, the
    # cluster's own nodes and slot-image mirror) is not outbound.
    # ``tests/test_token_outbound_3302.py`` fails a tool that reaches a
    # known network helper without it.
    outbound: bool = False
    # The write scope whose REST equivalent of this outbound tool admits a
    # scoped token (``dns:write`` for ``find_dns_zone_drift``, as for
    # ``GET /dns/.../drift``). None — a probe or an off-prem lookup, whose
    # REST route no write scope covers — means only an unrestricted token or
    # a session may run it over MCP.
    outbound_scope: str | None = None
    # For a tool with a limit (:data:`LIMIT_FIELDS`) whose answer is an object
    # with more than one list in it: the key of the rows. The registry counts
    # them to tell an answer that stops at its limit (#7046).
    rows_key: str | None = None
    # True for a tool with a limit whose answer needs no word from the
    # registry: it says itself how much there is (a total, ``truncated``), or
    # it is a ranking, "the top 10", by its name.
    tells_when_cut: bool = False

    def parameters_schema(self) -> dict[str, Any]:
        """JSON Schema for the args. Both OpenAI and MCP consume this
        verbatim. Pydantic emits ``$defs`` for nested models — we
        leave them in place; the model handles them.
        """
        return self.args_model.model_json_schema()

    def to_openai_tool(self) -> dict[str, Any]:
        """OpenAI Chat Completions ``tools`` entry."""
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters_schema(),
            },
        }

    def to_mcp_tool(self) -> dict[str, Any]:
        """MCP ``tools/list`` entry. The protocol uses ``inputSchema``
        rather than ``parameters``.
        """
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.parameters_schema(),
        }


class ToolRegistry:
    """Process-wide tool registry. Tools register themselves on
    import via :func:`register_tool` (see ``tools/__init__.py``).
    """

    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        validate_tool_permission(tool.name, tool.permission)
        if tool.rate_limit is not None and tool.rate_limit not in _RATE_LIMIT_BUDGETS:
            raise ValueError(
                f"Tool {tool.name!r} declares unknown rate_limit bucket "
                f"{tool.rate_limit!r}; use one of {sorted(_RATE_LIMIT_BUDGETS)}."
            )
        if tool.name in self._tools:
            raise ValueError(f"Tool {tool.name!r} is already registered.")
        self._tools[tool.name] = tool

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def all(self) -> list[Tool]:
        return sorted(self._tools.values(), key=lambda t: t.name)

    def read_only(self) -> list[Tool]:
        """The tools that do not mutate state (``writes=False``)."""
        return [t for t in self.all() if not t.writes]

    def callable_by(self, user: User, tools: list[Tool]) -> list[Tool]:
        """The subset of ``tools`` ``user`` is authorized to call — what
        ``tools/list`` and the chat tool schema advertise."""
        return [t for t in tools if tool_callable_by(user, t)]

    async def call(
        self,
        name: str,
        raw_args: dict[str, Any],
        *,
        db: AsyncSession,
        user: User,
        effective: set[str] | None = None,
    ) -> Any:
        """Validate ``raw_args`` against the tool's Pydantic model and
        dispatch. Raises :class:`ToolNotFound` /
        :class:`ToolArgumentError` / :class:`ToolDisabled` /
        :class:`ToolPermissionDenied` on the obvious failure modes.

        ``effective`` is the operator's resolved tool set
        (Tool Catalog × per-provider allowlist). When supplied, the
        registry refuses to dispatch tools outside the set so a
        hallucinating LLM can't call something the operator
        explicitly disabled. Pass None only where the caller has
        already resolved the effective set itself.

        The tool's ``permission`` (and, for an instance-bound API token,
        ``honours_token_binding``) is enforced here for EVERY caller,
        regardless of ``effective`` (GHSA-4wrc-78rq-vgcg).

        A tool declaring ``rate_limit`` spends one call from the caller's
        network-tool budget before it runs — the same counter the
        ``/api/v1/tools/*`` routes spend. Once the window is used up the
        tool does not run and the call returns :func:`rate_limit_refusal`,
        a result the model can relay, rather than raising.
        """
        tool = self.get(name)
        if tool is None:
            raise ToolNotFound(name)
        if effective is not None and name not in effective:
            raise ToolDisabled(name, scope="platform")
        if not tool_callable_by(user, tool):
            raise ToolPermissionDenied(name, tool.permission)
        try:
            args = tool.args_model.model_validate(raw_args or {})
        except Exception as exc:
            raise ToolArgumentError(name, str(exc)) from exc
        if tool.rate_limit is not None:
            # Imported here: the throttle module loads the FastAPI auth
            # deps, which must not load on the tool-registry import path.
            from app.services.nettools.throttle import consume_budget  # noqa: PLC0415

            if await consume_budget(str(user.id), tool.rate_limit):
                return rate_limit_refusal(name, tool.rate_limit)
        # Whatever entry path brought the call (REST, MCP, the in-app chat, a
        # background session), a tenant user's rows are narrowed to the tenant:
        # the scope is set here rather than trusted to have been set earlier.
        from app.services.tenancy import set_session_scope, tenant_scope_for  # noqa: PLC0415

        scope = tenant_scope_for(user)
        if scope is not None:
            set_session_scope(db, scope)
        return await tool.executor(db, user, args)

    def limit_note(self, name: str, raw_args: dict[str, Any], result: Any) -> str | None:
        """What to add to ``result``, the answer of :meth:`call`, when it has
        as many rows as the tool's limit allows; None when it has fewer.

        100 of 128 subnets look like all of them, to the model and to whoever
        reads what it makes of them (#7046). Whether there are more is not
        known here, only that the list was not at its end before its limit.
        """
        tool = self.get(name)
        field = limit_field(tool) if tool is not None else None
        if tool is None or field is None or tool.tells_when_cut:
            return None
        limit = getattr(tool.args_model.model_validate(raw_args or {}), field)
        if (count_rows(tool, result) or 0) < limit:
            return None
        most = tool.parameters_schema()["properties"][field].get("maximum")
        higher = f"a higher {field} (at most {most}) or " if most and limit < most else ""
        return (
            f"This answer stops at its limit ({field} = {limit}), and there may be more. "
            "Do not count it or call it complete. Ask again with "
            f"{higher}a narrower filter to see the rest."
        )


def limit_field(tool: Tool) -> str | None:
    """The name of the tool's limit, None when it takes none."""
    return next((f for f in LIMIT_FIELDS if f in tool.args_model.model_fields), None)


def count_rows(tool: Tool, result: Any) -> int | None:
    """How many rows an answer of ``tool`` has: it is a list, or it holds one.
    None when it holds none, or several and no ``rows_key`` tells which one.
    """
    if isinstance(result, dict):
        if tool.rows_key is not None:
            result = result.get(tool.rows_key)
        else:
            lists = [v for v in result.values() if isinstance(v, list)]
            if len(lists) != 1:
                return None
            result = lists[0]
    # A list for each kind has the limit to itself (``find_by_tag``).
    groups = result.values() if isinstance(result, dict) else [result]
    return max((sum(map(_is_row, g)) for g in groups if isinstance(g, list)), default=None)


def _is_row(entry: Any) -> bool:
    """False for "nothing found" and the like, which these tools say in a row."""
    return not (isinstance(entry, dict) and entry.keys() <= _MESSAGE_KEYS)


_MESSAGE_KEYS = frozenset({"error", "hint", "note", "result", "scored_until", "up_to_date"})


def with_limit_note(result: Any, note: str) -> dict[str, Any]:
    """An answer and its :meth:`ToolRegistry.limit_note` as one object, for
    the in-app chat, whose page reads a tool's answer as JSON."""
    return {"limit_note": note, **(result if isinstance(result, dict) else {"rows": result})}


def rate_limit_refusal(name: str, bucket: str) -> dict[str, Any]:
    """The result a rate-limited tool call returns instead of running."""
    from app.services.nettools.budgets import (  # noqa: PLC0415
        WINDOW_SECONDS,
        budget_exceeded_message,
    )

    return {
        "tool": name,
        "error": budget_exceeded_message(bucket),
        "rate_limited": True,
        "retry_after_seconds": WINDOW_SECONDS,
        "hint": (
            "This budget is per user and shared with the Tools page. Tell the "
            f"user to wait about {WINDOW_SECONDS} seconds before trying again; "
            "do not retry in this turn."
        ),
    }


def is_rate_limit_refusal(result: Any) -> bool:
    """Whether ``result`` is a :func:`rate_limit_refusal` — lets the MCP and
    chat surfaces mark it as a failed call."""
    return isinstance(result, dict) and result.get("rate_limited") is True


# Module-level singleton. Tool modules call ``register_tool(...)`` on
# import to populate it.
REGISTRY = ToolRegistry()


class ToolNotFound(KeyError):
    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.name = name


class ToolPermissionDenied(PermissionError):
    """The caller lacks the permission the tool declares."""

    def __init__(self, name: str, permission: ToolPermission | None) -> None:
        self.name = name
        self.permission = permission
        need = describe_tool_permission(permission) if permission is not None else "unknown"
        super().__init__(f"Permission denied for tool {name!r}: need {need}")


class ToolArgumentError(ValueError):
    def __init__(self, name: str, detail: str) -> None:
        super().__init__(detail)
        self.name = name
        self.detail = detail


def register_tool(
    *,
    name: str,
    description: str,
    args_model: type[BaseModel],
    writes: bool = False,
    category: str = "ops",
    default_enabled: bool = True,
    module: str | None = None,
    permission: ToolPermission,
    scoped_actions: tuple[str, ...] = (),
    rate_limit: str | None = None,
    honours_token_binding: bool = False,
    tenant_aware: bool = False,
    outbound: bool = False,
    outbound_scope: str | None = None,
    rows_key: str | None = None,
    tells_when_cut: bool = False,
) -> Callable[[ToolExecutor], ToolExecutor]:
    """Decorator. Use on each tool's executor function.

    ``permission`` is mandatory — see ``ToolPermission``. ``rate_limit``
    names the network-tool budget bucket for a tool that sends traffic off
    the host (see ``Tool.rate_limit``). ``honours_token_binding`` — see
    :func:`tool_callable_by`. ``outbound`` / ``outbound_scope`` — see
    ``Tool.outbound``. ``rows_key`` / ``tells_when_cut`` — see
    ``Tool.rows_key``, for a tool that takes a limit.

    Example::

        class ListSpacesArgs(BaseModel):
            search: str | None = None

        @register_tool(
            name="list_ip_spaces",
            description="...",
            args_model=ListSpacesArgs,
            category="ipam",
            permission=("read", "ip_space"),
        )
        async def list_ip_spaces(
            db: AsyncSession, user: User, args: ListSpacesArgs
        ) -> list[dict[str, Any]]:
            ...
    """

    if outbound_scope is not None and (not outbound or outbound_scope not in WRITE_SCOPES):
        raise ValueError(
            f"tool {name!r}: outbound_scope needs outbound=True and one of {sorted(WRITE_SCOPES)}"
        )

    def decorator(fn: ToolExecutor) -> ToolExecutor:
        REGISTRY.register(
            Tool(
                name=name,
                description=description,
                args_model=args_model,
                executor=fn,
                writes=writes,
                category=category,
                default_enabled=default_enabled,
                module=module,
                permission=permission,
                scoped_actions=scoped_actions,
                rate_limit=rate_limit,
                honours_token_binding=honours_token_binding,
                tenant_aware=tenant_aware,
                outbound=outbound,
                outbound_scope=outbound_scope,
                rows_key=rows_key,
                tells_when_cut=tells_when_cut,
            )
        )
        return fn

    return decorator


# ── Tool resolution ────────────────────────────────────────────────


class ToolDisabled(KeyError):
    """Raised when a tool is registered but disabled in the operator's
    Tool Catalog or per-provider allowlist. The chat orchestrator
    surfaces the failure as a tool-result message so the LLM can
    explain to the user how to enable it."""

    def __init__(self, name: str, scope: str) -> None:
        super().__init__(name)
        self.name = name
        # ``scope`` is "platform" (operator-level disable) or
        # "provider" (per-provider allowlist). Drives the message the
        # user sees.
        self.scope = scope


def _platform_enabled_set(platform_enabled: list[str] | None) -> set[str] | None:
    """Resolve ``PlatformSettings.ai_tools_enabled`` against the
    registry defaults. Returns the explicit set when the setting is
    non-NULL, else None meaning "use registry defaults"."""
    if platform_enabled is None:
        return None
    return set(platform_enabled)


def effective_tool_names(
    *,
    platform_enabled: list[str] | None,
    provider_enabled: list[str] | None,
    enabled_modules: set[str] | None = None,
) -> set[str]:
    """Resolve which tools are enabled for *this* request.

    Layering, narrow-down semantics:

    1. Start with the registry's ``default_enabled=True`` set.
    2. If ``platform_enabled`` is non-NULL, replace step 1 with that
       explicit list (operator's Tool Catalog override).
    3. If ``provider_enabled`` is non-NULL, intersect with it
       (per-provider narrowing for small-context models).
    4. If ``enabled_modules`` is non-NULL, drop every tool whose
       ``module`` id is a *known* catalog module that isn't in that
       set. ``module=None`` is always kept, and an *unknown* module id
       fails OPEN (tool kept) — mirroring
       ``feature_modules.is_module_enabled``'s "unknown ⇒ True"
       defensiveness, so a mistyped / renamed module id can never
       silently strip a tool from the copilot surface (issue #479).
       For a known module this is still a hard kill-switch — disabling
       ``network.customer`` removes the customer find/count tools
       regardless of any catalog or provider override.

    NULL at any layer means "no override at this layer" — the
    behaviour falls through to the wider layer.
    """
    platform = _platform_enabled_set(platform_enabled)
    if platform is None:
        eligible = {t.name for t in REGISTRY.all() if t.default_enabled and not t.writes}
    else:
        # Operator-explicit list. Filter to tools that actually exist
        # so a renamed / removed tool doesn't break chat — same
        # forward-compat we already do for provider allowlists.
        registered = {t.name for t in REGISTRY.all() if not t.writes}
        eligible = platform & registered
    if provider_enabled is not None:
        eligible &= set(provider_enabled)
    if enabled_modules is not None:
        # Gate only on KNOWN catalog modules. ``module=None`` and any
        # unknown/mistyped module id fail open (tool kept) — see the
        # docstring; ``is_known`` is imported at call time to avoid an
        # import cycle with feature_modules (issue #479).
        from app.services.feature_modules import is_known

        modules_by_tool = {t.name: t.module for t in REGISTRY.all()}

        def _module_allows(mod: str | None) -> bool:
            if mod is None or not is_known(mod):
                return True
            return mod in enabled_modules

        eligible = {n for n in eligible if _module_allows(modules_by_tool.get(n))}
    return eligible
