"""Shared "refresh one domain row" logic.

Both the synchronous ``POST /domains/{id}/refresh-whois`` endpoint and
the beat-fired ``app.tasks.domain_whois_refresh.refresh_due_domains``
task converge here so the apply-side semantics stay identical:

* call :func:`app.services.rdap.lookup_domain` (RDAP only — no
  legacy WHOIS fallback yet)
* normalise + write the result back to the row
* recompute ``nameserver_drift`` + ``whois_state``
* stamp ``whois_last_checked_at`` + ``next_check_at``

Returning a structured :class:`DomainRefreshResult` dataclass lets the
caller decide what to do next (audit-log it, write a task summary,
etc.) without coupling this module to either path.

Side-effect-free w.r.t. the DB session: the caller is responsible for
``commit()``. This keeps the task path's bulk-flush pattern fast
(stamp every due row, commit once) and keeps the endpoint's
audit-log-then-commit pattern simple.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from app.db import task_connect_args
from app.models.domain import Domain
from app.services.dns.name_scope import classify_zone_name
from app.services.rdap import (
    compute_nameserver_drift,
    derive_whois_state,
    lookup_domain,
    rdap_service_state,
)

logger = structlog.get_logger(__name__)

DnssecStatus = Literal["signed", "unsigned", "unknown"]


async def forget_unanswered_dnssec(db_url: str) -> None:
    """After a backup restore: an archive from before #6255 stores ``false``
    for domains no registry had answered for. Put them back to NULL and drop
    the alert baselines recorded from that ``false``.

    Migration ``7c4031f46ffc`` does the same on an upgrade. It cannot be relied on here:
    a selective restore loads old rows into the current schema.
    """
    engine = create_async_engine(db_url, poolclass=NullPool, connect_args=task_connect_args())
    try:
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "UPDATE domain SET dnssec_signed = NULL WHERE NOT dnssec_signed "
                    "AND (whois_data IS NULL OR jsonb_typeof(whois_data) = 'null')"
                )
            )
            await conn.execute(
                text(
                    "DELETE FROM alert_event e USING alert_rule r, domain d "
                    "WHERE r.id = e.rule_id AND r.rule_type = 'domain_dnssec_status_changed' "
                    "AND e.subject_id = d.id::text AND d.dnssec_signed IS NULL "
                    "AND e.last_observed_value->>'from' IS NULL"
                )
            )
    finally:
        await engine.dispose()


def dnssec_status(dnssec_signed: bool | None) -> DnssecStatus:
    """The column as API clients and the Copilot read it. ``unknown`` until a
    registry has answered (#6255)."""
    if dnssec_signed is None:
        return "unknown"
    return "signed" if dnssec_signed else "unsigned"


def whois_na_reason(whois_state: str, name_scope: str) -> str | None:
    """Why a row sits at ``n/a``, for API clients. None for any other state.

    ``reserved`` / ``reverse`` / ``undelegated`` are the name's scope. A
    ``public`` name only reaches ``n/a`` when IANA's bootstrap names no RDAP
    server for its TLD (#6189), so nothing extra has to be stored.
    """
    if whois_state != "n/a":
        return None
    return "no_rdap_service" if name_scope == "public" else name_scope


@dataclass(frozen=True)
class DomainRefreshResult:
    """Outcome of a single :func:`refresh_one_domain` call.

    Most callers just need the booleans. The "before" values are
    surfaced so the audit-log path can write meaningful diffs without
    having to snapshot the row itself before the call.
    """

    rdap_reachable: bool
    # #986 — set when the name's TLD makes an RDAP lookup meaningless, so
    # the caller can say "skipped, .lan is not a delegated TLD" instead of
    # reporting the registry as unreachable.
    skipped_reason: str | None
    state_before: str
    state_after: str
    state_changed: bool
    registrar_before: str | None
    registrar_after: str | None
    registrar_changed: bool
    nameserver_drift_before: bool
    nameserver_drift_after: bool
    nameserver_drift_changed: bool
    # None until a registry has answered (#6255).
    dnssec_signed_before: bool | None
    dnssec_signed_after: bool | None
    dnssec_signed_changed: bool

    @property
    def any_meaningful_change(self) -> bool:
        """True iff this refresh moved any of the four observable
        facts the alert evaluator cares about. The scheduled task uses
        this to avoid logging "still ok" ticks — the audit log isn't
        meant to capture the noise of "we polled and nothing happened",
        only the actual transitions."""
        return (
            self.state_changed
            or self.registrar_changed
            or self.nameserver_drift_changed
            or self.dnssec_signed_changed
        )


async def refresh_one_domain(
    domain: Domain,
    *,
    interval_hours: int,
    tlds: frozenset[str] | None = None,
    now: datetime | None = None,
) -> DomainRefreshResult:
    """Hit RDAP, write the result back to ``domain``, return a diff.

    Does NOT commit — the caller owns the session.

    ``interval_hours`` controls ``next_check_at`` (now + interval). The
    endpoint passes the same value the task does so a manual refresh
    pushes the next scheduled poll out by the configured cadence
    (avoids duplicate work).
    """
    when = now or datetime.now(UTC)

    # Snapshot before — used by both the result diff and the
    # transition-once alert evaluators that read the prior value off
    # the most recent open event.
    state_before = domain.whois_state
    registrar_before = domain.registrar
    drift_before = bool(domain.nameserver_drift)
    dnssec_before = domain.dnssec_signed

    # #986 — a name with no registry behind it can never have RDAP data.
    # Skip the call rather than making it and reporting "no RDAP server"
    # as an outage: it is not an outage, it is a permanent property of the
    # name, and it would otherwise repeat on every beat tick forever.
    # Mirrors the ASN side, where a private AS number sits at "n/a" and
    # the refresh is skipped (``tasks/asn_whois_refresh``).
    #
    # The same holds for a delegated TLD whose registry runs no RDAP service
    # (.edu, .io, .co — #6189): there is no server to ask.
    #
    # TWO STAGES, and the split is the whole correctness argument.
    #
    # A ``reserved`` or ``reverse`` name is settled locally: those are
    # special-use namespaces and in-addr.arpa, which no registry has ever
    # served and none ever will, so no outbound call is made at all.
    #
    # Everything else is NOT settled locally, because our TLD list is the
    # one bundled with this release plus whatever the operator last
    # refreshed — a snapshot, not the truth. A TLD delegated since that
    # snapshot classifies ``undelegated`` here while RDAP would answer
    # perfectly well, and skipping it would freeze ``expires_at`` forever
    # with ``domain_expiring`` alerts sitting on data that never updates.
    # So the decision is handed to the LIVE bootstrap registry, which is
    # authoritative and self-heals: a TLD that gains RDAP is picked up at the
    # next refresh. ``unknown`` (IANA unreachable) is stored as
    # ``unreachable``: it must never be read as "no registry exists", which
    # would mark the whole estate n/a in one tick.
    #
    # A skip leaves the registration facts alone, so a row whose TLD drops
    # out of the bootstrap keeps its last known expiry date.
    #
    # The privacy win survives — a `.lan` name still reaches no registry,
    # since the bootstrap is a cached GET of one static public file that
    # a real lookup fetches anyway and that carries no domain name.
    scope = classify_zone_name(domain.name, tlds=tlds)
    skip_scope: str | None = None
    service: str | None = None
    if scope.scope in ("reserved", "reverse"):
        skip_scope = scope.scope
    else:
        service = await rdap_service_state(domain.name)
        if service == "absent":
            skip_scope = scope.scope

    if skip_scope is not None:
        domain.whois_last_checked_at = when
        domain.next_check_at = when + timedelta(hours=max(1, interval_hours))
        domain.whois_state = "n/a"
        # A row that was never looked up has nothing to drift from.
        if not domain.actual_nameservers:
            domain.nameserver_drift = False
        # One reason per scope. "not in the list of top-level domains" is
        # true of `.lan` and FALSE of the other two: `example.com` is under
        # `.com` and `10.in-addr.arpa` under `.arpa`, both delegated. They
        # are skipped because nothing *registers* them, which is a different
        # statement, and telling an operator their example.com is on an
        # undelegated TLD would be simply wrong.
        if skip_scope == "reserved":
            where = (
                f"the reserved special-use namespace .{scope.matched_suffix}"
                if scope.matched_suffix
                else "a reserved special-use namespace"
            )
            rfc = f" ({scope.rfc})" if scope.rfc else ""
            reason = (
                f"{domain.name} is in {where}{rfc} — those names are not "
                "registered with anyone, so there is no registry to query."
            )
        elif skip_scope == "reverse":
            reason = (
                f"{domain.name} is a reverse-lookup zone — it is delegated "
                "with an address block, not registered as a domain, so there "
                "is no registration to look up."
            )
        elif skip_scope == "undelegated":
            # Our TLD list is a snapshot, so say only what it and IANA show.
            tld = domain.name.rstrip(".").rsplit(".", 1)[-1]
            reason = (
                f"{domain.name}: .{tld} is not in SpatiumDDI's list of top-level "
                "domains and IANA names no RDAP server for it, so there is nothing "
                "to query."
            )
        else:
            tld = domain.name.rstrip(".").rsplit(".", 1)[-1]
            reason = (
                f"The registry for .{tld} offers no RDAP service, so expiry and "
                "registrar are not available."
            )
        logger.info("domain_rdap_skipped", domain=domain.name, name_scope=skip_scope)
        return DomainRefreshResult(
            rdap_reachable=False,
            skipped_reason=reason,
            state_before=state_before,
            state_after=domain.whois_state,
            state_changed=(state_before != domain.whois_state),
            registrar_before=registrar_before,
            registrar_after=domain.registrar,
            registrar_changed=False,
            nameserver_drift_before=drift_before,
            nameserver_drift_after=bool(domain.nameserver_drift),
            nameserver_drift_changed=(drift_before != bool(domain.nameserver_drift)),
            dnssec_signed_before=dnssec_before,
            dnssec_signed_after=domain.dnssec_signed,
            dnssec_signed_changed=False,
        )

    # No bootstrap, no server to ask: don't try to fetch it a second time.
    parsed = None if service == "unknown" else await lookup_domain(domain.name)
    domain.whois_last_checked_at = when
    domain.next_check_at = when + timedelta(hours=max(1, interval_hours))

    if parsed is None:
        # RDAP unreachable — preserve prior facts (registrar / NS / DS)
        # so a transient TLD outage doesn't fire a spurious "registrar
        # changed" alert. Just stamp the state and the check time.
        domain.whois_state = "unreachable"
    else:
        domain.registrar = parsed.get("registrar")
        domain.registrant_org = parsed.get("registrant_org")
        domain.registered_at = parsed.get("registered_at")
        domain.expires_at = parsed.get("expires_at")
        domain.last_renewed_at = parsed.get("last_renewed_at")
        domain.actual_nameservers = list(parsed.get("nameservers") or [])
        domain.dnssec_signed = bool(parsed.get("dnssec_signed"))
        domain.whois_data = parsed.get("raw")
        domain.nameserver_drift = compute_nameserver_drift(
            domain.expected_nameservers, domain.actual_nameservers
        )
        domain.whois_state = derive_whois_state(
            rdap_returned_data=True,
            expires_at=domain.expires_at,
            expected_nameservers=domain.expected_nameservers or [],
            actual_nameservers=domain.actual_nameservers or [],
            now=when,
        )

    state_after = domain.whois_state
    registrar_after = domain.registrar
    drift_after = bool(domain.nameserver_drift)
    dnssec_after = domain.dnssec_signed

    return DomainRefreshResult(
        rdap_reachable=parsed is not None,
        skipped_reason=None,
        state_before=state_before,
        state_after=state_after,
        state_changed=(state_before != state_after),
        registrar_before=registrar_before,
        registrar_after=registrar_after,
        # Only treat registrar as "changed" when RDAP succeeded — an
        # unreachable poll preserves the prior value so the field
        # itself didn't move.
        registrar_changed=(parsed is not None and registrar_before != registrar_after),
        nameserver_drift_before=drift_before,
        nameserver_drift_after=drift_after,
        nameserver_drift_changed=(drift_before != drift_after),
        dnssec_signed_before=dnssec_before,
        dnssec_signed_after=dnssec_after,
        # The first answer is not a change: there was nothing to change from.
        dnssec_signed_changed=(dnssec_before is not None and dnssec_before != dnssec_after),
    )


def build_refresh_audit_payload(domain: Domain, result: DomainRefreshResult) -> dict[str, Any]:
    """Compact dict suitable for the ``new_value`` of an audit row.

    Shared so endpoint + task audit rows have the same shape — makes
    it easier to filter the log surface for "every refresh of foo.com"
    regardless of who triggered it.
    """
    return {
        "whois_state": domain.whois_state,
        "whois_state_before": result.state_before,
        "registrar": domain.registrar,
        "registrar_before": result.registrar_before,
        "expires_at": domain.expires_at.isoformat() if domain.expires_at else None,
        "nameserver_drift": domain.nameserver_drift,
        "nameserver_drift_before": result.nameserver_drift_before,
        "dnssec_signed": domain.dnssec_signed,
        "dnssec_signed_before": result.dnssec_signed_before,
        "rdap_reachable": result.rdap_reachable,
        "skipped_reason": result.skipped_reason,
    }


__all__ = [
    "DnssecStatus",
    "DomainRefreshResult",
    "dnssec_status",
    "forget_unanswered_dnssec",
    "refresh_one_domain",
    "build_refresh_audit_payload",
]
