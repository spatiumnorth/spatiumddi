"""Shared "refresh one domain row" logic.

Both the synchronous ``POST /domains/{id}/refresh-whois`` endpoint and
the beat-fired ``app.tasks.domain_whois_refresh.refresh_due_domains``
task converge here so the apply-side semantics stay identical:

* call :func:`app.services.rdap.lookup_domain`; for a TLD IANA lists no RDAP
  server for, the registry's own unlisted one where there is one
  (:mod:`app.services.registry_rdap`), else port-43 WHOIS
  (:mod:`app.services.whois`, #6190)
* normalise + write the result back to the row
* recompute ``nameserver_drift`` + ``whois_state``
* stamp ``whois_last_checked_at`` + ``next_check_at``

A registry marked ``manual_only`` (``.edu``) is asked only when the caller
says a person asked (``requested_by_person``). Every other call sends nothing
and only ages what is already stored (an expiry date still draws nearer).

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
from app.services import registry_rdap, whois
from app.services.dns.name_scope import classify_zone_name
from app.services.rdap import (
    compute_nameserver_drift,
    derive_whois_state,
    lookup_domain,
    rdap_service_state,
)

logger = structlog.get_logger(__name__)

# #6190 — registries forbid bulk querying, so a registry IANA's RDAP list does
# not name (asked over port 43 or at its own RDAP server) is not asked again
# sooner than this, whatever the configured interval.
_UNLISTED_MIN_INTERVAL_HOURS = 24

UNSUPPORTED_FORMAT = "unsupported_format"


def whois_na_reason(
    name: str, whois_state: str, name_scope: str, lookup_error: str | None = None
) -> str | None:
    """Why a row sits at ``n/a``, for API clients. None for any other state.

    ``reserved`` / ``reverse`` / ``undelegated`` are the name's scope. A
    ``public`` name reaches ``n/a`` when IANA lists no RDAP server for its TLD and the
    registry's terms forbid storing its data (``whois_terms_forbid``), IANA
    names no WHOIS server (``no_rdap_service``), or the registry answers in a
    format SpatiumDDI does not read (``whois_unsupported_format``).
    """
    if whois_state != "n/a":
        return None
    if name_scope != "public":
        return name_scope
    if whois.tld_of(name) in whois.STORAGE_FORBIDDEN:
        return "whois_terms_forbid"
    if lookup_error == UNSUPPORTED_FORMAT:
        return "whois_unsupported_format"
    return "no_rdap_service"


def manual_refresh_only(name: str, data_source: str | None) -> bool:
    """True when only a person's Refresh updates this row.

    False once an RDAP answer is stored: the registry then has an RDAP service,
    which the schedule may use.
    """
    return data_source != "rdap" and whois.is_manual_only(name)


def unpublished_fields(data_source: str | None, whois_data: Any) -> list[str]:
    """Fields the registry's answers never carry.

    Known for WHOIS answers and for those of :mod:`app.services.registry_rdap`,
    which are reduced to parsed facts and marked with their ``source``.
    """
    if not isinstance(whois_data, dict) or data_source is None:
        return []
    if data_source != "whois" and whois_data.get("source") != data_source:
        return []
    fields = whois_data.get("unpublished")
    return [f for f in fields if isinstance(f, str)] if isinstance(fields, list) else []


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


@dataclass(frozen=True)
class DomainRefreshResult:
    """Outcome of a single :func:`refresh_one_domain` call.

    ``rdap_reachable`` means "a lookup answered", over either protocol.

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
    # #6190 — a registry IANA's RDAP list does not name. ``lookup_error`` is why
    # it produced nothing; ``registry_lookup`` is True when its limits apply.
    via_whois: bool = False
    registry_lookup: bool = False
    lookup_error: str | None = None
    # Nothing was asked: only a person may ask this registry.
    manual_only: bool = False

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


@dataclass(frozen=True)
class Outcome:
    """What one lookup produced: an answer, a failure, or nothing to ask."""

    parsed: dict[str, Any] | None = None
    source: str = "rdap"
    error: str | None = None
    server: str | None = None
    skipped: str | None = None
    # A registry IANA's RDAP list does not name was asked (or would be).
    unlisted: bool = False


# Answers of a registry's own RDAP server that WHOIS is not asked to better:
# there is no such domain, other lookups are queued for that server, or the
# registry refused for rate reasons, which holds for its WHOIS server too.
_NO_WHOIS_AFTER = frozenset({"not_found", "deferred", "rate_limited"})


async def lookup_unlisted(name: str) -> Outcome:
    """A public name whose TLD IANA lists no RDAP server for.

    The registry's own RDAP server where :mod:`app.services.registry_rdap`
    names one, with port-43 WHOIS as the fallback; WHOIS otherwise.
    """
    tld = whois.tld_of(name)
    if tld in whois.STORAGE_FORBIDDEN:
        return Outcome(
            source="whois",
            unlisted=True,
            skipped=(
                f"Registration data is not available for .{tld}: the registry's "
                "terms do not allow SpatiumDDI to store it, so no lookup is made."
            ),
        )
    server: str | None = None
    claimed = False
    try:
        if tld in registry_rdap.SERVERS:
            domain = whois.query_name(name)
            host = registry_rdap.SERVERS[tld].host
            # One claim covers the RDAP query and a WHOIS query after it.
            if not await whois.claim_name(domain):
                return Outcome(error="too_soon", server=host, unlisted=True)
            claimed = True
            try:
                parsed = await registry_rdap.lookup_domain(domain)
                return Outcome(parsed=parsed, server=host, unlisted=True)
            except whois.WhoisError as exc:
                if exc.code in _NO_WHOIS_AFTER:
                    return Outcome(error=exc.code, server=host, unlisted=True)
                logger.info("domain_rdap_fallback_to_whois", domain=domain, error=exc.code)
        server = await whois.server_for(tld)
        if server is None:
            return Outcome(
                source="whois",
                unlisted=True,
                skipped=(
                    f"The registry for .{tld} offers neither an RDAP nor a WHOIS "
                    "service, so expiry and registrar are not available."
                ),
            )
        if tld not in whois.REGISTRIES:
            # No query: there would be nothing to do with the answer.
            return Outcome(
                source="whois",
                server=server,
                unlisted=True,
                error=UNSUPPORTED_FORMAT,
                skipped=(
                    f"The registry for .{tld} answers WHOIS in a format SpatiumDDI "
                    "does not read."
                ),
            )
        parsed = await whois.lookup_domain(name, server, claimed=claimed)
    except whois.WhoisError as exc:
        return Outcome(source="whois", server=exc.server or server, error=exc.code, unlisted=True)
    return Outcome(parsed=parsed, source="whois", server=server, unlisted=True)


_AGEING_STATES = frozenset({"ok", "drift", "expiring", "expired"})


def _leave_to_a_person(
    domain: Domain, *, interval_hours: int, when: datetime
) -> DomainRefreshResult:
    """An automatic run reached a ``manual_only`` row: nothing is sent.

    What was last read stays, and so does the outcome of the last attempt.
    ``whois_last_checked_at`` is not stamped, since nothing was checked.
    """
    state_before = domain.whois_state
    domain.next_check_at = when + timedelta(hours=max(1, interval_hours))
    if domain.data_source is not None and state_before in _AGEING_STATES:
        # The stored expiry date draws nearer whether or not it is read again.
        domain.whois_state = derive_whois_state(
            rdap_returned_data=True,
            expires_at=domain.expires_at,
            expected_nameservers=domain.expected_nameservers or [],
            actual_nameservers=domain.actual_nameservers or [],
            now=when,
        )
    elif (
        domain.data_source is None and domain.lookup_error is None and state_before == "unreachable"
    ):
        # Left by a release with no WHOIS lookup. Nothing is unreachable.
        domain.whois_state = "unknown"
    drift = bool(domain.nameserver_drift)
    signed = domain.dnssec_signed
    return DomainRefreshResult(
        rdap_reachable=False,
        skipped_reason=(
            f"The .{whois.tld_of(domain.name)} registry does not allow automated "
            "lookups; this domain is updated only by Refresh WHOIS."
        ),
        manual_only=True,
        via_whois=True,
        state_before=state_before,
        state_after=domain.whois_state,
        state_changed=(state_before != domain.whois_state),
        registrar_before=domain.registrar,
        registrar_after=domain.registrar,
        registrar_changed=False,
        nameserver_drift_before=drift,
        nameserver_drift_after=drift,
        nameserver_drift_changed=False,
        dnssec_signed_before=signed,
        dnssec_signed_after=signed,
        dnssec_signed_changed=False,
    )


async def refresh_one_domain(
    domain: Domain,
    *,
    interval_hours: int,
    tlds: frozenset[str] | None = None,
    now: datetime | None = None,
    requested_by_person: bool = False,
) -> DomainRefreshResult:
    """Hit RDAP (or WHOIS), write the result back to ``domain``, return a diff.

    Does NOT commit — the caller owns the session.

    ``interval_hours`` controls ``next_check_at`` (now + interval). The
    endpoint passes the same value the task does so a manual refresh
    pushes the next scheduled poll out by the configured cadence
    (avoids duplicate work).

    ``requested_by_person`` is True only for a Refresh someone asked for. A
    ``manual_only`` registry is never asked without it, so a new caller is
    automatic until it says otherwise.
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
    #
    # #6190 — a PUBLIC name whose TLD the bootstrap does not list is asked at
    # the registry's own RDAP server or over port-43 WHOIS instead. Never an
    # undelegated one.
    scope = classify_zone_name(domain.name, tlds=tlds)
    skip_scope: str | None = None
    service: str | None = None
    if scope.scope in ("reserved", "reverse"):
        skip_scope = scope.scope
    else:
        service = await rdap_service_state(domain.name)
        # A public TLD with no RDAP service is not skipped: the WHOIS
        # fallback below asks it (#6190).
        if service == "absent" and scope.scope != "public":
            skip_scope = scope.scope

    if skip_scope is not None:
        domain.whois_last_checked_at = when
        domain.next_check_at = when + timedelta(hours=max(1, interval_hours))
        domain.whois_state = "n/a"
        domain.lookup_error = None
        domain.lookup_server = None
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
        else:
            # Our TLD list is a snapshot, so say only what it and IANA show.
            tld = domain.name.rstrip(".").rsplit(".", 1)[-1]
            reason = (
                f"{domain.name}: .{tld} is not in SpatiumDDI's list of top-level "
                "domains and IANA names no RDAP server for it, so there is nothing "
                "to query."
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

    # No bootstrap, or no server in it: nothing for the RDAP lookup to ask.
    no_server = service in ("unknown", "absent")
    outcome = Outcome(parsed=None if no_server else await lookup_domain(domain.name))
    if outcome.parsed is None and scope.scope == "public":
        if not requested_by_person and service != "present" and whois.is_manual_only(domain.name):
            return _leave_to_a_person(domain, interval_hours=interval_hours, when=when)
        if service == "absent":
            outcome = await lookup_unlisted(domain.name)

    if outcome.error == "too_soon":
        # Asked moments ago: the row already says what that asking found.
        return DomainRefreshResult(
            rdap_reachable=False,
            skipped_reason=None,
            via_whois=outcome.source == "whois",
            registry_lookup=True,
            lookup_error=outcome.error,
            state_before=state_before,
            state_after=state_before,
            state_changed=False,
            registrar_before=registrar_before,
            registrar_after=registrar_before,
            registrar_changed=False,
            nameserver_drift_before=drift_before,
            nameserver_drift_after=drift_before,
            nameserver_drift_changed=False,
            dnssec_signed_before=dnssec_before,
            dnssec_signed_after=dnssec_before,
            dnssec_signed_changed=False,
        )

    parsed = outcome.parsed
    via_whois = outcome.source == "whois"
    hours = max(1, interval_hours)
    if outcome.unlisted:
        hours = max(hours, _UNLISTED_MIN_INTERVAL_HOURS)
    domain.whois_last_checked_at = when
    domain.next_check_at = when + timedelta(hours=hours)
    domain.lookup_error = outcome.error
    domain.lookup_server = outcome.server

    if outcome.skipped is not None:
        domain.whois_state = "n/a"
        # A row that was never looked up has nothing to drift from.
        if not domain.actual_nameservers:
            domain.nameserver_drift = False
        logger.info("domain_whois_skipped", domain=domain.name, reason=outcome.error)
    elif outcome.error == "deferred":
        # The per-server queue was full. Nothing was asked, so the row keeps
        # its state and is due again at the next sweep.
        domain.next_check_at = when
    elif parsed is None:
        # Unreachable — preserve prior facts (registrar / NS / DS) so a
        # transient outage doesn't fire a spurious "registrar changed" alert.
        # Just stamp the state and the check time.
        domain.whois_state = "unreachable"
        if outcome.error == "rate_limited" and outcome.server:
            wait = await whois.backoff_seconds(outcome.server)
            domain.next_check_at = max(domain.next_check_at, when + timedelta(seconds=wait))
    else:
        # A registry that never publishes a field must not erase what another
        # source recorded for it.
        unpublished = set(parsed.get("unpublished") or ())
        for field in (
            "registrar",
            "registrant_org",
            "registered_at",
            "expires_at",
            "last_renewed_at",
        ):
            if field not in unpublished:
                setattr(domain, field, parsed.get(field))
        domain.actual_nameservers = list(parsed.get("nameservers") or [])
        # None: the answer says nothing about DNSSEC.
        if parsed.get("dnssec_signed") is not None:
            domain.dnssec_signed = bool(parsed.get("dnssec_signed"))
        domain.whois_data = parsed.get("raw")
        domain.data_source = outcome.source
        domain.data_fetched_at = when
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
        skipped_reason=outcome.skipped,
        via_whois=via_whois,
        registry_lookup=outcome.unlisted,
        lookup_error=outcome.error,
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
        "source": "whois" if result.via_whois else "rdap",
        "lookup_error": result.lookup_error,
    }


__all__ = [
    "UNSUPPORTED_FORMAT",
    "Outcome",
    "lookup_unlisted",
    "whois_na_reason",
    "manual_refresh_only",
    "unpublished_fields",
    "DnssecStatus",
    "DomainRefreshResult",
    "dnssec_status",
    "forget_unanswered_dnssec",
    "refresh_one_domain",
    "build_refresh_audit_payload",
]
