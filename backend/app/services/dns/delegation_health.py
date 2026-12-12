"""Delegation health checks (#4736).

A zone can be served correctly by its own servers and still be unreachable
because the delegation above it is wrong: the parent's NS set names a
retired server, glue points at an old address, the parent and the zone's own
apex NS disagree, or the parent publishes a DS the zone no longer signs
with. Nothing re-checked these after ``delegation.py`` wrote them; this does.

Two sources for "what the parent publishes":

* ``group`` — the parent is a primary zone in the same server group (and
  view): its own NS / glue / DS rows are read from the database. No traffic
  leaves the install, so this is what internal and split-horizon zones get.
* ``public`` — the zone's name-scope (#986) is ``public`` and has no parent
  in the group: a recursive resolver finds the parent zone's nameservers, and
  those are asked, non-recursively, for the delegation. That sends the zone
  name to the public DNS, so it is gated by its own platform switch
  (``dns_delegation_public_lookup_enabled``, default off; docs/PRIVACY.md).

"What the zone serves" is the zone's apex NS, the addresses of its in-zone
NS names, and the DS the signer reported (#49). Each parent nameserver is
also asked, directly, whether it answers authoritatively for the zone.

:func:`compare` is pure so the verdict is testable without a network;
:func:`check_zone` does the gathering and stores nothing (the caller does).
"""

from __future__ import annotations

import asyncio
import ipaddress
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSDelegationCheck, DNSRecord, DNSZone
from app.services.dns.delegation import child_label_in_parent, find_parent_zone, is_in_bailiwick
from app.services.dns.name_scope import classify_zone_name

logger = structlog.get_logger(__name__)

# Per-query timeout, the cap on nameservers asked per zone, and the wall
# clock for one whole zone: one slow nameserver must never hold the sweep.
QUERY_TIMEOUT_S = 3.0
MAX_PARENT_SERVERS = 6
MAX_PROBED_NS = 8
ZONE_DEADLINE_S = 40.0

# status values stored on ``DNSDelegationCheck``
HEALTHY = "healthy"
WARNING = "warning"
UNHEALTHY = "unhealthy"
SKIPPED = "skipped"
ERROR = "error"

# finding codes
LAME = "lame"
NS_MISMATCH = "ns_mismatch"
GLUE_MISSING = "glue_missing"
GLUE_MISMATCH = "glue_mismatch"
SINGLE_NS = "single_ns"
DS_MISMATCH = "ds_mismatch"
DS_STALE = "ds_stale"
DS_MISSING = "ds_missing"
NO_DELEGATION = "no_delegation"
NS_UNRESOLVED = "ns_unresolved"
PROBE_SKIPPED = "probe_skipped"

# ``(address, qname, rdtype, recursion_desired)`` -> a dns.message.Message.
QueryFn = Callable[[str, str, str, bool], Awaitable[Any]]


@dataclass
class Finding:
    code: str
    severity: str  # "error" | "warning" | "info"
    subject: str
    message: str

    def as_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "subject": self.subject,
            "message": self.message,
        }


@dataclass
class ParentView:
    """What the parent publishes about the zone."""

    source: str  # "group" | "public"
    parent_name: str
    ns: set[str] = field(default_factory=set)
    glue: dict[str, set[str]] = field(default_factory=dict)
    # ``None``: the DS RRset could not be read (not "there is none").
    ds: set[str] | None = None


@dataclass
class ChildView:
    """What the zone itself serves."""

    ns: set[str] = field(default_factory=set)
    addrs: dict[str, set[str]] = field(default_factory=dict)
    ds: set[str] = field(default_factory=set)
    signed: bool = False


@dataclass
class CheckResult:
    status: str
    summary: str
    source: str | None = None
    parent_name: str | None = None
    findings: list[Finding] = field(default_factory=list)
    parent_ns: list[str] | None = None
    child_ns: list[str] | None = None


def norm_host(name: str) -> str:
    """Lower-case, no trailing dot: the form every set here is keyed on."""
    return name.strip().lower().rstrip(".")


def norm_addr(value: str) -> str:
    """Canonical text of an IP address, so ``2001:0db8::1`` equals ``2001:db8::1``.

    Anything that is not an address is returned stripped, unchanged.
    """
    v = value.strip()
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        return v


def norm_ds(text: str) -> str | None:
    """``keytag algorithm digesttype digest`` lower-cased, or None.

    Accepts a bare rdata ("1234 13 2 ABCD...") and a full presentation line
    ("example.com. 3600 IN DS 1234 13 2 ABCD..."), which is what the signer
    reports.
    """
    parts = text.replace("(", " ").replace(")", " ").split()
    if "DS" in parts:
        parts = parts[parts.index("DS") + 1 :]
    if len(parts) < 4 or not parts[0].isdigit() or not parts[1].isdigit():
        return None
    return f"{parts[0]} {parts[1]} {parts[2]} {''.join(parts[3:]).lower()}"


def _sev_to_status(findings: list[Finding]) -> str:
    if any(f.severity == "error" for f in findings):
        return UNHEALTHY
    if any(f.severity == "warning" for f in findings):
        return WARNING
    return HEALTHY


def compare(
    zone_name: str,
    parent: ParentView,
    child: ChildView,
    probes: dict[str, str | None] | None = None,
) -> list[Finding]:
    """The findings from what the parent publishes against what the zone serves.

    ``probes`` maps a parent nameserver to None (answered authoritatively),
    or the reason it did not. A nameserver that was not probed is absent.
    """
    out: list[Finding] = []
    apex = norm_host(zone_name)

    if not parent.ns:
        out.append(
            Finding(
                NO_DELEGATION,
                "error",
                apex,
                f"{parent.parent_name.rstrip('.')} publishes no NS records for {apex}, so "
                "resolvers cannot find the zone through its parent.",
            )
        )
    else:
        only_parent = sorted(parent.ns - child.ns)
        only_child = sorted(child.ns - parent.ns)
        if child.ns and (only_parent or only_child):
            bits = []
            if only_parent:
                bits.append(f"only at the parent: {', '.join(only_parent)}")
            if only_child:
                bits.append(f"only in the zone: {', '.join(only_child)}")
            out.append(
                Finding(
                    NS_MISMATCH,
                    "error" if only_parent else "warning",
                    apex,
                    "The parent's NS set and the zone's own apex NS differ ("
                    + "; ".join(bits)
                    + ").",
                )
            )
        if len(parent.ns) == 1:
            out.append(
                Finding(
                    SINGLE_NS,
                    "warning",
                    apex,
                    f"The delegation has a single nameserver ({next(iter(parent.ns))}); "
                    "if it is down the zone is unreachable.",
                )
            )

    # Glue: an in-zone NS name cannot be resolved without it.
    for host in sorted(parent.ns):
        if not is_in_bailiwick(apex, host):
            continue
        glue = parent.glue.get(host, set())
        actual = child.addrs.get(host, set())
        if not glue:
            out.append(
                Finding(
                    GLUE_MISSING,
                    "error",
                    host,
                    f"{host} is inside {apex} but the parent publishes no glue for it, so "
                    "resolvers cannot reach it.",
                )
            )
        elif actual and glue != actual:
            out.append(
                Finding(
                    GLUE_MISMATCH,
                    "error",
                    host,
                    f"Glue for {host} at the parent is {', '.join(sorted(glue))} but the "
                    f"zone serves {', '.join(sorted(actual))}.",
                )
            )

    for host, reason in sorted((probes or {}).items()):
        if reason is None:
            continue
        out.append(Finding(LAME, "error", host, f"Lame delegation: {host} {reason}."))

    # DS: only judged when the parent's DS RRset was read.
    if parent.ds is not None:
        if child.signed and child.ds:
            if not parent.ds:
                out.append(
                    Finding(
                        DS_MISSING,
                        "warning",
                        apex,
                        "The zone is DNSSEC-signed but the parent publishes no DS, so the "
                        "chain of trust is not anchored (the zone validates as insecure).",
                    )
                )
            elif not (parent.ds & child.ds):
                out.append(
                    Finding(
                        DS_MISMATCH,
                        "error",
                        apex,
                        "None of the parent's DS records matches the zone's current keys; "
                        "validating resolvers will return SERVFAIL.",
                    )
                )
        elif not child.signed and parent.ds:
            out.append(
                Finding(
                    DS_STALE,
                    "error",
                    apex,
                    "The parent publishes a DS for an unsigned zone; validating resolvers "
                    "will return SERVFAIL until it is removed.",
                )
            )
    return out


# ── group source ────────────────────────────────────────────────────────


def _rel_to(zone_name: str, host: str) -> str:
    """The label of ``host`` relative to the zone apex ("@" for the apex)."""
    z, h = norm_host(zone_name), norm_host(host)
    return "@" if h == z else h[: -len(z) - 1]


async def _records(db: AsyncSession, zone_id: uuid.UUID) -> list[DNSRecord]:
    res = await db.execute(select(DNSRecord).where(DNSRecord.zone_id == zone_id))
    return list(res.scalars().all())


def child_view_from_records(zone: DNSZone, records: list[DNSRecord]) -> ChildView:
    ns = {norm_host(r.value) for r in records if r.record_type == "NS" and r.name == "@"}
    addrs: dict[str, set[str]] = {}
    for host in ns:
        if not is_in_bailiwick(zone.name, host):
            continue
        rel = _rel_to(zone.name, host)
        found = {
            norm_addr(r.value) for r in records if r.record_type in ("A", "AAAA") and r.name == rel
        }
        if found:
            addrs[host] = found
    ds = {d for d in (norm_ds(str(x)) for x in zone.dnssec_ds_records or []) if d}
    return ChildView(ns=ns, addrs=addrs, ds=ds, signed=bool(zone.dnssec_enabled))


def parent_view_from_records(
    parent: DNSZone, child: DNSZone, records: list[DNSRecord]
) -> ParentView:
    label = child_label_in_parent(parent, child)
    ns = {norm_host(r.value) for r in records if r.record_type == "NS" and r.name == label}
    glue: dict[str, set[str]] = {}
    for host in ns:
        if not host.endswith("." + norm_host(parent.name)):
            continue
        rel = _rel_to(parent.name, host)
        found = {
            norm_addr(r.value) for r in records if r.record_type in ("A", "AAAA") and r.name == rel
        }
        if found:
            glue[host] = found
    ds = {
        d
        for d in (norm_ds(r.value) for r in records if r.record_type == "DS" and r.name == label)
        if d
    }
    return ParentView(source="group", parent_name=parent.name, ns=ns, glue=glue, ds=ds)


# ── network ─────────────────────────────────────────────────────────────


async def dns_query(address: str, qname: str, rdtype: str, rd: bool) -> Any:
    """One UDP query (TCP on truncation) with the module timeout."""
    import dns.asyncquery  # noqa: PLC0415
    import dns.flags  # noqa: PLC0415
    import dns.message  # noqa: PLC0415

    q = dns.message.make_query(qname, rdtype, want_dnssec=False)
    if not rd:
        q.flags &= ~dns.flags.RD
    response, _used_tcp = await dns.asyncquery.udp_with_fallback(
        q, address, timeout=QUERY_TIMEOUT_S
    )
    return response


def _rrset_values(msg: Any, section: str, owner: str, rdtype: str) -> list[Any]:
    import dns.rdatatype  # noqa: PLC0415

    want = dns.rdatatype.from_text(rdtype)
    out: list[Any] = []
    for rrset in getattr(msg, section):
        if rrset.rdtype == want and norm_host(rrset.name.to_text()) == owner:
            out.extend(rrset)
    return out


async def probe_nameserver(query: QueryFn, address: str, zone_name: str) -> str | None:
    """None when ``address`` answers authoritatively for the zone, else why not."""
    import dns.flags  # noqa: PLC0415
    import dns.rcode  # noqa: PLC0415

    try:
        msg = await asyncio.wait_for(query(address, zone_name, "SOA", False), QUERY_TIMEOUT_S * 2)
    except TimeoutError:
        return f"({address}) did not answer"
    except Exception as exc:  # noqa: BLE001 - any transport failure is "did not answer"
        return f"({address}) did not answer: {type(exc).__name__}"
    rcode = msg.rcode()
    if rcode != 0:
        return f"({address}) answered {dns.rcode.to_text(rcode)} for the zone"
    if not msg.flags & dns.flags.AA:
        return f"({address}) is not authoritative for the zone"
    if not _rrset_values(msg, "answer", norm_host(zone_name), "SOA"):
        return f"({address}) is authoritative but holds no SOA for the zone"
    return None


async def _addresses(resolver: Any, host: str) -> set[str]:
    out: set[str] = set()
    for rdtype in ("A", "AAAA"):
        try:
            ans = await resolver.resolve(host, rdtype)
        except Exception:  # noqa: BLE001, S112 - an unresolvable name simply has no address
            continue
        out.update(str(r) for r in ans)
    return out


def _resolver() -> Any:
    import dns.asyncresolver  # noqa: PLC0415

    r = dns.asyncresolver.Resolver()
    r.lifetime = 6.0
    r.timeout = QUERY_TIMEOUT_S
    return r


async def fetch_public_parent(
    zone_name: str, query: QueryFn, resolver: Any
) -> tuple[ParentView | None, str | None]:
    """The delegation the zone's real parent publishes, or ``(None, why)``.

    The recursive resolver only locates the parent's nameservers; the
    delegation itself is read from those servers, non-recursively, because a
    recursive answer would be the child's own data and prove nothing.
    """
    import dns.flags  # noqa: PLC0415
    import dns.rcode  # noqa: PLC0415
    import dns.rdatatype  # noqa: PLC0415

    labels = norm_host(zone_name).split(".")
    parent_name = ""
    parent_hosts: list[str] = []
    for i in range(1, len(labels)):
        cand = ".".join(labels[i:])
        try:
            ans = await resolver.resolve(cand + ".", "NS")
        except (
            Exception
        ):  # noqa: BLE001, S112 - not an apex (or not answering): try the next suffix up
            continue
        parent_hosts = [norm_host(str(r)) for r in ans]
        parent_name = cand + "."
        break
    if not parent_hosts:
        return None, "could not find the parent zone's nameservers"

    addrs: list[str] = []
    for host in parent_hosts[:MAX_PARENT_SERVERS]:
        for a in sorted(await _addresses(resolver, host + ".")):
            if a not in addrs:
                addrs.append(a)
    for addr in addrs[:MAX_PARENT_SERVERS]:
        try:
            msg = await asyncio.wait_for(query(addr, zone_name, "NS", False), QUERY_TIMEOUT_S * 2)
        except Exception:  # noqa: BLE001, S112 - try the parent's next nameserver
            continue
        view = ParentView(source="public", parent_name=parent_name)
        if msg.rcode() == dns.rcode.NXDOMAIN and msg.flags & dns.flags.AA:
            # The parent itself says the name does not exist: that is the
            # answer ("no delegation"), not a failure to ask.
            return view, None
        if msg.rcode() != 0:
            continue
        # A referral carries the NS RRset in the authority section; a parent
        # that also serves the zone answers it instead (not a delegation).
        if _rrset_values(msg, "answer", norm_host(zone_name), "NS"):
            return (
                None,
                "the parent's nameserver serves the zone itself; there is no delegation to check",
            )
        view.ns = {
            norm_host(str(r)) for r in _rrset_values(msg, "authority", norm_host(zone_name), "NS")
        }
        for rrset in msg.additional:
            if rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                view.glue.setdefault(norm_host(rrset.name.to_text()), set()).update(
                    norm_addr(str(r)) for r in rrset
                )
        try:
            ds_msg = await asyncio.wait_for(
                query(addr, zone_name, "DS", False), QUERY_TIMEOUT_S * 2
            )
            if ds_msg.rcode() == 0:
                view.ds = {
                    d
                    for d in (
                        norm_ds(r.to_text())
                        for r in _rrset_values(ds_msg, "answer", norm_host(zone_name), "DS")
                    )
                    if d
                }
        except Exception:  # noqa: BLE001 - DS unreadable: leave it None, never "none published"
            logger.debug("delegation_ds_unreadable", zone=zone_name)
        return view, None
    return None, "no nameserver of the parent zone answered"


# ── orchestration ───────────────────────────────────────────────────────


async def _probe_all(
    db: AsyncSession,
    parent: ParentView,
    child: ChildView,
    zone_name: str,
    query: QueryFn,
    resolver: Any | None,
) -> tuple[dict[str, str | None], list[Finding]]:
    """Ask each parent nameserver whether it is authoritative for the zone."""
    from app.services.ipam.probe_policy import check_probe_target  # noqa: PLC0415

    probes: dict[str, str | None] = {}
    notes: list[Finding] = []
    pending: list[tuple[str, list[str]]] = []
    for host in sorted(parent.ns)[:MAX_PROBED_NS]:
        addrs = set(parent.glue.get(host, set())) | set(child.addrs.get(host, set()))
        if not addrs and resolver is not None:
            addrs = await _addresses(resolver, host + ".")
        if not addrs:
            if resolver is not None:
                probes[host] = "does not resolve to an address"
            else:
                notes.append(
                    Finding(
                        NS_UNRESOLVED,
                        "info",
                        host,
                        f"{host} has no address known to the group, so it was not probed.",
                    )
                )
            continue
        to_probe: list[str] = []
        for addr in sorted(addrs):
            try:
                ipaddress.ip_address(addr)
            except ValueError:
                continue
            verdict = await check_probe_target(db, addr)
            if verdict.blocked:
                notes.append(
                    Finding(PROBE_SKIPPED, "info", host, verdict.message(action="Probing"))
                )
                continue
            to_probe.append(addr)
        if to_probe:
            pending.append((host, to_probe))
    # Ask every address at once: a blackholed nameserver costs one timeout for
    # the whole zone, not one per address, so the zone deadline is not eaten.
    answers = await asyncio.gather(
        *(probe_nameserver(query, a, zone_name) for _h, addrs_ in pending for a in addrs_)
    )
    it = iter(answers)
    for host, addrs_ in pending:
        results = [next(it) for _ in addrs_]
        # Lame only when no address of the host answers.
        probes[host] = None if None in results else results[0]
    return probes, notes


async def check_zone(
    db: AsyncSession,
    zone: DNSZone,
    *,
    public_lookup: bool,
    query: QueryFn | None = None,
    resolver: Any | None = None,
) -> CheckResult:
    """Run the delegation check of one zone. Reads; stores nothing."""
    query = query or dns_query
    if (zone.zone_type or "primary") != "primary":
        return CheckResult(
            SKIPPED, f"A {zone.zone_type} zone takes its data from its masters; not checked."
        )
    if not norm_host(zone.name):
        return CheckResult(SKIPPED, "The root zone has no parent.")

    records = await _records(db, zone.id)
    child = child_view_from_records(zone, records)

    parent_zone = await find_parent_zone(db, zone.group_id, zone.name, zone.view_id)
    parent: ParentView | None = None
    live_resolver: Any | None = None
    if parent_zone is not None and (parent_zone.zone_type or "primary") == "primary":
        parent = parent_view_from_records(parent_zone, zone, await _records(db, parent_zone.id))
        if not parent.ns:
            # No delegation written in the parent: the zone is a sibling zone
            # the group serves, not a delegated child. Nothing to compare.
            return CheckResult(
                SKIPPED,
                f"{parent_zone.name.rstrip('.')} holds no delegation for this zone.",
                source="group",
                parent_name=parent_zone.name,
            )
    else:
        scope = classify_zone_name(zone.name)
        if scope.scope != "public":
            return CheckResult(
                SKIPPED,
                f"No parent zone in this group and the name is {scope.scope}, not public "
                "(nothing to look up).",
            )
        if not public_lookup:
            return CheckResult(
                SKIPPED,
                "A public zone: checking its parent means asking the public DNS, which is "
                "off (Settings, DNS, delegation health).",
            )
        live_resolver = resolver or _resolver()
        parent, why = await fetch_public_parent(zone.name, query, live_resolver)
        if parent is None:
            return CheckResult(ERROR, f"Could not read the delegation: {why}.")

    probes, notes = await _probe_all(db, parent, child, zone.name, query, live_resolver)
    findings = compare(zone.name, parent, child, probes) + notes
    status = _sev_to_status(findings)
    n_bad = sum(1 for f in findings if f.severity in ("error", "warning"))
    summary = (
        "Delegation matches."
        if status == HEALTHY
        else f"{n_bad} delegation problem{'s' if n_bad != 1 else ''}."
    )
    return CheckResult(
        status=status,
        summary=summary,
        source=parent.source,
        parent_name=parent.parent_name,
        findings=findings,
        parent_ns=sorted(parent.ns),
        child_ns=sorted(child.ns),
    )


# ── storage + sweep ─────────────────────────────────────────────────────

# One sweep never runs longer than this; the zones it did not reach are the
# stalest ones next time (the order is oldest check first).
SWEEP_BUDGET_S = 20 * 60.0
SWEEP_ZONE_CAP = 1000


async def run_check(db: AsyncSession, zone: DNSZone, *, public_lookup: bool) -> CheckResult:
    """:func:`check_zone` under the per-zone deadline; never raises."""
    try:
        return await asyncio.wait_for(
            check_zone(db, zone, public_lookup=public_lookup), ZONE_DEADLINE_S
        )
    except TimeoutError:
        return CheckResult(ERROR, f"The check did not finish within {int(ZONE_DEADLINE_S)} s.")
    except Exception as exc:  # noqa: BLE001 - one bad zone must not end the sweep
        logger.warning("delegation_check_failed", zone=zone.name, error=str(exc))
        return CheckResult(ERROR, f"The check failed: {type(exc).__name__}.")


async def store_result(db: AsyncSession, zone: DNSZone, result: CheckResult) -> DNSDelegationCheck:
    """Replace the zone's stored result (one row per zone). Does not commit."""
    from datetime import UTC, datetime  # noqa: PLC0415

    row = await db.scalar(select(DNSDelegationCheck).where(DNSDelegationCheck.zone_id == zone.id))
    if row is None:
        row = DNSDelegationCheck(zone_id=zone.id)
        db.add(row)
    row.status = result.status
    row.source = result.source
    row.parent_name = result.parent_name
    row.summary = result.summary
    row.findings = [f.as_dict() for f in result.findings]
    row.parent_ns = result.parent_ns
    row.child_ns = result.child_ns
    row.checked_at = datetime.now(UTC)
    return row


async def sweep(db: AsyncSession, *, public_lookup: bool) -> dict[str, int]:
    """Check every primary zone, stalest first. Commits per zone."""
    import time  # noqa: PLC0415

    stmt = (
        select(DNSZone)
        .outerjoin(DNSDelegationCheck, DNSDelegationCheck.zone_id == DNSZone.id)
        .where(DNSZone.zone_type == "primary")
        .order_by(DNSDelegationCheck.checked_at.asc().nulls_first(), DNSZone.name)
        .limit(SWEEP_ZONE_CAP)
    )
    zones = list((await db.execute(stmt)).scalars().all())
    counts: dict[str, int] = {"checked": 0}
    started = time.monotonic()
    for zone in zones:
        if time.monotonic() - started > SWEEP_BUDGET_S:
            counts["deferred"] = len(zones) - counts["checked"]
            break
        result = await run_check(db, zone, public_lookup=public_lookup)
        await store_result(db, zone, result)
        await db.commit()
        counts["checked"] += 1
        counts[result.status] = counts.get(result.status, 0) + 1
    return counts
