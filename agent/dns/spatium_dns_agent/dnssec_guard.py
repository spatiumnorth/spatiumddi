"""See BIND9's signed zones through a move to a CSK, and notice unsigned ones (#6011).

A zone on a transition policy (``drivers/bind9.py``) keeps its old KSK beside
the new CSK. Once the CSK signs and its DNSKEY is known everywhere, ``rndc
sign`` has it sign every name, so that nothing is left to re-sign when BIND
withdraws the old ZSK; a re-render then gives the zone the CSK policy itself.
``rndc sign`` is sent only there: on a zone whose KSK is retiring it leaves the
DNSKEY set signed by the CSK alone, which the parent's DS does not vouch for.

An earlier release moved zones in one step, which can leave a zone with no
RRSIG at all a day later while ``rndc zonestatus`` still calls it secure. So
named is also asked, with DO, for names in each signed zone. The apex alone
does not tell: a later change to the zone signs the apex again and leaves every
other record without a signature, so a name that does not exist and a few of
the zone's own records are asked too. A zone that keeps answering without
signatures is signed again from its raw copy, and reported on the server row if
that does not help. The driver is told, so that a start of the agent, which
otherwise keeps the signed copy (#6139), signs such a zone from the raw one.

What needs doing is read from named each time, so it holds across a restart of
the agent or of named.
"""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import structlog

from .drivers.bind9 import _rndc_run, _zone_key_name

try:  # pragma: no cover - runtime-optional, as in the driver
    import dns.flags
    import dns.message
    import dns.query
    import dns.rcode
    import dns.rdatatype
    import dns.tsig
    import dns.tsigkeyring
except ImportError:  # pragma: no cover
    dns = None  # type: ignore[assignment]

log = structlog.get_logger(__name__)

#: A pass over the zones: a few loopback queries a signed zone, and ``rndc``
#: only for a zone mid-move or without signatures.
CHECK_SECONDS = 60.0
#: A zone must be seen without signatures twice, this far apart, before it is
#: touched: a zone being signed for the first time passes through that state.
BARE_CONFIRM_SECONDS = 30.0
BACKOFF_MAX_SECONDS = 3600.0
#: While named lists signing work and the serial keeps moving, a zone is left
#: alone: a large first signing takes this form. Past this long that stops
#: holding for a zone that has retired a key, which a stripped zone taking
#: dynamic updates has and a first signing has not. Doubled after each attempt.
PENDING_MAX_SECONDS = 900.0
#: Asked for so that the answer is a denial (or a wildcard's).
_ABSENT_LABEL = "_spatium-dnssec-probe"
#: The zone's own records asked for, beside the apex and the absent name.
_PROBE_RECORDS = 3
_PROBE_TYPES = ("A", "AAAA", "TXT", "CNAME", "MX", "SRV")
#: A finished move asks for one re-render; asked again for the same zones
#: only if they are still waiting this much later (a failed apply).
RERENDER_RETRY_SECONDS = 600.0

#: ``rndc signing -list`` lines for work named has not finished.
_PENDING = ("signing with", "removing signatures", "creating", "pending", "removing nsec")
_QUERY_TIMEOUT_S = 5.0
_KEY_LINE = re.compile(r"^key:\s+\d+\s+\([^)]+\),\s+(KSK|ZSK|CSK)")
_STATE_LINE = re.compile(r"^-\s+(dnskey|zone rrsig):\s+(\w+)")


def probe_records(zone: str, records: list[dict[str, Any]]) -> tuple[tuple[str, str], ...]:
    """A few of ``zone``'s records that a signed copy signs: not at the apex,
    not at or below a delegation (glue is served unsigned by design)."""

    def relative(record: dict[str, Any]) -> str:
        name = str(record.get("name") or "").lower().rstrip(".")
        name = name.removesuffix("." + zone.lower())
        return "@" if name in ("", zone.lower()) else name

    cuts = {
        relative(r) for r in records if str(r.get("type") or r.get("record_type")).upper() == "NS"
    } - {"@"}
    out: list[tuple[str, str]] = []
    for record in records:
        rtype = str(record.get("type") or record.get("record_type")).upper()
        name = relative(record)
        if rtype not in _PROBE_TYPES or name == "@" or "*" in name:
            continue
        # The name and each of its parents, so that a zone of many
        # delegations does not cost its records times its cuts.
        labels = name.split(".")
        if any(".".join(labels[i:]) in cuts for i in range(len(labels))):
            continue
        out.append((f"{name}.{zone}", rtype))
        if len(out) == _PROBE_RECORDS:
            break
    return tuple(out)


def unsigned_answer(answer: Any) -> bool:
    """Whether an answer from a signed zone (asked with DO) lacks a signature:
    the records themselves, or for a denial the NSEC / NSEC3 proving it. A
    SERVFAIL or a refusal says nothing about the signatures."""
    if answer.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
        return False
    if answer.answer:
        return not any(r.rdtype == dns.rdatatype.RRSIG for r in answer.answer)
    denial = (dns.rdatatype.NSEC, dns.rdatatype.NSEC3)
    return not any(r.rdtype == dns.rdatatype.RRSIG and r.covers in denial for r in answer.authority)


def csk_ready(status: str) -> bool:
    """Whether ``rndc dnssec -status`` shows a CSK that signs zone records and
    whose DNSKEY no resolver can be missing."""
    keys: list[tuple[str, dict[str, str]]] = []
    for raw in status.splitlines():
        line = raw.strip()
        if m := _KEY_LINE.match(line):
            keys.append((m.group(1), {}))
        elif keys and (s := _STATE_LINE.match(line)):
            keys[-1][1][s.group(1)] = s.group(2)
    return any(
        role == "CSK"
        and state.get("dnskey") == "omnipresent"
        and state.get("zone rrsig") in ("rumoured", "omnipresent")
        for role, state in keys
    )


@dataclass
class _Zone:
    """One zone (in one view) seen without signatures."""

    attempts: int = 0
    not_before: float = 0.0
    bare_since: float | None = None
    #: A re-sign is asked for and the sync thread has not run it yet.
    queued: bool = False
    #: While named lists signing work: since when, and the serial last seen.
    pending_since: float | None = None
    serial: int | None = None
    unrepaired: bool = False


@dataclass(frozen=True)
class Target:
    zone: str  # no trailing dot
    view: str | None
    probe: tuple[str, str] | None = field(default=None, compare=False)
    #: ``(name, type)`` of records named should serve signed.
    records: tuple[tuple[str, str], ...] = field(default=(), compare=False)

    @property
    def key(self) -> str:
        return f"{self.zone.lower()}|{self.view or ''}"

    @property
    def scope(self) -> list[str]:
        return [self.zone, "IN", self.view] if self.view else [self.zone]

    @property
    def label(self) -> str:
        return f"{self.zone} (view {self.view})" if self.view else self.zone


class DnssecGuard:
    def __init__(
        self,
        driver: Any,
        applied: Callable[[], tuple[dict[str, Any] | None, list[str]]],
        rerender: Callable[[], None] | None = None,
        resign: Callable[[list[tuple[str, str | None]]], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """``applied`` returns the last applied bundle (zone names, types and
        DNSSEC flags are enough) and the names of its views, in order.
        ``rerender`` and ``resign`` hand work to the thread that applies
        config."""
        self.driver = driver
        self.applied = applied
        self.rerender = rerender
        self.resign = resign
        self.clock = clock
        self._rerender_not_before = 0.0
        self._rerender_asked: frozenset[str] = frozenset()
        self._zones: dict[str, _Zone] = {}
        #: Zones mid-move whose CSK has been told to sign every name. Memory is
        #: enough: after a restart named signs from the raw zone with every
        #: key, and a repeated ``rndc sign`` on a transition policy is harmless.
        self._signed: set[str] = set()
        #: Zones still without signatures after a re-sign. Replaced whole, so
        #: the sync thread can read it without a lock.
        self.unsigned: tuple[str, ...] = ()
        self._stop = threading.Event()

    # ── lifecycle ────────────────────────────────────────────────────────
    def stop(self) -> None:
        self._stop.set()

    def run(self) -> None:
        delay = BARE_CONFIRM_SECONDS / 2
        while not self._stop.wait(delay):
            try:
                delay = self.check()
            except Exception:  # noqa: BLE001 — never let one pass end the watch
                log.exception("dnssec_guard_failed")
                delay = CHECK_SECONDS

    # ── what to look at ──────────────────────────────────────────────────
    def targets(self) -> list[Target]:
        bundle, views = self.applied()
        if not bundle:
            return []
        # Every zone, not only the signed ones: a name signed in one view may
        # be unsigned, or a secondary, in another.
        zones = {
            (_zone_key_name(z.get("name")), z.get("view_name") or None): z
            for z in bundle.get("zones") or []
        }
        signed = {
            key
            for key, z in zones.items()
            if z.get("dnssec_enabled") and z.get("type", "primary") in {"primary", "master"}
        }
        if not signed or not self.driver.daemon_running():
            return []
        probes = {name: self.driver.view_probe(n) for n, name in enumerate(views)}
        out = []
        for zone, view in self.driver.rendered_zone_views():
            key = _zone_key_name(zone)
            if (key, view) not in signed:
                continue
            entry = zones[(key, view)]
            name = zone.rstrip(".")
            out.append(
                Target(
                    name,
                    view,
                    probes.get(view) if view else None,
                    probe_records(name, entry.get("records") or []),
                )
            )
        return out

    # ── named I/O ────────────────────────────────────────────────────────
    def _rndc(self, *args: str) -> tuple[int, str, str]:
        return _rndc_run(self.driver._rndc_base(), *args)

    def _query(self, t: Target, name: str, rdtype: str) -> Any | None:
        """named's answer for ``name`` in the zone, or None if it gave none
        that says anything about the zone."""
        if dns is None:  # pragma: no cover
            return None
        try:
            q = dns.message.make_query(name + ".", rdtype, want_dnssec=True)
            q.flags &= ~dns.flags.RD
            if t.probe is not None:
                q.use_tsig(
                    dns.tsigkeyring.from_text({t.probe[0]: t.probe[1]}),
                    keyname=t.probe[0],
                    algorithm=dns.tsig.HMAC_SHA256,
                )
            r = dns.query.tcp(q, "127.0.0.1", timeout=_QUERY_TIMEOUT_S)
        except Exception as e:  # noqa: BLE001 — unreadable means unknown
            log.debug("dnssec_guard_query_failed", zone=t.zone, error=str(e)[:200])
            return None
        return r

    def is_bare(self, t: Target) -> bool | None:
        """Whether the zone answers without signatures; None if named does not
        answer for it."""
        apex = self._query(t, t.zone, "NS")
        if apex is None or apex.rcode() != 0 or not apex.flags & dns.flags.AA or not apex.answer:
            return None
        if unsigned_answer(apex):
            return True
        for name, rtype in ((f"{_ABSENT_LABEL}.{t.zone}", "A"), *t.records):
            answer = self._query(t, name, rtype)
            if answer is None:
                continue
            # A referral is not this zone's data.
            if answer.rcode() == 0 and not answer.flags & dns.flags.AA:
                continue
            if unsigned_answer(answer):
                return True
        return False

    def _pending(self, t: Target) -> bool:
        rc, out, _ = self._rndc("signing", "-list", *t.scope)
        if rc != 0:
            return True  # not loaded, or named busy: ask again later
        return any(ln.strip().lower().startswith(_PENDING) for ln in out.splitlines())

    def _signing(self, t: Target, z: _Zone, now: float) -> bool:
        """Whether the signing work named lists is still being done.

        The list alone does not say: a zone that lost its signatures can keep a
        "Signing with key" entry that never finishes. A signer at work commits
        in batches, so the serial moves between two looks.
        """
        answer = self._query(t, t.zone, "SOA")
        if answer is None or not answer.answer:
            return True
        serial = answer.answer[0][0].serial
        if z.pending_since is None:
            z.pending_since = now
        elif serial == z.serial:
            return False
        elif now - z.pending_since >= PENDING_MAX_SECONDS * 2**z.attempts:
            if self.driver.has_retired_key(t.zone):
                return False
        z.serial = serial
        return True

    # ── one pass ─────────────────────────────────────────────────────────
    def check(self) -> float:
        """Look at every signed zone once; return the seconds to the next pass."""
        self._finish_moves()
        targets = self.targets()
        delay = CHECK_SECONDS
        stripped: list[tuple[str, str | None]] = []
        for t in targets:
            if self._stop.is_set():
                break
            try:
                self._sign_move(t)
                delay = min(delay, self._check_zone(t, stripped))
            except Exception:  # noqa: BLE001 — one zone must not hide the rest
                log.exception("dnssec_guard_zone_failed", zone=t.label)
        if stripped and self.resign is not None:
            self.resign(stripped)
        live = {t.key for t in targets}
        self._zones = {k: v for k, v in self._zones.items() if k in live}
        self.unsigned = tuple(
            t.label for t in targets if (z := self._zones.get(t.key)) and z.unrepaired
        )
        return delay

    def resigned(self, zones: list[tuple[str, str | None]]) -> None:
        """The re-sign asked for has been run, or has failed: look again.
        Until then a zone is neither asked for again nor called unrepaired,
        however long an apply or a long-poll holds the sync thread."""
        for zone, view in zones:
            if z := self._zones.get(Target(zone, view).key):
                z.queued, z.bare_since = False, None

    def _finish_moves(self) -> None:
        if self.rerender is None:
            return
        finished = self.driver.csk_moves_finished()
        now = self.clock()
        if not finished or (finished <= self._rerender_asked and now < self._rerender_not_before):
            return
        self._rerender_asked = finished
        self._rerender_not_before = now + RERENDER_RETRY_SECONDS
        log.info("dnssec_csk_move_finished", zones=len(finished))
        self.rerender()

    def _sign_move(self, t: Target) -> None:
        if _zone_key_name(t.zone) not in self.driver.csk_move_zones():
            self._signed.discard(t.key)
            return
        if t.key in self._signed:
            return
        rc, out, _ = self._rndc("dnssec", "-status", *t.scope)
        if rc != 0 or not csk_ready(out):
            return
        rc, out, err = self._rndc("sign", *t.scope)
        if rc != 0:
            log.warning("dnssec_csk_move_sign_failed", zone=t.label, error=(err or out)[:200])
            return
        self._signed.add(t.key)
        log.info("dnssec_csk_move_signing", zone=t.label)

    def _check_zone(self, t: Target, stripped: list[tuple[str, str | None]]) -> float:
        bare = self.is_bare(t)
        if bare is None:
            return CHECK_SECONDS
        if not bare:
            self.driver.note_zone_signatures(t.zone, t.view, True)
            self._zones.pop(t.key, None)
            return CHECK_SECONDS
        now = self.clock()
        z = self._zones.setdefault(t.key, _Zone())
        if z.bare_since is None:
            z.bare_since = now
        if z.queued:
            return BARE_CONFIRM_SECONDS / 2
        if now - z.bare_since < BARE_CONFIRM_SECONDS:
            return BARE_CONFIRM_SECONDS / 2
        if self._pending(t) and self._signing(t, z, now):
            z.bare_since = now
            return BARE_CONFIRM_SECONDS / 2
        # Signed again once already and still bare: say so.
        z.unrepaired = z.attempts > 0
        if now < z.not_before:
            return CHECK_SECONDS
        z.attempts += 1
        z.not_before = now + min(60.0 * 2 ** (z.attempts - 1), BACKOFF_MAX_SECONDS)
        z.bare_since = z.pending_since = z.serial = None
        z.queued = True
        log.warning("dnssec_zone_unsigned", zone=t.label, attempt=z.attempts)
        self.driver.note_zone_signatures(t.zone, t.view, False)
        stripped.append((t.zone, t.view))
        return BARE_CONFIRM_SECONDS / 2
