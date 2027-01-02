"""C2 beaconing detection — inter-arrival regularity (issue #699).

Malware that phones home does so on a timer. Whatever it asks for, and
however innocuous the name looks, the *rhythm* gives it away: a
callback every 60 seconds produces inter-arrival intervals that barely
vary, which almost nothing a human drives ever does.

This is a different question from tunneling, and deliberately a
separate module: tunneling asks "what do these names look like?"
(content), beaconing asks "when did they arrive?" (timing). A beacon
can use a single short, ordinary-looking name and score zero for
tunneling; a tunnel can be bursty and score zero here. Keeping them
apart means neither heuristic's thresholds drag on the other.

**The measure** is the coefficient of variation (stddev / mean) of the
intervals between one client's repeated queries for one name. Low CV =
metronomic. CV is used rather than raw stddev because it is
scale-free: a 60-second beacon jittering ±2 s and an hourly beacon
jittering ±2 min are equally suspicious, and a raw standard deviation
would rank the second far worse.

**On false positives.** Plenty of legitimate software polls on a timer,
and this catches all of it — monitoring agents, health checks, NTP-
adjacent lookups, update checkers, anything on a cron. That is why the
score is reported per (client, name) with the name attached rather than
as a bare client verdict: "10.0.0.5 queries metrics.corp.example.com
every 60 s" is instantly recognisable as benign by an operator who
would have had no idea what to make of "10.0.0.5 scored 80".
"""

from __future__ import annotations

import statistics
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

# Below this many queries for one name there aren't enough intervals to
# say anything about regularity — three samples can look metronomic by
# chance. Six queries gives five intervals, which is where the CV
# starts to mean something over an hour-long window.
MIN_SAMPLES = 6

# A beacon's intervals barely move. Anything above this is human- or
# event-driven traffic and scores nothing.
_CV_PERFECT = 0.05  # at or below → maximum regularity signal
_CV_FLOOR = 0.40  # at or above → no signal at all

# Sub-second repeats are a retry storm or a resolver loop, not a
# callback. Beyond an hour we cannot see a full period inside one
# hourly window anyway.
_MIN_PERIOD_SECONDS = 2.0
_MAX_PERIOD_SECONDS = 3600.0

# A name with more different arrival times than this in its hour repeats
# faster than _MIN_PERIOD_SECONDS on average. It cannot score, so its
# times need not be kept (#6978).
_MAX_STAMPS = int(_MAX_PERIOD_SECONDS / _MIN_PERIOD_SECONDS)

# Weights sum to 100, mirroring the tunneling scorer so the two produce
# comparable numbers on the same 0-100 scale.
_W_REGULARITY = 70.0
_W_PERSISTENCE = 30.0

# Persistence: how much of the window the pattern actually covers. A
# beacon runs continuously; a burst of six identical lookups in ten
# seconds does not.
_PERSISTENCE_FLOOR = 6
_PERSISTENCE_CEIL = 60

# Names an evidence blob carries, worst first: it is for an operator
# triaging one finding, not an export of every periodic lookup a busy
# host makes.
_MAX_EVIDENCE = 5


def _ramp(value: float, floor: float, ceil: float) -> float:
    if ceil <= floor:
        return 0.0
    return max(0.0, min(1.0, (value - floor) / (ceil - floor)))


def coefficient_of_variation(intervals: list[float]) -> float:
    """stddev / mean of the intervals. 0.0 = perfectly metronomic.

    Returns 1.0 (i.e. "irregular") for degenerate input rather than
    raising or returning 0.0 — a zero here would read as *maximum*
    regularity and invert the signal.
    """
    if len(intervals) < 2:
        return 1.0
    mean = statistics.fmean(intervals)
    if mean <= 0:
        return 1.0
    return statistics.pstdev(intervals) / mean


@dataclass
class BeaconCandidate:
    """One (client, name) pair that repeated on a regular cadence."""

    qname: str
    samples: int
    period_seconds: float
    cv: float
    score: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "qname": self.qname,
            "samples": self.samples,
            "period_seconds": round(self.period_seconds, 1),
            "cv": round(self.cv, 3),
            "score": round(self.score, 1),
        }


@dataclass
class BeaconVerdict:
    score: float = 0.0
    # The _MAX_EVIDENCE worst, worst first.
    candidates: list[BeaconCandidate] = field(default_factory=list)
    detail: str = ""

    def candidates_json(self) -> list[dict[str, Any]]:
        return [c.as_dict() for c in self.candidates]


class BeaconScan:
    """:func:`score_beaconing` for queries that go by one at a time.

    The queries for one name must come together, and in the order of
    time. The scan keeps the times of the name it is at, and of the names
    before it only the worst few: one client can ask for a million names
    in an hour, and a map of all their times got the worker OOM-killed
    (#6978).
    """

    def __init__(self, *, min_samples: int = MIN_SAMPLES) -> None:
        self._min_samples = min_samples
        self._worst: list[BeaconCandidate] = []
        self._qname: str | None = None
        self._samples = 0
        self._stamps: list[datetime] = []

    def add(self, qname: str, ts: datetime) -> None:
        if qname != self._qname:
            self._close_name()
            self._qname = qname
        self._samples += 1
        # Queries at the same instant have no interval between them: each
        # is a sample, but one time stands for them all.
        stamps = self._stamps
        if len(stamps) <= _MAX_STAMPS and (not stamps or ts != stamps[-1]):
            stamps.append(ts)

    def verdict(self) -> BeaconVerdict:
        self._close_name()
        if not self._worst:
            return BeaconVerdict(score=0.0, detail="no name repeated on a regular cadence")

        worst = self._worst[0]
        return BeaconVerdict(
            score=worst.score,
            candidates=self._worst,
            detail=(
                f"{worst.qname} queried {worst.samples}× at a steady "
                f"{_humanise_period(worst.period_seconds)} interval "
                f"(variation {worst.cv:.0%}) — periodic callbacks look like this; "
                f"so do monitoring agents and update checkers, so confirm what the "
                f"host runs before treating it as malicious"
            ),
        )

    def _close_name(self) -> None:
        """Score the name the scan is at, and forget its times."""
        qname, samples, stamps = self._qname, self._samples, self._stamps
        self._qname, self._samples, self._stamps = None, 0, []
        if qname is None or samples < self._min_samples or len(stamps) > _MAX_STAMPS:
            return
        if not _is_beaconable_name(qname):
            return
        intervals = [(b - a).total_seconds() for a, b in zip(stamps, stamps[1:], strict=False)]
        if len(intervals) < self._min_samples - 1:
            return

        period = statistics.fmean(intervals)
        if not (_MIN_PERIOD_SECONDS <= period <= _MAX_PERIOD_SECONDS):
            return

        cv = coefficient_of_variation(intervals)
        # Inverted ramp: LOW variation is the signal, so a CV at or
        # below _CV_PERFECT scores 1.0 and one at _CV_FLOOR scores 0.
        regularity = 1.0 - _ramp(cv, _CV_PERFECT, _CV_FLOOR)
        if regularity <= 0:
            return
        persistence = _ramp(samples, _PERSISTENCE_FLOOR, _PERSISTENCE_CEIL)
        score = regularity * _W_REGULARITY + persistence * _W_PERSISTENCE
        self._worst.append(
            BeaconCandidate(
                qname=qname,
                samples=samples,
                period_seconds=period,
                cv=cv,
                score=score,
            )
        )
        # Stable: of two equal scores, the name that came first stays first.
        self._worst.sort(key=lambda c: c.score, reverse=True)
        del self._worst[_MAX_EVIDENCE:]


def score_beaconing(
    timings: dict[str, list[datetime]],
    *,
    min_samples: int = MIN_SAMPLES,
) -> BeaconVerdict:
    """Score one client's window for periodic callback behaviour.

    ``timings`` maps a query name to the timestamps that client asked
    for it during the window. The client's score is its *worst* name,
    not an average: one metronomic callback among a thousand ordinary
    lookups is exactly the thing worth surfacing, and averaging would
    bury it.

    The rollup feeds a :class:`BeaconScan` row by row instead, and so
    never has such a map.
    """
    scan = BeaconScan(min_samples=min_samples)
    for qname, stamps in timings.items():
        for ts in sorted(stamps):
            scan.add(qname, ts)
    return scan.verdict()


def _is_beaconable_name(qname: str) -> bool:
    """False for names a callback could never use.

    A beacon has to resolve to something the attacker controls, so it
    queries a real FQDN. The root zone (``.``) and bare single labels
    cannot be that — but they ARE queried on a metronomic cadence by
    health checks and resolver priming.

    This is not hypothetical: SpatiumDDI's own BIND9 container
    healthcheck queries ``.`` every 30 s from loopback, which scored a
    perfect 100 the first time this ran against the dev stack. Same
    class of self-inflicted false positive as the DNSBL sweep in the
    tunneling scorer, and worth excluding structurally rather than by
    threshold — no amount of tuning separates "every 30 s exactly" from
    "every 30 s exactly".
    """
    name = qname.strip().rstrip(".")
    return bool(name) and "." in name


def _humanise_period(seconds: float) -> str:
    if seconds < 90:
        return f"{seconds:.0f}s"
    if seconds < 5400:
        return f"{seconds / 60:.0f}m"
    return f"{seconds / 3600:.1f}h"
