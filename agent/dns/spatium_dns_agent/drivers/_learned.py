"""What a render serves for a learned RRset (#7658).

A learned record is the control plane's mirror of what a dynamic-update
client wrote. Both the client (through named) and the control plane (a
report, an operator's edit, a peer server) can change it, and a render has to
put one set of records in the zone file. Pure, so that
``tests/test_learned_model_7658.py`` can walk every short sequence of both.
"""

from __future__ import annotations

from collections.abc import Callable, Hashable
from typing import NamedTuple

#: ``(ttl, rdata)`` of each record of one RRset.
RRs = list[tuple[str, str]]


class Rendered(NamedTuple):
    """What the previous render did with one RRset."""

    listed: RRs
    served: RRs


def serve_learned(
    held: RRs,
    listed: RRs,
    previous: Rendered | None,
    history: list[RRs] | None,
    held_before: bool,
    in_view: bool,
    value: Callable[[str], Hashable],
    row: Callable[[str], Hashable] | None = None,
) -> RRs:
    """The records to serve: a three-way merge of values, and of the TTL.

    ``held`` is what named holds (empty: nothing), ``listed`` what the bundle
    has, ``previous`` what the previous render listed and served (None: none
    known), ``history`` what this agent's sweeps read, newest first (None:
    nothing can be told), ``held_before`` whether named is known to have held
    the name, ``value`` the comparable form of an rdata, and ``row`` the part of
    it the control plane tells records apart by (default: all of it). The rest,
    a port or a preference, it never updates from a report, so a list where
    only that changed is an operator's edit.

    The base of the merge is the previous list, not what a sweep read: a
    report can be refused. What the list removed since is removed from named's
    copy and what it added is added, so a list that did not change leaves
    named's copy alone, and a named that did not change gets the new list.
    """

    def values(rrs: RRs) -> set[Hashable]:
        return {value(r) for _t, r in rrs}

    h, ls = values(held), values(listed)
    sets = [values(s) for s in history or []]
    read: set[Hashable] = set().union(*sets)
    # Without views an operator's delete or edit also arrives as a record op,
    # so a value a sweep read named without may have left the list by named's
    # own report: its removal is not applied to named again.
    unremoved: set[Hashable] = set()
    if not in_view:
        for reading in sets:
            unremoved |= h - reading
    if not ls:
        # Dropped by the control plane: what the last render listed goes, a
        # value written since stays.
        known = h
        if previous:
            # What was listed, and what was served in its place.
            known = values(previous.listed) | values(previous.served)
            known -= unremoved
        return [(t, r) for t, r in held if value(r) not in known]
    if previous is None:
        # The first render by this agent, or a name it never listed.
        if held:
            if not sets or h == ls or h != sets[0] or ls in sets[1:]:
                return held
            return listed
        if not held_before:
            return listed  # a peer server's record, on its way here
        return [(t, r) for t, r in listed if read and value(r) not in read]

    p = values(previous.listed)
    gone, added = p - ls, ls - p
    if not in_view and ls in sets:
        # Without views the rows follow reports between renders, and an
        # operator's edit also arrives as a record op: a list that is what a
        # sweep read is a late report of named's own, not news.
        gone, added = set(), set()
    gone -= unremoved
    if not gone & h:
        # Nothing named holds is removed, so this may be a report arriving
        # late: what a sweep read is named's own, and it has moved on since.
        # A change that also removes a value named holds is somebody's edit,
        # and then all of what it adds counts.
        added -= read
    kept = h - gone
    if (h - p) and (added - h) and (p - h) & gone:
        # Both replaced the same value. The list's stands on every server of
        # the group alike, and an edit renders at once, so it is the later one.
        kept &= p
    result = kept | added
    if row is not None:
        texts_of = {value(t): row(t) for rrs in (previous.listed, held, listed) for _, t in rrs}
        edited_rows = {texts_of[v] for v in p - ls} & {texts_of[v] for v in ls - p}
        for v in ls - p:
            if texts_of[v] in edited_rows and (in_view or ls not in sets):
                if not any(texts_of[g] == texts_of[v] for g in gone & h):
                    # The client had changed the same record's number.
                    result -= {o for o in h - p - ls if texts_of[o] == texts_of[v]}
                result |= {v}
    if not result and ls and h:
        result = ls

    # TTL: the list's where it changed a record's, else named's.
    before = {value(r): t for t, r in previous.listed}
    before_ttls = set(before.values())
    pairs = {(t, value(r)) for s in history or [] for t, r in s}
    edited = []
    for t, r in listed:
        v = value(r)
        read_so = (t, v) in pairs
        if v in before:
            # Without views a TTL a sweep read is named's own, reported late.
            if before[v] != t and (in_view or not read_so):
                edited.append(t)
        elif t not in before_ttls and not read_so:
            edited.append(t)
    if not result:
        return []
    texts = {value(r): r for _t, r in listed}
    texts.update({value(r): r for _t, r in held})
    ttl = edited[0] if edited else (held or listed)[0][0]
    return [(ttl, texts[v]) for v in sorted(result, key=lambda v: texts[v])]
