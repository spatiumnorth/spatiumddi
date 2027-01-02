"""Every short sequence of client, sweep, operator and render events on one
learned name, against a small model of the control plane (#7658).

The control plane keeps one row per value, added with the report's TTL and
never updated. With one server the report is the whole truth; with two it
acts on what changed since that server's last report, one value at a time
(``services/dns/ingest.py``). Under views any change of the rows renders at
once and no record op reaches a server; without views an operator's edit is
sent as a whole-RRset op and a peer's change as a per-value one. The render's
decision is the real ``serve_learned``; ``test_learned_value_peer_7658.py``
runs the same cases through the driver.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from typing import NamedTuple

import pytest

from spatium_dns_agent.drivers._learned import Rendered, serve_learned

VALUES = ("a", "b", "c")
TTLS = ("300", "900")
#: Steps walked in the suite, with one server and with two; wider walks are
#: run by hand.
DEPTH = int(os.environ.get("LEARNED_MODEL_DEPTH", "4"))


class Server(NamedTuple):
    named: frozenset  # values
    ttl: str
    side: tuple | None  # (listed, served) of its previous render
    history: tuple  # what its sweeps read, newest first
    snap: frozenset  # the values of its last accepted report


class State(NamedTuple):
    servers: tuple
    rows: tuple  # ((value, ttl), ...) the control plane's
    op: tuple | None = None  # a TTL: operator's op not yet applied


def _rrs(values, ttl: str) -> tuple:
    return tuple((ttl, v) for v in sorted(values))


def _listed(rows: tuple) -> tuple:
    return tuple((t, v) for v, t in rows)


def _put(s: State, i: int, server: Server) -> State:
    return s._replace(servers=(*s.servers[:i], server, *s.servers[i + 1 :]))


def render_one(s: State, i: int, view: bool) -> State:
    x = s.servers[i]
    held = list(_rrs(x.named, x.ttl))
    listed = list(_listed(s.rows))
    if not listed and (x.side is None or not x.side[0]):
        return s  # never listed: a client's own record
    previous = None if x.side is None else Rendered(list(x.side[0]), list(x.side[1]))
    out = serve_learned(
        held,
        listed,
        previous,
        [list(h) for h in x.history] or None,
        held_before=True,  # every start has been read back once
        in_view=view,
        value=lambda r: r,
    )
    # named loads an RRset with one TTL, its first line's.
    return _put(
        s,
        i,
        x._replace(
            named=frozenset(v for _t, v in out),
            ttl=out[0][0] if out else x.ttl,
            side=(tuple(listed), tuple(out)),
        ),
    )


def render(s: State, view: bool, i: int | None = None) -> State:
    for n in range(len(s.servers)) if i is None else (i,):
        s = render_one(s, n, view)
    return _apply_op(s)


def _apply_op(s: State) -> State:
    """A record op replaces named's RRset with the rows it carries, and the
    agent notes that as listed and served."""
    if s.op is None:
        return s
    members = frozenset(v for v, _t in s.rows)
    ttl = s.op[0]
    for i, x in enumerate(s.servers):
        t = ttl or x.ttl
        side = None if x.side is None else (_listed(s.rows), _rrs(members, t))
        s = _put(s, i, x._replace(named=members, ttl=t, side=side))
    return s._replace(op=None)


def _peer_op(s: State, i: int, value: str, ttl: str | None) -> State:
    """A per-value op for a peer's change: add ``value``, or delete it."""
    x = s.servers[i]
    named = x.named | {value} if ttl else x.named - {value}
    side = x.side
    if side is not None:
        listed = tuple(r for r in side[0] if r[1] != value)
        listed = (*listed, (ttl, value)) if ttl else listed
        side = (listed, listed)
    return _put(s, i, x._replace(named=named, ttl=ttl or x.ttl, side=side))


def sweep(s: State, i: int, accepted: bool, view: bool) -> State:
    s = _apply_op(s)
    x = s.servers[i]
    read = _rrs(x.named, x.ttl)
    history = x.history
    if not history or history[0] != read:
        history = (read, *[h for h in history if h != read])[:4]
    x = x._replace(history=history)
    if not accepted:
        return _put(s, i, x)
    rows = dict(s.rows)
    if len(s.servers) == 1:
        new = {v: rows.get(v, x.ttl) for v in x.named}
        s = _put(s, i, x._replace(snap=x.named))
    else:
        new = dict(rows)
        appeared = {v for v in x.named - x.snap if v not in rows}
        vanished = {v for v in x.snap - x.named if v in rows}
        # Behind: a row it never reported, or a value whose row is gone.
        lacks = {v for v in rows if v not in x.named and v not in x.snap}
        stale = (x.named & x.snap) - set(rows)
        new.update({v: x.ttl for v in appeared})
        for v in vanished:
            del new[v]
        s = _put(s, i, x._replace(snap=x.named))
        if not view:
            peer = 1 - i
            for v in appeared:
                s = _peer_op(s, peer, v, new[v])
            for v in vanished:
                s = _peer_op(s, peer, v, None)
            for v in lacks:
                s = _peer_op(s, i, v, rows[v])
            for v in stale:
                s = _peer_op(s, i, v, None)
            # The attribution of the next report: an op's effect is not a
            # writer's change.
            for n, y in enumerate(s.servers):
                done = appeared | vanished if n == peer else lacks | stale
                s = _put(s, n, y._replace(snap=(y.snap - done) | (y.named & done)))
    rows_new = tuple(sorted(new.items()))
    changed = rows_new != s.rows
    s = s._replace(rows=rows_new)
    return render(s, view) if view and changed else s


def client(s: State) -> Iterator[tuple[str, int, State]]:
    s = _apply_op(s)
    for i, x in enumerate(s.servers):
        at = f" at {i + 1}" if len(s.servers) > 1 else ""

        def put(named, ttl=None, i=i, x=x):
            return _put(s, i, x._replace(named=named, ttl=ttl or x.ttl))

        for v in VALUES:
            if x.named != {v}:
                yield f"client sets {v}{at}", i, put(frozenset({v}))
            if v in x.named:
                yield f"client deletes {v}{at}", i, put(x.named - {v})
            elif 0 < len(x.named) < 2:
                yield f"client adds {v}{at}", i, put(x.named | {v})
        if x.named:
            other = TTLS[1 - TTLS.index(x.ttl)]
            yield f"client ttl {other}{at}", i, put(x.named, other)


def operator(s: State, view: bool) -> Iterator[tuple[str, State]]:
    s = _apply_op(s)
    rows = dict(s.rows)

    def done(new: dict, edited: str | None = None) -> State:
        out = s._replace(rows=tuple(sorted(new.items())))
        if view:
            return render(out, view)
        return out._replace(op=(new.get(edited) or next(iter(new.values()), None),))

    for v, t in s.rows:
        rest = {k: x for k, x in rows.items() if k != v}
        yield f"operator deletes {v}", done(rest)
        yield f"operator ttl {v}", done({**rows, v: TTLS[1 - TTLS.index(t)]}, v)
        for w in VALUES:
            if w not in rows:
                yield f"operator edits {v} to {w}", done({**rest, w: t}, w)


def events(s: State, view: bool) -> Iterator[tuple[str, int, str, State]]:
    for name, i, n in client(s):
        yield "client", i, name, n
    for i, x in enumerate(s.servers):
        at = f" {i + 1}" if len(s.servers) > 1 else ""
        # The agent renders its cached bundle at boot, before it ever sweeps.
        if x.side is not None or x.history:
            yield "sweep", i, f"sweep{at} accepted", sweep(s, i, True, view)
            yield "sweep", i, f"sweep{at} refused", sweep(s, i, False, view)
        yield "render", i, f"render{at}", render(s, view, i)
    # An operator's edit comes after the boot render of an upgraded agent.
    if any(x.side is None and not x.history for x in s.servers):
        return
    for name, n in operator(s, view):
        yield "operator", 0, name, n
        if not view:  # no render came with it: the op alone
            yield "operator", 0, f"{name} (op only)", _apply_op(n)


def starts(count: int) -> Iterator[State]:
    for values in (("a",), ("a", "b")):
        named = frozenset(values)
        rows = tuple((v, "300") for v in values)
        read = _rrs(named, "300")
        for side in ((_listed(rows), read), None):  # None: the upgrade
            history = (read,) if side else ()
            yield State((Server(named, "300", side, history, named),) * count, rows)


# ── the invariants ───────────────────────────────────────────────────────


def _unseen_by_ingest(s: State, x: Server) -> bool:
    """Inherent in the ingest with two servers (#2654): a value a server
    reported before and the control plane no longer has is deleted from it,
    and one it never reported and lacks is sent to it."""
    if len(s.servers) == 1:
        return False
    rows = {v for v, _t in s.rows}
    return bool((x.named & x.snap) - rows | (rows - x.snap - x.named))


def client_change_stays(s: State, i: int, view: bool) -> str | None:
    """(b) What the client last set is served there, whatever becomes of that
    server's reports."""
    x = s.servers[i]
    if _unseen_by_ingest(s, x):
        return None
    if x.side is None and not x.history:
        walks = ("R", "RR", "RFR", "RAR", "RFRFRAR")
    else:
        walks = ("R", "RR", "FR", "AR", "FRFRAR")
    want = (x.named, x.named and x.ttl)
    for walk_ in walks:
        n = s
        for step in walk_:
            n = render(n, view, i) if step == "R" else sweep(n, i, step == "A", view)
            y = n.servers[i]
            if (y.named, y.named and y.ttl) != want:
                return (
                    f"client's {set(x.named)}/{x.ttl} became " f"{set(y.named)}/{y.ttl} in {walk_}"
                )
    return None


def converges(s: State, view: bool) -> str | None:
    """(d) Reports accepted again: the rows and every server agree."""
    if any(x.side is None and not x.history for x in s.servers):
        return None  # before the boot render of an upgraded agent
    if any(_unseen_by_ingest(s, x) for x in s.servers):
        return None
    n = s
    for _ in range(3):
        for i in range(len(n.servers)):
            n = sweep(render(n, view, i), i, True, view)
    n = render(n, view)
    rows = {v for v, _t in n.rows}
    for x in n.servers:
        missing = rows - x.named
        if view and len(n.servers) > 1:
            # Inherent: two clients wrote the name before either was read
            # back. The other one's value is sent by record op only, which a
            # group with views does not get.
            missing &= x.snap
        if missing or x.named - rows:
            return f"row {rows} but server {set(x.named)}"
    return None


def render_keeps(before: State, after: State, i: int) -> str | None:
    """(c) no NXDOMAIN out of nothing, (e) nothing both dropped returns."""
    rows = {v for v, _t in before.rows}
    x, y = before.servers[i], after.servers[i]
    if x.named and rows and not y.named:
        return "render emptied the name"
    back = y.named - x.named - rows
    return f"{set(back)} returned" if back else None


def edit_served(before: State, edit: State, after: State) -> str | None:
    """(a) The operator's edit is served, also where the client changed the
    name since the previous render."""
    old, new = dict(before.rows), dict(edit.rows)
    for x, y in zip(before.servers, after.servers, strict=True):
        if x.side is None:
            continue
        for v in old.keys() - new.keys():
            if v in y.named:
                return f"{v} still served after its edit or delete"
        # Inherent: an edit of a value the client had already replaced, to a
        # value a sweep read, cannot be told from a report arriving late.
        read = {w for h in x.history for _t, w in h}
        late = not (old.keys() - new.keys()) & x.named
        for v in new.keys() - old.keys():
            if v not in y.named and not (late and v in read):
                return f"edited-in {v} not served"
        for v, t in new.items():
            if v in old and old[v] != t and y.ttl != t and v in y.named:
                return f"TTL {t} not served ({y.ttl})"
    return None


def walk(view: bool, count: int, depth: int) -> tuple[int, dict[str, list[str]]]:
    found: dict[str, list[str]] = {}
    seen: set[State] = set()
    frontier = [(s, []) for s in starts(count)]
    checked = 0

    def note(kind: str, detail: str | None, trail: list[str]) -> None:
        if detail and (kind not in found or len(trail) < len(found[kind])):
            found[kind] = [*trail, detail]

    for step in range(depth):
        following = []
        for state, trail in frontier:
            for kind, i, name, n in events(state, view):
                checked += 1
                path = [*trail, name]
                if kind == "client":
                    note("b", client_change_stays(n, i, view), path)
                elif kind == "render":
                    note("c/e", render_keeps(_apply_op(state), n, i), path)
                elif kind == "operator":
                    after = n if view or n.op is None else render(n, view)
                    note("a", edit_served(_apply_op(state), n, after), path)
                if n not in seen:
                    seen.add(n)
                    note("d", converges(n, view), path)
                    if step + 1 < depth:
                        following.append((n, path))
        frontier = following
    return checked, found


@pytest.mark.parametrize("count", [1, 2], ids=["one", "two"])
@pytest.mark.parametrize("view", [False, True], ids=["flat", "view"])
def test_every_short_sequence_keeps_the_invariants(view: bool, count: int) -> None:
    checked, found = walk(view, count, DEPTH)
    print(f"{checked} events checked")
    assert checked > 1000
    assert found == {}


def _serve(held, listed, previous, in_view=True, history=None):
    def rrs(*rdatas):
        return [("300", r) for r in rdatas]

    out = serve_learned(
        rrs(*held),
        rrs(*listed),
        Rendered(rrs(*previous), rrs(*previous)),
        [rrs(*h) for h in (history or [held, previous])],
        held_before=True,
        in_view=in_view,
        value=lambda r: r,
        row=lambda r: r.split()[-1],
    )
    return {r for _t, r in out}


OLD, CLIENT, EDIT, OTHER = ("0 5 5060 pbx", "0 5 5061 pbx", "0 5 5070 pbx", "0 5 636 pbx")


@pytest.mark.parametrize(
    "held, listed, previous, served",
    [
        # The client changed only the port; the row never follows it.
        ((CLIENT,), (OLD,), (OLD,), {CLIENT}),
        ((CLIENT,), (EDIT,), (OLD,), {EDIT}),
        # Back to a number a sweep read earlier.
        ((CLIENT,), (OLD,), (EDIT,), {OLD}),
        # Two services on one host; the row knows the first.
        ((OLD, OTHER), (OLD,), (OLD,), {OLD, OTHER}),
        ((OLD, OTHER), (EDIT,), (OLD,), {EDIT, OTHER}),
        # Another target is another record.
        ((CLIENT, "0 5 1 b"), (EDIT, "0 5 1 b"), (OLD, "0 5 1 b"), {EDIT, "0 5 1 b"}),
    ],
)
def test_a_number_the_control_plane_does_not_read_back(held, listed, previous, served) -> None:
    assert _serve(held, listed, previous, history=[held, (OLD,)]) == served


def test_both_replaced_one_value_the_edit_stands() -> None:
    """Else the client's server keeps its value, its peers take the edit, and
    the report then adds the client's to them: they never agree again."""
    assert _serve(("b",), ("c",), ("a",), history=[("a",)]) == {"c"}
    # A value the client added beside it is not part of that.
    assert _serve(("a", "b"), ("c",), ("a",), history=[("a",)]) == {"b", "c"}
