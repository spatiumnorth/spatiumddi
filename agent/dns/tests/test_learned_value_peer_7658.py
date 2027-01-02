"""A learned name over several renders: values and TTL are merged apart, and
an edit or a peer server's change that goes back to an earlier value is taken
(#7658). ``test_learned_model_7658.py`` walks the rule; these drive the
driver with named and the sweeps faked.
"""

from __future__ import annotations

from typing import Any

import pytest

from spatium_dns_agent import ingest
from spatium_dns_agent.drivers import bind9
from spatium_dns_agent.drivers.bind9 import Bind9Driver

from .test_dynamic_records_carry_2850 import ZONE, Named
from .test_learned_outage_7658 import VIEW, Server
from .test_learned_record_withdrawn_2850 import _boot, driver  # noqa: F401 — fixture
from .test_learned_value_newer_7658 import V1, V2, V3, _served, _state

Rows = tuple[tuple[str, int], ...]


def _step(
    server: Server, monkeypatch: pytest.MonkeyPatch, rows: Rows, named: Rows
) -> set[tuple[str, str]]:
    """A render of ``rows`` over a named holding ``named`` (one TTL), which
    then holds what was rendered; then a sweep reads that."""
    zone = f"{ZONE}.db"
    server.zone_file.with_name(zone + ".jnl").write_bytes(b"journal")
    state = _state(*[v for v, _t in named], ttl=named[0][1] if named else 300)
    monkeypatch.setattr(bind9.subprocess, "run", Named(state=state, staged_state=state))
    _boot(server.drv, monkeypatch)
    bundle: dict[str, Any] = server.bundle(tuple(v for v, _t in rows))
    for record, (_v, ttl) in zip(bundle["zones"][0]["records"][1:], rows, strict=True):
        record["ttl"] = ttl
    server.drv.render(bundle)
    server.drv.swap_and_reload()
    served = _served(server.zone_file.read_text())
    answer = "".join(f"dc01.{ZONE}.\t{t}\tIN\tA\t{v}\n" for t, v in sorted(served))
    ingest.write_seen_values(server.drv.state_dir, ZONE, answer, server.view)
    return served


def _read(server: Server, named: Rows) -> None:
    answer = "".join(f"dc01.{ZONE}.\t{t}\tIN\tA\t{v}\n" for v, t in named)
    ingest.write_seen_values(server.drv.state_dir, ZONE, answer, server.view)


# The earlier values read back, then the client changes only the TTL.
_TTL_ONLY = [
    ([((V1, 300),), ((V1, 300),)]),
    ([((V2, 300),), ((V2, 300),)]),
    ([((V2, 300),), ((V2, 900),)]),
]

# (the operator's rows, what is served)
EDITS = {
    "value-back": (((V1, 300),), {("900", V1)}),
    "ttl": (((V2, 600),), {("600", V2)}),
    "value-and-ttl": (((V3, 60),), {("60", V3)}),
}


@pytest.mark.parametrize("edit", list(EDITS))
def test_an_edit_after_the_client_changed_only_the_ttl(
    driver: Bind9Driver,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    edit: str,
) -> None:
    server = Server(driver, monkeypatch, VIEW)
    server.start((V1,), upgraded=False)
    for rows, named in _TTL_ONLY:
        _read(server, named)
        _step(server, monkeypatch, rows, named)
    rows, served = EDITS[edit]
    assert _step(server, monkeypatch, rows, ((V2, 900),)) == served


def test_one_of_two_values_edited_back(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    server = Server(driver, monkeypatch, VIEW)
    server.start((V1,), upgraded=False)
    _read(server, ((V1, 300),))
    _step(server, monkeypatch, ((V2, 300),), ((V2, 300),))
    both = ((V2, 900), (V3, 900))
    _read(server, both)
    _step(server, monkeypatch, ((V2, 300), (V3, 900)), both)
    served = _step(server, monkeypatch, ((V1, 300), (V3, 900)), both)
    assert {v for _t, v in served} == {V1, V3}


def test_an_edit_back_while_the_client_added_a_value(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    """Both halves of the edit, beside the value not yet read back."""
    server = Server(driver, monkeypatch, VIEW)
    server.start((V2,), upgraded=False)
    _read(server, ((V2, 300),))
    _step(server, monkeypatch, ((V1, 300),), ((V1, 300),))
    served = _step(server, monkeypatch, ((V2, 300),), ((V1, 300), (V3, 300)))
    assert {v for _t, v in served} == {V2, V3}


def test_a_peers_value_that_goes_back_to_an_earlier_one(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    """Two servers: server 1 changed the TTL, server 2's client then wrote the
    earlier address."""
    server = Server(driver, monkeypatch, VIEW)
    server.start((V1,), upgraded=False)
    _read(server, ((V1, 300),))
    _step(server, monkeypatch, ((V2, 300),), ((V2, 300),))
    _read(server, ((V2, 900),))
    _step(server, monkeypatch, ((V2, 300),), ((V2, 900),))
    served = _step(server, monkeypatch, ((V1, 300),), ((V2, 900),))
    assert {v for _t, v in served} == {V1}
    assert _step(server, monkeypatch, ((V1, 300),), ((V1, 900),)) == {("900", V1)}


@pytest.mark.parametrize("view", [None, VIEW], ids=["flat", "view"])
def test_a_client_record_written_after_its_deletion_was_read_back(
    driver: Bind9Driver,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    view: str | None,
) -> None:
    """The row is gone, the last render still listed it, the client wrote the
    name again before the next sweep."""
    server = Server(driver, monkeypatch, view)
    server.start((V1,), upgraded=False)
    _read(server, ((V1, 300),))
    _read(server, ())
    assert {v for _t, v in _step(server, monkeypatch, (), ((V2, 300),))} == {V2}


def test_a_record_op_is_noted_as_listed(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    """Without views an edit arrives as an op; the next render compares its
    list with what the op gave named, so a client's change after it stays."""
    server = Server(driver, monkeypatch, None)
    server.start((V1,), upgraded=False)
    _read(server, ((V1, 300),))
    for op, action, value in (("delete", "delete_value", V1), ("create", "add", V2)):
        record = {"name": "dc01", "type": "A", "value": value, "ttl": 900}
        record["rrset_action"] = action
        driver.note_record_op_applied({"op": op, "zone_name": ZONE + ".", "record": record})
    assert bind9._read_listed(server.zone_file).rrsets == {f"dc01.{ZONE}. A": [("900", V2)]}
    # The client deleted what the peer added, before any sweep read it.
    assert _step(server, monkeypatch, ((V2, 900),), ()) == set()


def test_noting_an_op_does_not_read_the_whole_file_again(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    server = Server(driver, monkeypatch, None)
    server.start((V1,), upgraded=False)
    reads: list[Any] = []
    real = bind9._read_listed
    monkeypatch.setattr(bind9, "_read_listed", lambda p: reads.append(p) or real(p))

    def add(value: str) -> None:
        record = {"name": "dc01", "type": "A", "value": value, "ttl": 300}
        record["rrset_action"] = "add"
        driver.note_record_op_applied(
            {"op": "create", "zone_name": ZONE + ".", "record": record}
        )

    for n in range(20):
        add(f"10.9.8.{n}")
    assert len(reads) == 1
    key = f"dc01.{ZONE}. A"
    assert len(real(server.zone_file).rrsets[key]) == 21
    # A render that replaces the file is noticed.
    bind9._write_new_inode(
        bind9._listed_sidecar(server.zone_file),
        bind9._listed_bytes(bind9._Listed({key: [("300", V1)]}, set(), set(), {})),
    )
    add(V2)
    assert [v for _t, v in real(server.zone_file).rrsets[key]] == [V1, V2]


def test_a_torn_listed_file_counts_as_unknown(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    server = Server(driver, monkeypatch, None)
    server.start((V1,), upgraded=False)
    with bind9._listed_sidecar(server.zone_file).open("ab") as fh:
        fh.write(b'{"dc01')
    assert bind9._read_listed(server.zone_file).rrsets == {}
