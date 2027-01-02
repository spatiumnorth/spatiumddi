"""A read-back whose report never arrived does not make the old list newer
(#7658).

The timeline of an upgrade or an API outage: named takes a client's change,
the agent renders from its cached bundle, a sweep reads named and its report
is refused, the control plane answers with the same old list, and only later
with the client's values.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from spatium_dns_agent import ingest
from spatium_dns_agent.drivers import bind9
from spatium_dns_agent.drivers.bind9 import Bind9Driver

from .test_dynamic_records_carry_2850 import ZONE, Named
from .test_learned_record_withdrawn_2850 import (
    WWW,
    _boot,
    _bundle,
    driver,  # noqa: F401 — fixture
)
from .test_learned_value_newer_7658 import V1, V2, V3, _served, _state

VIEW = "internal"


class Server:
    def __init__(
        self,
        drv: Bind9Driver,
        monkeypatch: pytest.MonkeyPatch,
        view: str | None,
        signed: bool = False,
    ) -> None:
        self.drv, self.monkeypatch, self.view, self.signed = drv, monkeypatch, view, signed

    def bundle(self, listed: tuple[str, ...]) -> dict[str, Any]:
        bundle = _bundle([WWW, *[("dc01", "A", v, True) for v in listed]])
        zone = bundle["zones"][0]
        if self.signed:
            zone["dnssec_enabled"] = True
        if self.view:
            zone["view_name"] = self.view
            bundle["views"] = [
                {"name": self.view, "match_clients": ["any"], "match_destinations": []}
            ]
        return bundle

    @property
    def zone_file(self) -> Path:
        zones = self.drv.state_dir / "rendered" / "zones"
        return (zones / self.view if self.view else zones) / f"{ZONE}.db"

    def start(self, listed: tuple[str, ...], *, upgraded: bool) -> None:
        """The tree the last agent left; ``upgraded``: one without ``.listed``."""
        self.drv.render(self.bundle(listed))
        (self.drv.state_dir / "rendered.new").rename(self.drv.state_dir / "rendered")
        if upgraded:
            self.zone_file.with_name(f"{ZONE}.db.listed").unlink()

    def apply(self, listed: tuple[str, ...], held: tuple[str, ...], **named: Any) -> set[str]:
        self.zone_file.with_name(f"{ZONE}.db.jnl").write_bytes(b"journal")
        state = _state(*held)
        self.monkeypatch.setattr(
            bind9.subprocess, "run", Named(state=state, staged_state=state, **named)
        )
        _boot(self.drv, self.monkeypatch)
        self.drv.render(self.bundle(listed))
        self.drv.swap_and_reload()
        return {v for _ttl, v in _served(self.zone_file.read_text())}

    def sweep(self, held: tuple[str, ...]) -> None:
        """One sweep; its report does not reach the control plane."""
        if self.view is None:
            records = [{"name": "dc01", "record_type": "A"}] if held else []
            ingest.write_seen_keys(self.drv.state_dir, ZONE, records)
        answer = "".join(f"dc01.{ZONE}.\t300\tIN\tA\t{v}\n" for v in held)
        ingest.write_seen_values(self.drv.state_dir, ZONE, answer, self.view)


# (what the control plane lists, what the client leaves in named)
CHANGES = {
    "changed": ((V1,), (V2,)),
    "added": ((V1,), (V1, V2)),
    "one-deleted": ((V1, V2), (V1,)),
    "deleted": ((V1,), ()),
}


@pytest.mark.parametrize("upgraded", [True, False], ids=["upgrade", "outage"])
@pytest.mark.parametrize("view", [None, VIEW], ids=["flat", "view"])
@pytest.mark.parametrize("change", list(CHANGES))
def test_the_clients_change_survives_a_report_that_never_arrived(
    driver: Bind9Driver,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    change: str,
    view: str | None,
    upgraded: bool,
) -> None:
    listed, held = CHANGES[change]
    server = Server(driver, monkeypatch, view)
    server.start(listed, upgraded=upgraded)
    # The first render, from the cached bundle.
    assert server.apply(listed, held) == set(held)
    server.sweep(held)
    # The API answers, with the list it had.
    assert server.apply(listed, held) == set(held)
    server.sweep(held)
    assert server.apply(listed, held) == set(held)
    # Its report arrives at last.
    assert server.apply(held, held) == set(held)


@pytest.mark.parametrize("view", [None, VIEW], ids=["flat", "view"])
@pytest.mark.parametrize("change", list(CHANGES))
def test_the_same_on_a_signed_zone(
    driver: Bind9Driver,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    change: str,
    view: str | None,
) -> None:
    listed, held = CHANGES[change]
    server = Server(driver, monkeypatch, view, signed=True)
    server.start(listed, upgraded=True)
    assert server.apply(listed, held) == set(held)
    server.sweep(held)
    assert server.apply(listed, held) == set(held)
    server.sweep(held)
    assert server.apply(listed, held) == set(held)


# (listed before, what named holds now, the new list, what is served)
BOTH_CHANGED = {
    "peer-adds": ((V1,), (V2,), (V1, V3), {V2, V3}),
    # The list's change came after the client's was rendered: it is the later one.
    "both-replace": ((V1,), (V2,), (V3,), {V3}),
    "peer-removes": ((V1, V2), (V1, V2, V3), (V2,), {V2, V3}),
    "added-to-a-deleted-name": ((V1,), (), (V1, V3), {V3}),
}


@pytest.mark.parametrize("view", [None, VIEW], ids=["flat", "view"])
@pytest.mark.parametrize("case", list(BOTH_CHANGED))
def test_another_value_in_a_list_that_still_lacks_the_clients(
    driver: Bind9Driver,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    case: str,
    view: str | None,
) -> None:
    listed, held, new, served = BOTH_CHANGED[case]
    server = Server(driver, monkeypatch, view)
    server.start(listed, upgraded=False)
    assert server.apply(listed, held) == set(held)
    server.sweep(held)
    assert server.apply(new, held) == served


@pytest.mark.parametrize("view", [None, VIEW], ids=["flat", "view"])
def test_a_zone_named_cannot_load_is_rendered_from_the_bundle(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch, view: str | None  # noqa: F811
) -> None:
    """A record lost with named's copy is not a deletion."""
    server = Server(driver, monkeypatch, view)
    server.start((V1,), upgraded=False)
    assert server.apply((V1,), ()) == set()
    assert server.apply((V1,), (), compile_ok=False) == {V1}


@pytest.mark.parametrize("view", [None, VIEW], ids=["flat", "view"])
def test_a_deleted_record_made_again_is_served(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch, view: str | None  # noqa: F811
) -> None:
    """The list drops it, then the operator creates the same value."""
    server = Server(driver, monkeypatch, view)
    server.start((V1,), upgraded=False)
    assert server.apply((V1,), ()) == set()
    assert server.apply((), ()) == set()
    assert server.apply((V1,), ()) == {V1}


@pytest.mark.parametrize("signed", [False, True], ids=["plain", "signed"])
@pytest.mark.parametrize("view", [None, VIEW], ids=["flat", "view"])
def test_a_deletion_stays_after_a_sweep_has_noted_it_gone(
    driver: Bind9Driver,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    view: str | None,
    signed: bool,
) -> None:
    """The client deletes with the API away; the restart, a sweep whose
    report is refused, then a zone added once the API is back."""
    server = Server(driver, monkeypatch, view, signed=signed)
    server.start((V1,), upgraded=False)
    server.sweep((V1,))
    assert server.apply((V1,), ()) == set()
    server.sweep(())
    assert server.apply((V1,), ()) == set()


@pytest.mark.parametrize("view", [None, VIEW], ids=["flat", "view"])
def test_the_sweeps_history_alone_says_named_held_it(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch, view: str | None  # noqa: F811
) -> None:
    """Nothing else does: no ``.owned`` line and the name gone from the keys."""
    server = Server(driver, monkeypatch, view)
    server.start((V1,), upgraded=True)
    owned = server.zone_file.with_name(f"{ZONE}.db.owned")
    owned.write_text(owned.read_text() + f"-dc01.{ZONE}. A\n")
    server.sweep((V1,))
    server.sweep(())
    assert server.apply((V1,), ()) == set()


def test_a_record_the_operator_makes_again_under_views_is_served(
    driver: Bind9Driver, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    """The sweeps remember it, but the control plane had dropped it."""
    server = Server(driver, monkeypatch, VIEW)
    server.start((V1,), upgraded=False)
    server.sweep((V1,))
    assert server.apply((V1,), ()) == set()
    server.sweep(())
    assert server.apply((), ()) == set()
    assert server.apply((), ()) == set()
    assert server.apply((V1,), ()) == {V1}
