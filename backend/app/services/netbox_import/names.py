"""A name of its own for each VRF of an import, and for its IP space (#7157).

NetBox and phpIPAM tell VRFs apart by id. Two may have one name: every tenant
may have its own ``MGMT``. SpatiumDDI tells VRFs and IP spaces apart by name,
and so does an import plan. Taken as it comes, the second ``MGMT`` would be the
first one, and its hosts would be stored among the other tenant's.

So the preview gives each VRF a name of its own, and the commit makes sure that
the plan's names still are:

* The oldest VRF of a name (the lowest id) keeps it. The next has its route
  distinguisher (RD) behind it, ``MGMT (65010:2)``, or without one its id in
  the source, ``MGMT (NetBox id 9)``.
* A VRF and an IP space that are here already keep the names they have, so a
  second import finds what the first one made.
* One IP space can be reserved for what is in no VRF (``Global``). A VRF of that
  name keeps its name, and its IP space gets the longer one.
"""

from __future__ import annotations

import itertools
import uuid
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any, NamedTuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.vrf import VRF
from app.services.tenancy import find_space_by_name

from .canonical import SOURCE_LABELS, ImportedVRF, ImportPreview

# How many names, or lines, the preview shows before it counts the rest.
_SHOWN = 5


class VRFRow(NamedTuple):
    """A VRF that is here already, as far as an import compares it."""

    id: uuid.UUID
    name: str
    rd: str | None
    source_id: Any  # its id in the import's source, when it came from there


@dataclass(eq=False)
class NamedVRF:
    """A VRF of the import, and what it is called here."""

    vrf: ImportedVRF
    row: VRFRow | None = None  # the VRF it already is here
    name: str = ""
    space: str = ""  # the name of its IP space
    space_is_new: bool = True  # not one that is linked to its VRF already


def _same_vrf(vrf: ImportedVRF, row: VRFRow) -> bool | None:
    """Whether ``row`` is ``vrf``. ``None`` when nothing but a name says so.

    The RD decides before the id does: two NetBox installs count from 1 each.
    """
    if vrf.rd and row.rd:
        return vrf.rd == row.rd
    if vrf.netbox_id is not None and row.source_id is not None:
        return str(vrf.netbox_id) == str(row.source_id)
    return None


class VRFNames:
    """The VRFs of one import, held against the ones that are here."""

    def __init__(
        self, vrfs: Iterable[ImportedVRF], rows: Iterable[VRFRow] = (), *, source: str
    ) -> None:
        self._label = SOURCE_LABELS[source]
        self._rows = {r.id: r for r in rows}
        self._row_called = {r.name: r for r in self._rows.values()}
        self.all = [NamedVRF(v) for v in vrfs]
        self._oldest_first = sorted(self.all, key=lambda n: n.vrf.netbox_id or 0)
        self._find_rows()
        taken = set(self._row_called)
        for named in self._oldest_first:
            named.name = (
                named.row.name
                if named.row
                else next(n for n in self._free_names(named.vrf) if n not in taken)
            )
            taken.add(named.name)
        # Who has a VRF name once this import is done: one of its VRFs, or a
        # VRF here that is none of them.
        self._holder: dict[str, NamedVRF | VRFRow] = {
            **self._row_called,
            **{n.name: n for n in self.all},
        }

    @classmethod
    async def here(cls, db: AsyncSession, vrfs: list[ImportedVRF], *, source: str) -> VRFNames:
        """The names of ``vrfs`` beside the VRFs in the database."""
        rows: list[VRFRow] = []
        if vrfs:
            columns = (VRF.id, VRF.name, VRF.route_distinguisher, VRF.custom_fields)
            found = await db.execute(select(*columns).order_by(VRF.created_at, VRF.id))
            rows = [
                VRFRow(row_id, name, rd, (fields or {}).get(f"{source}_id"))
                for row_id, name, rd, fields in found
            ]
        return cls(vrfs, rows, source=source)

    # ── Names ───────────────────────────────────────────────────────── #

    def _known_names(self, vrf: ImportedVRF) -> list[str]:
        """What ``vrf`` may be called here, best first."""
        names = [vrf.name]
        if vrf.rd:
            names.append(f"{vrf.name} ({vrf.rd})")
        if vrf.netbox_id is not None:
            names.append(f"{vrf.name} ({self._label} id {vrf.netbox_id})")
        return names

    def _free_names(self, vrf: ImportedVRF) -> Iterator[str]:
        """The same, and then numbers without an end."""
        yield from self._known_names(vrf)
        for n in itertools.count(2):
            yield f"{vrf.name} ({n})"

    # ── VRFs ────────────────────────────────────────────────────────── #

    def _find_rows(self) -> None:
        """Find each VRF's own row, one row for one VRF.

        By RD, then by a name where the row's RD or id says that it is the one,
        and only then where nothing says that it is not (a VRF made by hand has
        no id, and may have no RD).
        """
        by_rd: dict[str, list[VRFRow]] = {}
        for row in self._rows.values():
            if row.rd:
                by_rd.setdefault(row.rd, []).append(row)

        def with_its_rd(vrf: ImportedVRF) -> list[VRFRow]:
            return by_rd.get(vrf.rd or "", [])

        def with_its_name(vrf: ImportedVRF) -> list[VRFRow]:
            return [self._row_called[n] for n in self._known_names(vrf) if n in self._row_called]

        free = set(self._rows)
        for rows_for, answer in (
            (with_its_rd, True),
            (with_its_name, True),
            (with_its_name, None),
        ):
            for named in self._oldest_first:
                if named.row is None:
                    for row in rows_for(named.vrf):
                        if row.id in free and _same_vrf(named.vrf, row) is answer:
                            named.row = row
                            free.discard(row.id)
                            break

    # ── IP spaces ───────────────────────────────────────────────────── #

    async def name_spaces(self, db: AsyncSession, *, reserved: str) -> None:
        """Give each VRF its IP space: the one it has, else the best free name."""
        taken = {reserved}
        for named in self._oldest_first:
            if made := await self._space_it_has(db, named, taken):
                named.space, named.space_is_new = made, False
            else:
                names = self._free_names(named.vrf)
                while (name := next(names)) in taken or not await self.may_use(db, named, name):
                    pass
                named.space = name
            taken.add(named.space)

    async def _space_it_has(self, db: AsyncSession, named: NamedVRF, taken: set[str]) -> str | None:
        """The IP space here that is linked to its VRF, under one of its names.

        The link alone is not enough: two installs can use one RD for two VRFs,
        and those share a VRF here, but not an IP space.
        """
        if named.row is not None:
            for name in self._known_names(named.vrf):
                space = await find_space_by_name(db, name) if name not in taken else None
                if space is not None and space.vrf_id == named.row.id:
                    return name
        return None

    async def may_use(self, db: AsyncSession, named: NamedVRF, name: str) -> bool:
        """Whether the IP space called ``name`` is, or can become, ``named``'s own."""
        space = await find_space_by_name(db, name)
        row = self._rows.get(space.vrf_id) if space is not None and space.vrf_id else None
        # Its link says whose it is. Without one it goes to the VRF of its name.
        return self._holder.get(row.name if row else name, named) is named

    # ── What the preview says ───────────────────────────────────────── #

    def notes(self, *, reserved: str | None = None) -> list[str]:
        """What a person has to know of the names, before the commit.

        One line for each name that not every VRF of it could keep, and one for
        the VRFs that only a name says are here already. ``reserved`` is the name
        given to :meth:`name_spaces`, ``None`` when the VRFs get no IP spaces.
        """
        namesakes: dict[str, list[NamedVRF]] = {}
        for named in self._oldest_first:
            namesakes.setdefault(named.vrf.name, []).append(named)
        out = []
        for name, group in namesakes.items():
            if len(group) > 1:
                out.append(self._note_on_namesakes(name, group, reserved is not None))
            elif note := self._note_on(group[0], reserved):
                out.append(note)
        if len(out) > _SHOWN:
            out[_SHOWN:] = [f"{len(out) - _SHOWN} more VRF names are told apart in the same way."]
        by_name_only = [
            repr(n.row.name)
            for n in self._oldest_first
            if n.row and n.vrf.rd and _same_vrf(n.vrf, n.row) is None
        ]
        if by_name_only:
            out.append(
                "VRFs matched by name only, because they have no RD in SpatiumDDI: "
                f"{listed(by_name_only)}. If one of them is another VRF than in {self._label}, "
                "give it its RD first."
            )
        return out

    def _who(self, vrf: ImportedVRF) -> str:
        return f"RD {vrf.rd}" if vrf.rd else f"{self._label} id {vrf.netbox_id}"

    def _note_on_namesakes(self, name: str, group: list[NamedVRF], spaces: bool) -> str:
        shown = []
        for named in group:
            called = named.space if spaces else named.name
            says_which = called in self._known_names(named.vrf)[1:]
            shown.append(repr(called) if says_which else f"{called!r} ({self._who(named.vrf)})")
        return (
            f"{self._label} has {len(group)} VRFs called {name!r}. Each becomes a VRF"
            f"{' and an IP space' if spaces else ''} of its own: {listed(shown)}."
        )

    def _note_on(self, named: NamedVRF, reserved: str | None) -> str | None:
        name, vrf = named.vrf.name, f"VRF {named.vrf.name!r} ({self._who(named.vrf)})"
        if named.row is None and named.name != name:
            return (
                f"{vrf} is imported as {named.name!r}: SpatiumDDI has another VRF called {name!r}."
            )
        if reserved is not None and named.space_is_new and named.space != name:
            whose = "for networks that are in no VRF" if name == reserved else "another VRF's"
            return (
                f"The networks of {vrf} go into the IP space {named.space!r}: "
                f"the name {name!r} is {whose}."
            )
        return None


def listed(items: list[str]) -> str:
    """The first few of ``items``, and how many more there are."""
    more = f" and {len(items) - _SHOWN} more" if len(items) > _SHOWN else ""
    return ", ".join(items[:_SHOWN]) + more


# ── The commit's check ──────────────────────────────────────────────────── #


async def check_names(db: AsyncSession, plan: ImportPreview, *, space_strategy: str) -> None:
    """Refuse a plan in which one name would make one VRF of two.

    The preview gives each a name of its own. The plan may have been made
    before another import took one of them, or before this release.
    """
    if taken := await _name_taken_twice(db, plan, space_strategy):
        raise ValueError(
            f"This plan is out of date: {taken!r} is also the name of another VRF or of its IP "
            "space, and the two would become one. Preview the import again."
        )


async def _name_taken_twice(db: AsyncSession, plan: ImportPreview, strategy: str) -> str | None:
    names = await VRFNames.here(db, plan.vrfs, source=plan.source)
    by_name: dict[str, NamedVRF] = {}
    for named in names.all:
        name = named.vrf.name
        if name in by_name or (named.row is None and named.name != name):
            return name
        by_name[name] = named
    seen: set[str] = set()
    for space in plan.spaces:
        # phpIPAM's IP spaces are its sections', so one need not be one VRF's.
        vrf = by_name.get(space.vrf_name or "") if strategy == "per_vrf" else None
        if space.name in seen or (vrf and not await names.may_use(db, vrf, space.name)):
            return space.name
        seen.add(space.name)
    return None
