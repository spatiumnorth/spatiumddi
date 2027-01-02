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
import re
import uuid
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any, NamedTuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPSpace
from app.models.vrf import VRF
from app.services.tenancy import find_space_by_name, session_scope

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


# What an import puts behind the name of a second one: its RD, its id in the
# source, or a number. It stays there when the RD is corrected later.
_BEHIND = re.compile(r" \((\S+:\S+|\S+ id \d+|\d+)\)$")


def _name_in_source(name: str) -> str:
    """The name of a VRF or an IP space here, without what an import put behind it."""
    return _BEHIND.sub("", name)


def _same_vrf(vrf: ImportedVRF, row: VRFRow) -> bool | None:
    """Whether ``row`` is ``vrf``. ``None`` when nothing but a name says so.

    The RD decides before the id does: two NetBox installs count from 1 each.
    """
    return vrf.rd == row.rd if vrf.rd and row.rd else _same_id(vrf, row)


def _same_id(vrf: ImportedVRF, row: VRFRow) -> bool | None:
    if vrf.netbox_id is None or row.source_id is None:
        return None
    return str(vrf.netbox_id) == str(row.source_id)


class VRFNames:
    """The VRFs of one import, held against the ones that are here."""

    def __init__(
        self,
        vrfs: Iterable[ImportedVRF],
        rows: Iterable[VRFRow] = (),
        links: Iterable[tuple[str, uuid.UUID]] = (),
        *,
        source: str,
    ) -> None:
        self._label = SOURCE_LABELS[source]
        self._rows = {r.id: r for r in rows}
        self._row_called = {r.name: r for r in self._rows.values()}
        # IP space -> the VRF that it is linked to, and the other way round: a VRF
        # and a name in the source -> its IP spaces that an import called so.
        self._row_of_space = {space: self._rows[vrf] for space, vrf in links if vrf in self._rows}
        self._spaces_of: dict[tuple[uuid.UUID, str], list[str]] = {}
        for space, row in self._row_of_space.items():
            self._spaces_of.setdefault((row.id, _name_in_source(space)), []).append(space)
        # Name in the source -> the VRFs that an import called so here, or their
        # IP spaces, whatever it put behind the name.
        self._rows_named: dict[str, list[VRFRow]] = {}
        for name, row in (*self._row_called.items(), *self._row_of_space.items()):
            self._rows_named.setdefault(_name_in_source(name), []).append(row)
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
        links: list[tuple[str, uuid.UUID]] = []
        if vrfs:
            columns = (VRF.id, VRF.name, VRF.route_distinguisher, VRF.custom_fields)
            found = await db.execute(select(*columns).order_by(VRF.created_at, VRF.id))
            rows = [
                VRFRow(row_id, name, rd, (fields or {}).get(f"{source}_id"))
                for row_id, name, rd, fields in found
            ]
            # The IP spaces that ``find_space_by_name`` finds, all at once.
            linked = select(IPSpace.name, IPSpace.vrf_id).where(
                IPSpace.vrf_id.is_not(None), IPSpace.deleted_at.is_(None)
            )
            if session_scope(db) is None:
                linked = linked.where(IPSpace.tenant_id.is_(None))
            links = [(name, vrf_id) for name, vrf_id in await db.execute(linked) if vrf_id]
        return cls(vrfs, rows, links, source=source)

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

        By RD, the one with its id first, as two VRFs of a phpIPAM can have one.
        Then by a name where the row's RD or id says that it is the one: that of
        its IP space, which has the networks, then its own. (Without an
        RD the older releases did not find a VRF that was renamed here, and made
        an empty one of the old name.) Only then by its own name where nothing
        says that it is not: a VRF made by hand has no id, and may have no RD.
        """
        by_rd: dict[str, list[VRFRow]] = {}
        by_rd_and_id: dict[tuple[str | None, str], list[VRFRow]] = {}
        for row in self._rows.values():
            if row.rd:
                by_rd.setdefault(row.rd, []).append(row)
                if row.source_id is not None:
                    by_rd_and_id.setdefault((row.rd, str(row.source_id)), []).append(row)

        def with_its_rd(vrf: ImportedVRF) -> list[VRFRow]:
            return by_rd.get(vrf.rd or "", [])

        def with_its_rd_and_id(vrf: ImportedVRF) -> list[VRFRow]:
            return by_rd_and_id.get((vrf.rd, str(vrf.netbox_id)), [])

        def with_its_name(vrf: ImportedVRF) -> list[VRFRow]:
            return self._rows_named.get(vrf.name, [])

        free = set(self._rows)
        for rows_for, answer in (
            (with_its_rd_and_id, True),
            (with_its_rd, True),
            (self._rows_of_spaces, True),
            (self._rows_called, True),
            (with_its_name, True),
            (self._rows_called, None),
        ):
            for named in self._oldest_first:
                if named.row is None:
                    for row in rows_for(named.vrf):
                        if row.id in free and _same_vrf(named.vrf, row) is answer:
                            named.row = row
                            free.discard(row.id)
                            break

    def _rows_called(self, vrf: ImportedVRF) -> list[VRFRow]:
        return [self._row_called[n] for n in self._known_names(vrf) if n in self._row_called]

    def _rows_of_spaces(self, vrf: ImportedVRF) -> list[VRFRow]:
        return [self._row_of_space[n] for n in self._known_names(vrf) if n in self._row_of_space]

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
        and those share a VRF here, but not an IP space. What is behind the name
        may be older than what the source says now.
        """
        if named.row is not None:
            others = sorted(self._spaces_of.get((named.row.id, named.vrf.name), ()))
            for name in (*self._known_names(named.vrf), *others):
                space = await find_space_by_name(db, name) if name not in taken else None
                if space is not None and space.vrf_id == named.row.id:
                    return name
        return None

    def spaces_in(self, section: str, wanted: dict[int | None, str]) -> dict[int | None, str]:
        """The IP spaces of a phpIPAM section that is in more than one VRF, by VRF id.

        ``wanted`` is what each of the VRFs is called among phpIPAM's. One that has
        an IP space here keeps it. The others get none that is surely another's:
        a name can be free in phpIPAM because its VRF was deleted or renamed there.
        """
        mine = [n for n in self._oldest_first if n.vrf.netbox_id in wanted]
        spaces: dict[int | None, str] = {}
        for named in mine:
            if named.row is not None:
                its_own = self._spaces_of.get((named.row.id, f"{section} / {named.vrf.name}"))
                if its_own:
                    spaces[named.vrf.netbox_id] = min(its_own)
        taken = set(spaces.values())
        for vrf in (n.vrf for n in mine if n.vrf.netbox_id not in spaces):
            names = itertools.chain([wanted[vrf.netbox_id]], self._free_names(vrf))
            free = (s for n in names if (s := f"{section} / {n}") not in taken)
            spaces[vrf.netbox_id] = next(s for s in free if not self._is_anothers(vrf, s))
            taken.add(spaces[vrf.netbox_id])
        return spaces

    def _is_anothers(self, vrf: ImportedVRF, space: str) -> bool:
        """Whether the IP space called ``space`` is linked to what is surely not ``vrf``.

        With its id it is ``vrf``, also when the RD was corrected on one side.
        """
        row = self._row_of_space.get(space)
        return row is not None and _same_vrf(vrf, row) is False and not _same_id(vrf, row)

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
        each kind of match that a person has to look at. ``reserved`` is the name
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
        return out + self._notes_to_check(spaces=reserved is not None)

    def _notes_to_check(self, *, spaces: bool) -> list[str]:
        """What only a person can tell: whether two are one VRF, or two."""
        matched = {n.row.id for n in self.all if n.row}
        other_rd, other_link, no_rd_here, no_rd_there = [], [], [], []
        for named in self._oldest_first:
            vrf, row = named.vrf, named.row
            if row is None:
                # One of its name and its id, but not of its RD. It can be the same
                # VRF, with an RD that was corrected, or another install's.
                for other in (
                    *self._rows_called(vrf),
                    *self._rows_of_spaces(vrf),
                    *self._rows_named.get(vrf.name, ()),
                ):
                    if other.id not in matched and _same_id(vrf, other):
                        there = f"{other.rd} here, {vrf.rd} in {self._label}"
                        other_rd.append(f"{other.name!r} ({there})")
                        break
                continue
            if _same_vrf(vrf, row) is None:
                # An RD for the one here tells them apart if the other has one.
                if vrf.rd and not row.rd:
                    no_rd_here.append(repr(row.name))
                else:
                    no_rd_there.append(repr(row.name))
            if spaces and named.space_is_new:
                # It has none of its own here: somebody may have linked that to
                # another VRF since the last import. One that is surely another
                # one's has its link by right, and must keep it.
                for name in self._known_names(vrf):
                    other = self._row_of_space.get(name, row)
                    if other.id not in matched and _same_vrf(vrf, other) is not False:
                        other_link.append(f"{name!r} (to VRF {other.name!r})")
                        break
        out = []
        if other_rd:
            out.append(
                f"SpatiumDDI has VRFs from {self._label} with another RD: {listed(other_rd)}. "
                f"The import takes them for new ones{' and brings their networks again' * spaces}. "
                "If one of them is the same VRF, give it the right RD on both sides and preview "
                "again."
            )
        if other_link:
            out.append(
                f"IP spaces with the name of a VRF are linked to another one: {listed(other_link)}. "
                "The import makes new ones and brings the networks again. If they belong in the "
                "one that is here, take its link off for the import and preview again."
            )
        for matched_by_name, where, advice in (
            (no_rd_here, "SpatiumDDI", "give it its RD first"),
            (no_rd_there, self._label, f"rename it{' and its IP space' * spaces} here first"),
        ):
            if matched_by_name:
                out.append(
                    f"VRFs matched by name only, because they have no RD in {where}: "
                    f"{listed(matched_by_name)}. If one of them is another VRF than in "
                    f"{self._label}, {advice}."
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


class PlanOutOfDate(ValueError):
    """One name of the plan would make one VRF, or one IP space, of two."""

    def __init__(self, name: str) -> None:
        super().__init__(
            f"This plan is out of date: {name!r} is also the name of another VRF or of its IP "
            "space, and the two would become one. Preview the import again."
        )


def is_another(vrf: ImportedVRF, here: VRF, *, source: str) -> bool:
    """Whether ``here`` is certainly not ``vrf``, whatever its name is."""
    source_id = (here.custom_fields or {}).get(f"{source}_id")
    row = VRFRow(here.id, here.name, here.route_distinguisher, source_id)
    return _same_vrf(vrf, row) is False


async def check_names(
    db: AsyncSession, plan: ImportPreview, *, space_strategy: str
) -> dict[str, uuid.UUID]:
    """The VRFs of ``plan`` that are here already, by the names it has for them.

    Refuses a plan in which one name would make one VRF of two. The preview
    gives each a name of its own. The plan may have been made before another
    import took one of them, or before this release.
    """
    names = await VRFNames.here(db, plan.vrfs, source=plan.source)
    if taken := await _name_taken_twice(db, names, plan, space_strategy):
        raise PlanOutOfDate(taken)
    return {n.vrf.name: n.row.id for n in names.all if n.row}


async def _name_taken_twice(
    db: AsyncSession, names: VRFNames, plan: ImportPreview, strategy: str
) -> str | None:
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
