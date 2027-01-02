"""Which Kea members of a DHCP group take part in its HA relationship (#3151).

One rule, read by everything that has to agree on it: the config bundle (the
HA hook and which members serve the group's scopes), the per-node HA firewall
rule, the upgrade pre-flight and the group API.

* The **participants** are the group's Kea members that carry an
  ``ha_peer_url``, sorted by id (the first is ``primary``, the second
  ``secondary`` / ``standby``, any further ones ``backup``, #332). HA renders
  only in an HA-mode group with at least two of them.
* A Kea member WITHOUT a URL in a group whose HA does render is **sidelined**:
  it is left out of the peers list and serves none of the group's scopes. It
  cannot be in the relationship (its partners have no address to reach it),
  and serving the group's pools beside a running pair, with no lease sync
  between them, would hand the same address to two clients.

Before #3151 one URL-less member suppressed HA for the whole group. Since a
third appliance member's URL is deliberately left empty (#2963: roles follow
server-id order, so a joiner could take ``primary`` from a live pair), assigning
a third node to a working pair's group switched HA off for the pair, leaving
three members serving the same pools uncoordinated.

A group with one or two Kea members is unaffected: with two, HA renders only
when both carry a URL, so nothing is ever sidelined there.

A participant's name in Kea is not always the server's name: see
``kea_peer_names`` (#6272).
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from app.models.dhcp import HA_MODES, DHCPServer


@dataclass
class KeaHAMembers:
    # Sorted by id; empty when the group renders no HA hook.
    participants: list[DHCPServer] = field(default_factory=list)
    # URL-less Kea members of a group whose HA renders: no hook, no scopes.
    sidelined: list[DHCPServer] = field(default_factory=list)

    @property
    def renders_ha(self) -> bool:
        return bool(self.participants)


def kea_ha_members(mode: str | None, servers: Iterable[DHCPServer]) -> KeaHAMembers:
    """Split a group's members into HA participants and sidelined Kea members."""
    if mode not in HA_MODES:
        return KeaHAMembers()
    kea = sorted((s for s in servers if s.driver == "kea"), key=lambda s: str(s.id))
    with_url = [s for s in kea if s.ha_peer_url]
    if len(with_url) < 2:
        return KeaHAMembers()
    return KeaHAMembers(
        participants=with_url,
        sidelined=[s for s in kea if not s.ha_peer_url],
    )


# What Kea trims from the ends of ``this-server-name``. It does not trim the
# names in ``peers``, so a name with one of these at an end never matches its own
# peer entry and the HA hook refuses to load.
_KEA_TRIMMED = " \t\n"


def _kea_can_take(char: str) -> bool:
    """Whether Kea's config parser takes ``char`` (measured on kea-dhcp4 3.2.1).

    It refuses a ``\\uXXXX`` escape above U+00FF, which is how the agent writes
    such a character.
    """
    return ord(char) <= 0xFF


def kea_peer_names(participants: Iterable[DHCPServer]) -> dict[uuid.UUID, str]:
    """The name each HA participant goes by in Kea, keyed by server id (#6272).

    The server's own name wherever Kea can take it, so a pair that works today
    keeps the names it has: a member that gets a new name before its partner
    does is refused by it, and may answer no client until the pair agrees again.
    Otherwise the ends are trimmed, the characters Kea cannot take are left out,
    and the start of the server's id is appended. Two participants that would
    end up with one name are told apart the same way.

    An apostrophe is kept in a name that is otherwise usable. It cannot be
    written inside ``member('HA_<name>')``, but only a restricted pool's split
    needs that, and a derived name leaves it out. An inner newline cannot be
    typed in a form and is replaced.

    Resolved here and not in the agent, so both members of a pair get the same
    names whatever version their agents are.
    """
    members = list(participants)
    names: dict[uuid.UUID, str] = {}
    for server in members:
        trimmed = server.name.strip(_KEA_TRIMMED)
        if trimmed and "\n" not in trimmed and all(map(_kea_can_take, trimmed)):
            names[server.id] = trimmed
        else:
            safe = "".join(c for c in trimmed if _kea_can_take(c) and c not in "'\n")
            names[server.id] = f"{safe.strip(_KEA_TRIMMED) or 'server'}-{server.id.hex[:8]}"
    shared = {name for name, count in Counter(names.values()).items() if count > 1}
    for server in members:
        # The member whose stored name already is the shared one keeps it.
        if names[server.id] in shared and server.name != names[server.id]:
            names[server.id] += f"-{server.id.hex[:8]}"
    return names
