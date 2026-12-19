### Fixed

- Moving a zone into a group, or adding a group's first server, no longer carries records (ALIAS, LUA, LOC and the like) that the group's driver cannot serve. Both now refuse with a message naming the record types, as the record create already did, instead of listing records that are never served.
- The same check covers changing a server's driver in place. Agentless targets (Windows DNS, Technitium over its API, the cloud drivers) keep their old behaviour: Move zone still leaves the unsupported rows out of them with a warning.
