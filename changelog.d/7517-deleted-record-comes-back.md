### Fixed

- DNS: a record deleted in a zone with dynamic updates no longer comes back by itself when its server was switched off at the time, or when the DNS engine is switched afterwards. The server's leftover copy is not taken over as a client's record, is not sent to the other servers of the group, and is removed from the server once it is enabled. This also holds for a record deleted right after a client made it, and for a delete that was still waiting when the server was switched off and on. A client that writes the same record again later is still picked up (#7517).
