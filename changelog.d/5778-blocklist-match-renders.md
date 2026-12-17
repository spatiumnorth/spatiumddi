### Fixed

- The blocklist match answer (`GET /dns/blocklists/match`, and Copilot's `find_blocklist_matches`) no longer says a name is blocked for a server group where no server renders blocking lists (PowerDNS, Windows DNS, agentless Technitium, or a group with no server), (and for a list scoped to a view of such a group), the same rule the list's own "blocks nothing" warning uses; completes #5778 after #5783.
