### Fixed

- The blocklist match answer (`GET /dns/blocklists/match`, and Copilot's `find_blocklist_matches`) no longer says a name is blocked for a server group where no server renders blocking lists (PowerDNS, Windows DNS, agentless Technitium, or a group with no server), nor for a list scoped to a view of such a group; it is the same rule the list's own "blocks nothing" warning uses. Completes #5778 after #5783.
