### Fixed

- **Technitium (agent-managed): a zone refused because a same-named zone was made by hand on the daemon is now created once that zone is deleted.** The refusal says to delete it in the Technitium console, but the delete changes nothing in the bundle, so SpatiumDDI's zone stayed uncreated until an unrelated change reached the group. The agent now notices the zone is gone and re-applies (#5460).
