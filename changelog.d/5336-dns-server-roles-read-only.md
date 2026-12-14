### Fixed

- DNS server roles are now read-only for agent-managed servers (#5336). The Edit dialog shows the roles the agent reported with a hint instead of an editable field, and the server PUT answers 422 for a changed value (an unchanged one is still accepted); an edit used to be stored, change nothing the server did, and be set back at the next agent registration. Recursion stays on the group and its options. Agentless drivers keep editable roles.
