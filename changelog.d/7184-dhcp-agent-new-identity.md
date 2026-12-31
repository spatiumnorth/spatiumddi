### Fixed

- **A DHCP agent that comes back with a new identity is not held for
  approval when agent approval is off (#7184).** After a restore on a new host, a
  replaced machine or a wiped state volume the agent registered under its
  old name and then waited for an approval that
  `DHCP_REQUIRE_AGENT_APPROVAL=false` says is not needed, so its clients
  got no address. The DNS agent never did that. With approval switched on
  the agent still waits. A server that already waits when you upgrade
  still needs **Approve** once, on its own page.
