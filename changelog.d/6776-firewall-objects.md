### Fixed

- **The Copilot / MCP firewall-object tools answer per vendor.**
  `find_firewall_objects` and `count_firewall_objects` list and count a
  vendor's objects only when you may read that vendor's type and its
  integration is switched on, as the vendor's own page does.
