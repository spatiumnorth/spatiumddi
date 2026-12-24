### Fixed

- **Copilot and MCP tools name an id that is not a UUID** (#6395).
  `get_subnet_summary`, and a number of other tools that list or propose by id,
  answered "Internal error." when given a CIDR or a name in place of an id. The
  call is now refused as invalid arguments, naming the argument and saying it
  must be a UUID. A blank optional id still means no filter.
