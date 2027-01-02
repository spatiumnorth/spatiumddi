### Fixed

- **A Copilot tool says when its list stops at the limit (#7046).** Most
  list tools give 50 or 100 rows unless asked for more, and said nothing
  when there were more. The Copilot, or a client over MCP, took the first
  100 subnets for all of them. An answer with as many rows as its limit
  allows now says so, and how to see the rest. Over MCP that is a second
  text part, and the JSON before it is unchanged. Two filters looked only
  at the rows inside the limit and now find the others too: `has_role` of
  `list_groups` and `state` of `find_upgrade_runs`.
