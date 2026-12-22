### Changed

- A DNS, DHCP, looking-glass or appliance supervisor agent whose key, token or session is refused now gets an audit row with result `denied`, as the DNS agent docs describe. Repeats are folded into one row per source and reason every 15 minutes, and the responses to agents are unchanged.
