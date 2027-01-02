### Added

- **See which DNS and DHCP agents run another version than the control plane (#5941).** The server lists gain an Agent version column with a `behind` / `ahead` badge and a **Version differs** filter, the dashboard's platform health card and the Fleet page say how many agents differ and link to the filtered lists, and the server list API and the copilot's server tools carry `version_skew` and filter on it. A new alert rule, **Agent on another release**, is disabled by default. Dev and nightly builds read as unknown, never as behind.
  Screenshot: dns

### Migrations

- `c5a1e9d4f730` adds `version_skew_since` to `dns_server` and `dhcp_server`, and inserts the disabled `agent_version_skew` alert rule.
