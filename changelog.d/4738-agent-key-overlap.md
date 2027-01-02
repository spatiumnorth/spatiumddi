### Added

- **Change an agent key without stranding agents (#4738).** Before
  changing `DNS_AGENT_KEY`, `DHCP_AGENT_KEY` or `LG_AGENT_KEY`, a
  superadmin can start a key change under Settings, Agent bootstrap
  keys. Agents can then register with the new key or the previous one,
  the page shows which agents have reported the new key, and the change
  cannot be ended while one has not, unless forced. Keys are still
  changed by hand, never on a schedule. Without a started key change a
  new key stops the old one at once, as before. The new
  `find_agent_key_rotation` Copilot tool is read-only.
  Screenshot: none — a panel reached after sign-in, only meaningful with agents mid-change

### Migrations

- `c4738a1f5e20` — #4738, the `agent_psk_overlap` table and an
  `agent_key_id` column on `dns_server`, `dhcp_server` and
  `looking_glass_collector`.
