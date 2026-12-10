### Added

- DNS content filtering, first slice: a new default-off `dns.content_filtering` module adds per-service blocking (YouTube, TikTok, Roblox, Discord and so on) to the DNS Blocklists page. Pick services from a toggle grid grouped by category and their domains are kept in a blocklist you scope to views or server groups, through the existing RPZ rendering. The service lists come from AdGuard's HostlistsRegistry `services.json`, downloaded at runtime only after you turn on a separate, default-off feed switch (documented in `docs/PRIVACY.md`) and never bundled; a failed download keeps the last good catalogue and every entry, and shows the error. Part of #3298.

### Migrations

- `b7e4d2a91c58`: adds the `dns_content_filter_catalog` and `dns_content_filter_selection` tables. (#3298)
