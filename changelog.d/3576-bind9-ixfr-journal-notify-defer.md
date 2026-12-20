### Added

- DNS server groups gain BIND9 `ixfr-from-differences`, `max-journal-size` and `notify-defer` options, set through the API and the copilot's settings read tool; PowerDNS and Technitium groups refuse them (#3576).

### Migrations

- `b8e2d4a7c615` adds `ixfr_from_differences`, `max_journal_size` and `notify_defer` to `dns_server_options` (#3576).
