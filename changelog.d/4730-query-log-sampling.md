### Added

- DNS query-log sampling: a per-server-group **Sample 1 in N queries** option (default 1, every query) makes the BIND9 / PowerDNS agent ship one query in N while it keeps exact counters (total, qtype, rcode, client, name) for every query. SERVFAIL / REFUSED queries and RPZ hits are always kept. The Logs page marks a sampled log and its analytics read the exact counters instead of the sample. (#4730)
  Screenshot: dns-group-options-query-sampling

### Migrations

- `a4e7c91d3b58`: adds `dns_server_options.query_log_sample_rate`, `dns_query_log_entry.sample_rate` / `sample_weight` and the `dns_query_log_counter` table. (#4730)
