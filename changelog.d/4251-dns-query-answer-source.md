### Added

- Logs → DNS Queries now shows how a query was answered. The details modal has an "Answered by" row and the filter bar an "Answered by" filter (authoritative, cache, forwarded, recursion, not reported). PowerDNS Authoritative reports it per query (packet-cache hit, or an answer from its own zones: a non-empty answer on 4.9, a packet-cache miss on 5.0). The CSV and JSON Lines exports carry `answer_source` and `answer_upstream` columns. BIND9's query log carries no such signal, so its rows read "not reported" rather than a guess; upstream attribution for forwarded queries needs dnstap (#3580).
  Screenshot: logs-dns-query-filters
