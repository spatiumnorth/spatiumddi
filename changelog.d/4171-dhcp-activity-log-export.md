### Added

- Logs → DHCP Activity can export exactly the rows the current filters select as CSV or JSON Lines, from new Export CSV / Export JSONL buttons or `GET /api/v1/logs/dhcp-activity/export.csv` and `.jsonl` (same filters, scope and read permission as the list, like the DNS query log export). The download is streamed, stops at 100,000 newest rows and says so (`X-Export-Truncated`), quotes cells that start like a spreadsheet formula, and writes an audit row recording who exported what. (#4171)
