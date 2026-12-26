### Fixed

- **ACME `/update` refuses a TXT value the record API refuses (#6515).**
  A value with a line break or another control character now answers 422
  and stores nothing, instead of answering 200 for a record the DNS server
  never serves.
