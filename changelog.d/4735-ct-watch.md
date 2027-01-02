### Added

- A scheduled Certificate Transparency watch (Network → Certificate Transparency watch, feature module `security.ct_watch`, off by default). You choose the domains (typed, or ticked from your zones; none is added automatically) and the issuers you expect; every day by default a lookup against crt.sh records the certificates logged for them and raises an `ct_unexpected_certificate` alert for a newly logged certificate from an issuer not on your list, including one that was issued but never deployed. The first lookup of a domain records history without alerting, and a rate-limited or slow crt.sh backs off and keeps the last good state. Each lookup sends the watched domain names to crt.sh; this is documented in PRIVACY.md. (#4735)
  Screenshot: ct-watch

### Migrations

- `a4c7e1b92d63`: adds the `ct_watch_domain`, `ct_watch_certificate` and `ct_watch_allowed_issuer` tables. (#4735)
