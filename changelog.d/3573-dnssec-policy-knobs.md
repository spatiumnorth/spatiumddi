### Added

- BIND9 DNSSEC policies gain CSK mode (one combined key instead of a KSK and a ZSK) and the timing knobs BIND offers: signature validity and refresh, DNSKEY TTL, max zone TTL, publish and retire safety, key purge, and CDS / CDNSKEY publication for registrars that automate DS updates. Each is optional and renders only when set, so an existing policy is unchanged. The API refuses combinations BIND would reject (a refresh that is not under 90% of the validity, a key shorter than its rollover). Switching a policy between split keys and a CSK rolls the keys of every zone using it, so it needs `confirm_rollover` (and a confirmation in the editor) while any zone does. (#3573)
  Screenshot: dnssec-policy-editor

### Migrations

- `a3d5e7f9b1c2`: adds `key_mode`, `csk_lifetime_days` and ten nullable timing / CDS columns to `dnssec_policy`. (#3573)
