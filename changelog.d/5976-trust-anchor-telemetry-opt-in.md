### Fixed

- BIND9 resolvers no longer send RFC 8145 trust-anchor telemetry (`_ta-<key tags>` queries toward the root) by default. Every server group, existing ones included after the upgrade, renders `trust-anchor-telemetry no;`; turn it on per group under Options → DNSSEC Validation. The change takes effect on each DNS server once its agent is upgraded. `docs/PRIVACY.md` describes it (#5976).
