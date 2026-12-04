### Fixed

- Renaming a DNS pool's record name now takes effect: the rendered records move to the new name (refused with 409 if another pool or a CNAME holds it) and the audit row records the old and new name. A pool member's address must now match the pool's record type (IPv4 for A, IPv6 for AAAA), refused with 422 on pool create, member add and member update; members saved earlier are flagged `family_mismatch` (#5332, #5333).
