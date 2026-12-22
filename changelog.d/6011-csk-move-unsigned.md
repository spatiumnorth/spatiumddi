### Fixed

- A signed BIND9 zone moved from a KSK + ZSK DNSSEC policy to a single combined key (by deleting its policy, signing it again on the default policy, or editing the policy) could lose every signature about a day later and fail to validate. The DNS agent now keeps the old key-signing key in place while the new key signs every name, and signs again, or reports, a signed zone it finds served without signatures (#6011).
