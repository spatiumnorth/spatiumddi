### Changed

- Settings audit rows now record SSH / APT / syslog value digests as a keyed HMAC-SHA256 (derived from the install secret) instead of a bare SHA-256 prefix; digests in rows written after the upgrade differ in form from older rows, so a value unchanged across the upgrade may show as changed once. The image-upgrade lint's option-skipping patterns now use a bounded repeat.
