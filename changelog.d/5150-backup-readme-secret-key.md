### Fixed

- The `README.txt` inside every backup archive no longer tells the operator to copy the recovered `SECRET_KEY` into the destination after a cross-install restore. The restore already re-encrypts stored credentials under the destination's own keys, and following the old note made them unreadable. The note now names the archive's real dump member, and an exclude-secrets archive or a pre-upgrade snapshot, neither of which carries a key, says what restoring it actually does with credentials instead of promising a re-encryption it never gets.
