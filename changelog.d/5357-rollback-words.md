### Fixed

- The schema-rollback refusal, Fleet's confirmation and the migrate step's hint no longer tell the operator to restore a pre-upgrade backup (which is refused after the rollback); they name the pre-upgrade snapshot's put-back with its filename and time, or, when none matches, say to boot the newer release again and restore there (#5357).
