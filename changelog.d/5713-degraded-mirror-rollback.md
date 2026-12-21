### Fixed

- A mirrored appliance that has lost a disk can roll back to its other slot again. The idle array of the slot not running is now started at boot, the surviving disk's boot partition is mounted when the first disk is the one lost, `spatium-upgrade-slot` refuses to write the boot default when it cannot land (and reads it back instead of reporting "done"), the rollback API refuses while the boot default cannot be read, and the slot status shows the rollback runner's own result.
