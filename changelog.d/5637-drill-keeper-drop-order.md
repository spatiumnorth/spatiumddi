### Fixed

- A restore drill now drops its scratch database while its keeper connection is still attached, so the orphan reaper can no longer drop it in the instant before cleanup and log a false "drills that were killed before cleanup" warning.
