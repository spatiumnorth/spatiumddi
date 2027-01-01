### Fixed

- **Restoring from the Trash can no longer be undone by a permanent delete or the nightly purge running at the same moment** (#7488). A Restore that is accepted now stays, and a zone is not removed from its DNS server while SpatiumDDI keeps it; a Restore that comes too late, or while the delete is still running, is refused with a message.
