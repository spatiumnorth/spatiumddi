### Fixed

- The nightly Trash purge no longer removes a name from a hosted DNS provider, Technitium or Windows DNS when the same record is live again, because it was added again, its subnet was made again, or its zone was made again (#7271). Purging a deleted zone no longer drops the changes that are waiting for a zone of the same name (#7274).
