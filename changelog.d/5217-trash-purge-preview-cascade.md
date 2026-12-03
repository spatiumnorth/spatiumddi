### Fixed

- The approval request queued by the Trash's "Delete permanently" now says what the purge takes, as the object's own permanent delete request does: for a trashed subnet, block or space, the DHCP scopes (trashed ones included) and addresses of the subnets it removes, plus the DNS cleanup; for a trashed DHCP scope, its pools and reservations; for a trashed zone, its records. The counts are re-read at approval, so a purge that grew since the request is refused as changed (#5217).
