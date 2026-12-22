### Fixed

- Approvals: the request a trashed DNS zone's Delete permanently queues now counts the dynamic update ACL entries, DNS pools, DNSSEC keys and ACME DNS-01 accounts the purge removes with the zone, and so does the zone's own permanent delete request.
