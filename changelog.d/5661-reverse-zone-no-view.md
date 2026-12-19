### Fixed

- An address whose name sits in a DNS zone served in every view no longer gets its PTR in a reverse zone pinned to one view only, which left the other views with the name and no reverse. IPAM now writes no PTR there, makes no second zone of that name beside the pinned one, and the DNS Sync check expects the same (#5661).
