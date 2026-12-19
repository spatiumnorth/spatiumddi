### Fixed

- IPAM: the address import now reads the `fqdn` column the export writes, so an address it creates comes back in the primary or additional DNS zone that name is in instead of always the subnet's primary zone; a row whose fqdn is in a zone the subnet does not publish into is refused in the preview and the commit (#5671).
