### Fixed

- The Custom Fields page no longer offers IP Space as a resource type, and the API refuses a new `ip_space` definition with a 422, because an IP space keeps no custom fields and such a definition did nothing. Existing IP Space definitions stay listed and can be deleted. (#5180)
