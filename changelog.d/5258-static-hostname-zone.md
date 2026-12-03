### Fixed

- A DHCP static reservation's create and edit, and the Copilot's and the request portal's reservation, now refuse a hostname its DNS zone cannot hold (over 253 characters in the zone, or a zone label BIND refuses) with the reason, as Allocate IP does, instead of storing it with no DNS record and an address row that read "in sync".
