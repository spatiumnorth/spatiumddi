### Fixed

- A DHCP static reservation's create and edit now refuse a hostname its subnet's DNS zone cannot hold (over 253 characters in the zone, or a zone label BIND refuses) with a 422 naming the reason, as Allocate IP does, instead of storing it with no DNS record and an address row that read "in sync".
