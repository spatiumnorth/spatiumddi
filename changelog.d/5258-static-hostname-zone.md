### Fixed

- A DHCP static reservation's create and edit, and the Copilot's and the request portal's reservation, now refuse a hostname its DNS zone cannot hold (over 253 characters in the zone, or a zone label BIND refuses) with the reason, as Allocate IP does, instead of storing it with no DNS record and an address row that read "in sync". The refusal names the zone only to a user who can read it; anyone else gets the same reason worded for "its DNS zone". The same holds for the IPAM address create, edit and bulk allocate refusals, and the request portal's IP request.
