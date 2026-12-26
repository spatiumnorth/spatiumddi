### Added

- **One timeline per IP address (#4733).** Edit IP Address has a
  Timeline view: a single newest-first list of the address's IPAM
  changes, the DNS records published for it and their changes, its DHCP
  leases (granted, released, expired, with MAC and host name) and its
  discovery sightings, with source and time-range filters and a CSV or
  JSON export. `GET /ipam/addresses/{id}/timeline` (and `/timeline/export`)
  and the `find_ip_timeline` Copilot tool read data that is already
  collected, and each source is returned only to a caller who may read
  it elsewhere.
  Screenshot: none — the timeline is a dialog inside Edit IP Address, not a page of its own
