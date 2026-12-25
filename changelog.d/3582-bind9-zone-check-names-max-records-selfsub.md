### Added

- BIND9 zones take a per-zone `check-names` mode (fail / warn / ignore) and `max-records-per-type`, in the zone edit form and the API. The agent validates the zone file in the chosen check-names mode, and SpatiumDDI now refuses (422) a write that would take one name past BIND 9.20's default of 100 records of a type, instead of the zone failing to load. Tightening either setting past records the zone already holds is refused too, naming them, and so is restoring such a record from the Trash; IPAM, DDNS, DNS pools and the importers leave out a record over the limit. Dynamic-update ACLs gain the `selfsub` and `selfwild` scopes. Part of #3582; redirect, static-stub and mirror zones are left for a follow-up. (#3582)
  Screenshot: dns-zone-check-names

### Migrations

- `d5b2c7e41a96`: adds the nullable `dns_zone.check_names` and `dns_zone.max_records_per_type`. (#3582)
