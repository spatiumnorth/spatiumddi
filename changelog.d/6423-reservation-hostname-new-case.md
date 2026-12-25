### Fixed

- **A DHCP reservation's host name can now be retyped in another case** (#6423): Edit Static Assignment (and `PUT /api/v1/dhcp/statics/{id}`) answered 200 and kept the old spelling when only the case changed, so a reservation saved before 1.1.0 could not be given capitals there. The new case is stored, on the reservation and its address; no DNS record changes. Re-provision to static address also keeps the case of a name you type.
