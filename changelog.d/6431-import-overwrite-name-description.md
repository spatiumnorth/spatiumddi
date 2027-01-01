### Fixed

- Overwrite on a block or a subnet in the NetBox or phpIPAM import now takes
  over the source's name and description, and its customer, site and subnet
  role where it has them, and a NetBox subnet's status. It had answered
  "overwrote" and kept the old text. A field the source leaves empty keeps the
  value you have, and the audit log records what changed. The NetBox import's
  confirmation no longer counts rows that already exist as new, and **Commit
  import** can be pressed when every row exists and one is set to Overwrite. A
  block or subnet that an integration mirrors is now left as it is and reported
  as skipped, and a description longer than 255 characters is cut short where it
  is used as the name, with a warning, instead of failing the row (#6431).
