### Fixed

- **DHCP string options with commas reach the client whole (#6538).** A
  value such as an Avaya phone's `MCIPADD=192.0.2.10,MCPORT=1719` (option
  242), or a boot file URL with a comma in it, was cut at the first comma
  on the wire while the console showed all of it. Kea is now given the
  value escaped. A comma you had escaped by hand (`\,`) keeps working.
  A doubled backslash now reaches the client as two, as typed. The Kea
  configuration importer reads escaped values back.
