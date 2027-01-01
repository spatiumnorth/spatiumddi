### Fixed

- **One stored value no longer fails a whole report or export.** A name
  or custom field with many line breaks answered 500 on the audit change
  report and the IPAM address plan PDF, and one control character did the
  same to the IPAM and DNS XLSX exports. PDF cells are now one line, and
  XLSX cells replace the characters a sheet cannot hold with a space.
