### Fixed

- **Importing a DNS sheet without a `view` column no longer takes the view
  off its records (#7275).** The import of a zone's records from CSV or XLSX
  took a column that the file does not have for an empty cell, and an empty
  cell clears the value. So a sheet with only a few columns took the view off
  every record it named, and names of an inside view were answered outside.
  TTLs, comments and the priority of an MX were lost in the same way. Now a
  record keeps what the file has no column for. To clear a value, keep the
  column and leave the cell empty. The preview names the headings that it did
  not read, says how many records every view will answer, and names the views
  that start or stop to answer the whole zone. A row is refused when it leaves
  open which of several records it changes. So is one in a file without a
  `view` column that leaves open which view its new record is for, because only
  views have that name, and so is a replace without that column that would open
  the whole zone to a view or close it to one. A file is not refused for a TTL
  that it does not change.
