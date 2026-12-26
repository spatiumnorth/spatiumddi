### Fixed

- **A zone file import takes at most 10,000 records from `$GENERATE`
  lines.** A file whose ranges add up to more is refused with a message
  that says so, before any record is made; import it in smaller parts.
  The file is also read off the API's main loop, so a large import no
  longer delays other requests.
