### Fixed

- **BGP Monitoring keeps its tracked prefixes and their allowed origins
  when RIPEstat does not answer (#6994).** One timeout or error for the
  list of prefixes that an ASN announces was taken for an empty list:
  every prefix without a ROA that was not added by hand was deleted,
  with the origins you had allowed for it. None was watched until the
  next answered check, and an allowed origin was then reported as a
  hijack. The set now changes only when the list has come. A prefix that
  an origin was allowed for also stays when neither a ROA nor RIPEstat
  names it any more, until you stop tracking it. *Check BGP now* says
  when the list did not come.
