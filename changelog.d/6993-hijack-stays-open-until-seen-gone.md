### Fixed

- **A BGP hijack that still goes on is no longer shown as resolved
  (#6993).** BGP Monitoring closed every open detection of an ASN once
  it was 12 hours old and any prefix of the ASN had been checked. A
  hijack that had displaced your own announcement was closed that way,
  and so was one whose prefix RIPEstat did not answer for, with its
  alert. A detection is now closed only when RIPEstat has answered for
  that very prefix and no longer shows the announcement. Its prefix
  stays tracked until then, also when no ROA and no announcement of
  yours names it any more, so a detection of an ASN's only prefix ends
  too. *Last checked* is now the last check that was answered, *Check
  BGP now* says when RIPEstat did not answer, and *Stop tracking* closes
  the open detections of the prefix. A prefix that nobody announces is
  no longer called hijacked by whoever announces a wider one around it.
