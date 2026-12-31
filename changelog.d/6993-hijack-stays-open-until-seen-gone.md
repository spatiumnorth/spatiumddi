### Fixed

- **A BGP hijack that still goes on is no longer shown as resolved
  (#6993).** BGP Monitoring closed an open detection that it had not
  seen for 12 hours as soon as any prefix of the ASN had been checked. A
  hijack that had displaced your own announcement was closed that way,
  and so was one whose prefix RIPEstat did not answer for, with its
  alert. A detection is now closed only when RIPEstat has answered for
  that very prefix and no longer shows the announcement. Its prefix
  stays tracked until then, also when no ROA and no announcement of
  yours names it any more, so a detection of an ASN's only prefix ends
  too. *Last checked* is now the last check that was answered, *Check
  BGP now* says when RIPEstat did not answer, and *Stop tracking* closes
  the open detections of the prefix. The prefix is no longer yours? Stop
  tracking it: its new owner goes on announcing it, so the detection
  would stay open. A prefix that nobody announces is no longer called
  hijacked by whoever announces a wider one around it.
- **A BGP check asks RIPEstat again (#6993).** *Check BGP now* and the
  scheduled check could take an answer from memory that was up to six
  hours old, and a hijack that had begun meanwhile was not seen. They now
  ask again when the last answer is older than five minutes, so RIPEstat
  is asked more often: about 800 times a day for 100 prefixes at the
  default interval of six hours. RIPEstat itself sees a hijack of a part
  of your prefix within minutes, and one of the whole prefix when RIPE's
  next full table comes, every eight hours. A hijack that the optional
  RIS Live consumer sees again now counts as seen, so it is not closed
  because RIPEstat does not show it. *Allowlist* and *Stop tracking* no
  longer wait for a check that is running, and a check that fails half
  way keeps what it has found.
