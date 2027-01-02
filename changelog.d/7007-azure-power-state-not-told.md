### Fixed

- **An Azure machine stays in IPAM when Azure does not tell its power
  state (#7007).** The Cloud mirror leaves stopped machines out. A machine
  whose power state was not told, because Azure had too many requests, the
  role may not read it or the answer came without it, counted as stopped:
  its addresses were deleted, with their DNS names, until a later sync. It
  is now mirrored like a running one, and the Cloud page says when Azure
  refused the question. The states of all machines of a subscription are
  one question now, not one for each machine.
