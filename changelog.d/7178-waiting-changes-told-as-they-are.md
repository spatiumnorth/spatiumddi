### Fixed

- **What waits for a hosted DNS server is now told as it is (#7178,
  #7179, #7180, #7152).** A zone in the Trash, or moved to another group,
  before it was made at a turned-off or paused server left a "pending"
  line on that server's *Sync* tab: the line of a trashed zone now says
  that it is made when the zone is restored and is not counted, and a
  moved zone leaves none behind. A provider that does not answer in time
  is now reported (`ReadTimeout`) like any other failed change, not
  answered as done. Deleting a zone for good on the Trash page now says
  when its copy was left at the provider, and the dialog stays open until
  you close it. An ACME DNS-01 request repeated after a timeout now waits
  for the value to arrive instead of reporting success while the record
  is nowhere.
