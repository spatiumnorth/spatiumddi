### Fixed

- **A DNS server without an agent is brought up to date when it is turned
  on again (#7084).** A hosted provider, Windows DNS or Technitium API
  server that was turned off (*Enabled* unticked) lost every record and
  zone change made meanwhile, and each was answered as a success. They
  are now kept, shown as waiting on the server's *Sync* tab and in the
  answer's `provider_warning`, and sent by the retry pass once the server
  is on. Several changes of one name are sent as one. A zone made
  meanwhile is created with its records, unless the provider already
  holds a zone of that name, which is then left alone, also when the new
  zone is deleted again (*Sync with Servers* takes it over instead); a
  zone deleted for good meanwhile is deleted at
  the server once it is on. Two servers of a group that share one
  provider account are recognised by the provider's own ids, so the
  second one neither deletes nor refuses the zone of the first, also
  when that server has left the group since. Changes
  dropped by an older version before the upgrade stay dropped. Compare
  the zone's *Drift* tab and change the record, for example its TTL:
  saving it untouched sends nothing. *Sync with Servers* makes a missing
  record again, but also takes an old value over beside the new one, so
  delete that one afterwards. ACME DNS-01 requests against
  such a server now time out instead of reporting success, the retries
  included.
- **Moving a zone no longer deletes the live copy when a server is off
  (#7084).** Between two server groups that use the same provider account
  or Technitium server, a move with one of the servers turned off deleted
  the zone at the provider. The copy is now kept, as it is when both are
  on. At Cloudflare with two tokens of one account it is kept only when
  the account id is entered at both servers.
- **A zone at the provider that SpatiumDDI only found there is no longer
  deleted by a late record change (#7084).** A zone deleted for good
  while a change of it was being sent had its removal sent once more,
  whether or not SpatiumDDI had made the zone there. For a subnet's
  reverse zone that could delete a zone made by hand. A change whose zone
  is gone is now not sent at all.
