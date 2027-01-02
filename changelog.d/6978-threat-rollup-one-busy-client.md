### Fixed

- **DNS threat analytics no longer gets the worker killed when one client
  asks very many questions (#6978).** A site's DNS forwarder is one client,
  and so is a host that sends data out through DNS. The analytics held every
  query such a client had made in the hour, about 1 GB for a million of them,
  and the kernel killed the worker for it, with everything else it was doing,
  every 15 minutes. It now reads a client's queries sorted by name and holds
  one name at a time, so its memory stays the same however many there are.
  The scores are the same as before. Of several names that look equally
  suspicious, it now shows the same ones on every run.
