### Fixed

- **An open DNS threat alert no longer closes because nobody has looked
  (#7121).** The tunneling, beaconing and DGA alerts look for a finding in the
  scored hours of the last six hours. When the scoring stood still, query
  logging was switched off or the DNS server was gone, they found nothing and
  resolved the open alert, with an `alert.resolved` for every webhook that asked
  for it. Such an alert now stays open until something newer is scored, and its
  message says so. The first scored hour without the client closes it, as
  before. Muting the client still closes its alert at once.
