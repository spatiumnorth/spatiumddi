### Fixed

- **DNS blocklists: a change made while a feed refreshes now takes effect** (#7486). A new feed address, feed format or subdomain setting saved during a refresh was shown with "success" while the list went on blocking by the old one. The refresh now starts over with the new settings, and a **Refresh from feed** pressed during a running refresh is followed by one more refresh instead of being dropped.
