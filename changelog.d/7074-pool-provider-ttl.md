### Fixed

- A DNS pool is no longer given a TTL its provider refuses: New Pool starts at 60 seconds in a group with a Cloudflare or Hetzner server, a TTL under the provider's minimum is refused, and a member the provider did not take is shown with the provider's words and not counted as live. A pool stored with such a TTL keeps its members and says what to change (#7074).
- A record brought in from Linode can have its value or TTL changed through the API and by a scheduled change: it no longer carries a priority of 0, and one already stored is dropped by the next edit (#7117).
- DigitalOcean: a CNAME, MX, NS, SRV or PTR target typed without the final dot is published (#7118).
