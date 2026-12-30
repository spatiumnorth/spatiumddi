### Fixed

- **CAA records reach Cloudflare and DigitalOcean, and SRV records reach
  Linode** ([#7089](https://github.com/spatiumnorth/spatiumddi/issues/7089)).
  They were refused on every attempt, because their parts were not sent in the
  fields the provider has for them. Linode can only hold an SRV named
  `_service._protocol` at the zone itself, and says so for any other name.
