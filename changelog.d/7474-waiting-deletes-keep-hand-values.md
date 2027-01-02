### Fixed

- **Deletes that waited no longer take a value made at the provider with them** ([#7474](https://github.com/spatiumnorth/spatiumddi/issues/7474)): with two or more records of one name deleted while a Cloudflare, DigitalOcean, Linode, Vultr or Hetzner server was paused, off or out of reach, and another of the name left, a value added in the provider's console was removed too. Only the deleted values are removed now.
