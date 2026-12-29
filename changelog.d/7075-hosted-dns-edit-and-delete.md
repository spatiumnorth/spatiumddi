### Fixed

- **Editing or deleting a record at Cloudflare, DigitalOcean, Linode or Vultr
  now changes what the provider serves** ([#7075](https://github.com/spatiumnorth/spatiumddi/issues/7075),
  [#7078](https://github.com/spatiumnorth/spatiumddi/issues/7078)). At
  DigitalOcean, Linode and Vultr an edited value was added beside the old one,
  which stayed live. A deleted CNAME, MX, NS, SRV, PTR or TXT record could stay
  at the provider, because the provider spells it differently. An edit or an
  added value now also removes other values at the same name and type, as
  Cloudflare already did, including any added at the provider's own console: run
  Sync with Servers first to keep those.
