### Fixed

- **Editing or deleting a record at Cloudflare, DigitalOcean, Linode or Vultr
  now changes what the provider serves** ([#7075](https://github.com/spatiumnorth/spatiumddi/issues/7075),
  [#7078](https://github.com/spatiumnorth/spatiumddi/issues/7078)). At
  DigitalOcean, Linode and Vultr an edited value was added beside the old one,
  which stayed live. A deleted CNAME, MX, NS, SRV, PTR or TXT record could stay
  at the provider, because the provider spells it differently. An edit or an
  added value now also removes other values at the same name and type, as
  Cloudflare already did. That includes a value added at the provider's own
  console, and it is the same whether the change is made by hand or by IPAM.
  Before the next change, look at the zone's Drift: what it lists as extra on
  the server at a name SpatiumDDI manages goes with that change. To keep such
  values, run Sync with Servers first (it also brings in old values that earlier
  edits left behind, so delete those afterwards).
