### Fixed

- **TXT records (SPF, DMARC, DKIM) are published as typed at Route 53, Google
  Cloud DNS and Azure DNS** ([#7076](https://github.com/spatiumnorth/spatiumddi/issues/7076)).
  Route 53 refused them, Google Cloud DNS published them without their spaces,
  and values over 255 characters were refused at all three of them. Upgrade
  note: a record that failed, or that Google cut apart, is not rewritten by the
  upgrade itself. Run Sync with Servers on the zone, or edit the record. A value
  you typed in quotation marks as a workaround stays and reads the same; at
  Azure, where the quotation marks were published with it, Sync with Servers
  removes them. A value in quotation marks sent to Vultr now goes without them.
