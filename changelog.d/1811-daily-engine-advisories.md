### Security

- **The engines in the latest release are checked against their security
  advisories every day (#1811).** A scheduled job compares BIND, PowerDNS,
  dnsdist and Kea, in the published images and in `versions.json`, with
  PowerDNS's own version status and Alpine's security database, scans every
  published image, and keeps one issue open while something is left to
  update. Until now only a weekly scan of freshly built images ran, which
  says nothing of a release that is already out.
