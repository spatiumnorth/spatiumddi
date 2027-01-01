### Fixed

- **DNS pools** (#7300): a member the provider still serves no longer reads "not
  published" after only its TTL was refused, or after it came back before it was
  ever removed. A hosted server added later that refuses the pool's TTL is no
  longer shown as live, and Delete Pool on the pool page counts what is served.
