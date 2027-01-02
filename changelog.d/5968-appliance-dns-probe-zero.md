### Fixed

- Appliance chart: a DNS startup or readiness probe value set to 0 (such as
  `dns.startupProbe.initialDelaySeconds: 0`) is rendered as 0 instead of being
  replaced by the default (#5968).
