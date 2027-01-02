### Added

- **Appliance: a setting for the trusted reverse proxy (#6129).** Behind a
  reverse proxy, name it under Appliance → Fleet → Reverse proxy and the audit
  log, events sent to syslog and webhooks, and per-address limits see the real
  client instead of the proxy. Empty by default; the web UI restarts on each
  control-plane node when the list changes. A list saved here replaces a
  `FRONTEND_TRUSTED_PROXY_CIDRS` set by hand with `kubectl set env`.
  Screenshot: none — the section exists on an OS appliance only, which the screenshot stack is not.

### Migrations

- `b7d2e49a1c63` — #6129, `platform_settings.trusted_proxy_cidrs`.
