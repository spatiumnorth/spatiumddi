### Fixed

- **Pause holds changes back at a DNS server without an agent (#7092).**
  At a hosted provider, Windows DNS or Technitium API server, record and
  zone changes made while the server was paused went out at once. They
  now wait, shown with the reason on the server's *Sync* tab and in the
  answer's `provider_warning`, and are sent after *Resume*. Actions taken
  on the server itself, such as *Sync with Servers*, still write to it.
