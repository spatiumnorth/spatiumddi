### Fixed

- **Access log lines no longer carry the token of a firewall feed or of a
  scan stream.** The URL a firewall polls is unchanged. nginx also writes no
  error log line for those requests, since that line quotes the request as
  it was sent. Feed addresses used before the upgrade are still in older
  logs, so an admin who shares logs may want to make new tokens.
