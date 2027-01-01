### Fixed

- Windows cutover: the TTL script for the Windows DNS server now saves the old values and comes with a second script that puts them back. Before, running it again as it said changed no record, it told you to wait only the already lowered TTL, and it used a `-Force` switch that `Set-DnsServerResourceRecord` does not have (#7400).
