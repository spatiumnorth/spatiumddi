### Fixed

- **A record typed in another spelling than the provider returns is now found again** ([#7328](https://github.com/spatiumnorth/spatiumddi/issues/7328)). At Route 53, Google Cloud DNS, Azure DNS and Hetzner, deleting an IPv6 record typed in its long form, or a CNAME / NS / MX / SRV / PTR target that differs in letter case or the trailing dot, could be reported as applied while the value stayed at the provider. At Azure DNS the same holds for the CA's name in a CAA record. TXT is compared exactly, as before.
