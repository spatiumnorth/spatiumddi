### Security

- The looking-glass image's GoBGP is built with Go 1.27.5 and `golang.org/x/net` 0.64.0. Both fix HIGH findings published since the last build (CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049 and CVE-2026-97053). Go links its standard library into `gobgpd`, so only a rebuild with the newer toolchain clears them (#5746).
