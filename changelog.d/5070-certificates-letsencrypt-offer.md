### Fixed

- The TLS certificates page, its Fleet entry and the DNS encrypted-transports card no longer offer Let's Encrypt while the Certificates (ACME / Let's Encrypt) feature module is off; the certificates page says where to turn it on instead. With the module on, the page notes that Let's Encrypt only issues for names under a domain you own in public DNS, and that an internal-only name takes a CSR signed by your own CA (#5070).
