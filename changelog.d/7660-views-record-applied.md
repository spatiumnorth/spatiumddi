### Fixed

- In a server group with views, a record change now counts as applied only when the DNS server reports that it runs the config carrying it, not when the control plane has rendered it. A certificate order (the embedded ACME client or acme-dns `/update`) in such a group now waits for the servers to load the record, and fails with the server's reason if one rejects the config. Upgrade the DNS agents to get this: an older agent behaves as before. ([#7660](https://github.com/spatiumnorth/spatiumddi/issues/7660))
