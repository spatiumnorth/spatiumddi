### Fixed

- **IPAM changes no longer take about a second each on installs with many thousands of subnets** (#6314). PostgreSQL compiled the block recount (JIT) before every run of it, which took far longer than running it. The recount now turns JIT off for its own transaction, on the bundled database and on an external one alike. No setting or restart is needed.
