### Fixed

- IPAM discovery no longer skips the last addresses of a mostly empty subnet when the worker sits on that network: the ping sweep waits for room in its send buffer and sends to the same host again, so a large subnet with many unused addresses takes some seconds longer. A host that could not be pinged is logged and is not reported as `in_ipam_not_seen`, and the reconciliation report says how many there were (#6038).
