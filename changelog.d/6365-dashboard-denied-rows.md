### Fixed

- **Opening the dashboard no longer writes "denied" rows to the audit log** ([#6365](https://github.com/spatiumnorth/spatiumddi/issues/6365)): the dashboard asked for panels the signed-in user may not read, and each refusal was audited. It now asks only for what the user may read, and those panels still say there is no permission. Tenant users no longer get such rows either from the customer, site, provider and BGP labels in the IPAM pages.
