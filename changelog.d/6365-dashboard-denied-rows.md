### Fixed

- **Opening the dashboard no longer writes "denied" rows to the audit log** ([#6365](https://github.com/spatiumnorth/spatiumddi/issues/6365)): the dashboard asked for panels the signed-in user may not read, and each refusal was audited. It now asks only for what the user may read, and those panels still say there is no permission. The customer, site and provider pickers and labels, and the BGP label, no longer ask for a list the user may not read, or anything as a tenant user.
