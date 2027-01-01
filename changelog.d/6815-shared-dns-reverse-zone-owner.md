### Fixed

- Tenants that share a DNS server group: the rule that one reverse zone serves one IP space (#844) now gives the same answer whichever user makes the request, also when a subnet is deleted. The warning about a PTR record already at a name shows the record's value only to a user who may read it.
