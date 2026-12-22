### Fixed

- IPAM templates now validate `ddns_domain_override` as a domain name on create and update, the same rule subnets, blocks and spaces apply, instead of storing free text that the subnets it is applied to would then refuse (#5662).
